// hub#284 (agency-orchestrator#16): the actuators of the two bot page cache ops.
//
//   bot-header-rule-upsert {hostSuffix, enabled}         the two request-header Transform Rules of the zone
//                                                        (edge-bot-header-rule.ts): strip the client's x-dy-bot,
//                                                        set x-dy-bot: 1 for eligible verified bots.
//   bot-cache-control      {slug, action, ttlSeconds?}   on, off or purge ONE site's node-local bot cache through
//                                                        the agency's web-node cell-agent POST /nginx-bot-cache.
//
// Both use only the agency's own credentials: CF_DNS_API_TOKEN (needs Zone → Transform Rules: Edit) and
// CELL_AGENT_URL + CELL_AGENT_TOKEN. The platform sends no URL, expression, header or command.
//
// IDEMPOTENT. The rule upsert finds each rule by its stable description and writes only on drift, so a
// re-signed retry converges, also after a partial write. The cell-agent's on/off/purge are idempotent (a
// purge writes a new generation each time, which only costs cache hits).
//
// Each actuator runs only after index.ts::handleActuate verified the signature, spent the nonce and
// validated the params. Each returns ok:false + detail for a failure and never throws. No detail repeats a
// token.

import type { Env } from "./env.js";
import type { BotCacheAction, BotCacheControlParams, BotHeaderRuleUpsertParams } from "./dispatch-params.js";
import {
  CF_API,
  agentEdgeLockRefusalDetail,
  cloudflareErrorMessage,
  cloudflareHeaders,
  isTimeoutError,
  readBodyCapped,
  resolveZoneId,
  type CloudflareEnvelope,
} from "./actuate.js";
import {
  BOT_HEADER_PHASE,
  BotHeaderWriteError,
  applyBotHeaderRules,
  buildBotHeaderRules,
  type BotHeaderRuleOutcome,
  type BotHeaderWrite,
  type ListedBotPhaseRule,
} from "./edge-bot-header-rule.js";
import { errorMessage, stripTrailingSlash } from "./util.js";

// ── bot-header-rule-upsert ──────────────────────────────────────────────────────────────────────

export type BotHeaderRuleUpsertResult =
  | {
      ok: true;
      op: "bot-header-rule-upsert";
      zone: string;
      /** The state of the MARK rule after the run. The STRIP rule is always on. */
      enabled: boolean;
      plan: string | null;
      rules: BotHeaderRuleOutcome[];
    }
  | {
      ok: false;
      op: "bot-header-rule-upsert";
      zone: string;
      detail: string;
      /** The rules this run already wrote before it stopped (a partial write); empty when nothing was written. */
      rules: BotHeaderRuleOutcome[];
    };

const TRANSFORM_RULES_DENIED_DETAIL =
  "Cloudflare denied the Transform Rules change — CF_DNS_API_TOKEN needs Zone → Transform Rules: Edit on this zone (see README \"Bot page cache marker\").";

// A Cloudflare refusal of the rule itself (an unsupported field in this phase, an entitlement or plan
// limit). The op never retries with a weaker rule: the marker must come from Cloudflare's verification.
const RULE_REFUSED_HINT =
  " Nothing was weakened: the op never falls back to a user-agent-only rule. If Cloudflare names cf.verified_bot_category " +
  "or a plan/entitlement limit, the zone cannot carry the bot marker on its current plan; leave the bot cache off for its sites.";

function botHeaderFailure(zone: string, detail: string, rules: BotHeaderRuleOutcome[] = []): BotHeaderRuleUpsertResult {
  return { ok: false, op: "bot-header-rule-upsert", zone, detail, rules };
}

interface PhaseRuleset {
  id?: string;
  rules?: ListedBotPhaseRule[];
}

/** Read the phase entrypoint: null when the phase has no rules yet (404). Throws BotHeaderWriteError otherwise. */
async function readBotPhaseEntrypoint(token: string, zonePath: string): Promise<PhaseRuleset | null> {
  let response: Response;
  try {
    response = await fetch(`${zonePath}/rulesets/phases/${BOT_HEADER_PHASE}/entrypoint`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
    });
  } catch (err) {
    throw new BotHeaderWriteError(`could not reach Cloudflare to read the ${BOT_HEADER_PHASE} rules: ${errorMessage(err)}`);
  }
  if (response.status === 404) {
    await response.text().catch(() => "");
    return null;
  }
  if (response.status === 401 || response.status === 403) {
    await response.text().catch(() => "");
    throw new BotHeaderWriteError(TRANSFORM_RULES_DENIED_DETAIL);
  }
  const body = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  const ruleset = body?.result as PhaseRuleset | undefined;
  if (!body?.success || !ruleset || typeof ruleset.id !== "string") {
    throw new BotHeaderWriteError(`${BOT_HEADER_PHASE} rules read failed with HTTP ${response.status}${cloudflareErrorMessage(body)}.`);
  }
  return ruleset;
}

/** One ruleset write; returns the ruleset Cloudflare answered. Throws BotHeaderWriteError on any failure. */
async function writeBotRuleset(token: string, method: "POST" | "PATCH", url: string, body: unknown): Promise<PhaseRuleset> {
  let response: Response;
  try {
    response = await fetch(url, { method, headers: cloudflareHeaders(token), body: JSON.stringify(body) });
  } catch (err) {
    throw new BotHeaderWriteError(`could not reach Cloudflare to write the Transform Rule: ${errorMessage(err)}`);
  }
  if (response.status === 401 || response.status === 403) {
    await response.text().catch(() => "");
    throw new BotHeaderWriteError(TRANSFORM_RULES_DENIED_DETAIL);
  }
  const envelope = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  if (!envelope?.success) {
    throw new BotHeaderWriteError(
      `Cloudflare refused the Transform Rule write with HTTP ${response.status}${cloudflareErrorMessage(envelope)}.${RULE_REFUSED_HINT}`,
    );
  }
  return (envelope.result ?? {}) as PhaseRuleset;
}

/**
 * Apply the two bot marker rules with the agency's own CF_DNS_API_TOKEN. Never touches another rule of
 * the zone, never replaces the phase's ruleset (an absent entrypoint is created with POST, which fails
 * cleanly if one appeared since the read).
 */
export async function actuateBotHeaderRuleUpsert(params: BotHeaderRuleUpsertParams, env: Env): Promise<BotHeaderRuleUpsertResult> {
  const built = buildBotHeaderRules({ hostSuffix: params.hostSuffix, enabled: params.enabled });
  if (!built.ok) {
    return botHeaderFailure(params.hostSuffix, built.reason);
  }
  const zoneName = built.zone;

  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return botHeaderFailure(zoneName, "CF_DNS_API_TOKEN is not configured on this Worker.");
  }

  // Fail closed unless the agency's own token can see EXACTLY this zone. The plan rides along.
  const zone = await resolveZoneId(token, zoneName);
  if ("error" in zone) {
    return botHeaderFailure(zoneName, zone.error);
  }
  const zonePath = `${CF_API}/zones/${encodeURIComponent(zone.id)}`;

  // The phase ruleset as we know it, carried from write to write (the PATCH reply is not relied on).
  let ruleset: PhaseRuleset | null = null;

  const performWrite = async (write: BotHeaderWrite): Promise<ListedBotPhaseRule[]> => {
    if (write.kind === "create-entrypoint") {
      const created = await writeBotRuleset(token, "POST", `${zonePath}/rulesets`, {
        name: "default",
        kind: "zone",
        phase: BOT_HEADER_PHASE,
        rules: [write.rule],
      });
      ruleset = created;
      return created.rules ?? [];
    }
    const current: PhaseRuleset | null = ruleset;
    if (current === null || typeof current.id !== "string" || current.id.length === 0) {
      throw new BotHeaderWriteError(`Cloudflare returned the zone's ${BOT_HEADER_PHASE} ruleset without an id — cannot add or update a rule in it.`);
    }
    const rulesetPath = `${zonePath}/rulesets/${encodeURIComponent(current.id)}`;
    const currentRules = current.rules ?? [];
    if (write.kind === "append") {
      const appended = await writeBotRuleset(token, "POST", `${rulesetPath}/rules`, write.rule);
      let nextRules = appended.rules;
      if (!Array.isArray(nextRules)) {
        nextRules = [...currentRules, { ...write.rule, id: "" }];
      }
      ruleset = { ...current, rules: nextRules };
      return nextRules;
    }
    // A PATCH always carries the full definition, plus the position when the rule must move.
    const body: Record<string, unknown> = { ...write.rule };
    if (write.afterRuleId !== null) {
      body.position = { after: write.afterRuleId };
    }
    await writeBotRuleset(token, "PATCH", `${rulesetPath}/rules/${encodeURIComponent(write.ruleId)}`, body);
    const nextRules: ListedBotPhaseRule[] = [];
    for (const rule of currentRules) {
      if (rule.id === write.ruleId) {
        continue;
      }
      nextRules.push(rule);
    }
    const patchedRule = { ...write.rule, id: write.ruleId };
    let insertAt = currentRules.findIndex((rule) => rule.id === write.ruleId);
    if (write.afterRuleId !== null) {
      insertAt = nextRules.findIndex((rule) => rule.id === write.afterRuleId) + 1;
    }
    nextRules.splice(insertAt, 0, patchedRule);
    ruleset = { ...current, rules: nextRules };
    return nextRules;
  };

  let outcome;
  try {
    outcome = await applyBotHeaderRules(built.rules, {
      readPlan: async () => zone.planLegacyId,
      listPhaseRules: async () => {
        ruleset = await readBotPhaseEntrypoint(token, zonePath);
        if (ruleset === null) {
          return null;
        }
        return ruleset.rules ?? [];
      },
      write: performWrite,
    });
  } catch (err) {
    if (err instanceof BotHeaderWriteError) {
      console.warn(`bot-header-rule-upsert ${zoneName}: ${err.message}`);
      return botHeaderFailure(zoneName, err.message, [...err.completed]);
    }
    throw err;
  }

  if (outcome.kind === "refused") {
    console.warn(`bot-header-rule-upsert ${zoneName}: refused before any write: ${outcome.reason}`);
    return botHeaderFailure(zoneName, `refused before any write: ${outcome.reason}`);
  }
  return {
    ok: true,
    op: "bot-header-rule-upsert",
    zone: zoneName,
    enabled: params.enabled,
    plan: outcome.plan,
    rules: outcome.rules,
  };
}

// ── bot-cache-control ───────────────────────────────────────────────────────────────────────────

/** The cell-agent's named refusals of /nginx-bot-cache (infra agent.php), relayed by name. */
export const BOT_CACHE_AGENT_REASONS = [
  "not-hosted-here",
  "edge-cache-off",
  "maps-outdated",
  "disk-low",
  "nginx-config-refused",
  "result-unknown",
  "script-failed",
  "spawn-failed",
] as const;

export type BotCacheControlResult =
  | {
      ok: true;
      op: "bot-cache-control";
      slug: string;
      action: BotCacheAction;
      state: "on" | "off";
      ttlSeconds: number | null;
      generation: string | null;
      changed: boolean;
    }
  | {
      ok: false;
      op: "bot-cache-control";
      slug: string;
      action: BotCacheAction;
      /** A cell-agent reason (BOT_CACHE_AGENT_REASONS), or a Worker-side one. */
      reason: string;
      /** The agent's HTTP status; absent when the agent did not answer. */
      agentStatus?: number;
      detail: string;
    };

// The script waits up to 30 s for the site's lock, then runs nginx -t and a reload. 60 s covers both.
const BOT_CACHE_AGENT_TIMEOUT_MS = 60_000;
// The agent answers a small JSON object (a stderr tail at most).
const BOT_CACHE_AGENT_REPLY_MAX_BYTES = 64 * 1024;
const BOT_CACHE_DETAIL_MAX_CHARS = 500;
const BOT_CACHE_GENERATION_RE = /^[0-9]{10}-[0-9a-f]{8}$/;

function botCacheFailure(
  params: BotCacheControlParams,
  reason: string,
  detail: string,
  agentStatus?: number,
): BotCacheControlResult {
  const result: BotCacheControlResult = { ok: false, op: "bot-cache-control", slug: params.slug, action: params.action, reason, detail };
  if (agentStatus !== undefined) {
    result.agentStatus = agentStatus;
  }
  return result;
}

/** The agent's 200 answer, checked against the request; null when it does not fit (never a guessed success). */
function readBotCacheSuccess(reply: Record<string, unknown>, params: BotCacheControlParams): BotCacheControlResult | null {
  if (reply.ok !== true || reply.slug !== params.slug || reply.action !== params.action) {
    return null;
  }
  if (typeof reply.changed !== "boolean") {
    return null;
  }
  const state = reply.state;
  if (state === "off") {
    if (params.action === "on" || reply.ttlSeconds !== null || reply.generation !== null) {
      return null;
    }
    return { ok: true, op: "bot-cache-control", slug: params.slug, action: params.action, state, ttlSeconds: null, generation: null, changed: reply.changed };
  }
  if (state !== "on" || params.action === "off") {
    return null;
  }
  if (typeof reply.ttlSeconds !== "number" || !Number.isInteger(reply.ttlSeconds)) {
    return null;
  }
  if (typeof reply.generation !== "string" || !BOT_CACHE_GENERATION_RE.test(reply.generation)) {
    return null;
  }
  // An "on" with a TTL must have applied that TTL.
  if (params.action === "on" && params.ttlSeconds !== undefined && reply.ttlSeconds !== params.ttlSeconds) {
    return null;
  }
  return {
    ok: true,
    op: "bot-cache-control",
    slug: params.slug,
    action: params.action,
    state,
    ttlSeconds: reply.ttlSeconds,
    generation: reply.generation,
    changed: reply.changed,
  };
}

/** A short, token-free text of an agent's error fields. */
function agentErrorText(reply: Record<string, unknown> | null): string {
  if (reply === null) {
    return "";
  }
  const parts: string[] = [];
  for (const key of ["reason", "error", "stderr"]) {
    const value = reply[key];
    if (typeof value === "string" && value.length > 0) {
      parts.push(`${key}: ${value}`);
    }
  }
  return parts.join("; ").slice(0, BOT_CACHE_DETAIL_MAX_CHARS);
}

/**
 * Relay one bot-cache action to the agency's web-node cell-agent. The bearer goes only to CELL_AGENT_URL;
 * a redirect is refused, never followed. The reply is read through a byte cap and a timeout.
 */
export async function actuateBotCacheControl(params: BotCacheControlParams, env: Env): Promise<BotCacheControlResult> {
  const cellAgentUrl = env.CELL_AGENT_URL;
  const cellAgentToken = env.CELL_AGENT_TOKEN;
  if (!cellAgentUrl || !cellAgentToken) {
    return botCacheFailure(params, "not-configured", "CELL_AGENT_URL / CELL_AGENT_TOKEN are not configured on this Worker; nothing was sent.");
  }

  const requestBody: Record<string, unknown> = { slug: params.slug, action: params.action };
  if (params.ttlSeconds !== undefined) {
    requestBody.ttlSeconds = params.ttlSeconds;
  }

  const signal = AbortSignal.timeout(BOT_CACHE_AGENT_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch(stripTrailingSlash(cellAgentUrl) + "/nginx-bot-cache", {
      method: "POST",
      headers: {
        authorization: `Bearer ${cellAgentToken}`,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(requestBody),
      // "manual", not "error": workerd rejects redirect:"error" at runtime.
      redirect: "manual",
      signal,
    });
  } catch (err) {
    if (isTimeoutError(err)) {
      // The action may still complete on the node: the caller re-runs it (all three actions converge).
      return botCacheFailure(params, "agent-timeout", `the cell-agent /nginx-bot-cache did not answer within ${BOT_CACHE_AGENT_TIMEOUT_MS / 1000} s; the outcome is unknown, re-run the same action.`);
    }
    return botCacheFailure(params, "agent-unreachable", `could not reach the cell-agent /nginx-bot-cache: ${errorMessage(err)}`);
  }

  if (response.status === 0 || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => {});
    return botCacheFailure(params, "agent-redirect", `the cell-agent redirected unexpectedly (HTTP ${response.status}) — refusing to follow.`, response.status);
  }
  const edgeRefusal = await agentEdgeLockRefusalDetail(response, "the cell-agent /nginx-bot-cache");
  if (edgeRefusal !== null) {
    await response.body?.cancel().catch(() => {});
    return botCacheFailure(params, "edge-lock", edgeRefusal, response.status);
  }
  if (response.status === 401 || response.status === 403) {
    await response.body?.cancel().catch(() => {});
    return botCacheFailure(params, "agent-auth", "the cell-agent rejected CELL_AGENT_TOKEN (bearer auth failed).", response.status);
  }

  const read = await readBodyCapped(response, BOT_CACHE_AGENT_REPLY_MAX_BYTES);
  if (!read.ok) {
    if (read.reason === "timeout") {
      return botCacheFailure(params, "agent-timeout", "the cell-agent /nginx-bot-cache answer did not finish in time; the outcome is unknown, re-run the same action.", response.status);
    }
    return botCacheFailure(params, "agent-error", read.detail, response.status);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(read.text);
  } catch {
    parsed = null;
  }
  let reply: Record<string, unknown> | null = null;
  if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
    reply = parsed as Record<string, unknown>;
  }

  if (response.status === 404 && reply === null) {
    // An agent without the endpoint answers its generic 404: the node runs a cell release before infra#109.
    return botCacheFailure(params, "endpoint-missing", "the cell-agent has no /nginx-bot-cache endpoint (HTTP 404): the cell needs the bot cache release (infra#109).", 404);
  }

  if (response.ok) {
    if (reply === null) {
      return botCacheFailure(params, "result-unknown", "the cell-agent answered HTTP 200 with a body that is not a JSON object; the outcome is unknown.", response.status);
    }
    const success = readBotCacheSuccess(reply, params);
    if (success === null) {
      return botCacheFailure(params, "result-unknown", "the cell-agent answered HTTP 200, but its answer does not match the request; the outcome is unknown.", response.status);
    }
    return success;
  }

  let reason = "agent-error";
  const agentReason = reply?.reason;
  if (typeof agentReason === "string" && (BOT_CACHE_AGENT_REASONS as readonly string[]).includes(agentReason)) {
    reason = agentReason;
  } else if (response.status === 400) {
    reason = "agent-bad-request";
  }
  let errorText = agentErrorText(reply);
  if (errorText !== "") {
    errorText = ` (${errorText})`;
  }
  return botCacheFailure(params, reason, `the cell-agent /nginx-bot-cache answered HTTP ${response.status}${errorText}.`, response.status);
}
