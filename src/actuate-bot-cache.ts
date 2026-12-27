// hub#284 (agency-orchestrator#16): the actuators of the two bot page cache ops.
//
//   bot-header-rule-upsert {hostSuffix, enabled}         the two request-header Transform Rules of the zone
//                                                        (edge-bot-header-rule.ts): strip the client's x-dy-bot,
//                                                        set x-dy-bot: 1 for eligible verified bots.
//   bot-cache-control      {slug, action, ttlSeconds?}   on, off or purge ONE site's node-local bot cache through
//                                                        the agency's web-node cell-agent POST /nginx-bot-cache.
//
// Both use only the agency's own credentials: CF_DNS_API_TOKEN (needs Zone → Transform Rules: Edit) and the
// web-node cell-agent bearers this Worker already holds. The platform sends no expression, header, path,
// command or token.
//
// WHICH CELL (bot-cache-control). The signed job names the site's web-node agent (`agentUrl`), which app reads
// from its cell registry for that site, so an agency with cells A and B reaches the cell that serves the
// site, also after a move. The Worker sends only to a host it holds a bearer for (resolveBotCacheAgent):
// CELL_AGENT_URL's host with CELL_AGENT_TOKEN, or an `agents` entry of SOFTWARE_INVENTORY_CREDENTIALS (the
// same per-cell web-agent bearer). Any other host is refused before a request, and the bearer of one host is
// never sent to another.
//
// ONE WRITER PER ZONE (bot-header-rule-upsert). Two signed jobs for one zone could both read a phase without
// our rules and both append them, leaving duplicates that every later run refuses. So the run takes a
// per-zone lease in the NonceStore Durable Object (one instance per zone, like waf-edge-sync), refuses with
// "busy" and writes nothing while another run holds it, and re-reads the phase after its writes to prove no
// duplicate exists. Two rules keep the lease a real guarantee:
//   - THE RUN ENDS INSIDE ITS LEASE. Every Cloudflare call carries a timeout signal, which also aborts the
//     reading of the reply body, and a call starts only when that timeout ends before the run's deadline
//     (BOT_HEADER_RUN_DEADLINE_MS, half the lease). A run that was slowed past its deadline stops before
//     its next call, so it never writes from a stale read after another run took the expired lease.
//   - AN UNKNOWN WRITE KEEPS THE LEASE. A write with no definite answer (no reply, a timeout, a gateway
//     status of Cloudflare's edge, or an accepted write whose reply cannot be read) may still land later.
//     The run then reports "UNKNOWN:" and does not release the lease, so no newer run (say a rollback) can
//     read the zone and report ok before the late write lands and undoes it. Same as waf-edge-sync and the
//     guarded dns-record-upsert.
//
// IDEMPOTENT. The rule upsert finds each rule by its stable description and writes only on drift, so a
// re-signed retry converges, also after a partial write. The cell-agent's on/off/purge are idempotent (a
// purge writes a new generation each time, which only costs cache hits).
//
// LOGS. Every ok:false writes one console.warn line with the op, the zone or slug + agent host, the reason
// and the locally written detail. No token or upstream body is in it.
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
  botHeaderDuplicateRefusal,
  buildBotHeaderRules,
  type BotHeaderRuleOutcome,
  type BotHeaderRuleSet,
  type BotHeaderWrite,
  type ListedBotPhaseRule,
} from "./edge-bot-header-rule.js";
import { EDGE_SYNC_AMBIGUOUS_WRITE_STATUSES, EDGE_SYNC_UNKNOWN_MARKER } from "./edge-sync-budget.js";
import { errorMessage } from "./util.js";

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
  console.warn(`bot-header-rule-upsert ${zone}: ${detail}`);
  return { ok: false, op: "bot-header-rule-upsert", zone, detail, rules };
}

// A run makes at most 5 Cloudflare calls (zone lookup, phase read, two writes, the check read) and no retry
// loop. A run that dies without releasing the lease frees the zone after this time.
export const BOT_HEADER_LEASE_TTL_MS = 2 * 60 * 1000;

/** The run's wall-time limit, from the start of the actuator (before the lease is taken). Half the lease. */
export const BOT_HEADER_RUN_DEADLINE_MS = 60 * 1000;

/** The timeout of one Cloudflare call, body read included. Five of them fit inside the deadline. */
export const BOT_HEADER_REQUEST_TIMEOUT_MS = 10 * 1000;

export interface BotHeaderRunLimits {
  runDeadlineMs: number;
  requestTimeoutMs: number;
  /** The clock, in milliseconds. Tests pass their own. */
  now: () => number;
}

export const BOT_HEADER_RUN_LIMITS: BotHeaderRunLimits = {
  runDeadlineMs: BOT_HEADER_RUN_DEADLINE_MS,
  requestTimeoutMs: BOT_HEADER_REQUEST_TIMEOUT_MS,
  now: () => Date.now(),
};

/**
 * The wall time of one run, and whether one of its writes ended UNKNOWN. Every Cloudflare call asks for a
 * signal first (signalForNextCall); the call is refused when its timeout would end after the deadline.
 */
class BotHeaderRun {
  private readonly limits: BotHeaderRunLimits;
  private readonly deadlineAtMs: number;
  unknownWrite = false;

  constructor(limits: BotHeaderRunLimits) {
    this.limits = limits;
    this.deadlineAtMs = limits.now() + limits.runDeadlineMs;
  }

  /** The timeout signal of the next call; throws BotHeaderWriteError when the call could outlive the deadline. */
  signalForNextCall(): AbortSignal {
    const callEndsAtMs = this.limits.now() + this.limits.requestTimeoutMs;
    if (callEndsAtMs > this.deadlineAtMs) {
      throw new BotHeaderWriteError(
        `run time limit reached (${this.limits.runDeadlineMs / 1000} s) before the next Cloudflare call; that call was not started. ` +
          "Re-run: the next run re-reads the zone and continues.",
      );
    }
    return AbortSignal.timeout(this.limits.requestTimeoutMs);
  }

  /** Record a write with no definite answer and return its error (the run keeps the lease). */
  unknownWriteError(reason: string): BotHeaderWriteError {
    this.unknownWrite = true;
    return new BotHeaderWriteError(
      `${EDGE_SYNC_UNKNOWN_MARKER} ${reason}; the Transform Rule write may or may not have landed. The zone's lease is kept ` +
        `until it expires (${BOT_HEADER_LEASE_TTL_MS / 1000} s after the run began), so a late landing cannot undo a newer run; ` +
        "re-run after that, and the run re-reads the zone.",
      [],
      true,
    );
  }
}

interface PhaseRuleset {
  id?: string;
  rules?: ListedBotPhaseRule[];
}

/** Read the phase entrypoint: null when the phase has no rules yet (404). Throws BotHeaderWriteError otherwise. */
async function readBotPhaseEntrypoint(run: BotHeaderRun, token: string, zonePath: string): Promise<PhaseRuleset | null> {
  const signal = run.signalForNextCall();
  let response: Response;
  try {
    response = await fetch(`${zonePath}/rulesets/phases/${BOT_HEADER_PHASE}/entrypoint`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      signal,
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

/**
 * One ruleset write; returns the ruleset Cloudflare answered. Throws BotHeaderWriteError on any failure. A
 * failure that does not say whether Cloudflare applied the write is UNKNOWN (BotHeaderRun.unknownWriteError):
 * no answer or a timeout, a gateway status of Cloudflare's edge, or a 2xx whose body cannot be read. A 4xx or
 * a 500 is the API's own answer: a definite refusal.
 */
async function writeBotRuleset(
  run: BotHeaderRun,
  token: string,
  method: "POST" | "PATCH",
  url: string,
  body: unknown,
): Promise<PhaseRuleset> {
  const signal = run.signalForNextCall();
  let response: Response;
  try {
    response = await fetch(url, { method, headers: cloudflareHeaders(token), body: JSON.stringify(body), signal });
  } catch (err) {
    if (isTimeoutError(err) || signal.aborted) {
      throw run.unknownWriteError(`Cloudflare did not answer the write within ${BOT_HEADER_REQUEST_TIMEOUT_MS / 1000} s`);
    }
    throw run.unknownWriteError(`the connection failed before Cloudflare answered the write (${errorMessage(err)})`);
  }
  if (response.status === 401 || response.status === 403) {
    await response.text().catch(() => "");
    throw new BotHeaderWriteError(TRANSFORM_RULES_DENIED_DETAIL);
  }
  if (EDGE_SYNC_AMBIGUOUS_WRITE_STATUSES.includes(response.status)) {
    await response.text().catch(() => "");
    throw run.unknownWriteError(`Cloudflare answered the write with HTTP ${response.status}, which does not say whether it was applied`);
  }
  const envelope = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  const answeredSuccess = response.status >= 200 && response.status < 300;
  if (answeredSuccess && envelope === null) {
    // The API accepted the request, but the reply (or its read, cut by the timeout) is unreadable.
    throw run.unknownWriteError(`Cloudflare accepted the write (HTTP ${response.status}), but its reply could not be read`);
  }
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
export async function actuateBotHeaderRuleUpsert(
  params: BotHeaderRuleUpsertParams,
  env: Env,
  limits: BotHeaderRunLimits = BOT_HEADER_RUN_LIMITS,
): Promise<BotHeaderRuleUpsertResult> {
  // The deadline counts from here, before the lease is taken, so the run ends before its lease can expire.
  const run = new BotHeaderRun(limits);
  const built = buildBotHeaderRules({ hostSuffix: params.hostSuffix, enabled: params.enabled });
  if (!built.ok) {
    return botHeaderFailure(params.hostSuffix, built.reason);
  }
  const zoneName = built.zone;

  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return botHeaderFailure(zoneName, "CF_DNS_API_TOKEN is not configured on this Worker.");
  }

  // One instance per zone: runs for different zones never wait on each other, and there is no global lock.
  const leaseStore = env.NONCE_STORE.get(env.NONCE_STORE.idFromName(`bot-header-lease:${zoneName}`));
  const leaseHolder = crypto.randomUUID();
  const lease = await leaseStore.acquireLease(zoneName, leaseHolder, BOT_HEADER_LEASE_TTL_MS);
  if (lease === "busy") {
    return botHeaderFailure(
      zoneName,
      `busy: another bot-header-rule-upsert run holds zone ${zoneName}'s lease — nothing was written. ` +
        `Re-run when it ends (the lease expires after ${BOT_HEADER_LEASE_TTL_MS / 1000} s at most).`,
    );
  }
  try {
    return await upsertBotHeaderRulesHoldingLease(run, built.rules, zoneName, token);
  } finally {
    if (run.unknownWrite) {
      // A write of this run got no definite answer, and Cloudflare may still apply it. Keep the lease until
      // it expires: a newer run (a rollback, say) starting now could read the zone, write and report ok, and
      // then the late write would land and undo its work.
      console.warn(`bot-header-rule-upsert: a write to zone ${zoneName} ended UNKNOWN; its lease is kept until it expires.`);
    } else {
      // A failed release must not lose the run's result (the writes have happened): log it, and let the
      // lease expire on its own. This catch exists for that reason only.
      try {
        await leaseStore.releaseLease(zoneName, leaseHolder);
      } catch (err) {
        console.error(`bot-header-rule-upsert: could not release the lease of zone ${zoneName}; it expires on its own. ${errorMessage(err)}`);
      }
    }
  }
}

/** The upsert itself. Runs only while this run holds the zone's lease. */
async function upsertBotHeaderRulesHoldingLease(
  run: BotHeaderRun,
  rules: BotHeaderRuleSet,
  zoneName: string,
  token: string,
): Promise<BotHeaderRuleUpsertResult> {
  // Fail closed unless the agency's own token can see EXACTLY this zone. The plan rides along. The signal
  // also makes the lookup a single attempt, so its retries cannot outlive the run.
  let zoneLookupSignal: AbortSignal;
  try {
    zoneLookupSignal = run.signalForNextCall();
  } catch (err) {
    if (err instanceof BotHeaderWriteError) {
      return botHeaderFailure(zoneName, err.message);
    }
    throw err;
  }
  const zone = await resolveZoneId(token, zoneName, zoneLookupSignal);
  if ("error" in zone) {
    return botHeaderFailure(zoneName, zone.error);
  }
  const zonePath = `${CF_API}/zones/${encodeURIComponent(zone.id)}`;

  // The phase ruleset as we know it, carried from write to write (the PATCH reply is not relied on).
  let ruleset: PhaseRuleset | null = null;

  const performWrite = async (write: BotHeaderWrite): Promise<ListedBotPhaseRule[]> => {
    if (write.kind === "create-entrypoint") {
      const created = await writeBotRuleset(run, token, "POST", `${zonePath}/rulesets`, {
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
      const appended = await writeBotRuleset(run, token, "POST", `${rulesetPath}/rules`, write.rule);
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
    await writeBotRuleset(run, token, "PATCH", `${rulesetPath}/rules/${encodeURIComponent(write.ruleId)}`, body);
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
    outcome = await applyBotHeaderRules(rules, {
      readPlan: async () => zone.planLegacyId,
      listPhaseRules: async () => {
        ruleset = await readBotPhaseEntrypoint(run, token, zonePath);
        if (ruleset === null) {
          return null;
        }
        return ruleset.rules ?? [];
      },
      write: performWrite,
    });
  } catch (err) {
    if (err instanceof BotHeaderWriteError) {
      return botHeaderFailure(zoneName, err.message, [...err.completed]);
    }
    throw err;
  }

  if (outcome.kind === "refused") {
    return botHeaderFailure(zoneName, `refused before any write: ${outcome.reason}`);
  }

  // Prove the result: a writer outside this Worker's lease (a hand edit, an older Worker) could still have
  // added a copy of one of our rules. A duplicate is reported now, while the run that made it is known.
  let afterRules: ListedBotPhaseRule[] = [];
  try {
    const after = await readBotPhaseEntrypoint(run, token, zonePath);
    afterRules = after?.rules ?? [];
  } catch (err) {
    if (err instanceof BotHeaderWriteError) {
      return botHeaderFailure(zoneName, `the rules were written, but the check read after the write failed: ${err.message}`, outcome.rules);
    }
    throw err;
  }
  const duplicateAfter = botHeaderDuplicateRefusal(afterRules);
  if (duplicateAfter !== null) {
    return botHeaderFailure(
      zoneName,
      `after the write, ${duplicateAfter} Delete the extra copy in the zone's request-header Transform Rules, then re-run.`,
      outcome.rules,
    );
  }
  return {
    ok: true,
    op: "bot-header-rule-upsert",
    zone: zoneName,
    enabled: rules.mark.enabled,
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
  // The one failure log of this op (the edge-case fallback: a clear error plus a log line). Only locally
  // written text and the agent host: no token, and the agent's text is already capped in the detail.
  let statusText = "";
  if (agentStatus !== undefined) {
    statusText = ` (HTTP ${agentStatus})`;
  }
  console.warn(`bot-cache-control ${params.action} ${params.slug} via ${botCacheAgentHost(params.agentUrl)}: ${reason}${statusText}: ${detail}`);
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

/** The lowercase host of an agent URL the validator accepted (https://<host>, nothing else). */
function botCacheAgentHost(agentUrl: string): string {
  return new URL(agentUrl).host;
}

// The bearer grammar of SOFTWARE_INVENTORY_CREDENTIALS (actuate-software-inventory.ts): a value outside it
// counts as missing.
const BOT_CACHE_AGENT_BEARER_RE = /^[A-Za-z0-9._~+/=-]{16,512}$/;

/** The host of CELL_AGENT_URL, or null when it is unset or not a URL. */
function configuredCellAgentHost(env: Env): string | null {
  const configured = env.CELL_AGENT_URL;
  if (!configured || !URL.canParse(configured)) {
    return null;
  }
  return new URL(configured).host.toLowerCase();
}

/** The bearer `agents[host]` of SOFTWARE_INVENTORY_CREDENTIALS, or null (unset, not JSON, no entry, bad grammar). */
function inventoryAgentBearer(env: Env, host: string): string | null {
  const raw = env.SOFTWARE_INVENTORY_CREDENTIALS;
  if (typeof raw !== "string" || raw.trim() === "") {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const agents = (parsed as Record<string, unknown>).agents;
  if (typeof agents !== "object" || agents === null || Array.isArray(agents)) {
    return null;
  }
  const bearer = (agents as Record<string, unknown>)[host];
  if (typeof bearer !== "string" || !BOT_CACHE_AGENT_BEARER_RE.test(bearer)) {
    return null;
  }
  return bearer;
}

/**
 * The bearer for the job's agent host, or null when this Worker holds none for it. Only the agency's own
 * configured web agents qualify: CELL_AGENT_URL's host (with CELL_AGENT_TOKEN), or an `agents` entry of
 * SOFTWARE_INVENTORY_CREDENTIALS (each cell's web-agent bearer, agency-orchestrator#182). A bearer is only
 * ever paired with its own host.
 */
export function resolveBotCacheAgentBearer(agentUrl: string, env: Env): string | null {
  const host = botCacheAgentHost(agentUrl);
  if (configuredCellAgentHost(env) === host && env.CELL_AGENT_TOKEN) {
    return env.CELL_AGENT_TOKEN;
  }
  return inventoryAgentBearer(env, host);
}

/**
 * Relay one bot-cache action to the site's own web-node cell-agent, named by the signed job's `agentUrl`
 * (the cell registry's record for the site). The bearer goes only to that host; a redirect is refused, never
 * followed. The reply is read through a byte cap and a timeout.
 */
export async function actuateBotCacheControl(params: BotCacheControlParams, env: Env): Promise<BotCacheControlResult> {
  const agentHost = botCacheAgentHost(params.agentUrl);
  const agentBearer = resolveBotCacheAgentBearer(params.agentUrl, env);
  if (agentBearer === null) {
    return botCacheFailure(
      params,
      "not-configured",
      `this Worker holds no bearer for the agent host ${agentHost} (neither CELL_AGENT_URL + CELL_AGENT_TOKEN nor an ` +
        "agents entry of SOFTWARE_INVENTORY_CREDENTIALS); nothing was sent.",
    );
  }

  const requestBody: Record<string, unknown> = { slug: params.slug, action: params.action };
  if (params.ttlSeconds !== undefined) {
    requestBody.ttlSeconds = params.ttlSeconds;
  }

  const signal = AbortSignal.timeout(BOT_CACHE_AGENT_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch(`https://${agentHost}/nginx-bot-cache`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${agentBearer}`,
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
    return botCacheFailure(params, "agent-auth", `the cell-agent ${agentHost} rejected this Worker's bearer for that host (bearer auth failed).`, response.status);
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
