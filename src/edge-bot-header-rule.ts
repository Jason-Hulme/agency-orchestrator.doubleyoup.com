// The BOT PAGE CACHE marker (hub#284, agency-orchestrator#16) — the Worker's OWN builder for the
// `bot-header-rule-upsert` op.
//
// WHAT IT DOES. The cell's nginx keeps a node-local, long-TTL page cache that only a request carrying
// `x-dy-bot: 1` may READ (infra#109, nginx-edge-cache-maps.conf `$dy_bot_skip_read`). This module builds
// the two request-header Transform Rules that put that marker on a request, in the zone's
// `http_request_late_transform` phase:
//
//   1. STRIP  (always enabled)  remove every client-supplied `x-dy-bot` header on our hosts;
//   2. MARK   (the on/off)      set exactly `x-dy-bot: 1` for an eligible verified bot on our hosts.
//
// The STRIP rule runs FIRST. A client cannot send its own marker: whatever value or values it sends
// (`x-dy-bot: 1`, two copies, any case of the name) are removed before the MARK rule decides. The MARK
// rule uses the `set` operation, which also replaces any value, so the result is exactly one `1`.
//
// WHICH HOSTS. The same host clause as the edge page-cache rules (edge-cache-rule.ts "WHICH HOSTS"): the
// zone's `*-production.<zone>` routing hosts and the customer domains onboarded onto the zone as
// Cloudflare-for-SaaS custom hostnames, never the zone apex, the agency's other in-zone hosts or a
// branded media host. An unrelated application in the zone never sees either rule.
//
// WHICH BOTS (Jason: verified AI crawlers plus verified search engines, excluding Google and Bing).
//   - VERIFIED ONLY. The positive test is `cf.verified_bot_category in {...}`: Cloudflare sets the field
//     only after it verified the bot's origin (IP ranges / reverse DNS / Web Bot Auth). A spoofed or
//     unverified crawler user agent has an empty category, so it never gets the marker. There is no
//     user-agent-only fallback, and a refused expression is an error, never a weaker rule.
//   - CATEGORIES: "AI Crawler" (GPTBot, ClaudeBot, ...), "AI Search" (OAI-SearchBot, PerplexityBot, ...)
//     and "Search Engine Crawler". NOT "AI Assistant": those are user-triggered real-time fetches
//     (ChatGPT-User and friends), where a page up to a day old is the wrong answer.
//   - GOOGLE AND BING ARE EXCLUDED, even though their crawlers are verified Search Engine Crawlers.
//     Cloudflare's Rules language has no documented field naming the verified bot's operator below the
//     Enterprise Bot Management add-on, so the exclusion is a conservative user-agent family test on
//     `lower(http.user_agent)` (mixed case is covered). A family token anywhere in the user agent
//     excludes the request: `google` (Googlebot, GoogleOther, Google-InspectionTool, Storebot-Google,
//     AdsBot-Google, ...), `bing` (bingbot, BingPreview), and Microsoft's other crawler tokens `msnbot`,
//     `adidxbot` and `microsoftpreview`. The exclusion can only REMOVE a marker, so a wrong match costs a
//     cache hit, never a stale page for a human.
//
// ROLLBACK. `enabled: false` disables the MARK rule in place and keeps the STRIP rule enabled, so a
// spoofed marker still never reaches a site whose origin bot cache is on.
//
// ORDER. The apply writes STRIP before MARK, and repairs order drift by moving MARK to directly after
// STRIP (a PATCH carrying `position: { after: <strip id> }`). Every other rule of the phase keeps its
// place. If a run stops between the two writes, the worst order is MARK before STRIP, which removes the
// marker again: it fails closed (no bot gets the cache), never open.
//
// UNTESTED LIVE (see README "Bot page cache marker"): Cloudflare documents `cf.verified_bot_category` for
// WAF custom rules, rate limiting and late Transform Rules; acceptance of THIS exact expression in a
// request-header Transform Rule on a Pro zone is proven only by the live procedure in the README.
//
// PURE: no fetch. The actuator (actuate-bot-cache.ts) supplies the zone access.

import { edgeCacheZoneFromHostSuffix } from "./dispatch-params.js";
import { edgeCacheHostClause, jsonValuesEqual, trackingPhaseRuleBudget } from "./edge-cache-rule.js";

/** The request header the origin bot cache reads. Cloudflare compares header names in lower case. */
export const BOT_MARKER_HEADER = "x-dy-bot";

/** The only value the MARK rule ever sets. nginx reads the tier only for exactly this value. */
export const BOT_MARKER_VALUE = "1";

/** The phase of request-header Transform Rules (it runs after the URL rewrite phase). */
export const BOT_HEADER_PHASE = "http_request_late_transform";

export const BOT_HEADER_STRIP_RULE_DESCRIPTION = "doubleyoup: bot page cache (strip client x-dy-bot)";
export const BOT_HEADER_MARK_RULE_DESCRIPTION = "doubleyoup: bot page cache (mark verified bots)";

/** OUR two rules in write order. Anything else in the phase is somebody else's. */
export const BOT_HEADER_RULE_DESCRIPTIONS: readonly string[] = [BOT_HEADER_STRIP_RULE_DESCRIPTION, BOT_HEADER_MARK_RULE_DESCRIPTION];

/** The verified bot categories that get the marker (Cloudflare's category names, exact case). */
export const BOT_ELIGIBLE_VERIFIED_CATEGORIES: readonly string[] = ["AI Crawler", "AI Search", "Search Engine Crawler"];

/**
 * Lower-case user-agent tokens of the excluded operators (Google and Microsoft Bing). Matched with
 * `contains` on `lower(http.user_agent)`, so any case and any position matches.
 */
export const BOT_EXCLUDED_USER_AGENT_TOKENS: readonly string[] = ["google", "bing", "msnbot", "adidxbot", "microsoftpreview"];

/** One Transform Rule body as the ruleset API takes it. */
export interface BotHeaderRule {
  description: string;
  expression: string;
  action: "rewrite";
  action_parameters: Record<string, unknown>;
  enabled: boolean;
}

export interface BotHeaderRuleSet {
  strip: BotHeaderRule;
  mark: BotHeaderRule;
}

export interface BotHeaderRuleInput {
  /** "-production." + the zone name. */
  hostSuffix: string;
  /** false = rollback: the MARK rule is off, the STRIP rule stays on. */
  enabled: boolean;
}

export type BotHeaderRuleBuild = { ok: true; zone: string; rules: BotHeaderRuleSet } | { ok: false; reason: string };

/** The positive test: a Cloudflare-verified bot of an eligible category. */
export function botEligibleCategoryClause(): string {
  const quotedCategories = BOT_ELIGIBLE_VERIFIED_CATEGORIES.map((category) => `"${category}"`);
  return `cf.verified_bot_category in {${quotedCategories.join(" ")}}`;
}

/** The exclusion: no Google or Bing family token anywhere in the user agent, in any case. */
export function botExcludedOperatorClause(): string {
  const tests = BOT_EXCLUDED_USER_AGENT_TOKENS.map((token) => `lower(http.user_agent) contains "${token}"`);
  return `not (${tests.join(" or ")})`;
}

/** Build both rule bodies from the two narrow inputs, or refuse a bad suffix. */
export function buildBotHeaderRules(input: BotHeaderRuleInput): BotHeaderRuleBuild {
  // The suffix lands inside quoted Rules-language strings, so it must pass the strict grammar first.
  const zone = edgeCacheZoneFromHostSuffix(input.hostSuffix);
  if (zone === null) {
    return { ok: false, reason: `hostSuffix "${input.hostSuffix}" is not "-production." + a lowercase zone name` };
  }
  const hostClause = edgeCacheHostClause(input.hostSuffix, zone);

  const strip: BotHeaderRule = {
    description: BOT_HEADER_STRIP_RULE_DESCRIPTION,
    expression: hostClause,
    action: "rewrite",
    action_parameters: { headers: { [BOT_MARKER_HEADER]: { operation: "remove" } } },
    // Always on: the strip is the spoof protection, and a rollback keeps it.
    enabled: true,
  };
  const mark: BotHeaderRule = {
    description: BOT_HEADER_MARK_RULE_DESCRIPTION,
    expression: `${hostClause} and ${botEligibleCategoryClause()} and ${botExcludedOperatorClause()}`,
    action: "rewrite",
    action_parameters: { headers: { [BOT_MARKER_HEADER]: { operation: "set", value: BOT_MARKER_VALUE } } },
    enabled: input.enabled,
  };
  return { ok: true, zone, rules: { strip, mark } };
}

/** The parts of a listed Cloudflare rule this module reads. */
export interface ListedBotPhaseRule {
  id?: string;
  description?: string;
  expression?: string;
  action?: string;
  action_parameters?: unknown;
  enabled?: boolean;
}

/** True when the live rule differs from ours in action, expression, action_parameters or enabled. */
export function botHeaderRuleDrifted(existing: ListedBotPhaseRule, desired: BotHeaderRule): boolean {
  if (existing.action !== desired.action) {
    return true;
  }
  if (existing.expression !== desired.expression) {
    return true;
  }
  if (existing.enabled !== desired.enabled) {
    return true;
  }
  return !jsonValuesEqual(existing.action_parameters, desired.action_parameters);
}

/**
 * The refusal when two rules of the phase carry one of our descriptions (patching one would leave the
 * other in force), or null.
 */
export function botHeaderDuplicateRefusal(listedRules: readonly ListedBotPhaseRule[]): string | null {
  for (const description of BOT_HEADER_RULE_DESCRIPTIONS) {
    const matchCount = listedRules.filter((rule) => rule.description === description).length;
    if (matchCount > 1) {
      return `${matchCount} rules in ${BOT_HEADER_PHASE} already carry the description "${description}" — ambiguous, refusing to change any of them.`;
    }
  }
  return null;
}

/**
 * The plan-budget refusal, or null when our rules fit. Counted after the write: every enabled foreign
 * rule plus each of our rules that will be enabled. A write that does not raise the count of enabled
 * rules (a re-run, or a rollback) is never refused, so a zone already over its budget can still roll back.
 */
export function botHeaderBudgetRefusal(input: {
  plan: string | null;
  listedRules: readonly ListedBotPhaseRule[];
  desired: BotHeaderRuleSet;
}): string | null {
  let enabledNow = 0;
  let enabledForeign = 0;
  for (const rule of input.listedRules) {
    if (rule.enabled === false) {
      continue;
    }
    enabledNow += 1;
    const isOurs = rule.description !== undefined && BOT_HEADER_RULE_DESCRIPTIONS.includes(rule.description);
    if (!isOurs) {
      enabledForeign += 1;
    }
  }
  let enabledOurs = 0;
  for (const rule of [input.desired.strip, input.desired.mark]) {
    if (rule.enabled) {
      enabledOurs += 1;
    }
  }
  const needed = enabledForeign + enabledOurs;
  if (needed <= enabledNow) {
    return null;
  }
  const budget = trackingPhaseRuleBudget(input.plan);
  if (needed <= budget) {
    return null;
  }
  return (
    `phase ${BOT_HEADER_PHASE} on plan ${input.plan ?? "unknown"} allows ${budget} enabled rules, ` +
    `but ours would make ${needed} (${enabledForeign} other enabled rules + ${enabledOurs} of ours). ` +
    "Disable or remove a request-header Transform Rule of the zone, or upgrade the plan, then re-run."
  );
}

/** What one apply did to one of our rules. */
export interface BotHeaderRuleOutcome {
  role: "strip" | "mark";
  description: string;
  ruleId: string;
  action: "created" | "updated" | "moved" | "unchanged" | "absent";
  enabled: boolean;
}

/** One write of the apply, as the zone access performs it. */
export type BotHeaderWrite =
  | { kind: "create-entrypoint"; rule: BotHeaderRule }
  | { kind: "append"; rule: BotHeaderRule }
  | { kind: "patch"; ruleId: string; rule: BotHeaderRule; afterRuleId: string | null };

/** The zone access the apply needs. The actuator gives the agency zone's ruleset API; tests give fakes. */
export interface BotHeaderZoneAccess {
  /** The zone's plan.legacy_id, or null when Cloudflare did not say. */
  readPlan(): Promise<string | null>;
  /** Every rule of the phase entrypoint, in order; null when the phase has no entrypoint yet. */
  listPhaseRules(): Promise<ListedBotPhaseRule[] | null>;
  /** Perform one write; returns the phase's rules in order after it. */
  write(write: BotHeaderWrite): Promise<ListedBotPhaseRule[]>;
}

export type BotHeaderApplyOutcome =
  | { kind: "applied"; plan: string | null; rules: BotHeaderRuleOutcome[] }
  | { kind: "refused"; reason: string };

/**
 * Thrown by a BotHeaderZoneAccess write or read; the apply adds what it already wrote and rethrows.
 * `unknown` marks a write with no definite answer: Cloudflare may have applied it, or may still apply it.
 */
export class BotHeaderWriteError extends Error {
  constructor(
    message: string,
    readonly completed: readonly BotHeaderRuleOutcome[] = [],
    readonly unknown: boolean = false,
  ) {
    super(message);
  }
}

/** The run's text for a rule whose write failed: "not written", or "may or may not be written" when UNKNOWN. */
function failedWriteText(err: BotHeaderWriteError): string {
  if (err.unknown) {
    return "may or may not have been written";
  }
  return "was not written";
}

function findByDescription(rules: readonly ListedBotPhaseRule[], description: string): ListedBotPhaseRule | undefined {
  return rules.find((rule) => rule.description === description);
}

function indexOfDescription(rules: readonly ListedBotPhaseRule[], description: string): number {
  return rules.findIndex((rule) => rule.description === description);
}

/**
 * Apply both rules to one zone: refuse duplicates and a full plan BEFORE any write, then write STRIP,
 * then MARK, each found by its stable description (absent => append, drifted => PATCH in place, equal =>
 * nothing), and move MARK to directly after STRIP when it sits before it. A rollback never creates a
 * MARK rule just to switch it off.
 */
export async function applyBotHeaderRules(rules: BotHeaderRuleSet, access: BotHeaderZoneAccess): Promise<BotHeaderApplyOutcome> {
  let listed = await access.listPhaseRules();
  const listedRules = listed ?? [];
  const duplicateRefusal = botHeaderDuplicateRefusal(listedRules);
  if (duplicateRefusal !== null) {
    return { kind: "refused", reason: duplicateRefusal };
  }
  const plan = await access.readPlan();
  const budgetRefusal = botHeaderBudgetRefusal({ plan, listedRules, desired: rules });
  if (budgetRefusal !== null) {
    return { kind: "refused", reason: budgetRefusal };
  }

  const outcomes: BotHeaderRuleOutcome[] = [];

  // ── STRIP ──
  let stripId = "";
  const existingStrip = findByDescription(listedRules, rules.strip.description);
  let stripAction: BotHeaderRuleOutcome["action"] = "unchanged";
  try {
    if (listed === null) {
      listed = await access.write({ kind: "create-entrypoint", rule: rules.strip });
      stripAction = "created";
    } else if (existingStrip === undefined) {
      listed = await access.write({ kind: "append", rule: rules.strip });
      stripAction = "created";
    } else if (botHeaderRuleDrifted(existingStrip, rules.strip)) {
      if (!existingStrip.id) {
        throw new BotHeaderWriteError(`Cloudflare returned our rule "${rules.strip.description}" without an id — cannot update it.`);
      }
      listed = await access.write({ kind: "patch", ruleId: existingStrip.id, rule: rules.strip, afterRuleId: null });
      stripAction = "updated";
    }
  } catch (err) {
    if (err instanceof BotHeaderWriteError) {
      throw new BotHeaderWriteError(`the STRIP rule ${failedWriteText(err)}: ${err.message}`, outcomes, err.unknown);
    }
    throw err;
  }
  stripId = findByDescription(listed, rules.strip.description)?.id ?? "";
  outcomes.push({ role: "strip", description: rules.strip.description, ruleId: stripId, action: stripAction, enabled: true });

  // ── MARK ──
  const existingMark = findByDescription(listed, rules.mark.description);
  let markAction: BotHeaderRuleOutcome["action"] = "unchanged";
  let markId = existingMark?.id ?? "";
  try {
    if (existingMark === undefined) {
      if (!rules.mark.enabled) {
        // Rollback on a zone that never had the MARK rule: nothing to switch off.
        outcomes.push({ role: "mark", description: rules.mark.description, ruleId: "", action: "absent", enabled: false });
        return { kind: "applied", plan, rules: outcomes };
      }
      // An append lands at the end of the phase, which is after STRIP.
      listed = await access.write({ kind: "append", rule: rules.mark });
      markAction = "created";
      markId = findByDescription(listed, rules.mark.description)?.id ?? "";
    } else {
      const drifted = botHeaderRuleDrifted(existingMark, rules.mark);
      const outOfOrder = indexOfDescription(listed, rules.mark.description) < indexOfDescription(listed, rules.strip.description);
      if (drifted || outOfOrder) {
        if (!existingMark.id) {
          throw new BotHeaderWriteError(`Cloudflare returned our rule "${rules.mark.description}" without an id — cannot update it.`);
        }
        if (outOfOrder && !stripId) {
          throw new BotHeaderWriteError("Cloudflare returned the STRIP rule without an id — cannot move the MARK rule after it.");
        }
        let afterRuleId: string | null = null;
        if (outOfOrder) {
          afterRuleId = stripId;
        }
        listed = await access.write({ kind: "patch", ruleId: existingMark.id, rule: rules.mark, afterRuleId });
        markAction = "moved";
        if (drifted) {
          markAction = "updated";
        }
      }
    }
  } catch (err) {
    if (err instanceof BotHeaderWriteError) {
      throw new BotHeaderWriteError(
        `the STRIP rule is in place (${stripAction}), but the MARK rule ${failedWriteText(err)}: ${err.message}`,
        outcomes,
        err.unknown,
      );
    }
    throw err;
  }
  outcomes.push({ role: "mark", description: rules.mark.description, ruleId: markId, action: markAction, enabled: rules.mark.enabled });
  return { kind: "applied", plan, rules: outcomes };
}
