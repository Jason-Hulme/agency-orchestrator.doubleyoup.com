// The Worker's OWN builder for the `waf-edge-sync` op (hub#44 phase 2, specs/edge-security-via-worker.md):
// the xmlrpc baseline rule, the ban CLAUSES, and the sticky first-fit PACKING of those clauses into
// "chunk" rules. PURE: no fetch, no Node APIs. The actuator (actuate.ts::actuateWafEdgeSync) reads the
// zone, calls this module to plan, and does the writes.
//
// WHAT THE OP OWNS in a zone's firewall-custom phase, matched by EXACT description:
//   - the six baseline rules: the five of waf-rule-upsert (edge-waf-rule.ts, same descriptions, so a
//     baseline that op wrote is patched in place) plus `doubleyoup-xmlrpc`;
//   - the probe-path rule `doubleyoup-probe-paths` (hub#835), created only when `baseline.probePaths`
//     is on, and then kept like a baseline rule (switched off in place, never deleted);
//   - the chunk rules `doubleyoup-edge-block:<n>` (action block) and `doubleyoup-edge-challenge:<n>`
//     (action managed_challenge), n = 1, 2, 3, ...
// LEGACY rules (`doubleyoup-ban:*`, `doubleyoup-geo:*`, written by the platform's own token before this
// op) are deleted only on request (`retireLegacy`). Every other rule is FOREIGN: reported, never touched.
//
// WHY CHUNKS. A Pro zone allows 20 custom rules. One rule per ban would run out after a handful of
// bans, so bans are CLAUSES OR-ed together inside a few rules of up to 4,000 characters each.
//
// CLAUSE TEXT IS CANONICAL (sorted, de-duplicated, fixed spacing), so one ban always renders exactly
// one text, and a later run finds the clause again by that text:
//   site ip   (ip.src in {1.2.3.4 10.0.0.0/8} and lower(http.host) in {"a.example.com" "b.example.com"})
//   site ua   (http.user_agent contains "BadBot/1.0" and lower(http.host) in {"a.example.com"})
//   site query (url_decode(http.request.uri.query) contains "add-to-cart=" and lower(http.host) in {"a.example.com"})
//   ua+query  (http.user_agent contains "BadBot/1.0" and url_decode(http.request.uri.query) contains "add-to-cart=" and lower(http.host) in {"a.example.com"})
//   ip+query  (ip.src in {1.2.3.4} and url_decode(http.request.uri.query) contains "add-to-cart=" and lower(http.host) in {"a.example.com"})
//   countries any ip, ua or query clause above may end with ` and not ip.src.country in {"AU" "NZ"}`
//             inside its parentheses, so the ban spares visitors from those countries (hub#737)
//   site all  (lower(http.host) in {"a.example.com"} and not http.request.uri.path.extension in {"css" ...})
//   site country deny (ip.geoip.country in {"BR" "IN"} and lower(http.host) in {"a.example.com"})
//             block list only, sites only (hub planning/57 §11.2)
//   global    the host test becomes `not http.host in {<excludedHosts>}` (hosts: [] in the job)
// A QUERY IN AN ENTRY WITH IPS OR USER-AGENTS IS AND-ED (hub#737): one clause per (IP set or User-Agent,
// query) pair, so a shop's own visitors who send `add-to-cart=` with a normal browser are not caught by a
// ban on one bot's User-Agent. Without IPs and User-Agents, each query is its own clause.
// A QUERY IS TESTED DECODED (doubleyoup#759). Cloudflare does not decode `http.request.uri.query`, so a
// raw test let `add%2Dto-cart=` reach PHP as `add-to-cart=` and skip the ban. `url_decode()` decodes
// once, as PHP does. The argument map (`http.request.uri.args`) is not used: it is not decoded either,
// and a ban value is a free substring that may span `&` and `=`, not one argument name.
// Chunks written with the old raw text no longer match the clause grammar, so the next run rewrites
// each one in one patch to the decoded text (chunkClausesForPlanning).
// SITE HOST TESTS IGNORE CASE (Amendment A10). Cloudflare does not lowercase `http.host` (its docs
// match "WWW.cloudflare.com" with `lower(http.host) == "www.cloudflare.com"`), and hosts in the job
// are lowercase, so `lower()` keeps a mixed-case Host header from slipping past a site ban. The
// global test needs no `lower()`: a mixed-case Host is simply not an excluded host, so it is covered.
// AN `all` CLAUSE LEAVES STATIC FILES ALONE (Amendment A9). An image, a stylesheet or a font cannot
// pass a challenge, so "challenge everything" on a host broke a live site's logo and images when its
// pages loaded them from that host. `http.request.uri.path.extension` is the extension after the
// last dot, LOWERCASED by Cloudflare (`/LOGO.PNG` gives "png"), so no upper-case forms are needed.
// The list is exactly the cell nginx's static set (A10): anything else goes to PHP, and a flood of it
// must still meet the challenge. The exemption is on `all` clauses only: an ip or ua ban still covers
// static files.
// AN `all` CLAUSE ALSO EXEMPTS THE PLATFORM'S CHECK IPS (hub#709), when the job names them: the
// clause ends with ` and not ip.src in {<ips>}`, so a site-move edge check from the platform's NAT
// egress reaches the origin. Without `platformCheckIps` the clause text is the same as before.
// A chunk's expression is its clauses, sorted, joined with " or ". `not` binds tighter than `and` and
// `or`, and every clause with an `and` is in parentheses, so a chunk needs no further parentheses.
//
// STICKY FIRST-FIT. A clause already in a chunk STAYS in that chunk while it is still wanted. A new
// clause goes to the lowest-numbered chunk with room, else to a new chunk (the smallest unused
// number). So an unchanged ban never moves, and a run that adds one ban patches one rule.
//
// ADDITIONS BEFORE REMOVALS. The room check counts the clauses a chunk is about to LOSE, so every new
// clause can be written while every old clause is still in place. A chunk that both gains and loses
// clauses therefore gets two writes (gain, then lose). The actuator writes: creates, then gain
// patches, then lose patches, then deletes. A changed ban (a site that gained a domain) is in force
// on its old hosts until its new clause has landed — there is never a gap.
//
// THE AGENCY IP LIST (agency-orchestrator#206). When the agency's account holds the IP list
// `doubleyoup_wpadmin_allow_ips`, every rule this module builds (the chunks, the list rules, the ASN
// challenge, xmlrpc and the probe paths) ends with ` and not (ip.src in $doubleyoup_wpadmin_allow_ips)`
// (WPADMIN_ALLOW_IP_LIST_EXEMPTION), so the agency's own office or VPN IPs pass them. A chunk carries it
// ONCE, after the bot guard, never once per clause; the chunk budget counts it, and the chunk parser
// reads a chunk with or without it, so a list that appears or goes rewrites the chunks in place. With
// no list every expression is byte-identical to the text before #206.

import { PROBE_PATH_PATTERNS, type ProbePathPatterns } from "./edge-probe-paths-patterns.js";
import {
  CELL_EGRESS_EXEMPTION,
  CELL_EGRESS_LIST_NAME,
  WAF_EXPRESSION_MAX_LENGTH,
  WAF_RULE_DESCRIPTIONS,
  type WafRule,
} from "./edge-waf-rule.js";
import { WPADMIN_ALLOW_IP_LIST_EXEMPTION } from "./edge-wpadmin-access.js";
import { formatIpNetwork, networkContains, parseIpNetwork, type IpNetwork } from "./ip-lock.js";

/** The stable identity of the sixth baseline rule: block /xmlrpc.php zone-wide (spec decision D1). */
export const WAF_XMLRPC_DESCRIPTION = "doubleyoup-xmlrpc";

/** The stable identity of the probe-path rule (hub#835 Part B): an edge 404 for Tier 1 scanner paths. */
export const WAF_PROBE_PATHS_DESCRIPTION = "doubleyoup-probe-paths";

/**
 * Every baseline description. The op never deletes a rule carrying one of them (Amendment A2). The
 * probe-path rule is here too, so a switched-off copy stays ours and is never reported as foreign.
 */
export const WAF_SYNC_BASELINE_DESCRIPTIONS: readonly string[] = [
  ...WAF_RULE_DESCRIPTIONS,
  WAF_XMLRPC_DESCRIPTION,
  WAF_PROBE_PATHS_DESCRIPTION,
  // agency-orchestrator#132: the two list rules. Listed here so they classify as ours (never foreign)
  // and, like every baseline rule, are never deleted by the op.
  "doubleyoup-edge-list-block",
  "doubleyoup-edge-list-challenge",
  // doubleyoup#903: the ASN challenge rule. Ours, so never foreign; unlike the others, the op deletes
  // it when the job carries an empty asnChallenge.
  "doubleyoup-edge-asn-challenge",
  // doubleyoup#926: the agent lock. Like the probe-path rule, created only when the job switches it on,
  // and switched off in place (never deleted) when the switch goes.
  "doubleyoup-agent-lock",
];

// ── the agent lock (doubleyoup#926) ───────────────────────────────────────────────────
// The cell-agent hosts run commands on the cell behind a bearer token. This rule closes them at the
// edge to everyone but two callers: the platform's egress IPs (`platformCheckIps`, where the platform
// orchestrator calls from) and this agency's own Worker (`cf.worker.upstream_zone`, the zone of the
// Worker that sent a subrequest; empty for a request that no Worker sent).
//
// NO OTHER EXEMPTION. The agency IP list and the cell egress list are NOT appended: an office IP or a
// cell's own outbound address has no business on the agent API. Never `cf.worker.upstream_zone ne ""`:
// anyone can deploy a Worker, so "any Worker" is the open internet.
//
// `lower(http.host)`: Cloudflare does not lowercase http.host, so a mixed-case Host header would
// otherwise miss the host set and pass the lock. The validator keeps the hosts themselves lowercase.

export const WAF_AGENT_LOCK_DESCRIPTION = "doubleyoup-agent-lock";

/** The agent lock expression. Hosts and IPs come in validated, ascending order, so the text is canonical. */
export function agentLockExpression(hosts: readonly string[], platformIps: readonly string[], workerZone: string): string {
  const hostSet = quotedHostSet(sortedUnique(hosts));
  const ipSet = `{${sortedUnique(platformIps).join(" ")}}`;
  return `lower(http.host) in ${hostSet} and not ip.src in ${ipSet} and not cf.worker.upstream_zone eq "${workerZone}"`;
}

export type AgentLockRuleVerdict = { ok: true; rule: WafRule } | { ok: false; reason: string };

/** The enabled agent lock rule, refused when it would not fit Cloudflare's expression limit. */
export function buildAgentLockRule(hosts: readonly string[], platformIps: readonly string[], workerZone: string): AgentLockRuleVerdict {
  const expression = agentLockExpression(hosts, platformIps, workerZone);
  if (expression.length > WAF_EXPRESSION_MAX_LENGTH) {
    return {
      ok: false,
      reason:
        `rule "${WAF_AGENT_LOCK_DESCRIPTION}" would be ${expression.length} characters, over Cloudflare's ` +
        `${WAF_EXPRESSION_MAX_LENGTH}-character expression limit — shorten baseline.agentLockHosts`,
    };
  }
  return { ok: true, rule: { description: WAF_AGENT_LOCK_DESCRIPTION, expression, action: "block", enabled: true } };
}

// What a Worker zone name may hold before it goes inside the rule's quotes. A URL hostname is already
// lowercase; this also keeps a quote or a backslash out of the expression.
const WORKER_ZONE_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;

/**
 * The value `cf.worker.upstream_zone` holds for a subrequest of this Worker, from the origin the
 * platform reached it on, or null when it cannot be told:
 *   - `<name>.<subdomain>.workers.dev` => `<subdomain>.workers.dev` (its last three labels);
 *   - the job's zone, or a host inside it (a custom domain or a route) => the zone;
 *   - anything else (a custom domain on another zone of the account, no origin) => null.
 * With null the caller writes no lock: a wrong value would lock this Worker out of its own agents.
 */
export function workerZoneFromOrigin(workerOrigin: string | undefined, zone: string): string | null {
  if (workerOrigin === undefined) {
    return null;
  }
  let host: string;
  try {
    host = new URL(workerOrigin).hostname;
  } catch {
    return null;
  }
  if (!WORKER_ZONE_RE.test(host)) {
    return null;
  }
  if (host.endsWith(".workers.dev")) {
    const labels = host.split(".");
    return labels.slice(-3).join(".");
  }
  if (host === zone || host.endsWith(`.${zone}`)) {
    return zone;
  }
  return null;
}

// ── the ASN challenge rule (doubleyoup#903, mode 3) ───────────────────────────────────
// The human-approved ASNs are challenged by ONE managed_challenge rule, bot-guarded like every ban.
// It sits where the list rules sit (D10): after the own-infra skip rule, before the chunks.

export const EDGE_ASN_CHALLENGE_RULE_DESCRIPTION = "doubleyoup-edge-asn-challenge";

/**
 * The ASN challenge rule for a validated, non-empty, ascending ASN set. `cellEgressList`
 * (agency-orchestrator#220) spares the cell egress list: a challenged ASN can be the cloud network the
 * agency's cell egresses from. `ipListReferenced` (agency-orchestrator#206) spares the agency's own IP
 * list. Both exemptions go after the bot guard, which is a chain of `and` terms; the agency list comes
 * first, the same order as in the wp-admin geo rule. `ownSources` (doubleyoup#909) adds the inline
 * own-sources exemption last.
 */
export function buildEdgeAsnChallengeRule(
  asns: readonly number[],
  cellEgressList = false,
  ipListReferenced = false,
  ownSources: readonly string[] = [],
): WafRule {
  const guarded = withBotGuard(`ip.src.asnum in {${asns.join(" ")}}`);
  return {
    description: EDGE_ASN_CHALLENGE_RULE_DESCRIPTION,
    expression: withEdgeSegmentExemptions(guarded, ipListReferenced, cellEgressList, ownSources),
    action: "managed_challenge",
    enabled: true,
  };
}

/**
 * The exemptions of the list and ASN segment, always in this order after the bot guard: the agency IP
 * list, the cell egress list, the own sources (doubleyoup#909). With none of them the text is unchanged.
 */
function withEdgeSegmentExemptions(
  guardedExpression: string,
  ipListReferenced: boolean,
  cellEgressList: boolean,
  ownSources: readonly string[],
): string {
  let expression = withIpListExemption(guardedExpression, ipListReferenced);
  if (cellEgressList) {
    expression += CELL_EGRESS_EXEMPTION;
  }
  expression += ownSourcesExemption(ownSources);
  return expression;
}

// ── app-owned IP lists (agency-orchestrator#132) ──────────────────────────────────────
// The app owns two account-level IP lists: one blocked, one challenged. Each has exactly one rule in
// the zone custom ruleset, `ip.src in $<list>`. A list name takes only lowercase letters, digits and
// `_` (Cloudflare's list-name alphabet). Lists are found by name, and are ours only when their
// description also carries EDGE_LIST_DESCRIPTION_MARKER, so a hand list is never written.

export type EdgeListKind = "block" | "challenge";

export const EDGE_LIST_KINDS: readonly EdgeListKind[] = ["block", "challenge"];

export const EDGE_BLOCK_LIST_NAME = "doubleyoup_ban_block";
export const EDGE_CHALLENGE_LIST_NAME = "doubleyoup_ban_challenge";

export const EDGE_BLOCK_LIST_RULE_DESCRIPTION = "doubleyoup-edge-list-block";
export const EDGE_CHALLENGE_LIST_RULE_DESCRIPTION = "doubleyoup-edge-list-challenge";

/** The start of an app list's description. The zone tag follows it (D7: the pair is bound to one zone). */
export const EDGE_LIST_DESCRIPTION_MARKER = "doubleyoup app ban list; zone=";

export function edgeListName(kind: EdgeListKind): string {
  if (kind === "block") {
    return EDGE_BLOCK_LIST_NAME;
  }
  return EDGE_CHALLENGE_LIST_NAME;
}

export function edgeListRuleDescription(kind: EdgeListKind): string {
  if (kind === "block") {
    return EDGE_BLOCK_LIST_RULE_DESCRIPTION;
  }
  return EDGE_CHALLENGE_LIST_RULE_DESCRIPTION;
}

/** The description written on an app list at its creation: the marker and the zone tag it is bound to. */
export function edgeListDescription(zoneTag: string): string {
  return `${EDGE_LIST_DESCRIPTION_MARKER}${zoneTag}`;
}

/**
 * The zone tag an app list is bound to, read from its description, or null when the description is
 * not ours (the list was made by hand, so the op must never write to it).
 */
export function edgeListBoundZone(description: string | undefined): string | null {
  if (description === undefined || !description.startsWith(EDGE_LIST_DESCRIPTION_MARKER)) {
    return null;
  }
  const zoneTag = description.slice(EDGE_LIST_DESCRIPTION_MARKER.length);
  if (zoneTag.length === 0) {
    return null;
  }
  return zoneTag;
}

/**
 * The rule of one app list: always enabled, like the chunk rules, and bot-guarded like every ban.
 * `cellEgressList` and `ownSources` (doubleyoup#909) spare the platform's own sources, as on the ASN rule.
 */
export function buildEdgeListRule(
  kind: EdgeListKind,
  ipListReferenced = false,
  cellEgressList = false,
  ownSources: readonly string[] = [],
): WafRule {
  const guarded = withBotGuard(`ip.src in $${edgeListName(kind)}`);
  return {
    description: edgeListRuleDescription(kind),
    expression: withEdgeSegmentExemptions(guarded, ipListReferenced, cellEgressList, ownSources),
    action: edgeChunkAction(kind),
    enabled: true,
  };
}

// ── the bot guard (Decision (genius) D4) ──────────────────────────────────────────────
// Every ban expression (list rules, block chunks, challenge chunks) exempts Cloudflare's verified
// bots, so a ban can never block a search engine crawler. withBotGuard is the ONE place that renders
// it; the result reports `botGuard: true`, and the app continues a human ban only when it sees that.

const BOT_GUARD_PREFIX = "(";
const BOT_GUARD_SUFFIX = ") and not cf.client.bot";

/** `(<expression>) and not cf.client.bot`. */
export function withBotGuard(expression: string): string {
  return `${BOT_GUARD_PREFIX}${expression}${BOT_GUARD_SUFFIX}`;
}

/** The characters withBotGuard adds to an expression. */
export const BOT_GUARD_LENGTH = BOT_GUARD_PREFIX.length + BOT_GUARD_SUFFIX.length;

/**
 * `<expression> and not (ip.src in $doubleyoup_wpadmin_allow_ips)` when the agency's IP list exists
 * (agency-orchestrator#206), else the expression unchanged (Cloudflare refuses a rule that names a list
 * that does not exist). Every expression here ends in a bot guard, a `{...}` set or a `(...)` group, or
 * is a chain of `and`, so the appended `and` applies to the whole expression.
 */
export function withIpListExemption(expression: string, ipListReferenced: boolean): string {
  if (!ipListReferenced) {
    return expression;
  }
  return `${expression}${WPADMIN_ALLOW_IP_LIST_EXEMPTION}`;
}

/**
 * The inner expression of a bot-guarded expression, or the expression itself when it is not wrapped
 * (a chunk written before the guard existed, or edited by hand). Unwrapped only when the opening
 * parenthesis closes exactly before the suffix, so `(a) or (b) and not cf.client.bot` is not cut.
 * A chunk may also end with the agency IP-list exemption after the guard (agency-orchestrator#206):
 * it is read past, so a chunk written with or without it gives the same clauses, and a change of the
 * list's state rewrites the chunk instead of treating it as hand-edited.
 */
export function withoutBotGuard(expression: string): string {
  let guardedExpression = expression;
  if (guardedExpression.endsWith(WPADMIN_ALLOW_IP_LIST_EXEMPTION)) {
    guardedExpression = guardedExpression.slice(0, guardedExpression.length - WPADMIN_ALLOW_IP_LIST_EXEMPTION.length);
  }
  if (!guardedExpression.startsWith(BOT_GUARD_PREFIX) || !guardedExpression.endsWith(BOT_GUARD_SUFFIX)) {
    return expression;
  }
  const innerEnd = guardedExpression.length - BOT_GUARD_SUFFIX.length;
  const closingIndex = indexOfMatchingParenthesis(guardedExpression, 0);
  if (closingIndex !== innerEnd) {
    return expression;
  }
  return guardedExpression.slice(BOT_GUARD_PREFIX.length, innerEnd);
}

/** The index of the `)` that closes the `(` at `openIndex`, outside quoted strings, or -1. */
function indexOfMatchingParenthesis(expression: string, openIndex: number): number {
  let depth = 0;
  let inQuotedString = false;
  let index = openIndex;
  while (index < expression.length) {
    const character = expression[index];
    if (inQuotedString) {
      if (character === "\\") {
        index += 2;
        continue;
      }
      if (character === '"') {
        inQuotedString = false;
      }
      index += 1;
      continue;
    }
    if (character === '"') {
      inQuotedString = true;
    } else if (character === "(") {
      depth += 1;
    } else if (character === ")") {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
    index += 1;
  }
  return -1;
}

/** Chunk rule descriptions are this prefix + the chunk number. */
export const EDGE_BLOCK_CHUNK_PREFIX = "doubleyoup-edge-block:";
export const EDGE_CHALLENGE_CHUNK_PREFIX = "doubleyoup-edge-challenge:";

/** Rules the platform wrote with its own token before this op. Deleted only when retireLegacy is true. */
export const LEGACY_WAF_RULE_PREFIXES: readonly string[] = ["doubleyoup-ban:", "doubleyoup-geo:"];

/**
 * The most characters one chunk expression may hold. Cloudflare's limit is 4,096
 * (WAF_EXPRESSION_MAX_LENGTH); the 96 spare characters are a margin, not a budget anything uses.
 */
export const EDGE_CHUNK_MAX_LENGTH = 4000;

/**
 * The most characters the joined clauses of one chunk may hold: EDGE_CHUNK_MAX_LENGTH less the bot
 * guard that wraps them (D4), so a wrapped chunk still fits in EDGE_CHUNK_MAX_LENGTH.
 */
export const EDGE_CHUNK_CLAUSE_BUDGET = EDGE_CHUNK_MAX_LENGTH - BOT_GUARD_LENGTH;

/**
 * The clause budget of a chunk for the agency IP list's state (agency-orchestrator#206): with the list,
 * the exemption after the bot guard takes its characters too, so a full chunk still fits in
 * EDGE_CHUNK_MAX_LENGTH. Without it, EDGE_CHUNK_CLAUSE_BUDGET exactly, so the packing is as before.
 *
 * A chunk packed full while the list was missing keeps its clauses when the list appears (packing is
 * sticky), so it can end up to the exemption's length over EDGE_CHUNK_MAX_LENGTH. That is still under
 * Cloudflare's limit: the 96-character margin holds the 50-character exemption.
 */
export function edgeChunkClauseBudget(ipListReferenced: boolean): number {
  if (!ipListReferenced) {
    return EDGE_CHUNK_CLAUSE_BUDGET;
  }
  return EDGE_CHUNK_CLAUSE_BUDGET - WPADMIN_ALLOW_IP_LIST_EXEMPTION.length;
}

/** Joins two clauses inside a chunk expression. */
const CLAUSE_SEPARATOR = " or ";

export type EdgeChunkKind = "block" | "challenge";

/** The Cloudflare action of each chunk kind. */
export function edgeChunkAction(kind: EdgeChunkKind): "block" | "managed_challenge" {
  if (kind === "block") {
    return "block";
  }
  return "managed_challenge";
}

/** `doubleyoup-edge-block:3`, `doubleyoup-edge-challenge:1`. */
export function edgeChunkDescription(kind: EdgeChunkKind, chunkNumber: number): string {
  if (kind === "block") {
    return `${EDGE_BLOCK_CHUNK_PREFIX}${chunkNumber}`;
  }
  return `${EDGE_CHALLENGE_CHUNK_PREFIX}${chunkNumber}`;
}

// A chunk number: a positive integer without a leading zero, at most six digits. Anything else after
// the prefix (`doubleyoup-edge-block:01`, `...:x`) is not one of ours, so it is FOREIGN and untouched.
const CHUNK_NUMBER_RE = /^[1-9][0-9]{0,5}$/;

/** Which part of the zone's custom rules a rule belongs to, by its description. */
export type WafRuleOwnership =
  | { owner: "baseline" }
  | { owner: "chunk"; kind: EdgeChunkKind; chunkNumber: number }
  | { owner: "legacy" }
  | { owner: "foreign" };

/** Sort one rule by its description. Exact matches only: a near-miss is foreign, never ours. */
export function classifyWafRuleDescription(description: string | undefined): WafRuleOwnership {
  if (description === undefined) {
    return { owner: "foreign" };
  }
  if (WAF_SYNC_BASELINE_DESCRIPTIONS.includes(description)) {
    return { owner: "baseline" };
  }
  const chunkPrefixes: Array<{ kind: EdgeChunkKind; prefix: string }> = [
    { kind: "block", prefix: EDGE_BLOCK_CHUNK_PREFIX },
    { kind: "challenge", prefix: EDGE_CHALLENGE_CHUNK_PREFIX },
  ];
  for (const { kind, prefix } of chunkPrefixes) {
    if (!description.startsWith(prefix)) {
      continue;
    }
    const numberText = description.slice(prefix.length);
    if (CHUNK_NUMBER_RE.test(numberText)) {
      return { owner: "chunk", kind, chunkNumber: Number(numberText) };
    }
  }
  for (const prefix of LEGACY_WAF_RULE_PREFIXES) {
    if (description.startsWith(prefix)) {
      return { owner: "legacy" };
    }
  }
  return { owner: "foreign" };
}

/**
 * The xmlrpc expression: the path itself. A cell's nginx runs PHP only for a path that ENDS in `.php`
 * (`location ~ \.php$`), so `/xmlrpc.php/anything` never reaches xmlrpc.php and needs no clause.
 * Blocking it breaks Jetpack and the WordPress mobile apps (spec decision D1).
 */
export function wafXmlrpcExpression(allowHosts: readonly string[] = []): string {
  const pathTest = 'http.request.uri.path eq "/xmlrpc.php"';
  // No exception: the exact text from before hub planning/57, so an old job changes no byte.
  if (allowHosts.length === 0) {
    return pathTest;
  }
  // hub planning/57 §9.2: a site that needs XML-RPC (Jetpack, the mobile apps) is spared by host. The
  // Worker builds the clause; the hosts passed the hostname grammar, so none can leave its quotes.
  // `lower()` because http.host keeps the client's case (Amendment A10).
  const quoted = allowHosts.map((host) => `"${host}"`);
  return `${pathTest} and not lower(http.host) in {${quoted.join(" ")}}`;
}

export type XmlrpcRuleVerdict = { ok: true; rule: WafRule } | { ok: false; reason: string };

/**
 * The xmlrpc rule. `enabled` = baseline.enabled AND xmlrpc "block"; otherwise present but disabled.
 * `allowHosts` (hub planning/57 §9.2) are spared, in the signed order. No length check: the actuator
 * uses `buildCheckedXmlrpcRule`.
 */
export function buildXmlrpcRule(enabled: boolean, allowHosts: readonly string[] = [], ipListReferenced = false): WafRule {
  return {
    description: WAF_XMLRPC_DESCRIPTION,
    expression: withIpListExemption(wafXmlrpcExpression(allowHosts), ipListReferenced),
    action: "block",
    enabled,
  };
}

/**
 * `buildXmlrpcRule` with Cloudflare's expression limit enforced: a host list too long for one
 * expression is refused with a reason, never cut short (a dropped host would block its XML-RPC).
 */
export function buildCheckedXmlrpcRule(enabled: boolean, allowHosts: readonly string[], ipListReferenced = false): XmlrpcRuleVerdict {
  const rule = buildXmlrpcRule(enabled, allowHosts, ipListReferenced);
  if (rule.expression.length > WAF_EXPRESSION_MAX_LENGTH) {
    return {
      ok: false,
      reason:
        `rule "${WAF_XMLRPC_DESCRIPTION}" would be ${rule.expression.length} characters, over Cloudflare's ` +
        `${WAF_EXPRESSION_MAX_LENGTH}-character expression limit — shorten baseline.xmlrpcAllowHosts`,
    };
  }
  return { ok: true, rule };
}

// ── the probe-path rule ─────────────────────────────────────────────────────────────────
// hub#835 Part B. Scanners ask every host for `/.env`, `/.git/config`, `/backup.sql`, `/config.json`
// and the like. No site has these files, so the origin answers 404, but only after PHP has run. This
// rule gives the same 404 at the edge. The patterns are DATA (edge-probe-paths-patterns.ts); this
// builder only turns them into clauses.
//
// PRO HAS NO REGEX, so every clause uses `contains`, `starts_with`, `in {}`, `eq` and `lower()`. The
// path is compared lowercased, so `/.ENV` and `/Config.json` are caught too.
// `http.request.uri.path` is the path after Cloudflare's URL normalization (on by default), which
// decodes `%2e` to `.`, so an encoded dot segment like `/%2eenv` meets the dot-segment clause. A zone
// with normalization switched off would see `%2e` as it came, so one more clause tests the RAW path
// for `/%2e`. Real sites never encode a dot, and ACME clients ask for `/.well-known/` as it is.
// The extension test uses `http.request.uri.path.extension`, which Cloudflare lowercases.
//
// CANONICAL: the clause order is fixed and every set is sorted, so the same patterns and the same
// excludedHosts always render the same bytes, and a re-run finds nothing to patch.
//
// ONE RULE. The patterns take about 1,100 characters; the rest of the 4,096 is the excludedHosts set,
// the same set the other baseline rules carry. When the expression does not fit, the builder refuses
// and the actuator returns `invalid` before any write, the same as for an over-long baseline rule.
// A pattern is never dropped to make it fit.

/** The path as every probe clause compares it. */
const PROBE_PATH_FIELD = "lower(http.request.uri.path)";

/** `{"a" "b"}` — sorted and de-duplicated, so the text depends only on the set. */
function quotedSortedSet(values: readonly string[]): string {
  const quoted = sortedUnique(values).map((value) => `"${value}"`);
  return `{${quoted.join(" ")}}`;
}

/** The probe clauses, in a fixed order. Each clause with an `and` is in parentheses. */
export function probePathClauses(patterns: ProbePathPatterns): string[] {
  const clauses: string[] = [];

  const dotSegmentParts = [`${PROBE_PATH_FIELD} contains "${patterns.dotSegment.contains}"`];
  for (const exception of sortedUnique(patterns.dotSegment.exceptContains)) {
    dotSegmentParts.push(`not ${PROBE_PATH_FIELD} contains "${exception}"`);
  }
  clauses.push(`(${dotSegmentParts.join(" and ")})`);
  clauses.push(`lower(raw.http.request.uri.path) contains "${patterns.dotSegment.encodedContains}"`);

  for (const substring of sortedUnique(patterns.containsAnywhere)) {
    clauses.push(`${PROBE_PATH_FIELD} contains "${substring}"`);
  }

  clauses.push(`http.request.uri.path.extension in ${quotedSortedSet(patterns.extensions)}`);

  const foldersByPrefix = [...patterns.phpFolders].sort((left, right) => {
    if (left.prefix < right.prefix) {
      return -1;
    }
    if (left.prefix > right.prefix) {
      return 1;
    }
    return 0;
  });
  for (const folder of foldersByPrefix) {
    const folderParts = [
      `starts_with(${PROBE_PATH_FIELD}, "${folder.prefix}")`,
      'http.request.uri.path.extension eq "php"',
    ];
    if (folder.exceptPaths.length > 0) {
      folderParts.push(`not ${PROBE_PATH_FIELD} in ${quotedSortedSet(folder.exceptPaths)}`);
    }
    clauses.push(`(${folderParts.join(" and ")})`);
  }

  clauses.push(`${PROBE_PATH_FIELD} in ${quotedSortedSet(patterns.rootFiles)}`);
  return clauses;
}

/** The probe-path expression: every host but the zone's infrastructure, and any probe clause. */
export function probePathsExpression(excludedHosts: readonly string[], patterns: ProbePathPatterns = PROBE_PATH_PATTERNS): string {
  const anyProbe = probePathClauses(patterns).join(CLAUSE_SEPARATOR);
  return `${globalHostTest(excludedHosts)} and (${anyProbe})`;
}

/** The custom response: the edge answers like a missing file, so a scanner learns nothing new. */
export const PROBE_PATHS_RESPONSE = { status_code: 404, content: "Not Found", content_type: "text/plain" } as const;

export type ProbePathsRuleVerdict = { ok: true; rule: WafRule } | { ok: false; reason: string };

/**
 * The probe-path rule. `enabled` false gives the same rule, switched off: the actuator writes that only
 * over an existing copy (the switch is off, so it creates nothing). The length check counts the agency
 * IP-list exemption (agency-orchestrator#206) when the list exists.
 */
export function buildProbePathsRule(
  excludedHosts: readonly string[],
  enabled: boolean,
  patterns: ProbePathPatterns = PROBE_PATH_PATTERNS,
  ipListReferenced = false,
): ProbePathsRuleVerdict {
  const expression = withIpListExemption(probePathsExpression(excludedHosts, patterns), ipListReferenced);
  if (expression.length > WAF_EXPRESSION_MAX_LENGTH) {
    return {
      ok: false,
      reason:
        `rule "${WAF_PROBE_PATHS_DESCRIPTION}" would be ${expression.length} characters, over Cloudflare's ` +
        `${WAF_EXPRESSION_MAX_LENGTH}-character expression limit — shorten baseline.excludedHosts`,
    };
  }
  return {
    ok: true,
    rule: {
      description: WAF_PROBE_PATHS_DESCRIPTION,
      expression,
      action: "block",
      action_parameters: { response: { ...PROBE_PATHS_RESPONSE } },
      enabled,
    },
  };
}

/**
 * A chunk rule body. Chunk rules are always enabled: `baseline.enabled` switches only the baseline.
 * The agency IP-list exemption (agency-orchestrator#206) is added once, after the bot guard.
 */
export function buildEdgeChunkRule(kind: EdgeChunkKind, chunkNumber: number, clauses: readonly string[], ipListReferenced = false): WafRule {
  return {
    description: edgeChunkDescription(kind, chunkNumber),
    expression: withIpListExemption(withBotGuard(joinChunkClauses(clauses)), ipListReferenced),
    action: edgeChunkAction(kind),
    enabled: true,
  };
}

// ── clauses ───────────────────────────────────────────────────────────────────────────

/** One validated block or challenge entry, as the clause builder needs it. */
export interface EdgeClauseEntry {
  /** Sorted or not; the builder sorts. [] = the whole zone except excludedHosts. */
  hosts: readonly string[];
  ips: readonly string[];
  uas: readonly string[];
  all: boolean;
  /** hub#737: query substrings. Absent or [] = none. With `ips` or `uas`, each clause needs both. */
  queries?: readonly string[];
  /** hub#737: country codes every clause of the entry spares. Absent or [] = none. */
  countriesNotIn?: readonly string[];
  /**
   * hub planning/57 §11.2: a site country DENY. The entry's clause matches visitors from these countries
   * on its hosts. Absent or [] = none. The validator allows it only alone, on a site (non-empty hosts).
   */
  countries?: readonly string[];
}

export type EdgeClausesVerdict = { ok: true; clauses: string[] } | { ok: false; reason: string };

/**
 * The extensions an `all` clause exempts: exactly the extensions the cell nginx serves as static
 * files itself (Amendment A10; provision-web-node.sh). Every other path goes to PHP.
 */
export const EDGE_STATIC_EXTENSIONS: readonly string[] = ["css", "js", "jpg", "jpeg", "gif", "png", "webp", "svg", "woff", "woff2"];

/** `not http.request.uri.path.extension in {"png" ...}` — appended to every `all` clause. */
const STATIC_FILE_EXEMPTION = `not http.request.uri.path.extension in {${EDGE_STATIC_EXTENSIONS.map((extension) => `"${extension}"`).join(" ")}}`;

/** Sorted by UTF-16 code unit (the default sort) and de-duplicated. Never locale-dependent. */
function sortedUnique(values: readonly string[]): string[] {
  return [...new Set(values)].sort();
}

/** `{"a.example.com" "b.example.com"}` — a set of quoted hosts, in the order given. */
function quotedHostSet(hosts: readonly string[]): string {
  // Hosts passed the FQDN grammar ([a-z0-9.-]), so none can carry a quote or a backslash.
  const quoted = hosts.map((host) => `"${host}"`);
  return `{${quoted.join(" ")}}`;
}

/** The length quotedHostSet would have for `hosts`, without building it. */
function quotedHostSetLength(hosts: readonly string[]): number {
  if (hosts.length === 0) {
    return 2;
  }
  let length = 2 + (hosts.length - 1);
  for (const host of hosts) {
    length += host.length + 2;
  }
  return length;
}

/** The host test of a site entry: `lower(http.host) in {...}` (hosts in the job are lowercase). */
function siteHostTest(hosts: readonly string[]): string {
  return `lower(http.host) in ${quotedHostSet(hosts)}`;
}

/** The host test of a global entry: every host of the zone except its infrastructure. */
function globalHostTest(excludedHosts: readonly string[]): string {
  return `not http.host in ${quotedHostSet(sortedUnique(excludedHosts))}`;
}

/**
 * ` and not ip.src in {<ips>}` — the platform check exemption (hub#709) appended to every `all` clause,
 * or "" when the job names no platform check IP (so the clause text is the same as before the key).
 * The IPs are sorted, so the text depends only on the set.
 */
function platformCheckExemption(platformCheckIps: readonly string[]): string {
  return inlineIpSetExemption(platformCheckIps);
}

/**
 * ` and not ip.src in {<sources>}` — the own-sources exemption (doubleyoup#909) of the two list rules and
 * the ASN challenge rule, or "" when the job names no own source (so the rule text is the same as
 * before the key). The sources are sorted, so the text depends only on the set.
 */
export function ownSourcesExemption(ownSources: readonly string[]): string {
  return inlineIpSetExemption(ownSources);
}

/** The shared body of the two inline IP-set exemptions: sorted, deduplicated, "" for an empty set. */
function inlineIpSetExemption(values: readonly string[]): string {
  const sortedValues = sortedUnique(values);
  if (sortedValues.length === 0) {
    return "";
  }
  return ` and not ip.src in {${sortedValues.join(" ")}}`;
}

/**
 * ` and not ip.src.country in {"AU" "NZ"}` — the country exemption of one ban (hub#737), or "" when the
 * entry names no country (so the clause text is the same as before the key). Codes are sorted.
 */
function countryExemption(countriesNotIn: readonly string[] | undefined): string {
  const sortedCountries = sortedUnique(countriesNotIn ?? []);
  if (sortedCountries.length === 0) {
    return "";
  }
  // The validator allows only [A-Z]{2}, so a code cannot leave its quoted string.
  const quoted = sortedCountries.map((country) => `"${country}"`);
  return ` and not ip.src.country in {${quoted.join(" ")}}`;
}

/**
 * The query test of a ban: the DECODED query string contains `query` (doubleyoup#759). A raw test let a
 * percent-encoded query skip the ban, because Cloudflare does not decode `http.request.uri.query`.
 */
function decodedQueryContains(query: string): string {
  return `url_decode(http.request.uri.query) contains "${query}"`;
}

/**
 * The clause makers of one entry, each turning a host test into one clause: one for the IP set (when
 * there are IPs), one per User-Agent (or, with queries, one per User-Agent and query pair), one per
 * query when there is no User-Agent, and for `all` the host test minus static files (A9) and minus the
 * platform's check IPs (hub#709). Splitting measures every clause through its maker, so the longer
 * `all` clause and the country exemption are counted with no extra step. Only `all` gets the IP
 * exemption: an ip, User-Agent or query ban names a client the platform's checks never are.
 *
 * `cellEgressList` (agency-orchestrator#220) appends the cell egress exemption to the two clause forms
 * that match generic traffic: `all` (Under Attack) and a site country deny (a cell can egress from a
 * denied country). An ip, User-Agent or query ban names one client and is left as it is.
 */
function clauseMakersFor(
  entry: EdgeClauseEntry,
  platformCheckIps: readonly string[],
  cellEgressList: boolean,
): Array<(hostTest: string) => string> {
  const makers: Array<(hostTest: string) => string> = [];
  let cellEgressExemption = "";
  if (cellEgressList) {
    cellEgressExemption = CELL_EGRESS_EXEMPTION;
  }
  const countries = countryExemption(entry.countriesNotIn);
  const queries = sortedUnique(entry.queries ?? []);
  // The validator allows no `"` and no `\` in a User-Agent or a query, so neither can leave its quoted
  // string. With no query, `queryTests` is [""], so an ip or User-Agent clause keeps its old text.
  const queryTests: string[] = [];
  for (const query of queries) {
    queryTests.push(` and ${decodedQueryContains(query)}`);
  }
  if (queryTests.length === 0) {
    queryTests.push("");
  }
  const ips = sortedUnique(entry.ips);
  const userAgents = sortedUnique(entry.uas);
  if (ips.length > 0) {
    for (const queryTest of queryTests) {
      makers.push((hostTest) => `(ip.src in {${ips.join(" ")}}${queryTest} and ${hostTest}${countries})`);
    }
  }
  for (const userAgent of userAgents) {
    for (const queryTest of queryTests) {
      makers.push((hostTest) => `(http.user_agent contains "${userAgent}"${queryTest} and ${hostTest}${countries})`);
    }
  }
  // A query with no IP and no User-Agent is a ban of its own.
  if (ips.length === 0 && userAgents.length === 0) {
    for (const query of queries) {
      makers.push((hostTest) => `(${decodedQueryContains(query)} and ${hostTest}${countries})`);
    }
  }
  // hub planning/57 §11.2: a site country deny. The validator allows only [A-Z]{2}, so a code cannot
  // leave its quoted string. `ip.geoip.country`, the field the baseline geo rules test.
  const deniedCountries = sortedUnique(entry.countries ?? []);
  if (deniedCountries.length > 0) {
    const quotedCountries = deniedCountries.map((country) => `"${country}"`);
    const countryTest = `ip.geoip.country in {${quotedCountries.join(" ")}}`;
    makers.push((hostTest) => `(${countryTest} and ${hostTest}${cellEgressExemption})`);
  }
  if (entry.all) {
    const checkExemption = platformCheckExemption(platformCheckIps);
    makers.push((hostTest) => `(${hostTest} and ${STATIC_FILE_EXEMPTION}${checkExemption}${cellEgressExemption})`);
  }
  return makers;
}

/**
 * The largest group size G for which every group of `sortedHosts` (cut in order, G at a time, the last
 * group shorter) makes a clause of at most `maxLength` characters, or 0 when even one host per clause
 * is too long. `fixedLength` is the clause's length with an EMPTY host set `{}`.
 *
 * The scan goes from the largest size down because fitting is not monotonic in G: groups of 3 can fit
 * where groups of 2 do not (different cut points). Lengths are summed, not built, so a 500-host entry
 * costs arithmetic, not 500 rounds of string building.
 */
function largestFittingGroupSize(sortedHosts: readonly string[], fixedLength: number, maxLength: number): number {
  for (let groupSize = sortedHosts.length - 1; groupSize >= 1; groupSize -= 1) {
    let everyGroupFits = true;
    for (let start = 0; start < sortedHosts.length; start += groupSize) {
      const group = sortedHosts.slice(start, start + groupSize);
      const clauseLength = fixedLength - 2 + quotedHostSetLength(group);
      if (clauseLength > maxLength) {
        everyGroupFits = false;
        break;
      }
    }
    if (everyGroupFits) {
      return groupSize;
    }
  }
  return 0;
}

/**
 * Every canonical clause for a list of entries, sorted and de-duplicated (two bans that render the
 * same text are one clause). A clause longer than EDGE_CHUNK_MAX_LENGTH would never fit in a chunk:
 *   - a SITE clause is split into host-subset clauses — the hosts sorted and cut into groups of the
 *     largest size G that fits, so the split depends only on the entry (deterministic);
 *   - a GLOBAL clause cannot be split (its host test is a NEGATED set: splitting it would widen it),
 *     and neither can an IP list too long for even one host. Both are refused, before any write.
 * `platformCheckIps` (hub#709, [] for none) is exempted from every `all` clause. `cellEgressList`
 * (agency-orchestrator#220) exempts the cell egress list from every `all` and site country deny clause.
 */
export function buildEdgeClauses(
  entries: readonly EdgeClauseEntry[],
  excludedHosts: readonly string[],
  platformCheckIps: readonly string[] = [],
  maxLength: number = EDGE_CHUNK_CLAUSE_BUDGET,
  cellEgressList = false,
): EdgeClausesVerdict {
  const clauses = new Set<string>();
  for (const entry of entries) {
    const makers = clauseMakersFor(entry, platformCheckIps, cellEgressList);
    if (entry.hosts.length === 0) {
      const hostTest = globalHostTest(excludedHosts);
      for (const makeClause of makers) {
        const clause = makeClause(hostTest);
        if (clause.length > maxLength) {
          return {
            ok: false,
            reason:
              `a global (hosts: []) clause would be ${clause.length} characters, over the ${maxLength}-character ` +
              "chunk budget, and a negated host set cannot be split — shorten baseline.excludedHosts or the entry's IP, " +
              "User-Agent, query or country list",
          };
        }
        clauses.add(clause);
      }
      continue;
    }

    const sortedHosts = sortedUnique(entry.hosts);
    for (const makeClause of makers) {
      const wholeClause = makeClause(siteHostTest(sortedHosts));
      if (wholeClause.length <= maxLength) {
        clauses.add(wholeClause);
        continue;
      }
      const fixedLength = makeClause(siteHostTest([])).length;
      const groupSize = largestFittingGroupSize(sortedHosts, fixedLength, maxLength);
      if (groupSize === 0) {
        return {
          ok: false,
          reason:
            `a clause would be over the ${maxLength}-character chunk budget even with one host — the entry's IP ` +
            "list (or its User-Agent, query and country lists) is too long for one clause",
        };
      }
      for (let start = 0; start < sortedHosts.length; start += groupSize) {
        clauses.add(makeClause(siteHostTest(sortedHosts.slice(start, start + groupSize))));
      }
    }
  }
  return { ok: true, clauses: [...clauses].sort() };
}

// ── the clause grammar ────────────────────────────────────────────────────────────────
// The forms buildEdgeClauses renders, as patterns. A piece of a chunk that matches none of them is
// not one of our clauses: the chunk was edited by hand, or the splitter misread it (a string form it
// does not know). Such a chunk is never re-joined piece by piece (see isCanonicalEdgeClause).
const GRAMMAR_HOST_SET = String.raw`\{"[a-z0-9.-]+"(?: "[a-z0-9.-]+")*\}`;
const GRAMMAR_SITE_TEST = String.raw`lower\(http\.host\) in ${GRAMMAR_HOST_SET}`;
const GRAMMAR_GLOBAL_TEST = String.raw`not http\.host in ${GRAMMAR_HOST_SET}`;
const GRAMMAR_HOST_TEST = `(?:${GRAMMAR_SITE_TEST}|${GRAMMAR_GLOBAL_TEST})`;
const GRAMMAR_IP_SET = String.raw`\{[0-9a-f.:/]+(?: [0-9a-f.:/]+)*\}`;
// Printable ASCII without `"` and `\` — the validator's User-Agent alphabet.
const GRAMMAR_USER_AGENT = String.raw`"[\x20\x21\x23-\x5b\x5d-\x7e]+"`;
// hub#737: a query has the same alphabet as a User-Agent.
const GRAMMAR_QUERY = GRAMMAR_USER_AGENT;
// hub#737: an ip or User-Agent clause may carry one query test after its matcher.
const GRAMMAR_DECODED_QUERY_CONTAINS = String.raw`url_decode\(http\.request\.uri\.query\) contains ${GRAMMAR_QUERY}`;
const GRAMMAR_QUERY_TEST = `(?: and ${GRAMMAR_DECODED_QUERY_CONTAINS})?`;
// hub#737: an ip, User-Agent or query clause may end with a ban's country exemption.
const GRAMMAR_COUNTRY_EXEMPTION = String.raw`(?: and not ip\.src\.country in \{"[A-Z]{2}"(?: "[A-Z]{2}")*\})?`;
const GRAMMAR_STATIC_EXEMPTION = STATIC_FILE_EXEMPTION.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// hub#709: an `all` clause may end with the platform check exemption. A chunk written with it, or
// without it, is still ours, so a run that adds or drops the key rewrites the chunk in place.
const GRAMMAR_PLATFORM_CHECK_EXEMPTION = String.raw`(?: and not ip\.src in ${GRAMMAR_IP_SET})?`;
// hub planning/57 §11.2: a site country deny names a non-empty country set.
const GRAMMAR_COUNTRY_SET = String.raw`\{"[A-Z]{2}"(?: "[A-Z]{2}")*\}`;
// agency-orchestrator#220: an `all` or country deny clause may end with the cell egress exemption. A
// chunk written with it, or without it, is still ours, so a run that adds or drops the key rewrites it.
const GRAMMAR_CELL_EGRESS_EXEMPTION = `(?:${CELL_EGRESS_EXEMPTION.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})?`;
const EDGE_CLAUSE_GRAMMAR: readonly RegExp[] = [
  new RegExp(String.raw`^\(ip\.src in ${GRAMMAR_IP_SET}${GRAMMAR_QUERY_TEST} and ${GRAMMAR_HOST_TEST}${GRAMMAR_COUNTRY_EXEMPTION}\)$`),
  new RegExp(
    String.raw`^\(http\.user_agent contains ${GRAMMAR_USER_AGENT}${GRAMMAR_QUERY_TEST} and ` +
      String.raw`${GRAMMAR_HOST_TEST}${GRAMMAR_COUNTRY_EXEMPTION}\)$`,
  ),
  new RegExp(String.raw`^\(${GRAMMAR_DECODED_QUERY_CONTAINS} and ${GRAMMAR_HOST_TEST}${GRAMMAR_COUNTRY_EXEMPTION}\)$`),
  new RegExp(
    String.raw`^\(${GRAMMAR_HOST_TEST} and ${GRAMMAR_STATIC_EXEMPTION}${GRAMMAR_PLATFORM_CHECK_EXEMPTION}` +
      String.raw`${GRAMMAR_CELL_EGRESS_EXEMPTION}\)$`,
  ),
  new RegExp(String.raw`^\(ip\.geoip\.country in ${GRAMMAR_COUNTRY_SET} and ${GRAMMAR_HOST_TEST}${GRAMMAR_CELL_EGRESS_EXEMPTION}\)$`),
];

/**
 * True when `clause` has one of the forms this module renders (not necessarily one wanted now). Only
 * such pieces are ever written back into a chunk; a chunk with any other piece is rewritten whole
 * (Amendment A10), so a misread fragment can never be re-joined into a different expression.
 */
export function isCanonicalEdgeClause(clause: string): boolean {
  return EDGE_CLAUSE_GRAMMAR.some((pattern) => pattern.test(clause));
}

/**
 * The clauses the planner should treat as a chunk's current content.
 *   - A chunk whose pieces are all our clause forms: those pieces, as split.
 *   - Any other chunk (edited by hand, or not split cleanly): only the WANTED clauses whose text it
 *     contains. The actuator then rewrites it in ONE patch to canonical clauses only, so those wanted
 *     clauses are in force before and after that patch, and no broken piece survives.
 */
export function chunkClausesForPlanning(expression: string, wantedClauses: readonly string[]): { clauses: string[]; canonical: boolean } {
  const pieces = splitChunkExpression(expression);
  if (pieces.length > 0 && pieces.every((piece) => isCanonicalEdgeClause(piece))) {
    return { clauses: pieces, canonical: true };
  }
  const held = wantedClauses.filter((clause) => expression.includes(clause));
  return { clauses: held, canonical: false };
}

/** A chunk expression: the clauses sorted, de-duplicated, joined with " or ". */
export function joinChunkClauses(clauses: readonly string[]): string {
  return sortedUnique(clauses).join(CLAUSE_SEPARATOR);
}

/** The length joinChunkClauses would give a set of DISTINCT clauses, without building it. */
function joinedLength(distinctClauses: Iterable<string>): number {
  let length = 0;
  let count = 0;
  for (const clause of distinctClauses) {
    length += clause.length;
    count += 1;
  }
  if (count === 0) {
    return 0;
  }
  return length + CLAUSE_SEPARATOR.length * (count - 1);
}

/**
 * Split a chunk expression back into its top-level clauses: cut at every " or " that is outside a
 * quoted string, a `{...}` set and a `(...)` group. Our own clauses come back byte for byte. A chunk an
 * agency edited by hand comes back as fragments that match no wanted clause, so the next write
 * replaces them with the canonical text. Inside a quoted string a backslash escapes the next
 * character (the Rules language's escaping), though no clause of ours contains one.
 */
export function splitChunkExpression(guardedExpression: string): string[] {
  // A chunk carries the bot guard (D4); the clauses are inside it. A chunk without it splits as is.
  const expression = withoutBotGuard(guardedExpression);
  const clauses: string[] = [];
  let depth = 0;
  let inQuotedString = false;
  let clauseStart = 0;
  let index = 0;
  while (index < expression.length) {
    const character = expression[index];
    if (inQuotedString) {
      if (character === "\\") {
        index += 2;
        continue;
      }
      if (character === '"') {
        inQuotedString = false;
      }
      index += 1;
      continue;
    }
    if (character === '"') {
      inQuotedString = true;
    } else if (character === "(" || character === "{") {
      depth += 1;
    } else if (character === ")" || character === "}") {
      depth -= 1;
    } else if (depth === 0 && expression.startsWith(CLAUSE_SEPARATOR, index)) {
      clauses.push(expression.slice(clauseStart, index));
      index += CLAUSE_SEPARATOR.length;
      clauseStart = index;
      continue;
    }
    index += 1;
  }
  if (expression.length > 0) {
    clauses.push(expression.slice(clauseStart));
  }
  return clauses;
}

// ── sticky first-fit packing ──────────────────────────────────────────────────────────

/** One existing chunk rule of one kind, as read from the zone. */
export interface ExistingEdgeChunk {
  chunkNumber: number;
  /** splitChunkExpression of its expression, in the order found. */
  clauses: readonly string[];
}

/** What the run does to one chunk. */
export interface EdgeChunkPlan {
  chunkNumber: number;
  /** true = the chunk does not exist yet and is created with `finalClauses`. */
  isNew: boolean;
  /** The distinct clauses the chunk holds now (empty for a new chunk). */
  currentClauses: string[];
  /** Still-wanted clauses already in this chunk. They stay here (sticky). */
  keptClauses: string[];
  /** New clauses placed in this chunk by first-fit. */
  gainedClauses: string[];
  /** Clauses (or hand-edited fragments) that leave this chunk: unwanted, or a duplicate kept elsewhere. */
  lostClauses: string[];
  /** The chunk after the run: kept + gained. Empty = the chunk is deleted. */
  finalClauses: string[];
  /**
   * The clauses of the GAIN write of an existing chunk that gains: everything it holds now plus what it
   * gains, so nothing leaves before every addition has landed. null when the chunk gains nothing (or is new).
   */
  gainClauses: string[] | null;
}

/**
 * Plan one chunk kind: keep every still-wanted clause where it is, then place each new clause (in
 * sorted order) in the lowest-numbered chunk whose GAIN text — its current clauses (the ones it is
 * about to lose included) plus what it has gained so far plus this clause — fits in `maxLength`.
 * When none has room, a new chunk takes the smallest number no existing chunk uses (a chunk about to
 * be deleted still exists while the creates run, so its number is not reused in the same run).
 *
 * A wanted clause found in two chunks (only a hand edit or an interrupted run can do that) stays in
 * the lowest-numbered one and leaves the other.
 *
 * `wantedClauses` must already fit one per chunk (buildEdgeClauses guarantees it).
 */
export function planStickyChunks(
  existingChunks: readonly ExistingEdgeChunk[],
  wantedClauses: readonly string[],
  maxLength: number = EDGE_CHUNK_CLAUSE_BUDGET,
): EdgeChunkPlan[] {
  const wanted = new Set(wantedClauses);
  const placedClauses = new Set<string>();
  const plans: EdgeChunkPlan[] = [];

  const existingInNumberOrder = [...existingChunks].sort((left, right) => left.chunkNumber - right.chunkNumber);
  for (const chunk of existingInNumberOrder) {
    const currentClauses = [...new Set(chunk.clauses)];
    const keptClauses: string[] = [];
    const lostClauses: string[] = [];
    for (const clause of currentClauses) {
      if (wanted.has(clause) && !placedClauses.has(clause)) {
        keptClauses.push(clause);
        placedClauses.add(clause);
      } else {
        lostClauses.push(clause);
      }
    }
    plans.push({
      chunkNumber: chunk.chunkNumber,
      isNew: false,
      currentClauses,
      keptClauses,
      gainedClauses: [],
      lostClauses,
      finalClauses: [],
      gainClauses: null,
    });
  }

  const usedNumbers = new Set(plans.map((plan) => plan.chunkNumber));
  const newClauses = [...wanted].filter((clause) => !placedClauses.has(clause)).sort();
  for (const clause of newClauses) {
    let home: EdgeChunkPlan | undefined;
    for (const plan of plans) {
      const occupancy = new Set([...plan.currentClauses, ...plan.gainedClauses, clause]);
      if (joinedLength(occupancy) <= maxLength) {
        home = plan;
        break;
      }
    }
    if (home === undefined) {
      let chunkNumber = 1;
      while (usedNumbers.has(chunkNumber)) {
        chunkNumber += 1;
      }
      usedNumbers.add(chunkNumber);
      home = {
        chunkNumber,
        isNew: true,
        currentClauses: [],
        keptClauses: [],
        gainedClauses: [],
        lostClauses: [],
        finalClauses: [],
        gainClauses: null,
      };
      plans.push(home);
      // Keep number order, so "the first chunk with room" is always the lowest-numbered one.
      plans.sort((left, right) => left.chunkNumber - right.chunkNumber);
    }
    home.gainedClauses.push(clause);
  }

  for (const plan of plans) {
    plan.finalClauses = sortedUnique([...plan.keptClauses, ...plan.gainedClauses]);
    if (!plan.isNew && plan.gainedClauses.length > 0) {
      plan.gainClauses = sortedUnique([...plan.currentClauses, ...plan.gainedClauses]);
    }
  }
  return plans;
}

// ── waf-cell-ip-audit (agency-orchestrator#220) ──────────────────────────────────────────────────
// An agency's own rules can name a cell egress IP by hand (a skip rule for the cell, say). When the
// cell's IP changes, such a rule still names the old one, and the cell's calls start to hit the
// agency's challenges. The audit finds these rules in the zone's custom rules; it never changes one.

/** One rule of the zone's custom ruleset, as the audit reads it. */
export interface AuditedWafRule {
  id?: string;
  description?: string;
  expression?: string;
  action?: string;
  enabled?: boolean;
}

interface AuditedRuleIdentity {
  ruleId: string;
  description: string;
  action: string;
  enabled: boolean;
}

/** One finding of the audit: a rule that still names a retired cell IP, or one that names an IP list. */
export type WafCellIpAuditFinding =
  | (AuditedRuleIdentity & {
      kind: "stale-ips";
      /** The rule's entries that are a retired cell IP or a CIDR that covers one. */
      retiredEntries: string[];
      /** The current cell IPs that the rule's entries do not cover. */
      missingCurrentIps: string[];
    })
  | (AuditedRuleIdentity & {
      kind: "list-reference";
      /** The name of the IP list the rule tests `ip.src` against. The audit does not read lists. */
      listReference: string;
    });

// `ip.src` compared with a set, a list or one address: `ip.src in {...}`, `ip.src in $name`,
// `ip.src eq X`, `ip.src ne X` (and the `==` / `!=` spellings). A `not` in front changes nothing for
// the audit: the rule still names the entries. The lookbehind and the `\s` after `src` keep out
// other fields such as `ip.src.asnum` and `ip.src.country`.
const IP_SRC_TEST_RE = /(?<![A-Za-z0-9_.])ip\.src\s+(?:in|eq|ne|==|!=)\s*(\{[^}]*\}|\$[A-Za-z0-9_.]+|[0-9A-Fa-f:.\/]+)/g;

// Cloudflare's own managed lists ($cf.open_proxies and the like) never hold a cell IP.
const CLOUDFLARE_MANAGED_LIST_PREFIX = "cf.";

/** The literal IP entries and the list names that one rule expression tests `ip.src` against. */
export function extractIpSrcOperands(expression: string): { entries: IpNetwork[]; listNames: string[] } {
  const entries: IpNetwork[] = [];
  const listNames: string[] = [];
  for (const match of expression.matchAll(IP_SRC_TEST_RE)) {
    const operand = match[1];
    if (operand.startsWith("$")) {
      const listName = operand.slice(1);
      if (!listNames.includes(listName)) {
        listNames.push(listName);
      }
      continue;
    }
    let entryTexts: string[] = [operand];
    if (operand.startsWith("{")) {
      entryTexts = operand.slice(1, -1).split(/\s+/);
    }
    for (const entryText of entryTexts) {
      if (entryText.length === 0) {
        continue;
      }
      // An entry the parser does not know (an IP range "a..b", say) is skipped: the audit only reports
      // what it can read, it never guesses.
      const network = parseIpNetwork(entryText);
      if (network !== null) {
        entries.push(network);
      }
    }
  }
  return { entries, listNames };
}

/**
 * Audit the zone's custom rules for stale cell IPs. Only rules the platform does not own are read:
 * the platform's own rules are rebuilt by waf-edge-sync. All the literal `ip.src` entries of one rule
 * are checked together, so a rule whose `or` chain names the old IP and every new one is not reported.
 */
export function auditWafRulesForCellIps(
  rules: readonly AuditedWafRule[],
  currentIps: readonly string[],
  retiredIps: readonly string[],
): WafCellIpAuditFinding[] {
  const currentNetworks = parseAuditInput(currentIps);
  const retiredNetworks = parseAuditInput(retiredIps);
  const findings: WafCellIpAuditFinding[] = [];
  for (const rule of rules) {
    if (classifyWafRuleDescription(rule.description).owner !== "foreign") {
      continue;
    }
    if (typeof rule.expression !== "string") {
      continue;
    }
    const identity: AuditedRuleIdentity = {
      ruleId: rule.id ?? "",
      description: rule.description ?? "",
      action: rule.action ?? "",
      enabled: rule.enabled !== false,
    };
    const { entries, listNames } = extractIpSrcOperands(rule.expression);

    const retiredEntries: string[] = [];
    for (const entry of entries) {
      const coversRetiredIp = retiredNetworks.some((retired) => networkContains(entry, retired.network));
      if (!coversRetiredIp) {
        continue;
      }
      const entryText = formatIpNetwork(entry);
      if (!retiredEntries.includes(entryText)) {
        retiredEntries.push(entryText);
      }
    }
    if (retiredEntries.length > 0) {
      const missingCurrentIps: string[] = [];
      for (const current of currentNetworks) {
        const covered = entries.some((entry) => networkContains(entry, current.network));
        if (!covered) {
          missingCurrentIps.push(current.text);
        }
      }
      if (missingCurrentIps.length > 0) {
        findings.push({ ...identity, kind: "stale-ips", retiredEntries, missingCurrentIps });
      }
    }

    for (const listName of listNames) {
      // A rule on the platform's own egress list is the fix this audit asks for, not a finding.
      if (listName === CELL_EGRESS_LIST_NAME) {
        continue;
      }
      if (listName.startsWith(CLOUDFLARE_MANAGED_LIST_PREFIX)) {
        continue;
      }
      findings.push({ ...identity, kind: "list-reference", listReference: listName });
    }
  }
  return findings;
}

/** The validated job entries with their parsed networks (the validator already refused bad text). */
function parseAuditInput(texts: readonly string[]): Array<{ text: string; network: IpNetwork }> {
  const parsed: Array<{ text: string; network: IpNetwork }> = [];
  for (const text of texts) {
    const network = parseIpNetwork(text);
    if (network !== null) {
      parsed.push({ text, network });
    }
  }
  return parsed;
}
