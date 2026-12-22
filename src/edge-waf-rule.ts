// The EDGE-DEFENSE baseline — the Worker's OWN builder for the `waf-rule-upsert` op: five WAF custom
// rules plus the Cloudflare Managed Ruleset.
//
// The platform never sends this Worker an expression, an action, a path or a country list. It sends a
// zone name, an on/off switch, two lists of HOSTS inside that zone, an optional list of `{ host,
// cookie }` front-end exemptions and a switch for the Managed Ruleset
// (dispatch-params.ts::validateWafRuleUpsertParams). THIS module turns them into the rules
// from its own templates and constants. The country lists stay CONSTANTS on purpose: a signed country
// list could block AU or allow only KP and take every site on the agency's zone offline. A host list
// cannot do that — the worst a bad one does is exempt an in-zone host from the front-end challenge.
//
// WHAT THE FIVE RULES DO, in APPLY order:
//   1. doubleyoup-country-block  BLOCK traffic from a small set of high-abuse countries (RU/CN/KP).
//   2. doubleyoup-wpadmin-geo    BLOCK the WordPress admin/login surface (/wp-admin + /wp-login.php)
//                                for everyone outside the allow-list (AU/US/GB/NZ/FR/IE/TH/ID/VN/PH/IN).
//   3. doubleyoup-login-gate     MANAGED-CHALLENGE what is left of the login surface, so brute force
//                                dies at the edge: /wp-login.php unconditionally, and /wp-admin/
//                                except admin-ajax.php and two core static files
//                                (password-strength-meter, see WP_ADMIN_EXEMPT_PATHS).
//   4. doubleyoup-frontend-geo   MANAGED-CHALLENGE everything else from outside the allow-list, except
//                                verified Search Engine Crawler, AI Assistant and AI Search bots (by
//                                Cloudflare's verified category only, never by user agent), the zone's infrastructure hosts
//                                (`excludedHosts`) and its per-site media hosts (`*-media.<zone>`),
//                                and, per zone, each `frontendGeoExemptions` entry (hub#598): one
//                                in-zone host when the request carries a named cookie.
//   5. the agent skip            SKIP the Managed Ruleset for EVERY request to the cell-agent hosts
//                                (`agentHosts`). They serve no WordPress: each is a bearer-authenticated
//                                machine API whose request bodies carry shell commands and presigned
//                                URLs, and the Managed Ruleset blocks those bodies (measured on syd: a
//                                db-export 403'd at the edge until a skip existed). The live syd rule
//                                skipped /exec only; every path is skipped now (review H1, 2026-10-07),
//                                because the agents' other endpoints carry the same kind of body. It is
//                                NOT a protection, so `enabled:false` (the rollback) leaves it ON.
// Plus, ONLY when the job asks for it (`includeManagedRuleset`, off by default in the script), the
// Cloudflare Managed Ruleset in http_request_firewall_managed. The actuator touches only the execute
// rule THIS op created, and only AFTER rule 5 is in force (the same 403 would otherwise hit the agents
// in between).
//
// ORDER IS THE POLICY. Cloudflare evaluates a ruleset top-down and the first terminating action wins,
// so the rules are applied STRICTEST FIRST (country block -> admin geo -> login gate -> front end):
//   - a request from a blocked country to /wp-login.php is BLOCKED, not challenged;
//   - a request from a non-allow-listed country to /wp-admin is BLOCKED, not challenged;
//   - a request from an allow-listed country to /wp-login.php is CHALLENGED.
// A NEW rule is appended (after every rule already in the phase). An EXISTING rule of ours that sits
// before the rule of ours that should precede it is MOVED, with `position: { after: <that rule> }` on
// its PATCH (review L1) — so syd's live order (login gate first) becomes this order on its first run.
// Only our rules move, only relative to each other; every other rule keeps its place.
//
// NO PER-SITE HOST CLAUSE — deliberate, and the whole point. A WAF custom rule is evaluated per ZONE
// across ALL of that zone's traffic, which is what makes it cover a site served on its own customer
// domain (a Cloudflare-for-SaaS custom hostname on this zone). The host lists only EXEMPT the zone's
// own infrastructure. The blast radius is the whole zone, including the agency's own site.
//
// FRONT-END GEO EXEMPTIONS ARE NOT AUTHENTICATION (hub#598). An exemption `{ host, cookie }` appends
// `and not (http.host eq "<host>" and http.cookie contains "<cookie>=")` to the front-end rule only.
// Any client can send a cookie with that name, so the cookie test is a noise filter: it keeps a
// casual visitor or scanner without the cookie challenged on that host, nothing more. The worst a
// forged cookie does is skip the front-end challenge on that one in-zone host, the same worst case
// as an `excludedHosts` entry. Rules 1-3 run first, so it never opens the login surface. With no
// exemptions the rule text is byte-identical to the text before hub#598.
//
// THE AGENCY IP LIST (agency-orchestrator#176, #206). When the agency's account holds the IP list
// `doubleyoup_wpadmin_allow_ips`, the four protective rules AND our Managed Ruleset execute rule end
// with ` and not (ip.src in $doubleyoup_wpadmin_allow_ips)` (WPADMIN_ALLOW_IP_LIST_EXEMPTION), so the
// agency's own office or VPN IPs pass every platform edge rule. An IP cannot be forged the way a cookie
// or a user agent can, so this exemption is safe on the login gate too. It is a clause, never an extra
// skip rule: a Free zone has no spare custom-rule slot. With no list the rule texts are byte-identical
// to the text before #206 (Cloudflare refuses a rule that names a list that does not exist).
//
// THE LIVE syd RULES. doubleyoup.com carries these five rules today (applied with the orchestrator's
// own token). The descriptions here are IDENTICAL, so this op finds them and PATCHes them in place.
// For syd-equivalent hosts the rendered text is byte-identical to the live rules EXCEPT these
// deliberate changes, so the first run against syd updates the affected rules' text:
//   - login gate: the `wordpress_logged_in_` cookie exemption is gone (doubleyoup#759, see
//     wafLoginGateExpression). The new text is the live text without its cookie clause;
//   - wp-admin geo: `starts_with` + the exact-path exemption (admin-ajax.php since the 2026-10-04 fix, plus the
//     password-strength-meter files, see WP_ADMIN_EXEMPT_PATHS);
//   - front-end geo: the category clause now exempts verified AI Assistant and AI Search bots too
//     (hub#997), so it no longer matches the live text; and one clause APPENDED,
//     `and not ends_with(http.host, "-media.<zone>")` (the media hosts, Jason 2026-10-07);
//   - the agent skip: `(http.host eq "cell-syd.doubleyoup.com" and starts_with(http.request.uri.path,
//     "/exec"))` becomes `(http.host in {"cell-syd.doubleyoup.com"})` (every path, review H1).
// The run also MOVES syd's login gate from first to third (see ORDER IS THE POLICY).
// test/dispatch.test.ts pins all five live strings and every difference.
//
// CASE. Cloudflare does not lowercase `http.host`, and the host clauses are case-sensitive (as the
// live rules are). Both fail SAFE on a mixed-case Host: the front-end exemption does not match, so
// the request is challenged rather than exempted; the agent skip does not match, so the Managed
// Ruleset still runs rather than being skipped.
//
// ── TWIN of the orchestrator's src/edge-waf-rule.ts ────────────────────────────────────
// The orchestrator keeps a byte-identical copy to print, in a dry run, exactly what this Worker will
// build. Both test files pin the same text.
//
// PURE: no fetch, no Node APIs — unit-tested in test/dispatch.test.ts. The inputs MUST already have
// passed validateWafRuleUpsertParams: hosts are lowercase DNS names, so nothing here can break out of a
// quoted Rules-language string (escapeRulesString is defense in depth).

import { jsonValuesEqual } from "./edge-cache-rule.js";
import { WPADMIN_ALLOW_IP_LIST_EXEMPTION } from "./edge-wpadmin-access.js";

/**
 * agency-orchestrator#220: the platform-owned account IP list of the agency's cell egress IPs
 * (`ip-lock-egress-list-set` keeps it). A Rules-language list name: lowercase letters, digits, `_`.
 */
export const CELL_EGRESS_LIST_NAME = "doubleyoup_cell_egress";

/**
 * The description `ip-lock-egress-list-set` writes on the list it creates. A list of that name counts
 * as the platform's only when its description starts with this text: a hand-made list of the same
 * name is never written (the ban-list rule of agency-orchestrator#132).
 */
export const CELL_EGRESS_LIST_DESCRIPTION = "doubleyoup cell egress list; kept by ip-lock-egress-list-set";

/**
 * ` and not ip.src in $doubleyoup_cell_egress` — the cell egress exemption (agency-orchestrator#220),
 * so a cell's own calls to its sites (loopback, WP-Cron, site checks) are never challenged or blocked.
 * Appended only to an expression that is a chain of `and` terms: `and` binds tighter than `or` in the
 * Rules language, so an `or` expression must be wrapped in parentheses first.
 */
export const CELL_EGRESS_EXEMPTION = ` and not ip.src in $${CELL_EGRESS_LIST_NAME}`;

/** The stable identity of the uniform country-BLOCK rule. */
export const WAF_COUNTRY_BLOCK_DESCRIPTION = "doubleyoup-country-block";

/** The stable identity of the WordPress admin/login geo-lockdown rule. */
export const WAF_WPADMIN_GEO_DESCRIPTION = "doubleyoup-wpadmin-geo";

/** The stable identity of the login managed-challenge rule (the "edge login gate"). */
export const WAF_LOGIN_GATE_DESCRIPTION = "doubleyoup-login-gate";

/** The stable identity of the front-end geo managed-challenge rule. */
export const WAF_FRONTEND_GEO_DESCRIPTION = "doubleyoup-frontend-geo";

/**
 * The stable identity of the agent skip rule. Copied EXACTLY from the live syd rule — it does not
 * start with "doubleyoup-", and changing it would make this op create a second rule next to syd's.
 * It still says "exec" because that is what the live rule is called; since 2026-10-07 the rule skips
 * EVERY path on the agent hosts (wafExecSkipExpression).
 */
export const WAF_EXEC_SKIP_DESCRIPTION = "skip managed WAF for cell-agent exec (internal bearer-authed endpoint)";

/** The Cloudflare ruleset phase that holds WAF custom rules. */
export const WAF_PHASE = "http_request_firewall_custom";

/** The phase the Managed Ruleset executes in — and the phase the agent skip rule skips. */
export const WAF_MANAGED_PHASE = "http_request_firewall_managed";

/**
 * The Cloudflare Managed Ruleset. The id is a Cloudflare-wide constant, not per account: it is the id
 * Cloudflare's own docs deploy, and the one live on doubleyoup.com.
 */
export const CLOUDFLARE_MANAGED_RULESET_ID = "efb7b8c949ac4650a09736fc376e9aee";

/** The description of the execute rule this op adds when it deploys the Managed Ruleset. */
export const MANAGED_RULESET_RULE_DESCRIPTION = "doubleyoup-managed-ruleset";

/**
 * The descriptions of OUR five custom rules, in apply order. Matched EXACTLY, never by prefix: the
 * agent skip rule's description does not start with "doubleyoup-", and a prefix would also claim the
 * `doubleyoup-ban:<id>` rules the ban system owns. Anything else in the phase is somebody else's and is
 * reported, never touched.
 */
export const WAF_RULE_DESCRIPTIONS: readonly string[] = [
  WAF_COUNTRY_BLOCK_DESCRIPTION,
  WAF_WPADMIN_GEO_DESCRIPTION,
  WAF_LOGIN_GATE_DESCRIPTION,
  WAF_FRONTEND_GEO_DESCRIPTION,
  WAF_EXEC_SKIP_DESCRIPTION,
];

/**
 * Cloudflare's custom-rule allowance per zone plan, keyed on the zone's `plan.legacy_id`
 * (developers.cloudflare.com/waf/custom-rules: Free 5, Pro 20, Business 100, Enterprise 1,000).
 * The actuator REFUSES before any write when our rules plus the zone's other rules would not fit.
 */
const WAF_CUSTOM_RULE_CAP_BY_PLAN: Readonly<Record<string, number>> = {
  free: 5,
  pro: 20,
  business: 100,
  enterprise: 1000,
};

/** The cap assumed for a plan we do not recognise: the smallest one, so a guess can only refuse. */
export const WAF_UNKNOWN_PLAN_RULE_CAP = 5;

/** The plans that may deploy the Cloudflare Managed Ruleset (Pro and above). */
const PLANS_WITH_MANAGED_RULESET: readonly string[] = ["pro", "business", "enterprise"];

/** The custom-rule allowance for a zone plan; an absent or unknown plan gets the Free allowance. */
export function wafCustomRuleCapForPlan(planLegacyId: string | null): number {
  if (planLegacyId === null) {
    return WAF_UNKNOWN_PLAN_RULE_CAP;
  }
  const cap = WAF_CUSTOM_RULE_CAP_BY_PLAN[planLegacyId];
  if (cap === undefined) {
    return WAF_UNKNOWN_PLAN_RULE_CAP;
  }
  return cap;
}

/** True only for a plan Cloudflare lets deploy the Managed Ruleset. Unknown => false. */
export function planSupportsManagedRuleset(planLegacyId: string | null): boolean {
  if (planLegacyId === null) {
    return false;
  }
  return PLANS_WITH_MANAGED_RULESET.includes(planLegacyId);
}

/**
 * Cloudflare's limit on one rule expression (4,096 characters). Checked by the builder, so an
 * over-long host list is refused with nothing written instead of failing half-way through the writes.
 */
export const WAF_EXPRESSION_MAX_LENGTH = 4096;

/** Countries blocked outright. ISO-3166 alpha-2. A CONSTANT: no signed job can change it. */
const WAF_BLOCK_COUNTRIES: readonly string[] = ["RU", "CN", "KP"];

/**
 * The allow-list: countries that may reach the WordPress admin/login surface and that are NOT
 * challenged on the front end. ISO-3166 alpha-2. A CONSTANT: no signed job can change it.
 */
const WAF_ALLOW_COUNTRIES: readonly string[] = ["AU", "US", "GB", "NZ", "FR", "IE", "TH", "ID", "VN", "PH", "IN"];

/** The rule body Cloudflare's ruleset API takes (POST/PATCH of one rule). */
export interface WafRule {
  description: string;
  expression: string;
  action: "block" | "managed_challenge" | "skip";
  /**
   * The agent skip rule carries `phases`; waf-edge-sync's probe-path rule carries a custom block
   * `response` (hub#835). The key is ABSENT on every other rule.
   */
  action_parameters?: { phases: string[] } | { response: { status_code: number; content: string; content_type: string } };
  enabled: boolean;
}

/** All five rules for one zone, named. */
export interface WafRuleSet {
  countryBlock: WafRule;
  wpAdminGeo: WafRule;
  loginGate: WafRule;
  frontendGeo: WafRule;
  execSkip: WafRule;
}

/**
 * One per-zone front-end geo exemption (hub#598): skip the front-end challenge on `host` when the
 * request carries a cookie named `cookie`. A noise filter, NOT authentication (see the header).
 */
export interface WafFrontendGeoExemption {
  /** A lowercase host: the zone apex or inside the zone, never in `excludedHosts`. */
  host: string;
  /** A cookie name matching `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`. */
  cookie: string;
}

/** One per-site country exception (hub planning/57 §9.3): on `host`, visitors from `countries` are spared the `rule` geo rule. */
export interface WafSiteCountryException {
  /** The zone apex, a host inside the zone, or a customHostnames entry. Never an excludedHosts host. */
  host: string;
  rule: "frontend" | "wpadmin";
  /** 1..5 known upper-case ISO 3166-1 alpha-2 codes, strictly ascending, never RU, CN or KP. */
  countries: string[];
}

/** What the builder needs: the validated params minus the Managed Ruleset switch. */
export interface WafRuleInput {
  /** The agency zone NAME; it lands in the media-host suffix clause. */
  zone: string;
  /** false switches the four PROTECTIVE rules off in place (rollback). The agent skip stays on. */
  enabled: boolean;
  /** Hosts the front-end challenge never applies to — the zone's own infrastructure. */
  excludedHosts: readonly string[];
  /** Cell-agent hosts: every request to them skips the Managed Ruleset. */
  agentHosts: readonly string[];
  /**
   * 0..5 front-end geo exemptions, already validated and in the signed order. Absent => none, and
   * the front-end rule is byte-identical to the text before hub#598.
   */
  frontendGeoExemptions?: readonly WafFrontendGeoExemption[];
  /**
   * agency-orchestrator#176: validated wp-admin country additions (sorted, unique, known ISO codes).
   * They extend ONLY the wp-admin geo allow-list. Absent or empty => the rule text is unchanged.
   */
  wpAdminCountryAdditions?: readonly string[];
  /**
   * agency-orchestrator#176/#206: true when the agency's account list `doubleyoup_wpadmin_allow_ips`
   * exists, so the four protective rules exempt its IPs. Absent or false => no list clause, and
   * every rule text is byte-identical to the text before #206.
   */
  wpAdminIpListReferenced?: boolean;
  /**
   * hub planning/57 §9.3: validated per-site country exceptions, in the signed order. Each lands in the
   * geo rule its `rule` names. Absent or empty => both rule texts are unchanged.
   */
  siteCountryExceptions?: readonly WafSiteCountryException[];
  /**
   * agency-orchestrator#220: true exempts the account list `doubleyoup_cell_egress` from the wp-admin
   * geo rule, the login gate and the front-end geo rule. Absent or false => the rule texts are unchanged.
   */
  cellEgressList?: boolean;
}

/**
 * A verdict, not a throw: actuators in this Worker never throw (they answer ok:false), so a bad state
 * comes back as a reason. An empty list is an edit-time bug (the validator refuses one); an over-long
 * expression is a real input limit.
 */
export type WafRulesVerdict = { ok: true; rules: WafRuleSet } | { ok: false; reason: string };

/**
 * Escape a value for a Cloudflare Rules-language double-quoted string literal. Country codes are
 * constants and hosts are validated DNS names, so this never changes a value — defense in depth.
 */
function escapeRulesString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/** Trim / upper-case / dedupe ISO alpha-2 codes, preserving first-seen order. */
export function normalizeWafCountryCodes(codes: readonly string[]): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of codes) {
    const code = raw.trim().toUpperCase();
    if (code.length === 0) {
      continue;
    }
    if (seen.has(code)) {
      continue;
    }
    seen.add(code);
    normalized.push(code);
  }
  return normalized;
}

/** `{"a" "b"}` — a Rules-language set of quoted values, in the order given. */
function quotedSet(values: readonly string[]): string {
  const quoted = values.map((value) => `"${escapeRulesString(value)}"`);
  return `{${quoted.join(" ")}}`;
}

/** `ip.geoip.country in {"US" "GB"}` — country-set membership (quoted string values). */
function countrySetExpression(codes: readonly string[]): string {
  return `ip.geoip.country in ${quotedSet(codes)}`;
}

/**
 * The EXACT paths BOTH the admin geo-lockdown and the login gate exempt, built once so the two rules
 * cannot drift apart on them.
 *
 * WHY admin-ajax.php is exempt from an "admin" rule: despite living under /wp-admin/ it serves
 * FRONT-END functionality in most themes and plugins — contact forms, add-to-cart, search filters,
 * load-more. Blocking or challenging it breaks ordinary visitors on the PUBLIC site, silently and
 * half-way (the page renders, the interactions fail). It is not an admin surface in practice.
 *
 * WHY the password-strength-meter files are exempt: WordPress core serves them from /wp-admin/js/, but
 * front-end plugins enqueue them. WooCommerce loads password-strength-meter.min.js on cart, checkout
 * and my-account. A shopper has no clearance cookie, and a `<script>` load cannot solve a managed
 * challenge, so the gate left the strength meter broken and the page threw a JS error (145 challenges
 * and 8 geo blocks in 24 h on one agency zone, doubleyoup#881). The un-minified file is what
 * SCRIPT_DEBUG serves.
 *
 * ONLY STATIC FILES MAY BE ADDED TO THIS LIST. Every entry is an EXACT path (a set membership test is
 * equality, never a prefix), and never a `.php` path other than admin-ajax.php: a script that runs
 * code is an attack surface, a static core file is not. /wp-login.php is never exempt.
 *
 * Every path is still covered by the country BLOCK rule, which runs FIRST, so a blocked country gets
 * none of them — and by the front-end challenge, like every other front-end request.
 */
const WP_ADMIN_EXEMPT_PATHS: readonly string[] = [
  "/wp-admin/admin-ajax.php",
  "/wp-admin/js/password-strength-meter.js",
  "/wp-admin/js/password-strength-meter.min.js",
];

function wpAdminExemptPathsClause(): string {
  return `not (http.request.uri.path in ${quotedSet(WP_ADMIN_EXEMPT_PATHS)})`;
}

/**
 * The site country exception clauses of one geo rule (hub planning/57 §9.3), in the GIVEN order (the
 * validator demands a sorted list, so sorting here would hide a caller bug): for each exception whose
 * `rule` is `ruleName`, ` and not (lower(http.host) eq "<host>" and ip.geoip.country in {...})`. An
 * exception only SPARES visitors; it never blocks anything the rule did not block. "" when none apply,
 * so the rule text stays byte-identical. `lower()` because http.host keeps the client's case (A10).
 */
function siteCountryExceptionClauses(
  exceptions: readonly WafSiteCountryException[],
  ruleName: WafSiteCountryException["rule"],
): string {
  let clauses = "";
  for (const exception of exceptions) {
    if (exception.rule !== ruleName) {
      continue;
    }
    const host = escapeRulesString(exception.host);
    clauses += ` and not (lower(http.host) eq "${host}" and ${countrySetExpression(exception.countries)})`;
  }
  return clauses;
}

/** The uniform country-BLOCK expression. Null for an empty set (CF rejects `{}`; it means "block nothing"). */
export function wafCountryBlockExpression(codes: readonly string[], ipListReferenced = false): string | null {
  const normalized = normalizeWafCountryCodes(codes);
  if (normalized.length === 0) {
    return null;
  }
  let expression = countrySetExpression(normalized);
  // agency-orchestrator#206: the agency's own IP list is exempt from every platform rule.
  if (ipListReferenced) {
    expression += WPADMIN_ALLOW_IP_LIST_EXEMPTION;
  }
  return expression;
}

/**
 * The WordPress admin/login geo-lockdown expression. Null for an empty set (CF rejects `{}`, and here
 * it would BLOCK the admin surface from everywhere — an allow-list of nobody).
 *
 * THE PREFIX HAS NO TRAILING SLASH — `starts_with(path, "/wp-admin")` — and that DIFFERS from the
 * login gate below, which uses `"/wp-admin/"` WITH the slash. Do NOT "harmonise" them:
 *   - here the bare `/wp-admin` (no slash) must match. WordPress 301s it to `/wp-admin/`, and that
 *     redirect should not be reachable from a non-allow-listed country. With a trailing slash in
 *     the prefix, bare `/wp-admin` would fall out of the rule entirely and reopen the hole.
 *   - the login gate wants the opposite: it challenges the admin AREA, and the bare path is just a
 *     redirect to a page this rule already covers.
 *
 * It was `contains "/wp-admin"` until 2026-10-04. `contains` matched the substring ANYWHERE, so an
 * ordinary article at `/docs/wp-admin-tips/` was BLOCKED for every visitor outside the allow-list.
 * `starts_with` is strictly narrower (every path it matches, `contains` matched too) and it still
 * catches bare `/wp-admin`. It would lose a WordPress install BELOW the docroot root
 * (`/blog/wp-admin/`), but the platform cannot produce one: core is installed AT the docroot with a
 * path-less `--url`, an import rsyncs only `wp-content/` into that docroot, and a multisite dump is
 * refused outright.
 */
export function wafWpAdminGeoExpression(
  codes: readonly string[],
  ipListReferenced = false,
  siteCountryExceptions: readonly WafSiteCountryException[] = [],
  cellEgressList = false,
): string | null {
  const normalized = normalizeWafCountryCodes(codes);
  if (normalized.length === 0) {
    return null;
  }
  let expression =
    `(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ` +
    `and ${wpAdminExemptPathsClause()} ` +
    `and not (${countrySetExpression(normalized)})`;
  // agency-orchestrator#176: the agency's own IP list, only when the account holds it (Cloudflare
  // refuses a rule that names a list that does not exist).
  if (ipListReferenced) {
    expression += WPADMIN_ALLOW_IP_LIST_EXEMPTION;
  }
  expression += siteCountryExceptionClauses(siteCountryExceptions, "wpadmin");
  // A chain of `and` terms, so the exemption can be appended as it is.
  if (cellEgressList) {
    expression += CELL_EGRESS_EXEMPTION;
  }
  return expression;
}

/**
 * The wp-admin allow-list (agency-orchestrator#176): the baseline countries in their own order, then
 * each addition the baseline does not already hold, in the additions' (sorted) order. With no
 * additions this is the baseline itself, so the rule text stays byte-identical.
 */
export function wpAdminAllowCountries(baselineCountries: readonly string[], additions: readonly string[]): string[] {
  const countries = [...baselineCountries];
  for (const addition of additions) {
    if (countries.includes(addition)) {
      continue;
    }
    countries.push(addition);
  }
  return countries;
}

/**
 * The edge login-gate expression: managed-challenge the WP login/admin surface. The exemptions are
 * deliberately structured so the ACTUAL login endpoint (/wp-login.php) is challenged UNCONDITIONALLY
 * — Cloudflare cannot validate a WordPress session, so ANY cookie/query-based exemption there is
 * forgeable by an attacker and would defeat the whole gate. So:
 *
 *  - /wp-login.php  -> challenge with NO forgeable exemptions (the unbypassable brute-force gate).
 *    The one exemption (agency-orchestrator#206) is the agency's own account IP list
 *    `doubleyoup_wpadmin_allow_ips`, when it exists: a source IP cannot be forged the way a cookie,
 *    a header or a user agent can, so it does not reopen the gate to an attacker.
 *  - /wp-admin/*    -> challenge, EXCEPT admin-ajax.php (front-end AJAX for most themes and plugins) and the
 *    password-strength-meter static files (front-end plugins enqueue them; see WP_ADMIN_EXEMPT_PATHS).
 *    There is NO logged-in-cookie exemption any more (doubleyoup#759): anyone can send a
 *    `wordpress_logged_in_*` cookie, so it spared forgers as well as admins. A logged-in admin now
 *    meets the managed challenge on /wp-admin/ too; Cloudflare's clearance cookie then spares them
 *    for its lifetime, so the cost is one challenge per session, not one per page.
 *
 * THE PREFIX HAS A TRAILING SLASH — `starts_with(path, "/wp-admin/")` — and that DIFFERS from the
 * admin geo rule above, which uses `"/wp-admin"` WITHOUT it. Do NOT "harmonise" them: this rule
 * gates the admin AREA, and bare `/wp-admin` is only a 301 to `/wp-admin/`, which IS gated. The geo
 * rule needs the bare path too, because there the redirect itself must not be reachable.
 *
 * With the IP list referenced, the whole `A or B` is wrapped in parentheses before the exemption is
 * appended: the Rules language binds `and` tighter than `or`, so a bare ` and not (...)` would exempt
 * the listed IPs from the /wp-admin/ branch only and leave /wp-login.php challenged.
 */
export function wafLoginGateExpression(ipListReferenced = false, cellEgressList = false): string {
  const surfaceTest = [
    // The login endpoint itself: challenged unconditionally (no forgeable exemption).
    '(http.request.uri.path eq "/wp-login.php")',
    "or",
    // The admin area: challenged, but spare AJAX and the exempt static files. The clause is the SAME
    // builder the geo rule uses, so the two exemptions cannot drift apart.
    '(starts_with(http.request.uri.path, "/wp-admin/")',
    `and ${wpAdminExemptPathsClause()})`,
  ].join(" ");
  if (!ipListReferenced && !cellEgressList) {
    return surfaceTest;
  }
  // agency-orchestrator#206 and #220: the test is `A or B`, and `and` binds tighter than `or`, so it
  // is wrapped once, first. Without the parentheses an exemption would spare /wp-admin/ only. Both
  // exemptions are by IP (an account list), never by a forgeable cookie or header. The agency list
  // comes before the cell egress list, the same order as in the wp-admin geo rule.
  let expression = `(${surfaceTest})`;
  if (ipListReferenced) {
    expression += WPADMIN_ALLOW_IP_LIST_EXEMPTION;
  }
  if (cellEgressList) {
    expression += CELL_EGRESS_EXEMPTION;
  }
  return expression;
}

/**
 * The front-end geo expression. The country clause and the host clause are the live syd text; the
 * category clause (hub#997) now exempts three verified categories, so it no longer matches the
 * historical live rule byte for byte. The media clause is the per-site MEDIA exemption. Media hosts are `<slug>-media.<zone>` (app's
 * agencyMediaHostFor, hub#43): one per site, so listing them would mean a re-run per new site. A
 * subresource request (an image on a page) cannot solve a challenge, so without this clause every
 * image on a site would break for a visitor outside the allow-list. The suffix keeps the leading "-",
 * so it cannot match the zone apex or a host such as `media.<zone>` (those are listed explicitly when
 * they are infrastructure).
 *
 * After the media clause comes one clause per per-zone exemption (hub#598), in the GIVEN order: the
 * validator already demands a strictly ascending list, so sorting here would hide a caller bug.
 * With no exemptions nothing is appended. The cookie test is not authentication (see the header).
 * The agency IP list exemption (agency-orchestrator#206) comes last, only when the list exists.
 */
export function wafFrontendGeoExpression(
  allowCountries: readonly string[],
  excludedHosts: readonly string[],
  zone: string,
  exemptions: readonly WafFrontendGeoExemption[] = [],
  siteCountryExceptions: readonly WafSiteCountryException[] = [],
  ipListReferenced = false,
  cellEgressList = false,
): string {
  let expression =
    `not (${countrySetExpression(allowCountries)}) ` +
    // Verified bot categories pass the front-end challenge only (hub#997). This is not a skip of the
    // admin rules or the login gate, and the category comes from Cloudflare, never from a user agent.
    'and not (cf.verified_bot_category in {"Search Engine Crawler" "AI Assistant" "AI Search"}) ' +
    `and not (http.host in ${quotedSet(excludedHosts)}) ` +
    `and not ends_with(http.host, "-media.${escapeRulesString(zone)}")`;
  for (const exemption of exemptions) {
    const host = escapeRulesString(exemption.host);
    const cookie = escapeRulesString(exemption.cookie);
    expression += ` and not (http.host eq "${host}" and http.cookie contains "${cookie}=")`;
  }
  expression += siteCountryExceptionClauses(siteCountryExceptions, "frontend");
  if (ipListReferenced) {
    expression += WPADMIN_ALLOW_IP_LIST_EXEMPTION;
  }
  // A chain of `and` terms, so the exemption can be appended as it is.
  if (cellEgressList) {
    expression += CELL_EGRESS_EXEMPTION;
  }
  return expression;
}

/**
 * The agent skip expression: EVERY request to a cell-agent host, whatever the path (review H1). The
 * agent hosts serve no WordPress, so there is nothing on them for the Managed Ruleset to protect, and
 * the agents' endpoints all carry the command bodies it blocks. One form for any number of hosts (an
 * agency cell has three agents: web, file and gateway).
 */
export function wafExecSkipExpression(agentHosts: readonly string[]): string {
  return `(http.host in ${quotedSet(agentHosts)})`;
}

/** Build all five rule bodies. `enabled:false` keeps every rule but switches the four protections off. */
export function buildEdgeWafRules(input: WafRuleInput): WafRulesVerdict {
  const ipListReferenced = input.wpAdminIpListReferenced === true;
  const countryBlockExpression = wafCountryBlockExpression(WAF_BLOCK_COUNTRIES, ipListReferenced);
  if (countryBlockExpression === null) {
    return { ok: false, reason: "the country-block list resolved to an empty set" };
  }
  const allowCountries = normalizeWafCountryCodes(WAF_ALLOW_COUNTRIES);
  // The country additions reach the wp-admin rule ONLY; the front-end rule keeps `allowCountries`.
  // The IP list (agency-orchestrator#206) reaches all four protective rules.
  const wpAdminCountries = wpAdminAllowCountries(allowCountries, input.wpAdminCountryAdditions ?? []);
  const siteCountryExceptions = input.siteCountryExceptions ?? [];
  // agency-orchestrator#220: the country block (RU/CN/KP) and the agent skip never get it: a cell never
  // egresses from a blocked country, and a skip rule exempts nothing from a challenge.
  const cellEgressList = input.cellEgressList === true;
  const wpAdminGeoExpression = wafWpAdminGeoExpression(
    wpAdminCountries,
    ipListReferenced,
    siteCountryExceptions,
    cellEgressList,
  );
  if (wpAdminGeoExpression === null) {
    return { ok: false, reason: "the allow-list resolved to an empty set" };
  }
  if (input.excludedHosts.length === 0) {
    return { ok: false, reason: "excludedHosts is empty (Cloudflare rejects an empty set)" };
  }
  if (input.agentHosts.length === 0) {
    return { ok: false, reason: "agentHosts is empty — there is no cell-agent host to exempt" };
  }
  let frontendGeoExemptions: readonly WafFrontendGeoExemption[] = [];
  if (input.frontendGeoExemptions !== undefined) {
    frontendGeoExemptions = input.frontendGeoExemptions;
  }

  const rules: WafRuleSet = {
    countryBlock: {
      description: WAF_COUNTRY_BLOCK_DESCRIPTION,
      expression: countryBlockExpression,
      action: "block",
      enabled: input.enabled,
    },
    wpAdminGeo: {
      description: WAF_WPADMIN_GEO_DESCRIPTION,
      expression: wpAdminGeoExpression,
      action: "block",
      enabled: input.enabled,
    },
    loginGate: {
      description: WAF_LOGIN_GATE_DESCRIPTION,
      expression: wafLoginGateExpression(ipListReferenced, cellEgressList),
      action: "managed_challenge",
      enabled: input.enabled,
    },
    frontendGeo: {
      description: WAF_FRONTEND_GEO_DESCRIPTION,
      expression: wafFrontendGeoExpression(
        allowCountries,
        input.excludedHosts,
        input.zone,
        frontendGeoExemptions,
        siteCountryExceptions,
        ipListReferenced,
        cellEgressList,
      ),
      action: "managed_challenge",
      enabled: input.enabled,
    },
    execSkip: {
      description: WAF_EXEC_SKIP_DESCRIPTION,
      expression: wafExecSkipExpression(input.agentHosts),
      action: "skip",
      action_parameters: { phases: [WAF_MANAGED_PHASE] },
      // Always on, even in a rollback: it keeps the cell-agent working (see the header, rule 5).
      enabled: true,
    },
  };

  for (const rule of edgeWafRulesInOrder(rules)) {
    if (rule.expression.length > WAF_EXPRESSION_MAX_LENGTH) {
      return {
        ok: false,
        reason:
          `rule "${rule.description}" would be ${rule.expression.length} characters, over Cloudflare's ` +
          `${WAF_EXPRESSION_MAX_LENGTH}-character expression limit — shorten the host lists or the site country exceptions`,
      };
    }
  }
  return { ok: true, rules };
}

/** The five rules in APPLY order — strictest first (see the header: order is the policy). */
export function edgeWafRulesInOrder(rules: WafRuleSet): WafRule[] {
  return [rules.countryBlock, rules.wpAdminGeo, rules.loginGate, rules.frontendGeo, rules.execSkip];
}

/**
 * The expression of our Managed Ruleset execute rule: every request (`true`), or, when the agency's
 * IP list exists, every request except the listed IPs (agency-orchestrator#206).
 */
export function managedRulesetExecuteExpression(ipListReferenced = false): string {
  if (!ipListReferenced) {
    return "true";
  }
  return `true${WPADMIN_ALLOW_IP_LIST_EXEMPTION}`;
}

/** The execute rule that deploys the Cloudflare Managed Ruleset zone-wide with its default actions. */
export function buildManagedRulesetExecuteRule(ipListReferenced = false): Record<string, unknown> {
  return {
    description: MANAGED_RULESET_RULE_DESCRIPTION,
    expression: managedRulesetExecuteExpression(ipListReferenced),
    action: "execute",
    action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID },
    enabled: true,
  };
}

/** The parts of an existing Cloudflare rule the drift check reads. */
export interface ExistingWafRule {
  action?: string;
  expression?: string;
  enabled?: boolean;
  action_parameters?: unknown;
}

/** True for an absent, null or `{}` action_parameters — what a block/challenge rule carries. */
function isEmptyActionParameters(value: unknown): boolean {
  if (value === undefined || value === null) {
    return true;
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  return Object.keys(value).length === 0;
}

/**
 * True when the live rule differs from the desired one in anything we own: action, expression,
 * enabled, or action_parameters. A match means the upsert does nothing. For the four rules without
 * action_parameters, any NON-empty value on the live rule is drift (someone added a custom response);
 * for the skip rule the parameters must be equal. Cloudflare's own extra fields (`id`, `ref`,
 * `version`, `logging`, ...) are not ours and are never compared.
 */
export function wafRuleDrifted(existing: ExistingWafRule, desired: WafRule): boolean {
  if (existing.action !== desired.action) {
    return true;
  }
  if (existing.expression !== desired.expression) {
    return true;
  }
  if (existing.enabled !== desired.enabled) {
    return true;
  }
  if (desired.action_parameters === undefined) {
    return !isEmptyActionParameters(existing.action_parameters);
  }
  return !jsonValuesEqual(existing.action_parameters, desired.action_parameters);
}
