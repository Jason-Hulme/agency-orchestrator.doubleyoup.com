// The "edge page cache" Cache Rules — the Worker's OWN builder for the `cache-rule-upsert` op.
//
// The platform never sends this Worker an expression or action_parameters: it sends only a host
// suffix, a TTL and an on/off switch (dispatch-params.ts::validateCacheRuleUpsertParams), and THIS
// module turns them into the full rules. That keeps the platform's authority narrow (Direction-B,
// fail-closed): the most a signed job can do is switch a fixed, WordPress-safe pair of page-cache
// rules on or off for the zone's WordPress sites — its `*-production.<zone>` routing hosts and the
// customer domains onboarded onto the zone as Cloudflare-for-SaaS custom hostnames (see
// "WHICH HOSTS" below). The host set is derived HERE from the suffix; the job cannot widen it.
//
// ── TWIN of the orchestrator's src/edge-cache-rule.ts ──────────────────────────────────
// The orchestrator applies the SAME rules to the platform zone (doubleyoup.com). Keep both
// expressions and both action_parameters byte-identical across the two copies, or platform sites
// and agency sites cache different paths.
//
// RESPECT-ORIGIN, NOT FORCE-CACHE. The cache rule's edge_ttl mode is `bypass_by_default`: Cloudflare
// caches a response ONLY when the origin sends a cacheable Cache-Control (`public, s-maxage=N`),
// and skips the cache entirely when the origin sends none. The origin side is the platform's
// per-site nginx edge-cache snippet on the cell (with the `doubleyoup-edge-cache` mu-plugin as the
// WordPress-state backstop): it marks a genuinely anonymous 200 HTML page `public` and everything
// else `private, no-store`, and never marks a response carrying a Set-Cookie as public. Only the
// origin knows the real login/session/cart state and the real slugs. (`respect_origin` was
// deliberately NOT chosen: with no Cache-Control from the origin it caches for Cloudflare's
// DEFAULT edge TTL — a force-cache of every header-less response.)
//
// WHY TWO RULES — storing vs SERVING. Excluding cookie-bearing requests from the cache rule only
// stops THEIR responses from being stored; Cloudflare's default cache key ignores cookies, so a
// shopper with a cart cookie (or a logged-in admin, or a returning commenter) requesting a URL an
// anonymous visitor already got stored would be SERVED that anonymous copy. The BYPASS rule closes
// that: a personal-cookie request for an HTML page on the host is `cache: false` (neither served
// from nor stored to the cache). The two expressions are MUTUALLY EXCLUSIVE on the cookie clause,
// so exactly one rule ever matches a request and their order in the ruleset does not matter.
//
// The cache rule's path/query/cookie exclusions are DEFENSE IN DEPTH for STORING only; serving an
// already-stored copy is the bypass rule's job (above). The browser TTL follows the origin.
//
// ── WHICH HOSTS (edgeCacheHostClause) ──────────────────────────────────────────────────
//
// A customer domain (`customer.example.org`) is onboarded as a Cloudflare-for-SaaS CUSTOM HOSTNAME on
// the agency's zone, NOT as a DNS record in it. For a non-O2O custom hostname Cloudflare applies the
// SaaS PROVIDER's zone settings to the traffic, so a Cache Rule on THIS zone is what governs
// customer-domain traffic — one rule covers every custom hostname the zone will ever carry, with no
// per-domain re-apply. (Under O2O the customer's own zone settings win instead, so our rule simply
// does not take effect there: no cache, no risk.) The host clause is therefore a two-arm OR:
//
//   ends_with(http.host, "-production.<zone>")        <- the internal routing hosts, and
//   or ( not http.host contains ".<zone>"             <- a FOREIGN domain: a custom hostname
//        and http.host ne "<zone>"                    <- ...but not the zone apex
//        and not starts_with(http.host, "media.") )   <- ...and not a branded media host
//
// WHY "NOT IN THIS ZONE" IS A SAFE STAND-IN FOR "IS A CUSTOM HOSTNAME". Only two kinds of hostname
// ever reach a zone's rulesets: a (proxied) DNS record IN the zone, and a custom hostname ON the
// zone. The first arm's exclusions remove the first kind, so what is left is the second kind — the
// customer domains the platform onboarded. A stranger cannot register a custom hostname on the
// agency's zone, and a bare CNAME to its fallback origin without one is refused by Cloudflare
// (error 1014) before any ruleset runs.
//
// THE THREE EXCLUSIONS, each load-bearing:
//   - `not http.host contains ".<zone>"` removes every in-zone host — the agency's own tooling and,
//     importantly, its CF-for-SaaS fallback-origin and cell-origin hosts. Deliberately `contains`
//     and not `ends_with`: a decorated form of an in-zone host (a trailing-dot FQDN) still contains
//     ".<zone>" and so still fails CLOSED, where `ends_with` would let it through. The cost is that
//     a foreign domain embedding ".<zone>" as a substring is never cached; the failure direction is
//     "not cached", not "wrongly cached".
//   - `http.host ne "<zone>"` is the APEX TRAP: `example.com` does not contain ".example.com", so
//     without this clause the zone apex — the AGENCY's own marketing site, which the platform may
//     not even host — would start being cached.
//   - `not starts_with(http.host, "media.")` keeps BRANDED MEDIA hosts out. `media.<domain>` is an
//     exact platform convention, and those hosts are served by the media Worker out of R2 — a
//     different origin that never signs up to this rule's Cache-Control contract. There is nothing
//     to win: media objects carry real file extensions, so the extension clause already skips them.
//
// WHAT STOPS A MISTAKE HERE FROM CACHING SOMETHING PERSONAL: `bypass_by_default` + the origin. Even
// if some host did slip past these exclusions, Cloudflare stores NOTHING unless that host's origin
// answered with a cacheable Cache-Control. The host clause is scoping; the origin is the guarantee.
//
// CASE: Cloudflare does NOT lowercase `http.host` (its docs recommend `lower(http.host)` for
// case-insensitive matching), and every clause here is case-sensitive. A mixed-case Host on an
// in-zone host would therefore escape the exclusions. `lower()` is not used because it is unproven
// in this phase on these zones and a rejected expression blocks the whole apply; the origin veto
// above bounds the consequence to "a public page gets cached", not "a personal page gets cached".
//
// `edgeTtlSeconds` still arrives in the signed op (validated 60..3600) for wire compatibility, but
// it no longer lands in a rule: the edge TTL is the origin's s-maxage.
//
// PURE: no fetch, no Node APIs — unit-tested in test/dispatch.test.ts.

import {
  EDGE_CACHE_TTL_MAX_SECONDS,
  EDGE_CACHE_TTL_MIN_SECONDS,
  edgeCacheZoneFromHostSuffix,
} from "./dispatch-params.js";

/** The stable identity of our CACHE rule — the upsert finds it by this description on every run. */
export const EDGE_CACHE_RULE_DESCRIPTION = "doubleyoup: edge page cache";

/** The stable identity of our BYPASS rule (personal-cookie requests are never served a shared copy). */
export const EDGE_CACHE_BYPASS_RULE_DESCRIPTION = "doubleyoup: edge page cache (bypass personal cookies)";

/** The descriptions of OUR rules — anything else in the cache-settings phase is somebody else's. */
export const EDGE_CACHE_RULE_DESCRIPTIONS: readonly string[] = [EDGE_CACHE_BYPASS_RULE_DESCRIPTION, EDGE_CACHE_RULE_DESCRIPTION];

/** The Cloudflare ruleset phase that holds Cache Rules. */
export const EDGE_CACHE_PHASE = "http_request_cache_settings";

// Paths that are per-user or state-changing in WordPress / WooCommerce: never cache them.
// `/wc-api` is WooCommerce's payment-gateway callback endpoint: a cached answer there is a
// correctness bug, not just a personalization one. (`/wp-json/wc` is covered by `/wp-json`.)
//
// DECIDED — deliberately NOT added, although WP Engine's default exclusions have them (so nobody
// "completes" the parity later):
//   - page names `store` / `check-out`: a shop archive at /store is high-traffic and exactly what we
//     want cached; a real cart-holder is already caught by the cookie bypass. Keeping these
//     cacheable is a deliberate improvement over WP Engine, not an oversight.
//   - `/coupon`, `/products-compare`: plugin-specific paths, not core WooCommerce; a speculative
//     path costs hit rate for no proven benefit.
// The better long-term play for Woo personalization is WP Engine's own recommended pattern: render
// the variants into the cached HTML and let client-side JS pick one from the cookie, so the page
// stays cacheable instead of bypassed. That is a per-site theme change, not something this layer
// can do.
const EDGE_CACHE_EXCLUDED_PATH_PREFIXES = [
  "/wp-admin",
  "/wp-login.php",
  "/wp-json",
  "/xmlrpc.php",
  "/wp-cron.php",
  "/cart",
  "/checkout",
  "/my-account",
  "/wc-api",
];

// Query fragments that mark a preview or a cart action: never cache them.
const EDGE_CACHE_EXCLUDED_QUERY_FRAGMENTS = ["preview=", "add-to-cart", "wc-ajax"];

// ── TRACKING QUERY PARAMETERS (utm_*, gclid, fbclid, _hsenc, ...) — DECIDED hub#747, orchestrator#429 ──
//
// THE PROBLEM. Cloudflare's default cache key is the FULL URL including the query string, so `/post/`
// reached from twelve ad creatives is twelve cache objects, each filled from PHP once. Normalising the
// tracking parameters out of the request before the cache lookup turns most of those MISSes into hits.
//
// THE DESIGN (Shape A: on by default, per-site opt-out; buildTrackingParamRules below, the
// `tracking-param-rule-upsert` op). Three Transform Rules per zone, all built from ONE list
// (TRACKING_QUERY_PARAMETERS). The orchestrator holds the twin of this builder for the platform zone;
// the two must give the same text:
//   1. a URL rewrite in `http_request_transform` that removes the listed parameters with
//      `remove_query_args()`: a plain function, no regex, so it is writable on every plan. It runs
//      ahead of the cache-settings phase and the cache lookup, so the cache object is the stripped URL
//      (the orchestrator's live proof script checks exactly this before any customer zone gets the rules);
//   2. for verified bots only (Jason, 2026-12-03), the same rewrite plus `add-to-cart`, so a crawler that
//      follows add-to-cart links lands on the cached page. No block, no 403;
//   3. a response-header rewrite in `http_response_headers_transform` that puts the original query back
//      on a redirect's Location. Without it, WordPress's canonical redirect (no trailing slash -> slash)
//      would answer the STRIPPED URL and the browser would lose the parameters for good.
// The match side of rules 1 and 3 is the cache rule's own request side (same host, page, path, query
// and cookie clauses, from the same arrays), so the strip never touches a request the cache would not
// store anyway. A site that reads tracking parameters on the SERVER (form population from the query
// string, a plugin that stamps a UTM onto an order) is listed in `excludedHosts`: its hosts are left out
// of rules 1 and 3 and keep their full query. Browser JS is unaffected either way: a rewrite never
// changes the browser's URL, so GA/GTM still read the parameters from window.location.
//
// The match test is NOT one `contains` per name: 34 of them would not fit Cloudflare's 4096-character
// expression limit next to the host list. It is one `contains` per shared prefix (utm_, hsa_, gad_) plus
// `contains "<name>="` for every other name (13 tests). A wider match is harmless: every
// remove_query_args() call lists the exact 34 names, so a name that is not on the list is never removed.
//
// WHY NOT the other options (checked against Cloudflare's docs, 2026-10-05):
//   - Cache Rules -> Cache Key -> Query String: the clean fix (changes only the cache key, the origin
//     still sees every parameter), but Cloudflare's per-plan table lists it as Enterprise only.
//   - nginx: it is the ORIGIN; the cache key is built at the edge before the request reaches us.
//   - Cache Rules -> Cache Key -> "Sort query string" (`cache_key.ignore_query_strings_order`). Available
//     on ALL plans, and DELIBERATELY NOT TAKEN. It only merges URLs that differ in param ORDER, and ad
//     platforms emit a fixed order, so the real gain is near zero — while it would merge `?a=1&a=2` with
//     `?a=2&a=1`, which PHP resolves to DIFFERENT values of $_GET['a']. A near-zero win is not worth any
//     chance of serving one page's HTML for another's URL.

// Cookies that mark a visitor whose pages are personal (logged in, unlocked a password post, left
// a comment, or has a WooCommerce cart/session). The cache rule REFUSES these requests (never store
// for them) and the bypass rule CLAIMS them (never serve them a stored copy) — the same list on both
// sides is what makes the two rules mutually exclusive. Keep it NARROW: only cookies that mark
// server-rendered personalized state. (Cloudflare's `contains` is case-sensitive: exact case.)
//
// DECIDED — PHPSESSID is deliberately NOT a bypass cookie (WP Engine ignores it too). It carries a
// unique per-visitor ID, so bypassing on it would hand ZERO cache to every session-carrying visitor.
// It is safe to leave out because the STORE side already refuses the leak: the response that starts
// a PHP session carries a Set-Cookie, so the origin marks it `private, no-store` and nothing is stored.
// `wordpress_sec_` is also absent: a logged-in visitor always carries `wordpress_logged_in_` too.
//
// DECIDED 2026-10-05 — `woocommerce_items_in_cart` is deliberately NOT here any more, so that an
// EMPTY cart keeps its cache. WP Engine value-matches `woocommerce_items_in_cart=[1-9]+`: a visitor
// whose cart is empty still gets cached pages. Cloudflare's `contains` cannot look at a cookie's
// value, and the `matches` operator that could needs a Business plan (the platform zone is Pro), so
// the choice at the edge is "bypass every value, including 0" or "do not look at this cookie at
// all". Neither edge rule needs to look at it:
//   - SERVING: WooCommerce writes `woocommerce_items_in_cart` and `woocommerce_cart_hash` in the
//     SAME call (WC_Cart_Session::set_cart_cookies) and clears both in the same call, so a visitor
//     who has anything in their cart always carries the cart hash too — which is still in this
//     list. Dropping the counter costs the bypass rule nothing.
//   - STORING: the origin makes the precise decision. The cell's nginx map value-matches
//     `(^|;\s*)woocommerce_items_in_cart=[1-9]` and the `doubleyoup-edge-cache` mu-plugin applies
//     the same test in PHP, so a real cart is still never marked public.
// Keeping it here would have meant the edge bypassed an empty-cart visitor the origin was happy to
// serve from cache — i.e. the WP Engine behaviour we are trying to beat.
const EDGE_CACHE_PERSONAL_COOKIE_FRAGMENTS = [
  "wordpress_logged_in_",
  "wp-postpass_",
  "comment_author_",
  "wp_woocommerce_session_",
  "woocommerce_cart_hash",
  // WP Engine parity for WooCommerce: both are Woo-only, so a non-Woo site never carries them and
  // loses no cache hits. `store_notice` is Woo's dismissed-store-notice cookie (`store_notice<id>`).
  "woocommerce_recently_viewed",
  "store_notice",
];

/** The rule body Cloudflare's ruleset API takes (POST/PATCH of one rule). */
export interface EdgeCacheRule {
  description: string;
  expression: string;
  action: "set_cache_settings";
  action_parameters: Record<string, unknown>;
  enabled: boolean;
}

/** Both rules for one zone. Apply `bypass` first so a fresh ruleset lists it first (cosmetic — see header). */
export interface EdgeCacheRuleSet {
  bypass: EdgeCacheRule;
  cache: EdgeCacheRule;
}

export interface EdgeCacheRuleInput {
  /** "-production." + the zone, e.g. "-production.example.com". */
  hostSuffix: string;
  edgeTtlSeconds: number;
  /** Absent => true. false keeps BOTH rules but disables them. */
  enabled?: boolean;
}

/**
 * A verdict, not a throw: actuators in this Worker never throw (they answer ok:false), so a bad
 * input comes back as a reason. The validator has already rejected bad input before actuation, so
 * the ok:false branch is defense in depth.
 */
export type EdgeCacheRulesVerdict = { ok: true; rules: EdgeCacheRuleSet } | { ok: false; reason: string };

/**
 * Clamp an edge TTL to the allowed range (whole seconds). Returns null for a non-finite value,
 * which has no meaningful clamp.
 */
export function clampEdgeCacheTtl(seconds: number): number | null {
  if (!Number.isFinite(seconds)) {
    return null;
  }
  const wholeSeconds = Math.round(seconds);
  if (wholeSeconds < EDGE_CACHE_TTL_MIN_SECONDS) {
    return EDGE_CACHE_TTL_MIN_SECONDS;
  }
  if (wholeSeconds > EDGE_CACHE_TTL_MAX_SECONDS) {
    return EDGE_CACHE_TTL_MAX_SECONDS;
  }
  return wholeSeconds;
}

/**
 * The host clause both rules share: an internal `<slug>-production.<zone>` routing host, OR a
 * foreign domain on the zone (a Cloudflare-for-SaaS custom hostname = a customer domain), with the
 * zone apex and the branded media hosts carved back out. See "WHICH HOSTS" in the header for why
 * each exclusion is there and why `contains` rather than `ends_with`.
 *
 * Both `hostSuffix` and `zone` must already be validated (they land inside quoted Rules-language
 * strings).
 */
export function edgeCacheHostClause(hostSuffix: string, zone: string): string {
  const internalProductionHost = `ends_with(http.host, "${hostSuffix}")`;
  const notInThisZone = `not http.host contains ".${zone}"`;
  const notTheZoneApex = `http.host ne "${zone}"`;
  const notABrandedMediaHost = 'not starts_with(http.host, "media.")';
  const customHostname = `(${notInThisZone} and ${notTheZoneApex} and ${notABrandedMediaHost})`;
  return `(${internalProductionHost} or ${customHostname})`;
}

/** The clauses both rules share: an HTML-ish page (no extension, .php, .html) on one of our hosts. */
function edgeCachePageOnHostClauses(hostSuffix: string, zone: string): string[] {
  return [edgeCacheHostClause(hostSuffix, zone), '(http.request.uri.path.extension in {"" "php" "html"})'];
}

/** The GET/HEAD method, host and page clauses plus the excluded path prefixes. */
function edgeCacheMethodHostPathClauses(hostSuffix: string, zone: string): string[] {
  const clauses: string[] = ['(http.request.method in {"GET" "HEAD"})', ...edgeCachePageOnHostClauses(hostSuffix, zone)];
  for (const pathPrefix of EDGE_CACHE_EXCLUDED_PATH_PREFIXES) {
    clauses.push(`not starts_with(http.request.uri.path, "${pathPrefix}")`);
  }
  return clauses;
}

/**
 * The cache rule's whole request side: method, host, page, excluded paths, excluded query fragments
 * and no personal cookie. The tracking-parameter rules reuse it, so they never touch a request the
 * cache would not store.
 */
function edgeCacheRequestClauses(hostSuffix: string, zone: string): string[] {
  const clauses = edgeCacheMethodHostPathClauses(hostSuffix, zone);
  for (const queryFragment of EDGE_CACHE_EXCLUDED_QUERY_FRAGMENTS) {
    // nosemgrep: dy-waf-raw-query-or-cookie-exemption -- a cache EXCLUSION, not a ban: the cache key is the full URL, so a page cached under an encoded query is served only for that same URL, and personal pages stay out through the cookie exclusion below.
    clauses.push(`not http.request.uri.query contains "${queryFragment}"`);
  }
  for (const cookieFragment of EDGE_CACHE_PERSONAL_COOKIE_FRAGMENTS) {
    // nosemgrep: dy-waf-raw-query-or-cookie-exemption -- a cache EXCLUSION: a forged cookie only costs a cache miss, and a real personal cookie must never be served from cache.
    clauses.push(`not http.cookie contains "${cookieFragment}"`);
  }
  return clauses;
}

/** The CACHE rule's expression. `hostSuffix` / `zone` must already be validated (safe to quote). */
function edgeCacheExpression(hostSuffix: string, zone: string): string {
  return edgeCacheRequestClauses(hostSuffix, zone).join(" and ");
}

/**
 * The BYPASS rule's expression: an HTML-ish page on the host requested WITH a personal cookie. No
 * method clause (Cloudflare only ever serves GET/HEAD from cache; bypassing the rest is a no-op) and
 * no path/query clauses (a bypass can never be too wide). The extension clause matters: without it a
 * logged-in admin's CSS/JS/images would also bypass the cache, which would be a real slowdown.
 */
function edgeCacheBypassExpression(hostSuffix: string, zone: string): string {
  const cookieClauses = EDGE_CACHE_PERSONAL_COOKIE_FRAGMENTS.map((fragment) => `http.cookie contains "${fragment}"`);
  return [...edgeCachePageOnHostClauses(hostSuffix, zone), `(${cookieClauses.join(" or ")})`].join(" and ");
}

/** Build both rule bodies from the three narrow inputs. */
export function buildEdgeCacheRules(input: EdgeCacheRuleInput): EdgeCacheRulesVerdict {
  // The suffix is embedded inside a quoted Rules-language string, so it must pass the strict
  // "-production.<zone>" grammar first (only [a-z0-9_.-] can reach the expression). The validated
  // ZONE is kept, not discarded: the host clause needs it for the custom-hostname arm, and it
  // carries exactly the same guarantee as the suffix.
  const zone = edgeCacheZoneFromHostSuffix(input.hostSuffix);
  if (zone === null) {
    return { ok: false, reason: `hostSuffix "${input.hostSuffix}" is not "-production." + a lowercase zone name` };
  }
  // The clamp still runs so a non-finite TTL is refused the same way on both twins, even though the
  // value no longer appears in a rule — the origin owns the TTL.
  const edgeTtlSeconds = clampEdgeCacheTtl(input.edgeTtlSeconds);
  if (edgeTtlSeconds === null) {
    return { ok: false, reason: "edgeTtlSeconds must be a finite number" };
  }
  let enabled = true;
  if (input.enabled === false) {
    enabled = false;
  }

  const rules: EdgeCacheRuleSet = {
    bypass: {
      description: EDGE_CACHE_BYPASS_RULE_DESCRIPTION,
      expression: edgeCacheBypassExpression(input.hostSuffix, zone),
      action: "set_cache_settings",
      // Bypass: never serve this request from the cache, never store its response.
      action_parameters: { cache: false },
      enabled,
    },
    cache: {
      description: EDGE_CACHE_RULE_DESCRIPTION,
      expression: edgeCacheExpression(input.hostSuffix, zone),
      action: "set_cache_settings",
      action_parameters: {
        // Eligible for cache — but `bypass_by_default` means Cloudflare stores a response ONLY when
        // the origin's Cache-Control says so, and stores nothing when the origin sends none. No
        // `default` TTL and no status_code_ttl: both belong to override mode; the origin marks
        // every non-200 response `private, no-store` instead.
        cache: true,
        edge_ttl: { mode: "bypass_by_default" },
        browser_ttl: { mode: "respect_origin" },
      },
      enabled,
    },
  };
  return { ok: true, rules };
}

/** The two rules in apply order (bypass first). */
export function edgeCacheRulesInOrder(rules: EdgeCacheRuleSet): EdgeCacheRule[] {
  return [rules.bypass, rules.cache];
}

/**
 * Deep equality for JSON values. Object key ORDER is ignored (Cloudflare may return keys in a
 * different order than we sent them); array order matters.
 */
export function jsonValuesEqual(left: unknown, right: unknown): boolean {
  if (left === right) {
    return true;
  }
  if (Array.isArray(left) || Array.isArray(right)) {
    if (!Array.isArray(left) || !Array.isArray(right)) {
      return false;
    }
    if (left.length !== right.length) {
      return false;
    }
    for (let index = 0; index < left.length; index += 1) {
      if (!jsonValuesEqual(left[index], right[index])) {
        return false;
      }
    }
    return true;
  }
  const leftIsObject = typeof left === "object" && left !== null;
  const rightIsObject = typeof right === "object" && right !== null;
  if (!leftIsObject || !rightIsObject) {
    return false;
  }
  const leftRecord = left as Record<string, unknown>;
  const rightRecord = right as Record<string, unknown>;
  const leftKeys = Object.keys(leftRecord);
  const rightKeys = Object.keys(rightRecord);
  if (leftKeys.length !== rightKeys.length) {
    return false;
  }
  for (const key of leftKeys) {
    if (!Object.prototype.hasOwnProperty.call(rightRecord, key)) {
      return false;
    }
    if (!jsonValuesEqual(leftRecord[key], rightRecord[key])) {
      return false;
    }
  }
  return true;
}

/** The parts of an existing Cloudflare rule the drift check reads. */
export interface ExistingRulesetRule {
  action?: string;
  expression?: string;
  action_parameters?: unknown;
  enabled?: boolean;
}

/**
 * True when the live rule differs from the desired one in anything we own: action, expression,
 * action_parameters or enabled. A match means the upsert does nothing.
 */
export function edgeCacheRuleDrifted(existing: ExistingRulesetRule, desired: EdgeCacheRule): boolean {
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

// ── Tracking-parameter Transform Rules (hub#747, orchestrator#429) ──────────────────────
// See "TRACKING QUERY PARAMETERS" above for the design. TWIN of the orchestrator's builder (the
// platform zone), and app mirrors the two exported limits: change all three together. The
// `tracking-param-rule-upsert` op (actuate.ts) applies these rules to an agency zone.

// The same zone-name grammar as dispatch-params.ts (lowercase, two or more labels). Only [a-z0-9_.-]
// can pass, so a valid host is safe inside a quoted Rules-language string.
const TRACKING_DNS_LABEL = "(?!-)[a-z0-9_-]{1,63}(?<!-)";
const TRACKING_DNS_NAME_RE = new RegExp(`^${TRACKING_DNS_LABEL}(\\.${TRACKING_DNS_LABEL})+$`);
const TRACKING_DNS_NAME_MAX_LENGTH = 253;

/** The 34 tracking parameters the rules remove. The order is the order of every remove_query_args() call. */
export const TRACKING_QUERY_PARAMETERS: readonly string[] = [
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "utm_id",
  "utm_source_platform",
  "utm_creative_format",
  "utm_marketing_tactic",
  "utm_device",
  "utm_dmodel",
  "utm_nooverride",
  "_hsenc",
  "_hsmi",
  "hsa_acc",
  "hsa_cam",
  "hsa_grp",
  "hsa_ad",
  "hsa_src",
  "hsa_net",
  "hsa_ver",
  "hsa_tgt",
  "hsa_kw",
  "hsa_mt",
  "gad_source",
  "gad_campaignid",
  "fbclid",
  "srsltid",
  "gclid",
  "gbraid",
  "wbraid",
  "_gl",
  "mc_cid",
  "mc_eid",
];

/** The shared prefixes the match test checks once each, instead of once for each name. */
export const TRACKING_QUERY_PARAMETER_PREFIXES: readonly string[] = ["utm_", "hsa_", "gad_"];

export const TRACKING_REQUEST_PHASE = "http_request_transform";
export const TRACKING_RESPONSE_PHASE = "http_response_headers_transform";

export const TRACKING_STRIP_RULE_DESCRIPTION = "doubleyoup: strip tracking parameters";
export const TRACKING_BOT_ADD_TO_CART_RULE_DESCRIPTION = "doubleyoup: strip add-to-cart for verified bots";
export const TRACKING_RESTORE_REDIRECT_RULE_DESCRIPTION = "doubleyoup: strip tracking parameters (restore redirect)";

/** The descriptions of OUR three rules, in write order. Anything else in the two phases is somebody else's. */
export const TRACKING_RULE_DESCRIPTIONS: readonly string[] = [
  TRACKING_RESTORE_REDIRECT_RULE_DESCRIPTION,
  TRACKING_BOT_ADD_TO_CART_RULE_DESCRIPTION,
  TRACKING_STRIP_RULE_DESCRIPTION,
];

/** The most hosts one zone may leave out of the strip (the decided cap, hub#747). */
export const TRACKING_EXCLUDED_HOSTS_MAX = 50;

/**
 * The most characters the left-out hosts may take, each host counted as its length + 3 (two quotes and
 * a space). Chosen so the longest rule (the restore-redirect rule) stays at or under
 * TRACKING_EXPRESSION_MAX_LENGTH with a 63-character zone and a full list; a unit test proves it.
 */
export const TRACKING_EXCLUDED_HOSTS_MAX_CHARS = 1700;

/** Cloudflare's limit on one rule expression (the agency Worker's WAF_EXPRESSION_MAX_LENGTH guard). */
export const TRACKING_EXPRESSION_MAX_LENGTH = 4096;

/** The redirect status codes whose Location the restore rule may extend. */
const TRACKING_REDIRECT_STATUS_CODES = [301, 302, 303, 307, 308];

/** The query fragment the bot rule removes in addition to the tracking list. */
const TRACKING_BOT_EXTRA_PARAMETER = "add-to-cart";

/** One Transform Rule body as Cloudflare's ruleset API takes it, plus the phase it lives in. */
export interface TrackingParamRule {
  phase: typeof TRACKING_REQUEST_PHASE | typeof TRACKING_RESPONSE_PHASE;
  description: string;
  expression: string;
  action: "rewrite";
  action_parameters: Record<string, unknown>;
  enabled: boolean;
}

/** The three rules for one zone. */
export interface TrackingParamRuleSet {
  strip: TrackingParamRule;
  botAddToCart: TrackingParamRule;
  restoreRedirect: TrackingParamRule;
}

export interface TrackingParamRuleInput {
  /** "-production." + the zone name. */
  hostSuffix: string;
  /** The hosts of sites that opted out: lowercase DNS names, at most TRACKING_EXCLUDED_HOSTS_MAX. */
  excludedHosts: readonly string[];
  /** false builds the rules switched off (kept in the zone, not deleted). */
  enabled: boolean;
}

export type TrackingParamRuleBuild = { ok: true; rules: TrackingParamRuleSet } | { ok: false; reason: string };

/** True for a lowercase DNS name with at least two labels (the same grammar as a zone name). */
function isLowercaseDnsName(value: string): boolean {
  return value.length <= TRACKING_DNS_NAME_MAX_LENGTH && TRACKING_DNS_NAME_RE.test(value);
}

/** The characters a host list takes in the budget: each host's length + 3. */
export function trackingExcludedHostsChars(hosts: readonly string[]): number {
  let total = 0;
  for (const host of hosts) {
    total += host.length + 3;
  }
  return total;
}

/**
 * The 13 tests of the parameter match, on `field`: one `contains` per shared prefix, and
 * `contains "<name>="` for every name without one of those prefixes.
 */
export function trackingParameterTests(field: string): string[] {
  const tests: string[] = [];
  for (const prefix of TRACKING_QUERY_PARAMETER_PREFIXES) {
    tests.push(`${field} contains "${prefix}"`);
  }
  for (const name of TRACKING_QUERY_PARAMETERS) {
    const coveredByPrefix = TRACKING_QUERY_PARAMETER_PREFIXES.some((prefix) => name.startsWith(prefix));
    if (coveredByPrefix) {
      continue;
    }
    tests.push(`${field} contains "${name}="`);
  }
  return tests;
}

function trackingParameterMatch(field: string): string {
  return `(${trackingParameterTests(field).join(" or ")})`;
}

/** `remove_query_args(http.request.uri.query, <extra names...>, <the 34 names>)`. */
function removeQueryArgsExpression(extraNames: readonly string[]): string {
  const quotedNames: string[] = [];
  for (const name of [...extraNames, ...TRACKING_QUERY_PARAMETERS]) {
    quotedNames.push(`"${name}"`);
  }
  return `remove_query_args(http.request.uri.query, ${quotedNames.join(", ")})`;
}

/** The opt-out clause, or null when no host opted out. `hosts` must already be validated, sorted and de-duplicated. */
function excludedHostsClause(hosts: readonly string[]): string | null {
  if (hosts.length === 0) {
    return null;
  }
  const quotedHosts = hosts.map((host) => `"${host}"`);
  return `not http.host in {${quotedHosts.join(" ")}}`;
}

/** Rule 1 and rule 3 share this: the cache rule's request side plus the opt-out clause. */
function trackingStripRequestClauses(hostSuffix: string, zone: string, hosts: readonly string[]): string[] {
  const clauses = edgeCacheRequestClauses(hostSuffix, zone);
  const optOut = excludedHostsClause(hosts);
  if (optOut !== null) {
    clauses.push(optOut);
  }
  return clauses;
}

function stripRuleExpression(hostSuffix: string, zone: string, hosts: readonly string[]): string {
  const clauses = trackingStripRequestClauses(hostSuffix, zone, hosts);
  clauses.push(trackingParameterMatch("http.request.uri.query"));
  return clauses.join(" and ");
}

/** Rule 2 ignores the opt-out list on purpose (Jason, 2026-12-03): a bot never needs the cart action. */
function botAddToCartRuleExpression(hostSuffix: string, zone: string): string {
  const clauses = edgeCacheMethodHostPathClauses(hostSuffix, zone);
  clauses.push('cf.verified_bot_category ne ""');
  // nosemgrep: dy-waf-raw-query-or-cookie-exemption -- a rewrite for verified bots, not a ban: an encoded add-to-cart only misses the rewrite and reaches the origin as before.
  clauses.push(`http.request.uri.query contains "${TRACKING_BOT_EXTRA_PARAMETER}"`);
  return clauses.join(" and ");
}

/**
 * Rule 3 runs on the response. `http.request.uri.query` is then the REWRITTEN query and
 * `raw.http.request.uri.query` the one the browser sent. It fires only when rule 1 stripped the whole
 * query, so putting the raw query back loses nothing and adds nothing the visitor did not send.
 */
function restoreRedirectRuleExpression(hostSuffix: string, zone: string, hosts: readonly string[]): string {
  const clauses = trackingStripRequestClauses(hostSuffix, zone, hosts);
  clauses.push(trackingParameterMatch("raw.http.request.uri.query"));
  clauses.push('http.request.uri.query eq ""');
  clauses.push(`http.response.code in {${TRACKING_REDIRECT_STATUS_CODES.join(" ")}}`);
  // A Location exists, and it has no query yet: a second "?" would corrupt the URL.
  clauses.push('any(http.response.headers.names[*] eq "location")');
  clauses.push('not any(http.response.headers["location"][*] contains "?")');
  // A verified bot's add-to-cart was removed by rule 2 and must never come back on a redirect.
  // nosemgrep: dy-waf-raw-query-or-cookie-exemption -- narrows a redirect rewrite: a request with add-to-cart in the raw query never gets its query put back, whatever the encoding of the rest.
  clauses.push(`not raw.http.request.uri.query contains "${TRACKING_BOT_EXTRA_PARAMETER}"`);
  return clauses.join(" and ");
}

/** The first refusal of an excluded-host list, or null when the list is fine. */
export function trackingExcludedHostsRefusal(hosts: readonly string[]): string | null {
  for (const host of hosts) {
    if (!isLowercaseDnsName(host)) {
      return `excluded host ${JSON.stringify(host)} is not a lowercase DNS name`;
    }
  }
  const uniqueHosts = new Set(hosts);
  if (uniqueHosts.size > TRACKING_EXCLUDED_HOSTS_MAX) {
    return `${uniqueHosts.size} excluded hosts is more than the limit of ${TRACKING_EXCLUDED_HOSTS_MAX}`;
  }
  const characters = trackingExcludedHostsChars([...uniqueHosts]);
  if (characters > TRACKING_EXCLUDED_HOSTS_MAX_CHARS) {
    return `the excluded hosts take ${characters} characters, more than the limit of ${TRACKING_EXCLUDED_HOSTS_MAX_CHARS}`;
  }
  return null;
}

/** The first rule whose expression is over Cloudflare's limit, as a refusal, or null. */
function trackingExpressionLengthRefusal(rules: TrackingParamRuleSet): string | null {
  for (const rule of [rules.strip, rules.botAddToCart, rules.restoreRedirect]) {
    if (rule.expression.length > TRACKING_EXPRESSION_MAX_LENGTH) {
      return `rule "${rule.description}" has a ${rule.expression.length}-character expression, more than ${TRACKING_EXPRESSION_MAX_LENGTH}`;
    }
  }
  return null;
}

/**
 * Build the three rule bodies, or refuse. Every refusal happens here, before any write: a bad host
 * suffix, a bad or too long host list, or an expression over Cloudflare's limit.
 */
export function buildTrackingParamRules(input: TrackingParamRuleInput): TrackingParamRuleBuild {
  const zone = edgeCacheZoneFromHostSuffix(input.hostSuffix);
  if (zone === null) {
    return { ok: false, reason: `hostSuffix "${input.hostSuffix}" is not "-production." + a lowercase zone name` };
  }
  const hostRefusal = trackingExcludedHostsRefusal(input.excludedHosts);
  if (hostRefusal !== null) {
    return { ok: false, reason: hostRefusal };
  }
  // Sorted and de-duplicated, so the same opt-outs always give the same text and a re-run is a no-op.
  const hosts = [...new Set(input.excludedHosts)].sort();
  const enabled = input.enabled;

  const rules: TrackingParamRuleSet = {
    strip: {
      phase: TRACKING_REQUEST_PHASE,
      description: TRACKING_STRIP_RULE_DESCRIPTION,
      expression: stripRuleExpression(input.hostSuffix, zone, hosts),
      action: "rewrite",
      action_parameters: { uri: { query: { expression: removeQueryArgsExpression([]) } } },
      enabled,
    },
    botAddToCart: {
      phase: TRACKING_REQUEST_PHASE,
      description: TRACKING_BOT_ADD_TO_CART_RULE_DESCRIPTION,
      expression: botAddToCartRuleExpression(input.hostSuffix, zone),
      action: "rewrite",
      // The tracking names too, so the result is the same whichever request rule runs first.
      action_parameters: { uri: { query: { expression: removeQueryArgsExpression([TRACKING_BOT_EXTRA_PARAMETER]) } } },
      enabled,
    },
    restoreRedirect: {
      phase: TRACKING_RESPONSE_PHASE,
      description: TRACKING_RESTORE_REDIRECT_RULE_DESCRIPTION,
      expression: restoreRedirectRuleExpression(input.hostSuffix, zone, hosts),
      action: "rewrite",
      action_parameters: {
        headers: {
          location: {
            operation: "set",
            expression: 'concat(http.response.headers["location"][0], "?", raw.http.request.uri.query)',
          },
        },
      },
      enabled,
    },
  };
  const lengthRefusal = trackingExpressionLengthRefusal(rules);
  if (lengthRefusal !== null) {
    return { ok: false, reason: lengthRefusal };
  }
  return { ok: true, rules };
}

/**
 * The write order: the redirect restore first, then the bot rule, then the strip. While the rules go
 * on one by one, no moment exists where the strip runs without the restore that undoes its effect on
 * a redirect.
 */
export function trackingParamRulesWriteOrder(rules: TrackingParamRuleSet): TrackingParamRule[] {
  return [rules.restoreRedirect, rules.botAddToCart, rules.strip];
}

/** The switch-off order: the reverse of the write order, so the strip goes off before its restore. */
export function trackingParamRulesSwitchOffOrder(rules: TrackingParamRuleSet): TrackingParamRule[] {
  return [rules.strip, rules.botAddToCart, rules.restoreRedirect];
}

const TRACKING_FREE_PLAN_RULE_BUDGET = 10;

/** Transform Rules each phase allows, by plan (zone plan.legacy_id). */
const TRACKING_PHASE_RULE_BUDGET_BY_PLAN: Record<string, number> = {
  free: TRACKING_FREE_PLAN_RULE_BUDGET,
  pro: 25,
  business: 50,
  enterprise: 300,
};

/** The rule budget of one phase for a plan. An unknown or unread plan counts as free. */
export function trackingPhaseRuleBudget(plan: string | null): number {
  if (plan === null) {
    return TRACKING_FREE_PLAN_RULE_BUDGET;
  }
  const budget = TRACKING_PHASE_RULE_BUDGET_BY_PLAN[plan.toLowerCase()];
  if (budget === undefined) {
    return TRACKING_FREE_PLAN_RULE_BUDGET;
  }
  return budget;
}

/** One rule as the zone lists it in a phase (only the fields the budget and presence checks read). */
export interface ListedPhaseRule {
  description?: string;
  enabled?: boolean;
}

/**
 * The budget refusal of one phase, or null when our rules fit. Counted: our rules of this phase that
 * the zone does not have yet, plus every enabled rule already in the phase (ours included, because a
 * re-run keeps them). Switching our rules off never needs room.
 */
export function trackingPhaseBudgetRefusal(input: {
  phase: string;
  plan: string | null;
  listedRules: readonly ListedPhaseRule[];
  desiredRules: readonly TrackingParamRule[];
}): string | null {
  const ourRulesInPhase = input.desiredRules.filter((rule) => rule.phase === input.phase);
  const enablingOurs = ourRulesInPhase.some((rule) => rule.enabled);
  if (!enablingOurs) {
    return null;
  }
  const listedDescriptions = new Set(input.listedRules.map((rule) => rule.description));
  let missingOurs = 0;
  for (const rule of ourRulesInPhase) {
    if (!listedDescriptions.has(rule.description)) {
      missingOurs += 1;
    }
  }
  let enabledListed = 0;
  for (const rule of input.listedRules) {
    // A disabled one of OURS is switched on by this write, so it needs room as well.
    const isOurs = ourRulesInPhase.some((ours) => ours.description === rule.description);
    if (rule.enabled !== false || isOurs) {
      enabledListed += 1;
    }
  }
  const needed = missingOurs + enabledListed;
  const budget = trackingPhaseRuleBudget(input.plan);
  if (needed <= budget) {
    return null;
  }
  return (
    `phase ${input.phase} on plan ${input.plan ?? "unknown"} allows ${budget} rules, ` +
    `but ours would make ${needed} (${missingOurs} new, ${enabledListed} already in use)`
  );
}

/** What one apply did to one rule. */
export interface TrackingParamRuleOutcome {
  description: string;
  phase: string;
  ruleId: string;
  action: "created" | "updated" | "unchanged" | "absent";
}

export type TrackingParamApplyOutcome =
  | { kind: "applied"; plan: string | null; rules: TrackingParamRuleOutcome[] }
  /** onlyIfPresent and the zone has none of our rules: nothing was written. */
  | { kind: "not-present" }
  | { kind: "refused"; reason: string };

/** The zone access the apply needs. actuate.ts gives an agency zone's over the ruleset API; tests give fakes. */
export interface TrackingParamZoneAccess {
  /** The zone's plan.legacy_id, or null when Cloudflare did not say. */
  readPlan(): Promise<string | null>;
  /** Every rule in the phase's entrypoint ruleset; empty when the phase has none. */
  listPhaseRules(phase: string): Promise<ListedPhaseRule[]>;
  /** Find by description, PATCH in place on drift, or create. */
  upsertRule(rule: TrackingParamRule): Promise<{ ruleId: string; created: boolean; updated: boolean }>;
}

/**
 * The on/off state of our rules on a zone: the strip rule's state when it is listed, else on when any of
 * our listed rules is on. Rule 1 decides because it is the one that changes what visitors get.
 */
export function trackingRulesSwitchedOn(listedRules: readonly ListedPhaseRule[]): boolean {
  const stripRule = listedRules.find((rule) => rule.description === TRACKING_STRIP_RULE_DESCRIPTION);
  if (stripRule !== undefined) {
    return stripRule.enabled !== false;
  }
  return listedRules.some((rule) => {
    const isOurs = rule.description !== undefined && TRACKING_RULE_DESCRIPTIONS.includes(rule.description);
    return isOurs && rule.enabled !== false;
  });
}

/** The same three rules with `enabled` set on each. */
export function trackingParamRulesWithSwitch(rules: TrackingParamRuleSet, enabled: boolean): TrackingParamRuleSet {
  return {
    strip: { ...rules.strip, enabled },
    botAddToCart: { ...rules.botAddToCart, enabled },
    restoreRedirect: { ...rules.restoreRedirect, enabled },
  };
}

/**
 * Apply the three rules to one zone. With `onlyIfPresent` (the app-triggered job), a zone that has
 * none of our rules is left alone: only an operator run puts the rules on a zone the first time. The
 * job also keeps the zone's current on/off state; `rules.*.enabled` is then ignored.
 * Switching off only PATCHes the rules that exist; it never creates a rule just to disable it.
 */
export async function applyTrackingParamRules(
  rules: TrackingParamRuleSet,
  options: { onlyIfPresent: boolean },
  access: TrackingParamZoneAccess,
): Promise<TrackingParamApplyOutcome> {
  const requestRules = await access.listPhaseRules(TRACKING_REQUEST_PHASE);
  const responseRules = await access.listPhaseRules(TRACKING_RESPONSE_PHASE);
  const presentDescriptions = new Set<string>();
  for (const rule of [...requestRules, ...responseRules]) {
    if (rule.description !== undefined && TRACKING_RULE_DESCRIPTIONS.includes(rule.description)) {
      presentDescriptions.add(rule.description);
    }
  }
  if (options.onlyIfPresent && presentDescriptions.size === 0) {
    return { kind: "not-present" };
  }
  if (options.onlyIfPresent) {
    // The app-triggered job only refreshes the opt-out list. It keeps the on/off switch the operator set
    // (`ensure-edge-cache --disable`), so an opt-out change never switches the strip back on.
    const presentEnabled = trackingRulesSwitchedOn([...requestRules, ...responseRules]);
    rules = trackingParamRulesWithSwitch(rules, presentEnabled);
  }

  const enabling = rules.strip.enabled;
  let plan: string | null = null;
  if (enabling) {
    plan = await access.readPlan();
    const desiredRules = trackingParamRulesWriteOrder(rules);
    const phaseListings: Array<[string, ListedPhaseRule[]]> = [
      [TRACKING_REQUEST_PHASE, requestRules],
      [TRACKING_RESPONSE_PHASE, responseRules],
    ];
    for (const [phase, listedRules] of phaseListings) {
      const refusal = trackingPhaseBudgetRefusal({ phase, plan, listedRules, desiredRules });
      if (refusal !== null) {
        return { kind: "refused", reason: refusal };
      }
    }
  }

  let order = trackingParamRulesWriteOrder(rules);
  if (!enabling) {
    order = trackingParamRulesSwitchOffOrder(rules);
  }
  const outcomes: TrackingParamRuleOutcome[] = [];
  for (const rule of order) {
    if (!enabling && !presentDescriptions.has(rule.description)) {
      outcomes.push({ description: rule.description, phase: rule.phase, ruleId: "", action: "absent" });
      continue;
    }
    const result = await access.upsertRule(rule);
    let action: TrackingParamRuleOutcome["action"] = "unchanged";
    if (result.created) {
      action = "created";
    } else if (result.updated) {
      action = "updated";
    }
    outcomes.push({ description: rule.description, phase: rule.phase, ruleId: result.ruleId, action });
  }
  return { kind: "applied", plan, rules: outcomes };
}

/** The rule body the ruleset API takes: the rule without the phase it lives in. */
export function trackingRuleBody(rule: TrackingParamRule): Omit<TrackingParamRule, "phase"> {
  return {
    description: rule.description,
    expression: rule.expression,
    action: rule.action,
    action_parameters: rule.action_parameters,
    enabled: rule.enabled,
  };
}

/** True when the live tracking rule differs from ours in action, expression, action_parameters or enabled. */
export function trackingRuleDrifted(existing: ExistingRulesetRule, desired: TrackingParamRule): boolean {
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
