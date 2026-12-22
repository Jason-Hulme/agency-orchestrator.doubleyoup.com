// agency-orchestrator#176 (doubleyoup#996): the two per-zone wp-admin exceptions that both WAF write
// paths (waf-rule-upsert and waf-edge-sync) keep through every rewrite of the baseline.
//
// 1. COUNTRY ADDITIONS. The signed job may carry `wpAdminCountryAdditions`: 0..20 known ISO 3166-1
//    alpha-2 codes, upper case, unique and strictly ascending. They extend ONLY the allow-list of the
//    `doubleyoup-wpadmin-geo` rule. The front-end geo rule, the RU/CN/KP block, the login gate and the
//    agent skip never read them. RU, CN and KP are refused: those countries are blocked outright by the
//    rule before, so an "addition" for them would be a caller bug.
//
// 2. THE AGENCY'S IP LIST. The agency owns an account-level Cloudflare IP list named
//    `doubleyoup_wpadmin_allow_ips` and edits its items in the Cloudflare dashboard. The Worker only
//    finds out whether the list EXISTS (one metadata read of the account's lists). It never reads,
//    writes, counts or returns the items, and never creates the list. When the list exists the wp-admin
//    rule gets `and not (ip.src in $doubleyoup_wpadmin_allow_ips)`; when a complete read proves it is
//    absent the clause is left out, because Cloudflare refuses a rule that names a list that does not
//    exist. Every other read outcome (denied, failed, malformed, incomplete, wrong kind) refuses the op
//    before any rule write: guessing "absent" would silently remove the agency's IP exception.
//
//    agency-orchestrator#206 (hub#1118): despite its name, the list now exempts its IPs from EVERY
//    platform edge rule, not only the wp-admin one: the country block, the login gate, the front-end
//    geo, the block/challenge chunks, the list rules, the ASN challenge, xmlrpc, the probe paths, the
//    Managed Ruleset execute rule and (Business and up only, where `ip.src` is allowed) both rate-limit
//    rules. The agency's office or VPN IPs must reach its sites whatever the edge rules say. The
//    exemption is the IP list only: an IP cannot be forged the way a UA, a cookie or a header can.
//    The name stays, because agencies already own lists with it.
//
// The app (twin) validates the same field before it signs. The orchestrator twin builder renders the
// same wp-admin text from the same inputs (see README: "wp-admin exceptions").

/** The Cloudflare IP list the agency owns. A Rules-language list name: lowercase letters, digits, `_`. */
export const WPADMIN_ALLOW_IP_LIST_NAME = "doubleyoup_wpadmin_allow_ips";

/**
 * The text every platform edge rule appends when the agency's IP list exists (agency-orchestrator#206).
 * One constant, so every rule carries byte-identical text and the chunk parser can strip it exactly.
 */
export const WPADMIN_ALLOW_IP_LIST_EXEMPTION = ` and not (ip.src in $${WPADMIN_ALLOW_IP_LIST_NAME})`;

/** At most this many wp-admin country additions in one job. */
export const WPADMIN_COUNTRY_ADDITIONS_MAX = 20;

/** Countries the baseline blocks outright. An addition of one of them is refused. */
export const WPADMIN_REFUSED_ADDITIONS: readonly string[] = ["RU", "CN", "KP"];

/**
 * Every officially assigned ISO 3166-1 alpha-2 code (249). Source: the ISO 3166 Maintenance Agency's
 * Online Browsing Platform (https://www.iso.org/obp/ui/#search/code/). User-assigned codes (for example
 * XK) and Cloudflare's own pseudo-codes (T1 for Tor, XX for unknown) are deliberately not on it.
 */
const ISO_3166_ALPHA2_CODES: ReadonlySet<string> = new Set([
  "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
  "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
  "BT", "BV", "BW", "BY", "BZ",
  "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW",
  "CX", "CY", "CZ",
  "DE", "DJ", "DK", "DM", "DO", "DZ",
  "EC", "EE", "EG", "EH", "ER", "ES", "ET",
  "FI", "FJ", "FK", "FM", "FO", "FR",
  "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT",
  "GU", "GW", "GY",
  "HK", "HM", "HN", "HR", "HT", "HU",
  "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT",
  "JE", "JM", "JO", "JP",
  "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ",
  "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY",
  "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS",
  "MT", "MU", "MV", "MW", "MX", "MY", "MZ",
  "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ",
  "OM",
  "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY",
  "QA",
  "RE", "RO", "RS", "RU", "RW",
  "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
  "ST", "SV", "SX", "SY", "SZ",
  "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ",
  "UA", "UG", "UM", "US", "UY", "UZ",
  "VA", "VC", "VE", "VG", "VI", "VN", "VU",
  "WF", "WS",
  "YE", "YT",
  "ZA", "ZM", "ZW",
]);

/** True for an officially assigned ISO 3166-1 alpha-2 code in upper case. */
export function isKnownIsoCountryCode(value: string): boolean {
  return ISO_3166_ALPHA2_CODES.has(value);
}

/**
 * Validate the optional `wpAdminCountryAdditions` field. Absent or `[]` => `values: []` ("no
 * additions"; app leaves the key out when it has none). Otherwise 1..20 known upper-case ISO 3166-1
 * alpha-2 codes, none of RU/CN/KP, strictly ascending (which also refuses a duplicate), so one set of
 * additions always renders one rule text. Returns a FRESH array.
 */
export function cleanWpAdminCountryAdditions(
  value: unknown,
  label: string,
): { ok: true; values: string[] } | { ok: false; reason: string } {
  if (value === undefined) {
    return { ok: true, values: [] };
  }
  if (!Array.isArray(value) || value.length > WPADMIN_COUNTRY_ADDITIONS_MAX) {
    return {
      ok: false,
      reason: `${label}, when present, must be an array of 0-${WPADMIN_COUNTRY_ADDITIONS_MAX} ISO 3166-1 alpha-2 country codes`,
    };
  }
  const values: string[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const entry: unknown = value[index];
    const entryLabel = `${label}[${index}]`;
    if (typeof entry !== "string" || !isKnownIsoCountryCode(entry)) {
      return { ok: false, reason: `${entryLabel} "${String(entry)}" is not a known upper-case ISO 3166-1 alpha-2 country code` };
    }
    if (WPADMIN_REFUSED_ADDITIONS.includes(entry)) {
      return { ok: false, reason: `${entryLabel} "${entry}" is blocked outright by the baseline and cannot be added to the wp-admin allow-list` };
    }
    const previous = values[values.length - 1];
    if (previous !== undefined && previous >= entry) {
      return { ok: false, reason: `${label} must be strictly ascending, with no duplicate (at ${entryLabel})` };
    }
    values.push(entry);
  }
  return { ok: true, values };
}

/**
 * The state of the agency's wp-admin IP list, as both ops report it. `referenced`: the list exists and
 * the wp-admin rule names it. `missing`: a complete read proved it absent, so the rule has no IP
 * exception. Never carries the items or their count.
 */
export interface WpAdminIpListReport {
  name: typeof WPADMIN_ALLOW_IP_LIST_NAME;
  state: "referenced" | "missing";
}

/** One account list entry, as the lists API returns it (only the fields read here). */
interface AccountListMetadata {
  name?: unknown;
  kind?: unknown;
}

/**
 * Decide the list state from ONE reply of `GET /accounts/{account_id}/rules/lists`. Pure, so both ops
 * share it. Cloudflare's reference for this endpoint
 * (https://developers.cloudflare.com/api/resources/rules/subresources/lists/methods/list/) lists no
 * page parameter, but its SDK sample still pages generically. So a reply is complete only when it is a
 * success envelope with an array result and well-formed pagination metadata that shows no further
 * page: no non-empty `result_info.cursors.after`, and no `result_info.total_count` above the entries
 * returned. Malformed metadata or a sign of a further page means the absence of the list is not
 * proven, so the op refuses.
 */
export function wpAdminIpListStateFromReply(
  envelope: unknown,
): { ok: true; report: WpAdminIpListReport } | { ok: false; reason: string; misconfigured?: true } {
  if (typeof envelope !== "object" || envelope === null) {
    return { ok: false, reason: "Cloudflare returned the account's IP lists in an unexpected shape." };
  }
  const body = envelope as { success?: unknown; result?: unknown; result_info?: unknown };
  if (body.success !== true || !Array.isArray(body.result)) {
    return { ok: false, reason: "Cloudflare returned the account's IP lists in an unexpected shape." };
  }
  const entries: unknown[] = body.result;

  const resultInfo = body.result_info;
  if (resultInfo !== undefined) {
    if (typeof resultInfo !== "object" || resultInfo === null || Array.isArray(resultInfo)) {
      return { ok: false, reason: "Cloudflare returned malformed account IP list pagination metadata." };
    }
    const info = resultInfo as { cursors?: unknown; total_count?: unknown };
    let after: unknown;
    if (info.cursors !== undefined) {
      if (typeof info.cursors !== "object" || info.cursors === null || Array.isArray(info.cursors)) {
        return { ok: false, reason: "Cloudflare returned malformed account IP list pagination metadata." };
      }
      after = (info.cursors as { after?: unknown }).after;
      if (after !== undefined && after !== null && typeof after !== "string") {
        return { ok: false, reason: "Cloudflare returned malformed account IP list pagination metadata." };
      }
    }
    const totalCount = info.total_count;
    if (totalCount !== undefined) {
      const totalCountIsWholeNumber = typeof totalCount === "number" && Number.isInteger(totalCount);
      if (!totalCountIsWholeNumber || totalCount < entries.length) {
        return { ok: false, reason: "Cloudflare returned malformed account IP list pagination metadata." };
      }
    }
    const hasNextCursor = typeof after === "string" && after.length > 0;
    const totalAboveReturned = typeof totalCount === "number" && totalCount > entries.length;
    if (hasNextCursor || totalAboveReturned) {
      return {
        ok: false,
        reason: "Cloudflare returned only part of the account's IP lists, so the absence of the wp-admin allow list is not proven.",
      };
    }
  }

  let matchCount = 0;
  for (const entry of entries) {
    if (typeof entry !== "object" || entry === null) {
      return { ok: false, reason: "Cloudflare returned an account IP list entry in an unexpected shape." };
    }
    const list = entry as AccountListMetadata;
    if (typeof list.name !== "string") {
      return { ok: false, reason: "Cloudflare returned an account IP list without a name." };
    }
    if (list.name !== WPADMIN_ALLOW_IP_LIST_NAME) {
      continue;
    }
    if (list.kind !== "ip") {
      return {
        ok: false,
        misconfigured: true,
        reason:
          `the account list "${WPADMIN_ALLOW_IP_LIST_NAME}" is not an IP list (kind "${String(list.kind)}"). ` +
          "Delete it and create it again as an IP list in the Cloudflare dashboard, then re-run.",
      };
    }
    matchCount += 1;
  }
  if (matchCount > 1) {
    return { ok: false, misconfigured: true, reason: `Cloudflare returned ${matchCount} account lists named "${WPADMIN_ALLOW_IP_LIST_NAME}" — refusing to guess.` };
  }
  if (matchCount === 1) {
    return { ok: true, report: { name: WPADMIN_ALLOW_IP_LIST_NAME, state: "referenced" } };
  }
  return { ok: true, report: { name: WPADMIN_ALLOW_IP_LIST_NAME, state: "missing" } };
}

/**
 * The detail of a denied list read. It names the READ permission as the minimum and does not claim
 * that a read proves Edit: the agency edits the list items itself, in the dashboard.
 */
export const WPADMIN_IP_LIST_DENIED_DETAIL =
  `Cloudflare denied reading the account's IP lists, so the wp-admin allow list "${WPADMIN_ALLOW_IP_LIST_NAME}" cannot ` +
  'be found and nothing was written. CF_DNS_API_TOKEN needs at least "Account Filter Lists Read" (Account → Account ' +
  'Filter Lists → Read in the API-token editor; "Account Filter Lists Edit" also grants the read) on the zone\'s account.';
