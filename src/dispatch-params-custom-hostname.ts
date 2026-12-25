// hub#46 — the PARAMS of the three custom-hostname ops (agency Worker side): custom-hostname-upsert,
// custom-hostname-get and custom-hostname-delete. A customer domain of an agency cell site is a
// Cloudflare-for-SaaS custom hostname in the AGENCY's own zone, created with the agency's own token,
// so its cert and its routing live in the account the customer's CNAME points at.
//
// WHY A FILE OF ITS OWN. dispatch-params.ts is shared by many branches at once. These validators sit
// here so a parallel branch that appends to dispatch-params.ts does not conflict with this one.
//
// ── TWIN of the app's src/server/services/agency-dispatch-params-custom-hostname.ts ─────────────────
// The block between the two markers below is BYTE-IDENTICAL in both repos, and both test suites pin
// its sha256 (test/custom-hostname-ops.test.ts here, agency-dispatch-params-custom-hostname.test.ts in
// app). A rule changed on one side only fails that side's suite. The header above the block differs.
//
// WHAT IS NOT IN THE TWIN. The zone rules need the AGENCY ZONE, which the two sides learn in different
// ways: the Worker reads it from its own env (CF_CUSTOM_HOSTNAME_ZONE, never from the job), and app
// reads the cell's recorded Cell.cfZone. Both run customHostnameZoneReason (inside the block) against
// their own value.

import type { ParamsVerdict } from "./dispatch-params.js";

// ── custom-hostname ops (hub#46): twin block start
/**
 * The PLATFORM's own zone. No customer hostname of an agency may be this zone or a name in it: the
 * platform zone holds the control plane (app.doubleyoup.com) and every platform host.
 */
export const CUSTOM_HOSTNAME_PLATFORM_ZONE = "doubleyoup.com";

/** custom-hostname-upsert: create the custom hostname, or return the one that exists. */
export interface CustomHostnameUpsertParams {
  /** The customer's domain, e.g. "www.example.com.au". */
  hostname: string;
  /** The cell's origin host in the agency zone (Cell.originHost), e.g. "cell-<region>-origin.<zone>". */
  customOriginServer: string;
  /**
   * planning/68 §6.4 gap 1, a cross-cell site move: the origin host the existing entry is EXPECTED to
   * forward to now (the other cell's Cell.originHost). An existing entry is re-pointed to
   * customOriginServer only when it still forwards to exactly this origin (compare-and-swap), so an
   * entry the platform did not make for this move is never edited. Same grammar and zone rule as
   * customOriginServer, and never equal to it.
   */
  repointFromOriginServer?: string;
}

/** custom-hostname-get: read one custom hostname, and say whether its origin is this cell's (review M3). */
export interface CustomHostnameGetParams {
  hostname: string;
  /** The cell's origin host (Cell.originHost). The result's originMatches compares the entry with it. */
  customOriginServer: string;
}

/**
 * custom-hostname-delete: delete one custom hostname, but ONLY one whose origin is this cell's origin
 * host. An entry with another origin is not the platform's (a hand-made entry, or one of the agency's
 * clients that is not on the platform), and it is left in place.
 */
export interface CustomHostnameDeleteParams {
  hostname: string;
  /** The cell's origin host (Cell.originHost). The entry's custom_origin_server must equal it. */
  customOriginServer: string;
}

// One label: 1-63 lowercase letters, digits or hyphens, not starting or ending with a hyphen. No
// underscore: a customer hostname is a host name, not a service record.
const CUSTOM_HOSTNAME_LABEL = "(?!-)[a-z0-9-]{1,63}(?<!-)";
// The last label starts with a letter, so an IPv4 literal ("1.2.3.4") is never a hostname. An IDN
// top-level label ("xn--...") still passes.
const CUSTOM_HOSTNAME_TLD_LABEL = "[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?";
// Two or more labels. No wildcard (wildcard custom hostnames are Enterprise-only) and no trailing dot.
const CUSTOM_HOSTNAME_RE = new RegExp(`^(?:${CUSTOM_HOSTNAME_LABEL}\\.)+${CUSTOM_HOSTNAME_TLD_LABEL}$`);
const CUSTOM_HOSTNAME_MAX_LENGTH = 253;

const CUSTOM_HOSTNAME_RULE =
  "must be a lowercase fully-qualified domain name (letters, digits and hyphens, two or more labels, no wildcard, no trailing dot)";

/** True when `value` is a lowercase fully-qualified host name in the grammar above. */
export function isCustomHostnameFqdn(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  if (value.length > CUSTOM_HOSTNAME_MAX_LENGTH) {
    return false;
  }
  return CUSTOM_HOSTNAME_RE.test(value);
}

/** True when `name` is `zone` itself or a name under it. Both are lowercase. */
export function isNameAtOrUnderZone(name: string, zone: string): boolean {
  if (name === zone) {
    return true;
  }
  return name.endsWith(`.${zone}`);
}

/** The reason `raw` carries a key other than `allowedKeys`, or null. */
function unknownCustomHostnameKeyReason(raw: Record<string, unknown>, allowedKeys: readonly string[]): string | null {
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.includes(key)) {
      return `unknown key "${key}" (allowed: ${allowedKeys.join(", ")})`;
    }
  }
  return null;
}

/** The reason `hostname` is not a customer hostname this op may act on, or null. */
function customHostnameReason(hostname: unknown): string | null {
  if (!isCustomHostnameFqdn(hostname)) {
    return `hostname ${CUSTOM_HOSTNAME_RULE}`;
  }
  if (isNameAtOrUnderZone(hostname, CUSTOM_HOSTNAME_PLATFORM_ZONE)) {
    return `hostname must not be ${CUSTOM_HOSTNAME_PLATFORM_ZONE} or a name under it (the platform zone)`;
  }
  return null;
}

/** Shared by all three ops: exactly two keys, `hostname` and `customOriginServer` (the cell's origin). */
function validateCustomHostnameWithOriginParams(raw: unknown): ParamsVerdict<{ hostname: string; customOriginServer: string }> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  const unknownKey = unknownCustomHostnameKeyReason(record, ["hostname", "customOriginServer"]);
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  const hostnameRefusal = customHostnameReason(record.hostname);
  if (hostnameRefusal !== null) {
    return { ok: false, reason: hostnameRefusal };
  }
  if (!isCustomHostnameFqdn(record.customOriginServer)) {
    return { ok: false, reason: `customOriginServer ${CUSTOM_HOSTNAME_RULE}` };
  }
  return {
    ok: true,
    params: { hostname: record.hostname as string, customOriginServer: record.customOriginServer as string },
  };
}

/**
 * The upsert takes the two shared keys plus the optional `repointFromOriginServer`. The get and delete
 * validators keep the exact two-key rule above, so only the upsert can ever re-point an entry.
 */
export function validateCustomHostnameUpsertParams(raw: unknown): ParamsVerdict<CustomHostnameUpsertParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  if (!("repointFromOriginServer" in record)) {
    return validateCustomHostnameWithOriginParams(raw);
  }
  const unknownKey = unknownCustomHostnameKeyReason(record, ["hostname", "customOriginServer", "repointFromOriginServer"]);
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  const { repointFromOriginServer, ...sharedKeys } = record;
  const shared = validateCustomHostnameWithOriginParams(sharedKeys);
  if (!shared.ok) {
    return shared;
  }
  if (!isCustomHostnameFqdn(repointFromOriginServer)) {
    return { ok: false, reason: `repointFromOriginServer ${CUSTOM_HOSTNAME_RULE}` };
  }
  // A re-point to the origin it already has is no move at all; a caller that sends one has its cells wrong.
  if (repointFromOriginServer === shared.params.customOriginServer) {
    return { ok: false, reason: "repointFromOriginServer must differ from customOriginServer" };
  }
  return { ok: true, params: { ...shared.params, repointFromOriginServer } };
}

export function validateCustomHostnameGetParams(raw: unknown): ParamsVerdict<CustomHostnameGetParams> {
  return validateCustomHostnameWithOriginParams(raw);
}

export function validateCustomHostnameDeleteParams(raw: unknown): ParamsVerdict<CustomHostnameDeleteParams> {
  return validateCustomHostnameWithOriginParams(raw);
}

/**
 * The rules that need the AGENCY ZONE (lowercase), or null when the params satisfy them:
 *   - the hostname is a CUSTOMER domain, so it is neither the agency zone nor a name under it (an
 *     agency's own hosts are DNS records in its zone, not custom hostnames);
 *   - the custom origin server is a name strictly under the agency zone. Cloudflare forwards a custom
 *     hostname only to a proxied record in the same account, and the cell's origin host is one;
 *   - the re-point origin (upsert only), when present, is a name strictly under the agency zone too:
 *     a move between two cells of the same agency zone is the only move that keeps the customer's CNAME.
 */
export function customHostnameZoneReason(
  params: { hostname: string; customOriginServer?: string; repointFromOriginServer?: string },
  zone: string,
): string | null {
  if (isNameAtOrUnderZone(params.hostname, zone)) {
    return `hostname must not be the agency zone ${zone} or a name under it`;
  }
  if (params.customOriginServer !== undefined && !params.customOriginServer.endsWith(`.${zone}`)) {
    return `customOriginServer must be a name under the agency zone ${zone}`;
  }
  if (params.repointFromOriginServer !== undefined && !params.repointFromOriginServer.endsWith(`.${zone}`)) {
    return `repointFromOriginServer must be a name under the agency zone ${zone}`;
  }
  return null;
}
// ── custom-hostname ops (hub#46): twin block end
