// agency-orchestrator#261 (doubleyoup#1277) — the params of the `tiered-cache-set` op.
//
// Kept out of the hash-pinned twin blocks of dispatch-params.ts, like dispatch-params-backup-lock.ts. The app signer
// copies this rule: exactly `{ zone, enabled }` and nothing else, where `zone` is a bare lowercase zone apex (the same
// rule as the `zone` of dns-record-upsert) and `enabled` is the STRING "true" or "false". The job never names a
// Cloudflare setting, an endpoint or a value: this Worker owns the two settings the op writes.

import { isDnsZoneName, type ParamsVerdict } from "./dispatch-params.js";

export interface TieredCacheSetParams {
  /** The zone NAME (e.g. "example.com"), resolved to a zone id by the actuator with the agency's own token. */
  zone: string;
  /** "true" turns Smart Tiered Cache on, "false" turns it off. */
  enabled: "true" | "false";
}

const TIERED_CACHE_SET_KEYS = ["zone", "enabled"];

export function validateTieredCacheSetParams(raw: unknown): ParamsVerdict<TieredCacheSetParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!TIERED_CACHE_SET_KEYS.includes(key)) {
      return { ok: false, reason: "tiered-cache-set accepts only zone and enabled" };
    }
  }
  const zone = record.zone;
  if (!isDnsZoneName(zone)) {
    return { ok: false, reason: "zone must be a lowercase DNS zone name (e.g. example.com)" };
  }
  const enabled = record.enabled;
  if (enabled !== "true" && enabled !== "false") {
    return { ok: false, reason: 'enabled must be the string "true" or "false"' };
  }
  // A FRESH object holding only the known keys, so an extra key can never ride along.
  return { ok: true, params: { zone, enabled } };
}
