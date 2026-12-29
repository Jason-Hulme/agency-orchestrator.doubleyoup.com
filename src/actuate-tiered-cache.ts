// agency-orchestrator#261 (doubleyoup#1277) — `tiered-cache-set`: turn Cloudflare Smart Tiered Cache on or off for ONE
// agency zone, with the agency's own CF_DNS_API_TOKEN. With it on, a cache miss at any Cloudflare location fills from
// one upper tier near the origin, so the origin renders an expired page about once and not once per location.
//
// Cloudflare endpoints (checked 2026-12-29 in Cloudflare's API docs):
//   GET|PATCH /zones/{zone_id}/argo/tiered_caching                       Tiered Cache itself   {"value":"on"|"off"}
//     https://developers.cloudflare.com/api/resources/argo/subresources/tiered_caching/
//   GET|PATCH /zones/{zone_id}/cache/tiered_cache_smart_topology_enable  the Smart topology   {"value":"on"|"off"}
//     https://developers.cloudflare.com/api/resources/cache/subresources/smart_tiered_cache/
//   Token: the PATCH needs "Zone Settings Write" or "Zone Write" (dashboard: Zone → Zone Settings → Edit). The GET
//   accepts Zone Read too, so a green read cannot prove the write permission.
//   https://developers.cloudflare.com/cache/how-to/tiered-cache/#enable-tiered-cache-via-api
//
// Smart topology only has an effect while Tiered Cache itself is on (the dashboard shows it as a topology choice under
// the Tiered Cache toggle). So ENABLE sets both: Tiered Cache first, then the Smart topology. DISABLE turns only the
// Smart topology off and leaves Tiered Cache as it is: this op owns the Smart topology, and the agency may use Tiered
// Cache for its own reasons.
//
// Order: 1. resolve the zone with the agency's token (it must see exactly this zone)  2. read both settings
// 3. PATCH only the setting that differs. IDEMPOTENT: a re-run of the same job reads the state it left and writes nothing.
// A 401/403 on any setting call is the result code "token-scope-missing"; a read that is denied stops the op before any write.

import type { Env } from "./env.js";
import { CF_API, cloudflareErrorMessage, cloudflareHeaders, resolveZoneId, type CloudflareEnvelope } from "./actuate.js";
import { attemptsNote, fetchCloudflareWithRetry } from "./cloudflare-retry.js";
import type { TieredCacheSetParams } from "./dispatch-params-tiered-cache.js";
import { errorMessage } from "./util.js";

const OP = "tiered-cache-set";

export const TIERED_CACHE_TOKEN_HINT =
  "CF_DNS_API_TOKEN needs Zone → Zone Settings → Edit on this zone (optional: only the tiered-cache-set op uses it).";

export type TieredCacheValue = "on" | "off";

export type TieredCacheSetFailureCode = "not-configured" | "zone-unavailable" | "token-scope-missing" | "cloudflare";

export type TieredCacheSetResult =
  | {
      ok: true;
      op: "tiered-cache-set";
      zone: string;
      /** "enabled" / "disabled": at least one setting was written. "unchanged": both were already as wanted. */
      action: "enabled" | "disabled" | "unchanged";
      /** The state of each setting after the op. */
      smartTieredCache: TieredCacheValue;
      tieredCaching: TieredCacheValue;
      /** The settings this run wrote, in order. Empty when unchanged. */
      written: Array<"tiered_caching" | "smart_topology">;
    }
  | {
      ok: false;
      op: "tiered-cache-set";
      zone: string;
      code: TieredCacheSetFailureCode;
      detail: string;
      /** Settings written before the failure (a partial apply is never silent). Empty when nothing was written. */
      written: Array<"tiered_caching" | "smart_topology">;
    };

type TieredCacheSettingName = "tiered_caching" | "smart_topology";

const SETTING_PATHS: Record<TieredCacheSettingName, string> = {
  tiered_caching: "argo/tiered_caching",
  smart_topology: "cache/tiered_cache_smart_topology_enable",
};

const SETTING_LABELS: Record<TieredCacheSettingName, string> = {
  tiered_caching: "Tiered Cache",
  smart_topology: "Smart Tiered Cache",
};

type SettingReply = { value: TieredCacheValue } | { denied: true } | { error: string };

function failure(
  zone: string,
  code: TieredCacheSetFailureCode,
  detail: string,
  written: TieredCacheSettingName[] = [],
): TieredCacheSetResult {
  // The detail never holds the token: it comes from this file's own texts and Cloudflare's error messages.
  console.warn(`${OP}: failed with code ${code} for zone ${zone}: ${detail}`);
  return { ok: false, op: OP, zone, code, detail, written };
}

/** The value of a setting in a Cloudflare reply, or an error when the reply is not a clean on/off answer. */
function valueFromEnvelope(
  name: TieredCacheSettingName,
  status: number,
  body: CloudflareEnvelope | null,
): SettingReply {
  if (!body?.success) {
    return { error: `${SETTING_LABELS[name]} request failed with HTTP ${status}${cloudflareErrorMessage(body)}.` };
  }
  const value = (body.result as { value?: unknown } | null | undefined)?.value;
  if (value !== "on" && value !== "off") {
    return { error: `${SETTING_LABELS[name]} reply carries no on/off value.` };
  }
  return { value };
}

/** GET one setting. Retried on a transient fault (a read is safe to repeat), unless `maxAttempts` says otherwise. */
async function readSetting(
  token: string,
  zoneId: string,
  name: TieredCacheSettingName,
  maxAttempts?: number,
): Promise<SettingReply> {
  const url = `${CF_API}/zones/${encodeURIComponent(zoneId)}/${SETTING_PATHS[name]}`;
  const outcome = await fetchCloudflareWithRetry(
    url,
    { headers: { authorization: `Bearer ${token}`, accept: "application/json" } },
    { maxAttempts },
  );
  if (outcome.kind === "network-error") {
    return { error: `could not reach Cloudflare to read ${SETTING_LABELS[name]}: ${errorMessage(outcome.error)}${attemptsNote(outcome)}` };
  }
  const response = outcome.response;
  if (response.status === 401 || response.status === 403) {
    await response.text().catch(() => "");
    return { denied: true };
  }
  const body = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  return valueFromEnvelope(name, response.status, body);
}

/** PATCH one setting to `value`. Sent once: the caller re-reads on a re-run, and the write is idempotent. */
async function writeSetting(token: string, zoneId: string, name: TieredCacheSettingName, value: TieredCacheValue): Promise<SettingReply> {
  const url = `${CF_API}/zones/${encodeURIComponent(zoneId)}/${SETTING_PATHS[name]}`;
  let response: Response;
  try {
    response = await fetch(url, { method: "PATCH", headers: cloudflareHeaders(token), body: JSON.stringify({ value }) });
  } catch (err) {
    return { error: `could not reach Cloudflare to write ${SETTING_LABELS[name]}: ${errorMessage(err)}` };
  }
  if (response.status === 401 || response.status === 403) {
    await response.text().catch(() => "");
    return { denied: true };
  }
  const body = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  return valueFromEnvelope(name, response.status, body);
}

export async function actuateTieredCacheSet(params: TieredCacheSetParams, env: Env): Promise<TieredCacheSetResult> {
  const zoneName = params.zone;
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure(zoneName, "not-configured", "CF_DNS_API_TOKEN is not configured on this Worker.");
  }

  // Fail closed unless the agency's own token can see EXACTLY this zone.
  const zone = await resolveZoneId(token, zoneName);
  if ("error" in zone) {
    // A 401/403 on the zone lookup is a token problem, not a missing zone.
    if (zone.tokenDenied) {
      return failure(zoneName, "token-scope-missing", `${zone.error} ${TIERED_CACHE_TOKEN_HINT} Nothing was written.`);
    }
    return failure(zoneName, "zone-unavailable", zone.error);
  }

  // Read both settings before any write, so a denied or broken read never leaves a half-applied change.
  const tieredCachingNow = await readSetting(token, zone.id, "tiered_caching");
  if ("denied" in tieredCachingNow) {
    return failure(zoneName, "token-scope-missing", `Cloudflare denied reading Tiered Cache — ${TIERED_CACHE_TOKEN_HINT} Nothing was written.`);
  }
  if ("error" in tieredCachingNow) {
    return failure(zoneName, "cloudflare", tieredCachingNow.error);
  }
  const smartTopologyNow = await readSetting(token, zone.id, "smart_topology");
  if ("denied" in smartTopologyNow) {
    return failure(zoneName, "token-scope-missing", `Cloudflare denied reading Smart Tiered Cache — ${TIERED_CACHE_TOKEN_HINT} Nothing was written.`);
  }
  if ("error" in smartTopologyNow) {
    return failure(zoneName, "cloudflare", smartTopologyNow.error);
  }

  // What each setting must be afterwards. Disable leaves Tiered Cache itself as it is (see the header).
  const wantedValue: TieredCacheValue = params.enabled === "true" ? "on" : "off";
  const wanted: Array<{ name: TieredCacheSettingName; value: TieredCacheValue; current: TieredCacheValue }> = [];
  if (params.enabled === "true") {
    wanted.push({ name: "tiered_caching", value: "on", current: tieredCachingNow.value });
  }
  wanted.push({ name: "smart_topology", value: wantedValue, current: smartTopologyNow.value });

  const written: TieredCacheSettingName[] = [];
  let tieredCaching: TieredCacheValue = tieredCachingNow.value;
  let smartTieredCache: TieredCacheValue = smartTopologyNow.value;
  for (const setting of wanted) {
    if (setting.current === setting.value) {
      continue;
    }
    const reply = await writeSetting(token, zone.id, setting.name, setting.value);
    if ("denied" in reply) {
      return failure(zoneName, "token-scope-missing", `Cloudflare denied writing ${SETTING_LABELS[setting.name]} — ${TIERED_CACHE_TOKEN_HINT}`, written);
    }
    if ("error" in reply) {
      return failure(zoneName, "cloudflare", reply.error, written);
    }
    written.push(setting.name);
    // A 2xx that reports another value than the one asked for is not a success.
    if (reply.value !== setting.value) {
      return failure(zoneName, "cloudflare", `${SETTING_LABELS[setting.name]} still reads "${reply.value}" after the write.`, written);
    }
    if (setting.name === "tiered_caching") {
      tieredCaching = reply.value;
    } else {
      smartTieredCache = reply.value;
    }
  }

  let action: "enabled" | "disabled" | "unchanged" = "unchanged";
  if (written.length > 0) {
    action = params.enabled === "true" ? "enabled" : "disabled";
  }
  return { ok: true, op: OP, zone: zoneName, action, smartTieredCache, tieredCaching, written };
}

// ── /validate probe ──────────────────────────────────────────────────────────────────

/**
 * The advisory Smart Tiered Cache row of /validate (cfDns.tieredCache). It never changes `ok`.
 * `state`: the setting reads "on" or "off"; "denied" = Cloudflare refused the read (401/403); "unknown" = the probe
 * could not be made or answered something else. A read works with Zone Read alone, so "on" / "off" does NOT prove
 * the Zone Settings Edit that tiered-cache-set needs to write: that is exercised on the first op.
 */
export interface TieredCacheScopeReport {
  state: "on" | "off" | "denied" | "unknown";
  detail: string;
}

/** READ-ONLY probe: one GET of the Smart Tiered Cache setting of the zone the zone list returned. Never throws, never writes. */
export async function probeTieredCacheScope(token: string, zoneId: string | undefined): Promise<TieredCacheScopeReport> {
  if (!zoneId) {
    console.warn("tiered-cache probe: the zone list returned no zone id; Smart Tiered Cache was not probed");
    return { state: "unknown", detail: "Smart Tiered Cache (advisory): could not probe (the zone list returned no zone id)." };
  }
  // One attempt: /validate is advisory and must stay quick, so a transient fault reads as "unknown".
  const reply = await readSetting(token, zoneId, "smart_topology", 1);
  if ("denied" in reply) {
    console.warn("tiered-cache probe: Cloudflare denied reading Smart Tiered Cache (token lacks the permission)");
    return {
      state: "denied",
      detail: `Smart Tiered Cache (advisory, does not affect this check): NOT available — ${TIERED_CACHE_TOKEN_HINT}`,
    };
  }
  if ("error" in reply) {
    console.warn(`tiered-cache probe: inconclusive: ${reply.error}`);
    return { state: "unknown", detail: `Smart Tiered Cache (advisory, does not affect this check): check inconclusive (${reply.error})` };
  }
  return {
    state: reply.value,
    detail: `Smart Tiered Cache (advisory, does not affect this check): reads ${reply.value} on the first zone. A read cannot prove Zone Settings: Edit, which the tiered-cache-set op exercises on first use.`,
  };
}
