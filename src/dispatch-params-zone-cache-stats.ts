import type { ParamsVerdict } from "./dispatch-params.js";

export interface ZoneCacheStatsParams {
  windowEnd: string;
}

export const CACHE_STATS_HOUR_MS = 60 * 60 * 1000;
export const CACHE_STATS_WINDOW_MS = 24 * CACHE_STATS_HOUR_MS;

export function validateZoneCacheStatsParams(raw: unknown): ParamsVerdict<ZoneCacheStatsParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  if (Object.keys(record).some((key) => key !== "windowEnd")) {
    return { ok: false, reason: "zone-cache-stats accepts only windowEnd" };
  }
  const windowEnd = record.windowEnd;
  if (typeof windowEnd !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:00:00\.000Z$/.test(windowEnd)) {
    return { ok: false, reason: "windowEnd must be canonical UTC ISO at a whole hour (YYYY-MM-DDTHH:00:00.000Z)" };
  }
  const endMilliseconds = Date.parse(windowEnd);
  if (!Number.isFinite(endMilliseconds) || new Date(endMilliseconds).toISOString() !== windowEnd) {
    return { ok: false, reason: "windowEnd must be a valid timestamp" };
  }
  const now = Date.now();
  if (endMilliseconds > now) {
    return { ok: false, reason: "windowEnd must not be in the future" };
  }
  if (endMilliseconds < now - 31 * CACHE_STATS_WINDOW_MS) {
    return { ok: false, reason: "windowEnd must not be more than 31 days old" };
  }
  return { ok: true, params: { windowEnd } };
}
