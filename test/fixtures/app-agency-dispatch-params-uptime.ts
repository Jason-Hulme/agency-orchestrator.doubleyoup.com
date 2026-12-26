// COPY of app src/server/services/agency-dispatch-params-uptime.ts at app commit 9edbe2e (app#1029). Test fixture
// only; the one import path is changed. Do not edit otherwise.
// app#1029 (doubleyoup#22) — the PARAMS of `uptime-history-get`, the signed READ-ONLY Worker op that returns the
// response-time history of ONE monitored site from the cell-scoped storage of the agency Worker.
//
// TWIN of the agency Worker's dispatch params for the same op (the Worker PR that follows docs/uptime-monitoring.md
// copies this validator): the same three keys, the same id grammar, the same two ranges and the same reason
// strings, so a params object app signs is one the Worker accepts. The Worker re-validates at receipt and returns
// the history of exactly this cell and site.
//
// app signs it only for a site that is placed on that cell, of a cell the dispatching agency owns
// (agency-dispatch-site-binding.ts, bindUptimeHistoryGet). No host, URL, window start or limit travels: the
// Worker derives the window from `range` and its own clock, so a caller cannot widen the read.
//
// PURE: no DB, no network, no Node-only APIs.

import type { ParamsVerdict } from "../../src/dispatch-params.js";

export const UPTIME_HISTORY_RANGES = ["24h", "30d"] as const;
export type UptimeHistoryRange = (typeof UPTIME_HISTORY_RANGES)[number];

export interface UptimeHistoryGetParams {
  cellId: string;
  siteId: string;
  range: UptimeHistoryRange;
}

const UPTIME_HISTORY_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const UPTIME_HISTORY_KEYS = new Set(["cellId", "siteId", "range"]);

export function isUptimeHistoryRange(value: unknown): value is UptimeHistoryRange {
  return typeof value === "string" && (UPTIME_HISTORY_RANGES as readonly string[]).includes(value);
}

export function validateUptimeHistoryGetParams(raw: unknown): ParamsVerdict<UptimeHistoryGetParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!UPTIME_HISTORY_KEYS.has(key)) {
      return { ok: false, reason: "uptime-history-get accepts only cellId, siteId and range" };
    }
  }
  const cellId = record.cellId;
  if (typeof cellId !== "string" || !UPTIME_HISTORY_ID_PATTERN.test(cellId)) {
    return { ok: false, reason: "cellId must be 1-64 letters, digits, '_' or '-'" };
  }
  const siteId = record.siteId;
  if (typeof siteId !== "string" || !UPTIME_HISTORY_ID_PATTERN.test(siteId)) {
    return { ok: false, reason: "siteId must be 1-64 letters, digits, '_' or '-'" };
  }
  const range = record.range;
  if (!isUptimeHistoryRange(range)) {
    return { ok: false, reason: "range must be 24h or 30d" };
  }
  return { ok: true, params: { cellId, siteId, range } };
}
