// agency-orchestrator#255 (doubleyoup#22): the actuator of the signed op `uptime-history-get`. It runs only after the
// standard /actuate path verified the signature, spent the nonce and validated the params
// (src/dispatch-params-uptime.ts). It reads the history of exactly the signed site from exactly the signed cell's
// Durable Object; no other cell's object is touched and no other site's rows are read.
//
// An answer is never fabricated: a cell this Worker does not monitor answers ok:false `no-history` (the
// orchestrator turns that into 404 and app shows "unavailable"). A known cell with no checks for the site answers
// its window with every bucket `expected: 0` or with gaps, which app shows as "no data", never as uptime.

import type { Env } from "./env.js";
import type { UptimeHistoryGetParams } from "./dispatch-params-uptime.js";
import type { UptimeHistoryResult } from "./uptime-history.js";
import { uptimeCellObjectName } from "./uptime-protocol.js";
import { errorMessage } from "./util.js";

export type UptimeHistoryGetResult =
  | UptimeHistoryResult
  | { ok: false; op: "uptime-history-get"; reason: "no-history" | "not-configured" | "read-failed"; detail: string };

export async function actuateUptimeHistoryGet(params: UptimeHistoryGetParams, env: Env): Promise<UptimeHistoryGetResult> {
  const namespace = env.UPTIME_CELL;
  if (namespace === undefined) {
    return { ok: false, op: "uptime-history-get", reason: "not-configured", detail: "this Worker build has no UPTIME_CELL binding" };
  }
  const stub = namespace.get(namespace.idFromName(uptimeCellObjectName(params.cellId)));
  let history: UptimeHistoryResult | null;
  try {
    history = await stub.history(params.cellId, params.siteId, params.range);
  } catch (error) {
    console.error(`uptime-history-get: the history of cell ${params.cellId} could not be read: ${errorMessage(error)}`);
    return { ok: false, op: "uptime-history-get", reason: "read-failed", detail: "the cell's uptime storage could not be read" };
  }
  if (history === null) {
    return { ok: false, op: "uptime-history-get", reason: "no-history", detail: "this Worker does not monitor that cell" };
  }
  return history;
}
