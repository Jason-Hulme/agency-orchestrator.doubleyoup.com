// agency-orchestrator#255 (doubleyoup#22): the bounded history of ONE site of ONE cell, the result of the signed op
// `uptime-history-get` (app docs/uptime-monitoring.md, "Signed op uptime-history-get").
//
// The window comes from `range` and the Worker's own clock, never from the caller:
//   24h: 288 buckets of 5 minutes (one expected check each), read from the individual checks;
//   30d: 720 buckets of 1 hour (up to 12 expected checks each), read from the hourly aggregates.
// The window ends at the start of the current bucket, so the bucket still being measured is never shown as a gap.
//
// `expected` counts only the slots inside the site's monitoring intervals: 0 before monitoring began and after it
// ended, so time the Worker did not monitor is not a gap. Every expected slot without a check IS a gap (checks <
// expected). Nothing here turns missing data into uptime: a bucket with no check has up 0 and no latency.
//
// `coverage` adds what the Worker knows about its own delivery: the report queue length, dropped reports and the
// last manifest and report errors. app may ignore the field; it is there so a backlog is never hidden.
// `coverage.siteError` names why an expected site is not probed (a host the Worker refuses): its slots are gaps.

import { UPTIME_HOUR_MS, UPTIME_SLOT_MS } from "./uptime-protocol.js";
import type { UptimeCellStatus } from "./uptime-cell.js";
import type { UptimeHistoryRange } from "./dispatch-params-uptime.js";

/**
 * The site error the history shows for a monitored manifest entry whose host (or a redirect host) the Worker refuses
 * to probe. The site stays expected, so every slot is a gap; nothing is reported to app, so app shows "unknown".
 */
export const UPTIME_SITE_ERROR_UNSUPPORTED_HOST =
  "unsupported-host: app lists the site as monitored, but its host or a redirect host is not a public HTTPS name the Worker probes";

export interface UptimeHistoryBucket {
  start: string;
  expected: number;
  checks: number;
  up: number;
  down: number;
  latencyAvgMs: number | null;
  latencyMaxMs: number | null;
}

export interface UptimeHistoryCoverage {
  expectedChecks: number;
  measuredChecks: number;
  gapBuckets: number;
  /** True only while the Worker probes the site. A site it must monitor but cannot probe is false, with siteError. */
  monitoredNow: boolean;
  siteError: string | null;
  reportQueueLength: number;
  oldestQueuedReportAt: string | null;
  reportsDropped: number;
  lastManifestOkAt: string | null;
  lastManifestError: string | null;
  lastReportOkAt: string | null;
  lastReportError: string | null;
}

export interface UptimeHistoryResult {
  ok: true;
  op: "uptime-history-get";
  siteId: string;
  cellId: string;
  range: UptimeHistoryRange;
  bucketMs: number;
  generatedAt: string;
  windowStart: string;
  windowEnd: string;
  buckets: UptimeHistoryBucket[];
  coverage: UptimeHistoryCoverage;
}

const RANGE_SHAPES: Record<UptimeHistoryRange, { bucketMs: number; bucketCount: number }> = {
  "24h": { bucketMs: UPTIME_SLOT_MS, bucketCount: 288 },
  "30d": { bucketMs: UPTIME_HOUR_MS, bucketCount: 720 },
};

interface IntervalRow {
  start_ms: number;
  end_ms: number | null;
  [key: string]: SqlStorageValue;
}

/** The number of 5-minute slots of [from, to) that fall inside any monitoring interval. Intervals never overlap. */
function expectedSlots(intervals: IntervalRow[], from: number, to: number, openEnd: number): number {
  let slots = 0;
  for (const interval of intervals) {
    let end = openEnd;
    if (interval.end_ms !== null) {
      end = interval.end_ms;
    }
    const overlapStart = Math.max(from, interval.start_ms);
    const overlapEnd = Math.min(to, end);
    if (overlapEnd > overlapStart) {
      slots += Math.ceil((overlapEnd - overlapStart) / UPTIME_SLOT_MS);
    }
  }
  return slots;
}

function isoOrNull(milliseconds: number | null): string | null {
  if (milliseconds === null) {
    return null;
  }
  return new Date(milliseconds).toISOString();
}

export function buildUptimeHistory(
  sql: SqlStorage,
  input: { cellId: string; siteId: string; range: UptimeHistoryRange; now: number; status: UptimeCellStatus },
): UptimeHistoryResult {
  const shape = RANGE_SHAPES[input.range];
  const windowEnd = input.now - (input.now % shape.bucketMs);
  const windowStart = windowEnd - shape.bucketMs * shape.bucketCount;

  const intervals = sql
    .exec<IntervalRow>(
      "SELECT start_ms, end_ms FROM uptime_intervals WHERE site_id = ? AND start_ms < ? AND (end_ms IS NULL OR end_ms > ?) " +
        "ORDER BY start_ms LIMIT 1000",
      input.siteId,
      windowEnd,
      windowStart,
    )
    .toArray();

  // Per-bucket counts, keyed by bucket start.
  const counts = new Map<number, { checks: number; up: number; down: number; latencySum: number; latencyMax: number | null }>();
  if (input.range === "24h") {
    const samples = sql
      .exec<{ slot: number; outcome: string; latency_ms: number | null }>(
        "SELECT slot, outcome, latency_ms FROM uptime_samples WHERE site_id = ? AND slot >= ? AND slot < ? ORDER BY slot LIMIT ?",
        input.siteId,
        windowStart,
        windowEnd,
        shape.bucketCount,
      )
      .toArray();
    for (const sample of samples) {
      const isUp = sample.outcome === "up";
      let latency = 0;
      let latencyMax: number | null = null;
      if (isUp && sample.latency_ms !== null) {
        latency = sample.latency_ms;
        latencyMax = sample.latency_ms;
      }
      counts.set(sample.slot, {
        checks: 1,
        up: isUp ? 1 : 0,
        down: isUp ? 0 : 1,
        latencySum: latency,
        latencyMax,
      });
    }
  } else {
    const hours = sql
      .exec<{ hour: number; checks: number; up: number; down: number; latency_sum: number; latency_max: number | null }>(
        "SELECT hour, checks, up, down, latency_sum, latency_max FROM uptime_hourly WHERE site_id = ? AND hour >= ? AND hour < ? " +
          "ORDER BY hour LIMIT ?",
        input.siteId,
        windowStart,
        windowEnd,
        shape.bucketCount,
      )
      .toArray();
    for (const hour of hours) {
      counts.set(hour.hour, {
        checks: hour.checks,
        up: hour.up,
        down: hour.down,
        latencySum: hour.latency_sum,
        latencyMax: hour.latency_max,
      });
    }
  }

  const buckets: UptimeHistoryBucket[] = [];
  let expectedChecks = 0;
  let measuredChecks = 0;
  let gapBuckets = 0;
  for (let index = 0; index < shape.bucketCount; index += 1) {
    const bucketStart = windowStart + index * shape.bucketMs;
    const bucketEnd = bucketStart + shape.bucketMs;
    let expected = expectedSlots(intervals, bucketStart, bucketEnd, windowEnd);
    const count = counts.get(bucketStart);
    let checks = 0;
    let up = 0;
    let down = 0;
    let latencyAvgMs: number | null = null;
    let latencyMaxMs: number | null = null;
    if (count !== undefined) {
      checks = count.checks;
      up = count.up;
      down = count.down;
      if (up > 0) {
        latencyAvgMs = Math.round(count.latencySum / up);
        latencyMaxMs = count.latencyMax;
      }
    }
    // A check made in a slot whose interval was later closed (a stop inside the slot) still counts as expected, so
    // app's rule checks <= expected always holds and the check is not hidden.
    if (checks > expected) {
      expected = checks;
    }
    if (checks < expected) {
      gapBuckets += 1;
    }
    expectedChecks += expected;
    measuredChecks += checks;
    buckets.push({ start: new Date(bucketStart).toISOString(), expected, checks, up, down, latencyAvgMs, latencyMaxMs });
  }

  const siteRow = sql
    .exec<{ unprobeable: number }>("SELECT unprobeable FROM uptime_sites WHERE site_id = ? LIMIT 1", input.siteId)
    .toArray()[0];
  let monitoredNow = false;
  let siteError: string | null = null;
  if (siteRow !== undefined && siteRow.unprobeable === 1) {
    siteError = UPTIME_SITE_ERROR_UNSUPPORTED_HOST;
  } else if (siteRow !== undefined) {
    monitoredNow = true;
  }

  return {
    ok: true,
    op: "uptime-history-get",
    siteId: input.siteId,
    cellId: input.cellId,
    range: input.range,
    bucketMs: shape.bucketMs,
    generatedAt: new Date(input.now).toISOString(),
    windowStart: new Date(windowStart).toISOString(),
    windowEnd: new Date(windowEnd).toISOString(),
    buckets,
    coverage: {
      expectedChecks,
      measuredChecks,
      gapBuckets,
      monitoredNow,
      siteError,
      reportQueueLength: input.status.reportQueueLength,
      oldestQueuedReportAt: isoOrNull(input.status.oldestQueuedReportSlot),
      reportsDropped: input.status.reportsDropped,
      lastManifestOkAt: isoOrNull(input.status.lastManifestOkAt),
      lastManifestError: input.status.lastManifestError,
      lastReportOkAt: isoOrNull(input.status.lastReportOkAt),
      lastReportError: input.status.lastReportError,
    },
  };
}
