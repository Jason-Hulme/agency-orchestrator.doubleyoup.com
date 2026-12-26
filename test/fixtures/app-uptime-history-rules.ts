// COPY of app src/server/services/uptime-history-rules.ts at app commit 9edbe2e (app#1029). Test fixture only;
// the one import path is changed to this folder. Do not edit otherwise.
// app#1029 (doubleyoup#22) — the PURE rules of the per-site uptime HISTORY: the shape of the history the agency Worker
// returns through the orchestrator (POST /internal/site-uptime-history), its strict validation, and the uptime and
// coverage figures the portal shows. No DB, no network.
//
// The Worker owns every sample: 24 hours of individual checks (one 5-minute bucket per slot) and 30 days of hourly
// aggregates (one bucket per hour, 12 expected checks each). app never stores them. A bucket with fewer checks than
// expected is a GAP: it is shown as a gap and never counted as uptime. Uptime is up checks / measured checks;
// coverage is measured checks / expected checks. A window with no measured check has no uptime figure at all.
//
// Latency is the time from the start of the request to the final response headers, measured from the Worker's
// vantage point (a Cloudflare edge location), after at most three same-site redirects. It is not page load time,
// not origin health and not a multi-region browser figure.
//
// Run:  node --import tsx --test src/server/services/uptime-history.test.ts

import type { UptimeHistoryRange } from "./app-agency-dispatch-params-uptime.js";

export const UPTIME_LATENCY_LABEL =
  "Response time: request start to final response headers, measured from the agency Worker's Cloudflare edge location.";

export interface UptimeHistoryRangeShape {
  bucketMs: number;
  bucketCount: number;
  expectedPerBucket: number;
}

export const UPTIME_HISTORY_RANGE_SHAPES: Record<UptimeHistoryRange, UptimeHistoryRangeShape> = {
  "24h": { bucketMs: 5 * 60 * 1000, bucketCount: 288, expectedPerBucket: 1 },
  "30d": { bucketMs: 60 * 60 * 1000, bucketCount: 720, expectedPerBucket: 12 },
};

export interface UptimeHistoryBucket {
  start: Date;
  /** Checks the schedule expected in this bucket (0 before monitoring began, so it is not a gap). */
  expected: number;
  /** Checks the Worker measured. checks < expected is a gap. */
  checks: number;
  up: number;
  down: number;
  latencyAvgMs: number | null;
  latencyMaxMs: number | null;
}

export interface UptimeHistory {
  siteId: string;
  cellId: string;
  range: UptimeHistoryRange;
  generatedAt: Date;
  windowStart: Date;
  windowEnd: Date;
  bucketMs: number;
  buckets: UptimeHistoryBucket[];
}

export type UptimeHistoryVerdict = { ok: true; history: UptimeHistory } | { ok: false; reason: string };

const ISO_INSTANT_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

function instantOf(value: unknown): Date | null {
  if (typeof value !== "string" || !ISO_INSTANT_PATTERN.test(value)) return null;
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) return null;
  return new Date(milliseconds);
}

function wholeInRange(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= minimum && value <= maximum;
}

function optionalLatency(value: unknown): number | null | undefined {
  if (value === null || value === undefined) return null;
  if (!wholeInRange(value, 0, 60_000)) return undefined;
  return value;
}

/**
 * Validate the Worker's history answer for exactly the cell, site and range app asked for. Anything else (another
 * site, more buckets than the range has, counts that do not add up, a latency on a bucket with no success) refuses
 * the whole answer: the page then says the history is unavailable, never shows a figure built from a bad answer.
 */
export function parseUptimeHistory(
  raw: unknown,
  expected: { siteId: string; cellId: string; range: UptimeHistoryRange },
): UptimeHistoryVerdict {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "the history is not a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  if (record.siteId !== expected.siteId || record.cellId !== expected.cellId) {
    return { ok: false, reason: "the history names another site or cell" };
  }
  if (record.range !== expected.range) return { ok: false, reason: "the history names another range" };
  const shape = UPTIME_HISTORY_RANGE_SHAPES[expected.range];
  if (record.bucketMs !== shape.bucketMs) return { ok: false, reason: "the history has the wrong bucket size" };
  const generatedAt = instantOf(record.generatedAt);
  const windowStart = instantOf(record.windowStart);
  const windowEnd = instantOf(record.windowEnd);
  if (generatedAt === null || windowStart === null || windowEnd === null) {
    return { ok: false, reason: "generatedAt, windowStart and windowEnd must be UTC ISO instants" };
  }
  const windowLength = windowEnd.getTime() - windowStart.getTime();
  if (windowLength !== shape.bucketMs * shape.bucketCount) {
    return { ok: false, reason: "the history window does not match its range" };
  }
  if (windowStart.getTime() % shape.bucketMs !== 0) {
    return { ok: false, reason: "the history window must start on a whole bucket" };
  }
  const rawBuckets = record.buckets;
  if (!Array.isArray(rawBuckets) || rawBuckets.length > shape.bucketCount) {
    return { ok: false, reason: `buckets must be an array of at most ${shape.bucketCount} items` };
  }

  const byStart = new Map<number, UptimeHistoryBucket>();
  for (const item of rawBuckets) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      return { ok: false, reason: "each bucket must be a JSON object" };
    }
    const bucket = item as Record<string, unknown>;
    const start = instantOf(bucket.start);
    if (start === null) return { ok: false, reason: "a bucket start is not a UTC ISO instant" };
    const offset = start.getTime() - windowStart.getTime();
    if (offset < 0 || offset >= windowLength || offset % shape.bucketMs !== 0) {
      return { ok: false, reason: "a bucket start is outside the window or not on a whole bucket" };
    }
    if (byStart.has(start.getTime())) return { ok: false, reason: "two buckets share one start" };
    const maximum = shape.expectedPerBucket;
    if (!wholeInRange(bucket.expected, 0, maximum)) return { ok: false, reason: "a bucket's expected count is out of range" };
    if (!wholeInRange(bucket.checks, 0, maximum)) return { ok: false, reason: "a bucket's check count is out of range" };
    if (!wholeInRange(bucket.up, 0, maximum) || !wholeInRange(bucket.down, 0, maximum)) {
      return { ok: false, reason: "a bucket's up or down count is out of range" };
    }
    if (bucket.up + bucket.down !== bucket.checks) return { ok: false, reason: "a bucket's up and down do not add up to its checks" };
    if (bucket.checks > bucket.expected) return { ok: false, reason: "a bucket has more checks than expected" };
    const latencyAvgMs = optionalLatency(bucket.latencyAvgMs);
    const latencyMaxMs = optionalLatency(bucket.latencyMaxMs);
    if (latencyAvgMs === undefined || latencyMaxMs === undefined) {
      return { ok: false, reason: "a bucket latency must be a whole number of milliseconds from 0 to 60000" };
    }
    if (bucket.up === 0 && (latencyAvgMs !== null || latencyMaxMs !== null)) {
      return { ok: false, reason: "a bucket with no successful check carries no latency" };
    }
    byStart.set(start.getTime(), {
      start,
      expected: bucket.expected,
      checks: bucket.checks,
      up: bucket.up,
      down: bucket.down,
      latencyAvgMs,
      latencyMaxMs,
    });
  }

  // Every bucket of the window, in order. A bucket the Worker did not send is a full gap of `expected` checks:
  // the Worker sends expected 0 for time before monitoring began, so an absent bucket is never "not expected".
  const buckets: UptimeHistoryBucket[] = [];
  for (let index = 0; index < shape.bucketCount; index += 1) {
    const startMs = windowStart.getTime() + index * shape.bucketMs;
    const present = byStart.get(startMs);
    if (present !== undefined) {
      buckets.push(present);
      continue;
    }
    buckets.push({
      start: new Date(startMs),
      expected: shape.expectedPerBucket,
      checks: 0,
      up: 0,
      down: 0,
      latencyAvgMs: null,
      latencyMaxMs: null,
    });
  }

  return {
    ok: true,
    history: {
      siteId: expected.siteId,
      cellId: expected.cellId,
      range: expected.range,
      generatedAt,
      windowStart,
      windowEnd,
      bucketMs: shape.bucketMs,
      buckets,
    },
  };
}

export interface UptimeHistorySummary {
  expectedChecks: number;
  measuredChecks: number;
  upChecks: number;
  downChecks: number;
  /** up / measured, in percent. Null when nothing was measured: no data is never 100 %. */
  uptimePercent: number | null;
  /** measured / expected, in percent. Null when nothing was expected. */
  coveragePercent: number | null;
  /** Buckets with fewer checks than expected. */
  gapBuckets: number;
  latencyAvgMs: number | null;
  latencyMaxMs: number | null;
}

export function summarizeUptimeHistory(history: UptimeHistory): UptimeHistorySummary {
  let expectedChecks = 0;
  let measuredChecks = 0;
  let upChecks = 0;
  let downChecks = 0;
  let gapBuckets = 0;
  let latencyWeightedSum = 0;
  let latencyWeight = 0;
  let latencyMaxMs: number | null = null;
  for (const bucket of history.buckets) {
    expectedChecks += bucket.expected;
    measuredChecks += bucket.checks;
    upChecks += bucket.up;
    downChecks += bucket.down;
    if (bucket.checks < bucket.expected) gapBuckets += 1;
    if (bucket.latencyAvgMs !== null && bucket.up > 0) {
      latencyWeightedSum += bucket.latencyAvgMs * bucket.up;
      latencyWeight += bucket.up;
    }
    if (bucket.latencyMaxMs !== null) {
      if (latencyMaxMs === null || bucket.latencyMaxMs > latencyMaxMs) latencyMaxMs = bucket.latencyMaxMs;
    }
  }
  let uptimePercent: number | null = null;
  if (measuredChecks > 0) uptimePercent = (upChecks / measuredChecks) * 100;
  let coveragePercent: number | null = null;
  if (expectedChecks > 0) coveragePercent = (measuredChecks / expectedChecks) * 100;
  let latencyAvgMs: number | null = null;
  if (latencyWeight > 0) latencyAvgMs = Math.round(latencyWeightedSum / latencyWeight);
  return {
    expectedChecks,
    measuredChecks,
    upChecks,
    downChecks,
    uptimePercent,
    coveragePercent,
    gapBuckets,
    latencyAvgMs,
    latencyMaxMs,
  };
}

/** A percentage with two decimals, rounded DOWN so 99.996 % never shows as 100.00 %. */
export function formatUptimePercent(value: number | null): string {
  if (value === null) return "–";
  const floored = Math.floor(value * 100) / 100;
  return `${floored.toFixed(2)} %`;
}
