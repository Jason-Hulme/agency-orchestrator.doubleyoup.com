// agency-orchestrator#255 (doubleyoup#22): the Worker side of app's uptime protocol (app docs/uptime-monitoring.md).
//
// PURE: constants, the host rules of a probe target and strict validators for app's discovery, manifest and report
// answers. No storage and no network, so each rule is unit-tested on its own. The Durable Objects that use these
// rules are src/uptime-cell.ts (one per cell: probes, samples, aggregates, the report queue) and
// src/uptime-discovery.ts (one per agency Worker: the paged list of the agency's cells).
//
// Contracts is frozen, so every shape here is the provisional HTTP shape of app's docs/uptime-monitoring.md.

/** The probe cadence: one check of every monitored site per 5-minute UTC slot. */
export const UPTIME_SLOT_MS = 5 * 60 * 1000;
export const UPTIME_HOUR_MS = 60 * 60 * 1000;
export const UPTIME_DAY_MS = 24 * UPTIME_HOUR_MS;

/** Individual checks are kept 24 hours (plus one hour of margin, so a 24h history read always finds them). */
export const UPTIME_SAMPLE_RETENTION_MS = 25 * UPTIME_HOUR_MS;
/** Hourly aggregates and monitoring intervals are kept 30 days (plus one day of margin). */
export const UPTIME_HOURLY_RETENTION_MS = 31 * UPTIME_DAY_MS;
/**
 * app refuses a report whose slot is older than 24 hours. A queued report older than this is dropped and counted
 * as lost delivery; one hour of margin covers clock skew and the last retry.
 */
export const UPTIME_REPORT_MAX_AGE_MS = 23 * UPTIME_HOUR_MS;

/** app's batch limit for one POST .../reports. */
export const UPTIME_REPORT_BATCH_MAX = 200;
export const UPTIME_DISCOVERY_PAGE_LIMIT = 100;
export const UPTIME_MANIFEST_PAGE_LIMIT = 200;
/** app's reconciliation rule: at most 20 manifest reads per cell per cycle. */
export const UPTIME_MANIFEST_READS_PER_CYCLE = 20;
/** app's limit on the redirect hosts of one site. */
export const UPTIME_REDIRECT_HOSTS_MAX = 20;
/** app's latency bound for a report. */
export const UPTIME_LATENCY_MAX_MS = 60_000;

export const UPTIME_FAILURE_CATEGORIES = [
  "http-status",
  "dns",
  "tls",
  "connect",
  "timeout",
  "redirect",
  "challenge",
  "other",
] as const;
export type UptimeFailureCategory = (typeof UPTIME_FAILURE_CATEGORIES)[number];

// The id grammar of app (cuid, or a test fixture id). Every cell and site id is checked against it before it is
// used in a URL path, a Durable Object name or a SQL parameter.
const UPTIME_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export function isUptimeId(value: unknown): value is string {
  return typeof value === "string" && UPTIME_ID_PATTERN.test(value);
}

/** The Durable Object name of one cell's uptime work. One object per cell, so cells never share a probe loop. */
export function uptimeCellObjectName(cellId: string): string {
  return `uptime-cell:${cellId}`;
}

/** The one discovery object of this agency Worker (each Worker belongs to exactly one agency). */
export const UPTIME_DISCOVERY_OBJECT_NAME = "uptime-discovery";

// ── Probe targets: public HTTPS host names only ─────────────────────────────────────────────────────────

// A DNS name: 1-63-character labels of letters, digits and hyphens, an alphabetic top label, at most 253
// characters. An IPv4 literal never matches (its top label is digits), an IPv6 literal never matches (it has
// colons or brackets), and neither does a host with a port or user info. Same grammar as app's
// isPublicMonitorableHost, so a host app monitors is one the Worker accepts.
const PUBLIC_HOST_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Top labels that never resolve on the public internet (RFC 2606, RFC 6761, RFC 6762 and common private use).
const PRIVATE_TOP_LABELS = new Set([
  "localhost",
  "local",
  "internal",
  "test",
  "example",
  "invalid",
  "lan",
  "home",
  "corp",
  "intranet",
  "private",
  "arpa",
  "localdomain",
  "onion",
  "alt",
]);

/**
 * True when `host` is a public DNS name that a probe may reach over HTTPS on the default port. Refused: an IP
 * literal of either family, a host with a port or user info, a single label, a trailing dot, upper case (app sends
 * lower case; anything else is not the registered host) and a private-use top label. A refused host is never
 * fetched, so it cannot become a path into a private network.
 */
export function isPublicProbeHost(host: unknown): host is string {
  if (typeof host !== "string") {
    return false;
  }
  if (!PUBLIC_HOST_PATTERN.test(host)) {
    return false;
  }
  const labels = host.split(".");
  const topLabel = labels[labels.length - 1];
  if (PRIVATE_TOP_LABELS.has(topLabel)) {
    return false;
  }
  return true;
}

// ── Discovery: GET /api/agency/uptime/cells ─────────────────────────────────────────────────────────────

export interface UptimeDiscoveryPage {
  cellIds: string[];
  nextCursor: string | null;
}

export type ParseVerdict<T> = { ok: true; value: T } | { ok: false; reason: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isWholeNumberInRange(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= minimum && value <= maximum;
}

export function parseUptimeDiscoveryPage(raw: unknown): ParseVerdict<UptimeDiscoveryPage> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "the discovery answer is not a JSON object" };
  }
  if (!Array.isArray(raw.cells) || raw.cells.length > UPTIME_DISCOVERY_PAGE_LIMIT) {
    return { ok: false, reason: `cells must be an array of at most ${UPTIME_DISCOVERY_PAGE_LIMIT} items` };
  }
  const cellIds: string[] = [];
  for (const cell of raw.cells) {
    if (!isPlainObject(cell) || !isUptimeId(cell.cellId)) {
      return { ok: false, reason: "each cell must carry a cellId of the platform id grammar" };
    }
    cellIds.push(cell.cellId);
  }
  const nextCursor = raw.nextCursor;
  if (nextCursor !== null && !isUptimeId(nextCursor)) {
    return { ok: false, reason: "nextCursor must be null or a cell id" };
  }
  return { ok: true, value: { cellIds, nextCursor } };
}

// ── Manifest: GET /api/agency/uptime/cells/<cellId>/manifest ────────────────────────────────────────────

export interface UptimeManifestEntry {
  siteId: string;
  cellSeq: number;
  targetRevision: number;
  generation: number;
  /**
   * True only when app monitors the site AND its hosts pass the Worker's own host rules. A monitored entry whose
   * host the Worker refuses is kept as `refusedHost` so the cause is logged; it is never probed.
   */
  monitored: boolean;
  refusedHost: boolean;
  host: string | null;
  redirectHosts: string[];
}

export interface UptimeManifestPage {
  cellId: string;
  manifestSeq: number;
  nextSince: number;
  hasMore: boolean;
  reconcilePending: boolean;
  entries: UptimeManifestEntry[];
}

const SEQUENCE_MAX = 2_000_000_000;

function parseManifestEntry(raw: unknown): ParseVerdict<UptimeManifestEntry> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "a manifest entry is not a JSON object" };
  }
  if (!isUptimeId(raw.siteId)) {
    return { ok: false, reason: "a manifest entry has no valid siteId" };
  }
  if (!isWholeNumberInRange(raw.cellSeq, 1, SEQUENCE_MAX)) {
    return { ok: false, reason: "a manifest entry has no valid cellSeq" };
  }
  if (!isWholeNumberInRange(raw.targetRevision, 1, SEQUENCE_MAX)) {
    return { ok: false, reason: "a manifest entry has no valid targetRevision" };
  }
  if (typeof raw.monitored !== "boolean") {
    return { ok: false, reason: "a manifest entry has no monitored flag" };
  }
  // app gives generation 0 to a site that has never been monitored (its first target was provisioning, no-host,
  // stopped...: app's nextTargetVersion). A monitored entry always has generation 1 or more, which app's report
  // validator needs, so only a not-monitored entry may carry 0.
  let lowestGeneration = 1;
  if (!raw.monitored) {
    lowestGeneration = 0;
  }
  if (!isWholeNumberInRange(raw.generation, lowestGeneration, SEQUENCE_MAX)) {
    return { ok: false, reason: "a manifest entry has no valid generation" };
  }
  const base = {
    siteId: raw.siteId,
    cellSeq: raw.cellSeq,
    targetRevision: raw.targetRevision,
    generation: raw.generation,
  };
  if (!raw.monitored) {
    return { ok: true, value: { ...base, monitored: false, refusedHost: false, host: null, redirectHosts: [] } };
  }

  // A monitored entry: the host and every redirect host must be public DNS names. A refused host stops the
  // probe of this site (it is a monitoring gap, logged), never a fabricated failure.
  const refused = { ...base, monitored: false, refusedHost: true, host: null, redirectHosts: [] };
  if (!isPublicProbeHost(raw.host)) {
    return { ok: true, value: refused };
  }
  if (!Array.isArray(raw.redirectHosts) || raw.redirectHosts.length > UPTIME_REDIRECT_HOSTS_MAX) {
    return { ok: true, value: refused };
  }
  const redirectHosts: string[] = [];
  for (const redirectHost of raw.redirectHosts) {
    if (!isPublicProbeHost(redirectHost)) {
      return { ok: true, value: refused };
    }
    if (redirectHost !== raw.host && !redirectHosts.includes(redirectHost)) {
      redirectHosts.push(redirectHost);
    }
  }
  return { ok: true, value: { ...base, monitored: true, refusedHost: false, host: raw.host, redirectHosts } };
}

/** Validate one manifest page for exactly the cell the Worker asked about. */
export function parseUptimeManifestPage(raw: unknown, expectedCellId: string): ParseVerdict<UptimeManifestPage> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "the manifest answer is not a JSON object" };
  }
  if (raw.cellId !== expectedCellId) {
    return { ok: false, reason: "the manifest names another cell" };
  }
  if (!isWholeNumberInRange(raw.manifestSeq, 0, SEQUENCE_MAX)) {
    return { ok: false, reason: "manifestSeq must be a whole number" };
  }
  if (!isWholeNumberInRange(raw.nextSince, 0, SEQUENCE_MAX)) {
    return { ok: false, reason: "nextSince must be a whole number" };
  }
  if (typeof raw.hasMore !== "boolean") {
    return { ok: false, reason: "hasMore must be a boolean" };
  }
  // Older app builds may omit reconcilePending; absent means nothing more to walk.
  let reconcilePending = false;
  if (raw.reconcilePending !== undefined) {
    if (typeof raw.reconcilePending !== "boolean") {
      return { ok: false, reason: "reconcilePending must be a boolean" };
    }
    reconcilePending = raw.reconcilePending;
  }
  if (!Array.isArray(raw.entries) || raw.entries.length > 500) {
    return { ok: false, reason: "entries must be an array of at most 500 items" };
  }
  const entries: UptimeManifestEntry[] = [];
  let previousSeq = 0;
  for (const rawEntry of raw.entries) {
    const verdict = parseManifestEntry(rawEntry);
    if (!verdict.ok) {
      return verdict;
    }
    if (verdict.value.cellSeq <= previousSeq) {
      return { ok: false, reason: "manifest entries must be in rising cellSeq order" };
    }
    previousSeq = verdict.value.cellSeq;
    entries.push(verdict.value);
  }
  return {
    ok: true,
    value: {
      cellId: expectedCellId,
      manifestSeq: raw.manifestSeq,
      nextSince: raw.nextSince,
      hasMore: raw.hasMore,
      reconcilePending,
      entries,
    },
  };
}

// ── Reports: POST /api/agency/uptime/cells/<cellId>/reports ─────────────────────────────────────────────

/** One check report, exactly the shape app validates (validateUptimeReport). */
export interface UptimeReportBody {
  siteId: string;
  targetRevision: number;
  generation: number;
  scheduledAt: string;
  checkedAt: string;
  outcome: "up" | "down";
  latencyMs: number | null;
  httpStatus: number | null;
  failureCategory: UptimeFailureCategory | null;
}

/** What the Worker does with one queued report after app answered the batch. */
export type UptimeReportDisposition = "delivered" | "duplicate" | "rejected";

export interface UptimeReportOutcome {
  index: number;
  disposition: UptimeReportDisposition;
  reason: string | null;
}

/**
 * Parse app's per-report answer. `applied`, `duplicate` and `rejected` are final (the report is dropped). An index
 * app did not answer stays queued for the next attempt.
 */
export function parseUptimeReportResults(raw: unknown, batchSize: number): ParseVerdict<UptimeReportOutcome[]> {
  if (!isPlainObject(raw) || !Array.isArray(raw.results)) {
    return { ok: false, reason: "the report answer has no results array" };
  }
  const outcomes: UptimeReportOutcome[] = [];
  for (const item of raw.results) {
    if (!isPlainObject(item) || !isWholeNumberInRange(item.index, 0, batchSize - 1)) {
      return { ok: false, reason: "each report result needs an index inside the batch" };
    }
    let disposition: UptimeReportDisposition;
    if (item.result === "applied") {
      disposition = "delivered";
    } else if (item.result === "duplicate") {
      disposition = "duplicate";
    } else if (item.result === "rejected") {
      disposition = "rejected";
    } else {
      return { ok: false, reason: "a report result must be applied, duplicate or rejected" };
    }
    let reason: string | null = null;
    if (typeof item.reason === "string") {
      reason = item.reason.slice(0, 200);
    }
    outcomes.push({ index: item.index, disposition, reason });
  }
  return { ok: true, value: outcomes };
}
