// agency-orchestrator#255 (doubleyoup#22): the uptime work of ONE cell, in one Durable Object per cell
// (`uptime-cell:<cellId>`). Protocol: app docs/uptime-monitoring.md.
//
// What it owns, all in its own SQLite storage:
//   - the cached manifest of the cell (one row per monitored site: host, redirect hosts, revision, generation) and
//     the stored `since` of app's manifest feed. Probes continue from this cache while app is unreachable;
//   - every check of the last 24 hours (uptime_samples) and hourly aggregates for 30 days (uptime_hourly);
//   - the monitoring intervals of each site (uptime_intervals), so the history says which slots were EXPECTED and a
//     slot with no check is a gap, never a success;
//   - a bounded retry queue of reports app has not accepted yet (uptime_reports).
//
// The schedule. One alarm chain per cell, so one slow cell never holds another. Each alarm invocation:
//   1. starts a new 5-minute slot when the clock has moved into one. Only the CURRENT slot is worked on: slots the
//      object missed (eviction, an outage) are not replayed, so a late wake-up is never a burst of requests. A missed
//      slot is a gap in the history;
//   2. reads app's manifest once per slot, then again while app says hasMore or reconcilePending, at most 20 reads
//      per slot (app's reconciliation rule), at most 2 per invocation;
//   3. probes a bounded batch of sites that have no check in this slot yet, least recently checked first, with at
//      most 6 probes in flight. A probe is claimed for 30 seconds before it starts, so a duplicate or retried alarm
//      never probes the same site twice in a slot, and a claim lost to an eviction is taken again;
//   4. sends the queued reports in one batch. Every check writes its report to the queue in the same transaction as
//      the sample and the observation state, and a report leaves the queue only after app's answer for it, so a
//      restart between the check and the delivery never loses a report;
//   5. sets the next alarm: at once while this slot has work left, else at the next slot plus a fixed per-cell
//      offset, so the cells of an agency do not all call app in the same second.
// Every number of work per invocation is bounded (probes, app reads, report batch), and the rest of a slot's work
// continues in the next invocation. No fixed site count: a cell with more sites than a slot can check shows the
// missed checks as gaps (coverage loss), and the least-recently-checked order spreads that loss over all sites.
//
// The engine (UptimeCellEngine) takes its clock, network, app transport and alarm control as parameters, so tests
// drive it with fake clocks and fake networks against the real Durable Object storage.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env.js";
import { isAppCellNotFound, uptimeAppTransport, type UptimeAppTransport } from "./uptime-app.js";
import { initialLocalObservation, observeCheck, type LocalObservation, type LocalObservedState } from "./uptime-observation.js";
import { probeHomepage, PROBE_MAX_FETCHES, PROBE_TIMEOUT_MS, type ProbeResult } from "./uptime-probe.js";
import {
  isUptimeId,
  parseUptimeManifestPage,
  parseUptimeReportResults,
  UPTIME_HOUR_MS,
  UPTIME_HOURLY_RETENTION_MS,
  UPTIME_MANIFEST_PAGE_LIMIT,
  UPTIME_MANIFEST_READS_PER_CYCLE,
  UPTIME_REPORT_BATCH_MAX,
  UPTIME_REPORT_MAX_AGE_MS,
  UPTIME_SAMPLE_RETENTION_MS,
  UPTIME_SLOT_MS,
  type UptimeManifestEntry,
  type UptimeReportBody,
} from "./uptime-protocol.js";
import { buildUptimeHistory, type UptimeHistoryResult } from "./uptime-history.js";
import type { UptimeHistoryRange } from "./dispatch-params-uptime.js";
import { errorMessage } from "./util.js";

/** Probes one invocation starts at most. Each can make PROBE_MAX_FETCHES fetches. */
export const UPTIME_PROBES_PER_INVOCATION = 48;
/** Probes in flight at once: the Workers runtime keeps at most 6 outbound connections open per invocation. */
export const UPTIME_PROBE_CONCURRENCY = 6;
/** No new probe starts after this long in one invocation; the next invocation continues. */
export const UPTIME_INVOCATION_PROBE_WINDOW_MS = 45_000;
/** Manifest reads in one invocation (app allows 20 per cell per slot; the rest continue in later invocations). */
export const UPTIME_MANIFEST_READS_PER_INVOCATION = 2;
/**
 * A claimed probe that recorded nothing for this long (an evicted invocation) is taken again. It covers the longest
 * invocation: the last probe starts at the end of the probe window and runs for at most the probe timeout.
 */
export const UPTIME_PROBE_CLAIM_MS = UPTIME_INVOCATION_PROBE_WINDOW_MS + PROBE_TIMEOUT_MS + 5_000;
/** The latest cell offset inside a slot. Probes start at slot start + offset; the rest of the slot is for work. */
export const UPTIME_CELL_OFFSET_MAX_MS = 60_000;

/** Report queue bounds: per site and per cell. Overflow drops the oldest and is counted, never silent. */
export const UPTIME_REPORT_QUEUE_PER_SITE_MAX = 64;
export const UPTIME_REPORT_QUEUE_MAX = 20_000;
const REPORT_RETRY_BASE_MS = 30_000;
const REPORT_RETRY_MAX_MS = 5 * 60 * 1000;

/** Rows one retention sweep deletes per table. Bounded, so a sweep is never one huge write. */
const RETENTION_SWEEP_ROWS = 2_000;
/** A stopped cell keeps its history for reads until it ages out; it wakes this often to delete expired rows. */
const STOPPED_CELL_CLEANUP_MS = 6 * UPTIME_HOUR_MS;

/** The worst-case subrequests one invocation makes: probes, manifest reads, one report batch, a token exchange. */
export const UPTIME_INVOCATION_SUBREQUEST_BUDGET =
  UPTIME_PROBES_PER_INVOCATION * PROBE_MAX_FETCHES + UPTIME_MANIFEST_READS_PER_INVOCATION + 1 + 1;

export function slotOf(milliseconds: number): number {
  return milliseconds - (milliseconds % UPTIME_SLOT_MS);
}

export function hourOf(milliseconds: number): number {
  return milliseconds - (milliseconds % UPTIME_HOUR_MS);
}

/** A fixed offset inside the slot for this cell (FNV-1a of the cell id), the same on every run. */
export function cellSlotOffsetMs(cellId: string): number {
  let hash = 0x811c9dc5;
  for (let index = 0; index < cellId.length; index += 1) {
    hash ^= cellId.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash % UPTIME_CELL_OFFSET_MAX_MS;
}

/** The storage the engine needs: the object's SQLite and its single-turn transaction. */
export interface UptimeCellStorage {
  sql: SqlStorage;
  transactionSync<T>(closure: () => T): T;
}

export interface UptimeAlarmControl {
  get(): Promise<number | null>;
  set(atMs: number): Promise<void>;
  delete(): Promise<void>;
}

export interface UptimeCellDependencies {
  now: () => number;
  /** The probe network. The Worker passes the global fetch; tests pass a fake network. */
  probeFetch: (request: Request) => Promise<Response>;
  app: UptimeAppTransport;
  alarms: UptimeAlarmControl;
  probeTimeoutMs?: number;
}

/** What the cell reports about its own health. Exposed in the history answer and logged, never shown as healthy. */
export interface UptimeCellStatus {
  cellId: string | null;
  active: boolean;
  monitoredSites: number;
  currentSlot: number | null;
  manifestSince: number;
  lastManifestOkAt: number | null;
  lastManifestError: string | null;
  reportQueueLength: number;
  oldestQueuedReportSlot: number | null;
  lastReportOkAt: number | null;
  lastReportError: string | null;
  reportsDropped: number;
  reportsRejected: number;
}

interface SiteRow {
  site_id: string;
  target_revision: number;
  generation: number;
  host: string;
  redirect_hosts: string;
  obs_state: string;
  obs_last_slot: number | null;
  obs_failures: number;
  obs_open: number;
  last_checked_slot: number;
  unprobeable: number;
  [key: string]: SqlStorageValue;
}

interface ProbeJob {
  siteId: string;
  targetRevision: number;
  generation: number;
  host: string;
  redirectHosts: string[];
}

interface PendingReport {
  siteId: string;
  slot: number;
  generation: number;
  significant: boolean;
  body: UptimeReportBody;
}

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS uptime_meta (key TEXT PRIMARY KEY, value)",
  "CREATE TABLE IF NOT EXISTS uptime_sites (" +
    "site_id TEXT PRIMARY KEY, cell_seq INTEGER NOT NULL, target_revision INTEGER NOT NULL, generation INTEGER NOT NULL, " +
    "host TEXT NOT NULL, redirect_hosts TEXT NOT NULL, " +
    "obs_state TEXT NOT NULL, obs_last_slot INTEGER, obs_failures INTEGER NOT NULL, obs_open INTEGER NOT NULL, " +
    "last_checked_slot INTEGER NOT NULL, claim_until INTEGER NOT NULL, unprobeable INTEGER NOT NULL DEFAULT 0)",
  "CREATE INDEX IF NOT EXISTS uptime_sites_due ON uptime_sites (unprobeable, last_checked_slot, site_id)",
  "CREATE TABLE IF NOT EXISTS uptime_intervals (site_id TEXT NOT NULL, start_ms INTEGER NOT NULL, end_ms INTEGER, " +
    "PRIMARY KEY (site_id, start_ms))",
  // The retention sweeps select expired rows by time across all sites. These indexes make each sweep a range read
  // of the expired rows only, so its LIMIT bounds the rows READ, not just the rows deleted.
  "CREATE INDEX IF NOT EXISTS uptime_intervals_end ON uptime_intervals (end_ms)",
  "CREATE TABLE IF NOT EXISTS uptime_samples (site_id TEXT NOT NULL, slot INTEGER NOT NULL, checked_at INTEGER NOT NULL, " +
    "outcome TEXT NOT NULL, latency_ms INTEGER, http_status INTEGER, failure TEXT, target_revision INTEGER NOT NULL, " +
    "generation INTEGER NOT NULL, PRIMARY KEY (site_id, slot))",
  "CREATE INDEX IF NOT EXISTS uptime_samples_slot ON uptime_samples (slot)",
  "CREATE TABLE IF NOT EXISTS uptime_hourly (site_id TEXT NOT NULL, hour INTEGER NOT NULL, checks INTEGER NOT NULL, " +
    "up INTEGER NOT NULL, down INTEGER NOT NULL, latency_sum INTEGER NOT NULL, latency_max INTEGER, " +
    "PRIMARY KEY (site_id, hour))",
  "CREATE INDEX IF NOT EXISTS uptime_hourly_hour ON uptime_hourly (hour)",
  "CREATE TABLE IF NOT EXISTS uptime_reports (site_id TEXT NOT NULL, slot INTEGER NOT NULL, generation INTEGER NOT NULL, " +
    "significant INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (site_id, slot))",
  "CREATE INDEX IF NOT EXISTS uptime_reports_slot ON uptime_reports (slot)",
];

export function ensureUptimeCellSchema(sql: SqlStorage): void {
  for (const statement of SCHEMA) {
    sql.exec(statement);
  }
}

export class UptimeCellEngine {
  private readonly sql: SqlStorage;

  constructor(
    private readonly storage: UptimeCellStorage,
    private readonly deps: UptimeCellDependencies,
  ) {
    this.sql = storage.sql;
    ensureUptimeCellSchema(this.sql);
  }

  // ── meta ──────────────────────────────────────────────────────────────────────────────────────────────

  private metaValue(key: string): SqlStorageValue | null {
    const rows = this.sql.exec<{ value: SqlStorageValue }>("SELECT value FROM uptime_meta WHERE key = ?", key).toArray();
    if (rows.length === 0) {
      return null;
    }
    return rows[0].value;
  }

  private metaNumber(key: string): number | null {
    const value = this.metaValue(key);
    if (typeof value !== "number") {
      return null;
    }
    return value;
  }

  private metaString(key: string): string | null {
    const value = this.metaValue(key);
    if (typeof value !== "string") {
      return null;
    }
    return value;
  }

  private setMeta(key: string, value: string | number | null): void {
    this.sql.exec(
      "INSERT INTO uptime_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      value,
    );
  }

  private addToMetaCounter(key: string, amount: number): void {
    const current = this.metaNumber(key) ?? 0;
    this.setMeta(key, current + amount);
  }

  // ── lifecycle (called by the discovery object) ───────────────────────────────────────────────────────

  /**
   * Discovery listed this cell. Record its id, mark it active and make sure an alarm is set. Idempotent: called on
   * every discovery walk, which also re-arms a cell whose alarm was lost.
   */
  async sync(cellId: string): Promise<void> {
    if (!isUptimeId(cellId)) {
      throw new Error("uptime cell sync: invalid cell id");
    }
    const knownCellId = this.metaString("cell_id");
    if (knownCellId !== null && knownCellId !== cellId) {
      // One object per cell id (the object name carries it). A different id here is a wiring bug; refuse it.
      throw new Error("uptime cell sync: this object belongs to another cell");
    }
    this.setMeta("cell_id", cellId);
    const wasActive = this.metaNumber("active") === 1;
    this.setMeta("active", 1);
    if (!wasActive) {
      // A new or a stopped cell: start now (a stopped cell's alarm is a cleanup hours away).
      console.log(`uptime: cell ${cellId} started`);
      await this.deps.alarms.set(this.deps.now());
      return;
    }
    const alarm = await this.deps.alarms.get();
    if (alarm === null) {
      await this.deps.alarms.set(this.deps.now());
    }
  }

  /**
   * Stop this cell's work: app no longer lists it for this agency (or answered not_found). Monitoring intervals end
   * now, the cached manifest and the report queue are dropped. The history stays readable until retention removes
   * it; a cleanup alarm runs until then.
   */
  async stop(reason: string): Promise<void> {
    const now = this.deps.now();
    const cellId = this.metaString("cell_id");
    const queued = this.queueLength();
    this.storage.transactionSync(() => {
      this.sql.exec("UPDATE uptime_intervals SET end_ms = ? WHERE end_ms IS NULL", this.intervalEndFor(now));
      this.sql.exec("DELETE FROM uptime_sites");
      this.sql.exec("DELETE FROM uptime_reports");
      this.setMeta("active", 0);
      this.setMeta("manifest_since", 0);
      this.setMeta("slot", null);
      if (queued > 0) {
        this.addToMetaCounter("reports_dropped", queued);
      }
    });
    console.warn(`uptime: cell ${cellId ?? "(unknown)"} stopped: ${reason}; ${queued} queued reports dropped`);
    await this.deps.alarms.set(now + STOPPED_CELL_CLEANUP_MS);
  }

  private intervalEndFor(now: number): number {
    // The current slot still counts as expected only when it was already worked on; an interval ends on a slot edge.
    return slotOf(now);
  }

  // ── the alarm ─────────────────────────────────────────────────────────────────────────────────────────

  async runAlarm(): Promise<void> {
    const cellId = this.metaString("cell_id");
    const active = this.metaNumber("active") === 1;
    if (cellId === null || !active) {
      await this.runStoppedCleanup();
      return;
    }

    const invocationStart = this.deps.now();
    const currentSlot = slotOf(invocationStart);
    if (this.metaNumber("slot") !== currentSlot) {
      this.beginSlot(currentSlot);
    }

    const manifestStopped = await this.readManifestStep(cellId);
    if (manifestStopped) {
      return;
    }

    await this.probeBatch(currentSlot, invocationStart);
    this.trimReportQueueToCellCap();

    const deliveryStopped = await this.deliverReports(cellId);
    if (deliveryStopped) {
      return;
    }

    await this.scheduleNext(cellId, currentSlot);
  }

  private beginSlot(slot: number): void {
    this.storage.transactionSync(() => {
      this.setMeta("slot", slot);
      this.setMeta("manifest_reads", 0);
      this.setMeta("manifest_done", 0);
    });
    this.sweepRetention(slot);
  }

  private async scheduleNext(cellId: string, currentSlot: number): Promise<void> {
    const now = this.deps.now();
    const stillInSlot = slotOf(now) === currentSlot;
    if (stillInSlot && (this.hasDueSites(currentSlot) || this.manifestReadsLeft())) {
      await this.deps.alarms.set(now);
      return;
    }
    // The last batch was full and app accepted it: more backlog is waiting, so drain it now, one batch per
    // invocation. A partial or failed batch never loops: it waits for the next slot or its backoff.
    if (this.metaNumber("report_batch_full") === 1 && this.hasQueuedReports()) {
      await this.deps.alarms.set(now);
      return;
    }
    let next = currentSlot + UPTIME_SLOT_MS + cellSlotOffsetMs(cellId);
    // A site of this slot still held by another invocation's claim (a duplicate alarm, or one that was evicted):
    // wake when the claim ends, so the site is still checked in this slot if that invocation never records it.
    const heldClaimEnd = this.sql
      .exec<{ claim: number | null }>("SELECT MIN(claim_until) AS claim FROM uptime_sites WHERE unprobeable = 0 AND last_checked_slot < ?", currentSlot)
      .one().claim;
    if (stillInSlot && heldClaimEnd !== null && heldClaimEnd > now && heldClaimEnd < next) {
      next = heldClaimEnd;
    }
    if (!stillInSlot) {
      // The invocation ran past its slot: the next slot has begun already, so work on it now.
      next = now;
    }
    // A report retry that is due before the next slot gets its own earlier wake-up.
    const retryAt = this.metaNumber("report_retry_at");
    if (this.hasQueuedReports() && retryAt !== null && retryAt > now && retryAt < next) {
      next = retryAt;
    }
    await this.deps.alarms.set(next);
  }

  private async runStoppedCleanup(): Promise<void> {
    const now = this.deps.now();
    this.sweepRetention(slotOf(now));
    // Existence checks, not counts: each reads at most one row.
    const remaining = this.sql
      .exec<{ remaining: number }>(
        "SELECT EXISTS (SELECT 1 FROM uptime_samples) OR EXISTS (SELECT 1 FROM uptime_hourly) OR " +
          "EXISTS (SELECT 1 FROM uptime_intervals) AS remaining",
      )
      .one().remaining;
    if (remaining === 1) {
      await this.deps.alarms.set(now + STOPPED_CELL_CLEANUP_MS);
      return;
    }
    await this.deps.alarms.delete();
  }

  // ── retention: incremental and bounded ───────────────────────────────────────────────────────────────

  private sweepRetention(slot: number): void {
    const sampleCutoff = slot - UPTIME_SAMPLE_RETENTION_MS;
    const hourlyCutoff = slot - UPTIME_HOURLY_RETENTION_MS;
    this.sql.exec(
      "DELETE FROM uptime_samples WHERE rowid IN (SELECT rowid FROM uptime_samples WHERE slot < ? LIMIT ?)",
      sampleCutoff,
      RETENTION_SWEEP_ROWS,
    );
    this.sql.exec(
      "DELETE FROM uptime_hourly WHERE rowid IN (SELECT rowid FROM uptime_hourly WHERE hour < ? LIMIT ?)",
      hourlyCutoff,
      RETENTION_SWEEP_ROWS,
    );
    this.sql.exec(
      "DELETE FROM uptime_intervals WHERE rowid IN " +
        "(SELECT rowid FROM uptime_intervals WHERE end_ms IS NOT NULL AND end_ms < ? LIMIT ?)",
      hourlyCutoff,
      RETENTION_SWEEP_ROWS,
    );
    const reportCutoff = slot - UPTIME_REPORT_MAX_AGE_MS;
    const expired = this.sql
      .exec("DELETE FROM uptime_reports WHERE rowid IN (SELECT rowid FROM uptime_reports WHERE slot < ? LIMIT ?)", reportCutoff, RETENTION_SWEEP_ROWS)
      .rowsWritten;
    if (expired > 0) {
      this.addToMetaCounter("reports_dropped", expired);
      console.warn(`uptime: cell ${this.metaString("cell_id")}: ${expired} undelivered reports passed app's 24-hour limit and were dropped`);
    }
  }

  // ── manifest ──────────────────────────────────────────────────────────────────────────────────────────

  private manifestReadsLeft(): boolean {
    if (this.metaNumber("manifest_done") === 1) {
      return false;
    }
    return (this.metaNumber("manifest_reads") ?? 0) < UPTIME_MANIFEST_READS_PER_CYCLE;
  }

  /** Returns true when app said the cell is gone and the cell stopped. */
  private async readManifestStep(cellId: string): Promise<boolean> {
    for (let read = 0; read < UPTIME_MANIFEST_READS_PER_INVOCATION; read += 1) {
      if (!this.manifestReadsLeft()) {
        return false;
      }
      const since = this.metaNumber("manifest_since") ?? 0;
      const path = `/api/agency/uptime/cells/${encodeURIComponent(cellId)}/manifest?since=${since}&limit=${UPTIME_MANIFEST_PAGE_LIMIT}`;
      this.addToMetaCounter("manifest_reads", 1);
      const outcome = await this.deps.app(path, { method: "GET" });
      if (isAppCellNotFound(outcome)) {
        await this.stop("app answered not_found for the manifest");
        return true;
      }
      if (outcome.kind === "failed" || outcome.status !== 200) {
        let detail = "";
        if (outcome.kind === "failed") {
          detail = outcome.detail;
        } else {
          detail = `HTTP ${outcome.status}`;
        }
        // Not a gap: the probes continue from the cached manifest. The next slot reads again.
        this.setMeta("last_manifest_error", detail.slice(0, 200));
        this.setMeta("manifest_done", 1);
        console.warn(`uptime: cell ${cellId}: manifest read failed (${detail}); probing from the cached manifest`);
        return false;
      }
      const page = parseUptimeManifestPage(outcome.body, cellId);
      if (!page.ok) {
        this.setMeta("last_manifest_error", `invalid manifest: ${page.reason}`);
        this.setMeta("manifest_done", 1);
        console.warn(`uptime: cell ${cellId}: app's manifest was refused: ${page.reason}`);
        return false;
      }
      this.applyManifestPage(cellId, since, page.value);
      if (!page.value.hasMore && !page.value.reconcilePending) {
        this.setMeta("manifest_done", 1);
      }
    }
    return false;
  }

  private applyManifestPage(
    cellId: string,
    since: number,
    page: { manifestSeq: number; nextSince: number; entries: UptimeManifestEntry[] },
  ): void {
    const now = this.deps.now();
    this.storage.transactionSync(() => {
      if (page.manifestSeq < since) {
        // app's feed is behind what this cell read (a restored app database). Read the whole feed again; its entries
        // (tombstones included) replace every cached row.
        console.warn(`uptime: cell ${cellId}: app's manifestSeq ${page.manifestSeq} is behind the stored since ${since}; reading the whole feed again`);
        this.setMeta("manifest_since", 0);
        this.setMeta("manifest_done", 0);
        return;
      }
      for (const entry of page.entries) {
        this.applyManifestEntry(cellId, entry, now);
      }
      this.setMeta("manifest_since", page.nextSince);
      this.setMeta("last_manifest_ok_at", now);
      this.setMeta("last_manifest_error", null);
    });
  }

  private applyManifestEntry(cellId: string, entry: UptimeManifestEntry, now: number): void {
    const existing = this.sql
      .exec<SiteRow>("SELECT * FROM uptime_sites WHERE site_id = ?", entry.siteId)
      .toArray()[0];

    if (!entry.monitored && !entry.refusedHost) {
      // app does not monitor the site on this cell (moved, deleted, stopped, suspended...): no slot is expected.
      if (existing === undefined) {
        return;
      }
      this.endMonitoring(entry.siteId, existing, now);
      return;
    }

    // app monitors the site. When the Worker refuses its host (or a redirect host), the site stays in the cached
    // manifest and its monitoring interval stays open, so every slot is still EXPECTED and shows as a gap, and the
    // history names the cause. It is not probed and nothing is reported, so app shows "unknown", never "up".
    let host = "";
    let redirectHosts: string[] = [];
    let unprobeable = 1;
    if (entry.monitored && entry.host !== null) {
      host = entry.host;
      redirectHosts = entry.redirectHosts;
      unprobeable = 0;
    }
    if (unprobeable === 1) {
      console.warn(
        `uptime: cell ${cellId}: site ${entry.siteId} has a host the Worker does not probe (not a public HTTPS name); ` +
          "it stays expected and shows as a monitoring gap",
      );
    }

    const redirectHostsText = JSON.stringify(redirectHosts);
    if (existing === undefined) {
      const initial = initialLocalObservation();
      this.sql.exec(
        "INSERT INTO uptime_sites (site_id, cell_seq, target_revision, generation, host, redirect_hosts, obs_state, " +
          "obs_last_slot, obs_failures, obs_open, last_checked_slot, claim_until, unprobeable) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)",
        entry.siteId,
        entry.cellSeq,
        entry.targetRevision,
        entry.generation,
        host,
        redirectHostsText,
        initial.state,
        initial.lastSlot,
        initial.consecutiveFailures,
        0,
        unprobeable,
      );
      // Monitoring is expected from the current slot on. An interval that ended at or after this slot (a stop and a
      // restart close together) is reopened instead, so two intervals never overlap and no slot counts twice.
      const reopened = this.sql.exec(
        "UPDATE uptime_intervals SET end_ms = NULL WHERE site_id = ? AND end_ms IS NOT NULL AND end_ms >= ?",
        entry.siteId,
        slotOf(now),
      ).rowsWritten;
      if (reopened === 0) {
        this.sql.exec("INSERT OR IGNORE INTO uptime_intervals (site_id, start_ms, end_ms) VALUES (?, ?, NULL)", entry.siteId, slotOf(now));
      }
      return;
    }

    if (entry.generation !== existing.generation) {
      // A new observation generation (host or cell changed, or monitoring restarted): the local streak starts from
      // scratch and queued reports of the old generation are dropped (app would reject them as obsolete).
      const initial = initialLocalObservation();
      this.sql.exec(
        "UPDATE uptime_sites SET cell_seq = ?, target_revision = ?, generation = ?, host = ?, redirect_hosts = ?, " +
          "obs_state = ?, obs_last_slot = ?, obs_failures = ?, obs_open = 0, unprobeable = ? WHERE site_id = ?",
        entry.cellSeq,
        entry.targetRevision,
        entry.generation,
        host,
        redirectHostsText,
        initial.state,
        initial.lastSlot,
        initial.consecutiveFailures,
        unprobeable,
        entry.siteId,
      );
      this.sql.exec("DELETE FROM uptime_reports WHERE site_id = ? AND generation <> ?", entry.siteId, entry.generation);
      return;
    }

    this.sql.exec(
      "UPDATE uptime_sites SET cell_seq = ?, target_revision = ?, host = ?, redirect_hosts = ?, unprobeable = ? WHERE site_id = ?",
      entry.cellSeq,
      entry.targetRevision,
      host,
      redirectHostsText,
      unprobeable,
      entry.siteId,
    );
  }

  private endMonitoring(siteId: string, existing: SiteRow, now: number): void {
    let end = slotOf(now);
    if (existing.last_checked_slot === slotOf(now)) {
      // The current slot has a check already: it stays inside the expected window.
      end = slotOf(now) + UPTIME_SLOT_MS;
    }
    this.sql.exec("UPDATE uptime_intervals SET end_ms = ? WHERE site_id = ? AND end_ms IS NULL", end, siteId);
    this.sql.exec("DELETE FROM uptime_sites WHERE site_id = ?", siteId);
    this.sql.exec("DELETE FROM uptime_reports WHERE site_id = ?", siteId);
  }

  // ── probes ────────────────────────────────────────────────────────────────────────────────────────────

  private hasDueSites(slot: number): boolean {
    const rows = this.sql
      .exec("SELECT 1 AS due FROM uptime_sites WHERE unprobeable = 0 AND last_checked_slot < ? AND claim_until <= ? LIMIT 1", slot, this.deps.now())
      .toArray();
    return rows.length > 0;
  }

  /** Claim the next batch: sites with no check in this slot, least recently checked first. */
  private claimBatch(slot: number, size: number): ProbeJob[] {
    const now = this.deps.now();
    return this.storage.transactionSync(() => {
      const rows = this.sql
        .exec<SiteRow>(
          "SELECT * FROM uptime_sites WHERE unprobeable = 0 AND last_checked_slot < ? AND claim_until <= ? " +
            "ORDER BY last_checked_slot ASC, site_id ASC LIMIT ?",
          slot,
          now,
          size,
        )
        .toArray();
      const jobs: ProbeJob[] = [];
      for (const row of rows) {
        this.sql.exec("UPDATE uptime_sites SET claim_until = ? WHERE site_id = ?", now + UPTIME_PROBE_CLAIM_MS, row.site_id);
        let redirectHosts: string[] = [];
        try {
          redirectHosts = JSON.parse(row.redirect_hosts) as string[];
        } catch {
          redirectHosts = [];
        }
        jobs.push({
          siteId: row.site_id,
          targetRevision: row.target_revision,
          generation: row.generation,
          host: row.host,
          redirectHosts,
        });
      }
      return jobs;
    });
  }

  private async probeBatch(slot: number, invocationStart: number): Promise<void> {
    const jobs = this.claimBatch(slot, UPTIME_PROBES_PER_INVOCATION);
    let nextJobIndex = 0;

    const worker = async (): Promise<void> => {
      for (;;) {
        if (nextJobIndex >= jobs.length) {
          return;
        }
        const now = this.deps.now();
        if (now - invocationStart >= UPTIME_INVOCATION_PROBE_WINDOW_MS || slotOf(now) !== slot) {
          // Out of time for this invocation, or the slot ended: the unstarted claims expire and the next
          // invocation takes them (in this slot) or the next slot starts afresh.
          return;
        }
        const job = jobs[nextJobIndex];
        nextJobIndex += 1;
        const startedAt = this.deps.now();
        let result: ProbeResult;
        try {
          result = await probeHomepage(
            { host: job.host, redirectHosts: job.redirectHosts },
            { fetch: this.deps.probeFetch, now: this.deps.now, timeoutMs: this.deps.probeTimeoutMs },
          );
        } catch (error) {
          // probeHomepage never throws; if it did, the check could not be made: a gap, not a failure.
          console.error(`uptime: probe of site ${job.siteId} could not run: ${errorMessage(error)}`);
          continue;
        }
        this.recordCheck(job, slotOf(startedAt), startedAt, result);
      }
    };

    const workers: Promise<void>[] = [];
    const workerCount = Math.min(UPTIME_PROBE_CONCURRENCY, jobs.length);
    for (let index = 0; index < workerCount; index += 1) {
      workers.push(worker());
    }
    await Promise.all(workers);

    // Claims this invocation did not start go back at once, so the next invocation of the slot takes them.
    for (let index = nextJobIndex; index < jobs.length; index += 1) {
      this.sql.exec("UPDATE uptime_sites SET claim_until = 0 WHERE site_id = ?", jobs[index].siteId);
    }
  }

  /**
   * Store one check: the sample, the hourly aggregate, the site's local observation AND its report for app, all in
   * one transaction. The report goes into the durable queue here, before any delivery attempt, so a restart after
   * this commit cannot lose it: the site is marked checked for the slot only together with its queued report.
   * A stale result (the site left the manifest, or its generation changed while the probe ran) stores nothing and
   * is a gap: a check of an old host is never reported for the new one.
   */
  private recordCheck(job: ProbeJob, slot: number, startedAt: number, result: ProbeResult): void {
    this.storage.transactionSync(() => {
      const site = this.sql.exec<SiteRow>("SELECT * FROM uptime_sites WHERE site_id = ?", job.siteId).toArray()[0];
      if (site === undefined || site.generation !== job.generation || site.host !== job.host) {
        if (site !== undefined) {
          this.sql.exec("UPDATE uptime_sites SET claim_until = 0 WHERE site_id = ?", job.siteId);
        }
        return;
      }

      let latencyMs: number | null = null;
      let httpStatus: number | null = result.httpStatus;
      let failureCategory: string | null = null;
      if (result.outcome === "up") {
        latencyMs = result.latencyMs;
      } else {
        latencyMs = result.latencyMs;
        failureCategory = result.failureCategory;
      }

      const inserted = this.sql.exec(
        "INSERT INTO uptime_samples (site_id, slot, checked_at, outcome, latency_ms, http_status, failure, target_revision, generation) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(site_id, slot) DO NOTHING",
        job.siteId,
        slot,
        startedAt,
        result.outcome,
        latencyMs,
        httpStatus,
        failureCategory,
        job.targetRevision,
        job.generation,
      ).rowsWritten;
      if (inserted === 0) {
        // This slot of the site has a check already (a duplicate alarm): keep the first one.
        this.sql.exec("UPDATE uptime_sites SET last_checked_slot = ?, claim_until = 0 WHERE site_id = ?", slot, job.siteId);
        return;
      }

      let upCount = 0;
      let downCount = 0;
      let latencyForAggregate = 0;
      let latencyMaxForAggregate: number | null = null;
      if (result.outcome === "up") {
        upCount = 1;
        latencyForAggregate = result.latencyMs;
        latencyMaxForAggregate = result.latencyMs;
      } else {
        downCount = 1;
      }
      const hour = hourOf(slot);
      this.sql.exec(
        "INSERT INTO uptime_hourly (site_id, hour, checks, up, down, latency_sum, latency_max) VALUES (?, ?, 1, ?, ?, ?, ?) " +
          "ON CONFLICT(site_id, hour) DO UPDATE SET checks = checks + 1, up = up + excluded.up, down = down + excluded.down, " +
          "latency_sum = latency_sum + excluded.latency_sum, " +
          "latency_max = CASE WHEN excluded.latency_max IS NULL THEN latency_max " +
          "WHEN latency_max IS NULL OR excluded.latency_max > latency_max THEN excluded.latency_max ELSE latency_max END",
        job.siteId,
        hour,
        upCount,
        downCount,
        latencyForAggregate,
        latencyMaxForAggregate,
      );
      // Per-site retention on write: one bounded delete through the primary key.
      this.sql.exec("DELETE FROM uptime_samples WHERE site_id = ? AND slot < ?", job.siteId, slot - UPTIME_SAMPLE_RETENTION_MS);

      const previous: LocalObservation = {
        state: site.obs_state as LocalObservedState,
        lastSlot: site.obs_last_slot,
        consecutiveFailures: site.obs_failures,
        openOutage: site.obs_open === 1,
      };
      const step = observeCheck(previous, slot, result.outcome);
      this.sql.exec(
        "UPDATE uptime_sites SET obs_state = ?, obs_last_slot = ?, obs_failures = ?, obs_open = ?, last_checked_slot = ?, " +
          "claim_until = 0 WHERE site_id = ?",
        step.next.state,
        step.next.lastSlot,
        step.next.consecutiveFailures,
        step.next.openOutage ? 1 : 0,
        slot,
        job.siteId,
      );

      let reportFailure: UptimeReportBody["failureCategory"] = null;
      if (result.outcome === "down") {
        reportFailure = result.failureCategory;
      }
      const body: UptimeReportBody = {
        siteId: job.siteId,
        targetRevision: job.targetRevision,
        generation: job.generation,
        scheduledAt: new Date(slot).toISOString(),
        checkedAt: new Date(startedAt).toISOString(),
        outcome: result.outcome,
        latencyMs,
        httpStatus,
        failureCategory: reportFailure,
      };
      this.enqueueReportInTransaction({ siteId: job.siteId, slot, generation: job.generation, significant: step.significant, body });
    });
  }

  // ── reports ───────────────────────────────────────────────────────────────────────────────────────────

  private queueLength(): number {
    return this.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM uptime_reports").one().total;
  }

  private hasQueuedReports(): boolean {
    return this.sql.exec("SELECT 1 AS queued FROM uptime_reports LIMIT 1").toArray().length > 0;
  }

  /**
   * Put one report in the durable queue. The caller holds the transaction (recordCheck), so the report commits with
   * its check. Bounded: an older queued report of the same site that app does not need for its state (not
   * significant) is dropped when a newer one arrives, so the queue keeps the transitions and the latest check of each
   * site, not every sample. Past the per-site cap the oldest is dropped and counted; the per-cell cap is applied
   * once per invocation (trimReportQueueToCellCap), not on every check.
   */
  private enqueueReportInTransaction(report: PendingReport): void {
    let dropped = 0;
    this.sql.exec(
      "DELETE FROM uptime_reports WHERE site_id = ? AND slot < ? AND significant = 0",
      report.siteId,
      report.slot,
    );
    this.sql.exec(
      "INSERT INTO uptime_reports (site_id, slot, generation, significant, body) VALUES (?, ?, ?, ?, ?) " +
        "ON CONFLICT(site_id, slot) DO NOTHING",
      report.siteId,
      report.slot,
      report.generation,
      report.significant ? 1 : 0,
      JSON.stringify(report.body),
    );
    // Reads at most the site's own queued rows, through the primary key (site_id, slot).
    dropped += this.sql.exec(
      "DELETE FROM uptime_reports WHERE site_id = ? AND slot IN " +
        "(SELECT slot FROM uptime_reports WHERE site_id = ? ORDER BY slot DESC LIMIT -1 OFFSET ?)",
      report.siteId,
      report.siteId,
      UPTIME_REPORT_QUEUE_PER_SITE_MAX,
    ).rowsWritten;
    if (dropped > 0) {
      this.addToMetaCounter("reports_dropped", dropped);
      console.warn(`uptime: cell ${this.metaString("cell_id")}: report queue full, ${dropped} oldest reports dropped`);
    }
  }

  /**
   * The per-cell queue cap. Run once per invocation, after the probes, so the queue exceeds the cap by at most one
   * invocation's checks between trims. The oldest reports go first, counted and logged.
   */
  private trimReportQueueToCellCap(): void {
    const total = this.queueLength();
    if (total <= UPTIME_REPORT_QUEUE_MAX) {
      return;
    }
    const dropped = this.sql.exec(
      "DELETE FROM uptime_reports WHERE rowid IN (SELECT rowid FROM uptime_reports ORDER BY slot ASC LIMIT ?)",
      total - UPTIME_REPORT_QUEUE_MAX,
    ).rowsWritten;
    this.addToMetaCounter("reports_dropped", dropped);
    console.warn(`uptime: cell ${this.metaString("cell_id")}: report queue over the cell cap, ${dropped} oldest reports dropped`);
  }

  /**
   * Send the oldest queued reports, at most one batch (app applies a report only when its slot is newer than the
   * last applied one, so order matters). A report leaves the queue only after app's answer for it (applied, duplicate
   * or rejected), so a lost acknowledgement resends it and app answers "duplicate". One POST per invocation at most.
   * Returns true when app said the cell is gone and the cell stopped.
   */
  private async deliverReports(cellId: string): Promise<boolean> {
    const now = this.deps.now();
    this.setMeta("report_batch_full", 0);
    if (!this.hasQueuedReports()) {
      return false;
    }
    const retryAt = this.metaNumber("report_retry_at") ?? 0;
    if (now < retryAt) {
      return false;
    }

    const queued = this.sql
      .exec<{ site_id: string; slot: number; generation: number; significant: number; body: string }>(
        "SELECT site_id, slot, generation, significant, body FROM uptime_reports ORDER BY slot ASC, site_id ASC LIMIT ?",
        UPTIME_REPORT_BATCH_MAX,
      )
      .toArray();
    const batch: PendingReport[] = [];
    for (const row of queued) {
      batch.push({
        siteId: row.site_id,
        slot: row.slot,
        generation: row.generation,
        significant: row.significant === 1,
        body: JSON.parse(row.body) as UptimeReportBody,
      });
    }

    const outcome = await this.deps.app(`/api/agency/uptime/cells/${encodeURIComponent(cellId)}/reports`, {
      method: "POST",
      body: JSON.stringify({ reports: batch.map((report) => report.body) }),
    });
    if (isAppCellNotFound(outcome)) {
      await this.stop("app answered not_found for the reports");
      return true;
    }

    if (outcome.kind === "answered" && outcome.status === 400) {
      // app refused the batch itself. Sending it again unchanged cannot succeed: drop it, count it, log it.
      this.storage.transactionSync(() => {
        this.removeQueued(batch);
        this.addToMetaCounter("reports_dropped", batch.length);
        this.setMeta("last_report_error", "app refused the report batch as malformed (400)");
      });
      console.error(`uptime: cell ${cellId}: app refused a report batch of ${batch.length} as malformed; dropped`);
      return false;
    }
    if (outcome.kind === "failed" || outcome.status !== 200) {
      let detail = "";
      if (outcome.kind === "failed") {
        detail = outcome.detail;
      } else {
        detail = `HTTP ${outcome.status}`;
      }
      this.recordDeliveryFailure(cellId, detail);
      return false;
    }
    const results = parseUptimeReportResults(outcome.body, batch.length);
    if (!results.ok) {
      this.recordDeliveryFailure(cellId, `invalid report answer: ${results.reason}`);
      return false;
    }

    const answered = new Set<number>();
    let rejected = 0;
    for (const result of results.value) {
      answered.add(result.index);
      if (result.disposition === "rejected") {
        rejected += 1;
        console.warn(`uptime: cell ${cellId}: app rejected the report of site ${batch[result.index].siteId}: ${result.reason ?? "no reason"}`);
      }
    }
    // A report app did not answer stays queued for the next delivery.
    const finished: PendingReport[] = [];
    batch.forEach((report, index) => {
      if (answered.has(index)) {
        finished.push(report);
      }
    });
    const wholeBatchFinished = batch.length === UPTIME_REPORT_BATCH_MAX && finished.length === batch.length;
    this.storage.transactionSync(() => {
      this.removeQueued(finished);
      this.setMeta("report_batch_full", wholeBatchFinished ? 1 : 0);
      this.setMeta("last_report_ok_at", now);
      this.setMeta("last_report_error", null);
      this.setMeta("report_failures", 0);
      this.setMeta("report_retry_at", 0);
      if (rejected > 0) {
        this.addToMetaCounter("reports_rejected", rejected);
      }
    });
    return false;
  }

  private removeQueued(reports: PendingReport[]): void {
    for (const report of reports) {
      this.sql.exec("DELETE FROM uptime_reports WHERE site_id = ? AND slot = ?", report.siteId, report.slot);
    }
  }

  private recordDeliveryFailure(cellId: string, detail: string): void {
    const failures = (this.metaNumber("report_failures") ?? 0) + 1;
    let backoff = REPORT_RETRY_BASE_MS * 2 ** Math.min(failures - 1, 10);
    if (backoff > REPORT_RETRY_MAX_MS) {
      backoff = REPORT_RETRY_MAX_MS;
    }
    this.storage.transactionSync(() => {
      this.setMeta("report_failures", failures);
      this.setMeta("report_retry_at", this.deps.now() + backoff);
      this.setMeta("last_report_error", detail.slice(0, 200));
    });
    console.warn(`uptime: cell ${cellId}: report delivery failed (${detail}); ${this.queueLength()} reports queued, retry in ${Math.round(backoff / 1000)} s`);
  }

  // ── reads ─────────────────────────────────────────────────────────────────────────────────────────────

  status(): UptimeCellStatus {
    const oldest = this.sql.exec<{ slot: number | null }>("SELECT MIN(slot) AS slot FROM uptime_reports").one().slot;
    const monitoredSites = this.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM uptime_sites").one().total;
    return {
      cellId: this.metaString("cell_id"),
      active: this.metaNumber("active") === 1,
      monitoredSites,
      currentSlot: this.metaNumber("slot"),
      manifestSince: this.metaNumber("manifest_since") ?? 0,
      lastManifestOkAt: this.metaNumber("last_manifest_ok_at"),
      lastManifestError: this.metaString("last_manifest_error"),
      reportQueueLength: this.queueLength(),
      oldestQueuedReportSlot: oldest,
      lastReportOkAt: this.metaNumber("last_report_ok_at"),
      lastReportError: this.metaString("last_report_error"),
      reportsDropped: this.metaNumber("reports_dropped") ?? 0,
      reportsRejected: this.metaNumber("reports_rejected") ?? 0,
    };
  }

  /** The bounded history of exactly one site of this cell, or null when this object is not that cell. */
  history(cellId: string, siteId: string, range: UptimeHistoryRange): UptimeHistoryResult | null {
    if (this.metaString("cell_id") !== cellId) {
      return null;
    }
    return buildUptimeHistory(this.sql, { cellId, siteId, range, now: this.deps.now(), status: this.status() });
  }
}

function realAlarms(storage: DurableObjectStorage): UptimeAlarmControl {
  return {
    get: () => storage.getAlarm(),
    set: (atMs) => storage.setAlarm(atMs),
    delete: () => storage.deleteAlarm(),
  };
}

/**
 * The Durable Object. One instance per cell, addressed by name (uptimeCellObjectName). Its RPC methods are called
 * only by this Worker's own code (the discovery object and the uptime-history-get op); a Durable Object has no public
 * route, so there is no unauthenticated history endpoint.
 */
export class UptimeCell extends DurableObject<Env> {
  private engine(): UptimeCellEngine {
    const env = this.env;
    return new UptimeCellEngine(this.ctx.storage, {
      now: () => Date.now(),
      probeFetch: (request) => fetch(request),
      app: uptimeAppTransport(env),
      alarms: realAlarms(this.ctx.storage),
    });
  }

  async sync(cellId: string): Promise<void> {
    await this.engine().sync(cellId);
  }

  async stop(reason: string): Promise<void> {
    await this.engine().stop(reason);
  }

  status(): UptimeCellStatus {
    return this.engine().status();
  }

  history(cellId: string, siteId: string, range: UptimeHistoryRange): UptimeHistoryResult | null {
    return this.engine().history(cellId, siteId, range);
  }

  async alarm(): Promise<void> {
    await this.engine().runAlarm();
  }
}
