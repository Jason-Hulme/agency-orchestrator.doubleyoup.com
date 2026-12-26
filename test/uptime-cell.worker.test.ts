// agency-orchestrator#255 (doubleyoup#22): uptime monitoring under the real workerd runtime, on real Durable Object
// SQLite storage, with fake clocks, a fake probe network and a fake app.
//
// The fake app is built from app's OWN protocol code (test/fixtures/app-uptime-rules.ts and
// app-uptime-history-rules.ts are copies of app#1029): every report the Worker sends must pass app's
// validateUptimeReport and fenceUptimeReport and is applied with app's applyUptimeObservation, and every history
// the Worker returns must pass app's parseUptimeHistory. So these tests are the local integrated proof against the
// app protocol; no customer site is probed (the probe network is a fake).

import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import { canonicalizeDispatchJob, type DispatchJob } from "../src/dispatch-verify.js";
import {
  slotOf,
  UptimeCellEngine,
  UPTIME_PROBE_CONCURRENCY,
  UPTIME_PROBES_PER_INVOCATION,
  UPTIME_REPORT_QUEUE_PER_SITE_MAX,
  type UptimeAlarmControl,
  type UptimeCell,
} from "../src/uptime-cell.js";
import { UptimeDiscoveryEngine, type UptimeCellControl } from "../src/uptime-discovery.js";
import type { UptimeAppOutcome, UptimeAppTransport } from "../src/uptime-app.js";
import { UPTIME_DAY_MS, UPTIME_HOUR_MS, UPTIME_SLOT_MS, uptimeCellObjectName } from "../src/uptime-protocol.js";
import * as appRules from "./fixtures/app-uptime-rules.js";
import * as appHistory from "./fixtures/app-uptime-history-rules.js";

const workerEnv = env as unknown as Env;
const AGENCY = "agency-a";

// ── fakes ─────────────────────────────────────────────────────────────────────────────────────────────────

function fakeClock(start: number) {
  let now = start;
  return {
    now: () => now,
    set: (value: number) => {
      now = value;
    },
    advance: (milliseconds: number) => {
      now += milliseconds;
    },
  };
}
type FakeClock = ReturnType<typeof fakeClock>;

function fakeAlarms(): UptimeAlarmControl & { at: number | null } {
  const alarms = {
    at: null as number | null,
    get: async () => alarms.at,
    set: async (atMs: number) => {
      alarms.at = atMs;
    },
    delete: async () => {
      alarms.at = null;
    },
  };
  return alarms;
}

interface FakeSite {
  siteId: string;
  cellSeq: number;
  targetRevision: number;
  generation: number;
  generationRevision: number;
  monitored: boolean;
  reason: string | null;
  host: string | null;
  redirectHosts: string[];
}

/** A fake app that answers the uptime routes with app's own rules. */
class FakeApp {
  readonly cells = new Map<string, { seq: number; sites: Map<string, FakeSite> }>();
  readonly observation = new Map<string, appRules.ObservationState>();
  readonly incidents: Array<{ siteId: string; event: "open" | "close"; at: string }> = [];
  readonly applied: Array<{ siteId: string; scheduledAt: string; outcome: string }> = [];
  readonly rejected: string[] = [];
  discoveryCells: string[] = [];
  manifestPageSize = 200;
  reconcilePendingReads = 0;
  failManifest = false;
  failReports = false;
  failDiscovery = false;
  /** Simulate an eviction during a report POST: before app sees the batch, or after app applied it (lost ack). */
  evictOnReportPost: "before-app" | "after-app" | null = null;
  reportPosts = 0;
  reportBatchSizes: number[] = [];
  manifestReads = 0;
  discoveryReads = 0;

  constructor(private readonly clock: FakeClock) {}

  addCell(cellId: string): void {
    this.cells.set(cellId, { seq: 0, sites: new Map() });
    if (!this.discoveryCells.includes(cellId)) {
      this.discoveryCells.push(cellId);
      this.discoveryCells.sort();
    }
  }

  /** Create or change one site's entry: the feed gets a new cellSeq and a new revision, like app's refresh. */
  upsertSite(cellId: string, siteId: string, change: Partial<FakeSite>): void {
    const cell = this.cells.get(cellId)!;
    cell.seq += 1;
    const previous = cell.sites.get(siteId);
    const next: FakeSite = {
      siteId,
      cellSeq: cell.seq,
      targetRevision: 0,
      generation: 0,
      generationRevision: 0,
      monitored: true,
      reason: null,
      host: `${siteId}.customer-site.com`,
      redirectHosts: [],
      ...(previous ?? {}),
      ...change,
    };
    // Revision and generation come from app's own nextTargetVersion, so the feed has app's real shape: a site
    // that is not monitored at first sight gets generation 0, and a start of monitoring raises the generation.
    let storedVersion: appRules.StoredTargetVersion | null = null;
    if (previous !== undefined) {
      storedVersion = {
        cellId,
        agencyAccountId: AGENCY,
        monitored: previous.monitored,
        reason: previous.reason,
        host: previous.monitored ? previous.host : null,
        redirectHosts: previous.monitored ? previous.redirectHosts : [],
        targetRevision: previous.targetRevision,
        generation: previous.generation,
        generationRevision: previous.generationRevision,
      };
    }
    const computedTarget: appRules.ComputedUptimeTarget = {
      cellId,
      agencyAccountId: AGENCY,
      monitored: next.monitored,
      reason: next.reason as appRules.UptimeNotMonitoredReason | null,
      host: next.monitored ? next.host : null,
      redirectHosts: next.monitored ? next.redirectHosts : [],
    };
    const version = appRules.nextTargetVersion(storedVersion, computedTarget);
    next.cellSeq = cell.seq;
    next.targetRevision = version.targetRevision;
    next.generation = version.generation;
    next.generationRevision = version.generationRevision;
    cell.sites.set(siteId, next);
  }

  transport(): UptimeAppTransport {
    return async (path, request) => this.answer(path, request);
  }

  private json(status: number, body: unknown): UptimeAppOutcome {
    return { kind: "answered", status, body };
  }

  private answer(path: string, request: { method: string; body?: string }): UptimeAppOutcome {
    const url = new URL(`https://app.test${path}`);
    if (url.pathname === "/api/agency/uptime/cells") {
      this.discoveryReads += 1;
      if (this.failDiscovery) return { kind: "failed", detail: "app is down" };
      const after = url.searchParams.get("after");
      const limit = Number(url.searchParams.get("limit") ?? "100");
      const remaining = this.discoveryCells.filter((cellId) => after === null || cellId > after);
      const page = remaining.slice(0, limit);
      const hasMore = remaining.length > limit;
      return this.json(200, {
        cells: page.map((cellId) => ({ cellId, slug: cellId, status: "active", manifestSeq: this.cells.get(cellId)?.seq ?? 0, discoveryComplete: true })),
        nextCursor: hasMore ? page[page.length - 1] : null,
      });
    }
    const match = /^\/api\/agency\/uptime\/cells\/([^/]+)\/(manifest|reports)$/.exec(url.pathname);
    if (match === null) return this.json(404, "<html>no route</html>");
    const cellId = decodeURIComponent(match[1]);
    const cell = this.cells.get(cellId);
    if (cell === undefined) return this.json(404, { error: "not_found", error_description: "no cell of this agency has that id" });

    if (match[2] === "manifest") {
      this.manifestReads += 1;
      if (this.failManifest) return this.json(500, { error: "server_error" });
      const since = Number(url.searchParams.get("since"));
      const limit = Math.min(Number(url.searchParams.get("limit")), this.manifestPageSize);
      const changed = [...cell.sites.values()].filter((site) => site.cellSeq > since).sort((a, b) => a.cellSeq - b.cellSeq);
      const page = changed.slice(0, limit);
      let reconcilePending = false;
      if (this.reconcilePendingReads > 0) {
        this.reconcilePendingReads -= 1;
        reconcilePending = true;
      }
      return this.json(200, {
        cellId,
        manifestSeq: cell.seq,
        discoveryComplete: true,
        hasMore: changed.length > limit,
        nextSince: page.length > 0 ? page[page.length - 1].cellSeq : since,
        reconcilePending,
        entries: page.map((site) => ({
          siteId: site.siteId, cellSeq: site.cellSeq, targetRevision: site.targetRevision, generation: site.generation,
          monitored: site.monitored, reason: site.reason, host: site.monitored ? site.host : null,
          redirectHosts: site.monitored ? site.redirectHosts : [],
        })),
      });
    }

    this.reportPosts += 1;
    if (this.evictOnReportPost === "before-app") throw new Error("evicted before the report POST reached app");
    if (this.failReports) return this.json(503, { error: "server_error" });
    const body = JSON.parse(request.body ?? "{}") as { reports: unknown[] };
    expect(body.reports.length).toBeLessThanOrEqual(appRules.UPTIME_REPORT_BATCH_MAX);
    this.reportBatchSizes.push(body.reports.length);
    const now = new Date(this.clock.now());
    const results: unknown[] = [];
    const valid: Array<{ index: number; report: appRules.UptimeReport }> = [];
    body.reports.forEach((raw, index) => {
      const verdict = appRules.validateUptimeReport(raw, now);
      // Every report the Worker builds must be valid for app.
      expect(verdict, JSON.stringify(raw)).toMatchObject({ ok: true });
      if (verdict.ok) valid.push({ index, report: verdict.report });
    });
    valid.sort((first, second) => first.report.scheduledAt.getTime() - second.report.scheduledAt.getTime());
    for (const { index, report } of valid) {
      const site = cell.sites.get(report.siteId);
      const target = site === undefined ? null : {
        cellId, agencyAccountId: AGENCY, monitored: site.monitored, targetRevision: site.targetRevision,
        generation: site.generation, generationRevision: site.generationRevision,
      };
      const refusal = appRules.fenceUptimeReport(target, report, { cellId, agencyAccountId: AGENCY, liveSiteCellId: site?.monitored ? cellId : null });
      if (refusal !== null) {
        this.rejected.push(`${report.siteId}:${refusal}`);
        results.push({ index, siteId: report.siteId, result: "rejected", reason: refusal });
        continue;
      }
      const key = `${report.siteId}|${report.generation}`;
      const previous = this.observation.get(key) ?? appRules.initialObservationState();
      const applied = appRules.applyUptimeObservation(previous, report);
      if (applied.kind === "duplicate") {
        results.push({ index, siteId: report.siteId, result: "duplicate" });
        continue;
      }
      this.observation.set(key, applied.next);
      this.applied.push({ siteId: report.siteId, scheduledAt: report.scheduledAt.toISOString(), outcome: report.outcome });
      if (applied.incident === "open" || applied.incident === "close") {
        this.incidents.push({ siteId: report.siteId, event: applied.incident, at: report.scheduledAt.toISOString() });
      }
      results.push({ index, siteId: report.siteId, result: "applied", state: applied.next.state, incident: applied.incident });
    }
    if (this.evictOnReportPost === "after-app") throw new Error("evicted after app applied the reports (lost acknowledgement)");
    return this.json(200, { results });
  }
}

/** A fake probe network: per-host behaviour, in-flight tracking, latency on the fake clock. */
class FakeNetwork {
  readonly requests: string[] = [];
  inFlight = 0;
  maxInFlight = 0;
  behaviour = new Map<string, "up" | "down" | "hang" | "dns">();
  onRequest: ((url: string) => void) | null = null;

  constructor(private readonly clock: FakeClock) {}

  fetcher(): (request: Request) => Promise<Response> {
    return async (request) => {
      const url = new URL(request.url);
      this.requests.push(url.hostname);
      this.onRequest?.(request.url);
      // Never a credential on a probe.
      expect(request.headers.get("authorization")).toBeNull();
      expect(request.headers.get("cookie")).toBeNull();
      this.inFlight += 1;
      this.maxInFlight = Math.max(this.maxInFlight, this.inFlight);
      try {
        const mode = this.behaviour.get(url.hostname) ?? "up";
        await new Promise((resolve) => setTimeout(resolve, 1));
        if (mode === "hang") {
          await new Promise<void>((resolve) => request.signal.addEventListener("abort", () => resolve()));
          throw new DOMException("aborted", "AbortError");
        }
        if (mode === "dns") throw new Error("DNS lookup failed");
        this.clock.advance(0);
        if (mode === "down") return new Response("down", { status: 503 });
        return new Response("<html>ok</html>", { status: 200 });
      } finally {
        this.inFlight -= 1;
      }
    };
  }

  checksOf(host: string): number {
    return this.requests.filter((requested) => requested === host).length;
  }
}

interface Harness {
  engine: UptimeCellEngine;
  alarms: ReturnType<typeof fakeAlarms>;
  storage: DurableObjectStorage;
}

let objectCounter = 0;

/** Run `body` inside a fresh UptimeCell Durable Object, with an engine on its real SQLite storage. */
async function withCell<T>(
  deps: { clock: FakeClock; app: FakeApp; network: FakeNetwork; probeTimeoutMs?: number },
  body: (make: () => Harness) => Promise<T>,
  name = `test-${(objectCounter += 1)}-${Math.random()}`,
): Promise<T> {
  const namespace = workerEnv.UPTIME_CELL!;
  const stub = namespace.get(namespace.idFromName(name));
  return runInDurableObject(stub, async (_instance: UptimeCell, state) => {
    const alarms = fakeAlarms();
    const make = (): Harness => ({
      alarms,
      storage: state.storage,
      engine: new UptimeCellEngine(state.storage, {
        now: deps.clock.now,
        probeFetch: deps.network.fetcher(),
        app: deps.app.transport(),
        alarms,
        probeTimeoutMs: deps.probeTimeoutMs ?? 200,
      }),
    });
    return body(make);
  });
}

/** Run every alarm that is due, as the runtime would, up to a bound. Returns the number of invocations. */
async function runDueAlarms(harness: Harness, clock: FakeClock, maxInvocations = 60): Promise<number> {
  let invocations = 0;
  while (harness.alarms.at !== null && harness.alarms.at <= clock.now() && invocations < maxInvocations) {
    harness.alarms.at = null;
    await harness.engine.runAlarm();
    invocations += 1;
  }
  return invocations;
}

function siteCount(storage: DurableObjectStorage, table: string): number {
  return storage.sql.exec<{ total: number }>(`SELECT COUNT(*) AS total FROM ${table}`).one().total;
}

// A slot start a little in the past, so app's "not in the future" check holds with the fake clock.
function baseSlot(): number {
  return slotOf(Date.now()) - 2 * UPTIME_DAY_MS;
}

// ── tests ─────────────────────────────────────────────────────────────────────────────────────────────────

describe("uptime cell: a manifest spanning many batches", () => {
  it("checks every site of a 130-site cell in one slot, in bounded invocations with at most 6 probes in flight", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-big");
    app.manifestPageSize = 50;
    for (let index = 0; index < 130; index += 1) {
      app.upsertSite("cell-big", `s${String(index).padStart(3, "0")}`, {});
    }
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-big");
      const invocations = await runDueAlarms(harness, clock);
      expect(invocations).toBeGreaterThanOrEqual(Math.ceil(130 / UPTIME_PROBES_PER_INVOCATION));
      expect(network.requests).toHaveLength(130);
      expect(new Set(network.requests).size).toBe(130);
      expect(network.maxInFlight).toBeLessThanOrEqual(UPTIME_PROBE_CONCURRENCY);
      expect(network.maxInFlight).toBeGreaterThan(1);
      expect(app.applied).toHaveLength(130);
      expect(app.manifestReads).toBe(3);
      expect(harness.engine.status()).toMatchObject({ monitoredSites: 130, reportQueueLength: 0, manifestSince: 130 });
      // The next alarm is the next slot (plus the cell's offset), not a tight loop.
      const nextSlot = slotOf(clock.now()) + UPTIME_SLOT_MS;
      expect(harness.alarms.at).toBeGreaterThanOrEqual(nextSlot);
      expect(harness.alarms.at).toBeLessThan(nextSlot + 60_000);
    });
  });

  it("follows reconcilePending for at most 20 manifest reads per slot", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-r");
    app.upsertSite("cell-r", "s1", {});
    app.reconcilePendingReads = 100;
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-r");
      await runDueAlarms(harness, clock);
      expect(app.manifestReads).toBe(20);
      expect(network.requests).toHaveLength(1);
    });
  });
});

describe("uptime cell: isolation between cells", () => {
  it("a cell whose sites hang does not delay another cell; each cell keeps only its own sites and history", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-slow");
    app.addCell("cell-fast");
    for (let index = 0; index < 8; index += 1) {
      app.upsertSite("cell-slow", `slow${index}`, {});
      network.behaviour.set(`slow${index}.customer-site.com`, "hang");
      app.upsertSite("cell-fast", `fast${index}`, {});
    }
    let slowFinished = false;
    const slowRun = withCell({ clock, app, network, probeTimeoutMs: 300 }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-slow");
      await runDueAlarms(harness, clock);
      slowFinished = true;
      return harness.engine.history("cell-slow", "fast1", "24h");
    });
    const fastUpChecks = await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-fast");
      await runDueAlarms(harness, clock);
      // This object is cell-fast: it answers no history for another cell's id.
      expect(harness.engine.history("cell-slow", "fast1", "24h")).toBeNull();
      return harness.storage.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM uptime_samples WHERE outcome = 'up'").one().total;
    });
    // The fast cell finished all its work while the slow cell's probes were still hanging.
    expect(slowFinished).toBe(false);
    const slowHistory = await slowRun;
    expect(fastUpChecks).toBe(8);
    // The slow cell never monitored fast1: no expected checks, no data, no uptime.
    expect(slowHistory?.coverage.expectedChecks).toBe(0);
    expect(slowHistory?.buckets.every((bucket) => bucket.checks === 0)).toBe(true);
    // The hung probes are explicit timeouts, reported to app as failed checks.
    const slowApplied = app.applied.filter((entry) => entry.siteId.startsWith("slow"));
    expect(slowApplied).toHaveLength(8);
    expect(slowApplied.every((entry) => entry.outcome === "down")).toBe(true);
  });
});

describe("uptime cell: duplicate alarms, restarts and missed ticks", () => {
  it("two overlapping invocations of one cell probe each site once per slot", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-dup");
    for (let index = 0; index < 20; index += 1) app.upsertSite("cell-dup", `d${index}`, {});
    await withCell({ clock, app, network }, async (make) => {
      const first = make();
      const second = make();
      await first.engine.sync("cell-dup");
      await Promise.all([first.engine.runAlarm(), second.engine.runAlarm(), first.engine.runAlarm()]);
      await runDueAlarms(first, clock);
      expect(network.requests).toHaveLength(20);
      expect(new Set(network.requests).size).toBe(20);
      expect(siteCount(first.storage, "uptime_samples")).toBe(20);
      expect(app.applied).toHaveLength(20);
    });
  });

  it("after a restart, a claim an evicted invocation left behind is taken again in the same slot", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-evict");
    for (let index = 0; index < 4; index += 1) app.upsertSite("cell-evict", `e${index}`, {});
    await withCell({ clock, app, network }, async (make) => {
      const before = make();
      await before.engine.sync("cell-evict");
      app.failReports = true;
      await before.engine.runAlarm();
      expect(network.requests).toHaveLength(4);
      // An invocation was evicted after claiming two sites of the NEXT slot and before recording them.
      clock.set(slotOf(clock.now()) + UPTIME_SLOT_MS + 1_000);
      before.storage.sql.exec("UPDATE uptime_sites SET claim_until = ? WHERE site_id IN ('e0', 'e1')", clock.now() + 60_000);

      // A new engine instance: everything it knows comes from storage (cached manifest, since, queue).
      app.failManifest = true;
      app.failReports = false;
      const after = make();
      after.alarms.at = clock.now();
      await runDueAlarms(after, clock);
      expect(network.requests).toHaveLength(6);
      expect(after.engine.status()).toMatchObject({ monitoredSites: 4, manifestSince: 4 });
      clock.advance(70_000);
      after.alarms.at = clock.now();
      await runDueAlarms(after, clock);
      expect(network.requests).toHaveLength(8);
      // The cached manifest kept the probes running while app's manifest failed; the failure is exposed.
      expect(after.engine.status().lastManifestError).toBe("HTTP 500");
      // Every report reached app, the queued ones from the first slot included.
      expect(app.applied).toHaveLength(8);
      expect(after.engine.status().reportQueueLength).toBe(0);
    });
  });

  it("missed slots are not replayed as a burst: one check per site, and the skipped slots are gaps in the history", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-gap");
    app.upsertSite("cell-gap", "g1", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-gap");
      await runDueAlarms(harness, clock);
      // The object slept through three slots (eviction, platform outage) and wakes in the fourth.
      clock.set(slotOf(start) + 4 * UPTIME_SLOT_MS + 5_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(network.checksOf("g1.customer-site.com")).toBe(2);

      clock.set(slotOf(start) + 5 * UPTIME_SLOT_MS + 1_000);
      const history = harness.engine.history("cell-gap", "g1", "24h")!;
      const verdict = appHistory.parseUptimeHistory(JSON.parse(JSON.stringify(history)), { siteId: "g1", cellId: "cell-gap", range: "24h" });
      expect(verdict.ok).toBe(true);
      if (!verdict.ok) return;
      const summary = appHistory.summarizeUptimeHistory(verdict.history);
      expect(summary).toMatchObject({ expectedChecks: 5, measuredChecks: 2, upChecks: 2, gapBuckets: 3 });
      expect(summary.uptimePercent).toBe(100);
      expect(summary.coveragePercent).toBe(40);
      // app saw the missing slots too: the second check does not follow the first.
      expect(app.applied.map((entry) => entry.scheduledAt)).toHaveLength(2);
    });
  });
});

describe("uptime cell: targets change, move and go", () => {
  it("a host change starts a new generation: an in-flight check of the old host is dropped, queued old reports go", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-move");
    app.upsertSite("cell-move", "m1", { host: "old-host.com" });
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-move");
      // While the probe of the old host runs, the manifest moves the site to a new host (a new generation).
      network.onRequest = () => {
        harness.storage.sql.exec("UPDATE uptime_sites SET generation = 2, host = 'new-host.com' WHERE site_id = 'm1'");
        network.onRequest = null;
      };
      await harness.engine.runAlarm();
      expect(network.checksOf("old-host.com")).toBe(1);
      expect(siteCount(harness.storage, "uptime_samples")).toBe(0);
      expect(app.applied).toHaveLength(0);

      // The real manifest change arrives: the next slot probes the new host with the new generation.
      app.upsertSite("cell-move", "m1", { host: "new-host.com" });
      clock.set(slotOf(clock.now()) + UPTIME_SLOT_MS + 1_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(network.checksOf("new-host.com")).toBe(1);
      expect(app.applied).toHaveLength(1);
      expect(app.rejected).toEqual([]);
    });
  });

  it("a site that moves away stops being probed; its history keeps the checks it had and shows no expected checks after", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-leave");
    app.upsertSite("cell-leave", "l1", {});
    app.upsertSite("cell-leave", "l2", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-leave");
      await runDueAlarms(harness, clock);
      app.upsertSite("cell-leave", "l1", { monitored: false, reason: "moved" });
      for (let slot = 1; slot <= 3; slot += 1) {
        clock.set(slotOf(start) + slot * UPTIME_SLOT_MS + 1_000);
        harness.alarms.at = clock.now();
        await runDueAlarms(harness, clock);
      }
      expect(network.checksOf("l1.customer-site.com")).toBe(1);
      expect(network.checksOf("l2.customer-site.com")).toBe(4);
      clock.set(slotOf(start) + 4 * UPTIME_SLOT_MS + 1_000);
      const history = harness.engine.history("cell-leave", "l1", "24h")!;
      expect(history.coverage).toMatchObject({ expectedChecks: 1, measuredChecks: 1, gapBuckets: 0, monitoredNow: false });
    });
  });

  it("a new site that app does not monitor at first sight (generation 0) does not block the feed, then starts monitoring", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-new");
    // app's real shape: the first target of a provisioning site is not monitored and has generation 0.
    app.upsertSite("cell-new", "p1", { monitored: false, reason: "provisioning" });
    app.upsertSite("cell-new", "ok1", {});
    expect(app.cells.get("cell-new")!.sites.get("p1")!.generation).toBe(0);
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-new");
      await runDueAlarms(harness, clock);
      // The page with the generation-0 entry is accepted: the site after it is monitored and nothing is in error.
      expect(network.checksOf("ok1.customer-site.com")).toBe(1);
      expect(network.checksOf("p1.customer-site.com")).toBe(0);
      expect(harness.engine.history("cell-new", "ok1", "24h")!.coverage.lastManifestError).toBeNull();

      // Provisioning ends: app starts monitoring with generation 1, and the next slot probes and reports it.
      app.upsertSite("cell-new", "p1", { monitored: true, reason: null });
      expect(app.cells.get("cell-new")!.sites.get("p1")!.generation).toBe(1);
      clock.set(slotOf(start) + UPTIME_SLOT_MS + 1_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(network.checksOf("p1.customer-site.com")).toBe(1);
      expect(app.applied.filter((report) => report.siteId === "p1")).toHaveLength(1);
      expect(app.rejected).toHaveLength(0);
    });
  });

  it("a monitored site whose host the Worker refuses stays expected: its slots are gaps with a site error, not 100 %", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-refuse");
    app.upsertSite("cell-refuse", "h1", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-refuse");
      await runDueAlarms(harness, clock);
      expect(app.applied).toHaveLength(1);

      // app (which accepts it) adds a same-site redirect host the Worker refuses.
      app.upsertSite("cell-refuse", "h1", { redirectHosts: ["service.onion"] });
      for (let slot = 1; slot <= 3; slot += 1) {
        clock.set(slotOf(start) + slot * UPTIME_SLOT_MS + 1_000);
        harness.alarms.at = clock.now();
        await runDueAlarms(harness, clock);
      }
      // Not probed and not reported (app shows unknown, not a fabricated failure), and no tight alarm loop.
      expect(network.checksOf("h1.customer-site.com")).toBe(1);
      expect(network.requests).toHaveLength(1);
      expect(app.applied).toHaveLength(1);
      expect(harness.alarms.at).toBeGreaterThanOrEqual(slotOf(clock.now()) + UPTIME_SLOT_MS);

      clock.set(slotOf(start) + 4 * UPTIME_SLOT_MS + 1_000);
      const history = harness.engine.history("cell-refuse", "h1", "24h")!;
      expect(history.coverage).toMatchObject({ expectedChecks: 4, measuredChecks: 1, gapBuckets: 3, monitoredNow: false });
      expect(history.coverage.siteError).toMatch(/^unsupported-host/);
      const verdict = appHistory.parseUptimeHistory(JSON.parse(JSON.stringify(history)), { siteId: "h1", cellId: "cell-refuse", range: "24h" });
      expect(verdict.ok).toBe(true);
      if (!verdict.ok) return;
      expect(appHistory.summarizeUptimeHistory(verdict.history).coveragePercent).toBe(25);

      // The host becomes acceptable again: probing resumes in the same generation.
      app.upsertSite("cell-refuse", "h1", { redirectHosts: [] });
      clock.set(slotOf(start) + 4 * UPTIME_SLOT_MS + 2_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(network.checksOf("h1.customer-site.com")).toBe(2);
      expect(harness.engine.history("cell-refuse", "h1", "24h")!.coverage.siteError).toBeNull();
    });
  });

  it("app's not_found stops the cell: no more probes, the queue is dropped and counted", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-gone");
    app.upsertSite("cell-gone", "x1", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-gone");
      app.failReports = true;
      await runDueAlarms(harness, clock);
      expect(harness.engine.status().reportQueueLength).toBe(1);
      app.cells.delete("cell-gone");
      clock.set(slotOf(clock.now()) + UPTIME_SLOT_MS + 1_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(network.requests).toHaveLength(1);
      expect(harness.engine.status()).toMatchObject({ active: false, monitoredSites: 0, reportQueueLength: 0, reportsDropped: 1 });
      // A stopped cell only wakes to delete expired history.
      expect(harness.alarms.at).toBe(clock.now() + 6 * UPTIME_HOUR_MS);
    });
  });
});

describe("uptime cell: report retry when app fails", () => {
  it("an outage and its recovery during an app outage reach app afterwards, with a bounded queue", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-retry");
    app.upsertSite("cell-retry", "r1", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-retry");
      await runDueAlarms(harness, clock);
      expect(app.applied).toHaveLength(1);

      app.failReports = true;
      app.failManifest = true;
      // 100 slots (over 8 hours) with app down: up, then an outage of 60 slots, then up again.
      for (let slot = 1; slot <= 100; slot += 1) {
        const down = slot >= 20 && slot < 80;
        network.behaviour.set("r1.customer-site.com", down ? "down" : "up");
        clock.set(slotOf(start) + slot * UPTIME_SLOT_MS + 1_000);
        harness.alarms.at = clock.now();
        await runDueAlarms(harness, clock);
        expect(harness.engine.status().reportQueueLength).toBeLessThanOrEqual(UPTIME_REPORT_QUEUE_PER_SITE_MAX);
      }
      const backlog = harness.engine.status();
      // The queue holds the transitions and the latest check, not 100 samples.
      expect(backlog.reportQueueLength).toBeLessThanOrEqual(5);
      expect(backlog.lastReportError).toBe("HTTP 503");
      const history = harness.engine.history("cell-retry", "r1", "24h")!;
      expect(history.coverage.reportQueueLength).toBe(backlog.reportQueueLength);
      expect(history.coverage.lastReportError).toBe("HTTP 503");

      app.failReports = false;
      app.failManifest = false;
      clock.set(slotOf(start) + 101 * UPTIME_SLOT_MS + 1_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(harness.engine.status().reportQueueLength).toBe(0);
      expect(app.incidents.map((incident) => incident.event)).toEqual(["open", "close"]);
      expect(app.incidents[0].at).toBe(new Date(slotOf(start) + 21 * UPTIME_SLOT_MS).toISOString());
      expect(app.incidents[1].at).toBe(new Date(slotOf(start) + 80 * UPTIME_SLOT_MS).toISOString());

      // The Worker keeps every check locally even though app got only the significant ones.
      clock.set(slotOf(start) + 102 * UPTIME_SLOT_MS);
      const after = harness.engine.history("cell-retry", "r1", "24h")!;
      expect(after.coverage.measuredChecks).toBe(102);
      expect(after.buckets.reduce((sum, bucket) => sum + bucket.down, 0)).toBe(60);
    });
  });

  it("retries back off instead of calling app on every invocation", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-backoff");
    for (let index = 0; index < 3; index += 1) app.upsertSite("cell-backoff", `b${index}`, {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-backoff");
      app.failReports = true;
      await runDueAlarms(harness, clock);
      expect(app.reportPosts).toBe(1);
      clock.advance(10_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(app.reportPosts).toBe(1);
      clock.advance(30_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(app.reportPosts).toBe(2);
    });
  });

  it("a confirmed outage survives a restart before delivery: the report is queued with its check", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-crash");
    app.upsertSite("cell-crash", "c1", {});
    await withCell({ clock, app, network }, async (make) => {
      const first = make();
      await first.engine.sync("cell-crash");
      network.behaviour.set("c1.customer-site.com", "down");
      await runDueAlarms(first, clock);
      expect(app.applied.map((entry) => entry.outcome)).toEqual(["down"]);

      // The confirming failure: the invocation records the check, then dies before app sees the report.
      clock.set(slotOf(start) + UPTIME_SLOT_MS + 1_000);
      app.evictOnReportPost = "before-app";
      await expect(first.engine.runAlarm()).rejects.toThrow("evicted");
      expect(siteCount(first.storage, "uptime_reports")).toBe(1);

      // The retried alarm (a new engine: only storage survives) skips the already-checked site but delivers its
      // queued report, so app opens the outage.
      app.evictOnReportPost = null;
      const second = make();
      second.alarms.at = clock.now();
      await runDueAlarms(second, clock);
      expect(network.checksOf("c1.customer-site.com")).toBe(2);
      expect(app.incidents.map((incident) => incident.event)).toEqual(["open"]);
      expect(second.engine.status().reportQueueLength).toBe(0);

      // The recovery closes it.
      network.behaviour.set("c1.customer-site.com", "up");
      clock.set(slotOf(start) + 2 * UPTIME_SLOT_MS + 1_000);
      second.alarms.at = clock.now();
      await runDueAlarms(second, clock);
      expect(app.incidents.map((incident) => incident.event)).toEqual(["open", "close"]);
    });
  });

  it("a lost acknowledgement resends the report; app answers duplicate and nothing is applied twice", async () => {
    const start = baseSlot() + 10_000;
    const clock = fakeClock(start);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-ack");
    app.upsertSite("cell-ack", "a1", {});
    await withCell({ clock, app, network }, async (make) => {
      const first = make();
      await first.engine.sync("cell-ack");
      app.evictOnReportPost = "after-app";
      await expect(first.engine.runAlarm()).rejects.toThrow("lost acknowledgement");
      expect(app.applied).toHaveLength(1);
      expect(siteCount(first.storage, "uptime_reports")).toBe(1);

      app.evictOnReportPost = null;
      const second = make();
      second.alarms.at = clock.now();
      await runDueAlarms(second, clock);
      expect(app.reportPosts).toBe(2);
      expect(app.applied).toHaveLength(1);
      expect(network.checksOf("a1.customer-site.com")).toBe(1);
      expect(second.engine.status().reportQueueLength).toBe(0);
    });
  });
});


describe("uptime cell: retention and rollups", () => {
  it("keeps checks 24 hours and hourly aggregates 30 days; failed checks and gaps stay in the aggregates", async () => {
    const start = Date.now() - (Date.now() % UPTIME_HOUR_MS) - 40 * UPTIME_DAY_MS;
    const clock = fakeClock(start + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-ret");
    app.upsertSite("cell-ret", "t1", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync("cell-ret");
      // One hour: 12 slots, 3 failed, 2 missed.
      for (let slot = 0; slot < 12; slot += 1) {
        if (slot === 5 || slot === 6) continue;
        network.behaviour.set("t1.customer-site.com", slot < 3 ? "down" : "up");
        clock.set(start + slot * UPTIME_SLOT_MS + 1_000);
        harness.alarms.at = clock.now();
        await runDueAlarms(harness, clock);
      }
      clock.set(start + UPTIME_HOUR_MS + 1_000);
      const month = harness.engine.history("cell-ret", "t1", "30d")!;
      const verdict = appHistory.parseUptimeHistory(JSON.parse(JSON.stringify(month)), { siteId: "t1", cellId: "cell-ret", range: "30d" });
      expect(verdict.ok).toBe(true);
      if (!verdict.ok) return;
      const hour = verdict.history.buckets.find((bucket) => bucket.start.getTime() === start)!;
      expect(hour).toMatchObject({ expected: 12, checks: 10, up: 7, down: 3 });
      const summary = appHistory.summarizeUptimeHistory(verdict.history);
      expect(summary.uptimePercent).toBe(70);
      expect(summary.gapBuckets).toBe(1);
      expect(siteCount(harness.storage, "uptime_samples")).toBe(10);

      // 26 hours later: the checks are gone, the hourly aggregate stays.
      clock.set(start + 26 * UPTIME_HOUR_MS + 1_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(harness.storage.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM uptime_samples WHERE slot < ?", start + UPTIME_HOUR_MS).one().total).toBe(0);
      expect(harness.storage.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM uptime_hourly WHERE hour = ?", start).one().total).toBe(1);

      // 32 days later: the aggregate is gone too.
      clock.set(start + 32 * UPTIME_DAY_MS + 1_000);
      harness.alarms.at = clock.now();
      await runDueAlarms(harness, clock);
      expect(harness.storage.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM uptime_hourly WHERE hour = ?", start).one().total).toBe(0);
    });
  });

  it("retention sweeps read only expired rows (index range scans) and clean a large backlog over several slots", async () => {
    const start = Date.now() - (Date.now() % UPTIME_HOUR_MS) - 40 * UPTIME_DAY_MS;
    const clock = fakeClock(start + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-sweep");
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      const sql = harness.storage.sql;
      await harness.engine.sync("cell-sweep");

      // The sweeps' row selections use the time indexes, not a scan of the table (the site_id-first primary key).
      const plans: Array<[string, string]> = [
        ["SELECT rowid FROM uptime_samples WHERE slot < 1 LIMIT 2000", "uptime_samples_slot"],
        ["SELECT rowid FROM uptime_hourly WHERE hour < 1 LIMIT 2000", "uptime_hourly_hour"],
        ["SELECT rowid FROM uptime_intervals WHERE end_ms IS NOT NULL AND end_ms < 1 LIMIT 2000", "uptime_intervals_end"],
        ["SELECT rowid FROM uptime_reports WHERE slot < 1 LIMIT 2000", "uptime_reports_slot"],
      ];
      for (const [query, index] of plans) {
        const detail = sql.exec<{ detail: string }>(`EXPLAIN QUERY PLAN ${query}`).toArray().map((row) => row.detail).join(" | ");
        expect(detail, query).toContain(`USING COVERING INDEX ${index}`);
        expect(detail, query).not.toMatch(/^SCAN uptime_/);
      }

      // 5,000 expired hourly rows (more than one sweep deletes) and 100 retained ones.
      const expiredHour = start - 31 * UPTIME_DAY_MS;
      for (let index = 0; index < 5_000; index += 1) {
        sql.exec(
          "INSERT INTO uptime_hourly (site_id, hour, checks, up, down, latency_sum, latency_max) VALUES (?, ?, 1, 1, 0, 1, 1)",
          `old${index}`,
          expiredHour - (index % 24) * UPTIME_HOUR_MS,
        );
      }
      for (let index = 0; index < 100; index += 1) {
        sql.exec(
          "INSERT INTO uptime_hourly (site_id, hour, checks, up, down, latency_sum, latency_max) VALUES (?, ?, 1, 1, 0, 1, 1)",
          `kept${index}`,
          start,
        );
      }
      const countOf = (query: string) => sql.exec<{ total: number }>(query).one().total;
      const slotsToClean = Math.ceil(5_000 / 2_000);
      for (let slot = 0; slot < slotsToClean; slot += 1) {
        clock.set(start + slot * UPTIME_SLOT_MS + 1_000);
        harness.alarms.at = clock.now();
        await runDueAlarms(harness, clock);
        const remaining = countOf(`SELECT COUNT(*) AS total FROM uptime_hourly WHERE site_id LIKE 'old%'`);
        expect(remaining).toBe(Math.max(0, 5_000 - (slot + 1) * 2_000));
      }
      expect(countOf(`SELECT COUNT(*) AS total FROM uptime_hourly WHERE site_id LIKE 'kept%'`)).toBe(100);
    });
  });

  it("a site with no checks has no uptime figure, never 100 %", async () => {
    const clock = fakeClock(baseSlot() + 10_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell("cell-empty");
    app.upsertSite("cell-empty", "n1", {});
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      // The cell is known but its alarm never ran (no manifest, no check): its history has no data at all.
      await harness.engine.sync("cell-empty");
      clock.advance(UPTIME_HOUR_MS);
      const history = harness.engine.history("cell-empty", "n1", "24h")!;
      const verdict = appHistory.parseUptimeHistory(JSON.parse(JSON.stringify(history)), { siteId: "n1", cellId: "cell-empty", range: "24h" });
      expect(verdict.ok).toBe(true);
      if (!verdict.ok) return;
      expect(appHistory.summarizeUptimeHistory(verdict.history).uptimePercent).toBeNull();
    });
  });
});

describe("uptime discovery", () => {
  function fakeCells() {
    const synced: string[] = [];
    const stopped: string[] = [];
    const control: UptimeCellControl = {
      sync: async (cellId) => {
        synced.push(cellId);
      },
      stop: async (cellId) => {
        stopped.push(cellId);
      },
    };
    return { synced, stopped, control };
  }

  async function withDiscovery<T>(body: (state: DurableObjectState) => Promise<T>): Promise<T> {
    const namespace = workerEnv.UPTIME_DISCOVERY!;
    const stub = namespace.get(namespace.idFromName(`discovery-test-${Math.random()}`));
    return runInDurableObject(stub, async (_instance, state) => body(state));
  }

  it("walks the cells in bounded pages with a stored cursor, resumes after a failure and stops only unlisted cells", async () => {
    const clock = fakeClock(Date.now());
    const app = new FakeApp(clock);
    for (let index = 0; index < 650; index += 1) app.addCell(`cell${String(index).padStart(4, "0")}`);
    const cells = fakeCells();
    await withDiscovery(async (state) => {
      let alarmAt: number | null = null;
      const make = () => new UptimeDiscoveryEngine(state.storage, {
        now: clock.now, app: app.transport(), cells: cells.control, setAlarm: async (at) => { alarmAt = at; },
      });
      await make().tick();
      expect(app.discoveryReads).toBe(5);
      expect(cells.synced).toHaveLength(500);
      expect(alarmAt).not.toBeNull();

      // The app fails mid-walk: the walk keeps its cursor, nothing is stopped.
      app.failDiscovery = true;
      await make().continueWalk();
      expect(cells.stopped).toEqual([]);
      expect(make().status()).toMatchObject({ walkInProgress: true, cursor: "cell0499" });

      app.failDiscovery = false;
      await make().continueWalk();
      expect(cells.synced).toHaveLength(650);
      expect(make().status()).toMatchObject({ walkInProgress: false, knownCells: 650 });

      // Two cells leave the agency; a new one arrives. The next walk converges.
      app.discoveryCells = app.discoveryCells.filter((cellId) => cellId !== "cell0003" && cellId !== "cell0600");
      app.addCell("cell9999");
      clock.advance(5 * 60_000);
      await make().tick();
      await make().continueWalk();
      expect(cells.stopped.sort()).toEqual(["cell0003", "cell0600"]);
      expect(cells.synced).toContain("cell9999");
      // Known cells are not synced again within the hour.
      expect(cells.synced).toHaveLength(651);
      expect(make().status()).toMatchObject({ walkInProgress: false, knownCells: 649 });

      // Finishing a walk reads only the unseen cells, through the seen_walk index, not every known cell.
      const plan = state.storage.sql
        .exec<{ detail: string }>("EXPLAIN QUERY PLAN SELECT cell_id FROM discovery_cells WHERE seen_walk < 5 ORDER BY seen_walk LIMIT 50")
        .toArray()
        .map((row) => row.detail)
        .join(" | ");
      expect(plan).toContain("discovery_cells_seen");
      expect(plan).not.toMatch(/^SCAN discovery_cells$/);

      // After an hour every listed cell is synced again (a lost cell alarm is re-armed).
      clock.advance(UPTIME_HOUR_MS);
      await make().tick();
      await make().continueWalk();
      expect(cells.synced.length).toBe(651 + 649);
    });
  });

  it("an empty answer from app (no cells) stops every known cell only after the walk completes", async () => {
    const clock = fakeClock(Date.now());
    const app = new FakeApp(clock);
    app.addCell("only-cell");
    const cells = fakeCells();
    await withDiscovery(async (state) => {
      const make = () => new UptimeDiscoveryEngine(state.storage, { now: clock.now, app: app.transport(), cells: cells.control, setAlarm: async () => {} });
      await make().tick();
      app.failDiscovery = true;
      await make().tick();
      expect(cells.stopped).toEqual([]);
      app.failDiscovery = false;
      app.discoveryCells = [];
      await make().tick();
      expect(cells.stopped).toEqual(["only-cell"]);
    });
  });
});

describe("uptime cell: the real Durable Object path", () => {
  it("the cron without client credentials does nothing and calls no one", async () => {
    const { runUptimeCron } = await import("../src/index.js");
    await expect(runUptimeCron({ ...workerEnv, DY_CLIENT_ID: "", DY_CLIENT_SECRET: "" } as Env)).resolves.toBeUndefined();
    await expect(runUptimeCron({ ...workerEnv, UPTIME_DISCOVERY: undefined } as Env)).resolves.toBeUndefined();
  });
});

// ── the signed op uptime-history-get, end to end through /actuate and the real UptimeCell object ───────────

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function signingKeys() {
  const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", keys.publicKey)) as ArrayBuffer);
  return { privateKey: keys.privateKey, pem: `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n` };
}

async function signedRequest(job: DispatchJob, privateKey: CryptoKey, signatureOverride?: string): Promise<Request> {
  const signature = bytesToBase64(
    new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(canonicalizeDispatchJob(job)))),
  );
  return new Request("https://worker.test/actuate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ job, signature: signatureOverride ?? signature }),
  });
}

describe("uptime-history-get: signed, bounded, exactly one cell and site", () => {
  it("serves the history of the signed site from the signed cell, refuses replay, bad params and bad signatures", async () => {
    const cellId = `cell-hist-${Math.floor(Math.random() * 1e9)}`;
    // A whole hour, so all 30 slots fall inside both the 24h and the 30d window whatever the wall clock.
    const start = Date.now() - (Date.now() % UPTIME_HOUR_MS) - 3 * UPTIME_HOUR_MS;
    const clock = fakeClock(start + 1_000);
    const app = new FakeApp(clock);
    const network = new FakeNetwork(clock);
    app.addCell(cellId);
    app.upsertSite(cellId, "h1", {});
    app.upsertSite(cellId, "h2", {});
    network.behaviour.set("h2.customer-site.com", "dns");
    await withCell({ clock, app, network }, async (make) => {
      const harness = make();
      await harness.engine.sync(cellId);
      for (let slot = 0; slot < 30; slot += 1) {
        clock.set(start + slot * UPTIME_SLOT_MS + 1_000);
        harness.alarms.at = clock.now();
        await runDueAlarms(harness, clock);
      }
    }, uptimeCellObjectName(cellId));

    const keys = await signingKeys();
    const testEnv = { ...workerEnv, DY_SIGNING_PUBLIC_KEY: keys.pem } as Env;
    const job = (params: unknown, nonce: string): DispatchJob => ({
      op: "uptime-history-get",
      params: JSON.stringify(params),
      accountId: AGENCY,
      timestamp: new Date().toISOString(),
      nonce,
    });

    const nonce = `uptime-${Math.random()}`;
    const request = await signedRequest(job({ cellId, siteId: "h1", range: "24h" }, nonce), keys.privateKey);
    const replay = request.clone();
    const response = await worker.fetch(request, testEnv);
    expect(response.status).toBe(200);
    const body = await response.json() as Record<string, unknown>;
    const verdict = appHistory.parseUptimeHistory(body, { siteId: "h1", cellId, range: "24h" });
    expect(verdict.ok).toBe(true);
    expect((body.buckets as unknown[]).length).toBe(288);
    if (verdict.ok) {
      const summary = appHistory.summarizeUptimeHistory(verdict.history);
      expect(summary.measuredChecks).toBe(30);
      expect(summary.uptimePercent).toBe(100);
    }
    expect((await worker.fetch(replay, testEnv)).status).toBe(401);

    const month = await worker.fetch(await signedRequest(job({ cellId, siteId: "h2", range: "30d" }, `uptime-${Math.random()}`), keys.privateKey), testEnv);
    const monthBody = await month.json() as Record<string, unknown>;
    expect((monthBody.buckets as unknown[]).length).toBe(720);
    const monthVerdict = appHistory.parseUptimeHistory(monthBody, { siteId: "h2", cellId, range: "30d" });
    expect(monthVerdict.ok).toBe(true);
    if (monthVerdict.ok) {
      expect(appHistory.summarizeUptimeHistory(monthVerdict.history)).toMatchObject({ measuredChecks: 30, upChecks: 0, uptimePercent: 0 });
    }

    // Another cell's id reaches another object, which has no history: no data is borrowed across cells.
    const other = await worker.fetch(await signedRequest(job({ cellId: "cell-other", siteId: "h1", range: "24h" }, `uptime-${Math.random()}`), keys.privateKey), testEnv);
    expect(await other.json()).toMatchObject({ ok: false, reason: "no-history" });

    for (const params of [
      { cellId, siteId: "h1", range: "7d" },
      { cellId, siteId: "h1", range: "24h", windowStart: "2026-01-01T00:00:00.000Z" },
      { cellId: "../x", siteId: "h1", range: "24h" },
    ]) {
      const refused = await worker.fetch(await signedRequest(job(params, `uptime-${Math.random()}`), keys.privateKey), testEnv);
      expect(refused.status, JSON.stringify(params)).toBe(400);
    }

    const forged = await worker.fetch(await signedRequest(job({ cellId, siteId: "h1", range: "24h" }, `uptime-${Math.random()}`), keys.privateKey, "AAAA"), testEnv);
    expect(forged.status).toBe(401);
    const stale = { ...job({ cellId, siteId: "h1", range: "24h" }, `uptime-${Math.random()}`), timestamp: new Date(Date.now() - 3_600_000).toISOString() };
    expect((await worker.fetch(await signedRequest(stale, keys.privateKey), testEnv)).status).toBe(401);
  });

  it("has no unauthenticated HTTP route", async () => {
    for (const path of ["/uptime", "/uptime/history", "/history", "/internal/site-uptime-history"]) {
      const response = await worker.fetch(new Request(`https://worker.test${path}`, { method: "POST", body: "{}" }), workerEnv);
      expect(response.status, path).toBe(404);
    }
  });
});
