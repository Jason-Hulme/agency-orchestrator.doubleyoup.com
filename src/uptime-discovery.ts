// agency-orchestrator#255 (doubleyoup#22): the agency's uptime discovery, in ONE Durable Object per agency Worker
// (`uptime-discovery`). Each agency deploys its own Worker, so this object only ever lists that one agency's cells.
//
// It does NOT probe and it does not coordinate the probes. It walks app's discovery list
// (GET /api/agency/uptime/cells, a bounded page at a time, with a stored cursor) and keeps one UptimeCell object per
// listed cell alive:
//   - a cell seen for the first time is started (UptimeCell.sync sets the cell's own alarm chain);
//   - a known cell is synced again once an hour, which re-arms a cell whose alarm was lost;
//   - a cell that a COMPLETE walk no longer lists is stopped (destroyed, or no longer this agency's).
// A failed page ends the invocation and the walk resumes from its stored cursor; a partial walk never stops a cell.
// Each cell then runs on its own alarm, so a slow cell or a slow discovery never holds another cell's probes.
//
// The entry point is the Worker's cron trigger (every 5 minutes, src/index.ts `scheduled`), which calls tick(). A
// tick starts a new walk when the last one finished; a long walk continues on this object's own alarm.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env.js";
import { uptimeAppTransport, type UptimeAppTransport } from "./uptime-app.js";
import {
  isUptimeId,
  parseUptimeDiscoveryPage,
  UPTIME_DISCOVERY_PAGE_LIMIT,
  UPTIME_HOUR_MS,
  uptimeCellObjectName,
} from "./uptime-protocol.js";
import { errorMessage } from "./util.js";

/** Discovery pages one invocation reads. A larger agency continues on the object's alarm. */
export const UPTIME_DISCOVERY_PAGES_PER_INVOCATION = 5;
/** A known cell is synced again this often, so a lost cell alarm is re-armed within the hour. */
export const UPTIME_CELL_RESYNC_MS = UPTIME_HOUR_MS;
/** Cell stops one invocation makes; the rest continue on the next invocation. */
const UPTIME_CELL_STOPS_PER_INVOCATION = 50;

/** The calls the discovery makes into the cell objects. The Worker passes Durable Object stubs; tests pass fakes. */
export interface UptimeCellControl {
  sync(cellId: string): Promise<void>;
  stop(cellId: string, reason: string): Promise<void>;
}

export interface UptimeDiscoveryDependencies {
  now: () => number;
  app: UptimeAppTransport;
  cells: UptimeCellControl;
  setAlarm: (atMs: number) => Promise<void>;
}

export interface UptimeDiscoveryStatus {
  walk: number;
  walkInProgress: boolean;
  cursor: string | null;
  knownCells: number;
  lastWalkCompletedAt: number | null;
  lastError: string | null;
}

export class UptimeDiscoveryEngine {
  private readonly sql: SqlStorage;

  constructor(
    private readonly storage: { sql: SqlStorage; transactionSync<T>(closure: () => T): T },
    private readonly deps: UptimeDiscoveryDependencies,
  ) {
    this.sql = storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS discovery_meta (key TEXT PRIMARY KEY, value)");
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS discovery_cells (cell_id TEXT PRIMARY KEY, seen_walk INTEGER NOT NULL, synced_at INTEGER NOT NULL)",
    );
    // finishWalk looks for cells the finished walk did not see (seen_walk < walk). Through this index that is a range
    // read of the unseen cells only, so finishing a walk does not read every known cell.
    this.sql.exec("CREATE INDEX IF NOT EXISTS discovery_cells_seen ON discovery_cells (seen_walk)");
  }

  private meta(key: string): SqlStorageValue | null {
    const rows = this.sql.exec<{ value: SqlStorageValue }>("SELECT value FROM discovery_meta WHERE key = ?", key).toArray();
    if (rows.length === 0) {
      return null;
    }
    return rows[0].value;
  }

  private setMeta(key: string, value: string | number | null): void {
    this.sql.exec(
      "INSERT INTO discovery_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      value,
    );
  }

  status(): UptimeDiscoveryStatus {
    const walk = this.meta("walk");
    const inProgress = this.meta("walk_in_progress");
    const cursor = this.meta("cursor");
    const completedAt = this.meta("walk_completed_at");
    const lastError = this.meta("last_error");
    const knownCells = this.sql.exec<{ total: number }>("SELECT COUNT(*) AS total FROM discovery_cells").one().total;
    return {
      walk: typeof walk === "number" ? walk : 0,
      walkInProgress: inProgress === 1,
      cursor: typeof cursor === "string" ? cursor : null,
      knownCells,
      lastWalkCompletedAt: typeof completedAt === "number" ? completedAt : null,
      lastError: typeof lastError === "string" ? lastError : null,
    };
  }

  /** The cron entry: start a walk when none is running, then work on it. */
  async tick(): Promise<void> {
    if (this.meta("walk_in_progress") !== 1) {
      const previousWalk = this.meta("walk");
      let walk = 1;
      if (typeof previousWalk === "number") {
        walk = previousWalk + 1;
      }
      this.storage.transactionSync(() => {
        this.setMeta("walk", walk);
        this.setMeta("walk_in_progress", 1);
        this.setMeta("cursor", null);
        this.setMeta("listing_done", 0);
      });
    }
    await this.work();
  }

  /** The object's alarm: continue a walk that did not finish in one invocation. */
  async continueWalk(): Promise<void> {
    if (this.meta("walk_in_progress") !== 1) {
      return;
    }
    await this.work();
  }

  private async work(): Promise<void> {
    const walk = this.meta("walk") as number;
    if (this.meta("listing_done") === 1) {
      // Every page is read; only the stops of unlisted cells remain.
      await this.finishWalk(walk);
      return;
    }
    for (let page = 0; page < UPTIME_DISCOVERY_PAGES_PER_INVOCATION; page += 1) {
      const cursor = this.meta("cursor");
      let path = `/api/agency/uptime/cells?limit=${UPTIME_DISCOVERY_PAGE_LIMIT}`;
      if (typeof cursor === "string") {
        path += `&after=${encodeURIComponent(cursor)}`;
      }
      const outcome = await this.deps.app(path, { method: "GET" });
      if (outcome.kind === "failed" || outcome.status !== 200) {
        let detail = "";
        if (outcome.kind === "failed") {
          detail = outcome.detail;
        } else {
          detail = `HTTP ${outcome.status}`;
        }
        // The walk stays in progress at its cursor; the next cron tick resumes it. No cell is stopped.
        this.setMeta("last_error", detail.slice(0, 200));
        console.warn(`uptime discovery: page read failed (${detail}); the walk resumes at the next tick`);
        return;
      }
      const parsed = parseUptimeDiscoveryPage(outcome.body);
      if (!parsed.ok) {
        this.setMeta("last_error", `invalid discovery answer: ${parsed.reason}`);
        console.warn(`uptime discovery: app's answer was refused: ${parsed.reason}`);
        return;
      }

      await this.syncListedCells(parsed.value.cellIds, walk);
      this.setMeta("cursor", parsed.value.nextCursor);
      if (parsed.value.nextCursor === null) {
        this.setMeta("listing_done", 1);
        await this.finishWalk(walk);
        return;
      }
    }
    // More pages: continue soon on this object's own alarm, not on the next cron tick.
    await this.deps.setAlarm(this.deps.now() + 1_000);
  }

  private async syncListedCells(cellIds: string[], walk: number): Promise<void> {
    const now = this.deps.now();
    for (const cellId of cellIds) {
      if (!isUptimeId(cellId)) {
        continue;
      }
      const known = this.sql
        .exec<{ synced_at: number }>("SELECT synced_at FROM discovery_cells WHERE cell_id = ?", cellId)
        .toArray()[0];
      let syncedAt = now;
      const needsSync = known === undefined || now - known.synced_at >= UPTIME_CELL_RESYNC_MS;
      if (needsSync) {
        try {
          await this.deps.cells.sync(cellId);
        } catch (error) {
          // One cell's failure does not stop the walk. The cell is synced again at the next walk.
          console.error(`uptime discovery: cell ${cellId} could not be started: ${errorMessage(error)}`);
          syncedAt = 0;
        }
      } else {
        syncedAt = known.synced_at;
      }
      this.sql.exec(
        "INSERT INTO discovery_cells (cell_id, seen_walk, synced_at) VALUES (?, ?, ?) " +
          "ON CONFLICT(cell_id) DO UPDATE SET seen_walk = excluded.seen_walk, synced_at = excluded.synced_at",
        cellId,
        walk,
        syncedAt,
      );
    }
  }

  private async finishWalk(walk: number): Promise<void> {
    const gone = this.sql
      .exec<{ cell_id: string }>(
        "SELECT cell_id FROM discovery_cells WHERE seen_walk < ? ORDER BY seen_walk LIMIT ?",
        walk,
        UPTIME_CELL_STOPS_PER_INVOCATION,
      )
      .toArray();
    for (const row of gone) {
      try {
        await this.deps.cells.stop(row.cell_id, "app's discovery no longer lists the cell for this agency");
      } catch (error) {
        console.error(`uptime discovery: cell ${row.cell_id} could not be stopped: ${errorMessage(error)}`);
        continue;
      }
      this.sql.exec("DELETE FROM discovery_cells WHERE cell_id = ?", row.cell_id);
    }
    if (gone.length === UPTIME_CELL_STOPS_PER_INVOCATION) {
      // More to stop: the walk stays open with its listing done, and continues on the alarm.
      await this.deps.setAlarm(this.deps.now() + 1_000);
      return;
    }
    this.storage.transactionSync(() => {
      this.setMeta("walk_in_progress", 0);
      this.setMeta("walk_completed_at", this.deps.now());
      this.setMeta("last_error", null);
    });
  }

}

export class UptimeDiscovery extends DurableObject<Env> {
  private engine(): UptimeDiscoveryEngine {
    const env = this.env;
    const namespace = env.UPTIME_CELL;
    return new UptimeDiscoveryEngine(this.ctx.storage, {
      now: () => Date.now(),
      app: uptimeAppTransport(env),
      cells: {
        sync: async (cellId) => {
          if (namespace === undefined) {
            throw new Error("the UPTIME_CELL binding is missing");
          }
          await namespace.get(namespace.idFromName(uptimeCellObjectName(cellId))).sync(cellId);
        },
        stop: async (cellId, reason) => {
          if (namespace === undefined) {
            throw new Error("the UPTIME_CELL binding is missing");
          }
          await namespace.get(namespace.idFromName(uptimeCellObjectName(cellId))).stop(reason);
        },
      },
      setAlarm: (atMs) => this.ctx.storage.setAlarm(atMs),
    });
  }

  async tick(): Promise<void> {
    await this.engine().tick();
  }

  status(): UptimeDiscoveryStatus {
    return this.engine().status();
  }

  async alarm(): Promise<void> {
    await this.engine().continueWalk();
  }
}
