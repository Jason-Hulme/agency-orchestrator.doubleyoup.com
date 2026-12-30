// Direction-B REPLAY PROTECTION — a single-use nonce store (agency Worker side).
//
// dispatch-verify.ts proves an inbound /actuate job is AUTHENTIC (ed25519) and FRESH
// (±FRESHNESS_WINDOW_SECONDS). But the freshness window ALONE admits replay: a captured
// {job, signature} can be re-POSTed any number of times inside that window and each copy
// re-verifies identically. This Durable Object closes that hole by remembering every nonce
// it has already accepted, so the SECOND POST of the same signed job is rejected before any
// side effect ever runs.
//
// WHY A DURABLE OBJECT (not module scope / KV): the spent-nonce set must be shared and
// strongly consistent across every edge isolate and request. Module scope is per-isolate
// and evaporates on eviction — useless as a replay guard. KV is eventually consistent, so a
// racing replay could slip through before a write propagates. A DO gives a single-threaded,
// strongly-consistent home, and its SQLite storage (state.storage.sql) persists the set
// across DO restarts/evictions so a spent nonce is never forgotten while it could still be
// replayed.
//
// THROUGHPUT: most ops address ONE singleton instance (idFromName("dirb-nonce")), so their
// actuations serialize through it. Those ops are low-QPS / admin-triggered, so a single
// instance is fine for them. agency-orchestrator#274: the media backup runner asks for one
// upload session per file, so the volume of the three new media backup ops grows with the
// number of sites. Their nonces go to one of NONCE_SHARD_COUNT instances, chosen by a hash
// of the nonce (dispatchNonceInstanceName). The choice depends only on the signed job (its op
// and nonce), and every route that spends a nonce uses the same function, so one job lands on
// one instance from every route: the single-use guarantee holds across the routes. The old ops
// stay on the singleton, so a deploy moves no nonce that is still inside its replay window.

// Worker-native only: DO SQLite is native to workerd, so this needs no nodejs_compat.

import { DurableObject } from "cloudflare:workers";
import { FRESHNESS_WINDOW_SECONDS } from "./dispatch-verify.js";

// Extra seconds a consumed nonce is retained BEYOND the freshness window's far edge, to
// absorb clock skew between the signer (our control-plane app) and this Worker. A replay
// arriving right at the window boundary under a little skew must still be caught, so we keep
// the nonce slightly longer than strictly required. Kept small: a nonce older than the
// window is already rejected by the timestamp check, so it need not outlive the window by
// much.
const NONCE_RETENTION_SKEW_SECONDS = 30;

/**
 * The wall-clock time (ms since epoch) until which a consumed nonce MUST be retained.
 *
 * A job with timestamp T passes dispatch-verify's window check only while
 * now <= T + FRESHNESS_WINDOW_SECONDS, so the LAST instant a replay of that job could still
 * verify is T + FRESHNESS_WINDOW_SECONDS. We retain the nonce until then, plus a skew
 * margin. Deriving the expiry from the JOB TIMESTAMP — not "now + window" — guarantees the
 * nonce lives for the entire span in which its job is replayable, regardless of when we
 * first saw it. Beyond that instant the timestamp check rejects the job on its own, so the
 * row can be pruned without weakening the guarantee.
 */
export function nonceExpiresAtMs(jobTimestampMs: number): number {
  return jobTimestampMs + (FRESHNESS_WINDOW_SECONDS + NONCE_RETENTION_SKEW_SECONDS) * 1000;
}

/** The number of nonce shards. Fixed: a change would move nonces between shards inside their replay window. */
export const NONCE_SHARD_COUNT = 256;

/** The ops whose nonces are sharded (agency-orchestrator#274). Only ops that never used the singleton may join. */
const SHARDED_NONCE_OPS: readonly string[] = ["media-backup-drive-read-token", "media-backup-upload-session", "media-backup-delete"];

/**
 * The NonceStore instance that spends the nonce of a signed job with `op` and `nonce`: the singleton `dirb-nonce`, or
 * for a sharded op `dirb-nonce:<00..ff>` from a 32-bit FNV-1a hash of the nonce. Every route that spends a
 * signed-dispatch nonce must use this, so one job is single-use across the routes.
 */
export function dispatchNonceInstanceName(op: string, nonce: string): string {
  if (!SHARDED_NONCE_OPS.includes(op)) {
    return "dirb-nonce";
  }
  let hash = 0x811c9dc5;
  for (let index = 0; index < nonce.length; index += 1) {
    hash ^= nonce.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  const shard = hash % NONCE_SHARD_COUNT;
  return `dirb-nonce:${shard.toString(16).padStart(2, "0")}`;
}

export type ConsumeOutcome = "fresh" | "replay";

export type LeaseOutcome = "acquired" | "busy";

/**
 * hub#222: a DELETE of a media object whose outcome is not known yet. `holder` is the request that sent it, and
 * `revision` is the revision (mediaRevisionId) that the request copied to trash before it sent the DELETE.
 */
export type MediaPendingDelete = { holder: string; revision: string; startedAtMs: number };

/** hub#222: a pending-delete record that the age sweep of acquireMediaKey dropped, with the key it belonged to. */
export type MediaExpiredPendingDelete = MediaPendingDelete & { objectKey: string };

/**
 * hub#222: the answer of acquireMediaKey. `expiredPendingDeletes` returns every record that the sweep dropped in this
 * call, for any key of the bucket (empty when none was dropped), so the caller can log each reopen.
 */
export type MediaKeyLeaseOutcome =
  | { outcome: "busy" }
  | { outcome: "acquired"; pendingDelete: MediaPendingDelete | null; expiredPendingDeletes: MediaExpiredPendingDelete[] };

/** hub#222: the answer of beginMediaDelete. */
export type MediaDeleteStart = "recorded" | "lease-lost";

/**
 * agency-orchestrator#274: the answer of mediaBackupRecordSession. `pinned-elsewhere`: an earlier session of the
 * request uses another day folder (`dayFolderId`). `stem-mismatch`: an earlier session used another file name stem.
 * Nothing is recorded for either.
 */
export type MediaBackupSessionRecordOutcome =
  | { outcome: "recorded" }
  | { outcome: "request-fenced" }
  | { outcome: "request-cleanup-busy" }
  | { outcome: "folder-busy" }
  | { outcome: "pinned-elsewhere"; dayFolderId: string }
  | { outcome: "stem-mismatch" };

/**
 * agency-orchestrator#274: the answer of mediaBackupBeginRequestCleanup. `proceed` carries the day folder and the
 * file name stem the request's sessions are pinned to (null when the request had no session through the Worker).
 */
export type MediaBackupCleanupStart =
  | { outcome: "proceed"; pinnedDayFolderId: string | null; pinnedStem: string | null }
  | { outcome: "manifest-session-live"; manifestSessionUntilMs: number }
  | { outcome: "cleanup-busy"; cleanupHoldUntilMs: number };

/** agency-orchestrator#274: the answer of mediaBackupHoldFolderDelete. */
export type MediaBackupFolderHold = { outcome: "held" } | { outcome: "session-live"; sessionUntilMs: number };

/** hub#222: the answer of countRequest. `retryAfterMs` is set only when the request is over the limit. */
export type RateOutcome = { allowed: true } | { allowed: false; retryAfterMs: number };

export class NonceStore extends DurableObject {
  constructor(ctx: DurableObjectState, env: Cloudflare.Env) {
    super(ctx, env);
    // Idempotent, synchronous, cheap. The DO input gate holds inbound requests until the
    // constructor returns, and sql.exec here is synchronous, so the table always exists by
    // the time consume() runs — no blockConcurrencyWhile needed.
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)",
    );
    // Short leases (acquireLease below). Same reasoning: idempotent and synchronous.
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS leases (lease_key TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at INTEGER NOT NULL)",
    );
    // hub#222: fixed-window request counters (countRequest below). Same reasoning: idempotent and synchronous.
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS rate_windows (rate_key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL)",
    );
    // hub#222: media DELETEs whose outcome is not known yet (beginMediaDelete below). Same reasoning.
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS media_pending_deletes " +
        "(object_key TEXT PRIMARY KEY, holder TEXT NOT NULL, revision TEXT NOT NULL, started_at INTEGER NOT NULL)",
    );
    // agency-orchestrator#274: the per-site media backup state (mediaBackup* below). Same reasoning.
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS media_backup_requests " +
        "(request_id TEXT PRIMARY KEY, fenced_at INTEGER, manifest_session_until INTEGER, cleanup_hold_until INTEGER, " +
        "cleanup_holder TEXT, day_folder_id TEXT, file_stem TEXT, updated_at INTEGER NOT NULL)",
    );
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS media_backup_folders " +
        "(folder_id TEXT PRIMARY KEY, session_until INTEGER, delete_hold_until INTEGER, updated_at INTEGER NOT NULL)",
    );
  }

  /**
   * Record `nonce` as spent, atomically. Returns "fresh" the FIRST time a nonce is seen and
   * "replay" for every subsequent time until it expires and is pruned.
   *
   * ATOMICITY: correctness rests entirely on the single-threaded, no-await
   * prune -> existence-check -> insert. A DO instance runs one invocation at a time, and
   * this method contains NO `await`, so those three statements execute as one uninterruptible
   * synchronous turn — nothing can interleave between the SELECT and the INSERT, so the
   * SELECT alone always catches a duplicate and returns "replay". The PRIMARY KEY on `nonce`
   * is ONLY a fail-closed backstop, not a second graceful classification: if a duplicate
   * INSERT ever did fire (a future refactor introducing an await, say), sql.exec would THROW
   * — surfacing as a rejected consume() and, in handleActuate, a non-200 with no actuation —
   * rather than silently letting the job through. Because every route sends one job's nonce to
   * the SAME instance (dispatchNonceInstanceName), this single-use guarantee holds globally, not per-isolate.
   *
   * @param notAfterMs wall-clock ms after which this nonce may be pruned — pass
   *                   nonceExpiresAtMs(Date.parse(job.timestamp)).
   */
  consume(nonce: string, notAfterMs: number): ConsumeOutcome {
    const sql = this.ctx.storage.sql;
    const now = Date.now();

    // (a) Drop anything past its retention horizon. An expired nonce belongs to a job the
    // timestamp check already rejects, so removing it cannot admit a replay.
    sql.exec("DELETE FROM nonces WHERE expires_at <= ?", now);

    // (b) Already spent (and still within retention) => replay.
    const existing = sql
      .exec("SELECT 1 AS present FROM nonces WHERE nonce = ? LIMIT 1", nonce)
      .toArray();
    if (existing.length > 0) {
      return "replay";
    }

    // (c) First sighting => record and accept. There is no await since (b), so this cannot
    // race with a concurrent consume of the same nonce.
    sql.exec("INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)", nonce, notAfterMs);
    return "fresh";
  }

  // ── short leases (waf-edge-sync, one per zone) ──────────────────────────────────────
  // A SECOND use of this class, on SEPARATE instances (the caller names one instance per zone, never
  // the "dirb-nonce" singleton), so a lease never queues behind nonce traffic. It reuses the class
  // so an agency deployment needs no new Durable Object binding or migration.
  //
  // A lease is held until its holder releases it or it expires. Expiry is the safety net for a run
  // that dies without releasing: the zone is free again after the TTL. Same atomicity as consume():
  // no `await`, so expire -> check -> insert is one uninterruptible turn.

  /**
   * Take the lease `leaseKey` for `holder` for `ttlMs`. "busy" when another holder has an unexpired
   * lease on that key.
   */
  acquireLease(leaseKey: string, holder: string, ttlMs: number): LeaseOutcome {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    sql.exec("DELETE FROM leases WHERE expires_at <= ?", now);
    const held = sql.exec("SELECT holder FROM leases WHERE lease_key = ? LIMIT 1", leaseKey).toArray();
    if (held.length > 0) {
      return "busy";
    }
    sql.exec("INSERT INTO leases (lease_key, holder, expires_at) VALUES (?, ?, ?)", leaseKey, holder, now + ttlMs);
    return "acquired";
  }

  /**
   * Give the lease back. Only its holder can: a run whose lease already expired and was taken by
   * another run must not release that other run's lease.
   */
  releaseLease(leaseKey: string, holder: string): void {
    this.ctx.storage.sql.exec("DELETE FROM leases WHERE lease_key = ? AND holder = ?", leaseKey, holder);
  }

  // ── per-site request counters (hub#222, the site-facing media API) ─────────────────────────────
  // A THIRD use of this class, again on separate instances: the caller names one instance per media bucket
  // (`media-rate:<bucket>`), so one busy site never slows another and there is no shared counter. Same atomicity
  // as consume(): no `await`, so read -> decide -> write is one uninterruptible turn.

  /**
   * Count one request against `rateKey` in a fixed window of `windowMs`. Allowed while the window holds fewer
   * than `limit` requests; a refused request is not counted.
   */
  countRequest(rateKey: string, windowMs: number, limit: number): RateOutcome {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const windowStart = now - (now % windowMs);
    const rows = sql
      .exec<{ window_start: number; count: number }>("SELECT window_start, count FROM rate_windows WHERE rate_key = ? LIMIT 1", rateKey)
      .toArray();
    const current = rows[0];
    if (current === undefined || current.window_start !== windowStart) {
      sql.exec(
        "INSERT INTO rate_windows (rate_key, window_start, count) VALUES (?, ?, 1) " +
          "ON CONFLICT(rate_key) DO UPDATE SET window_start = excluded.window_start, count = 1",
        rateKey,
        windowStart,
      );
      return { allowed: true };
    }
    if (current.count >= limit) {
      return { allowed: false, retryAfterMs: windowStart + windowMs - now };
    }
    sql.exec("UPDATE rate_windows SET count = count + 1 WHERE rate_key = ?", rateKey);
    return { allowed: true };
  }

  // ── media key leases with a pending-delete record (hub#222, the site-facing media API) ─────────────
  // On the per-bucket instance `media-lease:<bucket>`. R2's DeleteObject takes no condition, and a DELETE that timed
  // out may still land at R2 later. So before a request sends the DELETE of a media object, it records that DELETE
  // here (beginMediaDelete), in the same turn as the check that it still holds the key's lease. The record stays
  // until the request learns the outcome (finishMediaKey), or until a later request proves that the DELETE landed.
  // A later request for the key reads the record when it takes the lease (acquireMediaKey). Same atomicity as
  // consume(): none of these methods awaits.

  /**
   * Take the lease on `objectKey` (as acquireLease) and return the pending-delete record of that key, if any.
   * Records older than `quarantineMs` are dropped first, for every key of the bucket: such a DELETE is treated as one
   * that R2 will never apply. The answer returns every record that the sweep dropped, for any key of the bucket, so
   * the caller can log each reopen.
   */
  acquireMediaKey(objectKey: string, holder: string, leaseTtlMs: number, quarantineMs: number): MediaKeyLeaseOutcome {
    const leaseOutcome = this.acquireLease(objectKey, holder, leaseTtlMs);
    if (leaseOutcome === "busy") {
      return { outcome: "busy" };
    }
    const sql = this.ctx.storage.sql;
    const quarantineCutoff = Date.now() - quarantineMs;
    // Read every aged record before the sweep drops it, for any key of the bucket: the sweep is bucket-wide, and the
    // caller must log each reopen, not only the one of the key it asked for.
    const expiredRows = sql
      .exec<{ object_key: string; holder: string; revision: string; started_at: number }>(
        "SELECT object_key, holder, revision, started_at FROM media_pending_deletes WHERE started_at <= ? ORDER BY object_key",
        quarantineCutoff,
      )
      .toArray();
    const expiredPendingDeletes: MediaExpiredPendingDelete[] = [];
    for (const expiredRow of expiredRows) {
      expiredPendingDeletes.push({
        objectKey: expiredRow.object_key,
        holder: expiredRow.holder,
        revision: expiredRow.revision,
        startedAtMs: expiredRow.started_at,
      });
    }
    sql.exec("DELETE FROM media_pending_deletes WHERE started_at <= ?", quarantineCutoff);
    const rows = sql
      .exec<{ holder: string; revision: string; started_at: number }>(
        "SELECT holder, revision, started_at FROM media_pending_deletes WHERE object_key = ? LIMIT 1",
        objectKey,
      )
      .toArray();
    const row = rows[0];
    if (row === undefined) {
      return { outcome: "acquired", pendingDelete: null, expiredPendingDeletes };
    }
    return {
      outcome: "acquired",
      pendingDelete: { holder: row.holder, revision: row.revision, startedAtMs: row.started_at },
      expiredPendingDeletes,
    };
  }

  /**
   * Record that `holder` is about to DELETE `objectKey`, which holds `revision`. "lease-lost" (and nothing recorded)
   * when `holder` no longer holds the key's lease with at least `minLeaseRemainingMs` left: the DELETE must not go.
   * The record replaces an older record of the key, which the caller has already resolved.
   */
  beginMediaDelete(objectKey: string, holder: string, revision: string, minLeaseRemainingMs: number): MediaDeleteStart {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const leases = sql
      .exec<{ expires_at: number }>("SELECT expires_at FROM leases WHERE lease_key = ? AND holder = ? LIMIT 1", objectKey, holder)
      .toArray();
    const lease = leases[0];
    if (lease === undefined || lease.expires_at - now < minLeaseRemainingMs) {
      return "lease-lost";
    }
    sql.exec(
      "INSERT INTO media_pending_deletes (object_key, holder, revision, started_at) VALUES (?, ?, ?, ?) " +
        "ON CONFLICT(object_key) DO UPDATE SET holder = excluded.holder, revision = excluded.revision, started_at = excluded.started_at",
      objectKey,
      holder,
      revision,
      now,
    );
    return "recorded";
  }

  /**
   * End a request on `objectKey`: drop the pending-delete record of `clearPendingOf` (when not null and when the
   * record is still that holder's), then give the lease back (as releaseLease).
   */
  finishMediaKey(objectKey: string, holder: string, clearPendingOf: string | null): void {
    if (clearPendingOf !== null) {
      this.ctx.storage.sql.exec("DELETE FROM media_pending_deletes WHERE object_key = ? AND holder = ?", objectKey, clearPendingOf);
    }
    this.releaseLease(objectKey, holder);
  }

  // ── agency-orchestrator#274: media backup publication fence and folder-delete holds ─────────────────
  // A THIRD use of this class, on one instance PER SITE (`media-backup-site:<siteId>`), so the state of one site never
  // queues behind another site or the nonce singleton. Each method is one synchronous turn (no `await`), so a check
  // and the write after it cannot interleave with another call on the same site.
  //
  // WHY: an upload session URL lives about a week. A failed-request cleanup must not delete a part while a manifest
  // session of the same request could still publish a generation that names it, and a folder delete must not remove a
  // folder that an issued session could still complete a file into (a Drive folder delete also deletes its children).
  // The upload-session op records each session here BEFORE it starts it at Google, and the cleanups check and fence
  // here BEFORE they read Drive. Whichever comes second sees the first.

  /** Rows older than this are dropped on each call; every hold and session record is far shorter. */
  private static readonly MEDIA_BACKUP_ROW_TTL_MS = 30 * 24 * 60 * 60 * 1000;

  private pruneMediaBackupRows(now: number): void {
    const cutoff = now - NonceStore.MEDIA_BACKUP_ROW_TTL_MS;
    const sql = this.ctx.storage.sql;
    sql.exec(
      "DELETE FROM media_backup_requests WHERE updated_at <= ? AND COALESCE(manifest_session_until, 0) <= ? AND COALESCE(cleanup_hold_until, 0) <= ?",
      cutoff,
      now,
      now,
    );
    sql.exec(
      "DELETE FROM media_backup_folders WHERE updated_at <= ? AND COALESCE(session_until, 0) <= ? AND COALESCE(delete_hold_until, 0) <= ?",
      cutoff,
      now,
      now,
    );
  }

  /**
   * Record an upload session before it is started. Refused when the request is fenced (a failed-request cleanup ran),
   * when a manifest session meets a request cleanup in progress, or when a layout folder of the session is being
   * deleted. `folderIds` are the day, month and year folders the session's file lands under, day first.
   *
   * The first session of a request pins its day folder and its file name stem. A later session of the request into
   * another day folder is refused with `pinned-elsewhere`, and one with another stem with `stem-mismatch`: two
   * overlapping first sessions can each create their own copy of a missing day folder, and a request whose parts and
   * manifest sit in different folders (or carry different stems) defeats the cleanup's manifest check by exact name.
   */
  mediaBackupRecordSession(
    requestId: string,
    isManifest: boolean,
    folderIds: string[],
    fileStem: string,
    sessionUntilMs: number,
  ): MediaBackupSessionRecordOutcome {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    this.pruneMediaBackupRows(now);
    const requestRows = sql
      .exec<{ fenced_at: number | null; cleanup_hold_until: number | null; day_folder_id: string | null; file_stem: string | null }>(
        "SELECT fenced_at, cleanup_hold_until, day_folder_id, file_stem FROM media_backup_requests WHERE request_id = ? LIMIT 1",
        requestId,
      )
      .toArray();
    const requestRow = requestRows[0];
    if (requestRow !== undefined && requestRow.fenced_at !== null) {
      return { outcome: "request-fenced" };
    }
    if (isManifest && requestRow !== undefined && requestRow.cleanup_hold_until !== null && requestRow.cleanup_hold_until > now) {
      return { outcome: "request-cleanup-busy" };
    }
    const dayFolderId = folderIds[0] ?? null;
    if (requestRow !== undefined && requestRow.day_folder_id !== null && requestRow.day_folder_id !== dayFolderId) {
      return { outcome: "pinned-elsewhere", dayFolderId: requestRow.day_folder_id };
    }
    if (requestRow !== undefined && requestRow.file_stem !== null && requestRow.file_stem !== fileStem) {
      return { outcome: "stem-mismatch" };
    }
    for (const folderId of folderIds) {
      const folderRows = sql
        .exec<{ delete_hold_until: number | null }>("SELECT delete_hold_until FROM media_backup_folders WHERE folder_id = ? LIMIT 1", folderId)
        .toArray();
      const folderRow = folderRows[0];
      if (folderRow !== undefined && folderRow.delete_hold_until !== null && folderRow.delete_hold_until > now) {
        return { outcome: "folder-busy" };
      }
    }
    let manifestSessionUntil: number | null = null;
    if (isManifest) {
      manifestSessionUntil = sessionUntilMs;
    }
    sql.exec(
      "INSERT INTO media_backup_requests (request_id, fenced_at, manifest_session_until, cleanup_hold_until, cleanup_holder, day_folder_id, file_stem, updated_at) " +
        "VALUES (?, NULL, ?, NULL, NULL, ?, ?, ?) " +
        "ON CONFLICT(request_id) DO UPDATE SET " +
        "manifest_session_until = MAX(COALESCE(manifest_session_until, 0), COALESCE(excluded.manifest_session_until, 0)), " +
        "day_folder_id = COALESCE(day_folder_id, excluded.day_folder_id), file_stem = COALESCE(file_stem, excluded.file_stem), " +
        "updated_at = excluded.updated_at",
      requestId,
      manifestSessionUntil,
      dayFolderId,
      fileStem,
      now,
    );
    for (const folderId of folderIds) {
      sql.exec(
        "INSERT INTO media_backup_folders (folder_id, session_until, delete_hold_until, updated_at) VALUES (?, ?, NULL, ?) " +
          "ON CONFLICT(folder_id) DO UPDATE SET session_until = MAX(COALESCE(session_until, 0), excluded.session_until), updated_at = excluded.updated_at",
        folderId,
        sessionUntilMs,
        now,
      );
    }
    return { outcome: "recorded" };
  }

  /**
   * Start a request-mode cleanup as `holder`. `failed-request` fences the request for good: no later session is
   * recorded for it. Refused while a manifest session of the request can still complete (`manifestSessionUntilMs` says
   * until when), and while another cleanup of the request holds it (`cleanup-busy`): two overlapping duplicate-copy
   * cleanups could each keep the copy the other one deletes. The hold lasts `holdMs` or until
   * mediaBackupEndRequestCleanup, and also keeps manifest sessions off.
   */
  mediaBackupBeginRequestCleanup(
    requestId: string,
    reason: "failed-request" | "duplicate-copy",
    holder: string,
    holdMs: number,
  ): MediaBackupCleanupStart {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    this.pruneMediaBackupRows(now);
    if (reason === "failed-request") {
      sql.exec(
        "INSERT INTO media_backup_requests (request_id, fenced_at, manifest_session_until, cleanup_hold_until, cleanup_holder, day_folder_id, file_stem, updated_at) " +
          "VALUES (?, ?, NULL, NULL, NULL, NULL, NULL, ?) " +
          "ON CONFLICT(request_id) DO UPDATE SET fenced_at = COALESCE(fenced_at, excluded.fenced_at), updated_at = excluded.updated_at",
        requestId,
        now,
        now,
      );
    }
    const rows = sql
      .exec<{
        manifest_session_until: number | null;
        cleanup_hold_until: number | null;
        cleanup_holder: string | null;
        day_folder_id: string | null;
        file_stem: string | null;
      }>(
        "SELECT manifest_session_until, cleanup_hold_until, cleanup_holder, day_folder_id, file_stem FROM media_backup_requests WHERE request_id = ? LIMIT 1",
        requestId,
      )
      .toArray();
    const row = rows[0];
    if (row !== undefined && row.manifest_session_until !== null && row.manifest_session_until > now) {
      return { outcome: "manifest-session-live", manifestSessionUntilMs: row.manifest_session_until };
    }
    if (row !== undefined && row.cleanup_hold_until !== null && row.cleanup_hold_until > now && row.cleanup_holder !== holder) {
      return { outcome: "cleanup-busy", cleanupHoldUntilMs: row.cleanup_hold_until };
    }
    sql.exec(
      "INSERT INTO media_backup_requests (request_id, fenced_at, manifest_session_until, cleanup_hold_until, cleanup_holder, day_folder_id, file_stem, updated_at) " +
        "VALUES (?, NULL, NULL, ?, ?, NULL, NULL, ?) " +
        "ON CONFLICT(request_id) DO UPDATE SET cleanup_hold_until = excluded.cleanup_hold_until, cleanup_holder = excluded.cleanup_holder, updated_at = excluded.updated_at",
      requestId,
      now + holdMs,
      holder,
      now,
    );
    let pinnedDayFolderId: string | null = null;
    let pinnedStem: string | null = null;
    if (row !== undefined) {
      pinnedDayFolderId = row.day_folder_id;
      pinnedStem = row.file_stem;
    }
    return { outcome: "proceed", pinnedDayFolderId, pinnedStem };
  }

  /** End the cleanup hold of `holder`. A hold that expired and was taken by another cleanup is not touched. */
  mediaBackupEndRequestCleanup(requestId: string, holder: string): void {
    this.ctx.storage.sql.exec(
      "UPDATE media_backup_requests SET cleanup_hold_until = NULL, cleanup_holder = NULL, updated_at = ? WHERE request_id = ? AND cleanup_holder = ?",
      Date.now(),
      requestId,
      holder,
    );
  }

  /**
   * Hold a layout folder for a delete for `holdMs`: refused while an upload session into it (or below it) can still
   * complete. While the hold lasts, no new session under the folder is recorded.
   */
  mediaBackupHoldFolderDelete(folderId: string, holdMs: number): MediaBackupFolderHold {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    this.pruneMediaBackupRows(now);
    const rows = sql
      .exec<{ session_until: number | null }>("SELECT session_until FROM media_backup_folders WHERE folder_id = ? LIMIT 1", folderId)
      .toArray();
    const row = rows[0];
    if (row !== undefined && row.session_until !== null && row.session_until > now) {
      return { outcome: "session-live", sessionUntilMs: row.session_until };
    }
    sql.exec(
      "INSERT INTO media_backup_folders (folder_id, session_until, delete_hold_until, updated_at) VALUES (?, NULL, ?, ?) " +
        "ON CONFLICT(folder_id) DO UPDATE SET delete_hold_until = excluded.delete_hold_until, updated_at = excluded.updated_at",
      folderId,
      now + holdMs,
      now,
    );
    return { outcome: "held" };
  }
}
