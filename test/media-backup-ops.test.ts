// agency-orchestrator#274 (doubleyoup#1520): the Worker-owned media backup Drive ops against a Drive-shaped fake.
//
// The fake answers like Google did in the live proof of 2026-12-30 (PROOF-MEDIA.md): a drive.readonly token gets
// 403 insufficientPermissions on DELETE, PATCH and both upload kinds; a Contributor's DELETE gets 404; a Manager's
// DELETE gets 204; a resumable session start answers a Location on www.googleapis.com. It records every call, so the
// tests can check the exact Drive requests, the subrequest count and that no secret leaves the Worker.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// @ts-ignore (see test/hub58-ops.test.ts for why this is ignored)
import rawMediaBackupParamsSource from "../src/dispatch-params-media-backup.ts?raw";
import type { Env } from "../src/env.js";
import {
  actuateMediaBackupDelete,
  actuateMediaBackupDriveReadToken,
  actuateMediaBackupUploadSession,
  GOOGLE_SCOPE_DRIVE_READONLY,
} from "../src/actuate-media-backup.js";
import {
  validateMediaBackupDeleteParams,
  validateMediaBackupDriveReadTokenParams,
  validateMediaBackupUploadSessionParams,
  type MediaBackupDeleteParams,
  type MediaBackupUploadSessionParams,
} from "../src/dispatch-params-media-backup.js";
import { DISPATCH_OPS, canonicalizeDispatchJob } from "../src/dispatch-verify.js";
import { dispatchNonceInstanceName } from "../src/nonce-store.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import worker from "../src/index.js";

const mediaBackupParamsSource: string = rawMediaBackupParamsSource as string;
// The app's copy of src/dispatch-params-media-backup.ts pins the SAME value. Change both copies and both pins together.
const MEDIA_BACKUP_PARAMS_SHA256 = "2af54e7d9f740fcbf743bbb449290788722c39b93598279c93bc7b3b815a6f29";

const NOW = Date.parse("2026-12-30T12:00:00.000Z");
const DAY_MS = 24 * 60 * 60 * 1000;
const TOKEN_URI = "https://oauth2.googleapis.com/token";
const SHARED_DRIVE = "0AsharedDriveExample01";
const TOP_FOLDER = "topFolderExample0001";
const CELL_ID = "cellexample0001";
const OTHER_CELL_ID = "cellexample0002";
const SITE_ID = "siteexample0001";
const OTHER_SITE_ID = "siteexample0002";
const WRITER_EMAIL = "dy-backup-writer@agency-example.iam.gserviceaccount.com";
const DELETER_EMAIL = "dy-backup-deleter@agency-example.iam.gserviceaccount.com";
const LEGACY_EMAIL = "dy-agency@agency-example.iam.gserviceaccount.com";
const SESSION_SECRET_MARKER = "upload-id-secret-0123456789";

// ── keys ───────────────────────────────────────────────────────────────────────────────────────────────────────────

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function makeKey(clientEmail: string): Promise<string> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer);
  const lines = bytesToBase64(pkcs8).match(/.{1,64}/g) ?? [];
  const pem = `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
  return JSON.stringify({ type: "service_account", private_key: pem, client_email: clientEmail, token_uri: TOKEN_URI });
}

let writerKey = "";
let deleterKey = "";
let legacyKey = "";

function jwtClaims(assertion: string): Record<string, unknown> {
  const segment = assertion.split(".")[1] ?? "";
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(segment.length / 4) * 4, "=");
  return JSON.parse(atob(padded)) as Record<string, unknown>;
}

// ── the fake Drive ─────────────────────────────────────────────────────────────────────────────────────────────────

interface FakeFile {
  id: string;
  name: string;
  mimeType: string;
  size: string | null;
  md5Checksum: string | null;
  createdTime: string;
  appProperties: Record<string, string>;
  parents: string[];
  driveId: string;
  trashed: boolean;
  content: string;
}

interface Call {
  method: string;
  url: string;
  identity: string;
  scope: string;
  headers: Headers;
  body: string | null;
}

const FOLDER_MIME = "application/vnd.google-apps.folder";

class FakeDrive {
  files = new Map<string, FakeFile>();
  calls: Call[] = [];
  tokens = new Map<string, { identity: string; scope: string }>();
  tokenCalls: Array<{ iss: string; scope: string }> = [];
  /** The deleter's capabilities on the Shared Drive. */
  deleterCanDelete = true;
  deleterSeesDrive = true;
  /** Per id: what a DELETE does instead of the normal behaviour. */
  deleteOverride = new Map<string, "404-file-stays" | "404-file-gone" | "500">();
  /** Per id: a GET by the deleter answers this status instead. */
  getOverride = new Map<string, number>();
  /**
   * When true, each folder create waits for a second one before either is answered: two overlapping sessions then
   * both miss every folder and both create their own copy (the race the request pin handles).
   */
  pairFolderCreates = false;
  private waitingCreate: (() => void) | null = null;
  /** When set, a DELETE of the deleter waits for this promise first (an overlap between two calls). */
  beforeDelete: ((id: string) => Promise<void>) | null = null;
  /** When true, the token endpoint never answers until the request is aborted (a stalled Google). */
  stallTokenEndpoint = false;
  /** When it returns a body, a files.list with that query answers it instead (an odd page from Google). */
  listOverride: (query: string) => Record<string, unknown> | null = () => null;
  /** The Location the next session start answers. */
  sessionLocation: (id: string) => string = (id) =>
    `https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=${SESSION_SECRET_MARKER}-${id}`;
  private counter = 0;

  nextId(prefix: string): string {
    this.counter += 1;
    return `${prefix}${String(this.counter).padStart(10, "0")}`;
  }

  add(file: Partial<FakeFile> & { name: string; parents: string[] }): FakeFile {
    const full: FakeFile = {
      id: file.id ?? this.nextId("file"),
      name: file.name,
      mimeType: file.mimeType ?? "application/octet-stream",
      size: file.size === undefined ? "100" : file.size,
      md5Checksum: file.md5Checksum === undefined ? "0123456789abcdef0123456789abcdef" : file.md5Checksum,
      createdTime: file.createdTime ?? new Date(NOW - 30 * DAY_MS).toISOString(),
      appProperties: file.appProperties ?? {},
      parents: file.parents,
      driveId: file.driveId ?? SHARED_DRIVE,
      trashed: file.trashed ?? false,
      content: file.content ?? "",
    };
    this.files.set(full.id, full);
    return full;
  }

  folder(name: string, parent: string, appProperties: Record<string, string>): FakeFile {
    return this.add({ name, parents: [parent], mimeType: FOLDER_MIME, size: null, md5Checksum: null, appProperties });
  }

  /** The marked layout `<top>/<cell>/<site>/2026/12/<day>/` for `siteId` under `cellId`. Returns the five folders. */
  layout(top: string, cellId: string, siteId: string, day = "01"): { cell: FakeFile; site: FakeFile; year: FakeFile; month: FakeFile; day: FakeFile } {
    const cell = this.folder("cell-example", top, { dyMediaBackup: "folder", dyFolderLevel: "cell", dyCellId: cellId });
    const site = this.folder("site-example", cell.id, { dyMediaBackup: "folder", dyFolderLevel: "site", dySiteId: siteId });
    const year = this.folder("2026", site.id, { dyMediaBackup: "folder", dyFolderLevel: "year" });
    const month = this.folder("12", year.id, { dyMediaBackup: "folder", dyFolderLevel: "month" });
    const dayFolder = this.folder(day, month.id, { dyMediaBackup: "folder", dyFolderLevel: "day" });
    return { cell, site, year, month, day: dayFolder };
  }

  view(file: FakeFile): Record<string, unknown> {
    const view: Record<string, unknown> = {
      id: file.id,
      name: file.name,
      mimeType: file.mimeType,
      createdTime: file.createdTime,
      appProperties: file.appProperties,
      parents: file.parents,
      driveId: file.driveId,
      trashed: file.trashed,
    };
    if (file.size !== null) {
      view.size = file.size;
    }
    if (file.md5Checksum !== null) {
      view.md5Checksum = file.md5Checksum;
    }
    return view;
  }

  install(): void {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => this.handle(input, init));
  }

  private error(status: number, reason: string): Response {
    return new Response(JSON.stringify({ error: { code: status, errors: [{ reason, message: `google-body-${reason}-must-not-be-echoed` }] } }), {
      status,
      headers: { "content-type": "application/json" },
    });
  }

  private json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }

  private matchesQuery(file: FakeFile, query: string): boolean {
    for (const clause of query.split(" and ")) {
      let match = /^'([^']*)' in parents$/.exec(clause);
      if (match !== null) {
        if (!file.parents.includes(match[1] as string)) {
          return false;
        }
        continue;
      }
      match = /^name = '([^']*)'$/.exec(clause);
      if (match !== null) {
        if (file.name !== match[1]) {
          return false;
        }
        continue;
      }
      match = /^name contains '([^']*)'$/.exec(clause);
      if (match !== null) {
        if (!file.name.startsWith(match[1] as string)) {
          return false;
        }
        continue;
      }
      match = /^mimeType = '([^']*)'$/.exec(clause);
      if (match !== null) {
        if (file.mimeType !== match[1]) {
          return false;
        }
        continue;
      }
      if (clause === "trashed = false") {
        if (file.trashed) {
          return false;
        }
        continue;
      }
      throw new Error(`the fake does not understand the clause ${clause}`);
    }
    return true;
  }

  private async handle(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === "string" ? init.body : null;

    if (url === TOKEN_URI) {
      if (this.stallTokenEndpoint) {
        return await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
        });
      }
      const form = new URLSearchParams(body ?? "");
      const claims = jwtClaims(form.get("assertion") ?? "");
      const identity = String(claims.iss);
      const scope = String(claims.scope);
      this.tokenCalls.push({ iss: identity, scope });
      const token = `ya29.secret-token-${this.tokenCalls.length}-${identity.split("@")[0]}`;
      this.tokens.set(token, { identity, scope });
      return this.json({ access_token: token, expires_in: 3599 });
    }

    const authorization = headers.get("authorization") ?? "";
    const grant = this.tokens.get(authorization.replace(/^Bearer /, ""));
    if (grant === undefined) {
      return this.error(401, "authError");
    }
    this.calls.push({ method, url, identity: grant.identity, scope: grant.scope, headers, body });
    const readOnly = grant.scope === GOOGLE_SCOPE_DRIVE_READONLY;
    const isDeleter = grant.identity === DELETER_EMAIL;
    const parsed = new URL(url);

    if (parsed.pathname.startsWith("/upload/drive/v3/files")) {
      if (readOnly) {
        return this.error(403, "insufficientPermissions");
      }
      if (method !== "POST" || parsed.searchParams.get("uploadType") !== "resumable" || parsed.pathname !== "/upload/drive/v3/files") {
        return this.error(400, "badRequest");
      }
      const metadata = JSON.parse(body ?? "{}") as { name: string; parents: string[]; appProperties: Record<string, string> };
      const id = this.nextId("session");
      return new Response(null, { status: 200, headers: { location: this.sessionLocation(id) } });
    }

    const driveMatch = /^\/drive\/v3\/drives\/([^/]+)$/.exec(parsed.pathname);
    if (driveMatch !== null) {
      if (isDeleter && !this.deleterSeesDrive) {
        return this.error(404, "notFound");
      }
      return this.json({
        id: decodeURIComponent(driveMatch[1] as string),
        capabilities: { canAddChildren: true, canDeleteChildren: isDeleter ? this.deleterCanDelete : false, canTrashChildren: isDeleter },
      });
    }

    if (parsed.pathname === "/drive/v3/files" && method === "GET") {
      const query = parsed.searchParams.get("q") ?? "";
      const overridden = this.listOverride(query);
      if (overridden !== null) {
        return this.json(overridden);
      }
      const pageSize = Number(parsed.searchParams.get("pageSize") ?? "100");
      const found = [...this.files.values()].filter((file) => file.driveId === parsed.searchParams.get("driveId") && this.matchesQuery(file, query));
      const page = found.slice(0, pageSize).map((file) => this.view(file));
      const answer: Record<string, unknown> = { files: page };
      if (found.length > pageSize) {
        answer.nextPageToken = "more";
      }
      return this.json(answer);
    }

    if (parsed.pathname === "/drive/v3/files" && method === "POST") {
      if (readOnly) {
        return this.error(403, "insufficientPermissions");
      }
      if (this.pairFolderCreates) {
        if (this.waitingCreate === null) {
          await new Promise<void>((resolve) => {
            this.waitingCreate = resolve;
          });
        } else {
          const partner = this.waitingCreate;
          this.waitingCreate = null;
          partner();
        }
      }
      const metadata = JSON.parse(body ?? "{}") as { name: string; mimeType: string; parents: string[]; appProperties: Record<string, string> };
      const created = this.add({
        name: metadata.name,
        mimeType: metadata.mimeType,
        parents: metadata.parents,
        appProperties: metadata.appProperties,
        size: null,
        md5Checksum: null,
        createdTime: new Date(NOW).toISOString(),
      });
      return this.json(this.view(created));
    }

    const fileMatch = /^\/drive\/v3\/files\/([^/]+)$/.exec(parsed.pathname);
    if (fileMatch === null) {
      return this.error(404, "notFound");
    }
    const id = decodeURIComponent(fileMatch[1] as string);
    const file = this.files.get(id);
    if (method === "GET") {
      const override = this.getOverride.get(id);
      if (isDeleter && override !== undefined) {
        return this.error(override, override === 403 ? "insufficientFilePermissions" : "notFound");
      }
      if (file === undefined) {
        return this.error(404, "notFound");
      }
      if (parsed.searchParams.get("alt") === "media") {
        const range = headers.get("range");
        return new Response(file.content, { status: range === null ? 200 : 206 });
      }
      return this.json(this.view(file));
    }
    if (method === "PATCH") {
      if (readOnly) {
        return this.error(403, "insufficientPermissions");
      }
      return this.error(403, "insufficientFilePermissions");
    }
    if (method === "DELETE") {
      if (readOnly) {
        return this.error(403, "insufficientPermissions");
      }
      if (!isDeleter) {
        // A Contributor's permanent delete: Drive answered 404 notFound in the live proof (c1).
        return this.error(404, "notFound");
      }
      if (this.beforeDelete !== null) {
        await this.beforeDelete(id);
      }
      const override = this.deleteOverride.get(id);
      if (override === "404-file-stays") {
        return this.error(404, "notFound");
      }
      if (override === "404-file-gone") {
        this.files.delete(id);
        return this.error(404, "notFound");
      }
      if (override === "500") {
        return this.error(500, "backendError");
      }
      if (file === undefined) {
        return this.error(404, "notFound");
      }
      if (!this.deleterCanDelete) {
        return this.error(403, "insufficientFilePermissions");
      }
      this.files.delete(id);
      return new Response(null, { status: 204 });
    }
    return this.error(405, "methodNotAllowed");
  }

  deletes(): string[] {
    return this.calls.filter((call) => call.method === "DELETE").map((call) => decodeURIComponent(new URL(call.url).pathname.split("/").pop() as string));
  }
}

// ── the fake per-site store (the same semantics as NonceStore's mediaBackup* methods) ──────────────────────────────

class FakeSiteStore {
  requests = new Map<
    string,
    {
      fencedAt: number | null;
      manifestSessionUntil: number | null;
      cleanupHoldUntil: number | null;
      cleanupHolder: string | null;
      dayFolderId: string | null;
      fileStem: string | null;
    }
  >();
  folders = new Map<string, { sessionUntil: number | null; deleteHoldUntil: number | null }>();
  calls = 0;
  /** When set, every call waits for this promise first (a stalled Durable Object). */
  stall: Promise<void> | null = null;

  private request(id: string) {
    let row = this.requests.get(id);
    if (row === undefined) {
      row = { fencedAt: null, manifestSessionUntil: null, cleanupHoldUntil: null, cleanupHolder: null, dayFolderId: null, fileStem: null };
      this.requests.set(id, row);
    }
    return row;
  }

  private folder(id: string) {
    let row = this.folders.get(id);
    if (row === undefined) {
      row = { sessionUntil: null, deleteHoldUntil: null };
      this.folders.set(id, row);
    }
    return row;
  }

  async mediaBackupRecordSession(requestId: string, isManifest: boolean, folderIds: string[], fileStem: string, sessionUntilMs: number) {
    this.calls += 1;
    if (this.stall !== null) {
      await this.stall;
    }
    const now = Date.now();
    const existing = this.requests.get(requestId);
    if (existing !== undefined && existing.fencedAt !== null) {
      return { outcome: "request-fenced" };
    }
    if (isManifest && existing !== undefined && existing.cleanupHoldUntil !== null && existing.cleanupHoldUntil > now) {
      return { outcome: "request-cleanup-busy" };
    }
    const dayFolderId = folderIds[0] ?? null;
    if (existing !== undefined && existing.dayFolderId !== null && existing.dayFolderId !== dayFolderId) {
      return { outcome: "pinned-elsewhere", dayFolderId: existing.dayFolderId };
    }
    if (existing !== undefined && existing.fileStem !== null && existing.fileStem !== fileStem) {
      return { outcome: "stem-mismatch" };
    }
    for (const folderId of folderIds) {
      const row = this.folders.get(folderId);
      if (row !== undefined && row.deleteHoldUntil !== null && row.deleteHoldUntil > now) {
        return { outcome: "folder-busy" };
      }
    }
    const row = this.request(requestId);
    if (isManifest) {
      row.manifestSessionUntil = Math.max(row.manifestSessionUntil ?? 0, sessionUntilMs);
    }
    row.dayFolderId = row.dayFolderId ?? dayFolderId;
    row.fileStem = row.fileStem ?? fileStem;
    for (const folderId of folderIds) {
      const folderRow = this.folder(folderId);
      folderRow.sessionUntil = Math.max(folderRow.sessionUntil ?? 0, sessionUntilMs);
    }
    return { outcome: "recorded" };
  }

  async mediaBackupBeginRequestCleanup(requestId: string, reason: string, holder: string, holdMs: number) {
    this.calls += 1;
    if (this.stall !== null) {
      await this.stall;
    }
    const now = Date.now();
    const row = this.request(requestId);
    if (reason === "failed-request" && row.fencedAt === null) {
      row.fencedAt = now;
    }
    if (row.manifestSessionUntil !== null && row.manifestSessionUntil > now) {
      return { outcome: "manifest-session-live", manifestSessionUntilMs: row.manifestSessionUntil };
    }
    if (row.cleanupHoldUntil !== null && row.cleanupHoldUntil > now && row.cleanupHolder !== holder) {
      return { outcome: "cleanup-busy", cleanupHoldUntilMs: row.cleanupHoldUntil };
    }
    row.cleanupHoldUntil = now + holdMs;
    row.cleanupHolder = holder;
    return { outcome: "proceed", pinnedDayFolderId: row.dayFolderId, pinnedStem: row.fileStem };
  }

  async mediaBackupEndRequestCleanup(requestId: string, holder: string) {
    this.calls += 1;
    const row = this.requests.get(requestId);
    if (row !== undefined && row.cleanupHolder === holder) {
      row.cleanupHoldUntil = null;
      row.cleanupHolder = null;
    }
  }

  async mediaBackupHoldFolderDelete(folderId: string, holdMs: number) {
    this.calls += 1;
    if (this.stall !== null) {
      await this.stall;
    }
    const now = Date.now();
    const row = this.folder(folderId);
    if (row.sessionUntil !== null && row.sessionUntil > now) {
      return { outcome: "session-live", sessionUntilMs: row.sessionUntil };
    }
    row.deleteHoldUntil = now + holdMs;
    return { outcome: "held" };
  }
}

let siteStores: Map<string, FakeSiteStore>;

function storeFor(siteId: string): FakeSiteStore {
  let store = siteStores.get(`media-backup-site:${siteId}`);
  if (store === undefined) {
    store = new FakeSiteStore();
    siteStores.set(`media-backup-site:${siteId}`, store);
  }
  return store;
}

function env(overrides: Partial<Env> = {}): Env {
  const namespace = {
    idFromName: (name: string) => name,
    get: (name: string) => storeFor(name.replace(/^media-backup-site:/, "")),
  };
  return {
    MEDIA_BACKUP_DRIVE_WRITER_KEY: writerKey,
    MEDIA_BACKUP_DRIVE_DELETER_KEY: deleterKey,
    GCP_SERVICE_ACCOUNT_KEY: legacyKey,
    NONCE_STORE: namespace,
    ...overrides,
  } as unknown as Env;
}

// ── fixtures ───────────────────────────────────────────────────────────────────────────────────────────────────────

const START = "2026-12-01T10:00:00.000Z";
const STEM = (requestId: string, start = START) => `media-site-example-${start.replace(/[-:]/g, "").replace(/\.[0-9]+Z$/, "Z")}-${requestId}`;

function partMarks(requestId: string, index: number, siteId = SITE_ID): Record<string, string> {
  return { dyMediaBackup: "part", dyRequestId: requestId, dySiteId: siteId, dyPartIndex: String(index) };
}

function manifestMarks(requestId: string, extra: Record<string, string> = {}, siteId = SITE_ID): Record<string, string> {
  return { dyMediaBackup: "manifest", dyRequestId: requestId, dySiteId: siteId, ...extra };
}

interface GenerationFixture {
  drive: FakeDrive;
  dayFolder: string;
  manifest: FakeFile;
  parts: FakeFile[];
  witness: FakeFile;
}

/** A target generation (2 parts, manifest) completed 30 days ago, and a full witness completed 10 days ago. */
function generationFixture(options: { flat?: boolean; witnessMarks?: Record<string, string>; witnessCreatedDaysAgo?: number; targetMarks?: Record<string, string> } = {}): GenerationFixture {
  const drive = new FakeDrive();
  let dayFolder = SHARED_DRIVE;
  let witnessFolder = SHARED_DRIVE;
  if (options.flat !== true) {
    dayFolder = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    witnessFolder = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID, "20").day.id;
  }
  const parts = [1, 2].map((index) =>
    drive.add({ name: `${STEM("reqtarget")}-part-0000${index}.zip`, parents: [dayFolder], appProperties: partMarks("reqtarget", index) }),
  );
  const manifest = drive.add({
    name: `${STEM("reqtarget")}-manifest.jsonl`,
    parents: [dayFolder],
    appProperties: options.targetMarks ?? manifestMarks("reqtarget", { dyKind: "full", dyRetentionDays: "3" }),
    createdTime: new Date(NOW - 30 * DAY_MS).toISOString(),
  });
  const witness = drive.add({
    name: `${STEM("reqwitness", "2026-12-20T10:00:00.000Z")}-manifest.jsonl`,
    parents: [witnessFolder],
    appProperties: options.witnessMarks ?? manifestMarks("reqwitness", { dyKind: "full", dyRetentionDays: "3" }),
    createdTime: new Date(NOW - (options.witnessCreatedDaysAgo ?? 10) * DAY_MS).toISOString(),
  });
  return { drive, dayFolder, manifest, parts, witness };
}

function generationParams(fixture: GenerationFixture, overrides: Record<string, unknown> = {}): MediaBackupDeleteParams {
  const verdict = validateMediaBackupDeleteParams({
    mode: "generation",
    sharedDriveId: SHARED_DRIVE,
    folderId: null,
    cellId: CELL_ID,
    siteId: SITE_ID,
    manifestFileId: fixture.manifest.id,
    witnessManifestFileId: fixture.witness.id,
    fileIds: fixture.parts.map((part) => part.id),
    deleteManifest: true,
    ...overrides,
  });
  if (!verdict.ok) {
    throw new Error(verdict.reason);
  }
  return verdict.params;
}

function uploadParams(overrides: Record<string, unknown> = {}): MediaBackupUploadSessionParams {
  const verdict = validateMediaBackupUploadSessionParams({
    sharedDriveId: SHARED_DRIVE,
    folderId: null,
    cellId: CELL_ID,
    siteId: SITE_ID,
    cellSlug: "cell-example",
    slug: "site-example",
    requestId: "reqnew",
    captureStartedAt: START,
    retentionDays: 7,
    kind: "part",
    partIndex: 3,
    sizeBytes: 1048576,
    ...overrides,
  });
  if (!verdict.ok) {
    throw new Error(verdict.reason);
  }
  return verdict.params;
}

let consoleSpies: Array<ReturnType<typeof vi.spyOn>> = [];

beforeEach(async () => {
  if (writerKey === "") {
    writerKey = await makeKey(WRITER_EMAIL);
    deleterKey = await makeKey(DELETER_EMAIL);
    legacyKey = await makeKey(LEGACY_EMAIL);
  }
  siteStores = new Map();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
  consoleSpies = [vi.spyOn(console, "log"), vi.spyOn(console, "info"), vi.spyOn(console, "warn"), vi.spyOn(console, "error"), vi.spyOn(console, "debug")];
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Nothing the ops wrote to the console, and nothing in `value`, carries a token, a key, a session URL or Google's body. */
function expectNoSecrets(drive: FakeDrive, value: unknown, options: { allowUploadUrl?: boolean } = {}): void {
  const texts = [JSON.stringify(value)];
  for (const spy of consoleSpies) {
    for (const call of spy.mock.calls) {
      texts.push(JSON.stringify(call));
    }
  }
  for (const text of texts) {
    for (const token of drive.tokens.keys()) {
      expect(text).not.toContain(token);
    }
    expect(text).not.toContain("PRIVATE KEY");
    expect(text).not.toContain("must-not-be-echoed");
  }
  if (options.allowUploadUrl !== true) {
    for (const text of texts) {
      expect(text).not.toContain(SESSION_SECRET_MARKER);
    }
  }
  for (let index = 1; index < texts.length; index += 1) {
    expect(texts[index]).not.toContain(SESSION_SECRET_MARKER);
  }
}

// ── registry and twin ──────────────────────────────────────────────────────────────────────────────────────────────

describe("agency-orchestrator#274 registry, route and twin", () => {
  it("the three ops are allowlisted and registered, and the legacy op stays for the staged rollout", () => {
    for (const op of ["media-backup-drive-read-token", "media-backup-upload-session", "media-backup-delete", "media-backup-drive-token"] as const) {
      expect(DISPATCH_OPS).toContain(op);
      expect(typeof DISPATCH_OP_REGISTRY[op].validateParams).toBe("function");
    }
  });

  it("pins the sha256 of the params twin", async () => {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(mediaBackupParamsSource)));
    let hex = "";
    for (const byte of digest) {
      hex += byte.toString(16).padStart(2, "0");
    }
    expect(hex).toBe(MEDIA_BACKUP_PARAMS_SHA256);
  });

  it("POST /media/backup-actuate runs the three new ops (signed, single-use)", async () => {
    const signingKeys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const spki = new Uint8Array((await crypto.subtle.exportKey("spki", signingKeys.publicKey)) as ArrayBuffer);
    const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
    // One spent set per instance, as the real Durable Object has: a cross-route replay is caught only when both
    // routes pick the same instance.
    const spentByInstance = new Map<string, Set<string>>();
    const nonceInstances: string[] = [];
    const nonceNamespace = {
      idFromName: (name: string) => name,
      get: (name: string) => {
        if (name.startsWith("dirb-nonce")) {
          return {
            consume: async (nonce: string) => {
              nonceInstances.push(name);
              let spent = spentByInstance.get(name);
              if (spent === undefined) {
                spent = new Set();
                spentByInstance.set(name, spent);
              }
              if (spent.has(nonce)) {
                return "replay";
              }
              spent.add(nonce);
              return "fresh";
            },
          };
        }
        return storeFor(name.replace(/^media-backup-site:/, ""));
      },
    };
    const drive = new FakeDrive();
    drive.install();
    const workerEnv = env({ DY_SIGNING_PUBLIC_KEY: publicKeyPem, NONCE_STORE: nonceNamespace as unknown as Env["NONCE_STORE"] });
    let nonceCounter = 0;
    let lastEnvelope = "";
    const send = async (op: string, params: unknown) => {
      nonceCounter += 1;
      const job = { op, params: JSON.stringify(params), accountId: "acct-example", timestamp: new Date(NOW).toISOString(), nonce: String(nonceCounter).padStart(32, "0") };
      const signature = bytesToBase64(
        new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signingKeys.privateKey, new TextEncoder().encode(canonicalizeDispatchJob(job as never)))),
      );
      lastEnvelope = JSON.stringify({ job, signature });
      return worker.fetch(
        new Request("https://worker.example/media/backup-actuate", { method: "POST", headers: { "content-type": "application/json" }, body: lastEnvelope }),
        workerEnv,
      );
    };
    const readToken = await send("media-backup-drive-read-token", {});
    expect(readToken.status).toBe(200);
    expect(await readToken.json()).toMatchObject({ ok: true, scope: GOOGLE_SCOPE_DRIVE_READONLY });
    const session = await send("media-backup-upload-session", {
      sharedDriveId: SHARED_DRIVE,
      folderId: null,
      cellId: CELL_ID,
      siteId: SITE_ID,
      cellSlug: "cell-example",
      slug: "site-example",
      requestId: "reqroute",
      captureStartedAt: START,
      retentionDays: 7,
      kind: "manifest",
      generationKind: "full",
      sizeBytes: 10,
    });
    expect(session.status).toBe(200);
    expect(await session.json()).toMatchObject({ ok: true, op: "media-backup-upload-session" });
    const deleted = await send("media-backup-delete", { mode: "folder", sharedDriveId: SHARED_DRIVE, folderId: null, cellId: CELL_ID, siteId: SITE_ID, folderIds: ["missingFolder0001"] });
    expect(deleted.status).toBe(200);
    expect(await deleted.json()).toMatchObject({ ok: true, mode: "folder", results: [{ id: "missingFolder0001", outcome: "gone" }] });
    // The same signed job on /actuate is a replay: both routes spend it in the same shard.
    const replay = await worker.fetch(
      new Request("https://worker.example/actuate", { method: "POST", headers: { "content-type": "application/json" }, body: lastEnvelope }),
      workerEnv,
    );
    expect(replay.status).toBe(401);
    expect(await replay.json()).toMatchObject({ reason: "replay" });
    // No new media backup op spends its nonce in the agency-wide singleton.
    expect(nonceInstances.length).toBe(4);
    expect(nonceInstances.includes("dirb-nonce")).toBe(false);
  });

  it("shards the nonces of the per-file media backup ops; every other op keeps the singleton", () => {
    const shards = new Set<string>();
    for (let index = 0; index < 2000; index += 1) {
      const nonce = `nonce-${index}-0123456789abcdef`;
      const instance = dispatchNonceInstanceName("media-backup-upload-session", nonce);
      expect(instance).toMatch(/^dirb-nonce:[0-9a-f]{2}$/);
      // The same job always picks the same instance.
      expect(dispatchNonceInstanceName("media-backup-upload-session", nonce)).toBe(instance);
      shards.add(instance);
    }
    // 2000 nonces over 256 shards: every shard gets some, none is a hot spot of the whole agency.
    expect(shards.size).toBeGreaterThan(200);
    expect(dispatchNonceInstanceName("media-backup-drive-token", "nonce-1-0123456789abcdef")).toBe("dirb-nonce");
    expect(dispatchNonceInstanceName("dns-record-upsert", "nonce-1-0123456789abcdef")).toBe("dirb-nonce");
  });
});

// ── media-backup-drive-read-token ──────────────────────────────────────────────────────────────────────────────────

describe("media-backup-drive-read-token", () => {
  it("takes no params", () => {
    expect(validateMediaBackupDriveReadTokenParams({})).toEqual({ ok: true, params: {} });
    expect(validateMediaBackupDriveReadTokenParams({ scope: "https://www.googleapis.com/auth/drive" }).ok).toBe(false);
  });

  it("mints the fixed drive.readonly scope from the writer key, and Drive refuses DELETE, PATCH and uploads with it", async () => {
    const fixture = generationFixture();
    const drive = fixture.drive;
    drive.install();
    const smuggled = { scope: "https://www.googleapis.com/auth/drive" } as unknown as Record<string, never>;
    const result = await actuateMediaBackupDriveReadToken(smuggled, env());
    expect(result).toMatchObject({ ok: true, scope: GOOGLE_SCOPE_DRIVE_READONLY, serviceAccount: WRITER_EMAIL, tokenType: "Bearer" });
    expect(drive.tokenCalls).toEqual([{ iss: WRITER_EMAIL, scope: GOOGLE_SCOPE_DRIVE_READONLY }]);
    if (!result.ok) {
      throw new Error("no token");
    }
    const auth = { authorization: `Bearer ${result.accessToken}` };
    const partId = fixture.parts[0]?.id as string;
    const get = await fetch(`https://www.googleapis.com/drive/v3/files/${partId}?supportsAllDrives=true`, { headers: auth });
    expect(get.status).toBe(200);
    const deleteAnswer = await fetch(`https://www.googleapis.com/drive/v3/files/${partId}?supportsAllDrives=true`, { method: "DELETE", headers: auth });
    expect(deleteAnswer.status).toBe(403);
    const patch = await fetch(`https://www.googleapis.com/drive/v3/files/${partId}?supportsAllDrives=true`, { method: "PATCH", headers: auth, body: '{"trashed":true}' });
    expect(patch.status).toBe(403);
    const upload = await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true", { method: "POST", headers: auth, body: "{}" });
    expect(upload.status).toBe(403);
    expect(drive.files.has(partId)).toBe(true);
    expectNoSecrets(drive, { logs: true });
  });

  it("refuses a writer and deleter that are one service account, and an unset writer key", async () => {
    const drive = new FakeDrive();
    drive.install();
    const same = await actuateMediaBackupDriveReadToken({}, env({ MEDIA_BACKUP_DRIVE_DELETER_KEY: writerKey }));
    expect(same).toMatchObject({ ok: false, detail: expect.stringContaining("two different service accounts") });
    const unset = await actuateMediaBackupDriveReadToken({}, env({ MEDIA_BACKUP_DRIVE_WRITER_KEY: undefined }));
    expect(unset).toMatchObject({ ok: false, detail: "MEDIA_BACKUP_DRIVE_WRITER_KEY is not configured on this Worker." });
    expect(drive.tokenCalls).toEqual([]);
  });

  it("a refused mint is a fixed text, never Google's body or the key", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response('{"error":"invalid_grant","error_description":"google-body-must-not-be-echoed"}', { status: 400 }));
    const result = await actuateMediaBackupDriveReadToken({}, env());
    expect(result.ok).toBe(false);
    expect(JSON.stringify(result)).not.toContain("must-not-be-echoed");
    expect(JSON.stringify(result)).not.toContain("PRIVATE KEY");
  });
});

// ── media-backup-upload-session ────────────────────────────────────────────────────────────────────────────────────

describe("media-backup-upload-session", () => {
  it("refuses arbitrary appProperties, createdTime, a file id, an endpoint, a name and a parent", () => {
    for (const field of ["appProperties", "createdTime", "fileId", "uploadUrl", "endpoint", "name", "parentId", "parents", "modifiedTime"]) {
      const verdict = validateMediaBackupUploadSessionParams({ ...uploadParams(), [field]: "x" });
      expect(verdict).toEqual({ ok: false, reason: `media-backup-upload-session does not take "${field}"` });
    }
    expect(validateMediaBackupUploadSessionParams({ ...uploadParams(), slug: "../other" }).ok).toBe(false);
    expect(validateMediaBackupUploadSessionParams({ ...uploadParams(), captureStartedAt: "2026-02-30T10:00:00.000Z" }).ok).toBe(false);
    expect(validateMediaBackupUploadSessionParams({ ...uploadParams(), kind: "manifest", partIndex: 1, generationKind: "full" }).ok).toBe(false);
    expect(validateMediaBackupUploadSessionParams({ ...uploadParams(), kind: "folder" }).ok).toBe(false);
    expect(validateMediaBackupUploadSessionParams({ ...uploadParams(), retentionDays: 0 }).ok).toBe(false);
  });

  it("creates the marked layout, starts ONE new-file session with the writer and answers only the session URL", async () => {
    const drive = new FakeDrive();
    drive.install();
    const result = await actuateMediaBackupUploadSession(uploadParams(), env());
    expect(result).toMatchObject({
      ok: true,
      name: `${STEM("reqnew")}-part-00003.zip`,
      appProperties: { dyMediaBackup: "part", dyRequestId: "reqnew", dySiteId: SITE_ID, dyRetentionDays: "7", dyPartIndex: "3" },
      sizeBytes: 1048576,
    });
    if (!result.ok) {
      throw new Error(result.detail);
    }
    expect(result.uploadUrl).toContain(SESSION_SECRET_MARKER);
    expect(Object.keys(result).sort()).toEqual(["appProperties", "expiresAt", "name", "ok", "op", "parentId", "sizeBytes", "subrequestsUsed", "uploadUrl"]);
    // Only the writer, with the drive scope, and never a token in the answer.
    expect(drive.tokenCalls).toEqual([{ iss: WRITER_EMAIL, scope: "https://www.googleapis.com/auth/drive" }]);
    const sessionStarts = drive.calls.filter((call) => call.url.includes("/upload/"));
    expect(sessionStarts.length).toBe(1);
    const start = sessionStarts[0] as Call;
    expect(start.method).toBe("POST");
    expect(new URL(start.url).pathname).toBe("/upload/drive/v3/files");
    expect(new URL(start.url).searchParams.get("uploadType")).toBe("resumable");
    expect(start.headers.get("x-upload-content-length")).toBe("1048576");
    const metadata = JSON.parse(start.body ?? "{}") as Record<string, unknown>;
    expect(Object.keys(metadata).sort()).toEqual(["appProperties", "name", "parents"]);
    expect(metadata.parents).toEqual([result.parentId]);
    // The five marked folders exist, the cell folder names the signed cell, the day folder is the parent.
    const folders = [...drive.files.values()].filter((file) => file.mimeType === FOLDER_MIME);
    expect(folders.map((folder) => folder.appProperties.dyFolderLevel)).toEqual(["cell", "site", "year", "month", "day"]);
    expect(folders[0]?.appProperties.dyCellId).toBe(CELL_ID);
    expect(folders[1]?.appProperties.dySiteId).toBe(SITE_ID);
    expect(folders.map((folder) => folder.name)).toEqual(["cell-example", "site-example", "2026", "12", "01"]);
    expect(folders[4]?.id).toBe(result.parentId);
    expect(drive.calls.some((call) => call.method === "DELETE" || call.method === "PATCH")).toBe(false);
    expectNoSecrets(drive, result, { allowUploadUrl: true });

    // A second session reuses the folders.
    const second = await actuateMediaBackupUploadSession(uploadParams({ partIndex: 4 }), env());
    expect(second).toMatchObject({ ok: true, parentId: result.parentId });
    expect([...drive.files.values()].filter((file) => file.mimeType === FOLDER_MIME).length).toBe(5);
  });

  it("a manifest carries dyKind (the generation kind) next to dyMediaBackup (the file kind); a full-archive copy its date in the name", async () => {
    const drive = new FakeDrive();
    drive.install();
    const manifest = await actuateMediaBackupUploadSession(uploadParams({ kind: "manifest", partIndex: null, generationKind: "incremental" }), env());
    expect(manifest).toMatchObject({
      ok: true,
      name: `${STEM("reqnew")}-manifest.jsonl`,
      appProperties: { dyMediaBackup: "manifest", dyKind: "incremental", dyRetentionDays: "7" },
    });
    const archive = await actuateMediaBackupUploadSession(uploadParams({ kind: "full-archive", partIndex: null, archiveDate: "2026-11-30" }), env());
    expect(archive).toMatchObject({ ok: true, name: `${STEM("reqnew")}-full-2026-11-30.tar.gz`, appProperties: { dyMediaBackup: "full-archive" } });
    if (archive.ok) {
      expect(archive.appProperties.dyKind).toBeUndefined();
    }
  });

  it("refuses a session URL that is not on Google's upload host", async () => {
    const drive = new FakeDrive();
    drive.sessionLocation = () => "https://attacker.example/upload/drive/v3/files?upload_id=x";
    drive.install();
    const result = await actuateMediaBackupUploadSession(uploadParams(), env());
    expect(result).toMatchObject({ ok: false, code: "session" });
    expect(JSON.stringify(result)).not.toContain("attacker.example");
  });

  it("refuses a configured folder outside the signed Shared Drive", async () => {
    const drive = new FakeDrive();
    drive.add({ id: TOP_FOLDER, name: "top", parents: ["0AotherSharedDrive01"], mimeType: FOLDER_MIME, driveId: "0AotherSharedDrive01" });
    drive.install();
    const result = await actuateMediaBackupUploadSession(uploadParams({ folderId: TOP_FOLDER }), env());
    expect(result).toMatchObject({ ok: false, code: "destination" });
    expect(drive.calls.some((call) => call.url.includes("/upload/"))).toBe(false);
  });

  it("overlapping first sessions that each create a day folder still put every file of the request in one folder", async () => {
    const drive = new FakeDrive();
    drive.install();
    // Both sessions run at once: each lists the missing folders, then each creates its own copy.
    drive.pairFolderCreates = true;
    const [partOne, partTwo] = await Promise.all([
      actuateMediaBackupUploadSession(uploadParams({ requestId: "reqrace", partIndex: 1 }), env()),
      actuateMediaBackupUploadSession(uploadParams({ requestId: "reqrace", partIndex: 2 }), env()),
    ]);
    drive.pairFolderCreates = false;
    if (!partOne.ok || !partTwo.ok) {
      throw new Error("a session was refused");
    }
    const dayFolders = [...drive.files.values()].filter((file) => file.appProperties.dyFolderLevel === "day");
    expect(dayFolders.length).toBe(2);
    expect(partTwo.parentId).toBe(partOne.parentId);
    // The manifest session resolves the layout again (it picks the lowest ids) and still joins the pinned folder.
    const manifest = await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqrace", kind: "manifest", partIndex: null, generationKind: "full" }), env());
    if (!manifest.ok) {
      throw new Error(manifest.detail);
    }
    expect(manifest.parentId).toBe(partOne.parentId);
    // The three uploads complete. After the manifest session's record lapses, a cleanup of the parts keeps both.
    const parts = [partOne, partTwo].map((part) => drive.add({ name: part.name, parents: [part.parentId], appProperties: part.appProperties }));
    drive.add({ name: manifest.name, parents: [manifest.parentId], appProperties: manifest.appProperties });
    vi.setSystemTime(NOW + 9 * DAY_MS);
    const cleanup = await actuateMediaBackupDelete(requestParams(parts.map((part) => part.id), "failed-request", "reqrace"), env());
    expect(cleanup).toMatchObject({ complete: false, results: [{ code: "manifest-exists" }, { code: "manifest-exists" }] });
    expect(drive.deletes()).toEqual([]);
  });

  it("refuses a session whose name stem differs from the request's first session", async () => {
    const drive = new FakeDrive();
    drive.install();
    expect(await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqstem" }), env())).toMatchObject({ ok: true });
    const other = await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqstem", partIndex: 4, captureStartedAt: "2026-12-01T11:00:00.000Z" }), env());
    expect(other).toMatchObject({ ok: false, code: "request-pinned" });
  });

  it("refuses a session for a fenced request, before Google issues one", async () => {
    const drive = new FakeDrive();
    drive.install();
    await storeFor(SITE_ID).mediaBackupBeginRequestCleanup("reqnew", "failed-request", "holder-test", 1000);
    const result = await actuateMediaBackupUploadSession(uploadParams(), env());
    expect(result).toMatchObject({ ok: false, code: "request-fenced" });
    expect(drive.calls.some((call) => call.url.includes("/upload/"))).toBe(false);
  });
});

// ── media-backup-delete: generation mode ───────────────────────────────────────────────────────────────────────────

describe("media-backup-delete generation mode", () => {
  it("refuses caller-supplied age, retention, completion time or status", () => {
    const fixture = generationFixture();
    for (const field of ["retentionDays", "createdTime", "completedAt", "ageDays", "status", "retentionFloorDays"]) {
      const verdict = validateMediaBackupDeleteParams({ ...generationParams(fixture), [field]: 1 });
      expect(verdict.ok).toBe(false);
    }
    expect(validateMediaBackupDeleteParams({ ...generationParams(fixture), witnessManifestFileId: fixture.manifest.id }).ok).toBe(false);
  });

  it("deletes the parts, then the manifest, with the deleter, after every guard (nested layout)", async () => {
    const fixture = generationFixture();
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({
      ok: true,
      mode: "generation",
      complete: true,
      results: fixture.parts.map((part) => ({ id: part.id, outcome: "deleted" })),
      manifest: { id: fixture.manifest.id, outcome: "deleted" },
      retention: { requiredDays: 3 },
    });
    expect(fixture.drive.deletes()).toEqual([...fixture.parts.map((part) => part.id), fixture.manifest.id]);
    expect(fixture.drive.files.has(fixture.witness.id)).toBe(true);
    expect(fixture.drive.tokenCalls).toEqual([{ iss: DELETER_EMAIL, scope: "https://www.googleapis.com/auth/drive" }]);
    expect(fixture.drive.calls.every((call) => call.identity === DELETER_EMAIL)).toBe(true);
    // Never a trash: no PATCH at all.
    expect(fixture.drive.calls.some((call) => call.method === "PATCH")).toBe(false);
    expectNoSecrets(fixture.drive, result);
  });

  it("accepts the legacy flat layout", async () => {
    const fixture = generationFixture({ flat: true });
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({ ok: true, complete: true });
  });

  it("keeps everything until max(floor, dyRetentionDays) after the witness completed", async () => {
    const fixture = generationFixture({ witnessCreatedDaysAgo: 2 });
    fixture.drive.install();
    const tooSoon = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(tooSoon).toMatchObject({ ok: true, complete: false, manifest: { outcome: "kept", code: "retention" }, retention: { requiredDays: 3 } });
    expect(fixture.drive.deletes()).toEqual([]);

    // A target that promised 14 days keeps them, although the floor is 3.
    const longer = generationFixture({ witnessCreatedDaysAgo: 10, targetMarks: manifestMarks("reqtarget", { dyKind: "full", dyRetentionDays: "14" }) });
    longer.drive.install();
    const kept14 = await actuateMediaBackupDelete(generationParams(longer), env());
    expect(kept14).toMatchObject({ ok: true, complete: false, retention: { requiredDays: 14 }, manifest: { code: "retention" } });

    // The agency floor wins over a lower mark; a signed job has no field to lower it.
    const raised = generationFixture({ witnessCreatedDaysAgo: 10 });
    raised.drive.install();
    const floor20 = await actuateMediaBackupDelete(generationParams(raised), env({ MEDIA_BACKUP_RETENTION_FLOOR_DAYS: "20" }));
    expect(floor20).toMatchObject({ ok: true, complete: false, retention: { requiredDays: 20 } });
    expect(raised.drive.deletes()).toEqual([]);
  });

  it("a legacy target without dyRetentionDays uses the floor; an invalid floor setting refuses the op", async () => {
    const fixture = generationFixture({ targetMarks: manifestMarks("reqtarget") });
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({ ok: true, complete: true, retention: { requiredDays: 3 } });
    const invalid = await actuateMediaBackupDelete(generationParams(fixture), env({ MEDIA_BACKUP_RETENTION_FLOOR_DAYS: "zero" }));
    expect(invalid).toMatchObject({ ok: false, code: "not-configured" });
  });

  it("refuses an incremental witness, a witness of the same request, another site, an older witness and a trashed witness", async () => {
    const cases: Array<{ marks?: Record<string, string>; daysAgo?: number; trashed?: boolean; label: string }> = [
      { marks: manifestMarks("reqwitness", { dyKind: "incremental" }), label: "incremental" },
      { marks: manifestMarks("reqtarget", { dyKind: "full" }), label: "same request" },
      { marks: manifestMarks("reqwitness", { dyKind: "full" }, OTHER_SITE_ID), label: "other site" },
      { daysAgo: 40, label: "older" },
      { trashed: true, label: "trashed" },
    ];
    for (const testCase of cases) {
      const fixture = generationFixture({ witnessMarks: testCase.marks, witnessCreatedDaysAgo: testCase.daysAgo });
      fixture.witness.trashed = testCase.trashed === true;
      fixture.drive.install();
      const result = await actuateMediaBackupDelete(generationParams(fixture), env());
      expect(result, testCase.label).toMatchObject({ ok: true, complete: false, manifest: { outcome: "kept", code: "witness" } });
      expect(fixture.drive.deletes(), testCase.label).toEqual([]);
      vi.mocked(globalThis.fetch).mockRestore();
    }
  });

  it("a legacy witness without dyKind counts only when its own header shows a full generation", async () => {
    const legacyHeader = (version: number, kind?: string) =>
      JSON.stringify({ type: "header", format: "doubleyoup-media-backup-manifest", version, requestId: "reqwitness", siteId: SITE_ID, ...(kind === undefined ? {} : { kind }) }) + "\n{}\n";
    const v1 = generationFixture({ witnessMarks: manifestMarks("reqwitness") });
    v1.witness.content = legacyHeader(1);
    v1.drive.install();
    expect(await actuateMediaBackupDelete(generationParams(v1), env())).toMatchObject({ ok: true, complete: true });
    vi.mocked(globalThis.fetch).mockRestore();

    const v2incremental = generationFixture({ witnessMarks: manifestMarks("reqwitness") });
    v2incremental.witness.content = legacyHeader(2, "incremental");
    v2incremental.drive.install();
    expect(await actuateMediaBackupDelete(generationParams(v2incremental), env())).toMatchObject({ complete: false, manifest: { code: "witness" } });
    vi.mocked(globalThis.fetch).mockRestore();

    const unreadable = generationFixture({ witnessMarks: manifestMarks("reqwitness") });
    unreadable.witness.content = "not a header";
    unreadable.drive.install();
    expect(await actuateMediaBackupDelete(generationParams(unreadable), env())).toMatchObject({ complete: false, manifest: { code: "witness" } });
  });

  it("refuses a witness that is not a completed upload (no content), and does not use a session start", async () => {
    const fixture = generationFixture();
    fixture.witness.size = null;
    fixture.witness.md5Checksum = null;
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({ complete: false, manifest: { code: "witness" } });
  });

  it("keeps a part with another request, site or kind mark, a moved part, a trashed part and a part under another cell", async () => {
    const fixture = generationFixture();
    const [first, second] = fixture.parts as [FakeFile, FakeFile];
    first.appProperties = partMarks("reqother", 1);
    const moved = fixture.drive.add({ name: `${STEM("reqtarget")}-part-00003.zip`, parents: [TOP_FOLDER], appProperties: partMarks("reqtarget", 3) });
    second.trashed = true;
    const otherCell = fixture.drive.layout(SHARED_DRIVE, OTHER_CELL_ID, SITE_ID);
    const underOtherCell = fixture.drive.add({ name: `${STEM("reqtarget")}-part-00004.zip`, parents: [otherCell.day.id], appProperties: partMarks("reqtarget", 4) });
    const manifestInList = fixture.drive.add({ name: "other-manifest.jsonl", parents: [fixture.dayFolder], appProperties: manifestMarks("reqtarget") });
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(
      generationParams(fixture, { fileIds: [first.id, moved.id, second.id, underOtherCell.id, manifestInList.id] }),
      env({ MEDIA_BACKUP_MAX_SUBREQUESTS: "100" }),
    );
    expect(result).toMatchObject({
      ok: true,
      complete: false,
      results: [
        { id: first.id, outcome: "kept", code: "marks" },
        { id: moved.id, outcome: "kept", code: "not-in-destination" },
        { id: second.id, outcome: "kept", code: "trashed" },
        { id: underOtherCell.id, outcome: "kept", code: "not-in-destination" },
        { id: manifestInList.id, outcome: "kept", code: "marks" },
      ],
      manifest: { outcome: "kept", code: "files-remain" },
    });
    expect(fixture.drive.deletes()).toEqual([]);
  });

  it("refuses a target manifest under another cell than the signed one", async () => {
    const fixture = generationFixture();
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture, { cellId: OTHER_CELL_ID }), env());
    expect(result).toMatchObject({ complete: false, manifest: { code: "not-in-destination" } });
    expect(fixture.drive.deletes()).toEqual([]);
  });

  it("keeps the manifest while a file of the generation stays in its folder, and when deleteManifest is false", async () => {
    const fixture = generationFixture();
    const unlisted = fixture.drive.add({ name: `${STEM("reqtarget")}-part-00009.zip`, parents: [fixture.dayFolder], appProperties: partMarks("reqtarget", 9) });
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({ complete: false, manifest: { outcome: "kept", code: "files-remain", reason: expect.stringContaining(unlisted.id) } });
    expect(fixture.drive.files.has(fixture.manifest.id)).toBe(true);

    const partsOnly = generationFixture();
    partsOnly.drive.install();
    const noManifest = await actuateMediaBackupDelete(generationParams(partsOnly, { deleteManifest: false }), env());
    expect(noManifest).toMatchObject({ complete: false, manifest: { outcome: "kept", code: "files-remain" } });
    expect(partsOnly.drive.deletes()).toEqual(partsOnly.parts.map((part) => part.id));
  });

  it("a target manifest that is already gone reports gone files as gone and present files as kept", async () => {
    const fixture = generationFixture();
    fixture.drive.files.delete(fixture.manifest.id);
    fixture.drive.files.delete((fixture.parts[0] as FakeFile).id);
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({
      complete: false,
      manifest: { outcome: "gone" },
      results: [
        { id: (fixture.parts[0] as FakeFile).id, outcome: "gone" },
        { id: (fixture.parts[1] as FakeFile).id, outcome: "kept", code: "target-manifest" },
      ],
    });
    expect(fixture.drive.deletes()).toEqual([]);
  });
});

// ── 404 handling and access ────────────────────────────────────────────────────────────────────────────────────────

describe("media-backup-delete 404 handling and deleter access", () => {
  it("a DELETE 404 followed by a successful get is kept, never gone", async () => {
    const fixture = generationFixture();
    fixture.drive.deleteOverride.set((fixture.parts[0] as FakeFile).id, "404-file-stays");
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({
      complete: false,
      results: [{ outcome: "kept", code: "still-visible" }, { outcome: "deleted" }],
      manifest: { outcome: "kept", code: "files-remain" },
    });
  });

  it("a DELETE 404 followed by a 404 get (with access proven) is gone", async () => {
    const fixture = generationFixture();
    fixture.drive.deleteOverride.set((fixture.parts[0] as FakeFile).id, "404-file-gone");
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({ complete: true, results: [{ outcome: "gone" }, { outcome: "deleted" }] });
  });

  it("permission-masked 404s: a deleter that cannot see the Shared Drive, or is not a Manager, deletes nothing and reports nothing gone", async () => {
    const hidden = generationFixture();
    hidden.drive.deleterSeesDrive = false;
    hidden.drive.install();
    const masked = await actuateMediaBackupDelete(generationParams(hidden), env());
    expect(masked).toMatchObject({ ok: false, code: "deleter-access" });
    expect(hidden.drive.deletes()).toEqual([]);
    vi.mocked(globalThis.fetch).mockRestore();

    const contentManager = generationFixture();
    contentManager.drive.deleterCanDelete = false;
    contentManager.drive.install();
    const notManager = await actuateMediaBackupDelete(generationParams(contentManager), env());
    expect(notManager).toMatchObject({ ok: false, code: "deleter-access", detail: expect.stringContaining("Manager") });
    expect(contentManager.drive.deletes()).toEqual([]);
  });

  it("a 403 read is kept as unreadable, a 500 delete is kept as refused", async () => {
    const fixture = generationFixture();
    fixture.drive.getOverride.set((fixture.parts[0] as FakeFile).id, 403);
    fixture.drive.deleteOverride.set((fixture.parts[1] as FakeFile).id, "500");
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env());
    expect(result).toMatchObject({
      complete: false,
      results: [
        { outcome: "kept", code: "unreadable" },
        { outcome: "kept", code: "delete-refused" },
      ],
    });
    expectNoSecrets(fixture.drive, result);
  });

  it("a deleter that is the legacy GCP_SERVICE_ACCOUNT_KEY account is refused", async () => {
    const fixture = generationFixture();
    fixture.drive.install();
    const result = await actuateMediaBackupDelete(generationParams(fixture), env({ GCP_SERVICE_ACCOUNT_KEY: deleterKey }));
    expect(result).toMatchObject({ ok: false, code: "not-configured" });
    expect(fixture.drive.tokenCalls).toEqual([]);
  });
});

// ── batches and budgets ────────────────────────────────────────────────────────────────────────────────────────────

describe("media-backup-delete batches and budgets", () => {
  it("handles at most the batch limit, keeps the rest, and a retry with the kept ids finishes", async () => {
    const fixture = generationFixture();
    const third = fixture.drive.add({ name: `${STEM("reqtarget")}-part-00003.zip`, parents: [fixture.dayFolder], appProperties: partMarks("reqtarget", 3) });
    fixture.drive.install();
    const ids = [...fixture.parts.map((part) => part.id), third.id];
    const first = await actuateMediaBackupDelete(generationParams(fixture, { fileIds: ids }), env({ MEDIA_BACKUP_DELETE_MAX_TARGETS: "2" }));
    expect(first).toMatchObject({
      complete: false,
      results: [{ outcome: "deleted" }, { outcome: "deleted" }, { id: third.id, outcome: "kept", code: "batch-limit" }],
      manifest: { outcome: "kept", code: "files-remain" },
    });
    const retry = await actuateMediaBackupDelete(generationParams(fixture, { fileIds: [third.id] }), env({ MEDIA_BACKUP_DELETE_MAX_TARGETS: "2" }));
    expect(retry).toMatchObject({ complete: true, results: [{ outcome: "deleted" }], manifest: { outcome: "deleted" } });
  });

  it("stops at the subrequest budget (token mint and nonce consume included) and reports the rest as kept", async () => {
    const fixture = generationFixture();
    fixture.drive.install();
    const maxSubrequests = 18;
    const result = await actuateMediaBackupDelete(generationParams(fixture), env({ MEDIA_BACKUP_MAX_SUBREQUESTS: String(maxSubrequests) }));
    expect(result.ok).toBe(true);
    if (!result.ok) {
      return;
    }
    expect(result.complete).toBe(false);
    const allResults = result.mode === "generation" ? [...result.results, result.manifest] : result.results;
    expect(allResults.some((entry) => entry.code === "budget")).toBe(true);
    // One subrequest went to the nonce consume before the op; the token mint and every Drive call count too.
    const outbound = fixture.drive.tokenCalls.length + fixture.drive.calls.length;
    expect(outbound + 1).toBeLessThanOrEqual(maxSubrequests);
    expect(result.subrequestsUsed).toBeLessThanOrEqual(maxSubrequests);
  });

  it("the default budget fits a default batch of 10 parts in a nested layout under the Free plan's 50 subrequests", async () => {
    const fixture = generationFixture();
    const extra: FakeFile[] = [];
    for (let index = 3; index <= 10; index += 1) {
      extra.push(fixture.drive.add({ name: `${STEM("reqtarget")}-part-${String(index).padStart(5, "0")}.zip`, parents: [fixture.dayFolder], appProperties: partMarks("reqtarget", index) }));
    }
    fixture.drive.install();
    const ids = [...fixture.parts, ...extra].map((part) => part.id);
    const result = await actuateMediaBackupDelete(generationParams(fixture, { fileIds: ids, deleteManifest: false }), env());
    expect(result).toMatchObject({ ok: true });
    if (!result.ok) {
      return;
    }
    expect(result.results.every((entry) => entry.outcome === "deleted")).toBe(true);
    expect(result.subrequestsUsed).toBeLessThanOrEqual(45);
  });

  it("a stalled token endpoint cannot hold an op past its wall time, counted from when the request arrived", async () => {
    const fixture = generationFixture();
    fixture.drive.stallTokenEndpoint = true;
    fixture.drive.install();
    const wallEnv = env({ MEDIA_BACKUP_MAX_WALL_SECONDS: "5" } as Partial<Env>);
    // The request arrived 4.9 s ago (signature check and nonce consume), so 100 ms of the 5 s remain.
    const context = { workerOrigin: "https://worker.example", receivedAtMs: NOW - 4_900 };
    const startedAt = performance.now();
    const deleted = await actuateMediaBackupDelete(generationParams(fixture), wallEnv, context);
    const readToken = await actuateMediaBackupDriveReadToken({}, wallEnv, context);
    const session = await actuateMediaBackupUploadSession(uploadParams(), wallEnv, context);
    expect(performance.now() - startedAt).toBeLessThan(3_000);
    expect(deleted).toMatchObject({ ok: false, code: "token" });
    expect(readToken).toMatchObject({ ok: false });
    expect(session).toMatchObject({ ok: false, code: "token" });
    expect(fixture.drive.deletes()).toEqual([]);
  });

  it("a stalled Durable Object cannot hold a request cleanup past its wall time: every file is kept", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const part = drive.add({ name: `${STEM("reqfailed")}-part-00001.zip`, parents: [day], appProperties: partMarks("reqfailed", 1) });
    drive.install();
    storeFor(SITE_ID).stall = new Promise<void>(() => undefined);
    const wallEnv = env({ MEDIA_BACKUP_MAX_WALL_SECONDS: "5" } as Partial<Env>);
    const context = { workerOrigin: "https://worker.example", receivedAtMs: NOW - 4_800 };
    const startedAt = performance.now();
    const result = await actuateMediaBackupDelete(requestParams([part.id]), wallEnv, context);
    expect(performance.now() - startedAt).toBeLessThan(3_000);
    expect(result).toMatchObject({ ok: true, complete: false, results: [{ id: part.id, outcome: "kept", code: "budget" }] });
    expect(drive.deletes()).toEqual([]);
  });

  it("refuses more than 100 ids in the params", () => {
    const fixture = generationFixture();
    const ids: string[] = [];
    for (let index = 0; index < 101; index += 1) {
      ids.push(`manyFileIds${String(index).padStart(5, "0")}`);
    }
    expect(validateMediaBackupDeleteParams({ ...generationParams(fixture), fileIds: ids }).ok).toBe(false);
  });
});

// ── request mode ───────────────────────────────────────────────────────────────────────────────────────────────────

function requestParams(fileIds: string[], reason: "failed-request" | "duplicate-copy" = "failed-request", requestId = "reqfailed"): MediaBackupDeleteParams {
  const verdict = validateMediaBackupDeleteParams({ mode: "request", sharedDriveId: SHARED_DRIVE, folderId: null, cellId: CELL_ID, siteId: SITE_ID, requestId, reason, fileIds });
  if (!verdict.ok) {
    throw new Error(verdict.reason);
  }
  return verdict.params;
}

describe("media-backup-delete request mode", () => {
  it("deletes the parts and the full-archive copy of a failed request, then fences the request against new sessions", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const part = drive.add({ name: `${STEM("reqfailed")}-part-00001.zip`, parents: [day], appProperties: partMarks("reqfailed", 1) });
    const archive = drive.add({
      name: `${STEM("reqfailed")}-full-2026-11-30.tar.gz`,
      parents: [day],
      appProperties: { dyMediaBackup: "full-archive", dyRequestId: "reqfailed", dySiteId: SITE_ID },
    });
    drive.install();
    const result = await actuateMediaBackupDelete(requestParams([part.id, archive.id]), env());
    expect(result).toMatchObject({ ok: true, mode: "request", complete: true, results: [{ outcome: "deleted" }, { outcome: "deleted" }] });
    const late = await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqfailed", kind: "manifest", partIndex: null, generationKind: "full" }), env());
    expect(late).toMatchObject({ ok: false, code: "request-fenced" });
  });

  it("never deletes a manifest, and keeps every part while the matching manifest is in the folder (trashed counts)", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const part = drive.add({ name: `${STEM("reqfailed")}-part-00001.zip`, parents: [day], appProperties: partMarks("reqfailed", 1) });
    // The manifest has NO marks: the lookup is by parent and exact name, not the appProperties index.
    const manifest = drive.add({ name: `${STEM("reqfailed")}-manifest.jsonl`, parents: [day], appProperties: {}, trashed: true });
    const markedManifest = drive.add({ name: "x-manifest.jsonl", parents: [day], appProperties: manifestMarks("reqfailed") });
    drive.install();
    const result = await actuateMediaBackupDelete(requestParams([part.id, markedManifest.id]), env());
    expect(result).toMatchObject({
      complete: false,
      results: [
        { id: part.id, outcome: "kept", code: "manifest-exists" },
        { id: markedManifest.id, outcome: "kept", code: "marks" },
      ],
    });
    expect(drive.deletes()).toEqual([]);
    expect(drive.files.has(manifest.id)).toBe(true);
  });

  it("keeps every part while a manifest upload session of the request can still complete (publication race)", async () => {
    const drive = new FakeDrive();
    drive.install();
    const session = await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqfailed", kind: "manifest", partIndex: null, generationKind: "full" }), env());
    expect(session.ok).toBe(true);
    const day = session.ok ? session.parentId : "";
    const part = drive.add({ name: `${STEM("reqfailed")}-part-00001.zip`, parents: [day], appProperties: partMarks("reqfailed", 1) });
    const result = await actuateMediaBackupDelete(requestParams([part.id]), env());
    expect(result).toMatchObject({ complete: false, results: [{ outcome: "kept", code: "manifest-session-live" }] });
    expect(drive.deletes()).toEqual([]);
    // The failed-request call fenced the request anyway: no further session is issued for it.
    const another = await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqfailed" }), env());
    expect(another).toMatchObject({ ok: false, code: "request-fenced" });
  });

  it("duplicate-copy deletes a copy only while another copy with the same name and marks stays, and never both", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const name = `${STEM("reqdup")}-part-00002.zip`;
    const keep = drive.add({ name, parents: [day], appProperties: partMarks("reqdup", 2) });
    const copy = drive.add({ name, parents: [day], appProperties: partMarks("reqdup", 2) });
    drive.install();
    const both = await actuateMediaBackupDelete(requestParams([keep.id, copy.id], "duplicate-copy", "reqdup"), env());
    expect(both).toMatchObject({ complete: false, results: [{ outcome: "kept", code: "no-kept-copy" }, { outcome: "kept", code: "no-kept-copy" }] });
    expect(drive.deletes()).toEqual([]);
    const one = await actuateMediaBackupDelete(requestParams([copy.id], "duplicate-copy", "reqdup"), env());
    expect(one).toMatchObject({ complete: true, results: [{ id: copy.id, outcome: "deleted" }] });
    expect(drive.files.has(keep.id)).toBe(true);
    // A duplicate cleanup does not fence the request.
    expect(await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqdup" }), env())).toMatchObject({ ok: true });
  });

  it("an empty manifest page with a next-page token is not absence: the part is kept and logged", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const part = drive.add({ name: `${STEM("reqfailed")}-part-00001.zip`, parents: [day], appProperties: partMarks("reqfailed", 1) });
    drive.listOverride = (query) => {
      if (query.includes("-manifest.jsonl")) {
        return { files: [], nextPageToken: "later-page" };
      }
      return null;
    };
    drive.install();
    const result = await actuateMediaBackupDelete(requestParams([part.id]), env());
    expect(result).toMatchObject({ complete: false, results: [{ id: part.id, outcome: "kept", code: "incomplete-listing" }] });
    expect(drive.deletes()).toEqual([]);
    expect(vi.mocked(console.warn).mock.calls.some((call) => String(call[0]).includes("incomplete listing"))).toBe(true);
  });

  it("overlapping duplicate-copy cleanups of copies A and B never delete both: the second gets a busy refusal", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const name = `${STEM("reqdup")}-part-00002.zip`;
    const copyA = drive.add({ name, parents: [day], appProperties: partMarks("reqdup", 2) });
    const copyB = drive.add({ name, parents: [day], appProperties: partMarks("reqdup", 2) });
    drive.install();
    // The first call's DELETE waits until the second call has finished, so both calls overlap fully: without the
    // exclusion, each would see the other's copy as the one that stays.
    let secondDone: () => void = () => undefined;
    const secondFinished = new Promise<void>((resolve) => {
      secondDone = resolve;
    });
    drive.beforeDelete = async (id) => {
      if (id === copyA.id) {
        await secondFinished;
      }
    };
    const firstCall = actuateMediaBackupDelete(requestParams([copyA.id], "duplicate-copy", "reqdup"), env());
    // Let the first call take the hold and reach its DELETE.
    await vi.waitFor(() => {
      expect(drive.calls.some((call) => call.method === "DELETE")).toBe(true);
    });
    const second = await actuateMediaBackupDelete(requestParams([copyB.id], "duplicate-copy", "reqdup"), env());
    secondDone();
    const first = await firstCall;
    drive.beforeDelete = null;
    const outcomes = [first, second].map((result) => (result.ok ? result.results[0] : null));
    expect(outcomes.filter((entry) => entry?.outcome === "deleted").length).toBe(1);
    expect(outcomes.filter((entry) => entry?.code === "cleanup-busy").length).toBe(1);
    expect(drive.files.has(copyA.id) || drive.files.has(copyB.id)).toBe(true);
    // The hold was given back: a later call for the survivor runs, finds no other copy and keeps it.
    const survivor = drive.files.has(copyA.id) ? copyA.id : copyB.id;
    const later = await actuateMediaBackupDelete(requestParams([survivor], "duplicate-copy", "reqdup"), env());
    expect(later).toMatchObject({ complete: false, results: [{ id: survivor, outcome: "kept", code: "no-kept-copy" }] });
    expect(drive.files.has(survivor)).toBe(true);
  });

  it("a cleanup also checks the request's pinned folder: a part elsewhere stays while the manifest is published there", async () => {
    const drive = new FakeDrive();
    drive.install();
    const session = await actuateMediaBackupUploadSession(uploadParams({ requestId: "reqpin", kind: "manifest", partIndex: null, generationKind: "full" }), env());
    if (!session.ok) {
      throw new Error(session.detail);
    }
    // The manifest completed in the pinned folder. A part of the request sits in another marked day folder of the site.
    drive.add({ name: session.name, parents: [session.parentId], appProperties: session.appProperties });
    const otherDay = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID, "02").day.id;
    const strayPart = drive.add({ name: `${STEM("reqpin")}-part-00001.zip`, parents: [otherDay], appProperties: partMarks("reqpin", 1) });
    // The manifest session's record has lapsed (a week later).
    vi.setSystemTime(NOW + 9 * DAY_MS);
    const result = await actuateMediaBackupDelete(requestParams([strayPart.id], "failed-request", "reqpin"), env());
    expect(result).toMatchObject({ complete: false, results: [{ id: strayPart.id, outcome: "kept", code: "manifest-exists" }] });
    expect(drive.deletes()).toEqual([]);
  });

  it("keeps a file whose name does not match its part mark or request", async () => {
    const drive = new FakeDrive();
    const day = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID).day.id;
    const wrongNumber = drive.add({ name: `${STEM("reqfailed")}-part-00007.zip`, parents: [day], appProperties: partMarks("reqfailed", 1) });
    const wrongName = drive.add({ name: "something-else.zip", parents: [day], appProperties: partMarks("reqfailed", 1) });
    drive.install();
    const result = await actuateMediaBackupDelete(requestParams([wrongNumber.id, wrongName.id]), env());
    expect(result).toMatchObject({ complete: false, results: [{ code: "marks" }, { code: "marks" }] });
  });
});

// ── folder mode ────────────────────────────────────────────────────────────────────────────────────────────────────

function folderParams(folderIds: string[]): MediaBackupDeleteParams {
  const verdict = validateMediaBackupDeleteParams({ mode: "folder", sharedDriveId: SHARED_DRIVE, folderId: null, cellId: CELL_ID, siteId: SITE_ID, folderIds });
  if (!verdict.ok) {
    throw new Error(verdict.reason);
  }
  return verdict.params;
}

describe("media-backup-delete folder mode", () => {
  it("removes empty day, month and year folders nearest first, and never a cell or site folder", async () => {
    const drive = new FakeDrive();
    const layout = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID);
    drive.install();
    const result = await actuateMediaBackupDelete(folderParams([layout.day.id, layout.month.id, layout.year.id, layout.site.id, layout.cell.id]), env());
    expect(result).toMatchObject({
      complete: false,
      results: [
        { outcome: "deleted" },
        { outcome: "deleted" },
        { outcome: "deleted" },
        { id: layout.site.id, outcome: "kept", code: "protected-folder" },
        { id: layout.cell.id, outcome: "kept", code: "protected-folder" },
      ],
    });
    expect(drive.files.has(layout.site.id)).toBe(true);
  });

  it("keeps a folder with a trashed child, an unmarked folder and a folder of another site", async () => {
    const drive = new FakeDrive();
    const layout = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID);
    drive.add({ name: "old.zip", parents: [layout.day.id], trashed: true });
    const unmarked = drive.folder("13", layout.year.id, {});
    const other = drive.layout(SHARED_DRIVE, CELL_ID, OTHER_SITE_ID);
    drive.install();
    const result = await actuateMediaBackupDelete(folderParams([layout.day.id, unmarked.id, other.day.id]), env());
    expect(result).toMatchObject({
      complete: false,
      results: [
        { outcome: "kept", code: "not-empty" },
        { outcome: "kept", code: "marks" },
        { outcome: "kept", code: "not-in-destination" },
      ],
    });
    expect(drive.deletes()).toEqual([]);
  });

  it("an emptiness listing with an entry it cannot read keeps the folder", async () => {
    const drive = new FakeDrive();
    const layout = drive.layout(SHARED_DRIVE, CELL_ID, SITE_ID);
    drive.listOverride = (query) => {
      if (query === `'${layout.day.id}' in parents`) {
        return { files: [{ name: "no-id-entry" }] };
      }
      return null;
    };
    drive.install();
    const result = await actuateMediaBackupDelete(folderParams([layout.day.id]), env());
    expect(result).toMatchObject({ complete: false, results: [{ id: layout.day.id, outcome: "kept", code: "unreadable" }] });
    expect(drive.deletes()).toEqual([]);
  });

  it("keeps a folder while an upload session into it can complete, and refuses a session into a folder being deleted", async () => {
    const drive = new FakeDrive();
    drive.install();
    const session = await actuateMediaBackupUploadSession(uploadParams(), env());
    expect(session.ok).toBe(true);
    const day = session.ok ? session.parentId : "";
    const result = await actuateMediaBackupDelete(folderParams([day]), env());
    expect(result).toMatchObject({ complete: false, results: [{ outcome: "kept", code: "session-live" }] });

    // A fresh Drive and site store: the fake's ids restart, so the session record above must not carry over.
    vi.mocked(globalThis.fetch).mockRestore();
    siteStores = new Map();
    const otherDrive = new FakeDrive();
    const layout = otherDrive.layout(SHARED_DRIVE, CELL_ID, SITE_ID);
    otherDrive.install();
    expect(await storeFor(SITE_ID).mediaBackupHoldFolderDelete(layout.month.id, 60_000)).toEqual({ outcome: "held" });
    const refused = await actuateMediaBackupUploadSession(uploadParams({ cellSlug: "cell-example", slug: "site-example" }), env());
    expect(refused).toMatchObject({ ok: false, code: "folder-busy" });
  });
});
