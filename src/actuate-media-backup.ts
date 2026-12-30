// agency-orchestrator#274 (doubleyoup#1520): the Worker-owned media backup Drive ops. Params and the model are in
// dispatch-params-media-backup.ts; the Drive client, the budget and the layout check are in media-backup-drive.ts.
//
//   media-backup-drive-read-token   mint a drive.readonly token from the WRITER key. The scope is fixed here.
//   media-backup-upload-session     with the WRITER token: resolve or create the marked cell/site/year/month/day
//                                   folders, record the session in the site's Durable Object, start ONE resumable
//                                   session for a NEW file (name and marks built here) and answer only its URL.
//   media-backup-delete             with the DELETER token: read every guard itself, then permanently delete (never
//                                   trash). Generation, request and folder modes. A bounded per-target result.
//
// Secrets: neither key, no writer or deleter token and no session URL reaches a log line, an error detail or a
// telemetry field. The upload URL is in the success answer only, by design: it is the capability the runner uploads
// with. The read token is in its success answer only. The caller must not store either in a durable job, a replay
// record, a log or telemetry.

import type { Env } from "./env.js";
import type { ActuateContext } from "./ops.js";
import type { MediaBackupCleanupStart, MediaBackupFolderHold, MediaBackupSessionRecordOutcome } from "./nonce-store.js";
import {
  type MediaBackupDeleteFolderParams,
  type MediaBackupDeleteGenerationParams,
  type MediaBackupDeleteParams,
  type MediaBackupDeleteRequestParams,
  type MediaBackupDriveReadTokenParams,
  type MediaBackupUploadSessionParams,
  MEDIA_BACKUP_DELETE_MAX_TARGETS,
  MEDIA_BACKUP_RETENTION_DAYS_MAX,
} from "./dispatch-params-media-backup.js";
import {
  DRIVE_API,
  DRIVE_FOLDER_LEVELS,
  DRIVE_FOLDER_MIME_TYPE,
  DRIVE_KIND_FOLDER,
  DRIVE_KIND_FULL_ARCHIVE,
  DRIVE_KIND_MANIFEST,
  DRIVE_KIND_PART,
  DRIVE_PROPERTY_CELL,
  DRIVE_PROPERTY_FOLDER_LEVEL,
  DRIVE_PROPERTY_GENERATION_KIND,
  DRIVE_PROPERTY_KIND,
  DRIVE_PROPERTY_PART,
  DRIVE_PROPERTY_REQUEST,
  DRIVE_PROPERTY_RETENTION_DAYS,
  DRIVE_PROPERTY_SITE,
  DRIVE_UPLOAD_API,
  DRIVE_UPLOAD_SESSION_HOST,
  DEADLINE_PASSED,
  LayoutCheck,
  RequestBudget,
  backupFileStem,
  describeDriveAnswer,
  driveCall,
  driveQueryLiteral,
  fullArchiveFileName,
  getDriveFile,
  layoutTopId,
  listDriveFiles,
  manifestFileName,
  parseDriveFile,
  partFileName,
  readFirstLine,
  stemOfRequestFile,
  type DriveFileMeta,
  type DriveFolderLevel,
  type FolderLookupCache,
  type Placement,
} from "./media-backup-drive.js";
import { mintGoogleAccessToken, type ServiceAccountKey } from "./validators.js";

export const GOOGLE_SCOPE_DRIVE_READONLY = "https://www.googleapis.com/auth/drive.readonly";
const GOOGLE_SCOPE_DRIVE_FULL = "https://www.googleapis.com/auth/drive";
const GOOGLE_DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token";
const GOOGLE_ACCESS_TOKEN_LIFETIME_SECONDS = 3600;

/** Decision (genius) 2026-12-30: the retention floor defaults to 3 days. The agency can raise or lower it, a job cannot. */
export const MEDIA_BACKUP_RETENTION_FLOOR_DAYS_DEFAULT = 3;
/**
 * The Workers Free plan allows 50 subrequests per request. The default leaves room for the nonce consume that ran
 * before the op and for one log flush. A Paid-plan agency can raise it.
 */
export const MEDIA_BACKUP_MAX_SUBREQUESTS_DEFAULT = 45;
export const MEDIA_BACKUP_MAX_SUBREQUESTS_LIMIT = 1000;
/** The default batch: about two to four subrequests per file fit the default subrequest budget. */
export const MEDIA_BACKUP_DELETE_MAX_TARGETS_DEFAULT = 10;
/** Wall time for one op. A Worker request has no hard wall limit, but a long op holds the runner and the DO holds. */
export const MEDIA_BACKUP_MAX_WALL_SECONDS_DEFAULT = 25;
const MEDIA_BACKUP_MAX_WALL_SECONDS_LIMIT = 300;
/** The nonce consume of the signed dispatch already used one subrequest before the op ran. */
const SUBREQUESTS_USED_BEFORE_OP = 1;

/**
 * The budget of one op. The wall time counts from when the Worker received the request, so the signature check and
 * the nonce consume before the op are inside the limit too.
 */
function opBudget(limits: MediaBackupLimits, context: ActuateContext | undefined): RequestBudget {
  let startedAtMs = Date.now();
  if (context?.receivedAtMs !== undefined) {
    startedAtMs = context.receivedAtMs;
  }
  return new RequestBudget(limits.maxSubrequests, startedAtMs + limits.maxWallMs, SUBREQUESTS_USED_BEFORE_OP);
}
/** Google documents that a resumable session URL expires after one week. The DO keeps the record one day longer. */
const UPLOAD_SESSION_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
const UPLOAD_SESSION_RECORD_MS = 8 * 24 * 60 * 60 * 1000;
/** The extra time a cleanup or folder hold lasts past the op's own wall time. */
const HOLD_MARGIN_MS = 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const MANIFEST_FORMAT = "doubleyoup-media-backup-manifest";

// ── configuration ──────────────────────────────────────────────────────────────────────────────────────────────────

interface MediaBackupLimits {
  retentionFloorDays: number;
  maxSubrequests: number;
  maxTargets: number;
  maxWallMs: number;
}

type LimitsOutcome = { ok: true; limits: MediaBackupLimits } | { ok: false; detail: string };

function readWholeNumberSetting(raw: string | undefined, name: string, fallback: number, minimum: number, maximum: number): number | string {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^[0-9]{1,6}$/.test(trimmed)) {
    return `${name} must be a whole number from ${minimum} to ${maximum}`;
  }
  const value = Number(trimmed);
  if (value < minimum || value > maximum) {
    return `${name} must be a whole number from ${minimum} to ${maximum}`;
  }
  return value;
}

/** The agency's limits. An invalid value refuses the op: a typo must not silently become a default. */
export function readMediaBackupLimits(env: Env): LimitsOutcome {
  const floor = readWholeNumberSetting(
    env.MEDIA_BACKUP_RETENTION_FLOOR_DAYS,
    "MEDIA_BACKUP_RETENTION_FLOOR_DAYS",
    MEDIA_BACKUP_RETENTION_FLOOR_DAYS_DEFAULT,
    1,
    MEDIA_BACKUP_RETENTION_DAYS_MAX,
  );
  if (typeof floor === "string") {
    return { ok: false, detail: floor };
  }
  const maxSubrequests = readWholeNumberSetting(
    env.MEDIA_BACKUP_MAX_SUBREQUESTS,
    "MEDIA_BACKUP_MAX_SUBREQUESTS",
    MEDIA_BACKUP_MAX_SUBREQUESTS_DEFAULT,
    10,
    MEDIA_BACKUP_MAX_SUBREQUESTS_LIMIT,
  );
  if (typeof maxSubrequests === "string") {
    return { ok: false, detail: maxSubrequests };
  }
  const maxTargets = readWholeNumberSetting(
    env.MEDIA_BACKUP_DELETE_MAX_TARGETS,
    "MEDIA_BACKUP_DELETE_MAX_TARGETS",
    MEDIA_BACKUP_DELETE_MAX_TARGETS_DEFAULT,
    1,
    MEDIA_BACKUP_DELETE_MAX_TARGETS,
  );
  if (typeof maxTargets === "string") {
    return { ok: false, detail: maxTargets };
  }
  const maxWallSeconds = readWholeNumberSetting(
    env.MEDIA_BACKUP_MAX_WALL_SECONDS,
    "MEDIA_BACKUP_MAX_WALL_SECONDS",
    MEDIA_BACKUP_MAX_WALL_SECONDS_DEFAULT,
    5,
    MEDIA_BACKUP_MAX_WALL_SECONDS_LIMIT,
  );
  if (typeof maxWallSeconds === "string") {
    return { ok: false, detail: maxWallSeconds };
  }
  return { ok: true, limits: { retentionFloorDays: floor, maxSubrequests, maxTargets, maxWallMs: maxWallSeconds * 1000 } };
}

// ── the two keys ───────────────────────────────────────────────────────────────────────────────────────────────────

interface DriveKey {
  clientEmail: string;
  privateKeyPem: string;
  tokenUri: string;
}

type KeyOutcome = { ok: true; key: DriveKey } | { ok: false; detail: string };

/** Parse one service-account key secret. A detail never carries the key's contents. */
function parseDriveKey(raw: string | undefined, name: string): KeyOutcome {
  if (raw === undefined || raw === "") {
    return { ok: false, detail: `${name} is not configured on this Worker.` };
  }
  let key: ServiceAccountKey | null;
  try {
    key = JSON.parse(raw) as ServiceAccountKey | null;
  } catch {
    key = null;
  }
  if (key === null || typeof key !== "object") {
    return { ok: false, detail: `${name} is not valid JSON: it must be the whole downloaded service-account key file.` };
  }
  if (typeof key.client_email !== "string" || key.client_email === "" || typeof key.private_key !== "string" || key.private_key === "") {
    return { ok: false, detail: `${name} is missing client_email or private_key: use a service-account key.` };
  }
  let tokenUri = GOOGLE_DEFAULT_TOKEN_URI;
  if (typeof key.token_uri === "string" && key.token_uri !== "") {
    tokenUri = key.token_uri;
  }
  return { ok: true, key: { clientEmail: key.client_email, privateKeyPem: key.private_key, tokenUri } };
}

/**
 * The writer key, or the reason it cannot be used. The deleter must be ANOTHER service account: one identity with both
 * roles would put the delete right next to every write.
 */
function readWriterKey(env: Env): KeyOutcome {
  const writer = parseDriveKey(env.MEDIA_BACKUP_DRIVE_WRITER_KEY, "MEDIA_BACKUP_DRIVE_WRITER_KEY");
  if (!writer.ok) {
    return writer;
  }
  const deleter = parseDriveKey(env.MEDIA_BACKUP_DRIVE_DELETER_KEY, "MEDIA_BACKUP_DRIVE_DELETER_KEY");
  if (deleter.ok && deleter.key.clientEmail === writer.key.clientEmail) {
    return { ok: false, detail: "MEDIA_BACKUP_DRIVE_WRITER_KEY and MEDIA_BACKUP_DRIVE_DELETER_KEY must be two different service accounts." };
  }
  return writer;
}

/**
 * The deleter key. It must differ from the writer AND from GCP_SERVICE_ACCOUNT_KEY: the legacy media-backup-drive-token
 * op hands a full-scope token of that identity to the runner, so a deleter with the same identity would put a
 * permanent-delete right on the runner again.
 */
function readDeleterKey(env: Env): KeyOutcome {
  const deleter = parseDriveKey(env.MEDIA_BACKUP_DRIVE_DELETER_KEY, "MEDIA_BACKUP_DRIVE_DELETER_KEY");
  if (!deleter.ok) {
    return deleter;
  }
  const writer = parseDriveKey(env.MEDIA_BACKUP_DRIVE_WRITER_KEY, "MEDIA_BACKUP_DRIVE_WRITER_KEY");
  if (writer.ok && writer.key.clientEmail === deleter.key.clientEmail) {
    return { ok: false, detail: "MEDIA_BACKUP_DRIVE_WRITER_KEY and MEDIA_BACKUP_DRIVE_DELETER_KEY must be two different service accounts." };
  }
  const legacy = parseDriveKey(env.GCP_SERVICE_ACCOUNT_KEY, "GCP_SERVICE_ACCOUNT_KEY");
  if (legacy.ok && legacy.key.clientEmail === deleter.key.clientEmail) {
    return {
      ok: false,
      detail:
        "MEDIA_BACKUP_DRIVE_DELETER_KEY must be another service account than GCP_SERVICE_ACCOUNT_KEY: the legacy " +
        "media-backup-drive-token op gives the runner a token of that account.",
    };
  }
  return deleter;
}

/**
 * Mint a token. Null on any failure: mintGoogleAccessToken puts Google's body into its error, so the error is dropped.
 * The token request aborts at the op's deadline.
 */
async function mintToken(budget: RequestBudget, key: DriveKey, scope: string): Promise<string | null> {
  if (!budget.take()) {
    return null;
  }
  try {
    return await mintGoogleAccessToken({
      clientEmail: key.clientEmail,
      privateKeyPem: key.privateKeyPem,
      tokenUri: key.tokenUri,
      scope,
      signal: budget.callSignal(),
    });
  } catch {
    return null;
  }
}

const MINT_FAILURE_DETAIL =
  "could not mint a Google Drive token from the key: check that the key is valid and not revoked, that the Google Drive " +
  "API is enabled in its project, and that the op's budget allows the call.";

function siteStore(env: Env, siteId: string) {
  return env.NONCE_STORE.get(env.NONCE_STORE.idFromName(`media-backup-site:${siteId}`));
}

// ── media-backup-drive-read-token ──────────────────────────────────────────────────────────────────────────────────

export type MediaBackupDriveReadTokenResult =
  | {
      ok: true;
      op: "media-backup-drive-read-token";
      accessToken: string;
      tokenType: "Bearer";
      expiresAt: string;
      serviceAccount: string;
      scope: typeof GOOGLE_SCOPE_DRIVE_READONLY;
    }
  | { ok: false; op: "media-backup-drive-read-token"; detail: string };

/**
 * A short-lived token with the fixed drive.readonly scope, minted from the writer key. The scope bounds the token
 * whatever roles the identity has: Drive answers 403 insufficientPermissions to its DELETE, PATCH and both upload kinds
 * (live proof r3-r6, 2026-12-30). It is for the runner's lookups, its read-back verification and its restores.
 */
export async function actuateMediaBackupDriveReadToken(
  _params: MediaBackupDriveReadTokenParams,
  env: Env,
  context?: ActuateContext,
): Promise<MediaBackupDriveReadTokenResult> {
  const limits = readMediaBackupLimits(env);
  if (!limits.ok) {
    return { ok: false, op: "media-backup-drive-read-token", detail: limits.detail };
  }
  const writer = readWriterKey(env);
  if (!writer.ok) {
    return { ok: false, op: "media-backup-drive-read-token", detail: writer.detail };
  }
  const budget = opBudget(limits.limits, context);
  const requestedAtMs = Date.now();
  const accessToken = await mintToken(budget, writer.key, GOOGLE_SCOPE_DRIVE_READONLY);
  if (accessToken === null) {
    return { ok: false, op: "media-backup-drive-read-token", detail: MINT_FAILURE_DETAIL };
  }
  return {
    ok: true,
    op: "media-backup-drive-read-token",
    accessToken,
    tokenType: "Bearer",
    expiresAt: new Date(requestedAtMs + GOOGLE_ACCESS_TOKEN_LIFETIME_SECONDS * 1000).toISOString(),
    serviceAccount: writer.key.clientEmail,
    scope: GOOGLE_SCOPE_DRIVE_READONLY,
  };
}

// ── media-backup-upload-session ────────────────────────────────────────────────────────────────────────────────────

export type MediaBackupUploadSessionResult =
  | {
      ok: true;
      op: "media-backup-upload-session";
      /** SECRET: the capability to upload this one new file, chunk PUTs and status queries with no Authorization. */
      uploadUrl: string;
      /** Google's documented session lifetime from now. Start a new session for a later retry. */
      expiresAt: string;
      name: string;
      /** The day folder (or the configured folder for no layout) the file lands in. */
      parentId: string;
      appProperties: Record<string, string>;
      sizeBytes: number;
      subrequestsUsed: number;
    }
  | { ok: false; op: "media-backup-upload-session"; code: MediaBackupUploadRefusal; detail: string };

export type MediaBackupUploadRefusal =
  | "not-configured"
  | "token"
  | "destination"
  | "layout"
  | "request-fenced"
  | "request-cleanup-busy"
  | "request-pinned"
  | "folder-busy"
  | "session"
  | "budget";

function uploadRefusal(code: MediaBackupUploadRefusal, detail: string): MediaBackupUploadSessionResult {
  return { ok: false, op: "media-backup-upload-session", code, detail };
}

/** The file name and marks of a new file: built here from the validated params only. */
export function backupFileIdentity(params: MediaBackupUploadSessionParams): { name: string; appProperties: Record<string, string> } {
  const stem = backupFileStem(params.slug, params.captureStartedAt, params.requestId);
  const appProperties: Record<string, string> = {
    [DRIVE_PROPERTY_KIND]: params.kind,
    [DRIVE_PROPERTY_REQUEST]: params.requestId,
    [DRIVE_PROPERTY_SITE]: params.siteId,
    [DRIVE_PROPERTY_RETENTION_DAYS]: String(params.retentionDays),
  };
  let name: string;
  if (params.kind === "part") {
    const partIndex = params.partIndex as number;
    name = partFileName(stem, partIndex);
    appProperties[DRIVE_PROPERTY_PART] = String(partIndex);
  } else if (params.kind === "manifest") {
    name = manifestFileName(stem);
    appProperties[DRIVE_PROPERTY_GENERATION_KIND] = params.generationKind as string;
  } else {
    name = fullArchiveFileName(stem, params.archiveDate as string);
  }
  return { name, appProperties };
}

function generationDateNames(captureStartedAt: string): { year: string; month: string; day: string } {
  const started = new Date(captureStartedAt);
  return {
    year: String(started.getUTCFullYear()).padStart(4, "0"),
    month: String(started.getUTCMonth() + 1).padStart(2, "0"),
    day: String(started.getUTCDate()).padStart(2, "0"),
  };
}

type FolderStep = { ok: true; folder: DriveFileMeta } | { ok: false; code: MediaBackupUploadRefusal; detail: string };

/**
 * Find the marked folder `name` of `level` directly in `parentId`, or create it with the writer. The lookup is by
 * parent, name and type (not the appProperties index, which can miss files: orchestrator#427); the marks are checked
 * here. When two runs raced and both created one, every run picks the lowest id, like the runner.
 */
async function resolveLayoutFolder(
  budget: RequestBudget,
  token: string,
  sharedDriveId: string,
  parentId: string,
  name: string,
  marks: Record<string, string>,
): Promise<FolderStep> {
  const query = [
    `${driveQueryLiteral(parentId)} in parents`,
    `name = ${driveQueryLiteral(name)}`,
    `mimeType = ${driveQueryLiteral(DRIVE_FOLDER_MIME_TYPE)}`,
    "trashed = false",
  ].join(" and ");
  const listed = await listDriveFiles(budget, token, sharedDriveId, query, 20);
  if (listed.kind !== "listed") {
    return { ok: false, code: "layout", detail: `the ${marks[DRIVE_PROPERTY_FOLDER_LEVEL]} folder lookup failed: ${listed.detail}` };
  }
  // A partial listing could hide the folder every other run picks, so this run would start a second copy.
  if (listed.more) {
    return { ok: false, code: "layout", detail: `the ${marks[DRIVE_PROPERTY_FOLDER_LEVEL]} folder lookup found more than one page of folders` };
  }
  const marked = listed.files.filter((folder) => {
    if (folder.trashed || folder.driveId !== sharedDriveId || folder.parents.length !== 1 || folder.parents[0] !== parentId) {
      return false;
    }
    for (const [key, value] of Object.entries(marks)) {
      if (folder.appProperties[key] !== value) {
        return false;
      }
    }
    return true;
  });
  marked.sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  const existing = marked[0];
  if (existing !== undefined) {
    return { ok: true, folder: existing };
  }
  const created = await driveCall(budget, token, "POST", `${DRIVE_API}/files?supportsAllDrives=true&fields=id,name,mimeType,appProperties,parents,driveId,trashed`, {
    headers: { "content-type": "application/json; charset=UTF-8" },
    body: JSON.stringify({ name, mimeType: DRIVE_FOLDER_MIME_TYPE, parents: [parentId], appProperties: marks }),
  });
  if (created.kind === "budget") {
    return { ok: false, code: "budget", detail: describeDriveAnswer(created) };
  }
  if (created.kind !== "answered" || created.status !== 200) {
    return { ok: false, code: "layout", detail: `creating the ${marks[DRIVE_PROPERTY_FOLDER_LEVEL]} folder answered ${describeDriveAnswer(created)}` };
  }
  const folder = parseDriveFile(created.body);
  if (folder === null) {
    return { ok: false, code: "layout", detail: "Drive answered a folder create without an id" };
  }
  return { ok: true, folder };
}

/** A session URL is used only when it is an https URL on Google's upload host and path, with an upload id. */
function isDriveUploadSessionUrl(location: string | null): location is string {
  if (location === null) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(location);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" || url.host !== DRIVE_UPLOAD_SESSION_HOST) {
    return false;
  }
  if (!url.pathname.startsWith("/upload/drive/v3/files")) {
    return false;
  }
  return url.searchParams.has("upload_id");
}

type SessionRecordStep =
  | { outcome: "recorded" }
  | { outcome: "pinned-elsewhere"; dayFolderId: string }
  | { outcome: "refused"; code: MediaBackupUploadRefusal; detail: string };

/** Record one session in the site's Durable Object, inside the op's budget and deadline. */
async function recordUploadSession(
  budget: RequestBudget,
  env: Env,
  params: MediaBackupUploadSessionParams,
  folderIds: string[],
  nowMs: number,
): Promise<SessionRecordStep> {
  if (!budget.take()) {
    return { outcome: "refused", code: "budget", detail: "the op's subrequest or time budget ran out" };
  }
  const stem = backupFileStem(params.slug, params.captureStartedAt, params.requestId);
  const recorded = await budget.untilDeadline<MediaBackupSessionRecordOutcome>(
    siteStore(env, params.siteId).mediaBackupRecordSession(
      params.requestId,
      params.kind === "manifest",
      folderIds,
      stem,
      nowMs + UPLOAD_SESSION_RECORD_MS,
    ),
  );
  if (recorded === DEADLINE_PASSED) {
    return { outcome: "refused", code: "budget", detail: "the op's wall time ran out while the session was recorded: ask for the session again" };
  }
  if (recorded.outcome === "recorded") {
    return { outcome: "recorded" };
  }
  if (recorded.outcome === "pinned-elsewhere") {
    return { outcome: "pinned-elsewhere", dayFolderId: recorded.dayFolderId };
  }
  if (recorded.outcome === "stem-mismatch") {
    return {
      outcome: "refused",
      code: "request-pinned",
      detail: "an earlier session of this request used another slug or capture start: every file of a request must share one name stem",
    };
  }
  if (recorded.outcome === "request-fenced") {
    return { outcome: "refused", code: "request-fenced", detail: "a failed-request cleanup has run for this request: it gets no new upload session" };
  }
  if (recorded.outcome === "request-cleanup-busy") {
    return {
      outcome: "refused",
      code: "request-cleanup-busy",
      detail: "a cleanup of this request is running: ask for the manifest session again in a minute",
    };
  }
  return { outcome: "refused", code: "folder-busy", detail: "a layout folder of this file is being deleted: ask for the session again in a minute" };
}

type PinnedFolders = { ok: true; folderIds: string[] } | { ok: false; code: MediaBackupUploadRefusal; detail: string };

/**
 * The day, month and year folder ids of the request's pinned day folder, after the writer read them: the pinned
 * folder must still be a live, marked day folder of the signed site and cell in the pinned layout, for the request's
 * own date. Anything else is a refusal, never a second folder for the request.
 */
async function pinnedLayoutFolders(
  budget: RequestBudget,
  token: string,
  params: MediaBackupUploadSessionParams,
  dayFolderId: string,
  date: { year: string; month: string; day: string },
): Promise<PinnedFolders> {
  const pinnedRefusal = (reason: string): PinnedFolders => ({
    ok: false,
    code: "request-pinned",
    detail: `an earlier session of this request uses another day folder, and ${reason}`,
  });
  const lookup = await getDriveFile(budget, token, dayFolderId);
  if (lookup.kind === "unknown") {
    if (lookup.outOfBudget) {
      return { ok: false, code: "budget", detail: "the op's subrequest or time budget ran out" };
    }
    return pinnedRefusal(`it could not be read: ${lookup.detail}`);
  }
  if (lookup.kind === "not-found") {
    return pinnedRefusal("it is not visible to the writer");
  }
  const layout = new LayoutCheck(budget, token, {
    sharedDriveId: params.sharedDriveId,
    folderId: params.folderId,
    siteId: params.siteId,
    cellId: params.cellId,
  });
  const placement = await layout.placementOfFolder(lookup.file, "day");
  if (placement.kind === "unknown" && placement.outOfBudget) {
    return { ok: false, code: "budget", detail: "the op's subrequest or time budget ran out" };
  }
  if (placement.kind !== "nested") {
    let reason = "it is not in the pinned layout";
    if (placement.kind === "outside") {
      reason = placement.reason;
    }
    if (placement.kind === "unknown") {
      reason = placement.detail;
    }
    return pinnedRefusal(`it cannot be used: ${reason}`);
  }
  // placementOfFolder lists the folders nearest first: day, month, year, site, cell.
  const [day, month, year] = placement.folders;
  if (day === undefined || month === undefined || year === undefined) {
    return pinnedRefusal("its folder chain is incomplete");
  }
  if (day.name !== date.day || month.name !== date.month || year.name !== date.year) {
    return pinnedRefusal("it is not the folder of the request's capture date");
  }
  return { ok: true, folderIds: [day.id, month.id, year.id] };
}

/**
 * One resumable upload session for ONE NEW file. The session is a files.create (POST), never an update: Drive gives it
 * a new file id at completion, and a completed session cannot change the file (live proof o1: content, name and marks
 * unchanged after four overwrite attempts). The Worker never sends createdTime, a file id or an endpoint from the job.
 */
export async function actuateMediaBackupUploadSession(
  params: MediaBackupUploadSessionParams,
  env: Env,
  context?: ActuateContext,
): Promise<MediaBackupUploadSessionResult> {
  const limits = readMediaBackupLimits(env);
  if (!limits.ok) {
    return uploadRefusal("not-configured", limits.detail);
  }
  const writer = readWriterKey(env);
  if (!writer.ok) {
    return uploadRefusal("not-configured", writer.detail);
  }
  const budget = opBudget(limits.limits, context);
  const token = await mintToken(budget, writer.key, GOOGLE_SCOPE_DRIVE_FULL);
  if (token === null) {
    return uploadRefusal("token", MINT_FAILURE_DETAIL);
  }

  // A configured folder must be a live folder in the signed Shared Drive: else the layout would land elsewhere.
  if (params.folderId !== null) {
    const top = await getDriveFile(budget, token, params.folderId);
    if (top.kind !== "found") {
      let detail = "it is not visible to the writer";
      if (top.kind === "unknown") {
        detail = top.detail;
      }
      return uploadRefusal("destination", `the configured folder cannot be used: ${detail}`);
    }
    const folder = top.file;
    if (folder.driveId !== params.sharedDriveId || folder.mimeType !== DRIVE_FOLDER_MIME_TYPE || folder.trashed) {
      return uploadRefusal("destination", "the configured folder is not a live folder in the signed Shared Drive");
    }
  }

  const date = generationDateNames(params.captureStartedAt);
  const levels: Array<{ level: DriveFolderLevel; name: string; extra: Record<string, string> }> = [
    { level: "cell", name: params.cellSlug, extra: { [DRIVE_PROPERTY_CELL]: params.cellId } },
    { level: "site", name: params.slug, extra: { [DRIVE_PROPERTY_SITE]: params.siteId } },
    { level: "year", name: date.year, extra: {} },
    { level: "month", name: date.month, extra: {} },
    { level: "day", name: date.day, extra: {} },
  ];
  let parentId = layoutTopId(params);
  // Day first: the Durable Object pins the request to the first id (its day folder).
  const prunableFolderIds: string[] = [];
  for (const level of levels) {
    const marks = { [DRIVE_PROPERTY_KIND]: DRIVE_KIND_FOLDER, [DRIVE_PROPERTY_FOLDER_LEVEL]: level.level, ...level.extra };
    const step = await resolveLayoutFolder(budget, token, params.sharedDriveId, parentId, level.name, marks);
    if (!step.ok) {
      return uploadRefusal(step.code, step.detail);
    }
    parentId = step.folder.id;
    if (level.level === "year" || level.level === "month" || level.level === "day") {
      prunableFolderIds.unshift(step.folder.id);
    }
  }

  // Record the session BEFORE Google issues it: a cleanup or a folder delete that runs after this sees it.
  const nowMs = Date.now();
  let recorded = await recordUploadSession(budget, env, params, prunableFolderIds, nowMs);
  if (recorded.outcome === "pinned-elsewhere") {
    // An earlier session of this request uses another day folder (two first sessions raced and each created a copy
    // of a missing folder). Every file of a request must sit in one folder, so this file joins the pinned one.
    const pinned = await pinnedLayoutFolders(budget, token, params, recorded.dayFolderId, date);
    if (!pinned.ok) {
      return uploadRefusal(pinned.code, pinned.detail);
    }
    parentId = recorded.dayFolderId;
    recorded = await recordUploadSession(budget, env, params, pinned.folderIds, nowMs);
  }
  if (recorded.outcome === "pinned-elsewhere") {
    return uploadRefusal("request-pinned", "the request's pinned day folder changed while the session was recorded: ask for the session again");
  }
  if (recorded.outcome === "refused") {
    return uploadRefusal(recorded.code, recorded.detail);
  }

  const identity = backupFileIdentity(params);
  const started = await driveCall(
    budget,
    token,
    "POST",
    `${DRIVE_UPLOAD_API}/files?uploadType=resumable&supportsAllDrives=true&fields=id,name,size,md5Checksum,sha256Checksum,appProperties,parents,driveId,trashed`,
    {
      headers: {
        "content-type": "application/json; charset=UTF-8",
        "x-upload-content-type": "application/octet-stream",
        "x-upload-content-length": String(params.sizeBytes),
      },
      body: JSON.stringify({ name: identity.name, parents: [parentId], appProperties: identity.appProperties }),
    },
  );
  if (started.kind === "budget") {
    return uploadRefusal("budget", describeDriveAnswer(started));
  }
  if (started.kind !== "answered" || started.status !== 200) {
    return uploadRefusal("session", `starting the upload session answered ${describeDriveAnswer(started)}`);
  }
  if (!isDriveUploadSessionUrl(started.location)) {
    return uploadRefusal("session", "Drive answered the session start without a Google upload URL");
  }
  return {
    ok: true,
    op: "media-backup-upload-session",
    uploadUrl: started.location,
    expiresAt: new Date(nowMs + UPLOAD_SESSION_LIFETIME_MS).toISOString(),
    name: identity.name,
    parentId,
    appProperties: identity.appProperties,
    sizeBytes: params.sizeBytes,
    subrequestsUsed: budget.subrequestsUsed,
  };
}

// ── media-backup-delete ────────────────────────────────────────────────────────────────────────────────────────────

export type MediaBackupKeptCode =
  | "batch-limit"
  | "budget"
  | "unreadable"
  | "not-in-destination"
  | "marks"
  | "trashed"
  | "target-manifest"
  | "witness"
  | "retention"
  | "manifest-exists"
  | "manifest-session-live"
  | "cleanup-busy"
  | "incomplete-listing"
  | "no-kept-copy"
  | "session-live"
  | "not-empty"
  | "protected-folder"
  | "files-remain"
  | "delete-refused"
  | "still-visible";

export interface MediaBackupTargetResult {
  id: string;
  /** deleted: Drive answered 204. gone: the deleter's own read shows it is not in the Shared Drive. kept: anything else. */
  outcome: "deleted" | "gone" | "kept";
  code: MediaBackupKeptCode | null;
  reason: string | null;
}

export type MediaBackupDeleteResult =
  | {
      ok: true;
      op: "media-backup-delete";
      mode: "generation";
      /** True when every target and the manifest are deleted or gone. */
      complete: boolean;
      results: MediaBackupTargetResult[];
      manifest: MediaBackupTargetResult;
      /** Null when the guards stopped before the retention was known. */
      retention: { requiredDays: number; witnessCompletedAt: string; eligibleAt: string } | null;
      subrequestsUsed: number;
    }
  | {
      ok: true;
      op: "media-backup-delete";
      mode: "request" | "folder";
      complete: boolean;
      results: MediaBackupTargetResult[];
      subrequestsUsed: number;
    }
  | { ok: false; op: "media-backup-delete"; mode: MediaBackupDeleteParams["mode"]; code: "not-configured" | "token" | "deleter-access"; detail: string };

function kept(id: string, code: MediaBackupKeptCode, reason: string): MediaBackupTargetResult {
  return { id, outcome: "kept", code, reason };
}

function gone(id: string): MediaBackupTargetResult {
  return { id, outcome: "gone", code: null, reason: null };
}

function isSettled(result: MediaBackupTargetResult): boolean {
  return result.outcome === "deleted" || result.outcome === "gone";
}

/** The batch: the first `maxTargets` ids are worked on; the rest are kept, so a retry can name them again. */
function splitBatch(ids: string[], maxTargets: number): { batch: string[]; overflow: MediaBackupTargetResult[] } {
  const batch = ids.slice(0, maxTargets);
  const overflow = ids.slice(maxTargets).map((id) => kept(id, "batch-limit", `over this Worker's batch limit of ${maxTargets}; send it again`));
  return { batch, overflow };
}

/**
 * The deleter must SEE the Shared Drive as a Manager (canDeleteChildren) and, when one is configured, the configured
 * folder. Only then does a 404 to the deleter mean "not in the Shared Drive" and not "not visible to this identity".
 */
async function checkDeleterAccess(budget: RequestBudget, token: string, params: MediaBackupDeleteParams): Promise<string | null> {
  const drive = await driveCall(budget, token, "GET", `${DRIVE_API}/drives/${encodeURIComponent(params.sharedDriveId)}?fields=id,capabilities`);
  if (drive.kind !== "answered" || drive.status !== 200) {
    return `the deleter cannot read the signed Shared Drive (${describeDriveAnswer(drive)})`;
  }
  const body = drive.body as { id?: unknown; capabilities?: { canDeleteChildren?: unknown } } | null;
  if (body === null || body.id !== params.sharedDriveId) {
    return "the Shared Drive answer does not name the signed Shared Drive";
  }
  if (body.capabilities?.canDeleteChildren !== true) {
    return "the deleter may not permanently delete in the signed Shared Drive: give its service account the Manager role";
  }
  if (params.folderId === null) {
    return null;
  }
  const folder = await getDriveFile(budget, token, params.folderId);
  if (folder.kind !== "found") {
    return "the deleter cannot see the configured folder";
  }
  if (folder.file.driveId !== params.sharedDriveId || folder.file.mimeType !== DRIVE_FOLDER_MIME_TYPE || folder.file.trashed) {
    return "the configured folder is not a live folder in the signed Shared Drive";
  }
  return null;
}

/**
 * The permanent delete of an item whose guards passed. 204 is deleted. A 404 is not success by itself: the deleter
 * reads the item again, and only a second 404 (with the drive access proven) is gone. A delete never goes to trash.
 */
async function deleteCheckedItem(budget: RequestBudget, token: string, id: string): Promise<MediaBackupTargetResult> {
  const answer = await driveCall(budget, token, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(id)}?supportsAllDrives=true`);
  if (answer.kind === "budget") {
    return kept(id, "budget", "the op's budget ran out before the delete");
  }
  if (answer.kind === "answered" && answer.status === 204) {
    return { id, outcome: "deleted", code: null, reason: null };
  }
  if (answer.kind !== "answered" || answer.status !== 404) {
    return kept(id, "delete-refused", `the delete answered ${describeDriveAnswer(answer)}`);
  }
  const after = await getDriveFile(budget, token, id);
  if (after.kind === "not-found") {
    return gone(id);
  }
  if (after.kind === "found") {
    return kept(id, "still-visible", "the delete answered 404, but the deleter still sees the item");
  }
  return kept(id, "unreadable", `the delete answered 404 and the read after it failed: ${after.detail}`);
}

/** An unknown read is "budget" when the budget stopped it, else "unreadable". Neither is proof of anything. */
function unknownCode(outOfBudget: boolean): MediaBackupKeptCode {
  if (outOfBudget) {
    return "budget";
  }
  return "unreadable";
}

function placementProblem(placement: Placement): { code: MediaBackupKeptCode; reason: string } | null {
  if (placement.kind === "flat" || placement.kind === "nested") {
    return null;
  }
  if (placement.kind === "unknown") {
    return { code: unknownCode(placement.outOfBudget), reason: placement.detail };
  }
  return { code: "not-in-destination", reason: placement.reason };
}

/** The marks every own backup file of `requestId` carries. Null when they hold; the reason when they do not. */
function backupFileMarkProblem(file: DriveFileMeta, siteId: string, requestId: string, allowedKinds: readonly string[]): string | null {
  if (file.mimeType === DRIVE_FOLDER_MIME_TYPE) {
    return "it is a folder";
  }
  const kind = file.appProperties[DRIVE_PROPERTY_KIND];
  if (kind === undefined || !allowedKinds.includes(kind)) {
    return `its kind mark is ${JSON.stringify(kind ?? null)}, not ${allowedKinds.join(" or ")}`;
  }
  if (file.appProperties[DRIVE_PROPERTY_SITE] !== siteId) {
    return "its site mark is not the signed site";
  }
  if (file.appProperties[DRIVE_PROPERTY_REQUEST] !== requestId) {
    return "its request mark is not the request";
  }
  return null;
}

export async function actuateMediaBackupDelete(
  params: MediaBackupDeleteParams,
  env: Env,
  actuateContext?: ActuateContext,
): Promise<MediaBackupDeleteResult> {
  const limits = readMediaBackupLimits(env);
  if (!limits.ok) {
    return { ok: false, op: "media-backup-delete", mode: params.mode, code: "not-configured", detail: limits.detail };
  }
  const deleter = readDeleterKey(env);
  if (!deleter.ok) {
    return { ok: false, op: "media-backup-delete", mode: params.mode, code: "not-configured", detail: deleter.detail };
  }
  const budget = opBudget(limits.limits, actuateContext);
  const token = await mintToken(budget, deleter.key, GOOGLE_SCOPE_DRIVE_FULL);
  if (token === null) {
    return { ok: false, op: "media-backup-delete", mode: params.mode, code: "token", detail: MINT_FAILURE_DETAIL };
  }
  const accessProblem = await checkDeleterAccess(budget, token, params);
  if (accessProblem !== null) {
    return { ok: false, op: "media-backup-delete", mode: params.mode, code: "deleter-access", detail: accessProblem };
  }
  const context: DeleteContext = { env, budget, token, limits: limits.limits, folderLookups: new Map() };
  if (params.mode === "generation") {
    return await deleteGeneration(context, params);
  }
  if (params.mode === "request") {
    return await deleteRequestFiles(context, params);
  }
  return await deleteEmptyFolders(context, params);
}

interface DeleteContext {
  env: Env;
  budget: RequestBudget;
  token: string;
  limits: MediaBackupLimits;
  folderLookups: FolderLookupCache;
}

// ── generation mode ────────────────────────────────────────────────────────────────────────────────────────────────

type GuardOutcome<T> = { ok: true; value: T } | { ok: false; code: MediaBackupKeptCode; reason: string };

/** The target manifest: a live manifest of the signed site in the pinned layout (the signed cell where nested). */
async function checkTargetManifest(params: MediaBackupDeleteGenerationParams, layout: LayoutCheck, manifest: DriveFileMeta): Promise<GuardOutcome<string>> {
  if (manifest.mimeType === DRIVE_FOLDER_MIME_TYPE || manifest.appProperties[DRIVE_PROPERTY_KIND] !== DRIVE_KIND_MANIFEST) {
    return { ok: false, code: "target-manifest", reason: "the target is not marked as a manifest" };
  }
  if (manifest.appProperties[DRIVE_PROPERTY_SITE] !== params.siteId) {
    return { ok: false, code: "target-manifest", reason: "the target manifest's site mark is not the signed site" };
  }
  const requestId = manifest.appProperties[DRIVE_PROPERTY_REQUEST];
  if (requestId === undefined || requestId === "") {
    return { ok: false, code: "target-manifest", reason: "the target manifest carries no request mark" };
  }
  if (manifest.trashed) {
    return { ok: false, code: "trashed", reason: "the target manifest is in the trash" };
  }
  const problem = placementProblem(await layout.placementOfFile(manifest));
  if (problem !== null) {
    return { ok: false, code: problem.code, reason: `the target manifest: ${problem.reason}` };
  }
  if (manifest.createdTimeMs === null) {
    return { ok: false, code: "target-manifest", reason: "Drive gave no createdTime for the target manifest" };
  }
  return { ok: true, value: requestId };
}

/** dyRetentionDays of the target: absent on a legacy file (the floor applies), a whole number otherwise. */
function targetRetentionDays(manifest: DriveFileMeta): GuardOutcome<number | null> {
  const raw = manifest.appProperties[DRIVE_PROPERTY_RETENTION_DAYS];
  if (raw === undefined) {
    return { ok: true, value: null };
  }
  if (!/^[0-9]{1,4}$/.test(raw) || Number(raw) < 1 || Number(raw) > MEDIA_BACKUP_RETENTION_DAYS_MAX) {
    return { ok: false, code: "target-manifest", reason: "the target manifest's dyRetentionDays mark is not a whole number of days" };
  }
  return { ok: true, value: Number(raw) };
}

/**
 * The generation kind of a legacy witness, from its own header line: version 1 is always full; version 2 names its
 * kind. Any doubt is a refusal. A dyKind mark, when present, decides without the read.
 */
async function witnessIsFull(context: DeleteContext, witness: DriveFileMeta, siteId: string, witnessRequestId: string): Promise<GuardOutcome<true>> {
  const mark = witness.appProperties[DRIVE_PROPERTY_GENERATION_KIND];
  if (mark !== undefined) {
    if (mark === "full") {
      return { ok: true, value: true };
    }
    return { ok: false, code: "witness", reason: `the witness is a ${JSON.stringify(mark)} generation, not a full one` };
  }
  const line = await readFirstLine(context.budget, context.token, witness.id);
  if (line === null) {
    return { ok: false, code: "witness", reason: "the witness has no dyKind mark and its header line could not be read" };
  }
  let header: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(line) as unknown;
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      header = parsed as Record<string, unknown>;
    }
  } catch {
    header = null;
  }
  if (header === null || header.type !== "header" || header.format !== MANIFEST_FORMAT) {
    return { ok: false, code: "witness", reason: "the witness has no dyKind mark and its first line is not a manifest header" };
  }
  if (header.siteId !== siteId || header.requestId !== witnessRequestId) {
    return { ok: false, code: "witness", reason: "the witness header names another site or request than its marks" };
  }
  if (header.version === 1 && header.kind === undefined) {
    return { ok: true, value: true };
  }
  if (header.version === 2 && header.kind === "full") {
    return { ok: true, value: true };
  }
  return { ok: false, code: "witness", reason: "the witness header does not show a full generation" };
}

/**
 * The witness: a different, newer, completed FULL manifest of the same site in the same destination (any cell folder
 * of the site: a site can move cells). createdTime is its completion time (live proof t1: Drive sets it when the last
 * chunk lands, not at the session start), and an unfinished session has no file at all (proof u4, u8).
 */
async function checkWitness(
  context: DeleteContext,
  params: MediaBackupDeleteGenerationParams,
  target: DriveFileMeta,
  targetRequestId: string,
): Promise<GuardOutcome<DriveFileMeta>> {
  const lookup = await getDriveFile(context.budget, context.token, params.witnessManifestFileId);
  if (lookup.kind === "not-found") {
    return { ok: false, code: "witness", reason: "the witness manifest is not in the Shared Drive" };
  }
  if (lookup.kind === "unknown") {
    return { ok: false, code: unknownCode(lookup.outOfBudget), reason: `the witness manifest could not be read: ${lookup.detail}` };
  }
  const witness = lookup.file;
  if (witness.trashed) {
    return { ok: false, code: "witness", reason: "the witness manifest is in the trash" };
  }
  if (witness.mimeType === DRIVE_FOLDER_MIME_TYPE || witness.appProperties[DRIVE_PROPERTY_KIND] !== DRIVE_KIND_MANIFEST) {
    return { ok: false, code: "witness", reason: "the witness is not marked as a manifest" };
  }
  if (witness.appProperties[DRIVE_PROPERTY_SITE] !== params.siteId) {
    return { ok: false, code: "witness", reason: "the witness belongs to another site" };
  }
  const witnessRequestId = witness.appProperties[DRIVE_PROPERTY_REQUEST];
  if (witnessRequestId === undefined || witnessRequestId === "" || witnessRequestId === targetRequestId) {
    return { ok: false, code: "witness", reason: "the witness is not a manifest of another request" };
  }
  if (witness.size === null || witness.size <= 0 || witness.md5Checksum === null) {
    return { ok: false, code: "witness", reason: "the witness has no completed content" };
  }
  if (witness.createdTimeMs === null || target.createdTimeMs === null || witness.createdTimeMs <= target.createdTimeMs) {
    return { ok: false, code: "witness", reason: "the witness did not complete after the target" };
  }
  // Any marked cell folder of the site: a site that moved cells keeps writing its new generations under the new cell.
  const witnessLayout = new LayoutCheck(
    context.budget,
    context.token,
    { sharedDriveId: params.sharedDriveId, folderId: params.folderId, siteId: params.siteId, cellId: null },
    context.folderLookups,
  );
  const problem = placementProblem(await witnessLayout.placementOfFile(witness));
  if (problem !== null) {
    let code: MediaBackupKeptCode = "witness";
    if (problem.code === "unreadable" || problem.code === "budget") {
      code = problem.code;
    }
    return { ok: false, code, reason: `the witness: ${problem.reason}` };
  }
  const full = await witnessIsFull(context, witness, params.siteId, witnessRequestId);
  if (!full.ok) {
    return full;
  }
  return { ok: true, value: witness };
}

/** One own file of the target generation: a part or full-archive copy of its request, in the pinned layout. */
async function deleteGenerationFile(context: DeleteContext, params: MediaBackupDeleteGenerationParams, layout: LayoutCheck, requestId: string, id: string): Promise<MediaBackupTargetResult> {
  const lookup = await getDriveFile(context.budget, context.token, id);
  if (lookup.kind === "not-found") {
    return gone(id);
  }
  if (lookup.kind === "unknown") {
    return kept(id, unknownCode(lookup.outOfBudget), lookup.detail);
  }
  const file = lookup.file;
  if (file.trashed) {
    return kept(id, "trashed", "it is in the trash");
  }
  const markProblem = backupFileMarkProblem(file, params.siteId, requestId, [DRIVE_KIND_PART, DRIVE_KIND_FULL_ARCHIVE]);
  if (markProblem !== null) {
    return kept(id, "marks", markProblem);
  }
  const problem = placementProblem(await layout.placementOfFile(file));
  if (problem !== null) {
    return kept(id, problem.code, problem.reason);
  }
  return await deleteCheckedItem(context.budget, context.token, id);
}

/**
 * Before the manifest goes: no own part or full-archive copy of its request may remain next to it. The listing is by
 * parent and name, not the appProperties index (which can miss files, orchestrator#427). Every file of a generation
 * starts with the manifest's stem (`media-<slug>-<start>-<request>`), and Drive's `name contains` matches from the
 * start of a name, so the stem finds them all. Trashed files count too.
 */
async function generationFilesRemain(context: DeleteContext, params: MediaBackupDeleteGenerationParams, manifest: DriveFileMeta, requestId: string): Promise<string | null> {
  const manifestSuffix = "-manifest.jsonl";
  if (!manifest.name.endsWith(manifestSuffix) || !manifest.name.endsWith(`-${requestId}${manifestSuffix}`)) {
    return "the manifest's name is not a manifest name of its request, so the folder cannot be checked for its files";
  }
  const stem = manifest.name.slice(0, manifest.name.length - manifestSuffix.length);
  const parentId = manifest.parents[0] as string;
  const query = `${driveQueryLiteral(parentId)} in parents and name contains ${driveQueryLiteral(stem)}`;
  const listed = await listDriveFiles(context.budget, context.token, params.sharedDriveId, query, 100);
  if (listed.kind !== "listed") {
    return `the folder listing before the manifest delete failed: ${listed.detail}`;
  }
  if (listed.more) {
    return "the folder holds more files of the generation than one listing shows";
  }
  for (const file of listed.files) {
    if (file.id === manifest.id) {
      continue;
    }
    const kind = file.appProperties[DRIVE_PROPERTY_KIND];
    const ownFile = file.appProperties[DRIVE_PROPERTY_REQUEST] === requestId && (kind === DRIVE_KIND_PART || kind === DRIVE_KIND_FULL_ARCHIVE);
    if (ownFile || stemOfRequestFile(file.name, requestId) !== null) {
      return `file ${file.id} of the generation is still in its folder`;
    }
  }
  return null;
}

async function deleteGeneration(context: DeleteContext, params: MediaBackupDeleteGenerationParams): Promise<MediaBackupDeleteResult> {
  const { batch, overflow } = splitBatch(params.fileIds, context.limits.maxTargets);
  const finish = (
    results: MediaBackupTargetResult[],
    manifest: MediaBackupTargetResult,
    retention: { requiredDays: number; witnessCompletedAt: string; eligibleAt: string } | null,
  ): MediaBackupDeleteResult => {
    const all = [...results, ...overflow];
    return {
      ok: true,
      op: "media-backup-delete",
      mode: "generation",
      complete: all.every(isSettled) && isSettled(manifest),
      results: all,
      manifest,
      retention,
      subrequestsUsed: context.budget.subrequestsUsed,
    };
  };
  const keepAll = (code: MediaBackupKeptCode, reason: string, retention: { requiredDays: number; witnessCompletedAt: string; eligibleAt: string } | null = null) =>
    finish(
      batch.map((id) => kept(id, code, reason)),
      kept(params.manifestFileId, code, reason),
      retention,
    );

  const targetLookup = await getDriveFile(context.budget, context.token, params.manifestFileId);
  if (targetLookup.kind === "unknown") {
    return keepAll(unknownCode(targetLookup.outOfBudget), `the target manifest could not be read: ${targetLookup.detail}`);
  }
  if (targetLookup.kind === "not-found") {
    // The manifest goes last, so it is gone only when someone removed it. A file still there cannot be checked against
    // it and stays; a file that is gone is reported gone, so a finished prune converges.
    const results: MediaBackupTargetResult[] = [];
    for (const id of batch) {
      const lookup = await getDriveFile(context.budget, context.token, id);
      if (lookup.kind === "not-found") {
        results.push(gone(id));
      } else if (lookup.kind === "found") {
        results.push(kept(id, "target-manifest", "the target manifest is gone, so this file cannot be checked against it"));
      } else {
        results.push(kept(id, unknownCode(lookup.outOfBudget), lookup.detail));
      }
    }
    return finish(results, gone(params.manifestFileId), null);
  }
  const target = targetLookup.file;
  const layout = new LayoutCheck(context.budget, context.token, {
    sharedDriveId: params.sharedDriveId,
    folderId: params.folderId,
    siteId: params.siteId,
    cellId: params.cellId,
  }, context.folderLookups);
  const targetCheck = await checkTargetManifest(params, layout, target);
  if (!targetCheck.ok) {
    return keepAll(targetCheck.code, targetCheck.reason);
  }
  const requestId = targetCheck.value;
  const retentionMark = targetRetentionDays(target);
  if (!retentionMark.ok) {
    return keepAll(retentionMark.code, retentionMark.reason);
  }
  const witnessCheck = await checkWitness(context, params, target, requestId);
  if (!witnessCheck.ok) {
    return keepAll(witnessCheck.code, witnessCheck.reason);
  }
  const witness = witnessCheck.value;
  let requiredDays = context.limits.retentionFloorDays;
  if (retentionMark.value !== null && retentionMark.value > requiredDays) {
    requiredDays = retentionMark.value;
  }
  const witnessCompletedMs = witness.createdTimeMs as number;
  const eligibleMs = witnessCompletedMs + requiredDays * DAY_MS;
  const retention = {
    requiredDays,
    witnessCompletedAt: new Date(witnessCompletedMs).toISOString(),
    eligibleAt: new Date(eligibleMs).toISOString(),
  };
  if (Date.now() < eligibleMs) {
    return keepAll("retention", `the generation is kept until ${retention.eligibleAt}: ${requiredDays} days after the witness completed`, retention);
  }

  const results: MediaBackupTargetResult[] = [];
  for (const id of batch) {
    results.push(await deleteGenerationFile(context, params, layout, requestId, id));
  }
  if (!params.deleteManifest) {
    return finish(results, kept(params.manifestFileId, "files-remain", "the call did not ask for the manifest (deleteManifest is false)"), retention);
  }
  if (overflow.length > 0 || !results.every(isSettled)) {
    return finish(results, kept(params.manifestFileId, "files-remain", "the manifest goes only after every listed file is deleted or gone"), retention);
  }
  const remaining = await generationFilesRemain(context, params, target, requestId);
  if (remaining !== null) {
    return finish(results, kept(params.manifestFileId, "files-remain", remaining), retention);
  }
  const manifestResult = await deleteCheckedItem(context.budget, context.token, params.manifestFileId);
  return finish(results, manifestResult, retention);
}

// ── request mode ───────────────────────────────────────────────────────────────────────────────────────────────────

type CachedCheck = Promise<{ ok: true } | { ok: false; code: MediaBackupKeptCode; reason: string }>;

/** True (as ok:false) when a file named `<stem>-manifest.jsonl` sits in `parentId`, trashed or not. */
async function manifestAbsent(context: DeleteContext, sharedDriveId: string, parentId: string, stem: string): CachedCheck {
  const name = manifestFileName(stem);
  const query = `${driveQueryLiteral(parentId)} in parents and name = ${driveQueryLiteral(name)}`;
  const listed = await listDriveFiles(context.budget, context.token, sharedDriveId, query, 10);
  if (listed.kind !== "listed") {
    return { ok: false, code: unknownCode(listed.outOfBudget), reason: `the manifest lookup failed: ${listed.detail}` };
  }
  if (listed.files.length > 0) {
    return { ok: false, code: "manifest-exists", reason: "the request's manifest is in the same folder: its parts may be published" };
  }
  // An empty page with a next-page token proves nothing: the manifest can be on a later page.
  if (listed.more) {
    console.warn("media-backup-delete: the manifest lookup answered an incomplete listing; the request's files are kept");
    return { ok: false, code: "incomplete-listing", reason: "the manifest lookup answered an incomplete listing, so absence is not proven" };
  }
  return { ok: true };
}

/** duplicate-copy: another live copy with the same name and marks must stay in the folder (not in this call). */
async function keptCopyExists(context: DeleteContext, params: MediaBackupDeleteRequestParams, file: DriveFileMeta): Promise<{ ok: true } | { ok: false; code: MediaBackupKeptCode; reason: string }> {
  const parentId = file.parents[0] as string;
  const query = `${driveQueryLiteral(parentId)} in parents and name = ${driveQueryLiteral(file.name)} and trashed = false`;
  const listed = await listDriveFiles(context.budget, context.token, params.sharedDriveId, query, 20);
  if (listed.kind !== "listed") {
    return { ok: false, code: unknownCode(listed.outOfBudget), reason: `the copy lookup failed: ${listed.detail}` };
  }
  const targets = new Set(params.fileIds);
  for (const sibling of listed.files) {
    if (sibling.id === file.id || targets.has(sibling.id) || sibling.trashed) {
      continue;
    }
    const sameMarks =
      sibling.appProperties[DRIVE_PROPERTY_KIND] === file.appProperties[DRIVE_PROPERTY_KIND] &&
      sibling.appProperties[DRIVE_PROPERTY_REQUEST] === params.requestId &&
      sibling.appProperties[DRIVE_PROPERTY_SITE] === params.siteId &&
      sibling.appProperties[DRIVE_PROPERTY_PART] === file.appProperties[DRIVE_PROPERTY_PART];
    if (sameMarks) {
      return { ok: true };
    }
  }
  return { ok: false, code: "no-kept-copy", reason: "no other copy with the same name and marks stays in the folder" };
}

/** The pinned day folder and name stem of a request, from the site's Durable Object (null for a legacy request). */
interface RequestPin {
  dayFolderId: string | null;
  stem: string | null;
}

/** The manifest check of `stem` in `parentId`, run once per call. */
function cachedManifestCheck(
  context: DeleteContext,
  params: MediaBackupDeleteRequestParams,
  manifestChecks: Map<string, CachedCheck>,
  parentId: string,
  stem: string,
): CachedCheck {
  const cacheKey = `${parentId}/${stem}`;
  let manifestCheck = manifestChecks.get(cacheKey);
  if (manifestCheck === undefined) {
    manifestCheck = manifestAbsent(context, params.sharedDriveId, parentId, stem);
    manifestChecks.set(cacheKey, manifestCheck);
  }
  return manifestCheck;
}

async function deleteRequestFile(
  context: DeleteContext,
  params: MediaBackupDeleteRequestParams,
  layout: LayoutCheck,
  manifestChecks: Map<string, CachedCheck>,
  pin: RequestPin,
  id: string,
): Promise<MediaBackupTargetResult> {
  const lookup = await getDriveFile(context.budget, context.token, id);
  if (lookup.kind === "not-found") {
    return gone(id);
  }
  if (lookup.kind === "unknown") {
    return kept(id, unknownCode(lookup.outOfBudget), lookup.detail);
  }
  const file = lookup.file;
  if (file.trashed) {
    return kept(id, "trashed", "it is in the trash");
  }
  // Never a manifest: request mode removes only parts and full-archive copies.
  const markProblem = backupFileMarkProblem(file, params.siteId, params.requestId, [DRIVE_KIND_PART, DRIVE_KIND_FULL_ARCHIVE]);
  if (markProblem !== null) {
    return kept(id, "marks", markProblem);
  }
  const named = stemOfRequestFile(file.name, params.requestId);
  if (named === null) {
    return kept(id, "marks", "its name is not a part or full-archive name of the request");
  }
  const kind = file.appProperties[DRIVE_PROPERTY_KIND];
  if (kind === DRIVE_KIND_PART && (named.partNumber === null || String(named.partNumber) !== file.appProperties[DRIVE_PROPERTY_PART])) {
    return kept(id, "marks", "its part number and its dyPartIndex mark differ");
  }
  if (kind === DRIVE_KIND_FULL_ARCHIVE && named.partNumber !== null) {
    return kept(id, "marks", "a full-archive copy with a part name");
  }
  const problem = placementProblem(await layout.placementOfFile(file));
  if (problem !== null) {
    return kept(id, problem.code, problem.reason);
  }
  const parentId = file.parents[0] as string;
  const manifestOutcome = await cachedManifestCheck(context, params, manifestChecks, parentId, named.stem);
  if (!manifestOutcome.ok) {
    return kept(id, manifestOutcome.code, manifestOutcome.reason);
  }
  // The request's sessions are pinned to one day folder and one name stem: its manifest, when published, is there.
  // A file somewhere else (an older run, or a copy made before the pin) must not hide a manifest in the pinned folder.
  if (pin.dayFolderId !== null && pin.stem !== null && (pin.dayFolderId !== parentId || pin.stem !== named.stem)) {
    const pinnedOutcome = await cachedManifestCheck(context, params, manifestChecks, pin.dayFolderId, pin.stem);
    if (!pinnedOutcome.ok) {
      return kept(id, pinnedOutcome.code, `the request's pinned folder: ${pinnedOutcome.reason}`);
    }
  }
  if (params.reason === "duplicate-copy") {
    const copy = await keptCopyExists(context, params, file);
    if (!copy.ok) {
      return kept(id, copy.code, copy.reason);
    }
  }
  return await deleteCheckedItem(context.budget, context.token, id);
}

async function deleteRequestFiles(context: DeleteContext, params: MediaBackupDeleteRequestParams): Promise<MediaBackupDeleteResult> {
  const { batch, overflow } = splitBatch(params.fileIds, context.limits.maxTargets);
  const finish = (results: MediaBackupTargetResult[]): MediaBackupDeleteResult => {
    const all = [...results, ...overflow];
    return { ok: true, op: "media-backup-delete", mode: "request", complete: all.every(isSettled), results: all, subrequestsUsed: context.budget.subrequestsUsed };
  };
  // The fence (failed-request) and the hold come before any Drive read: an upload session recorded after it is
  // refused, and one recorded before it is seen here. The hold also makes request cleanups mutually exclusive.
  if (!context.budget.take()) {
    return finish(batch.map((id) => kept(id, "budget", "the op's budget ran out before the cleanup could start")));
  }
  const store = siteStore(context.env, params.siteId);
  const holder = crypto.randomUUID();
  const start = await context.budget.untilDeadline<MediaBackupCleanupStart>(
    store.mediaBackupBeginRequestCleanup(params.requestId, params.reason, holder, context.limits.maxWallMs + HOLD_MARGIN_MS),
  );
  if (start === DEADLINE_PASSED) {
    return finish(batch.map((id) => kept(id, "budget", "the op's wall time ran out before the cleanup could start")));
  }
  if (start.outcome === "manifest-session-live") {
    const until = new Date(start.manifestSessionUntilMs).toISOString();
    const reason = `a manifest upload session of this request can still complete until ${until}; its parts may become a published generation`;
    return finish(batch.map((id) => kept(id, "manifest-session-live", reason)));
  }
  if (start.outcome === "cleanup-busy") {
    const until = new Date(start.cleanupHoldUntilMs).toISOString();
    console.warn("media-backup-delete: another cleanup of the request is running; this call keeps its files");
    const reason = `another cleanup of this request is running (its hold lasts until ${until} at the latest); send the call again later`;
    return finish(batch.map((id) => kept(id, "cleanup-busy", reason)));
  }
  const pin: RequestPin = { dayFolderId: start.pinnedDayFolderId, stem: start.pinnedStem };
  const layout = new LayoutCheck(context.budget, context.token, {
    sharedDriveId: params.sharedDriveId,
    folderId: params.folderId,
    siteId: params.siteId,
    cellId: params.cellId,
  }, context.folderLookups);
  const manifestChecks = new Map<string, CachedCheck>();
  const results: MediaBackupTargetResult[] = [];
  for (const id of batch) {
    results.push(await deleteRequestFile(context, params, layout, manifestChecks, pin, id));
  }
  // Give the hold back, so a retry need not wait. Without budget left the hold simply expires after its wall time.
  if (context.budget.take()) {
    await context.budget.untilDeadline(store.mediaBackupEndRequestCleanup(params.requestId, holder));
  }
  return finish(results);
}

// ── folder mode ────────────────────────────────────────────────────────────────────────────────────────────────────

const PRUNABLE_FOLDER_LEVELS: readonly DriveFolderLevel[] = ["year", "month", "day"];

async function deleteEmptyFolder(context: DeleteContext, params: MediaBackupDeleteFolderParams, layout: LayoutCheck, id: string): Promise<MediaBackupTargetResult> {
  const lookup = await getDriveFile(context.budget, context.token, id);
  if (lookup.kind === "not-found") {
    return gone(id);
  }
  if (lookup.kind === "unknown") {
    return kept(id, unknownCode(lookup.outOfBudget), lookup.detail);
  }
  const folder = lookup.file;
  if (folder.trashed) {
    return kept(id, "trashed", "it is in the trash");
  }
  if (folder.mimeType !== DRIVE_FOLDER_MIME_TYPE || folder.appProperties[DRIVE_PROPERTY_KIND] !== DRIVE_KIND_FOLDER) {
    return kept(id, "marks", "it is not a marked backup folder");
  }
  const level = folder.appProperties[DRIVE_PROPERTY_FOLDER_LEVEL];
  if (level === undefined || !(DRIVE_FOLDER_LEVELS as readonly string[]).includes(level)) {
    return kept(id, "marks", "it has no layout level mark");
  }
  if (!PRUNABLE_FOLDER_LEVELS.includes(level as DriveFolderLevel)) {
    return kept(id, "protected-folder", `a ${level} folder is never removed`);
  }
  const problem = placementProblem(await layout.placementOfFolder(folder, level as DriveFolderLevel));
  if (problem !== null) {
    return kept(id, problem.code, problem.reason);
  }
  if (!context.budget.take()) {
    return kept(id, "budget", "the op's budget ran out before the folder hold");
  }
  const hold = await context.budget.untilDeadline<MediaBackupFolderHold>(
    siteStore(context.env, params.siteId).mediaBackupHoldFolderDelete(id, context.limits.maxWallMs + HOLD_MARGIN_MS),
  );
  if (hold === DEADLINE_PASSED) {
    return kept(id, "budget", "the op's wall time ran out while the folder was held");
  }
  if (hold.outcome === "session-live") {
    return kept(id, "session-live", `an upload session into this folder can still complete until ${new Date(hold.sessionUntilMs).toISOString()}`);
  }
  // Trashed children count: a folder delete would delete them for good.
  const listed = await listDriveFiles(context.budget, context.token, params.sharedDriveId, `${driveQueryLiteral(id)} in parents`, 1);
  if (listed.kind !== "listed") {
    return kept(id, unknownCode(listed.outOfBudget), `the emptiness listing failed: ${listed.detail}`);
  }
  if (listed.files.length > 0 || listed.more) {
    return kept(id, "not-empty", "the folder is not empty (trashed items count)");
  }
  return await deleteCheckedItem(context.budget, context.token, id);
}

async function deleteEmptyFolders(context: DeleteContext, params: MediaBackupDeleteFolderParams): Promise<MediaBackupDeleteResult> {
  const { batch, overflow } = splitBatch(params.folderIds, context.limits.maxTargets);
  const layout = new LayoutCheck(context.budget, context.token, {
    sharedDriveId: params.sharedDriveId,
    folderId: params.folderId,
    siteId: params.siteId,
    cellId: params.cellId,
  }, context.folderLookups);
  const results: MediaBackupTargetResult[] = [];
  for (const id of batch) {
    results.push(await deleteEmptyFolder(context, params, layout, id));
  }
  const all = [...results, ...overflow];
  return { ok: true, op: "media-backup-delete", mode: "folder", complete: all.every(isSettled), results: all, subrequestsUsed: context.budget.subrequestsUsed };
}
