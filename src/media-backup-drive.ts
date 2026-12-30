// agency-orchestrator#274 (doubleyoup#1520): the small Google Drive client of the Worker-owned media backup ops.
//
// WHY its own client: the ops need about eight Drive calls (get, list by parent, create folder, start a resumable
// session, delete, a ranged read, the Shared Drive's capabilities). Every call goes through one budget, so the token
// mint, the nonce-store calls, the parent walks, the witness checks, the listings and the retries of one op all count
// against the same subrequest, batch and wall-time limits (the Workers Free plan allows 50 subrequests per request).
//
// Secrets: a token is only ever placed in an Authorization header here. No function returns, logs or throws a token,
// a Google response body or an upload session URL. A failure carries the HTTP status and Google's reason code only.

/** The Drive endpoints. Fixed: no op takes an endpoint from a caller. */
export const DRIVE_API = "https://www.googleapis.com/drive/v3";
export const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3";
/** The only host a resumable session URL may point at (the live proof saw `www.googleapis.com`). */
export const DRIVE_UPLOAD_SESSION_HOST = "www.googleapis.com";
export const DRIVE_FOLDER_MIME_TYPE = "application/vnd.google-apps.folder";
const FILE_FIELDS = "id,name,mimeType,size,md5Checksum,createdTime,appProperties,parents,driveId,trashed";
const RETRYABLE_STATUSES = [429, 500, 502, 503, 504];
const RATE_LIMIT_REASONS = ["rateLimitExceeded", "userRateLimitExceeded"];
const RETRY_DELAY_MS = 250;
const DRIVE_JSON_MAX_BYTES = 512 * 1024;

// ── the marks (the same names as the runner, orchestrator src/media-backup/capture.ts) ─────────────────────────────

export const DRIVE_PROPERTY_KIND = "dyMediaBackup";
export const DRIVE_PROPERTY_REQUEST = "dyRequestId";
export const DRIVE_PROPERTY_SITE = "dySiteId";
export const DRIVE_PROPERTY_PART = "dyPartIndex";
export const DRIVE_PROPERTY_CELL = "dyCellId";
export const DRIVE_PROPERTY_FOLDER_LEVEL = "dyFolderLevel";
/** agency-orchestrator#274: the retention days of the request, on every new file. */
export const DRIVE_PROPERTY_RETENTION_DAYS = "dyRetentionDays";
/**
 * agency-orchestrator#274: a manifest's GENERATION kind (`full` or `incremental`). Not the same as dyMediaBackup, the
 * FILE kind (`part`, `manifest`, `full-archive`, `folder`).
 */
export const DRIVE_PROPERTY_GENERATION_KIND = "dyKind";
export const DRIVE_KIND_PART = "part";
export const DRIVE_KIND_MANIFEST = "manifest";
export const DRIVE_KIND_FULL_ARCHIVE = "full-archive";
export const DRIVE_KIND_FOLDER = "folder";
/** The layout levels from the top (directly in the configured folder) down to a generation's own day folder. */
export const DRIVE_FOLDER_LEVELS = ["cell", "site", "year", "month", "day"] as const;
export type DriveFolderLevel = (typeof DRIVE_FOLDER_LEVELS)[number];

// ── the budget ─────────────────────────────────────────────────────────────────────────────────────────────────────

/**
 * The subrequest and wall-time budget of one op. `take()` is called before every outbound call (Google's token
 * endpoint, Drive, the nonce store). It refuses once either limit is reached, and the caller then stops and reports
 * what is left as kept.
 */
export class RequestBudget {
  private used: number;

  constructor(
    private readonly maxSubrequests: number,
    private readonly deadlineMs: number,
    alreadyUsed: number,
  ) {
    this.used = alreadyUsed;
  }

  take(): boolean {
    if (this.used >= this.maxSubrequests) {
      return false;
    }
    if (Date.now() >= this.deadlineMs) {
      return false;
    }
    this.used += 1;
    return true;
  }

  get subrequestsUsed(): number {
    return this.used;
  }

  /** An abort signal for one call: it fires at the op's deadline, so a hung call cannot outlast the wall-time limit. */
  callSignal(): AbortSignal {
    const remainingMs = this.deadlineMs - Date.now();
    return AbortSignal.timeout(Math.max(remainingMs, 1));
  }

  /**
   * Wait for `pending` at most until the op's deadline. A call that cannot take an abort signal (a Durable Object
   * call) may still finish later: every caller treats DEADLINE_PASSED as "not known" and keeps its targets.
   */
  async untilDeadline<T>(pending: Promise<T>): Promise<T | typeof DEADLINE_PASSED> {
    const remainingMs = this.deadlineMs - Date.now();
    if (remainingMs <= 0) {
      return DEADLINE_PASSED;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<typeof DEADLINE_PASSED>((resolve) => {
      timer = setTimeout(() => resolve(DEADLINE_PASSED), remainingMs);
    });
    try {
      return await Promise.race([pending, deadline]);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }
}

/** The answer of RequestBudget.untilDeadline when the op's wall time ran out first. */
export const DEADLINE_PASSED: unique symbol = Symbol("deadline-passed");

// ── one Drive call ─────────────────────────────────────────────────────────────────────────────────────────────────

/** The answer of one Drive call. `body` is parsed JSON (or null); `location` and `range` are response headers. */
export type DriveAnswer =
  | { kind: "answered"; status: number; body: unknown; location: string | null }
  | { kind: "budget" }
  | { kind: "unreachable" };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Google's first error reason (`insufficientFilePermissions`, `notFound`, ...), or "" when it gave none. */
export function driveErrorReason(body: unknown): string {
  if (!isPlainObject(body) || !isPlainObject(body.error)) {
    return "";
  }
  const errors = body.error.errors;
  if (!Array.isArray(errors) || errors.length === 0 || !isPlainObject(errors[0])) {
    return "";
  }
  const reason = errors[0].reason;
  if (typeof reason !== "string") {
    return "";
  }
  // A reason is a short camelCase code. Anything else is not echoed.
  if (!/^[A-Za-z]{1,64}$/.test(reason)) {
    return "";
  }
  return reason;
}

/** A log-safe description: the HTTP status and Google's reason code. Never the body. */
export function describeDriveAnswer(answer: DriveAnswer): string {
  if (answer.kind === "budget") {
    return "the op's subrequest or time budget ran out";
  }
  if (answer.kind === "unreachable") {
    return "Google Drive could not be reached";
  }
  const reason = driveErrorReason(answer.body);
  if (reason === "") {
    return `HTTP ${answer.status}`;
  }
  return `HTTP ${answer.status} ${reason}`;
}

async function readJsonCapped(response: Response): Promise<unknown> {
  if (response.body === null) {
    return null;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > DRIVE_JSON_MAX_BYTES) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder().decode(merged);
  if (text.length === 0) {
    return null;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function isRetryable(status: number, body: unknown): boolean {
  if (RETRYABLE_STATUSES.includes(status)) {
    return true;
  }
  return status === 403 && RATE_LIMIT_REASONS.includes(driveErrorReason(body));
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

/**
 * One Drive request with the given token. A 429, a 5xx, Drive's rate-limit 403 or a lost connection is tried once
 * more when the budget allows. The retry costs a subrequest like any other call.
 */
export async function driveCall(
  budget: RequestBudget,
  token: string,
  method: string,
  url: string,
  init: { headers?: Record<string, string>; body?: string } = {},
): Promise<DriveAnswer> {
  const maxAttempts = 2;
  let last: DriveAnswer = { kind: "budget" };
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    if (!budget.take()) {
      return { kind: "budget" };
    }
    const headers: Record<string, string> = { ...(init.headers ?? {}), authorization: `Bearer ${token}` };
    let response: Response;
    try {
      response = await fetch(url, { method, headers, body: init.body, redirect: "manual", signal: budget.callSignal() });
    } catch {
      last = { kind: "unreachable" };
      if (attempt < maxAttempts) {
        await sleep(RETRY_DELAY_MS);
      }
      continue;
    }
    const location = response.headers.get("location");
    const body = await readJsonCapped(response).catch(() => null);
    last = { kind: "answered", status: response.status, body, location };
    if (!isRetryable(response.status, body) || attempt === maxAttempts) {
      return last;
    }
    await sleep(RETRY_DELAY_MS);
  }
  return last;
}

// ── files ──────────────────────────────────────────────────────────────────────────────────────────────────────────

/** One Drive file or folder as these ops read it. */
export interface DriveFileMeta {
  id: string;
  name: string;
  mimeType: string;
  /** Null for a folder, or when Drive did not say. */
  size: number | null;
  md5Checksum: string | null;
  /** createdTime in ms. The live proof (t1) showed it is the COMPLETION time of a resumable upload. */
  createdTimeMs: number | null;
  appProperties: Record<string, string>;
  parents: string[];
  driveId: string | null;
  trashed: boolean;
}

export function parseDriveFile(raw: unknown): DriveFileMeta | null {
  if (!isPlainObject(raw) || typeof raw.id !== "string") {
    return null;
  }
  const appProperties: Record<string, string> = {};
  if (isPlainObject(raw.appProperties)) {
    for (const [key, value] of Object.entries(raw.appProperties)) {
      if (typeof value === "string") {
        appProperties[key] = value;
      }
    }
  }
  let parents: string[] = [];
  if (Array.isArray(raw.parents)) {
    parents = raw.parents.filter((parent): parent is string => typeof parent === "string");
  }
  let size: number | null = null;
  if (typeof raw.size === "string" && /^[0-9]{1,16}$/.test(raw.size)) {
    size = Number(raw.size);
  }
  let createdTimeMs: number | null = null;
  if (typeof raw.createdTime === "string") {
    const parsed = Date.parse(raw.createdTime);
    if (!Number.isNaN(parsed)) {
      createdTimeMs = parsed;
    }
  }
  let name = "";
  if (typeof raw.name === "string") {
    name = raw.name;
  }
  let mimeType = "";
  if (typeof raw.mimeType === "string") {
    mimeType = raw.mimeType;
  }
  let md5Checksum: string | null = null;
  if (typeof raw.md5Checksum === "string") {
    md5Checksum = raw.md5Checksum;
  }
  let driveId: string | null = null;
  if (typeof raw.driveId === "string") {
    driveId = raw.driveId;
  }
  return {
    id: raw.id,
    name,
    mimeType,
    size,
    md5Checksum,
    createdTimeMs,
    appProperties,
    parents,
    driveId,
    trashed: raw.trashed === true,
  };
}

export type FileLookup =
  | { kind: "found"; file: DriveFileMeta }
  | { kind: "not-found" }
  /** Refused, unreachable, out of budget or malformed: the Worker does not know, so nothing is concluded. */
  | { kind: "unknown"; detail: string; outOfBudget: boolean };

export function driveFileUrl(fileId: string): string {
  return `${DRIVE_API}/files/${encodeURIComponent(fileId)}?supportsAllDrives=true&fields=${FILE_FIELDS}`;
}

export async function getDriveFile(budget: RequestBudget, token: string, fileId: string): Promise<FileLookup> {
  const answer = await driveCall(budget, token, "GET", driveFileUrl(fileId));
  if (answer.kind !== "answered") {
    return { kind: "unknown", detail: describeDriveAnswer(answer), outOfBudget: answer.kind === "budget" };
  }
  if (answer.status === 404) {
    return { kind: "not-found" };
  }
  if (answer.status !== 200) {
    return { kind: "unknown", detail: `reading it answered ${describeDriveAnswer(answer)}`, outOfBudget: false };
  }
  const file = parseDriveFile(answer.body);
  if (file === null) {
    return { kind: "unknown", detail: "Drive answered without a file id", outOfBudget: false };
  }
  return { kind: "found", file };
}

/** A Drive query string literal: backslash and single quote escaped. */
export function driveQueryLiteral(value: string): string {
  return "'" + value.replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'";
}

export type ListOutcome = { kind: "listed"; files: DriveFileMeta[]; more: boolean } | { kind: "unknown"; detail: string; outOfBudget: boolean };

/**
 * One page of a files.list query in the Shared Drive's corpus. No `trashed` clause is added: trashed items are listed
 * too, so an emptiness check or an existence check also sees them.
 */
export async function listDriveFiles(
  budget: RequestBudget,
  token: string,
  sharedDriveId: string,
  query: string,
  pageSize: number,
): Promise<ListOutcome> {
  const params = new URLSearchParams({
    q: query,
    corpora: "drive",
    driveId: sharedDriveId,
    includeItemsFromAllDrives: "true",
    supportsAllDrives: "true",
    pageSize: String(pageSize),
    fields: `nextPageToken,files(${FILE_FIELDS})`,
  });
  const answer = await driveCall(budget, token, "GET", `${DRIVE_API}/files?${params.toString()}`);
  if (answer.kind !== "answered") {
    return { kind: "unknown", detail: describeDriveAnswer(answer), outOfBudget: answer.kind === "budget" };
  }
  if (answer.status !== 200 || !isPlainObject(answer.body) || !Array.isArray(answer.body.files)) {
    return { kind: "unknown", detail: `the listing answered ${describeDriveAnswer(answer)}`, outOfBudget: false };
  }
  const files: DriveFileMeta[] = [];
  for (const raw of answer.body.files) {
    const file = parseDriveFile(raw);
    // An entry without an id is an item this op cannot judge. Dropping it could make a folder look empty or a
    // manifest look absent, so the whole listing counts as unknown.
    if (file === null) {
      return { kind: "unknown", detail: "the listing holds an entry without an id", outOfBudget: false };
    }
    files.push(file);
  }
  return { kind: "listed", files, more: typeof answer.body.nextPageToken === "string" };
}

// ── the layout check (the Worker twin of the runner's GenerationFileCheck) ─────────────────────────────────────────

export interface LayoutDestination {
  sharedDriveId: string;
  folderId: string | null;
  siteId: string;
  /** The signed cell: the cell folder's dyCellId must name it. Null accepts any marked cell folder (the witness). */
  cellId: string | null;
}

export function layoutTopId(destination: { sharedDriveId: string; folderId: string | null }): string {
  if (destination.folderId !== null) {
    return destination.folderId;
  }
  return destination.sharedDriveId;
}

export type Placement =
  /** Directly in the configured folder: a generation from before the nested layout (doubleyoup#891). */
  | { kind: "flat" }
  /** Under the marked folders; `folders` holds them nearest first. */
  | { kind: "nested"; folders: DriveFileMeta[] }
  | { kind: "outside"; reason: string }
  | { kind: "unknown"; detail: string; outOfBudget: boolean };

/** Folder reads shared by the layout checks of one op, so a folder is read once per op. */
export type FolderLookupCache = Map<string, Promise<FileLookup>>;

/**
 * Decides whether an item lies in the pinned destination, with the rules of the runner's GenerationFileCheck:
 *   - flat: directly in the configured folder (the Shared Drive root when there is none);
 *   - nested: under exactly the marked folders cell, site, year, month, day in this Shared Drive, the site folder
 *     naming the signed site, the cell folder naming the signed cell (when the check has one) and sitting directly
 *     in the configured folder.
 * WHY walk the parents: anyone with access to the Shared Drive can move a file, and an item someone moved elsewhere
 * must not be deleted from there. The folder reads are cached, so the files of one generation share one walk.
 */
export class LayoutCheck {
  constructor(
    private readonly budget: RequestBudget,
    private readonly token: string,
    private readonly destination: LayoutDestination,
    private readonly folderLookups: FolderLookupCache = new Map(),
  ) {}

  /** Where a file (not a folder) lies. */
  async placementOfFile(file: DriveFileMeta): Promise<Placement> {
    const ownProblem = this.ownItemProblem(file);
    if (ownProblem !== null) {
      return { kind: "outside", reason: ownProblem };
    }
    const parentId = file.parents[0] as string;
    if (parentId === layoutTopId(this.destination)) {
      return { kind: "flat" };
    }
    return await this.walk(parentId, ["day", "month", "year", "site", "cell"]);
  }

  /** Where a marked layout folder of `level` lies. Its own marks are checked first. */
  async placementOfFolder(folder: DriveFileMeta, level: DriveFolderLevel): Promise<Placement> {
    const ownProblem = this.ownItemProblem(folder);
    if (ownProblem !== null) {
      return { kind: "outside", reason: ownProblem };
    }
    const markProblem = this.folderMarkProblem(folder, level);
    if (markProblem !== null) {
      return { kind: "outside", reason: markProblem };
    }
    const levelIndex = DRIVE_FOLDER_LEVELS.indexOf(level);
    const above: DriveFolderLevel[] = [];
    for (let index = levelIndex - 1; index >= 0; index -= 1) {
      above.push(DRIVE_FOLDER_LEVELS[index] as DriveFolderLevel);
    }
    const parentId = folder.parents[0] as string;
    if (above.length === 0) {
      if (parentId !== layoutTopId(this.destination)) {
        return { kind: "outside", reason: "the cell folder is not directly in the configured folder" };
      }
      return { kind: "nested", folders: [folder] };
    }
    const placement = await this.walk(parentId, above);
    if (placement.kind !== "nested") {
      return placement;
    }
    return { kind: "nested", folders: [folder, ...placement.folders] };
  }

  private ownItemProblem(item: DriveFileMeta): string | null {
    if (item.driveId !== this.destination.sharedDriveId) {
      return "it is not in the signed Shared Drive";
    }
    // A Shared Drive item has exactly one parent. Anything else is not a layout this system wrote.
    if (item.parents.length !== 1) {
      return "it does not have exactly one parent";
    }
    if (item.trashed) {
      return "it is in the trash";
    }
    return null;
  }

  private folderMarkProblem(folder: DriveFileMeta, expectedLevel: DriveFolderLevel): string | null {
    if (folder.mimeType !== DRIVE_FOLDER_MIME_TYPE) {
      return `the ${expectedLevel} folder is not a folder`;
    }
    if (folder.appProperties[DRIVE_PROPERTY_KIND] !== DRIVE_KIND_FOLDER) {
      return `the ${expectedLevel} folder is not marked as a backup folder`;
    }
    if (folder.appProperties[DRIVE_PROPERTY_FOLDER_LEVEL] !== expectedLevel) {
      return `the folder at the ${expectedLevel} level is not marked as a ${expectedLevel} folder`;
    }
    if (expectedLevel === "site" && folder.appProperties[DRIVE_PROPERTY_SITE] !== this.destination.siteId) {
      return "the site folder names another site";
    }
    if (expectedLevel === "cell" && this.destination.cellId !== null && folder.appProperties[DRIVE_PROPERTY_CELL] !== this.destination.cellId) {
      return "the cell folder names another cell";
    }
    return null;
  }

  /** Walk up from `parentId` through `levels` (nearest first); the last level must sit directly in the top. */
  private async walk(startParentId: string, levels: DriveFolderLevel[]): Promise<Placement> {
    const topId = layoutTopId(this.destination);
    const folders: DriveFileMeta[] = [];
    let parentId = startParentId;
    for (const level of levels) {
      if (parentId === topId) {
        return { kind: "outside", reason: "the folder chain is shorter than the layout" };
      }
      const lookup = await this.lookUpFolder(parentId);
      if (lookup.kind === "unknown") {
        return { kind: "unknown", detail: `the ${level} folder could not be read: ${lookup.detail}`, outOfBudget: lookup.outOfBudget };
      }
      if (lookup.kind === "not-found") {
        return { kind: "outside", reason: `the ${level} folder is not visible` };
      }
      const folder = lookup.file;
      const ownProblem = this.ownItemProblem(folder);
      if (ownProblem !== null) {
        return { kind: "outside", reason: `the ${level} folder: ${ownProblem}` };
      }
      const markProblem = this.folderMarkProblem(folder, level);
      if (markProblem !== null) {
        return { kind: "outside", reason: markProblem };
      }
      folders.push(folder);
      parentId = folder.parents[0] as string;
    }
    if (parentId !== topId) {
      return { kind: "outside", reason: "the cell folder is not directly in the configured folder" };
    }
    return { kind: "nested", folders };
  }

  private lookUpFolder(folderId: string): Promise<FileLookup> {
    let lookup = this.folderLookups.get(folderId);
    if (lookup === undefined) {
      lookup = getDriveFile(this.budget, this.token, folderId);
      this.folderLookups.set(folderId, lookup);
    }
    return lookup;
  }
}

// ── the names (the same as the runner's partFileName, manifestFileName and fullArchiveFileName) ────────────────────

/** `2026-12-30T06:57:59.123Z` -> `20261230T065759Z`, as the runner's compactTimestamp. */
export function compactTimestamp(iso: string): string {
  return iso.replace(/[-:]/g, "").replace(/\.[0-9]+Z$/, "Z");
}

export function backupFileStem(slug: string, captureStartedAt: string, requestId: string): string {
  return `media-${slug}-${compactTimestamp(captureStartedAt)}-${requestId}`;
}

export function partFileName(stem: string, partIndex: number): string {
  return `${stem}-part-${String(partIndex).padStart(5, "0")}.zip`;
}

export function manifestFileName(stem: string): string {
  return `${stem}-manifest.jsonl`;
}

export function fullArchiveFileName(stem: string, archiveDate: string): string {
  return `${stem}-full-${archiveDate}.tar.gz`;
}

const PART_SUFFIX_RE = /-part-([0-9]{5})\.zip$/;
const FULL_ARCHIVE_SUFFIX_RE = /-full-[0-9]{4}-[0-9]{2}-[0-9]{2}\.tar\.gz$/;

/**
 * The stem of a part or full-archive file name that belongs to `requestId`, read from the name Drive holds (not from
 * the caller). Null when the name is not one this system writes for that request. For a part, `partNumber` is the
 * five-digit number in the name.
 */
export function stemOfRequestFile(name: string, requestId: string): { stem: string; partNumber: number | null } | null {
  let stem: string;
  let partNumber: number | null = null;
  const partMatch = PART_SUFFIX_RE.exec(name);
  if (partMatch !== null) {
    stem = name.slice(0, name.length - partMatch[0].length);
    partNumber = Number(partMatch[1]);
  } else {
    const fullMatch = FULL_ARCHIVE_SUFFIX_RE.exec(name);
    if (fullMatch === null) {
      return null;
    }
    stem = name.slice(0, name.length - fullMatch[0].length);
  }
  if (!stem.startsWith("media-") || !stem.endsWith(`-${requestId}`)) {
    return null;
  }
  return { stem, partNumber };
}

// ── the first line of a file (a legacy manifest's header) ──────────────────────────────────────────────────────────

const HEADER_READ_MAX_BYTES = 64 * 1024;

/**
 * The first line of a file, read with a Range request and never more than 64 KiB, even when Drive ignores the
 * Range. Null when it cannot be read or has no line end within the bound.
 */
export async function readFirstLine(budget: RequestBudget, token: string, fileId: string): Promise<string | null> {
  if (!budget.take()) {
    return null;
  }
  let response: Response;
  try {
    response = await fetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media&supportsAllDrives=true`, {
      method: "GET",
      headers: { authorization: `Bearer ${token}`, range: `bytes=0-${HEADER_READ_MAX_BYTES - 1}` },
      redirect: "manual",
      signal: budget.callSignal(),
    });
  } catch {
    return null;
  }
  if ((response.status !== 200 && response.status !== 206) || response.body === null) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  let total = 0;
  for (;;) {
    let chunk: ReadableStreamReadResult<Uint8Array>;
    try {
      chunk = await reader.read();
    } catch {
      return null;
    }
    const { value, done } = chunk;
    if (done) {
      break;
    }
    total += value.byteLength;
    text += decoder.decode(value, { stream: true });
    const newline = text.indexOf("\n");
    if (newline !== -1) {
      await reader.cancel().catch(() => undefined);
      return text.slice(0, newline);
    }
    if (total >= HEADER_READ_MAX_BYTES) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
  }
  return null;
}
