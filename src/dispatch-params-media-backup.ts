// agency-orchestrator#274 (doubleyoup#1520): the PARAMS of the Worker-owned media backup Drive ops.
//
// THE MODEL (Decision (genius), 2026-12-30, on doubleyoup#1520). The backup runner gets no Drive write token through
// these ops. Two agency identities stay inside the agency Worker:
//   - the WRITER (MEDIA_BACKUP_DRIVE_WRITER_KEY, Contributor on the backup Shared Drive) creates layout folders and
//     starts one resumable upload session for ONE new file. The runner gets only that session URL;
//   - the DELETER (MEDIA_BACKUP_DRIVE_DELETER_KEY, Manager on the backup Shared Drive) permanently deletes, after the
//     Worker read every guard with its own token. Nothing is ever trashed.
//
// Three ops:
//   media-backup-drive-read-token   a Google Drive token with the FIXED drive.readonly scope, for the runner's lookups,
//                                   verification reads and restores. It cannot delete, patch or upload.
//   media-backup-upload-session     a resumable upload session URL for ONE new file. The Worker builds the name, the
//                                   folder and every appProperties mark from these validated params.
//   media-backup-delete             a guarded permanent delete in one of three modes: generation (retention), request
//                                   (failed-request cleanup and duplicate copies) and folder (empty layout folders).
//
// THIS FILE IS A TWIN. It imports nothing, so the app can carry the same bytes to refuse what this side would refuse.
// test/media-backup-ops.test.ts pins its sha256. Change both copies and both pins together.

/** Outcome of validating a parsed params object (the same shape as dispatch-params.ts::ParamsVerdict). */
export type MediaBackupParamsVerdict<P> = { ok: true; params: P } | { ok: false; reason: string };

/** A Drive id (Shared Drive, folder or file): Google's URL-safe alphabet. */
const DRIVE_ID_RE = /^[A-Za-z0-9_-]{10,100}$/;
/** An app record id (site, cell, request): a cuid or another URL-safe id. */
const RECORD_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** The platform site-slug rule: one Drive folder name and part of each file name. */
const SITE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,44}[a-z0-9])?$/;
/** A cell slug: the top folder name of the layout. */
const CELL_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
/** The capture start as the runner records it: an ISO 8601 UTC time. */
const CAPTURE_STARTED_AT_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?Z$/;
const ARCHIVE_DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

/** The most file or folder ids one delete call may name. The Worker's batch limit can be lower. */
export const MEDIA_BACKUP_DELETE_MAX_TARGETS = 100;
/** The longest retention a generation can carry, in days (about 10 years). */
export const MEDIA_BACKUP_RETENTION_DAYS_MAX = 3650;
/** Drive's largest file: 5 TB. */
export const MEDIA_BACKUP_UPLOAD_MAX_BYTES = 5 * 1000 * 1000 * 1000 * 1000;
/** A part number has five digits in the file name. */
export const MEDIA_BACKUP_PART_INDEX_MAX = 99999;

export const MEDIA_BACKUP_FILE_KINDS = ["part", "manifest", "full-archive"] as const;
export type MediaBackupFileKind = (typeof MEDIA_BACKUP_FILE_KINDS)[number];
export const MEDIA_BACKUP_GENERATION_KINDS = ["full", "incremental"] as const;
export type MediaBackupGenerationKind = (typeof MEDIA_BACKUP_GENERATION_KINDS)[number];
export const MEDIA_BACKUP_DELETE_MODES = ["generation", "request", "folder"] as const;
export type MediaBackupDeleteMode = (typeof MEDIA_BACKUP_DELETE_MODES)[number];
export const MEDIA_BACKUP_REQUEST_DELETE_REASONS = ["failed-request", "duplicate-copy"] as const;
export type MediaBackupRequestDeleteReason = (typeof MEDIA_BACKUP_REQUEST_DELETE_REASONS)[number];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unknownKeyReason(raw: Record<string, unknown>, allowedKeys: readonly string[], op: string): string | null {
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.includes(key)) {
      return `${op} does not take "${key}"`;
    }
  }
  return null;
}

export function isMediaBackupDriveId(value: unknown): value is string {
  return typeof value === "string" && DRIVE_ID_RE.test(value);
}

function isRecordId(value: unknown): value is string {
  return typeof value === "string" && RECORD_ID_RE.test(value);
}

/** True for a real calendar date written YYYY-MM-DD. */
function isCalendarDate(value: unknown): value is string {
  if (typeof value !== "string" || !ARCHIVE_DATE_RE.test(value)) {
    return false;
  }
  const parsed = new Date(`${value}T00:00:00.000Z`);
  if (Number.isNaN(parsed.getTime())) {
    return false;
  }
  return parsed.toISOString().slice(0, 10) === value;
}

function isCaptureStartedAt(value: unknown): value is string {
  if (typeof value !== "string" || !CAPTURE_STARTED_AT_RE.test(value)) {
    return false;
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return false;
  }
  // The date part must be a real day: "2026-02-30T..." parses to March in some engines.
  return parsed.toISOString().slice(0, 10) === value.slice(0, 10);
}

function isWholeNumberInRange(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}

/** The pinned destination and owner every op of this family names. */
export interface MediaBackupDestinationParams {
  /** The backup Shared Drive. */
  sharedDriveId: string;
  /** The configured folder in it, or null for the Shared Drive root. The top of the layout. */
  folderId: string | null;
  /** The cell whose runner made the files: the cell folder's dyCellId mark must name it. */
  cellId: string;
  /** The site the files belong to: the site folder's and each file's dySiteId mark must name it. */
  siteId: string;
}

const DESTINATION_KEYS = ["sharedDriveId", "folderId", "cellId", "siteId"] as const;

function destinationViolation(raw: Record<string, unknown>): string | null {
  if (!isMediaBackupDriveId(raw.sharedDriveId)) {
    return "sharedDriveId must be a Drive id (10-100 letters, digits, '-' or '_')";
  }
  const folderId = raw.folderId;
  if (folderId !== null && folderId !== undefined && !isMediaBackupDriveId(folderId)) {
    return "folderId must be a Drive id or null";
  }
  if (folderId === raw.sharedDriveId) {
    return "folderId must be null for the Shared Drive root, not the Shared Drive id";
  }
  if (!isRecordId(raw.cellId)) {
    return "cellId must be 1-64 letters, digits, '-' or '_'";
  }
  if (!isRecordId(raw.siteId)) {
    return "siteId must be 1-64 letters, digits, '-' or '_'";
  }
  return null;
}

function destinationOf(raw: Record<string, unknown>): MediaBackupDestinationParams {
  let folderId: string | null = null;
  if (typeof raw.folderId === "string") {
    folderId = raw.folderId;
  }
  return {
    sharedDriveId: raw.sharedDriveId as string,
    folderId,
    cellId: raw.cellId as string,
    siteId: raw.siteId as string,
  };
}

// ── media-backup-drive-read-token ──────────────────────────────────────────────────────────────────

/** No fields: the scope (drive.readonly) and the identity are fixed on the Worker. */
export type MediaBackupDriveReadTokenParams = Record<string, never>;

export function validateMediaBackupDriveReadTokenParams(raw: unknown): MediaBackupParamsVerdict<MediaBackupDriveReadTokenParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const unknownKey = unknownKeyReason(raw, [], "media-backup-drive-read-token");
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  return { ok: true, params: {} };
}

// ── media-backup-upload-session ────────────────────────────────────────────────────────────────────

export interface MediaBackupUploadSessionParams extends MediaBackupDestinationParams {
  /** The cell folder's name. */
  cellSlug: string;
  /** The site folder's name, and part of the file name. */
  slug: string;
  /** The backup request: the dyRequestId mark, and part of the file name. */
  requestId: string;
  /** The capture start of the request's checkpoint: the day folder and the time stamp in the file name. */
  captureStartedAt: string;
  /** The request's retention policy: the dyRetentionDays mark. Retention never goes below the Worker's floor. */
  retentionDays: number;
  /** The file kind: the dyMediaBackup mark. */
  kind: MediaBackupFileKind;
  /** part only: the dyPartIndex mark and the part number in the name. Null for the other kinds. */
  partIndex: number | null;
  /** manifest only: the generation kind, the dyKind mark. Null for the other kinds. */
  generationKind: MediaBackupGenerationKind | null;
  /** full-archive only: the Tier-2 archive's date, part of the name. Null for the other kinds. */
  archiveDate: string | null;
  /** The exact byte count the session accepts (X-Upload-Content-Length). */
  sizeBytes: number;
}

const UPLOAD_SESSION_KEYS = [
  ...DESTINATION_KEYS,
  "cellSlug",
  "slug",
  "requestId",
  "captureStartedAt",
  "retentionDays",
  "kind",
  "partIndex",
  "generationKind",
  "archiveDate",
  "sizeBytes",
];

function isAbsent(value: unknown): boolean {
  return value === undefined || value === null;
}

export function validateMediaBackupUploadSessionParams(raw: unknown): MediaBackupParamsVerdict<MediaBackupUploadSessionParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const unknownKey = unknownKeyReason(raw, UPLOAD_SESSION_KEYS, "media-backup-upload-session");
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  const destinationProblem = destinationViolation(raw);
  if (destinationProblem !== null) {
    return { ok: false, reason: destinationProblem };
  }
  if (typeof raw.cellSlug !== "string" || !CELL_SLUG_RE.test(raw.cellSlug)) {
    return { ok: false, reason: "cellSlug must be 1-63 lowercase letters, digits and hyphens, starting with a letter or digit" };
  }
  if (typeof raw.slug !== "string" || !SITE_SLUG_RE.test(raw.slug)) {
    return { ok: false, reason: "slug must be 1-46 lowercase letters, digits and hyphens, alphanumeric at both ends" };
  }
  if (!isRecordId(raw.requestId)) {
    return { ok: false, reason: "requestId must be 1-64 letters, digits, '-' or '_'" };
  }
  if (!isCaptureStartedAt(raw.captureStartedAt)) {
    return { ok: false, reason: "captureStartedAt must be an ISO 8601 UTC time such as 2026-12-30T06:57:59.123Z" };
  }
  if (!isWholeNumberInRange(raw.retentionDays, 1, MEDIA_BACKUP_RETENTION_DAYS_MAX)) {
    return { ok: false, reason: `retentionDays must be a whole number from 1 to ${MEDIA_BACKUP_RETENTION_DAYS_MAX}` };
  }
  if (!isWholeNumberInRange(raw.sizeBytes, 1, MEDIA_BACKUP_UPLOAD_MAX_BYTES)) {
    return { ok: false, reason: `sizeBytes must be a whole number from 1 to ${MEDIA_BACKUP_UPLOAD_MAX_BYTES}` };
  }
  const kind = raw.kind;
  if (typeof kind !== "string" || !(MEDIA_BACKUP_FILE_KINDS as readonly string[]).includes(kind)) {
    return { ok: false, reason: `kind must be one of ${MEDIA_BACKUP_FILE_KINDS.join(", ")}` };
  }
  let partIndex: number | null = null;
  let generationKind: MediaBackupGenerationKind | null = null;
  let archiveDate: string | null = null;
  if (kind === "part") {
    if (!isWholeNumberInRange(raw.partIndex, 1, MEDIA_BACKUP_PART_INDEX_MAX)) {
      return { ok: false, reason: `a part needs partIndex, a whole number from 1 to ${MEDIA_BACKUP_PART_INDEX_MAX}` };
    }
    partIndex = raw.partIndex;
  } else if (!isAbsent(raw.partIndex)) {
    return { ok: false, reason: "partIndex is for a part only" };
  }
  if (kind === "manifest") {
    const value = raw.generationKind;
    if (typeof value !== "string" || !(MEDIA_BACKUP_GENERATION_KINDS as readonly string[]).includes(value)) {
      return { ok: false, reason: `a manifest needs generationKind, one of ${MEDIA_BACKUP_GENERATION_KINDS.join(", ")}` };
    }
    generationKind = value as MediaBackupGenerationKind;
  } else if (!isAbsent(raw.generationKind)) {
    return { ok: false, reason: "generationKind is for a manifest only" };
  }
  if (kind === "full-archive") {
    if (!isCalendarDate(raw.archiveDate)) {
      return { ok: false, reason: "a full-archive copy needs archiveDate, a real date written YYYY-MM-DD" };
    }
    archiveDate = raw.archiveDate;
  } else if (!isAbsent(raw.archiveDate)) {
    return { ok: false, reason: "archiveDate is for a full-archive copy only" };
  }
  return {
    ok: true,
    params: {
      ...destinationOf(raw),
      cellSlug: raw.cellSlug,
      slug: raw.slug,
      requestId: raw.requestId,
      captureStartedAt: raw.captureStartedAt,
      retentionDays: raw.retentionDays,
      kind: kind as MediaBackupFileKind,
      partIndex,
      generationKind,
      archiveDate,
      sizeBytes: raw.sizeBytes,
    },
  };
}

// ── media-backup-delete ────────────────────────────────────────────────────────────────────────────

/**
 * generation: retention of one generation. The target manifest names the generation; the witness is a different,
 * newer FULL manifest of the same site and destination. fileIds are the target's own parts and full-archive copy.
 * The manifest goes last, and only when deleteManifest is true and every listed file is deleted or gone.
 */
export interface MediaBackupDeleteGenerationParams extends MediaBackupDestinationParams {
  mode: "generation";
  manifestFileId: string;
  witnessManifestFileId: string;
  fileIds: string[];
  deleteManifest: boolean;
}

/**
 * request: the parts and full-archive copies of one request that has no published manifest. `failed-request` fences
 * the request first (no manifest upload session can be issued for it afterwards). `duplicate-copy` deletes a copy only
 * while another copy with the same name and marks stays.
 */
export interface MediaBackupDeleteRequestParams extends MediaBackupDestinationParams {
  mode: "request";
  requestId: string;
  reason: MediaBackupRequestDeleteReason;
  fileIds: string[];
}

/** folder: empty marked day, month and year folders of the site's layout, in the order given (nearest first). */
export interface MediaBackupDeleteFolderParams extends MediaBackupDestinationParams {
  mode: "folder";
  folderIds: string[];
}

export type MediaBackupDeleteParams = MediaBackupDeleteGenerationParams | MediaBackupDeleteRequestParams | MediaBackupDeleteFolderParams;

function idListViolation(value: unknown, field: string, minimum: number): string | null {
  if (!Array.isArray(value) || value.length < minimum || value.length > MEDIA_BACKUP_DELETE_MAX_TARGETS) {
    return `${field} must be a list of ${minimum} to ${MEDIA_BACKUP_DELETE_MAX_TARGETS} Drive ids`;
  }
  const seen = new Set<string>();
  for (const id of value) {
    if (!isMediaBackupDriveId(id)) {
      return `${field} must hold Drive ids only`;
    }
    if (seen.has(id)) {
      return `${field} must not repeat ${id}`;
    }
    seen.add(id);
  }
  return null;
}

export function validateMediaBackupDeleteParams(raw: unknown): MediaBackupParamsVerdict<MediaBackupDeleteParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const mode = raw.mode;
  if (typeof mode !== "string" || !(MEDIA_BACKUP_DELETE_MODES as readonly string[]).includes(mode)) {
    return { ok: false, reason: `mode must be one of ${MEDIA_BACKUP_DELETE_MODES.join(", ")}` };
  }
  if (mode === "generation") {
    return validateGenerationDelete(raw);
  }
  if (mode === "request") {
    return validateRequestDelete(raw);
  }
  return validateFolderDelete(raw);
}

function validateGenerationDelete(raw: Record<string, unknown>): MediaBackupParamsVerdict<MediaBackupDeleteParams> {
  const allowed = [...DESTINATION_KEYS, "mode", "manifestFileId", "witnessManifestFileId", "fileIds", "deleteManifest"];
  const unknownKey = unknownKeyReason(raw, allowed, "media-backup-delete (generation)");
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  const destinationProblem = destinationViolation(raw);
  if (destinationProblem !== null) {
    return { ok: false, reason: destinationProblem };
  }
  if (!isMediaBackupDriveId(raw.manifestFileId)) {
    return { ok: false, reason: "manifestFileId must be a Drive id" };
  }
  if (!isMediaBackupDriveId(raw.witnessManifestFileId)) {
    return { ok: false, reason: "witnessManifestFileId must be a Drive id" };
  }
  if (raw.witnessManifestFileId === raw.manifestFileId) {
    return { ok: false, reason: "the witness must be a different manifest than the target" };
  }
  const listProblem = idListViolation(raw.fileIds, "fileIds", 0);
  if (listProblem !== null) {
    return { ok: false, reason: listProblem };
  }
  const fileIds = raw.fileIds as string[];
  if (fileIds.includes(raw.manifestFileId) || fileIds.includes(raw.witnessManifestFileId)) {
    return { ok: false, reason: "fileIds must not name the target manifest or the witness" };
  }
  if (typeof raw.deleteManifest !== "boolean") {
    return { ok: false, reason: "deleteManifest must be true or false" };
  }
  return {
    ok: true,
    params: {
      mode: "generation",
      ...destinationOf(raw),
      manifestFileId: raw.manifestFileId,
      witnessManifestFileId: raw.witnessManifestFileId,
      fileIds: [...fileIds],
      deleteManifest: raw.deleteManifest,
    },
  };
}

function validateRequestDelete(raw: Record<string, unknown>): MediaBackupParamsVerdict<MediaBackupDeleteParams> {
  const allowed = [...DESTINATION_KEYS, "mode", "requestId", "reason", "fileIds"];
  const unknownKey = unknownKeyReason(raw, allowed, "media-backup-delete (request)");
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  const destinationProblem = destinationViolation(raw);
  if (destinationProblem !== null) {
    return { ok: false, reason: destinationProblem };
  }
  if (!isRecordId(raw.requestId)) {
    return { ok: false, reason: "requestId must be 1-64 letters, digits, '-' or '_'" };
  }
  const reason = raw.reason;
  if (typeof reason !== "string" || !(MEDIA_BACKUP_REQUEST_DELETE_REASONS as readonly string[]).includes(reason)) {
    return { ok: false, reason: `reason must be one of ${MEDIA_BACKUP_REQUEST_DELETE_REASONS.join(", ")}` };
  }
  const listProblem = idListViolation(raw.fileIds, "fileIds", 1);
  if (listProblem !== null) {
    return { ok: false, reason: listProblem };
  }
  return {
    ok: true,
    params: {
      mode: "request",
      ...destinationOf(raw),
      requestId: raw.requestId,
      reason: reason as MediaBackupRequestDeleteReason,
      fileIds: [...(raw.fileIds as string[])],
    },
  };
}

function validateFolderDelete(raw: Record<string, unknown>): MediaBackupParamsVerdict<MediaBackupDeleteParams> {
  const allowed = [...DESTINATION_KEYS, "mode", "folderIds"];
  const unknownKey = unknownKeyReason(raw, allowed, "media-backup-delete (folder)");
  if (unknownKey !== null) {
    return { ok: false, reason: unknownKey };
  }
  const destinationProblem = destinationViolation(raw);
  if (destinationProblem !== null) {
    return { ok: false, reason: destinationProblem };
  }
  const listProblem = idListViolation(raw.folderIds, "folderIds", 1);
  if (listProblem !== null) {
    return { ok: false, reason: listProblem };
  }
  const folderIds = raw.folderIds as string[];
  if (folderIds.includes(raw.sharedDriveId as string) || (typeof raw.folderId === "string" && folderIds.includes(raw.folderId))) {
    return { ok: false, reason: "folderIds must not name the Shared Drive or the configured folder" };
  }
  return { ok: true, params: { mode: "folder", ...destinationOf(raw), folderIds: [...folderIds] } };
}
