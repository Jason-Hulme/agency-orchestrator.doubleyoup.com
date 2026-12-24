// hub#222 — the SITE-FACING media API (agency Worker side).
//
// The site's mu-plugin holds no R2 key. It calls these five routes with its per-site credential instead, and the
// Worker is the only party that deletes or replaces an object:
//
//   POST /media/sign-put   {bucket, key, contentType, contentLength}  -> a presigned create-once PUT for one new key
//   POST /media/replace    {bucket, key, contentType, contentLength}  -> current object to trash, then a create-once PUT
//   POST /media/delete     {bucket, key}                              -> current object to trash, then deleted
//   POST /media/rename     {bucket, from, to}                         -> `from` copied to `to` (create-once), `from` to
//                                                                        trash, `from` deleted
//   POST /media/list       {bucket, prefix, cursor?, startAfter?, maxKeys?}
//                                                                     -> READ one page of live keys and sizes under
//                                                                        `prefix` (hub#588). No lease, no write.
//
// AUTH. `Authorization: Bearer <credential>`, where credential = hex(HMAC-SHA256(MEDIA_SITE_SECRET, bucket)). The
// site gets it as DOUBLEYOUP_MEDIA_SITE_TOKEN (media-site-credential-install writes it), next to its bucket
// (DOUBLEYOUP_R2_BUCKET). The check is crypto.subtle.verify, which compares in constant time. This is NOT
// Direction-B: no platform signature, no nonce. A credential opens exactly one bucket, and only these five routes.
//
// RATE LIMIT. 600 authenticated requests per minute per bucket (MEDIA_SITE_RATE_LIMIT_PER_MINUTE), counted in a
// Durable Object instance of that bucket only (`media-rate:<bucket>`), so no site shares a counter or a lock with
// another. One WordPress upload asks for about ten URLs (the original and its sizes), so 600 is about 60 uploads a
// minute; a bulk offload uses media-bulk-credential instead. The limit is counted AFTER the credential check, so
// nobody can use up a site's budget with wrong credentials.
//
// CREATE-ONCE. Every presigned PUT signs `if-none-match: *`, the content type and the content length. R2 then
// refuses (412) a PUT onto a key that exists, so a site can create objects but never overwrite one: an overwrite
// goes through /media/replace, which moves the old bytes to trash first.
//
// RETRIES. Every route is safe to repeat. A missing source is a no-op success. A rename whose target already holds
// the source's revision skips the copy. A trash copy that already holds the same revision (ETag and metadata) is
// reused.
//
// ONE WRITER PER KEY. R2's DeleteObject takes no condition, so "delete exactly the version that went to trash" needs
// the key to stay still between the HEAD and the DELETE. While a live object exists, only this Worker can change it:
// a presigned PUT is create-once (412 on an existing key) and every Worker copy is create-once
// (cf-copy-destination-if-none-match). So each route that deletes takes a short lease on its key first, in the
// bucket's own Durable Object instance (`media-lease:<bucket>`, the NonceStore lease table). A second request for the
// same key gets 409 and retries; requests for other keys or other sites never wait. The DELETE starts only while the
// lease still has room for it, and the same Durable Object turn records the DELETE as pending (beginMediaDelete).
// A DELETE whose outcome is unknown (a timeout, a 5xx) may land at R2 long after its lease expired, so its record
// stays: while the key still holds the revision that DELETE targeted, no request may delete or replace the key
// (409), and nothing else can re-create it (create-once). So a late DELETE can only remove the revision that is
// already in trash, never a newer upload (pendingDeleteViolation).
//
// RESTORE TOKEN (agency-orchestrator#242, hub#896). The platform media backup runner restores media into a bucket
// with no person present and no long-lived secret on its VM. The app-signed op media-restore-write-credential gives
// it a short-lived token: `<payload>.<mac>`, where payload = base64url(JSON {bucket, mode, exp}) and mac =
// base64url(HMAC-SHA256(restoreKey, payload)). restoreKey is derived with HKDF from MEDIA_SITE_SECRET under its own
// info string, so it is never the key of a site credential: a site credential can not pass as a restore token, and
// a restore token can not pass as a site credential (it is not 64 hex characters, and its MAC uses another key).
// The check needs no storage. The token opens only its own bucket, only until `exp`, and only:
//   /media/sign-put  for an `add` or a `replace` token;
//   /media/replace   for a `replace` token only (the old bytes still go to trash first).
// delete, rename and list refuse it (403). Every rule of the routes stays: create-once PUT, trash first, the key
// leases and the pending-delete quarantine. Its requests count in their own Durable Object instance
// (`media-restore-rate:<bucket>`, MEDIA_RESTORE_RATE_LIMIT_PER_MINUTE), so a restore never uses up the live site's
// upload budget.
//
// NEVER LOGGED. The credential, the restore token, the secret and the presigned URL are never logged and never put
// in an error.

import type { Env } from "./env.js";
import {
  isMediaBucketForSite,
  isMediaRestoreWriteMode,
  mediaBucketSitePrefix,
  mediaLiveKeyViolation,
  mediaUploadViolation,
  MEDIA_BULK_CREDENTIAL_MIN_TTL_SECONDS,
  MEDIA_KEY_MAX_BYTES,
  MEDIA_TRASH_PREFIX,
  validateMediaBulkCredentialParams,
  type MediaRestoreWriteMode,
} from "./dispatch-params-media.js";
import {
  copyMediaObject,
  deleteMediaObject,
  headMediaObject,
  listMediaObjects,
  mediaRevisionId,
  mediaStoreIdentity,
  moveToTrash,
  sameMediaRevision,
  type MediaObjectHead,
  type MediaStoreIdentity,
} from "./media-store.js";
import { canonicalHeaderValue, presignS3Put } from "./sigv4.js";
import { readBodyCapped } from "./actuate.js";
import type { MediaPendingDelete, NonceStore } from "./nonce-store.js";

export const MEDIA_SITE_RATE_LIMIT_PER_MINUTE = 600;
const MEDIA_SITE_RATE_WINDOW_MS = 60_000;

/**
 * Restore-token requests a minute per bucket, counted apart from the site's own 600 (`media-restore-rate:<bucket>`).
 * One restored object costs one request (a sign-put, or a replace), so 600 a minute is about 36,000 objects an hour:
 * a 500k-object restore takes about 14 hours. It is not higher because every /media/* request from one IP also
 * shares the per-IP "site" limit of 1200 a minute (caller-rate-limit.ts), and the restore runner calls from the
 * cell's egress IP, the same as the cell's sites: 600 leaves the other half of that budget to the live sites.
 */
export const MEDIA_RESTORE_RATE_LIMIT_PER_MINUTE = 600;

/** The longest restore token the route reads. A real one is about 150 characters. */
const MEDIA_RESTORE_TOKEN_MAX_LENGTH = 512;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
// The HKDF info and salt of the restore-token key. Their own strings, so this key is never the site-credential key.
const MEDIA_RESTORE_TOKEN_HKDF_INFO = "doubleyoup media-restore-write-token v1";
const MEDIA_RESTORE_TOKEN_HKDF_SALT = "doubleyoup-media-restore-token-salt";

/** How long one request may hold the lease on a key it trashes. A crashed request frees the key after this. */
export const MEDIA_KEY_LEASE_TTL_MS = 60_000;
/** The longest wait for R2's answer to the final DELETE. */
export const MEDIA_DELETE_TIMEOUT_MS = 10_000;
// Room left for clock steps and the Durable Object round trip: the DELETE must be answered this long before the
// lease expires.
const MEDIA_LEASE_SAFETY_MARGIN_MS = 5_000;
/**
 * How long a DELETE with an unknown outcome (a timeout or a 5xx) keeps its key from being deleted or replaced again
 * while the key still holds the revision it targeted (pendingDeleteViolation). R2 documents no upper bound for a
 * request that the Worker stopped waiting for, so this is a generous bound: after it, the DELETE is treated as one
 * that R2 will never apply. Its trash copy exists, so the wait loses nothing.
 */
export const MEDIA_UNKNOWN_DELETE_QUARANTINE_MS = 60 * 60_000;

/** How long a presigned PUT stays valid: 10 minutes (hub#222 allows at most 15). */
export const MEDIA_PRESIGN_TTL_SECONDS = 600;

/** MEDIA_SITE_SECRET must be at least this long; a shorter one is treated as not configured. */
export const MEDIA_SITE_SECRET_MIN_LENGTH = 32;

const MEDIA_REQUEST_MAX_BYTES = 16 * 1024;
const CREDENTIAL_HEX_RE = /^[a-f0-9]{64}$/;
const BEARER_PREFIX = "Bearer ";

/** The largest /media/list page, and its default: R2's own ListObjectsV2 maximum. */
export const MEDIA_LIST_MAX_KEYS = 1000;
// The same cursor rule as media-trash-list (dispatch-params-media.ts, MEDIA_CURSOR_RE and its length cap). Repeated
// here because that file is a pinned twin with app and exports neither.
const MEDIA_LIST_CURSOR_MAX_LENGTH = 1024;
const MEDIA_LIST_CURSOR_RE = /^[!-~]+$/;

export const MEDIA_SITE_ACTIONS = ["sign-put", "replace", "delete", "rename", "list"] as const;
export type MediaSiteAction = (typeof MEDIA_SITE_ACTIONS)[number];

export function isMediaSiteAction(value: string): value is MediaSiteAction {
  return (MEDIA_SITE_ACTIONS as readonly string[]).includes(value);
}

function json(body: unknown, status: number, extraHeaders?: Record<string, string>): Response {
  const headers: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    // A presigned URL is a short-lived capability: no cache may keep it.
    "cache-control": "no-store",
  };
  if (extraHeaders !== undefined) {
    for (const [name, value] of Object.entries(extraHeaders)) {
      headers[name] = value;
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function refuse(status: number, error: string, extraHeaders?: Record<string, string>): Response {
  return json({ ok: false, error }, status, extraHeaders);
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

async function siteCredentialKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

/** The site credential of `bucket`: hex(HMAC-SHA256(MEDIA_SITE_SECRET, bucket)). Never log the result. */
export async function mediaSiteCredential(secret: string, bucket: string): Promise<string> {
  const key = await siteCredentialKey(secret, "sign");
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(bucket));
  return bytesToHex(new Uint8Array(signature));
}

/** Constant-time check of a presented credential against `bucket`'s (crypto.subtle.verify). */
export async function verifyMediaSiteCredential(secret: string, bucket: string, presented: string): Promise<boolean> {
  if (!CREDENTIAL_HEX_RE.test(presented)) {
    return false;
  }
  const key = await siteCredentialKey(secret, "verify");
  return crypto.subtle.verify("HMAC", key, hexToBytes(presented), new TextEncoder().encode(bucket));
}

// ── restore token (agency-orchestrator#242) ───────────────────────────────────────────────────────────────────

/** What a restore token grants: one bucket, one mode, until `exp` (seconds since the epoch). */
export interface MediaRestoreTokenClaims {
  bucket: string;
  mode: MediaRestoreWriteMode;
  exp: number;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(text: string): Uint8Array | null {
  if (!BASE64URL_RE.test(text)) {
    return null;
  }
  let base64 = text.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4 !== 0) {
    base64 += "=";
  }
  let binary: string;
  try {
    binary = atob(base64);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

async function restoreTokenKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", encoder.encode(secret), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: encoder.encode(MEDIA_RESTORE_TOKEN_HKDF_SALT), info: encoder.encode(MEDIA_RESTORE_TOKEN_HKDF_INFO) },
    baseKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    [usage],
  );
}

/** A restore token for `claims`. A capability: never log it and never put it in an error. */
export async function mintMediaRestoreToken(secret: string, claims: MediaRestoreTokenClaims): Promise<string> {
  const payloadJson = JSON.stringify({ bucket: claims.bucket, mode: claims.mode, exp: claims.exp });
  const payload = bytesToBase64Url(new TextEncoder().encode(payloadJson));
  const key = await restoreTokenKey(secret, "sign");
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return `${payload}.${bytesToBase64Url(new Uint8Array(mac))}`;
}

/** True when `presented` has the shape of a restore token (a site credential never holds a "."). */
export function looksLikeMediaRestoreToken(presented: string): boolean {
  return presented.includes(".");
}

/**
 * The claims of a restore token whose MAC is right (crypto.subtle.verify, constant time), or null. The MAC covers the
 * payload text exactly as sent, so nothing is re-serialized. This checks neither the bucket nor the expiry: the
 * caller does, so it can name the reason.
 */
export async function readMediaRestoreToken(secret: string, presented: string): Promise<MediaRestoreTokenClaims | null> {
  if (presented.length > MEDIA_RESTORE_TOKEN_MAX_LENGTH) {
    return null;
  }
  const parts = presented.split(".");
  if (parts.length !== 2) {
    return null;
  }
  const payload = parts[0] as string;
  const macBytes = base64UrlToBytes(parts[1] as string);
  if (macBytes === null || !BASE64URL_RE.test(payload)) {
    return null;
  }
  const key = await restoreTokenKey(secret, "verify");
  const macOk = await crypto.subtle.verify("HMAC", key, macBytes, new TextEncoder().encode(payload));
  if (!macOk) {
    return null;
  }
  const payloadBytes = base64UrlToBytes(payload);
  if (payloadBytes === null) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const claims = parsed as Record<string, unknown>;
  if (Object.keys(claims).length !== 3) {
    return null;
  }
  if (!isMediaBucketForSite(claims.bucket) || !isMediaRestoreWriteMode(claims.mode)) {
    return null;
  }
  if (typeof claims.exp !== "number" || !Number.isSafeInteger(claims.exp)) {
    return null;
  }
  return { bucket: claims.bucket, mode: claims.mode, exp: claims.exp };
}

/** The site routes a restore token of `mode` may call. */
function restoreTokenAllows(mode: MediaRestoreWriteMode, action: MediaSiteAction): boolean {
  if (action === "sign-put") {
    return true;
  }
  if (action === "replace") {
    return mode === "replace";
  }
  return false;
}

/** The configured MEDIA_SITE_SECRET, or null when it is missing or too short to trust. */
export function configuredMediaSiteSecret(env: Env): string | null {
  const secret = env.MEDIA_SITE_SECRET;
  if (typeof secret !== "string" || secret.length < MEDIA_SITE_SECRET_MIN_LENGTH) {
    return null;
  }
  return secret;
}

async function readJsonBody(request: Request): Promise<Record<string, unknown> | null> {
  // Stream with a cap: the route is public, so a huge body must never be buffered whole.
  const response = new Response(request.body);
  const read = await readBodyCapped(response, MEDIA_REQUEST_MAX_BYTES);
  if (!read.ok) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(read.text);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  return parsed as Record<string, unknown>;
}

const ALLOWED_FIELDS: Record<MediaSiteAction, readonly string[]> = {
  "sign-put": ["bucket", "key", "contentType", "contentLength"],
  replace: ["bucket", "key", "contentType", "contentLength"],
  delete: ["bucket", "key"],
  rename: ["bucket", "from", "to"],
  list: ["bucket", "prefix", "cursor", "startAfter", "maxKeys"],
};

function unknownFieldReason(body: Record<string, unknown>, action: MediaSiteAction): string | null {
  const allowed = ALLOWED_FIELDS[action];
  for (const field of Object.keys(body)) {
    if (!allowed.includes(field)) {
      return `${action} does not take "${field}"`;
    }
  }
  return null;
}

interface CreateOnceUpload {
  method: "PUT";
  url: string;
  /** Send exactly these headers with the PUT: they are signed. */
  headers: Record<string, string>;
  expiresAt: string;
}

async function createOnceUpload(
  identity: MediaStoreIdentity,
  bucket: string,
  key: string,
  contentType: string,
  contentLength: number,
  nowMs: number,
): Promise<CreateOnceUpload> {
  // The site sends exactly these headers, so they carry the value that SigV4 signs (inner whitespace collapsed).
  const headers: Record<string, string> = {
    "content-length": String(contentLength),
    "content-type": canonicalHeaderValue(contentType),
    "if-none-match": "*",
  };
  const presigned = await presignS3Put({
    endpoint: identity.endpoint,
    bucket,
    region: "auto",
    accessKeyId: identity.accessKeyId,
    secretAccessKey: identity.secretAccessKey,
    key,
    expiresSeconds: MEDIA_PRESIGN_TTL_SECONDS,
    nowMs,
    signedHeaders: headers,
  });
  return {
    method: "PUT",
    url: presigned.url,
    headers,
    expiresAt: new Date(nowMs + MEDIA_PRESIGN_TTL_SECONDS * 1000).toISOString(),
  };
}

function upstreamStatus(status: number): number {
  if (status === 409 || status === 412) {
    return 409;
  }
  return 502;
}

async function handleSignPut(identity: MediaStoreIdentity, bucket: string, body: Record<string, unknown>, nowMs: number): Promise<Response> {
  const keyViolation = mediaLiveKeyViolation(bucket, body.key, "key");
  if (keyViolation !== null) {
    return refuse(400, keyViolation);
  }
  const uploadViolation = mediaUploadViolation(body.contentType, body.contentLength);
  if (uploadViolation !== null) {
    return refuse(400, uploadViolation);
  }
  const key = body.key as string;
  const upload = await createOnceUpload(identity, bucket, key, body.contentType as string, body.contentLength as number, nowMs);
  return json({ ok: true, action: "sign-put", key, upload }, 200);
}

interface KeyLease {
  key: string;
  /** This request's lease holder id in the bucket's lease instance. */
  holder: string;
  /** The bucket's lease instance (`media-lease:<bucket>`). */
  store: DurableObjectStub<NonceStore>;
  /** An earlier DELETE of this key whose outcome is not known yet (another request's), or null. */
  pendingDelete: MediaPendingDelete | null;
  /**
   * The holder whose pending-delete record this request may drop when it ends: the earlier request's, once this
   * request has proved that its DELETE landed, or this request's own, once its DELETE was answered. Null = keep.
   */
  clearPendingOf: string | null;
}

type KeyLeaseOutcome<T> = { acquired: true; value: T } | { acquired: false; response: Response };

/**
 * Run `work` while holding the lease on `key` in the bucket's own Durable Object instance. A key that another
 * request holds answers 409 (retry). The lease is released afterwards. A DELETE whose outcome is unknown is NOT
 * fenced by the lease (the lease expires, and the DELETE may land later): its pending-delete record is, see
 * pendingDeleteViolation.
 */
async function withKeyLease<T>(env: Env, bucket: string, key: string, work: (lease: KeyLease) => Promise<T>): Promise<KeyLeaseOutcome<T>> {
  const store = env.NONCE_STORE.get(env.NONCE_STORE.idFromName(`media-lease:${bucket}`));
  const holder = crypto.randomUUID();
  const acquired = await store.acquireMediaKey(key, holder, MEDIA_KEY_LEASE_TTL_MS, MEDIA_UNKNOWN_DELETE_QUARANTINE_MS);
  if (acquired.outcome === "busy") {
    return { acquired: false, response: refuse(409, `another media request is changing ${key}: nothing was changed, retry.`) };
  }
  // The accepted remaining risk (hub#222, Decision (genius) 2026-11-05) must at least be visible in the Worker log.
  // The sweep is bucket-wide, so this request may have dropped the records of other keys too: log each one.
  // Name the bucket and the key only: never the credential, the secret or a URL.
  for (const expired of acquired.expiredPendingDeletes) {
    const ageMinutes = Math.floor((Date.now() - expired.startedAtMs) / 60_000);
    console.warn(
      `media: a DELETE of ${bucket}/${expired.objectKey} with an unknown outcome is ${ageMinutes} min old, older than ` +
        `MEDIA_UNKNOWN_DELETE_QUARANTINE_MS; the key is reopened. If R2 applies that DELETE now, a newer object at ` +
        `this key has no trash copy.`,
    );
  }
  const lease: KeyLease = { key, holder, store, pendingDelete: acquired.pendingDelete, clearPendingOf: null };
  try {
    const value = await work(lease);
    return { acquired: true, value };
  } finally {
    // A failed release must not hide the result: the lease then expires on its own after its TTL, and a record that
    // was not dropped is resolved by the next request (pendingDeleteViolation). This catch exists for that reason only.
    try {
      await store.finishMediaKey(key, holder, lease.clearPendingOf);
    } catch {
      // Nothing to do: the lease expires after MEDIA_KEY_LEASE_TTL_MS.
    }
  }
}

/**
 * Why this request must not touch `lease.key` yet, or null. `head` is the key's current HEAD (null = absent).
 *
 * An earlier request sent a DELETE of this key and never learned its outcome (a timeout or a 5xx). R2 may still
 * apply that DELETE, at any later moment. If the key were deleted and created again meanwhile, that late DELETE
 * would remove the new object, which has no trash copy. So:
 *   - key absent: a DELETE has landed. Only the earlier request can have sent one, because every later request
 *     stops here while the record is unresolved, and nothing can remove an object except a DELETE (uploads and
 *     Worker copies are create-once). So the earlier DELETE is done: drop its record and go on.
 *   - key holds ANOTHER revision: it was created after the key was absent, so the same reasoning holds.
 *   - key still holds the revision the earlier DELETE targeted: that DELETE may still land. Refuse (409) and keep
 *     the key as it is, so nothing new can be created on it (create-once uploads and copies get 412 on an existing
 *     key). The earlier revision is already in trash, so nothing is lost while the key waits.
 * A record older than MEDIA_UNKNOWN_DELETE_QUARANTINE_MS is dropped when a lease is taken: by then the DELETE is
 * treated as one that R2 will never apply (an R2 5xx that did not apply, say), so the key does not stay stuck.
 * The sweep drops aged records of every key in the bucket; each drop is logged (bucket and key) by the request that
 * caused it, in withKeyLease. A DELETE that R2 applies later than that is an accepted
 * remaining risk (hub#222, doubleyoup#360): it is smaller than the per-site R2 key that this API replaces.
 */
async function pendingDeleteViolation(lease: KeyLease, head: MediaObjectHead | null): Promise<string | null> {
  const pending = lease.pendingDelete;
  if (pending === null) {
    return null;
  }
  if (head !== null) {
    const currentRevision = await mediaRevisionId(head);
    if (currentRevision === pending.revision) {
      return `an earlier delete of ${lease.key} has an unknown outcome and may still land: nothing was changed, retry later.`;
    }
  }
  // Resolved: the earlier DELETE has landed. Drop its record when this request ends.
  lease.clearPendingOf = pending.holder;
  lease.pendingDelete = null;
  return null;
}

/**
 * Move `key` to trash and delete it, under `lease` on that key. A missing key is "already-absent".
 *
 * The DELETE is unconditional (R2 has no If-Match on DeleteObject). It removes exactly the revision that went to
 * trash because the lease keeps every other Worker request off this key, and while the object exists nothing else
 * can write it (create-once). Before the DELETE is sent, the lease instance records it (beginMediaDelete), in the
 * same Durable Object turn as the check that this request still holds the lease with room for the DELETE. The
 * record outlives the lease when the outcome is unknown, so a late DELETE can never meet a re-created key.
 */
async function trashAndDelete(
  identity: MediaStoreIdentity,
  bucket: string,
  lease: KeyLease,
  nowMs: number,
): Promise<{ ok: true; status: "trashed" | "already-absent"; trashKey: string | null } | { ok: false; httpStatus: number; error: string }> {
  const key = lease.key;
  const head = await headMediaObject(identity, bucket, key);
  if (head !== null && "error" in head) {
    return { ok: false, httpStatus: 502, error: head.error };
  }
  const pendingViolation = await pendingDeleteViolation(lease, head);
  if (pendingViolation !== null) {
    return { ok: false, httpStatus: 409, error: pendingViolation };
  }
  if (head === null) {
    return { ok: true, status: "already-absent", trashKey: null };
  }
  const moved = await moveToTrash(identity, bucket, key, head, nowMs);
  if (!moved.ok) {
    if (moved.status === 412 || moved.status === 404) {
      // The object changed or vanished between the HEAD and the copy. Nothing was deleted; the site can retry.
      return { ok: false, httpStatus: 409, error: `${key} changed while it was moved to trash: nothing was deleted, retry.` };
    }
    return { ok: false, httpStatus: upstreamStatus(moved.status), error: moved.error };
  }

  const revision = await mediaRevisionId(head);
  const started = await lease.store.beginMediaDelete(key, lease.holder, revision, MEDIA_DELETE_TIMEOUT_MS + MEDIA_LEASE_SAFETY_MARGIN_MS);
  if (started === "lease-lost") {
    return { ok: false, httpStatus: 503, error: `${key} took too long to move to trash: the original was not deleted, retry.` };
  }
  // From here the record is this request's own. It replaced any earlier record, which pendingDeleteViolation resolved.
  lease.clearPendingOf = null;
  const deleted = await deleteMediaObject(identity, bucket, key, MEDIA_DELETE_TIMEOUT_MS);
  if (!deleted.ok) {
    if (deleted.status >= 400 && deleted.status < 500) {
      // A 4xx is a definite refusal: R2 did not apply this DELETE, so there is nothing that could land later.
      lease.clearPendingOf = lease.holder;
    }
    // A timeout or a 5xx does not prove that R2 left the object alone: the record stays (pendingDeleteViolation).
    return { ok: false, httpStatus: 502, error: `${deleted.error} (the trash copy ${moved.trashKey} exists)` };
  }
  lease.clearPendingOf = lease.holder;
  return { ok: true, status: "trashed", trashKey: moved.trashKey };
}

async function handleReplace(env: Env, identity: MediaStoreIdentity, bucket: string, body: Record<string, unknown>, nowMs: number): Promise<Response> {
  const keyViolation = mediaLiveKeyViolation(bucket, body.key, "key");
  if (keyViolation !== null) {
    return refuse(400, keyViolation);
  }
  const uploadViolation = mediaUploadViolation(body.contentType, body.contentLength);
  if (uploadViolation !== null) {
    return refuse(400, uploadViolation);
  }
  const key = body.key as string;
  const leased = await withKeyLease(env, bucket, key, (lease) => trashAndDelete(identity, bucket, lease, nowMs));
  if (!leased.acquired) {
    return leased.response;
  }
  const trashed = leased.value;
  if (!trashed.ok) {
    return refuse(trashed.httpStatus, trashed.error);
  }
  const upload = await createOnceUpload(identity, bucket, key, body.contentType as string, body.contentLength as number, nowMs);
  return json({ ok: true, action: "replace", key, previous: trashed.status, trashKey: trashed.trashKey, upload }, 200);
}

async function handleDelete(env: Env, identity: MediaStoreIdentity, bucket: string, body: Record<string, unknown>, nowMs: number): Promise<Response> {
  const keyViolation = mediaLiveKeyViolation(bucket, body.key, "key");
  if (keyViolation !== null) {
    return refuse(400, keyViolation);
  }
  const key = body.key as string;
  const leased = await withKeyLease(env, bucket, key, (lease) => trashAndDelete(identity, bucket, lease, nowMs));
  if (!leased.acquired) {
    return leased.response;
  }
  const trashed = leased.value;
  if (!trashed.ok) {
    return refuse(trashed.httpStatus, trashed.error);
  }
  return json({ ok: true, action: "delete", key, status: trashed.status, trashKey: trashed.trashKey }, 200);
}

async function handleRename(env: Env, identity: MediaStoreIdentity, bucket: string, body: Record<string, unknown>, nowMs: number): Promise<Response> {
  const fromViolation = mediaLiveKeyViolation(bucket, body.from, "from");
  if (fromViolation !== null) {
    return refuse(400, fromViolation);
  }
  const toViolation = mediaLiveKeyViolation(bucket, body.to, "to");
  if (toViolation !== null) {
    return refuse(400, toViolation);
  }
  const from = body.from as string;
  const to = body.to as string;
  if (from === to) {
    return refuse(400, "from and to must differ");
  }
  // The lease is on `from`, the key that gets deleted. `to` needs none: the copy onto it is create-once in R2 itself.
  const leased = await withKeyLease(env, bucket, from, (lease) => renameUnderLease(identity, bucket, lease, to, nowMs));
  if (!leased.acquired) {
    return leased.response;
  }
  return leased.value;
}

async function renameUnderLease(identity: MediaStoreIdentity, bucket: string, lease: KeyLease, to: string, nowMs: number): Promise<Response> {
  const from = lease.key;
  const source = await headMediaObject(identity, bucket, from);
  if (source !== null && "error" in source) {
    return refuse(502, source.error);
  }
  // Check an earlier DELETE of `from` with an unknown outcome BEFORE writing `to`, so a refused rename writes nothing.
  const pendingViolation = await pendingDeleteViolation(lease, source);
  if (pendingViolation !== null) {
    return refuse(409, pendingViolation);
  }
  if (source === null) {
    // Nothing to rename: a retry of a rename that already finished, or a key that never existed.
    return json({ ok: true, action: "rename", from, to, status: "already-absent", trashKey: null }, 200);
  }

  const targetCheck = await renameTargetState(identity, bucket, to, source);
  if (targetCheck === "error") {
    return refuse(502, `reading ${to} failed`);
  }
  if (targetCheck === "other") {
    return refuse(409, `${to} already exists with another revision: a rename never overwrites.`);
  }
  if (targetCheck === "absent") {
    const copied = await copyMediaObject(identity, bucket, from, to, source.etag);
    if (!copied.ok && copied.status !== 412) {
      return refuse(upstreamStatus(copied.status), copied.error);
    }
    if (!copied.ok) {
      // 412: either `to` was created after our HEAD (by a presigned PUT, say) or `from` changed. R2 refused the copy,
      // so nothing was overwritten. Read `to` again: it may be a retry's copy of this very revision.
      const recheck = await renameTargetState(identity, bucket, to, source);
      if (recheck !== "same") {
        return refuse(409, `${to} or ${from} changed during the rename: nothing was overwritten or deleted, retry.`);
      }
    }
  }

  const trashed = await trashAndDelete(identity, bucket, lease, nowMs);
  if (!trashed.ok) {
    return refuse(trashed.httpStatus, `${trashed.error} (${to} was written)`);
  }
  return json({ ok: true, action: "rename", from, to, status: "renamed", trashKey: trashed.trashKey }, 200);
}

/** The state of a rename target: absent, the source's own revision (a retry), another revision, or unreadable. */
async function renameTargetState(
  identity: MediaStoreIdentity,
  bucket: string,
  to: string,
  source: MediaObjectHead,
): Promise<"absent" | "same" | "other" | "error"> {
  const target = await headMediaObject(identity, bucket, to);
  if (target === null) {
    return "absent";
  }
  if ("error" in target) {
    return "error";
  }
  if (sameMediaRevision(target, source)) {
    return "same";
  }
  return "other";
}

interface MediaListRequest {
  prefix: string;
  cursor?: string;
  startAfter?: string;
  maxKeys: number;
}

function hasControlCharacter(text: string): boolean {
  for (const character of text) {
    const code = character.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/** The checked /media/list body, or the reason it is refused (400). */
function parseMediaListRequest(bucket: string, body: Record<string, unknown>): MediaListRequest | { error: string } {
  // The prefix follows exactly the media-bulk-credential prefix rule: `<site prefix>/` or a folder under it, ending
  // in "/", the path rules, the byte limit, never `<site prefix>/trash/`. Its validator is reused (with a valid ttl)
  // so the two rules cannot drift apart. `trash/` itself is outside `<site prefix>/`, so it is refused too.
  const prefixVerdict = validateMediaBulkCredentialParams({
    bucket,
    prefix: body.prefix,
    ttlSeconds: MEDIA_BULK_CREDENTIAL_MIN_TTL_SECONDS,
  });
  if (!prefixVerdict.ok) {
    return { error: prefixVerdict.reason };
  }
  const request: MediaListRequest = { prefix: prefixVerdict.params.prefix, maxKeys: MEDIA_LIST_MAX_KEYS };

  if (body.cursor !== undefined) {
    const cursor = body.cursor;
    if (typeof cursor !== "string" || cursor.length > MEDIA_LIST_CURSOR_MAX_LENGTH || !MEDIA_LIST_CURSOR_RE.test(cursor)) {
      return { error: "cursor must be the nextCursor a previous /media/list page returned" };
    }
    request.cursor = cursor;
  }

  if (body.startAfter !== undefined) {
    const startAfter = body.startAfter;
    const sitePrefix = `${mediaBucketSitePrefix(bucket)}/`;
    if (typeof startAfter !== "string" || !startAfter.startsWith(sitePrefix)) {
      return { error: `startAfter must be a key under the site's prefix ${sitePrefix}` };
    }
    if (new TextEncoder().encode(startAfter).byteLength > MEDIA_KEY_MAX_BYTES) {
      return { error: `startAfter must be at most ${MEDIA_KEY_MAX_BYTES} bytes` };
    }
    if (hasControlCharacter(startAfter)) {
      return { error: "startAfter must not contain a control character" };
    }
    request.startAfter = startAfter;
  }

  if (body.maxKeys !== undefined) {
    const maxKeys = body.maxKeys;
    if (typeof maxKeys !== "number" || !Number.isInteger(maxKeys) || maxKeys < 1 || maxKeys > MEDIA_LIST_MAX_KEYS) {
      return { error: `maxKeys must be a whole number from 1 to ${MEDIA_LIST_MAX_KEYS}` };
    }
    request.maxKeys = maxKeys;
  }
  return request;
}

/**
 * True when a listed key may go back to the site: under the requested prefix, and neither under `trash/` nor under
 * `<site prefix>/trash/`. The prefix rule already keeps R2 from listing those; this guards the answer itself, and it
 * also drops `<site prefix>/trash/` keys that a listing of the whole site prefix would include.
 */
function isListableLiveKey(bucket: string, prefix: string, key: string): boolean {
  if (key.startsWith(MEDIA_TRASH_PREFIX)) {
    return false;
  }
  if (!key.startsWith(prefix)) {
    return false;
  }
  const sitePrefix = `${mediaBucketSitePrefix(bucket)}/`;
  if (key.slice(sitePrefix.length).startsWith(MEDIA_TRASH_PREFIX)) {
    return false;
  }
  return true;
}

/** POST /media/list: one read-only page of the site's live keys. No lease: nothing is changed. */
async function handleList(identity: MediaStoreIdentity, bucket: string, body: Record<string, unknown>): Promise<Response> {
  const parsed = parseMediaListRequest(bucket, body);
  if ("error" in parsed) {
    return refuse(400, parsed.error);
  }
  const page = await listMediaObjects(identity, bucket, parsed.prefix, parsed.maxKeys, parsed.cursor, parsed.startAfter);
  if ("error" in page) {
    // The error names the prefix and the HTTP status only: never the signed URL or the credential.
    return refuse(502, page.error);
  }
  const entries: Array<{ key: string; size: number | null }> = [];
  for (const entry of page.entries) {
    if (!isListableLiveKey(bucket, parsed.prefix, entry.key)) {
      continue;
    }
    entries.push({ key: entry.key, size: entry.size });
  }
  return json({ ok: true, action: "list", entries, nextCursor: page.nextCursor }, 200);
}

/**
 * Why a presented restore token may not make this request (401 or 403), or null when it may. The reason names no
 * part of the token.
 */
async function restoreTokenRefusal(secret: string, bucket: string, presented: string, action: MediaSiteAction): Promise<Response | null> {
  const claims = await readMediaRestoreToken(secret, presented);
  if (claims === null) {
    return refuse(401, "wrong restore token", { "www-authenticate": "Bearer" });
  }
  if (claims.bucket !== bucket) {
    return refuse(401, "the restore token is for another bucket", { "www-authenticate": "Bearer" });
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (claims.exp <= nowSeconds) {
    return refuse(401, "the restore token has expired: ask for a new one", { "www-authenticate": "Bearer" });
  }
  if (!restoreTokenAllows(claims.mode, action)) {
    return refuse(403, `a restore token of mode ${claims.mode} cannot call /media/${action}`);
  }
  return null;
}

/** POST /media/<action>. The router calls this only for a POST with a known action. */
export async function handleMediaSiteRequest(request: Request, env: Env, action: MediaSiteAction): Promise<Response> {
  const secret = configuredMediaSiteSecret(env);
  if (secret === null) {
    return refuse(503, "the media API is not configured on this Worker (MEDIA_SITE_SECRET).");
  }
  const body = await readJsonBody(request);
  if (body === null) {
    return refuse(400, `body must be a JSON object of at most ${MEDIA_REQUEST_MAX_BYTES} bytes`);
  }
  if (!isMediaBucketForSite(body.bucket)) {
    return refuse(400, "bucket must be the site's media bucket, doubleyoup-media-<prefix>");
  }
  const bucket = body.bucket;

  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith(BEARER_PREFIX)) {
    return refuse(401, "missing site credential", { "www-authenticate": "Bearer" });
  }
  const presented = authorization.slice(BEARER_PREFIX.length).trim();
  // The counter of this request: the site's own, or the restore token's own (agency-orchestrator#242).
  let rateInstanceName = `media-rate:${bucket}`;
  let rateLimit = MEDIA_SITE_RATE_LIMIT_PER_MINUTE;
  let rateLimitText = `more than ${MEDIA_SITE_RATE_LIMIT_PER_MINUTE} media requests a minute for this site`;
  if (looksLikeMediaRestoreToken(presented)) {
    const tokenRefusal = await restoreTokenRefusal(secret, bucket, presented, action);
    if (tokenRefusal !== null) {
      return tokenRefusal;
    }
    rateInstanceName = `media-restore-rate:${bucket}`;
    rateLimit = MEDIA_RESTORE_RATE_LIMIT_PER_MINUTE;
    rateLimitText = `more than ${MEDIA_RESTORE_RATE_LIMIT_PER_MINUTE} restore requests a minute for this bucket`;
  } else {
    const credentialOk = await verifyMediaSiteCredential(secret, bucket, presented);
    if (!credentialOk) {
      return refuse(401, "wrong site credential", { "www-authenticate": "Bearer" });
    }
  }

  const rateStore = env.NONCE_STORE.get(env.NONCE_STORE.idFromName(rateInstanceName));
  const rate = await rateStore.countRequest(bucket, MEDIA_SITE_RATE_WINDOW_MS, rateLimit);
  if (!rate.allowed) {
    const retryAfterSeconds = Math.max(1, Math.ceil(rate.retryAfterMs / 1000));
    return refuse(429, rateLimitText, {
      "retry-after": String(retryAfterSeconds),
    });
  }

  const unknownField = unknownFieldReason(body, action);
  if (unknownField !== null) {
    return refuse(400, unknownField);
  }

  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return refuse(503, identity.error);
  }
  if (action === "list") {
    return handleList(identity, bucket, body);
  }
  const nowMs = Date.now();
  if (action === "sign-put") {
    return handleSignPut(identity, bucket, body, nowMs);
  }
  if (action === "replace") {
    return handleReplace(env, identity, bucket, body, nowMs);
  }
  if (action === "delete") {
    return handleDelete(env, identity, bucket, body, nowMs);
  }
  return handleRename(env, identity, bucket, body, nowMs);
}
