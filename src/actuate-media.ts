// hub#222 ACTUATION (agency Worker side) — media soft delete, the Direction-B half.
//
//   media-bucket-protect           PUT the `trash/` lifecycle rule (delete after 31 days) and the `trash/` bucket lock
//                                  (30 days) on ONE media bucket. Read-modify-write: every rule this op does not own
//                                  is kept as it is, and a re-run writes nothing when both rules are already right.
//                                  First it reads the bucket's custom domains and r2.dev URL, and refuses (writes
//                                  nothing) when either is a public binding: that would serve trash/ (hub#950).
//   media-site-credential-install  DERIVE the site's credential (HMAC-SHA256(MEDIA_SITE_SECRET, bucket)) and POST it
//                                  with this Worker's URL to the site's file-node cell-agent /update-r2-config (Worker
//                                  mode, infra 43b21b6), which writes DOUBLEYOUP_MEDIA_WORKER_URL +
//                                  DOUBLEYOUP_MEDIA_SITE_TOKEN and removes DOUBLEYOUP_R2_KEY + DOUBLEYOUP_R2_SECRET.
//                                  The credential goes Worker -> file node only; no answer carries it. Idempotent: the
//                                  credential is derived, so a re-run writes the same values.
//   media-site-key-revoke          DELETE the site's old per-site R2 key. The same guard as r2-site-key-revoke: only a
//                                  key whose NAME proves r2-site-key-install minted it for this bucket. 404 =
//                                  already-absent, so it converges.
//   media-trash-list               READ one page (at most 1000) of `trash/` keys. Paged with an opaque cursor.
//   media-restore                  COPY one trash object back to a live key, create-once in R2
//                                  (cf-copy-destination-if-none-match): 409 when the target exists with another
//                                  revision; "already-restored" when it holds the same revision (a retry).
//   media-bulk-credential          MINT an R2 temporary access credential (POST /r2/temp-access-credentials) for ONE
//                                  bucket and ONE site prefix, object-read-write, at most 12 hours. Its parent is
//                                  R2_PROVISION_API_TOKEN. It is the ONE op whose answer carries a credential: it is
//                                  meant for a bulk offload engine and expires on its own. Not idempotent (each run
//                                  mints a new credential), but harmless to repeat.
//   media-backup-read-credential   MINT an R2 temporary access credential, object-read-only, for ONE bucket and the
//                                  fixed allowlist of its live prefix and/or trash/, at most 1 hour
//                                  (agency-orchestrator#67). For the platform backup runner (infra#132): it can read
//                                  and list, never write or delete. Not idempotent, like media-bulk-credential.
//   media-backup-full-archive-read LIST `<slug>/` in the Worker's own Tier-2 S3_BUCKET with its own S3_* key, pick the
//                                  newest `<slug>/<date>[T<time>Z]-full.tar.gz` by LastModified, check that the key
//                                  can read it (HEAD), and answer a presigned GET of exactly that key, at most 1 hour
//                                  (agency-orchestrator#133, hub#892). No credential leaves the Worker. A read.
//   media-restore-write-credential ISSUE a restore token (media-site-api.ts) for ONE bucket and ONE mode (add or
//                                  replace), at most 1 hour, after it checked that the bucket is in the Worker's own
//                                  R2 account (agency-orchestrator#242, hub#896). No R2 credential leaves the Worker:
//                                  the token only opens /media/sign-put (and /media/replace in replace mode).
//
// All on the agency's OWN R2_PROVISION_API_TOKEN (it needs Workers R2 Storage: Edit, which covers bucket lifecycle and
// lock configuration) and the agency's own file-node cell-agent. FAIL CLOSED: an answer this code does not fully
// understand is ok:false with the reason.

import type { Env } from "./env.js";
import {
  agentEdgeLockRefusalDetail,
  CF_API,
  cloudflareErrorMessage,
  cloudflareHeaders,
  readBodyCapped,
  readServiceAccountKey,
  type CloudflareEnvelope,
} from "./actuate.js";
import { actuateR2SiteKeyRevoke } from "./actuate-r2-media.js";
import {
  MEDIA_TRASH_PREFIX,
  mediaBucketSitePrefix,
  mediaBackupReadAllowedPrefixes,
  type MediaBackupDriveTokenParams,
  type MediaBackupFullArchiveReadParams,
  type MediaBackupReadCredentialParams,
  type MediaBucketProtectParams,
  type MediaBulkCredentialParams,
  type MediaRestoreParams,
  type MediaRestoreWriteCredentialParams,
  type MediaRestoreWriteMode,
  type MediaSiteCredentialInstallParams,
  type MediaSiteKeyRevokeParams,
  type MediaTrashListParams,
} from "./dispatch-params-media.js";
import { configuredMediaSiteSecret, mediaSiteCredential, mintMediaRestoreToken } from "./media-site-api.js";
import {
  copyMediaObject,
  headMediaObject,
  sameMediaRevision,
  listMediaObjects,
  mediaStoreIdentity,
  parseListObjectsV2Page,
  type MediaStoreIdentity,
  type MediaTrashEntry,
} from "./media-store.js";
import { presignS3Get, s3BucketUrl, encodeS3KeyPath, signS3Request } from "./sigv4.js";
import { errorMessage, extractXmlTag, stripTrailingSlash } from "./util.js";
import { GOOGLE_SCOPE_DRIVE, mintGoogleAccessToken } from "./validators.js";

/** The ids of the two rules this op owns. Every other rule id is left alone. */
export const MEDIA_TRASH_LIFECYCLE_RULE_ID = "doubleyoup-trash-expire";
export const MEDIA_TRASH_LOCK_RULE_ID = "doubleyoup-trash-lock";
/** Trash objects are locked for 30 days and expire after 31 (hub#222). */
export const MEDIA_TRASH_LOCK_SECONDS = 30 * 24 * 60 * 60;
export const MEDIA_TRASH_EXPIRE_SECONDS = 31 * 24 * 60 * 60;

const MEDIA_TRASH_LIST_PAGE_SIZE = 1000;
const AGENT_REPLY_MAX_BYTES = 64 * 1024;

// ── shared ──────────────────────────────────────────────────────────────────────────────────────────

// Exported for the read-only r2-bucket-rules-read op (actuate-r2-bucket-rules.ts), which reads the same endpoints.
export async function cfJson(
  method: string,
  path: string,
  token: string,
  body?: unknown,
): Promise<{ status: number; envelope: CloudflareEnvelope | null } | { error: string }> {
  try {
    const response = await fetch(`${CF_API}${path}`, {
      method,
      headers: cloudflareHeaders(token),
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const envelope = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
    return { status: response.status, envelope };
  } catch (err) {
    return { error: `could not reach Cloudflare: ${errorMessage(err)}` };
  }
}

export function bucketPath(identity: MediaStoreIdentity, bucket: string, sub: string): string {
  return `/accounts/${encodeURIComponent(identity.accountId)}/r2/buckets/${encodeURIComponent(bucket)}/${sub}`;
}

export function deniedOrFailed(what: string, reply: { status: number; envelope: CloudflareEnvelope | null }): string {
  if (reply.status === 401 || reply.status === 403) {
    return `Cloudflare denied ${what}: R2_PROVISION_API_TOKEN needs Workers R2 Storage: Edit.`;
  }
  if (reply.status === 404) {
    return `${what} failed: the bucket does not exist in this account (HTTP 404${cloudflareErrorMessage(reply.envelope)}).`;
  }
  return `${what} failed with HTTP ${reply.status}${cloudflareErrorMessage(reply.envelope)}`;
}

// ── media-bucket-protect ──────────────────────────────────────────────────────────────────────────────

export type MediaBucketProtectResult =
  | {
      ok: true;
      op: "media-bucket-protect";
      bucket: string;
      lifecycle: "created" | "updated" | "unchanged";
      lock: "created" | "updated" | "unchanged";
      /** How many rules of other owners each configuration holds (kept as they were). */
      otherLifecycleRules: number;
      otherLockRules: number;
    }
  | { ok: false; op: "media-bucket-protect"; bucket: string; detail: string };

/** The lifecycle rule this op owns: delete `trash/` objects 31 days after they were written. */
export function mediaTrashLifecycleRule(): Record<string, unknown> {
  return {
    id: MEDIA_TRASH_LIFECYCLE_RULE_ID,
    enabled: true,
    conditions: { prefix: MEDIA_TRASH_PREFIX },
    deleteObjectsTransition: { condition: { type: "Age", maxAge: MEDIA_TRASH_EXPIRE_SECONDS } },
  };
}

/** The bucket-lock rule this op owns: no delete or overwrite of a `trash/` object for 30 days. */
export function mediaTrashLockRule(): Record<string, unknown> {
  return {
    id: MEDIA_TRASH_LOCK_RULE_ID,
    enabled: true,
    prefix: MEDIA_TRASH_PREFIX,
    condition: { type: "Age", maxAgeSeconds: MEDIA_TRASH_LOCK_SECONDS },
  };
}

function lifecycleRuleMatches(rule: Record<string, unknown>): boolean {
  if (rule.enabled !== true) return false;
  const conditions = rule.conditions as { prefix?: unknown } | undefined;
  if (conditions?.prefix !== MEDIA_TRASH_PREFIX) return false;
  const transition = rule.deleteObjectsTransition as { condition?: { type?: unknown; maxAge?: unknown } } | undefined;
  if (transition?.condition?.type !== "Age" || transition.condition.maxAge !== MEDIA_TRASH_EXPIRE_SECONDS) return false;
  // A storage-class transition or a multipart abort on OUR rule is drift too: the rule must be exactly ours.
  if (rule.storageClassTransitions !== undefined && !(Array.isArray(rule.storageClassTransitions) && rule.storageClassTransitions.length === 0)) {
    return false;
  }
  if (rule.abortMultipartUploadsTransition !== undefined && rule.abortMultipartUploadsTransition !== null) {
    return false;
  }
  return true;
}

function lockRuleMatches(rule: Record<string, unknown>): boolean {
  if (rule.enabled !== true) return false;
  if (rule.prefix !== MEDIA_TRASH_PREFIX) return false;
  const condition = rule.condition as { type?: unknown; maxAgeSeconds?: unknown } | undefined;
  return condition?.type === "Age" && condition.maxAgeSeconds === MEDIA_TRASH_LOCK_SECONDS;
}

export type RuleMerge = { rules: Record<string, unknown>[]; change: "created" | "updated" | "unchanged"; others: number };

// mergeOwnedRule, readRules and writeRules are exported for backup-bucket-lock (actuate-backup-lock.ts,
// agency-orchestrator#181), which owns one lock rule on the Tier-2 backup bucket with the same read-modify-write.
/** Keep every rule with another id; put ours in (or leave it when it already matches). */
export function mergeOwnedRule(
  current: Record<string, unknown>[],
  ownedId: string,
  wanted: Record<string, unknown>,
  matches: (rule: Record<string, unknown>) => boolean,
): RuleMerge {
  const others = current.filter((rule) => rule.id !== ownedId);
  const ours = current.filter((rule) => rule.id === ownedId);
  if (ours.length === 1 && matches(ours[0] as Record<string, unknown>)) {
    return { rules: current, change: "unchanged", others: others.length };
  }
  let change: "created" | "updated" = "created";
  if (ours.length > 0) {
    change = "updated";
  }
  return { rules: [...others, wanted], change, others: others.length };
}

export async function readRules(
  identity: MediaStoreIdentity,
  bucket: string,
  sub: "lifecycle" | "lock",
): Promise<Record<string, unknown>[] | { error: string }> {
  const reply = await cfJson("GET", bucketPath(identity, bucket, sub), identity.apiToken);
  if ("error" in reply) {
    return reply;
  }
  if (reply.status !== 200 || !reply.envelope?.success) {
    return { error: deniedOrFailed(`reading the ${sub} rules of ${bucket}`, reply) };
  }
  // A missing or non-object result is NOT an empty rule list: reading it as empty would make the caller PUT only its
  // own rule and erase every existing lock (agency-orchestrator#181 review). Only an absent or null `rules` key inside
  // a result object means "no rules" (Cloudflare omits it when a bucket has none).
  const rawResult = reply.envelope.result;
  if (typeof rawResult !== "object" || rawResult === null || Array.isArray(rawResult)) {
    const reason = `reading the ${sub} rules of ${bucket} returned no result object (HTTP 200): refusing to write over them.`;
    console.warn(`readRules: ${reason}`);
    return { error: reason };
  }
  const result = rawResult as { rules?: unknown };
  if (result.rules === undefined || result.rules === null) {
    return [];
  }
  if (!Array.isArray(result.rules)) {
    return { error: `the ${sub} rules of ${bucket} are not a list: refusing to write over them.` };
  }
  const rules: Record<string, unknown>[] = [];
  for (const rule of result.rules) {
    if (typeof rule !== "object" || rule === null || typeof (rule as { id?: unknown }).id !== "string") {
      return { error: `a ${sub} rule of ${bucket} has no id: refusing to write over it.` };
    }
    rules.push(rule as Record<string, unknown>);
  }
  return rules;
}

export async function writeRules(
  identity: MediaStoreIdentity,
  bucket: string,
  sub: "lifecycle" | "lock",
  rules: Record<string, unknown>[],
): Promise<{ ok: true } | { error: string }> {
  const reply = await cfJson("PUT", bucketPath(identity, bucket, sub), identity.apiToken, { rules });
  if ("error" in reply) {
    return reply;
  }
  if (reply.status !== 200 || !reply.envelope?.success) {
    return { error: deniedOrFailed(`writing the ${sub} rules of ${bucket}`, reply) };
  }
  return { ok: true };
}

/**
 * Read the bucket's R2 custom domains. Every listed domain counts as a public binding, also a disabled one: it can be
 * switched back on with no change to this bucket's rules, and decision 3 (2026-11-03) bans direct bindings outright.
 */
async function readCustomDomains(identity: MediaStoreIdentity, bucket: string): Promise<string[] | { error: string }> {
  const reply = await cfJson("GET", bucketPath(identity, bucket, "domains/custom"), identity.apiToken);
  if ("error" in reply) {
    return reply;
  }
  if (reply.status !== 200 || !reply.envelope?.success) {
    return { error: deniedOrFailed(`reading the custom domains of ${bucket}`, reply) };
  }
  const result = (reply.envelope.result ?? {}) as { domains?: unknown };
  if (result.domains === undefined || result.domains === null) {
    return [];
  }
  if (!Array.isArray(result.domains)) {
    return { error: `the custom domains of ${bucket} are not a list: cannot prove the bucket has no public binding.` };
  }
  const domainNames: string[] = [];
  for (const entry of result.domains) {
    const domainName = (entry as { domain?: unknown } | null)?.domain;
    if (typeof domainName !== "string" || domainName === "") {
      return { error: `a custom domain of ${bucket} has no name: cannot prove the bucket has no public binding.` };
    }
    domainNames.push(domainName);
  }
  return domainNames;
}

/** Read the bucket's managed `r2.dev` URL. Returns the URL when it is enabled, null when it is off. */
async function readEnabledManagedDomain(identity: MediaStoreIdentity, bucket: string): Promise<string | null | { error: string }> {
  const reply = await cfJson("GET", bucketPath(identity, bucket, "domains/managed"), identity.apiToken);
  if ("error" in reply) {
    return reply;
  }
  if (reply.status !== 200 || !reply.envelope?.success) {
    return { error: deniedOrFailed(`reading the r2.dev URL state of ${bucket}`, reply) };
  }
  const result = (reply.envelope.result ?? {}) as { enabled?: unknown; domain?: unknown };
  if (typeof result.enabled !== "boolean") {
    return { error: `the r2.dev URL state of ${bucket} has no enabled flag: cannot prove the bucket has no public binding.` };
  }
  if (!result.enabled) {
    return null;
  }
  if (typeof result.domain === "string" && result.domain !== "") {
    return result.domain;
  }
  return "r2.dev";
}

/**
 * hub#238 / hub#950: a direct R2 binding (a custom domain or an enabled r2.dev URL) serves every key with no check,
 * so `trash/<date>/<key>` would stay public after a soft delete. The media Worker's `trash/` refusal holds only on
 * hosts it serves. Refuse to protect (and so to cut over) a bucket that still has one. Returns null when the bucket
 * has no public binding, else the reason.
 */
async function publicBindingRefusal(identity: MediaStoreIdentity, bucket: string): Promise<string | null> {
  const customDomains = await readCustomDomains(identity, bucket);
  if ("error" in customDomains) {
    return customDomains.error;
  }
  const managedDomain = await readEnabledManagedDomain(identity, bucket);
  if (managedDomain !== null && typeof managedDomain === "object") {
    return managedDomain.error;
  }

  const bindings: string[] = [];
  for (const domainName of customDomains) {
    bindings.push(`custom domain ${domainName}`);
  }
  if (managedDomain !== null) {
    bindings.push(`r2.dev URL ${managedDomain}`);
  }
  if (bindings.length === 0) {
    return null;
  }
  return (
    `${bucket} has a direct public binding (${bindings.join(", ")}). It would serve soft-deleted trash/ objects ` +
    `to anyone, past the media Worker. Serve the site's media host through the Worker, then remove the binding ` +
    `(wrangler r2 bucket domain remove / wrangler r2 bucket dev-url disable) and run this step again.`
  );
}

export async function actuateMediaBucketProtect(params: MediaBucketProtectParams, env: Env): Promise<MediaBucketProtectResult> {
  const failure = (detail: string): MediaBucketProtectResult => ({ ok: false, op: "media-bucket-protect", bucket: params.bucket, detail });
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }

  // The binding check runs before any write, so a refused bucket is left exactly as it was.
  const bindingRefusal = await publicBindingRefusal(identity, params.bucket);
  if (bindingRefusal !== null) {
    return failure(bindingRefusal);
  }

  // Lifecycle first: should the lock write fail after it, the bucket only gained an expiry for trash/, which is
  // harmless on its own. The lock is what refuses deletes, and a re-run adds it.
  const lifecycleRules = await readRules(identity, params.bucket, "lifecycle");
  if ("error" in lifecycleRules) {
    return failure(lifecycleRules.error);
  }
  const lifecycle = mergeOwnedRule(lifecycleRules, MEDIA_TRASH_LIFECYCLE_RULE_ID, mediaTrashLifecycleRule(), lifecycleRuleMatches);
  if (lifecycle.change !== "unchanged") {
    const written = await writeRules(identity, params.bucket, "lifecycle", lifecycle.rules);
    if ("error" in written) {
      return failure(written.error);
    }
  }

  const lockRules = await readRules(identity, params.bucket, "lock");
  if ("error" in lockRules) {
    return failure(`${lockRules.error} (the lifecycle rule is ${lifecycle.change})`);
  }
  const lock = mergeOwnedRule(lockRules, MEDIA_TRASH_LOCK_RULE_ID, mediaTrashLockRule(), lockRuleMatches);
  if (lock.change !== "unchanged") {
    const written = await writeRules(identity, params.bucket, "lock", lock.rules);
    if ("error" in written) {
      return failure(`${written.error} (the lifecycle rule is ${lifecycle.change})`);
    }
  }

  return {
    ok: true,
    op: "media-bucket-protect",
    bucket: params.bucket,
    lifecycle: lifecycle.change,
    lock: lock.change,
    otherLifecycleRules: lifecycle.others,
    otherLockRules: lock.others,
  };
}

// ── media-site-credential-install ─────────────────────────────────────────────────────────────────────

export type MediaSiteCredentialInstallResult =
  | {
      ok: true;
      op: "media-site-credential-install";
      slug: string;
      bucket: string;
      workerUrl: string;
      /** The constants the file node wrote. Names only: the token value never leaves the agency side. */
      constants: readonly string[];
      /**
       * sha256 of the wp-config-real.php the file node wrote (infra#35), 64 lowercase hex. The orchestrator passes it as
       * expectSha256 to the web node's /revalidate-platform. Absent when an older file node does not report it.
       */
      configSha256?: string;
    }
  | { ok: false; op: "media-site-credential-install"; slug: string; bucket: string; detail: string };

const CONFIG_SHA256_PATTERN = /^[a-f0-9]{64}$/;

/** The wp-config constants of Worker mode (agreed with infra: update-r2-config.sh, 43b21b6). */
export const MEDIA_WORKER_MODE_CONSTANTS = ["DOUBLEYOUP_MEDIA_WORKER_URL", "DOUBLEYOUP_MEDIA_SITE_TOKEN"] as const;

interface FileAgentTarget {
  url: string;
  token: string;
  source: "job" | "env";
}

function fileAgentTargetFor(params: MediaSiteCredentialInstallParams, env: Env): FileAgentTarget | null {
  if (params.fileAgentUrl !== undefined && params.fileAgentToken !== undefined) {
    return { url: params.fileAgentUrl, token: params.fileAgentToken, source: "job" };
  }
  if (env.CELL_FILE_AGENT_URL && env.CELL_FILE_AGENT_TOKEN) {
    return { url: env.CELL_FILE_AGENT_URL, token: env.CELL_FILE_AGENT_TOKEN, source: "env" };
  }
  return null;
}

export async function actuateMediaSiteCredentialInstall(
  params: MediaSiteCredentialInstallParams,
  env: Env,
): Promise<MediaSiteCredentialInstallResult> {
  const failure = (detail: string): MediaSiteCredentialInstallResult => ({
    ok: false,
    op: "media-site-credential-install",
    slug: params.slug,
    bucket: params.bucket,
    detail,
  });
  const secret = configuredMediaSiteSecret(env);
  if (secret === null) {
    return failure("MEDIA_SITE_SECRET is not configured on this Worker (at least 32 characters).");
  }
  const fileAgent = fileAgentTargetFor(params, env);
  if (fileAgent === null) {
    return failure(
      "the signed job names no file-node cell-agent (fileAgentUrl / fileAgentToken), and CELL_FILE_AGENT_URL / CELL_FILE_AGENT_TOKEN are not configured on this Worker.",
    );
  }
  const credential = await mediaSiteCredential(secret, params.bucket);

  // redirect:"manual" for the same reason as r2-site-key-install: a redirect means a wrong agent URL, and following
  // it would send the credential and the bearer to another host.
  let response: Response;
  try {
    response = await fetch(`${stripTrailingSlash(fileAgent.url)}/update-r2-config`, {
      method: "POST",
      headers: { authorization: `Bearer ${fileAgent.token}`, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({
        slug: params.slug,
        bucket: params.bucket,
        media_worker_url: params.workerUrl,
        media_site_token: credential,
      }),
      redirect: "manual",
    });
  } catch (err) {
    // Re-running is safe (the credential is derived), so the caller just retries.
    return failure(`could not reach the file-node cell-agent /update-r2-config: ${errorMessage(err)}. Safe to retry.`);
  }

  if (response.status === 0 || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => {});
    return failure(`the file-node cell-agent redirected (HTTP ${response.status}): refusing to follow.`);
  }
  const edgeRefusal = await agentEdgeLockRefusalDetail(response, "the file-node cell-agent /update-r2-config");
  if (edgeRefusal !== null) {
    await response.body?.cancel().catch(() => {});
    return failure(edgeRefusal);
  }
  if (response.status === 401 || response.status === 403) {
    await response.body?.cancel().catch(() => {});
    let rejectedTokenName = "CELL_FILE_AGENT_TOKEN";
    if (fileAgent.source === "job") {
      rejectedTokenName = "the fileAgentToken of the signed job";
    }
    return failure(`the file-node cell-agent rejected ${rejectedTokenName} (bearer auth failed).`);
  }
  const read = await readBodyCapped(response, AGENT_REPLY_MAX_BYTES);
  if (!read.ok) {
    return failure(read.detail);
  }
  let body: { ok?: unknown; error?: unknown; stderr?: unknown; configSha256?: unknown } | null = null;
  try {
    body = JSON.parse(read.text);
  } catch {
    body = null;
  }
  if (!response.ok || body === null || body.ok !== true) {
    let reason = "";
    if (body !== null && typeof body.error === "string") {
      reason = `: ${body.error}`;
    }
    let stderr = "";
    if (body !== null && typeof body.stderr === "string" && body.stderr !== "") {
      // The agent's stderr never holds the token (update-r2-config.sh prints names, not values), but cap it anyway.
      stderr = ` (${body.stderr.slice(0, 500)})`;
    }
    return failure(`the file-node cell-agent refused /update-r2-config (HTTP ${response.status})${reason}${stderr}`);
  }
  const result: MediaSiteCredentialInstallResult = {
    ok: true,
    op: "media-site-credential-install",
    slug: params.slug,
    bucket: params.bucket,
    workerUrl: params.workerUrl,
    constants: MEDIA_WORKER_MODE_CONSTANTS,
  };
  // An older file node sends no configSha256: that stays a success without the field.
  if (body.configSha256 === undefined) {
    return result;
  }
  // A present but malformed hash is a failure, not a success the caller cannot check. The detail never echoes the value.
  if (typeof body.configSha256 !== "string" || !CONFIG_SHA256_PATTERN.test(body.configSha256)) {
    return failure("the file-node cell-agent answered /update-r2-config with a configSha256 that is not 64 lowercase hex characters.");
  }
  result.configSha256 = body.configSha256;
  return result;
}

// ── media-site-key-revoke ─────────────────────────────────────────────────────────────────────────────

export type MediaSiteKeyRevokeResult =
  | { ok: true; op: "media-site-key-revoke"; slug: string; bucket: string; tokenId: string; status: "revoked" | "already-absent" }
  | { ok: false; op: "media-site-key-revoke"; slug: string; bucket: string; detail: string };

export async function actuateMediaSiteKeyRevoke(params: MediaSiteKeyRevokeParams, env: Env): Promise<MediaSiteKeyRevokeResult> {
  // The hub#43 revoke already does exactly this: read the key, delete it only when its NAME proves that
  // r2-site-key-install minted it for this bucket, and treat 404 as already-absent.
  const revoked = await actuateR2SiteKeyRevoke({ bucket: params.bucket, tokenId: params.tokenId }, env);
  if (!revoked.ok) {
    return { ok: false, op: "media-site-key-revoke", slug: params.slug, bucket: params.bucket, detail: revoked.detail };
  }
  return {
    ok: true,
    op: "media-site-key-revoke",
    slug: params.slug,
    bucket: params.bucket,
    tokenId: revoked.tokenId,
    status: revoked.status,
  };
}

// ── media-trash-list ──────────────────────────────────────────────────────────────────────────────────

export type MediaTrashListResult =
  | {
      ok: true;
      op: "media-trash-list";
      bucket: string;
      entries: MediaTrashEntry[];
      /** Pass back as `cursor` for the next page; null on the last page. */
      cursor: string | null;
    }
  | { ok: false; op: "media-trash-list"; bucket: string; detail: string };

export async function readMediaTrashList(params: MediaTrashListParams, env: Env): Promise<MediaTrashListResult> {
  const failure = (detail: string): MediaTrashListResult => ({ ok: false, op: "media-trash-list", bucket: params.bucket, detail });
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }
  const listPrefix = `${MEDIA_TRASH_PREFIX}${params.prefix ?? ""}`;
  const page = await listMediaObjects(identity, params.bucket, listPrefix, MEDIA_TRASH_LIST_PAGE_SIZE, params.cursor);
  if ("error" in page) {
    return failure(page.error);
  }
  return { ok: true, op: "media-trash-list", bucket: params.bucket, entries: page.entries, cursor: page.nextCursor };
}

// ── media-restore ─────────────────────────────────────────────────────────────────────────────────────

export type MediaRestoreResult =
  | {
      ok: true;
      op: "media-restore";
      bucket: string;
      trashKey: string;
      targetKey: string;
      status: "restored" | "already-restored";
    }
  | {
      ok: false;
      op: "media-restore";
      bucket: string;
      /** 404: no such trash object. 409: the target holds another revision. 412: the trash object changed during the copy. */
      code?: 404 | 409 | 412;
      detail: string;
    };

export async function actuateMediaRestore(params: MediaRestoreParams, env: Env): Promise<MediaRestoreResult> {
  const failure = (detail: string, code?: 404 | 409 | 412): MediaRestoreResult => {
    const result: MediaRestoreResult = { ok: false, op: "media-restore", bucket: params.bucket, detail };
    if (code !== undefined) {
      result.code = code;
    }
    return result;
  };
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }
  const source = await headMediaObject(identity, params.bucket, params.trashKey);
  if (source !== null && "error" in source) {
    return failure(source.error);
  }
  if (source === null) {
    return failure(`${params.trashKey} is not in trash (expired, or never there).`, 404);
  }
  const target = await headMediaObject(identity, params.bucket, params.targetKey);
  if (target !== null && "error" in target) {
    return failure(target.error);
  }
  if (target !== null && sameMediaRevision(target, source)) {
    return alreadyRestored(params);
  }
  if (target !== null) {
    return failure(`${params.targetKey} already exists with another revision: a restore never overwrites. Restore to another targetKey.`, 409);
  }
  // Create-once in R2 itself: copyMediaObject signs cf-copy-destination-if-none-match: *, so a live object that a
  // site uploaded after the HEAD above is never replaced. The copy keeps the trash object's metadata
  // (x-amz-metadata-directive: COPY), and the trash object stays in trash.
  const copied = await copyMediaObject(identity, params.bucket, params.trashKey, params.targetKey, source.etag);
  if (copied.ok) {
    return {
      ok: true,
      op: "media-restore",
      bucket: params.bucket,
      trashKey: params.trashKey,
      targetKey: params.targetKey,
      status: "restored",
    };
  }
  if (copied.status !== 412) {
    return failure(copied.error);
  }
  // 412: the target appeared after the HEAD, or the trash object changed. Read the target again to tell which.
  const recheck = await headMediaObject(identity, params.bucket, params.targetKey);
  if (recheck !== null && "error" in recheck) {
    return failure(recheck.error);
  }
  if (recheck !== null && sameMediaRevision(recheck, source)) {
    return alreadyRestored(params);
  }
  if (recheck !== null) {
    return failure(`${params.targetKey} was created during the restore: nothing was overwritten. Restore to another targetKey.`, 409);
  }
  return failure(`${params.trashKey} changed during the restore: nothing was restored.`, 412);
}

function alreadyRestored(params: MediaRestoreParams): MediaRestoreResult {
  return {
    ok: true,
    op: "media-restore",
    bucket: params.bucket,
    trashKey: params.trashKey,
    targetKey: params.targetKey,
    status: "already-restored",
  };
}

// ── media-bulk-credential ─────────────────────────────────────────────────────────────────────────────

export type MediaBulkCredentialResult =
  | {
      ok: true;
      op: "media-bulk-credential";
      bucket: string;
      prefix: string;
      endpoint: string;
      region: "auto";
      accessKeyId: string;
      secretAccessKey: string;
      sessionToken: string;
      expiresAt: string;
    }
  | { ok: false; op: "media-bulk-credential"; bucket: string; detail: string };

export async function actuateMediaBulkCredential(params: MediaBulkCredentialParams, env: Env): Promise<MediaBulkCredentialResult> {
  const failure = (detail: string): MediaBulkCredentialResult => ({ ok: false, op: "media-bulk-credential", bucket: params.bucket, detail });
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }
  // The validator already pins the prefix under the bucket's own site prefix; check once more before minting.
  if (!params.prefix.startsWith(`${mediaBucketSitePrefix(params.bucket)}/`)) {
    return failure("prefix is outside the site's prefix: refusing.");
  }
  const reply = await cfJson("POST", `/accounts/${encodeURIComponent(identity.accountId)}/r2/temp-access-credentials`, identity.apiToken, {
    bucket: params.bucket,
    parentAccessKeyId: identity.accessKeyId,
    permission: "object-read-write",
    ttlSeconds: params.ttlSeconds,
    prefixes: [params.prefix],
  });
  if ("error" in reply) {
    return failure(reply.error);
  }
  if (reply.status === 401 || reply.status === 403) {
    return failure("Cloudflare denied the temporary credential: R2_PROVISION_API_TOKEN needs Workers R2 Storage: Edit.");
  }
  const result = (reply.envelope?.result ?? null) as { accessKeyId?: unknown; secretAccessKey?: unknown; sessionToken?: unknown } | null;
  const complete =
    result !== null &&
    typeof result.accessKeyId === "string" &&
    result.accessKeyId !== "" &&
    typeof result.secretAccessKey === "string" &&
    result.secretAccessKey !== "" &&
    typeof result.sessionToken === "string" &&
    result.sessionToken !== "";
  if (reply.status !== 200 || !reply.envelope?.success || !complete) {
    return failure(`minting the temporary credential failed with HTTP ${reply.status}${cloudflareErrorMessage(reply.envelope)}`);
  }
  return {
    ok: true,
    op: "media-bulk-credential",
    bucket: params.bucket,
    prefix: params.prefix,
    endpoint: identity.endpoint,
    region: "auto",
    accessKeyId: result.accessKeyId as string,
    secretAccessKey: result.secretAccessKey as string,
    sessionToken: result.sessionToken as string,
    expiresAt: new Date(Date.now() + params.ttlSeconds * 1000).toISOString(),
  };
}

// ── media-backup-read-credential (agency-orchestrator#67) ────────────────────────────────────────────

/**
 * The answer of media-backup-read-credential. accessKeyId, secretAccessKey and sessionToken are the credential; every
 * other field is a non-secret fact about what it is bound to. A failure carries no credential and no token: its
 * detail names only the HTTP status and Cloudflare's error message.
 */
export type MediaBackupReadCredentialResult =
  | {
      ok: true;
      op: "media-backup-read-credential";
      accountId: string;
      bucket: string;
      prefixes: string[];
      permission: "object-read-only";
      endpoint: string;
      region: "auto";
      ttlSeconds: number;
      accessKeyId: string;
      secretAccessKey: string;
      sessionToken: string;
      expiresAt: string;
    }
  | { ok: false; op: "media-backup-read-credential"; bucket: string; detail: string };

export async function actuateMediaBackupReadCredential(
  params: MediaBackupReadCredentialParams,
  env: Env,
): Promise<MediaBackupReadCredentialResult> {
  const failure = (detail: string): MediaBackupReadCredentialResult => ({
    ok: false,
    op: "media-backup-read-credential",
    bucket: params.bucket,
    detail,
  });
  // The validator already pins the prefixes to the bucket's allowlist; check once more before minting, so a caller
  // that skips the validator can still not widen the credential.
  const allowedPrefixes = mediaBackupReadAllowedPrefixes(params.bucket);
  if (params.prefixes.length === 0) {
    return failure("no prefix named: refusing.");
  }
  for (const prefix of params.prefixes) {
    if (!allowedPrefixes.includes(prefix)) {
      return failure("a prefix is outside the backup allowlist: refusing.");
    }
  }
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }
  // Remember when the request left, so the reported expiry is never later than the one Cloudflare sets.
  const requestedAtMs = Date.now();
  const reply = await cfJson("POST", `/accounts/${encodeURIComponent(identity.accountId)}/r2/temp-access-credentials`, identity.apiToken, {
    bucket: params.bucket,
    parentAccessKeyId: identity.accessKeyId,
    permission: "object-read-only",
    ttlSeconds: params.ttlSeconds,
    prefixes: params.prefixes,
  });
  if ("error" in reply) {
    return failure(reply.error);
  }
  if (reply.status === 401 || reply.status === 403) {
    return failure("Cloudflare denied the temporary credential: R2_PROVISION_API_TOKEN needs Workers R2 Storage: Edit.");
  }
  const result = (reply.envelope?.result ?? null) as { accessKeyId?: unknown; secretAccessKey?: unknown; sessionToken?: unknown } | null;
  if (reply.status !== 200 || !reply.envelope?.success || result === null) {
    return failure(`minting the temporary credential failed with HTTP ${reply.status}${cloudflareErrorMessage(reply.envelope)}`);
  }
  const accessKeyId = result.accessKeyId;
  const secretAccessKey = result.secretAccessKey;
  const sessionToken = result.sessionToken;
  if (typeof accessKeyId !== "string" || accessKeyId === "") {
    return failure("Cloudflare's answer had no accessKeyId: refusing an incomplete credential.");
  }
  if (typeof secretAccessKey !== "string" || secretAccessKey === "") {
    return failure("Cloudflare's answer had no secretAccessKey: refusing an incomplete credential.");
  }
  if (typeof sessionToken !== "string" || sessionToken === "") {
    return failure("Cloudflare's answer had no sessionToken: refusing an incomplete credential.");
  }
  return {
    ok: true,
    op: "media-backup-read-credential",
    accountId: identity.accountId,
    bucket: params.bucket,
    prefixes: [...params.prefixes],
    permission: "object-read-only",
    endpoint: identity.endpoint,
    region: "auto",
    ttlSeconds: params.ttlSeconds,
    accessKeyId,
    secretAccessKey,
    sessionToken,
    expiresAt: new Date(requestedAtMs + params.ttlSeconds * 1000).toISOString(),
  };
}

// ── media-backup-drive-token (agency-orchestrator#90) ───────────────────────────────────────────────────

// Google gives a service-account access token a lifetime of one hour. mintGoogleAccessToken returns only the token,
// so the expiry is counted from the moment the request left: the reported expiry is never later than Google's.
const GOOGLE_ACCESS_TOKEN_LIFETIME_SECONDS = 3600;

/**
 * The answer of media-backup-drive-token. accessToken is the credential; every other field is a non-secret fact about
 * it. A failure carries no token and no Google response body: its detail is a fixed text written here.
 */
export type MediaBackupDriveTokenResult =
  | {
      ok: true;
      op: "media-backup-drive-token";
      accessToken: string;
      tokenType: "Bearer";
      expiresAt: string;
      serviceAccount: string;
      scope: typeof GOOGLE_SCOPE_DRIVE;
    }
  | { ok: false; op: "media-backup-drive-token"; detail: string };

/**
 * Mint a short-lived Google Drive access token from the agency's OWN service-account key (GCP_SERVICE_ACCOUNT_KEY), for
 * the backup runner's uploads to the agency's Shared Drive. The scope is fixed here; the job has no field to choose a
 * scope, an identity or a destination. The Drive ID is app config: the agency adds the service account's e-mail to
 * its Shared Drive, so the token reaches only what the agency shared with it.
 *
 * The token must never reach a log, an error, telemetry, a durable job or a replay record. That is why the failure
 * path drops the thrown error: mintGoogleAccessToken puts the Google response body into its message.
 */
export async function actuateMediaBackupDriveToken(
  _params: MediaBackupDriveTokenParams,
  env: Env,
): Promise<MediaBackupDriveTokenResult> {
  const key = readServiceAccountKey(env);
  if (!key.ok) {
    return { ok: false, op: "media-backup-drive-token", detail: key.detail };
  }
  const requestedAtMs = Date.now();
  let accessToken: string;
  try {
    accessToken = await mintGoogleAccessToken({
      clientEmail: key.clientEmail,
      privateKeyPem: key.privateKeyPem,
      tokenUri: key.tokenUri,
      scope: GOOGLE_SCOPE_DRIVE,
    });
  } catch {
    return {
      ok: false,
      op: "media-backup-drive-token",
      detail:
        "could not mint a Google Drive token from GCP_SERVICE_ACCOUNT_KEY: check that the key is valid and not revoked, " +
        "and that the Google Drive API is enabled in the agency's GCP project.",
    };
  }
  return {
    ok: true,
    op: "media-backup-drive-token",
    accessToken,
    tokenType: "Bearer",
    expiresAt: new Date(requestedAtMs + GOOGLE_ACCESS_TOKEN_LIFETIME_SECONDS * 1000).toISOString(),
    serviceAccount: key.clientEmail,
    scope: GOOGLE_SCOPE_DRIVE,
  };
}

// ── media-backup-full-archive-read (agency-orchestrator#133, hub#892) ──────────────────────────────────

const FULL_ARCHIVE_OP = "media-backup-full-archive-read";
const FULL_ARCHIVE_LIST_PAGE_SIZE = 1000;
// Tier-2 writes one full archive (or one DB dump) per site per day, so 20 pages (20,000 keys, about 50 years of
// daily keys) is far more than a real prefix holds. The bound keeps one job from listing without end.
export const FULL_ARCHIVE_LIST_MAX_PAGES = 20;

/** The refusal reasons of media-backup-full-archive-read, as the runner records them. */
export type MediaBackupFullArchiveReadRefusal = "tier2-unreadable" | "tier2-not-configured";

export type MediaBackupFullArchiveReadResult =
  | {
      ok: true;
      op: typeof FULL_ARCHIVE_OP;
      found: true;
      key: string;
      size: number | null;
      etag: string | null;
      lastModified: string;
      url: string;
      expiresAt: string;
      ttlSeconds: number;
    }
  | { ok: true; op: typeof FULL_ARCHIVE_OP; found: false }
  | { ok: false; op: typeof FULL_ARCHIVE_OP; reason: MediaBackupFullArchiveReadRefusal; detail: string };

interface Tier2Store {
  endpoint: string | undefined;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
}

/**
 * The keys Tier-2 (infra storage-tier/backup-full-daily.sh) writes as a full archive: `<slug>/<YYYY-MM-DD>-full.tar.gz`,
 * or `<slug>/<YYYY-MM-DD>T<HHMMSS>Z-full.tar.gz` for a second run on the same UTC date. The slug is [a-z0-9-] only
 * (validated), so it needs no escaping. A DB-only dump (`-db.sql.gz`) and every other key do not match.
 */
export function fullArchiveKeyPattern(slug: string): RegExp {
  return new RegExp(`^${slug}/\\d{4}-\\d{2}-\\d{2}(T\\d{6}Z)?-full\\.tar\\.gz$`);
}

function refuseFullArchiveRead(
  slug: string,
  reason: MediaBackupFullArchiveReadRefusal,
  detail: string,
): MediaBackupFullArchiveReadResult {
  // One log line per refusal, so a store the Worker cannot read shows in the Worker log, not only in the runner's.
  // The detail is written here from the HTTP status and S3 error code only: never a secret or a provider body.
  console.warn(`${FULL_ARCHIVE_OP}: ${reason} for site ${slug}: ${detail}`);
  return { ok: false, op: FULL_ARCHIVE_OP, reason, detail };
}

/** The S3 error code of a refusal body, kept only when it is a plain code word (never free provider text). */
async function s3ErrorCodeOf(response: Response): Promise<string | null> {
  const text = (await response.text().catch(() => "")).slice(0, 2000);
  const code = extractXmlTag(text, "Code");
  if (code === null || !/^[A-Za-z0-9.]{1,64}$/.test(code)) {
    return null;
  }
  return code;
}

async function describeStoreRefusal(what: string, response: Response): Promise<string> {
  let detail = `${what} failed with HTTP ${response.status}`;
  const code = await s3ErrorCodeOf(response);
  if (code !== null) {
    detail += ` (${code})`;
  }
  if (response.status === 403) {
    detail += ": the Worker's S3_ACCESS_KEY_ID may write to S3_BUCKET but not list or read it";
  }
  return detail;
}

async function sendTier2Request(store: Tier2Store, method: "GET" | "HEAD", url: string): Promise<Response | { error: string }> {
  const signed = await signS3Request({
    method,
    url,
    region: store.region,
    accessKeyId: store.accessKeyId,
    secretAccessKey: store.secretAccessKey,
    pathIsEncoded: true,
  });
  try {
    return await fetch(signed.url, { method, headers: signed.headers, redirect: "manual" });
  } catch {
    // The thrown message can name the endpoint's own text; the fixed text below is enough to act on.
    return { error: "could not reach the S3 endpoint" };
  }
}

/**
 * Answer a presigned GET for the newest Tier-2 full archive of ONE site, from the Worker's own S3_BUCKET with its
 * own S3_* key. The bucket is never a param, and the presigned URL is for the one key chosen here, so a job can read
 * no other prefix, no other bucket, and can not write or delete. Path-style when S3_ENDPOINT is set (R2, MinIO,
 * Wasabi), virtual-hosted AWS when it is not, the same as validateS3 and presignS3Get.
 */
export async function actuateMediaBackupFullArchiveRead(
  params: MediaBackupFullArchiveReadParams,
  env: Env,
): Promise<MediaBackupFullArchiveReadResult> {
  if (!env.S3_ACCESS_KEY_ID || !env.S3_SECRET_ACCESS_KEY || !env.S3_BUCKET) {
    return refuseFullArchiveRead(
      params.slug,
      "tier2-not-configured",
      "the Tier-2 store is not configured: set the S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY and S3_BUCKET secrets.",
    );
  }
  let endpoint: string | undefined = undefined;
  if (env.S3_ENDPOINT) {
    endpoint = stripTrailingSlash(env.S3_ENDPOINT);
  }
  const store: Tier2Store = {
    endpoint,
    bucket: env.S3_BUCKET,
    region: env.S3_REGION || "us-east-1",
    accessKeyId: env.S3_ACCESS_KEY_ID,
    secretAccessKey: env.S3_SECRET_ACCESS_KEY,
  };
  const prefix = `${params.slug}/`;
  const archiveKeyPattern = fullArchiveKeyPattern(params.slug);
  const bucketUrl = s3BucketUrl(store);

  let newest: MediaTrashEntry | null = null;
  let newestMs = 0;
  let cursor: string | null = null;
  for (let page = 0; page < FULL_ARCHIVE_LIST_MAX_PAGES; page += 1) {
    const query = new URLSearchParams();
    query.set("list-type", "2");
    query.set("prefix", prefix);
    query.set("max-keys", String(FULL_ARCHIVE_LIST_PAGE_SIZE));
    if (cursor !== null) {
      query.set("continuation-token", cursor);
    }
    const response = await sendTier2Request(store, "GET", `${bucketUrl}?${query.toString()}`);
    if ("error" in response) {
      return refuseFullArchiveRead(params.slug, "tier2-unreadable", `listing ${prefix}: ${response.error}`);
    }
    if (response.status !== 200) {
      return refuseFullArchiveRead(params.slug, "tier2-unreadable", await describeStoreRefusal(`listing ${prefix}`, response));
    }
    const parsed = parseListObjectsV2Page(await response.text(), prefix);
    if ("error" in parsed) {
      return refuseFullArchiveRead(params.slug, "tier2-unreadable", parsed.error);
    }
    for (const entry of parsed.entries) {
      if (!archiveKeyPattern.test(entry.key) || entry.lastModified === null) {
        continue;
      }
      const lastModifiedMs = Date.parse(entry.lastModified);
      if (Number.isNaN(lastModifiedMs)) {
        continue;
      }
      // Ties on LastModified go to the later key name, so the choice does not depend on the listing order.
      const isNewer = newest === null || lastModifiedMs > newestMs || (lastModifiedMs === newestMs && entry.key > newest.key);
      if (isNewer) {
        newest = entry;
        newestMs = lastModifiedMs;
      }
    }
    cursor = parsed.nextCursor;
    if (cursor === null) {
      break;
    }
  }
  if (cursor !== null) {
    // Listing stopped at the bound, so a newer archive may sit on a later page. Refuse rather than answer an
    // archive that may not be the newest.
    return refuseFullArchiveRead(
      params.slug,
      "tier2-unreadable",
      `listing ${prefix} has more than ${FULL_ARCHIVE_LIST_MAX_PAGES * FULL_ARCHIVE_LIST_PAGE_SIZE} keys; refusing to guess the newest archive`,
    );
  }
  if (newest === null) {
    return { ok: true, op: FULL_ARCHIVE_OP, found: false };
  }

  // A key may hold s3:ListBucket but not s3:GetObject. HEAD needs the same right as GET, so this turns such a key
  // into a clear refusal here, not into a 403 on the runner's download.
  const head = await sendTier2Request(store, "HEAD", `${bucketUrl}/${encodeS3KeyPath(newest.key)}`);
  if ("error" in head) {
    return refuseFullArchiveRead(params.slug, "tier2-unreadable", `reading ${newest.key}: ${head.error}`);
  }
  if (head.status !== 200) {
    return refuseFullArchiveRead(params.slug, "tier2-unreadable", await describeStoreRefusal(`reading ${newest.key}`, head));
  }

  const requestedAtMs = Date.now();
  const presigned = await presignS3Get({
    endpoint: store.endpoint,
    bucket: store.bucket,
    region: store.region,
    accessKeyId: store.accessKeyId,
    secretAccessKey: store.secretAccessKey,
    key: newest.key,
    expiresSeconds: params.ttlSeconds,
    nowMs: requestedAtMs,
  });
  return {
    ok: true,
    op: FULL_ARCHIVE_OP,
    found: true,
    key: newest.key,
    size: newest.size,
    etag: newest.etag,
    lastModified: new Date(newestMs).toISOString(),
    url: presigned.url,
    expiresAt: new Date(requestedAtMs + params.ttlSeconds * 1000).toISOString(),
    ttlSeconds: params.ttlSeconds,
  };
}

// ── media-restore-write-credential (agency-orchestrator#242, hub#896) ───────────────────────────────

const RESTORE_WRITE_OP = "media-restore-write-credential";

/** The refusal reasons of media-restore-write-credential, as the runner records them. */
export type MediaRestoreWriteCredentialRefusal =
  | "media-api-not-configured"
  | "store-unreachable"
  | "bucket-not-in-account";

/**
 * The answer of media-restore-write-credential. `token` is the capability; every other field is a non-secret fact
 * about it. A refusal carries no token.
 */
export type MediaRestoreWriteCredentialResult =
  | {
      ok: true;
      op: typeof RESTORE_WRITE_OP;
      bucket: string;
      mode: MediaRestoreWriteMode;
      token: string;
      expiresAt: string;
    }
  | { ok: false; op: typeof RESTORE_WRITE_OP; bucket: string; reason: MediaRestoreWriteCredentialRefusal; detail: string };

function refuseRestoreWrite(
  bucket: string,
  reason: MediaRestoreWriteCredentialRefusal,
  detail: string,
): MediaRestoreWriteCredentialResult {
  // One log line per refusal, so a bucket the Worker cannot write shows in the Worker log, not only in the runner's.
  // The detail is written here or comes from mediaStoreIdentity / deniedOrFailed: never a token or a secret.
  console.warn(`${RESTORE_WRITE_OP}: ${reason} for bucket ${bucket}: ${detail}`);
  return { ok: false, op: RESTORE_WRITE_OP, bucket, reason, detail };
}

/**
 * Issue a restore token for one bucket and one mode. Before it issues one, the Worker proves that it can write the
 * bucket at all: its own R2 identity resolves (mediaStoreIdentity), and the bucket exists in that account (a GET of
 * the bucket on the Cloudflare API). A bucket in another account, for example a site whose media is still on the
 * platform's R2 (hub#43), is refused here, never a token that only fails later on every object.
 * Not idempotent (each run issues a token with a new expiry), but harmless to repeat: the old token expires on its own.
 */
export async function actuateMediaRestoreWriteCredential(
  params: MediaRestoreWriteCredentialParams,
  env: Env,
): Promise<MediaRestoreWriteCredentialResult> {
  const secret = configuredMediaSiteSecret(env);
  if (secret === null) {
    return refuseRestoreWrite(params.bucket, "media-api-not-configured", "the media API is not configured on this Worker (MEDIA_SITE_SECRET).");
  }
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return refuseRestoreWrite(params.bucket, "store-unreachable", identity.error);
  }
  const bucketApiPath = `/accounts/${encodeURIComponent(identity.accountId)}/r2/buckets/${encodeURIComponent(params.bucket)}`;
  const reply = await cfJson("GET", bucketApiPath, identity.apiToken);
  if ("error" in reply) {
    return refuseRestoreWrite(params.bucket, "store-unreachable", reply.error);
  }
  if (reply.status === 404) {
    return refuseRestoreWrite(
      params.bucket,
      "bucket-not-in-account",
      `the bucket ${params.bucket} is not in this Worker's R2 account (${identity.accountId}): the Worker cannot write it.`,
    );
  }
  if (reply.status !== 200 || !reply.envelope?.success) {
    return refuseRestoreWrite(params.bucket, "store-unreachable", deniedOrFailed(`reading the bucket ${params.bucket}`, reply));
  }

  const issuedAtMs = Date.now();
  const exp = Math.floor(issuedAtMs / 1000) + params.ttlSeconds;
  const token = await mintMediaRestoreToken(secret, { bucket: params.bucket, mode: params.mode, exp });
  return {
    ok: true,
    op: RESTORE_WRITE_OP,
    bucket: params.bucket,
    mode: params.mode,
    token,
    expiresAt: new Date(exp * 1000).toISOString(),
  };
}
