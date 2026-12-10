// agency-orchestrator#169 (hub#986) — `r2-bucket-rules-read`: READ the lock and lifecycle rules of ONE general R2
// bucket in the Worker's pinned Cloudflare account. It never writes: every Cloudflare call here is a GET, also the
// credential check in mediaStoreIdentity (GET /accounts, GET /tokens/verify). It does not call media-bucket-protect.
//
//   1. GET /accounts/{account}/r2/buckets/{bucket}            404 -> exists:false, no further call
//   2. GET /accounts/{account}/r2/buckets/{bucket}/lock       every lock rule, disabled ones included
//   3. GET /accounts/{account}/r2/buckets/{bucket}/lifecycle  every lifecycle rule, as Cloudflare returned it
//
// FAIL CLOSED: a denied token, a transport error, an unexpected status or a rule this code does not fully understand
// is ok:false with the reason. Nothing is dropped, and a failure is never reported as an empty rule list.

import type { Env } from "./env.js";
import { cloudflareErrorMessage } from "./actuate.js";
import { bucketPath, cfJson, deniedOrFailed } from "./actuate-media.js";
import type { R2BucketRulesReadParams } from "./dispatch-params-r2-bucket-rules.js";
import { mediaStoreIdentity, type MediaStoreIdentity } from "./media-store.js";

const OP = "r2-bucket-rules-read";

/** The condition of one lock rule, with Cloudflare's own type names. */
export type R2LockCondition =
  | { type: "Age"; maxAgeSeconds: number }
  | { type: "Date"; date: string }
  | { type: "Indefinite" };

export interface R2LockRule {
  id: string;
  /** The key prefix the rule covers. An empty string is the whole bucket (Cloudflare omits the prefix then). */
  prefix: string;
  enabled: boolean;
  condition: R2LockCondition;
}

export type R2BucketRulesReadResult =
  | {
      ok: true;
      op: "r2-bucket-rules-read";
      bucket: string;
      exists: boolean;
      lockRules: R2LockRule[];
      /** Each lifecycle rule exactly as Cloudflare returned it (it has a string id and a boolean enabled). */
      lifecycleRules: Record<string, unknown>[];
    }
  | { ok: false; op: "r2-bucket-rules-read"; bucket: string; detail: string };

type Failure = { error: string };

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** GET the bucket's metadata: true when it exists, false on a 404, an error for anything else. */
async function readBucketExists(identity: MediaStoreIdentity, bucket: string): Promise<boolean | Failure> {
  const path = `/accounts/${encodeURIComponent(identity.accountId)}/r2/buckets/${encodeURIComponent(bucket)}`;
  const reply = await cfJson("GET", path, identity.apiToken);
  if ("error" in reply) {
    return reply;
  }
  if (reply.status === 404) {
    return false;
  }
  if (reply.status !== 200) {
    return { error: deniedOrFailed(`reading the bucket ${bucket}`, reply) };
  }
  if (!reply.envelope?.success || !isPlainRecord(reply.envelope.result)) {
    return { error: `reading the bucket ${bucket} returned an answer this Worker does not understand (HTTP 200)${cloudflareErrorMessage(reply.envelope)}` };
  }
  return true;
}

/**
 * GET one rules endpoint and return its raw rule list. The bucket is known to exist here, so a 404 is a failure of
 * the rules endpoint, not a missing bucket. A `rules` key that is absent or null is an empty list (Cloudflare omits
 * it when a bucket has no rules; media-bucket-protect's readRules reads it the same way).
 */
async function readRawRules(identity: MediaStoreIdentity, bucket: string, sub: "lock" | "lifecycle"): Promise<unknown[] | Failure> {
  const what = `reading the ${sub} rules of ${bucket}`;
  const reply = await cfJson("GET", bucketPath(identity, bucket, sub), identity.apiToken);
  if ("error" in reply) {
    return reply;
  }
  if (reply.status === 404) {
    return { error: `${what} failed with HTTP 404 although the bucket exists${cloudflareErrorMessage(reply.envelope)}` };
  }
  if (reply.status !== 200) {
    return { error: deniedOrFailed(what, reply) };
  }
  if (!reply.envelope?.success || !isPlainRecord(reply.envelope.result)) {
    return { error: `${what} returned an answer this Worker does not understand (HTTP 200)${cloudflareErrorMessage(reply.envelope)}` };
  }
  const rules = reply.envelope.result.rules;
  if (rules === undefined || rules === null) {
    return [];
  }
  if (!Array.isArray(rules)) {
    return { error: `the ${sub} rules of ${bucket} are not a list` };
  }
  return rules;
}

function parseLockCondition(raw: unknown): R2LockCondition | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  if (raw.type === "Age") {
    const maxAgeSeconds = raw.maxAgeSeconds;
    if (typeof maxAgeSeconds !== "number" || !Number.isInteger(maxAgeSeconds) || maxAgeSeconds <= 0) {
      return null;
    }
    return { type: "Age", maxAgeSeconds };
  }
  if (raw.type === "Date") {
    const date = raw.date;
    if (typeof date !== "string" || !Number.isFinite(Date.parse(date))) {
      return null;
    }
    return { type: "Date", date };
  }
  if (raw.type === "Indefinite") {
    return { type: "Indefinite" };
  }
  return null;
}

function parseLockRule(raw: unknown, bucket: string): R2LockRule | Failure {
  if (!isPlainRecord(raw) || typeof raw.id !== "string" || raw.id === "") {
    return { error: `a lock rule of ${bucket} has no id` };
  }
  const id = raw.id;
  if (typeof raw.enabled !== "boolean") {
    return { error: `the lock rule ${id} of ${bucket} has no enabled flag` };
  }
  let prefix = "";
  if (raw.prefix !== undefined && raw.prefix !== null) {
    if (typeof raw.prefix !== "string") {
      return { error: `the lock rule ${id} of ${bucket} has a prefix that is not a string` };
    }
    prefix = raw.prefix;
  }
  const condition = parseLockCondition(raw.condition);
  if (condition === null) {
    return { error: `the lock rule ${id} of ${bucket} has a condition this Worker does not understand` };
  }
  return { id, prefix, enabled: raw.enabled, condition };
}

/**
 * A lifecycle rule is returned as Cloudflare sent it, so the check returns a problem string (or null) instead of a
 * union with the rule: a raw rule could itself carry an `error` key.
 */
function lifecycleRuleProblem(raw: unknown, bucket: string): string | null {
  if (!isPlainRecord(raw) || typeof raw.id !== "string" || raw.id === "") {
    return `a lifecycle rule of ${bucket} has no id`;
  }
  if (typeof raw.enabled !== "boolean") {
    return `the lifecycle rule ${raw.id} of ${bucket} has no enabled flag`;
  }
  return null;
}

export async function readR2BucketRules(params: R2BucketRulesReadParams, env: Env): Promise<R2BucketRulesReadResult> {
  const bucket = params.bucket;
  const failure = (detail: string): R2BucketRulesReadResult => ({ ok: false, op: OP, bucket, detail });

  // mediaStoreIdentity refuses a token of any account other than R2_EXPECTED_ACCOUNT_ID, so every read below stays
  // in the Worker's pinned account.
  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }

  const exists = await readBucketExists(identity, bucket);
  if (typeof exists === "object") {
    return failure(exists.error);
  }
  if (!exists) {
    return { ok: true, op: OP, bucket, exists: false, lockRules: [], lifecycleRules: [] };
  }

  const rawLockRules = await readRawRules(identity, bucket, "lock");
  if ("error" in rawLockRules) {
    return failure(rawLockRules.error);
  }
  const lockRules: R2LockRule[] = [];
  for (const rawRule of rawLockRules) {
    const rule = parseLockRule(rawRule, bucket);
    if ("error" in rule) {
      return failure(rule.error);
    }
    lockRules.push(rule);
  }

  const rawLifecycleRules = await readRawRules(identity, bucket, "lifecycle");
  if ("error" in rawLifecycleRules) {
    return failure(rawLifecycleRules.error);
  }
  const lifecycleRules: Record<string, unknown>[] = [];
  for (const rawRule of rawLifecycleRules) {
    const problem = lifecycleRuleProblem(rawRule, bucket);
    if (problem !== null) {
      return failure(problem);
    }
    lifecycleRules.push(rawRule as Record<string, unknown>);
  }

  return { ok: true, op: OP, bucket, exists: true, lockRules, lifecycleRules };
}
