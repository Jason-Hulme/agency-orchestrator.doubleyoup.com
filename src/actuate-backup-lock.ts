// agency-orchestrator#181 (hub#987) — `backup-bucket-lock`: make sure the Worker's Tier-2 backup bucket exists and
// carries ONE owned bucket-lock (WORM) rule. Tier-2 (the daily full archive) needs the lock: with no lock, a leaked
// Object Read & Write key can delete or overwrite the archives. Tier-1 (restic) must NEVER get a lock: restic deletes
// its own lock objects and prunes by delete, so a lock leaves it with an unremovable lock and a retention that never
// runs (hub#64).
//
//   0. Refuse, with no Cloudflare call, a bucket that is not S3_BUCKET or that is the Tier-1 bucket (S3_BACKUP_BUCKET,
//      or S3_BUCKET itself when S3_BACKUP_BUCKET is unset).
//   1. Answer code "not-r2", with no Cloudflare call, when S3_ENDPOINT is not `<account>.r2.cloudflarestorage.com`.
//   2. Resolve the R2 identity (R2_PROVISION_API_TOKEN, GET only) and refuse when its account is not the endpoint's.
//   3. POST /accounts/{account}/r2/buckets            create; 409 / "already exists" -> bucketCreated:false
//   4. GET  /accounts/{account}/r2/buckets/{bucket}/lock
//   5. PUT  /accounts/{account}/r2/buckets/{bucket}/lock   only when the owned rule is missing or wrong
//
// Read-modify-write like media-bucket-protect: every rule this op does not own is kept as it is. It never removes a
// lock rule and never shortens a retention. FAIL CLOSED: a Cloudflare error is ok:false with the reason.

import type { Env } from "./env.js";
import { createR2Bucket } from "./actuate.js";
import { mergeOwnedRule, readRules, writeRules } from "./actuate-media.js";
import type { BackupBucketLockParams } from "./dispatch-params-backup-lock.js";
import { mediaStoreIdentity } from "./media-store.js";

const OP = "backup-bucket-lock";

/** The id of the one lock rule this op owns. Every other rule id is left alone. */
export const BACKUP_BUCKET_LOCK_RULE_ID = "doubleyoup-backup-lock";

/**
 * The default lock of each Tier-2 backup bucket (hub#987). The values are copied exactly from the rule that Jason set
 * on syd's Tier-2 bucket `doubleyoup-agency-backups`: rule `agency-backups-worm-30d` (called `worm` in hub#987), read
 * with r2-bucket-rules-read on 2026-12-18 (doubleyoup#1006): enabled, prefix "" (the whole bucket), condition Age,
 * maxAgeSeconds 2592000 (30 days).
 */
export const BACKUP_BUCKET_LOCK_DEFAULT = {
  enabled: true,
  prefix: "",
  condition: { type: "Age", maxAgeSeconds: 2592000 },
} as const;

// An R2 S3 endpoint host: `<32-hex account id>.r2.cloudflarestorage.com`. A jurisdiction endpoint
// (`<account>.eu.r2...`) does not match, so it is answered as not-r2 too.
const R2_ENDPOINT_HOST_PATTERN = /^([0-9a-f]{32})\.r2\.cloudflarestorage\.com$/;

export type BackupBucketLockResult =
  | {
      ok: true;
      op: "backup-bucket-lock";
      bucket: string;
      /** True when this run created the bucket, false when it already existed. */
      bucketCreated: boolean;
      ruleId: typeof BACKUP_BUCKET_LOCK_RULE_ID;
      /** "unchanged": no lock write was made (the owned rule was right, or had a longer retention). */
      change: "created" | "updated" | "unchanged";
      /** How many lock rules of other owners the bucket holds (kept as they were). */
      others: number;
    }
  | {
      ok: false;
      op: "backup-bucket-lock";
      bucket: string;
      /** "not-r2": the Tier-2 store is not R2, nothing was read or written. Absent on every other failure. */
      code?: "not-r2";
      detail: string;
    };

function backupBucketLockRule(): Record<string, unknown> {
  return {
    id: BACKUP_BUCKET_LOCK_RULE_ID,
    enabled: BACKUP_BUCKET_LOCK_DEFAULT.enabled,
    prefix: BACKUP_BUCKET_LOCK_DEFAULT.prefix,
    condition: { ...BACKUP_BUCKET_LOCK_DEFAULT.condition },
  };
}

/** Cloudflare omits the prefix of a whole-bucket rule, so absent and null mean "" too. */
function rulePrefix(rule: Record<string, unknown>): unknown {
  if (rule.prefix === undefined || rule.prefix === null) {
    return "";
  }
  return rule.prefix;
}

/**
 * How the owned rule's retention compares with the default: "shorter-or-equal", "longer" (a longer Age, or
 * Indefinite), or "unknown" (a Date condition or a condition this Worker does not understand).
 */
function retentionVersusDefault(rule: Record<string, unknown>): "shorter-or-equal" | "longer" | "unknown" {
  const condition = rule.condition as { type?: unknown; maxAgeSeconds?: unknown } | undefined;
  if (condition?.type === "Indefinite") {
    return "longer";
  }
  if (condition?.type !== "Age" || typeof condition.maxAgeSeconds !== "number") {
    return "unknown";
  }
  if (condition.maxAgeSeconds > BACKUP_BUCKET_LOCK_DEFAULT.condition.maxAgeSeconds) {
    return "longer";
  }
  return "shorter-or-equal";
}

/**
 * The owned rule needs no write when it is enabled on the whole bucket with at least the default retention. A LONGER
 * retention counts as right (hub#987: never shorten a retention).
 */
function ownedLockRuleIsRight(rule: Record<string, unknown>): boolean {
  if (rule.enabled !== true) {
    return false;
  }
  if (rulePrefix(rule) !== BACKUP_BUCKET_LOCK_DEFAULT.prefix) {
    return false;
  }
  const condition = rule.condition as { type?: unknown; maxAgeSeconds?: unknown } | undefined;
  if (condition?.type === "Age" && condition.maxAgeSeconds === BACKUP_BUCKET_LOCK_DEFAULT.condition.maxAgeSeconds) {
    return true;
  }
  return retentionVersusDefault(rule) === "longer";
}

/**
 * Replacing an owned rule must never shorten a lock that is in force. A disabled rule locks nothing, and an enabled
 * Age rule at or below the default is not shortened by the default. Any other enabled owned rule (a longer retention
 * on a narrower prefix, a Date, an unknown condition) is left for a person. Returns the reason, or null.
 */
function shorteningRefusal(rule: Record<string, unknown>, bucket: string): string | null {
  if (rule.enabled !== true) {
    return null;
  }
  const comparison = retentionVersusDefault(rule);
  if (comparison === "shorter-or-equal") {
    return null;
  }
  return (
    `the lock rule ${BACKUP_BUCKET_LOCK_RULE_ID} of ${bucket} is enabled with a retention this op cannot keep ` +
    `(${JSON.stringify({ prefix: rulePrefix(rule), condition: rule.condition })}): replacing it could shorten a lock in ` +
    "force. Refusing to write; fix the rule by hand."
  );
}

/**
 * The account id in S3_ENDPOINT when it is an R2 endpoint, else null. The value is the agency's own setting, so a
 * value that is not a URL is answered as not-r2, not as a crash.
 */
function r2EndpointAccountId(endpoint: string): string | null {
  let host: string;
  try {
    host = new URL(endpoint).hostname.toLowerCase();
  } catch {
    return null;
  }
  const match = R2_ENDPOINT_HOST_PATTERN.exec(host);
  if (match === null) {
    return null;
  }
  return match[1] as string;
}

export async function actuateBackupBucketLock(params: BackupBucketLockParams, env: Env): Promise<BackupBucketLockResult> {
  const bucket = params.bucket;
  const failure = (detail: string): BackupBucketLockResult => ({ ok: false, op: OP, bucket, detail });

  const tier2Bucket = env.S3_BUCKET ?? "";
  if (tier2Bucket === "") {
    return failure("S3_BUCKET is not configured on this Worker, so it has no Tier-2 backup bucket to lock. Refusing.");
  }
  if (bucket !== tier2Bucket) {
    return failure(`${bucket} is not this Worker's Tier-2 backup bucket (S3_BUCKET). Refusing.`);
  }

  // The same fallback as the boot resolver (resolveAgencyObjectStoreForBoot): with S3_BACKUP_BUCKET unset, Tier-1
  // (restic) writes to S3_BUCKET too, and a lock there breaks restic's own lock objects and its prune (hub#64).
  let tier1Bucket = tier2Bucket;
  let tier1BucketEnvName = "S3_BUCKET, because S3_BACKUP_BUCKET is not set";
  if (env.S3_BACKUP_BUCKET) {
    tier1Bucket = env.S3_BACKUP_BUCKET;
    tier1BucketEnvName = "S3_BACKUP_BUCKET";
  }
  if (bucket === tier1Bucket) {
    return failure(
      `${bucket} is also this Worker's Tier-1 (restic) backup bucket (${tier1BucketEnvName}). restic must delete its ` +
        "own lock objects and prune, so a bucket lock would break Tier-1. Refusing. Give Tier-1 its own unlocked " +
        "bucket in S3_BACKUP_BUCKET first.",
    );
  }

  const endpoint = env.S3_ENDPOINT ?? "";
  if (endpoint === "") {
    return { ok: false, op: OP, bucket, code: "not-r2", detail: "S3_ENDPOINT is not set, so the Tier-2 store is not R2. Nothing was locked." };
  }
  const endpointAccountId = r2EndpointAccountId(endpoint);
  if (endpointAccountId === null) {
    return {
      ok: false,
      op: OP,
      bucket,
      code: "not-r2",
      detail: "S3_ENDPOINT is not an R2 endpoint (<account>.r2.cloudflarestorage.com), so the Tier-2 store is not R2. Nothing was locked.",
    };
  }

  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    return failure(identity.error);
  }
  // The op must never create or lock a bucket in another account than the one the backups go to.
  if (identity.accountId.toLowerCase() !== endpointAccountId) {
    return failure(
      `S3_ENDPOINT names the account ${endpointAccountId}, but R2_PROVISION_API_TOKEN is for the account ` +
        `${identity.accountId}. Refusing to create or lock a bucket in another account than the backups use.`,
    );
  }

  const created = await createR2Bucket(identity.accountId, identity.apiToken, bucket);
  if ("error" in created) {
    return failure(created.error);
  }
  const bucketCreated = created.status === "created";
  let bucketNote = "the bucket already existed";
  if (bucketCreated) {
    bucketNote = "the bucket was created";
  }

  const lockRules = await readRules(identity, bucket, "lock");
  if ("error" in lockRules) {
    return failure(`${lockRules.error} (${bucketNote}; no lock rule was written)`);
  }

  const ownedRules = lockRules.filter((rule) => rule.id === BACKUP_BUCKET_LOCK_RULE_ID);
  const singleRightRule = ownedRules.length === 1 && ownedLockRuleIsRight(ownedRules[0] as Record<string, unknown>);
  if (!singleRightRule) {
    for (const ownedRule of ownedRules) {
      const refusal = shorteningRefusal(ownedRule, bucket);
      if (refusal !== null) {
        // An edge case with no full handling (hub#987 asks for none): refuse, and log it so a person can find it.
        console.warn(`${OP}: ${refusal} (${bucketNote})`);
        return failure(`${refusal} (${bucketNote})`);
      }
    }
  }

  const merge = mergeOwnedRule(lockRules, BACKUP_BUCKET_LOCK_RULE_ID, backupBucketLockRule(), ownedLockRuleIsRight);
  if (merge.change !== "unchanged") {
    const written = await writeRules(identity, bucket, "lock", merge.rules);
    if ("error" in written) {
      return failure(`${written.error} (${bucketNote}; the lock rule is NOT set)`);
    }
  }

  return {
    ok: true,
    op: OP,
    bucket,
    bucketCreated,
    ruleId: BACKUP_BUCKET_LOCK_RULE_ID,
    change: merge.change,
    others: merge.others,
  };
}
