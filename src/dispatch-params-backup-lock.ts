// agency-orchestrator#181 (hub#987) — the params of the `backup-bucket-lock` op.
//
// Kept out of the hash-pinned twin blocks of dispatch-params.ts and dispatch-params-media.ts, like
// dispatch-params-r2-bucket-rules.ts. The app signer copies this rule: `{ bucket }` and nothing else, where `bucket`
// is a general R2 bucket name (isValidR2BucketName). The op itself then refuses any bucket that is not this
// Worker's Tier-2 S3_BUCKET, or that is its Tier-1 bucket.

import { isValidR2BucketName, type ParamsVerdict } from "./dispatch-params.js";

export interface BackupBucketLockParams {
  bucket: string;
}

export function validateBackupBucketLockParams(raw: unknown): ParamsVerdict<BackupBucketLockParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  const unknownKeys = Object.keys(record).filter((key) => key !== "bucket");
  if (unknownKeys.length > 0) {
    return { ok: false, reason: "backup-bucket-lock accepts only bucket" };
  }
  const bucket = record.bucket;
  if (typeof bucket !== "string" || !isValidR2BucketName(bucket)) {
    return {
      ok: false,
      reason: "bucket must be a valid R2 bucket name (3-63 chars, lowercase letters/digits/hyphens, alphanumeric at both ends)",
    };
  }
  return { ok: true, params: { bucket } };
}
