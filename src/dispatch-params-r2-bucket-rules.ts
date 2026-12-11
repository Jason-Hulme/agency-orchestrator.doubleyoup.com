// agency-orchestrator#169 (hub#986) — the params of the read-only `r2-bucket-rules-read` op.
//
// Kept out of the hash-pinned twin blocks of dispatch-params.ts and dispatch-params-media.ts, like
// dispatch-params-zone-cache-stats.ts. The app signer copies this rule: `{ bucket }` and nothing else, where
// `bucket` is any general R2 bucket name (isValidR2BucketName). No media prefix is required: the op reads the
// rules of any bucket in the Worker's pinned account, and it never writes.

import { isValidR2BucketName, type ParamsVerdict } from "./dispatch-params.js";

export interface R2BucketRulesReadParams {
  bucket: string;
}

export function validateR2BucketRulesReadParams(raw: unknown): ParamsVerdict<R2BucketRulesReadParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  const unknownKeys = Object.keys(record).filter((key) => key !== "bucket");
  if (unknownKeys.length > 0) {
    return { ok: false, reason: "r2-bucket-rules-read accepts only bucket" };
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
