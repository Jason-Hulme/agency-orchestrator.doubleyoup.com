#!/usr/bin/env node
// agency-orchestrator#242 media restore write credential — LIVE PROOF against ONE scratch R2 bucket.
// See PROOF-MEDIA.md, "Restore write credential".
//
//   npm run proof:media-restore-write-credential -- <scratch bucket doubleyoup-media-<prefix>>
//
// It runs the Worker's own code (src/actuate-media.ts, src/media-site-api.ts, src/media-store.ts, src/sigv4.ts) in
// Node, with the agency's R2_PROVISION_API_TOKEN from the environment. MEDIA_SITE_SECRET is a random value made for
// this run only: the token is checked by the same code in the same process, so no real secret is needed. The
// per-bucket counters and key leases (a Durable Object in the Worker) are an in-memory stand-in here; the real
// Durable Object is tested in test/nonce-store.worker.test.ts.
//
// It proves:
//   (m) the op issues an add and a replace token for the bucket, and refuses a bucket that is not in the account;
//   (a) an add token gets a create-once PUT that R2 accepts for a new key and refuses (412) for an existing key,
//       and the add token is refused on /media/replace, /media/delete, /media/rename and /media/list;
//   (r) a replace token moves the existing object to trash, then its PUT writes the new bytes; the old bytes are
//       in trash;
//   (x) a token of another bucket, an expired token and a tampered token are refused, and nothing is written.
//
// It never prints the admin token, the restore token or a presigned URL. It removes the objects it wrote with the
// admin token at the end. When the bucket is under the media-bucket-protect lock, the trash/ object stays for 30
// days: use a scratch bucket that never ran media-bucket-protect.

import { register } from "node:module";
import { randomBytes } from "node:crypto";

// The Worker source imports "./x.js" for its "./x.ts" files (bundler resolution). Map that for Node, which then
// strips the types itself (Node 22.18 or newer).
register(
  "data:text/javascript," +
    encodeURIComponent(`
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
export async function resolve(specifier, context, next) {
  const fromTs = context.parentURL !== undefined && context.parentURL.endsWith(".ts");
  if (fromTs && specifier.startsWith(".") && specifier.endsWith(".js")) {
    const tsUrl = new URL(specifier.slice(0, -3) + ".ts", context.parentURL);
    if (existsSync(fileURLToPath(tsUrl))) {
      return next(tsUrl.href, context);
    }
  }
  return next(specifier, context);
}`),
);

const { mediaStoreIdentity, mediaObjectUrl } = await import("../src/media-store.ts");
const { actuateMediaRestoreWriteCredential } = await import("../src/actuate-media.ts");
const { validateMediaRestoreWriteCredentialParams, mediaBucketSitePrefix } = await import("../src/dispatch-params-media.ts");
const { handleMediaSiteRequest, mintMediaRestoreToken } = await import("../src/media-site-api.ts");
const { signS3Request } = await import("../src/sigv4.ts");

function usage(message) {
  if (message) {
    console.error(`error: ${message}`);
  }
  console.error("usage: npm run proof:media-restore-write-credential -- <scratch bucket doubleyoup-media-<prefix>>");
  console.error("environment: R2_PROVISION_API_TOKEN (required), R2_EXPECTED_ACCOUNT_ID (optional)");
  process.exit(2);
}

const results = [];

function record(step, passed, detail) {
  results.push({ step, passed, detail });
  const mark = passed ? "PASS" : "FAIL";
  console.log(`[${mark}] ${step}: ${detail}`);
}

/**
 * An in-memory stand-in for the NonceStore Durable Object methods the media API calls: the fixed-window counter and
 * the key lease with its pending-delete record. One process, one run: the same rules, no persistence.
 */
class MemoryMediaStore {
  constructor() {
    this.counts = new Map();
    this.leases = new Map();
    this.pendingDeletes = new Map();
  }
  countRequest(rateKey, _windowMs, limit) {
    const count = this.counts.get(rateKey) ?? 0;
    if (count >= limit) {
      return { allowed: false, retryAfterMs: 60_000 };
    }
    this.counts.set(rateKey, count + 1);
    return { allowed: true };
  }
  acquireMediaKey(objectKey, holder, leaseTtlMs) {
    const held = this.leases.get(objectKey);
    if (held !== undefined && held.expiresAt > Date.now()) {
      return { outcome: "busy" };
    }
    this.leases.set(objectKey, { holder, expiresAt: Date.now() + leaseTtlMs });
    return { outcome: "acquired", pendingDelete: this.pendingDeletes.get(objectKey) ?? null, expiredPendingDeletes: [] };
  }
  beginMediaDelete(objectKey, holder, revision, minLeaseRemainingMs) {
    const lease = this.leases.get(objectKey);
    if (lease === undefined || lease.holder !== holder || lease.expiresAt - Date.now() < minLeaseRemainingMs) {
      return "lease-lost";
    }
    this.pendingDeletes.set(objectKey, { holder, revision, startedAtMs: Date.now() });
    return "recorded";
  }
  finishMediaKey(objectKey, holder, clearPendingOf) {
    if (clearPendingOf !== null && this.pendingDeletes.get(objectKey)?.holder === clearPendingOf) {
      this.pendingDeletes.delete(objectKey);
    }
    if (this.leases.get(objectKey)?.holder === holder) {
      this.leases.delete(objectKey);
    }
  }
}

function memoryNamespace() {
  const instances = new Map();
  return {
    instances,
    idFromName: (name) => name,
    get: (id) => {
      let store = instances.get(id);
      if (store === undefined) {
        store = new MemoryMediaStore();
        instances.set(id, store);
      }
      return store;
    },
  };
}

/** One request to the Worker's own /media/<action> handler, with `token` as the bearer. */
async function mediaCall(env, action, body, token) {
  const request = new Request(`https://worker.proof/media/${action}`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
  const response = await handleMediaSiteRequest(request, env, action);
  const answer = await response.json().catch(() => ({}));
  return { status: response.status, answer };
}

/** A signed S3 request with the admin identity. */
async function adminS3(identity, method, url, body) {
  const signed = await signS3Request({
    method,
    url,
    region: "auto",
    accessKeyId: identity.accessKeyId,
    secretAccessKey: identity.secretAccessKey,
    body,
    pathIsEncoded: true,
  });
  const response = await fetch(signed.url, { method, headers: signed.headers, body });
  const text = await response.text().catch(() => "");
  return { status: response.status, text };
}

/** Send the presigned create-once PUT the Worker answered, with exactly its signed headers. */
async function sendUpload(upload, body) {
  const response = await fetch(upload.url, { method: upload.method, headers: upload.headers, body });
  await response.body?.cancel().catch(() => {});
  return response.status;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length !== 1 || argv[0].startsWith("-")) {
    usage("name exactly one scratch bucket");
  }
  const bucket = argv[0];
  const verdict = validateMediaRestoreWriteCredentialParams({ bucket, mode: "add", ttlSeconds: 600 });
  if (!verdict.ok) {
    usage(`${bucket}: ${verdict.reason}`);
  }
  if (!process.env.R2_PROVISION_API_TOKEN) {
    usage("R2_PROVISION_API_TOKEN is not set");
  }
  const sitePrefix = mediaBucketSitePrefix(bucket);
  const env = {
    R2_PROVISION_API_TOKEN: process.env.R2_PROVISION_API_TOKEN,
    R2_EXPECTED_ACCOUNT_ID: process.env.R2_EXPECTED_ACCOUNT_ID,
    MEDIA_SITE_SECRET: randomBytes(32).toString("hex"),
    NONCE_STORE: memoryNamespace(),
  };

  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    console.error(`error: ${identity.error}`);
    process.exit(1);
  }
  console.log(`account ${identity.accountId}, bucket ${bucket}`);

  const runId = new Date().toISOString().replace(/[^0-9]/g, "").slice(0, 14);
  const existingKey = `${sitePrefix}/proof-242/${runId}-existing.txt`;
  const newKey = `${sitePrefix}/proof-242/${runId}-new.txt`;
  const writtenKeys = [existingKey, newKey];
  const trashKeys = [];

  // (m) the op
  const addResult = await actuateMediaRestoreWriteCredential({ bucket, mode: "add", ttlSeconds: 600 }, env);
  record("m1 issue an add token for the bucket", addResult.ok, addResult.ok ? `expires ${addResult.expiresAt}` : `${addResult.reason}: ${addResult.detail}`);
  const replaceResult = await actuateMediaRestoreWriteCredential({ bucket, mode: "replace", ttlSeconds: 600 }, env);
  record("m2 issue a replace token for the bucket", replaceResult.ok, replaceResult.ok ? `expires ${replaceResult.expiresAt}` : `${replaceResult.reason}: ${replaceResult.detail}`);
  // A bucket name that no account holds: the run id makes it new.
  const missingBucket = `doubleyoup-media-proof242-missing-${runId}`;
  const missingResult = await actuateMediaRestoreWriteCredential({ bucket: missingBucket, mode: "add", ttlSeconds: 600 }, env);
  record(
    "m3 a bucket that is not in the account is refused",
    !missingResult.ok && missingResult.reason === "bucket-not-in-account",
    missingResult.ok ? "a token was issued" : missingResult.reason,
  );
  if (!addResult.ok || !replaceResult.ok) {
    return finish();
  }

  const setup = await adminS3(identity, "PUT", mediaObjectUrl(identity, bucket, existingKey), `old bytes ${runId}\n`);
  if (setup.status !== 200) {
    console.error(`error: the admin token could not write the setup object ${existingKey} (HTTP ${setup.status})`);
    return finish();
  }

  // (a) the add token
  const uploadOf = (key) => ({ bucket, key, contentType: "text/plain", contentLength: `new bytes ${runId}\n`.length });
  const addNew = await mediaCall(env, "sign-put", uploadOf(newKey), addResult.token);
  let addNewPut = 0;
  if (addNew.status === 200) {
    addNewPut = await sendUpload(addNew.answer.upload, `new bytes ${runId}\n`);
  }
  record("a1 add token: sign-put of a new key, and R2 takes the PUT", addNew.status === 200 && addNewPut === 200, `sign-put ${addNew.status}, PUT ${addNewPut} (want 200, 200)`);
  const addExisting = await mediaCall(env, "sign-put", uploadOf(existingKey), addResult.token);
  let addExistingPut = 0;
  if (addExisting.status === 200) {
    addExistingPut = await sendUpload(addExisting.answer.upload, `new bytes ${runId}\n`);
  }
  record("a2 add token: a PUT onto an existing key is refused by R2", addExisting.status === 200 && addExistingPut === 412, `sign-put ${addExisting.status}, PUT ${addExistingPut} (want 200, 412)`);
  const addRefusals = [
    ["replace", uploadOf(existingKey)],
    ["delete", { bucket, key: existingKey }],
    ["rename", { bucket, from: existingKey, to: `${existingKey}.renamed` }],
    ["list", { bucket, prefix: `${sitePrefix}/` }],
  ];
  for (const [action, body] of addRefusals) {
    const refused = await mediaCall(env, action, body, addResult.token);
    record(`a3 add token: /media/${action} is refused`, refused.status === 403, `HTTP ${refused.status} (want 403)`);
  }
  const existingAfterAdd = await adminS3(identity, "GET", mediaObjectUrl(identity, bucket, existingKey));
  record("a4 the existing object is unchanged", existingAfterAdd.text.includes(`old bytes ${runId}`), `HTTP ${existingAfterAdd.status}`);

  // (x) refusals that write nothing
  const otherBucketToken = await mintMediaRestoreToken(env.MEDIA_SITE_SECRET, { bucket: missingBucket, mode: "replace", exp: Math.floor(Date.now() / 1000) + 600 });
  const otherBucket = await mediaCall(env, "replace", uploadOf(existingKey), otherBucketToken);
  record("x1 a token of another bucket is refused", otherBucket.status === 401, `HTTP ${otherBucket.status} (want 401)`);
  const expiredToken = await mintMediaRestoreToken(env.MEDIA_SITE_SECRET, { bucket, mode: "replace", exp: Math.floor(Date.now() / 1000) - 1 });
  const expired = await mediaCall(env, "replace", uploadOf(existingKey), expiredToken);
  record("x2 an expired token is refused", expired.status === 401, `HTTP ${expired.status} (want 401)`);
  const [, addMac] = addResult.token.split(".");
  const replacePayload = Buffer.from(JSON.stringify({ bucket, mode: "replace", exp: Math.floor(Date.now() / 1000) + 600 })).toString("base64url");
  const tampered = await mediaCall(env, "replace", uploadOf(existingKey), `${replacePayload}.${addMac}`);
  record("x3 an add token edited to replace mode is refused", tampered.status === 401, `HTTP ${tampered.status} (want 401)`);
  const existingAfterRefusals = await adminS3(identity, "GET", mediaObjectUrl(identity, bucket, existingKey));
  record("x4 the existing object is still unchanged", existingAfterRefusals.text.includes(`old bytes ${runId}`), `HTTP ${existingAfterRefusals.status}`);

  // (r) the replace token
  const replaced = await mediaCall(env, "replace", uploadOf(existingKey), replaceResult.token);
  let replacedPut = 0;
  if (replaced.status === 200) {
    trashKeys.push(replaced.answer.trashKey);
    replacedPut = await sendUpload(replaced.answer.upload, `new bytes ${runId}\n`);
  }
  record(
    "r1 replace token: the old object goes to trash, then R2 takes the PUT",
    replaced.status === 200 && replaced.answer.previous === "trashed" && replacedPut === 200,
    `replace ${replaced.status} (${replaced.answer.previous ?? "-"}), PUT ${replacedPut} (want 200 trashed, 200)`,
  );
  if (replaced.status === 200) {
    const trashCopy = await adminS3(identity, "GET", mediaObjectUrl(identity, bucket, replaced.answer.trashKey));
    record("r2 the old bytes are in trash", trashCopy.status === 200 && trashCopy.text.includes(`old bytes ${runId}`), `HTTP ${trashCopy.status}`);
    const live = await adminS3(identity, "GET", mediaObjectUrl(identity, bucket, existingKey));
    record("r3 the live key holds the new bytes", live.status === 200 && live.text.includes(`new bytes ${runId}`), `HTTP ${live.status}`);
  }
  for (const [action, body] of addRefusals.slice(1)) {
    const refused = await mediaCall(env, action, body, replaceResult.token);
    record(`r4 replace token: /media/${action} is refused`, refused.status === 403, `HTTP ${refused.status} (want 403)`);
  }

  await tidy(identity, bucket, [...writtenKeys, ...trashKeys]);
  return finish();
}

/** Remove the proof's objects with the admin token. A locked trash/ object stays (see the header). */
async function tidy(identity, bucket, keys) {
  for (const key of keys) {
    const removed = await adminS3(identity, "DELETE", mediaObjectUrl(identity, bucket, key));
    if (removed.status !== 204 && removed.status !== 200) {
      console.log(`note: could not remove ${key} (HTTP ${removed.status}); a bucket lock keeps trash/ objects for 30 days`);
    }
  }
}

function finish() {
  const failed = results.filter((entry) => !entry.passed);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed.`);
  process.exit(failed.length === 0 ? 0 : 1);
}

await main();
