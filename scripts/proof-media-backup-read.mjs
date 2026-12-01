#!/usr/bin/env node
// agency-orchestrator#67 media backup read credential — LIVE PROOF against ONE scratch R2 bucket.
// See PROOF-MEDIA.md, "Backup read credential".
//
//   npm run proof:media-backup-read -- <scratch bucket doubleyoup-media-<prefix>>
//
// It runs the Worker's own code (src/actuate-media.ts, src/media-store.ts, src/sigv4.ts) in Node, with the agency's
// R2_PROVISION_API_TOKEN from the environment. With that admin token it writes three small objects: one under the
// live prefix <prefix>/, one under trash/, and one OUTSIDE both. Then it mints a credential with the
// media-backup-read-credential actuator and proves, with that temporary credential only:
//   (r) GET of the live and the trash object, and a list of each allowed prefix, succeed;
//   (w) a PUT and a DELETE inside the allowed prefixes are refused;
//   (o) a GET and a list outside the allowed prefixes are refused;
//   (p) a credential minted for the live prefix only can not read the trash object.
//
// It never prints the admin token, the temporary credential or a signature. It removes the objects it wrote with
// the admin token at the end. When the bucket is under the media-bucket-protect lock, the trash/ object stays for
// 30 days: use a scratch bucket that never ran media-bucket-protect.

import { register } from "node:module";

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
const { actuateMediaBackupReadCredential } = await import("../src/actuate-media.ts");
const { validateMediaBackupReadCredentialParams, mediaBucketSitePrefix } = await import("../src/dispatch-params-media.ts");
const { signS3Request } = await import("../src/sigv4.ts");
const { CF_API } = await import("../src/actuate.ts");

function usage(message) {
  if (message) {
    console.error(`error: ${message}`);
  }
  console.error("usage: npm run proof:media-backup-read -- <scratch bucket doubleyoup-media-<prefix>>");
  console.error("environment: R2_PROVISION_API_TOKEN (required), R2_EXPECTED_ACCOUNT_ID (optional)");
  process.exit(2);
}

const results = [];

function record(step, passed, detail) {
  results.push({ step, passed, detail });
  const mark = passed ? "PASS" : "FAIL";
  console.log(`[${mark}] ${step}: ${detail}`);
}

/** A signed S3 request. `credential` is the admin identity or a temporary credential (with its session token). */
async function s3(credential, method, url, body) {
  const extraHeaders = {};
  if (credential.sessionToken) {
    extraHeaders["x-amz-security-token"] = credential.sessionToken;
  }
  const signed = await signS3Request({
    method,
    url,
    region: "auto",
    accessKeyId: credential.accessKeyId,
    secretAccessKey: credential.secretAccessKey,
    body,
    extraHeaders,
    pathIsEncoded: true,
  });
  const response = await fetch(signed.url, { method, headers: signed.headers, body });
  const text = await response.text().catch(() => "");
  const code = /<Code>([^<]*)<\/Code>/.exec(text);
  return { status: response.status, code: code ? code[1] : null, text };
}

function listUrl(identity, bucket, prefix) {
  return `${identity.endpoint}/${bucket}?list-type=2&max-keys=10&prefix=${encodeURIComponent(prefix)}`;
}

function describe(answer) {
  return `HTTP ${answer.status}${answer.code ? ` ${answer.code}` : ""}`;
}

function refused(answer) {
  return answer.status === 401 || answer.status === 403;
}

async function bucketInAccount(identity, name) {
  const response = await fetch(`${CF_API}/accounts/${encodeURIComponent(identity.accountId)}/r2/buckets/${encodeURIComponent(name)}`, {
    headers: { authorization: `Bearer ${identity.apiToken}`, accept: "application/json" },
  });
  await response.body?.cancel().catch(() => {});
  return response.status;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length !== 1 || argv[0].startsWith("-")) {
    usage("name exactly one scratch bucket");
  }
  const bucket = argv[0];
  const sitePrefix = mediaBucketSitePrefix(bucket);
  const bothPrefixes = [`${sitePrefix}/`, "trash/"];
  const verdict = validateMediaBackupReadCredentialParams({ bucket, prefixes: bothPrefixes, ttlSeconds: 600 });
  if (!verdict.ok) {
    usage(`${bucket}: ${verdict.reason}`);
  }
  if (!process.env.R2_PROVISION_API_TOKEN) {
    usage("R2_PROVISION_API_TOKEN is not set");
  }
  const env = {
    R2_PROVISION_API_TOKEN: process.env.R2_PROVISION_API_TOKEN,
    R2_EXPECTED_ACCOUNT_ID: process.env.R2_EXPECTED_ACCOUNT_ID,
  };

  const identity = await mediaStoreIdentity(env);
  if ("error" in identity) {
    console.error(`error: ${identity.error}`);
    process.exit(1);
  }
  console.log(`account ${identity.accountId}, bucket ${bucket}`);
  const bucketStatus = await bucketInAccount(identity, bucket);
  if (bucketStatus !== 200) {
    console.error(`error: the scratch bucket ${bucket} is not readable in this account (HTTP ${bucketStatus}). Create it first.`);
    process.exit(1);
  }

  const runId = new Date().toISOString().replace(/[^0-9]/g, "").slice(0, 14);
  const liveKey = `${sitePrefix}/proof-67/${runId}.txt`;
  const trashKey = `trash/proof-67/${runId}.txt`;
  // At the bucket root, outside both allowed prefixes. Named so it can not be mistaken for a site's own key.
  const outsideKey = `proof-67-outside/${runId}.txt`;
  const writtenKeys = [liveKey, trashKey, outsideKey];

  for (const key of writtenKeys) {
    const put = await s3(identity, "PUT", mediaObjectUrl(identity, bucket, key), `agency-orchestrator#67 proof ${runId}\n`);
    if (put.status !== 200) {
      console.error(`error: the admin token could not write the setup object ${key} (${describe(put)})`);
      await tidy(identity, bucket, writtenKeys);
      process.exit(1);
    }
  }

  const minted = await actuateMediaBackupReadCredential({ bucket, prefixes: bothPrefixes, ttlSeconds: 600 }, env);
  record("m1 mint a read-only credential for <prefix>/ and trash/", minted.ok, minted.ok ? `permission ${minted.permission}, expires ${minted.expiresAt}` : minted.detail);
  if (!minted.ok) {
    await tidy(identity, bucket, writtenKeys);
    return finish();
  }

  // (r) reads inside the allowed prefixes
  const liveGet = await s3(minted, "GET", mediaObjectUrl(identity, bucket, liveKey));
  record("r1 GET of the live object", liveGet.status === 200, `${describe(liveGet)} (want 200)`);
  const trashGet = await s3(minted, "GET", mediaObjectUrl(identity, bucket, trashKey));
  record("r2 GET of the trash object", trashGet.status === 200, `${describe(trashGet)} (want 200)`);
  const liveList = await s3(minted, "GET", listUrl(identity, bucket, `${sitePrefix}/proof-67/`));
  record("r3 list of <prefix>/", liveList.status === 200 && liveList.text.includes(liveKey), `${describe(liveList)} (want 200 with the live key)`);
  const trashList = await s3(minted, "GET", listUrl(identity, bucket, "trash/proof-67/"));
  record("r4 list of trash/", trashList.status === 200 && trashList.text.includes(trashKey), `${describe(trashList)} (want 200 with the trash key)`);

  // (w) no write inside the allowed prefixes
  const newKey = `${sitePrefix}/proof-67/${runId}-written-by-read-credential.txt`;
  writtenKeys.push(newKey);
  const putNew = await s3(minted, "PUT", mediaObjectUrl(identity, bucket, newKey), "must be refused\n");
  record("w1 PUT of a new key under <prefix>/", refused(putNew), `${describe(putNew)} (want 403)`);
  const putOver = await s3(minted, "PUT", mediaObjectUrl(identity, bucket, liveKey), "must be refused\n");
  record("w2 PUT over the live object", refused(putOver), `${describe(putOver)} (want 403)`);
  const deleteLive = await s3(minted, "DELETE", mediaObjectUrl(identity, bucket, liveKey));
  record("w3 DELETE of the live object", refused(deleteLive), `${describe(deleteLive)} (want 403)`);
  const deleteTrash = await s3(minted, "DELETE", mediaObjectUrl(identity, bucket, trashKey));
  record("w4 DELETE of the trash object", refused(deleteTrash), `${describe(deleteTrash)} (want 403)`);
  const liveStill = await s3(identity, "GET", mediaObjectUrl(identity, bucket, liveKey));
  record("w5 the live object is unchanged (admin read)", liveStill.status === 200 && liveStill.text.includes(runId), describe(liveStill));

  // (o) nothing outside the allowed prefixes
  const outsideGet = await s3(minted, "GET", mediaObjectUrl(identity, bucket, outsideKey));
  record("o1 GET outside the allowed prefixes", refused(outsideGet), `${describe(outsideGet)} (want 403)`);
  const outsideList = await s3(minted, "GET", listUrl(identity, bucket, "proof-67-outside/"));
  record("o2 list outside the allowed prefixes", refused(outsideList), `${describe(outsideList)} (want 403)`);
  const rootList = await s3(minted, "GET", listUrl(identity, bucket, ""));
  record("o3 list of the bucket root", refused(rootList), `${describe(rootList)} (want 403)`);

  // (p) a live-only credential does not reach trash/
  const liveOnly = await actuateMediaBackupReadCredential({ bucket, prefixes: [`${sitePrefix}/`], ttlSeconds: 600 }, env);
  record("p1 mint a read-only credential for <prefix>/ only", liveOnly.ok, liveOnly.ok ? `expires ${liveOnly.expiresAt}` : liveOnly.detail);
  if (liveOnly.ok) {
    const liveOnlyTrash = await s3(liveOnly, "GET", mediaObjectUrl(identity, bucket, trashKey));
    record("p2 GET of the trash object with the live-only credential", refused(liveOnlyTrash), `${describe(liveOnlyTrash)} (want 403)`);
    const liveOnlyLive = await s3(liveOnly, "GET", mediaObjectUrl(identity, bucket, liveKey));
    record("p3 GET of the live object with the live-only credential", liveOnlyLive.status === 200, `${describe(liveOnlyLive)} (want 200)`);
  }

  await tidy(identity, bucket, writtenKeys);
  return finish();
}

/** Remove the proof's objects with the admin token. A locked trash/ object stays (see the header). */
async function tidy(identity, bucket, keys) {
  for (const key of keys) {
    const removed = await s3(identity, "DELETE", mediaObjectUrl(identity, bucket, key));
    if (removed.status !== 204 && removed.status !== 200) {
      console.log(`note: could not remove ${key} (${describe(removed)}); a bucket lock keeps trash/ objects for 30 days`);
    }
  }
}

function finish() {
  const failed = results.filter((entry) => !entry.passed);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed.`);
  process.exit(failed.length === 0 ? 0 : 1);
}

await main();
