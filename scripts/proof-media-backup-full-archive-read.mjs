#!/usr/bin/env node
// agency-orchestrator#133 media-backup-full-archive-read — LIVE PROOF against the agency's own Tier-2 store.
//
//   npm run proof:media-backup-full-archive-read -- <scratch slug, e.g. proof-133>
//
// It runs the Worker's own code (src/actuate-media.ts, src/sigv4.ts) in Node, with the Worker's Tier-2 secrets from
// the environment: S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY, S3_BUCKET, and S3_REGION / S3_ENDPOINT when the store
// needs them (S3_ENDPOINT set = path style for R2, MinIO or Wasabi; unset = virtual-hosted AWS). Use a scratch slug
// that no real site has: the proof writes under <slug>/ and <slug>-other/ only.
//
// With the Worker's own key it writes an older and a newer full archive and a newer DB dump under <slug>/, plus a
// full archive under <slug>-other/. Then it calls the media-backup-full-archive-read actuator and proves:
//   (f) the answer is the newer full archive of <slug>/, not the DB dump and not the other slug;
//   (g) a GET of the presigned URL returns exactly that archive's bytes;
//   (w) the presigned URL can not PUT or DELETE;
//   (n) a slug with no archive answers found:false.
//
// It never prints a secret or a signature: a presigned URL is printed without its query. It removes the objects it
// wrote at the end; when the key can not delete, it names the keys that stay.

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

const { actuateMediaBackupFullArchiveRead } = await import("../src/actuate-media.ts");
const { validateMediaBackupFullArchiveReadParams } = await import("../src/dispatch-params-media.ts");
const { signS3Request, s3BucketUrl, encodeS3KeyPath } = await import("../src/sigv4.ts");

function usage(message) {
  if (message) {
    console.error(`error: ${message}`);
  }
  console.error("usage: npm run proof:media-backup-full-archive-read -- <scratch slug>");
  console.error("environment: S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY, S3_BUCKET (required); S3_REGION, S3_ENDPOINT (optional)");
  process.exit(2);
}

const results = [];

function record(step, passed, detail) {
  results.push({ step, passed, detail });
  const mark = passed ? "PASS" : "FAIL";
  console.log(`[${mark}] ${step}: ${detail}`);
}

function storeOf(env) {
  let endpoint = undefined;
  if (env.S3_ENDPOINT) {
    endpoint = env.S3_ENDPOINT.replace(/\/+$/, "");
  }
  return {
    endpoint,
    bucket: env.S3_BUCKET,
    region: env.S3_REGION || "us-east-1",
    accessKeyId: env.S3_ACCESS_KEY_ID,
    secretAccessKey: env.S3_SECRET_ACCESS_KEY,
  };
}

function objectUrl(store, key) {
  return `${s3BucketUrl(store)}/${encodeS3KeyPath(key)}`;
}

/** A request signed with the Worker's own Tier-2 key (setup and tidy only). */
async function s3(store, method, url, body) {
  const signed = await signS3Request({
    method,
    url,
    region: store.region,
    accessKeyId: store.accessKeyId,
    secretAccessKey: store.secretAccessKey,
    body,
    pathIsEncoded: true,
  });
  const response = await fetch(signed.url, { method, headers: signed.headers, body });
  const text = await response.text().catch(() => "");
  const code = /<Code>([^<]*)<\/Code>/.exec(text);
  return { status: response.status, code: code ? code[1] : null, text };
}

function describe(answer) {
  return `HTTP ${answer.status}${answer.code ? ` ${answer.code}` : ""}`;
}

function refused(status) {
  return status === 401 || status === 403;
}

function withoutQuery(url) {
  const parsed = new URL(url);
  return `${parsed.origin}${parsed.pathname}`;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length !== 1 || argv[0].startsWith("-")) {
    usage("name exactly one scratch slug");
  }
  const slug = argv[0];
  const otherSlug = `${slug}-other`;
  const emptySlug = `${slug}-empty`;
  for (const candidate of [slug, otherSlug, emptySlug]) {
    const verdict = validateMediaBackupFullArchiveReadParams({ slug: candidate, ttlSeconds: 600 });
    if (!verdict.ok) {
      usage(`${candidate}: ${verdict.reason}`);
    }
  }
  const env = {
    S3_ACCESS_KEY_ID: process.env.S3_ACCESS_KEY_ID,
    S3_SECRET_ACCESS_KEY: process.env.S3_SECRET_ACCESS_KEY,
    S3_BUCKET: process.env.S3_BUCKET,
    S3_REGION: process.env.S3_REGION,
    S3_ENDPOINT: process.env.S3_ENDPOINT,
  };
  if (!env.S3_ACCESS_KEY_ID || !env.S3_SECRET_ACCESS_KEY || !env.S3_BUCKET) {
    usage("S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY and S3_BUCKET must be set");
  }
  const store = storeOf(env);
  const style = store.endpoint ? "path style" : "virtual-hosted AWS";
  console.log(`bucket ${store.bucket} (${style}), slug ${slug}`);

  const runId = new Date().toISOString().replace(/[^0-9]/g, "").slice(0, 14);
  const olderKey = `${slug}/2000-01-01-full.tar.gz`;
  const newerKey = `${slug}/2000-01-02T030405Z-full.tar.gz`;
  const dumpKey = `${slug}/2000-01-03-db.sql.gz`;
  const otherKey = `${otherSlug}/2000-01-04-full.tar.gz`;
  const newerBody = `agency-orchestrator#133 proof newer archive ${runId}\n`;
  // Written in this order, so LastModified rises: the DB dump and the other slug are newer than the right answer.
  const writes = [
    [olderKey, `agency-orchestrator#133 proof older archive ${runId}\n`],
    [newerKey, newerBody],
    [dumpKey, `agency-orchestrator#133 proof db dump ${runId}\n`],
    [otherKey, `agency-orchestrator#133 proof other slug ${runId}\n`],
  ];
  const writtenKeys = [];
  for (const [key, body] of writes) {
    const put = await s3(store, "PUT", objectUrl(store, key), body);
    if (put.status !== 200) {
      console.error(`error: the Worker's key could not write the setup object ${key} (${describe(put)})`);
      await tidy(store, writtenKeys);
      process.exit(1);
    }
    writtenKeys.push(key);
    // LastModified has one-second resolution on some stores: keep the order unambiguous.
    await new Promise((resolve) => setTimeout(resolve, 1100));
  }

  // (f) the newest full archive of this slug
  const answer = await actuateMediaBackupFullArchiveRead({ slug, ttlSeconds: 600 }, env);
  if (!answer.ok) {
    record("f1 the actuator answers", false, `${answer.reason}: ${answer.detail}`);
    await tidy(store, writtenKeys);
    return finish();
  }
  if (!answer.found) {
    record("f1 the actuator answers", false, "found:false, but four objects were written");
    await tidy(store, writtenKeys);
    return finish();
  }
  record("f1 the answer is the newest full archive of <slug>/", answer.key === newerKey, `${answer.key} (want ${newerKey})`);
  record("f2 the URL is for exactly that key", withoutQuery(answer.url) === objectUrl(store, newerKey), withoutQuery(answer.url));

  // (g) the presigned GET reads exactly that archive
  const get = await fetch(answer.url);
  const getText = await get.text().catch(() => "");
  record("g1 GET of the presigned URL", get.status === 200 && getText === newerBody, `HTTP ${get.status} (want 200 with the newer archive's bytes)`);

  // (w) the presigned GET is not a write
  const put = await fetch(answer.url, { method: "PUT", body: "must be refused\n" });
  record("w1 PUT with the presigned GET URL", refused(put.status), `HTTP ${put.status} (want 403)`);
  const remove = await fetch(answer.url, { method: "DELETE" });
  record("w2 DELETE with the presigned GET URL", refused(remove.status), `HTTP ${remove.status} (want 403)`);
  const still = await s3(store, "GET", objectUrl(store, newerKey));
  record("w3 the archive is unchanged", still.status === 200 && still.text === newerBody, describe(still));

  // (n) a slug with no archive
  const empty = await actuateMediaBackupFullArchiveRead({ slug: emptySlug, ttlSeconds: 600 }, env);
  const emptyDetail = empty.ok ? JSON.stringify(empty) : `${empty.reason}: ${empty.detail}`;
  record("n1 a slug with no archive answers found:false", empty.ok && empty.found === false, emptyDetail);

  await tidy(store, writtenKeys);
  return finish();
}

/** Remove the proof's objects with the Worker's key. A key that may not delete leaves them: name them. */
async function tidy(store, keys) {
  for (const key of keys) {
    const removed = await s3(store, "DELETE", objectUrl(store, key));
    if (removed.status !== 204 && removed.status !== 200) {
      console.log(`note: could not remove ${key} (${describe(removed)}); remove it by hand`);
    }
  }
}

function finish() {
  const failed = results.filter((entry) => !entry.passed);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed.`);
  process.exit(failed.length === 0 ? 0 : 1);
}

await main();
