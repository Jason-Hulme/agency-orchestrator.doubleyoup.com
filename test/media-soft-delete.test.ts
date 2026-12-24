// hub#222 — media soft delete, Worker side: the site-facing media API (/media/*) and the six Direction-B ops.
//
// What these tests pin:
//   - every validator refuses a bad key, a trash/ key, a ".." segment, a key outside the site's prefix, unknown
//     fields, and returns ONLY the known keys;
//   - the site API refuses a wrong or missing credential, a credential of ANOTHER bucket, and rate-limits per site;
//   - sign-put returns a presigned PUT that signs if-none-match: * (create-once), the content type and length,
//     with a TTL of at most 15 minutes;
//   - delete / replace / rename copy to trash/<UTC day>/<key> with x-amz-metadata-directive: COPY, then delete;
//     a missing source is a no-op success, and a retry neither copies twice nor overwrites a trash object;
//   - media-bucket-protect keeps every rule it does not own and converges (a re-run writes nothing);
//   - media-site-credential-install posts the derived credential to the file node only, never in the answer;
//   - media-restore is create-once (409 on a target with other bytes) and idempotent on a retry;
//   - media-bulk-credential asks Cloudflare for one bucket, one prefix, object-read-write, the requested TTL;
//   - media-backup-read-credential (agency-orchestrator#67) asks for object-read-only, only the live prefix and/or
//     trash/, at most 1 hour, and refuses any other prefix, permission field or TTL;
//   - media-backup-drive-token (agency-orchestrator#90) takes no params, mints with the fixed Drive scope from the
//     agency's own GCP_SERVICE_ACCOUNT_KEY, and never echoes Google's answer or the token in a failure or a log;
//   - media-backup-full-archive-read (agency-orchestrator#133) takes only { slug, ttlSeconds }, lists <slug>/ in the
//     Worker's own S3_BUCKET (path style with S3_ENDPOINT, virtual-hosted AWS without), picks the newest
//     <slug>/<date>[T<time>Z]-full.tar.gz by LastModified across pages, and presigns a GET of that one key; a 403 is
//     tier2-unreadable and missing S3_* is tier2-not-configured, never with a secret or a provider body;
//   - no answer or error carries MEDIA_SITE_SECRET, the R2 token or its derived S3 secret.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
// @ts-ignore (see test/hub58-ops.test.ts for why this is ignored)
import rawMediaParamsSource from "../src/dispatch-params-media.ts?raw";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS, canonicalizeDispatchJob } from "../src/dispatch-verify.js";
import { readPinnedServiceAccountKey } from "../src/actuate.js";
import worker from "../src/index.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import {
  mediaLiveKeyViolation,
  validateMediaBackupDriveTokenParams,
  validateMediaBackupFullArchiveReadParams,
  validateMediaBackupReadCredentialParams,
  validateMediaBucketProtectParams,
  validateMediaBulkCredentialParams,
  validateMediaRestoreParams,
  validateMediaRestoreWriteCredentialParams,
  validateMediaSiteCredentialInstallParams,
  validateMediaSiteKeyRevokeParams,
  validateMediaTrashListParams,
} from "../src/dispatch-params-media.js";
import {
  MEDIA_KEY_LEASE_TTL_MS,
  MEDIA_PRESIGN_TTL_SECONDS,
  MEDIA_RESTORE_RATE_LIMIT_PER_MINUTE,
  MEDIA_SITE_RATE_LIMIT_PER_MINUTE,
  MEDIA_UNKNOWN_DELETE_QUARANTINE_MS,
  mediaSiteCredential,
  mintMediaRestoreToken,
  verifyMediaSiteCredential,
} from "../src/media-site-api.js";
import { resetMediaStoreIdentityCache } from "../src/media-store.js";
import {
  MEDIA_TRASH_EXPIRE_SECONDS,
  MEDIA_TRASH_LOCK_SECONDS,
  actuateMediaBackupDriveToken,
  actuateMediaBackupFullArchiveRead,
  actuateMediaBackupReadCredential,
  actuateMediaBucketProtect,
  actuateMediaBulkCredential,
  actuateMediaRestore,
  actuateMediaRestoreWriteCredential,
  actuateMediaSiteCredentialInstall,
  actuateMediaSiteKeyRevoke,
  readMediaTrashList,
} from "../src/actuate-media.js";
import { presignS3Put } from "../src/sigv4.js";

const mediaParamsSource: string = rawMediaParamsSource as string;
// The app's copy of src/dispatch-params-media.ts pins the SAME value. Change both twins and both pins together.
const MEDIA_PARAMS_SHA256 = "42b4e3bf9b13b0ab7831dba14b4777dd3ae416252b170e9213c1a1949f11a852";

const ACCOUNT_ID = "043e3bdaf4a6849a2d745269084c0e5f";
const R2_TOKEN = "r2-provision-token-must-not-be-echoed";
const R2_TOKEN_ID = "fedcba9876543210fedcba9876543210";
const SITE_SECRET = "media-site-secret-must-never-be-echoed-0123456789";
const BUCKET = "doubleyoup-media-acme";
const OTHER_BUCKET = "doubleyoup-media-other";
const S3_ENDPOINT = `https://${ACCOUNT_ID}.r2.cloudflarestorage.com`;
const CF = "https://api.cloudflare.com/client/v4";
const AGENT_URL = "https://file-agent.example.org";
const AGENT_TOKEN = "file-agent-bearer-must-not-be-echoed";
const JOB_AGENT_URL = "https://cell-region-file.example.org";
const JOB_AGENT_TOKEN = "0123456789abcdef".repeat(4);
const WORKER_URL = "https://agency-worker.example.workers.dev";
const NOW = Date.parse("2026-11-04T10:20:30.000Z");

/** A deterministic hex "MD5" of the bytes for the fake store (FNV-1a, twice, for 16 hex characters). */
function fakeEtag(body: string): string {
  let first = 0x811c9dc5;
  let second = 0x01000193;
  for (let index = 0; index < body.length; index += 1) {
    const code = body.charCodeAt(index);
    first = Math.imul(first ^ code, 0x01000193) >>> 0;
    second = Math.imul(second ^ code, 0x811c9dc5) >>> 0;
  }
  return first.toString(16).padStart(8, "0") + second.toString(16).padStart(8, "0");
}

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let hex = "";
  for (const byte of digest) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

// ── a fake R2 (S3 API) + Cloudflare REST API + file-node agent, all behind one fetch mock ─────────────

interface StoredObject {
  etag: string;
  contentType: string;
  body: string;
}

interface Recorded {
  method: string;
  url: string;
  headers: Headers;
  body: string | null;
}

class FakeCloud {
  objects = new Map<string, StoredObject>();
  lifecycleRules: Record<string, unknown>[] = [];
  lockRules: Record<string, unknown>[] = [];
  /** The `result` of GET .../domains/custom and .../domains/managed. Default: no public binding. */
  customDomainsResult: unknown = { domains: [] };
  managedDomainResult: unknown = { bucketId: "b", domain: "pub-0123.r2.dev", enabled: false };
  calls: Recorded[] = [];
  agentReply: { status: number; body: unknown } = { status: 200, body: { ok: true } };
  tokenRecord: { status: number; name?: string } = { status: 200, name: `dy-media-${BUCKET}-a1` };
  tempCredentialReply: { status: number; body: unknown } = {
    status: 200,
    body: { success: true, result: { accessKeyId: "tmp-akid", secretAccessKey: "tmp-secret", sessionToken: "tmp-session" } },
  };
  /** agency-orchestrator#242: the buckets that exist in the Worker's account (GET /r2/buckets/<name>). */
  accountBuckets = new Set<string>([BUCKET, OTHER_BUCKET]);
  failNextDelete = false;
  /**
   * The next DELETE "times out": the Worker gets a network error, but R2 has the request and applies it later, when
   * the test calls landLostDeletes(). Models a DELETE that lands after the client gave up.
   */
  loseNextDelete = false;
  lostDeletes: string[] = [];
  /** When set, the next CopyObject is applied, but the Worker gets this answer instead of the real one. */
  nextCopyAnswer: (() => Response) | null = null;

  landLostDeletes(): void {
    for (const key of this.lostDeletes) {
      this.objects.delete(key);
    }
    this.lostDeletes = [];
  }
  /**
   * Runs before the fake answers each S3 request, so a test can let another writer act at that exact moment (an
   * interleaving). It may await another Worker request.
   */
  beforeS3Answer: ((method: string, key: string, headers: Headers) => Promise<void>) | null = null;

  put(key: string, body: string, contentType = "image/jpeg"): void {
    // The ETag depends on the bytes only, like a real single-part ETag (an MD5): the same bytes uploaded again with
    // another content type keep their ETag.
    this.objects.set(key, { etag: fakeEtag(body), contentType, body });
  }

  /** What a site's presigned create-once PUT does: R2 refuses it (412) when the key exists. */
  presignedUpload(key: string, body: string, contentType = "image/jpeg"): 200 | 412 {
    if (this.objects.has(key)) {
      return 412;
    }
    this.put(key, body, contentType);
    return 200;
  }

  install(): this {
    vi.spyOn(globalThis, "fetch").mockImplementation((input: RequestInfo | URL, init?: RequestInit) => this.handle(input, init));
    return this;
  }

  async handle(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = String(input);
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === "string" ? init.body : null;
    this.calls.push({ method, url, headers, body });
    if (this.beforeS3Answer !== null && url.startsWith(S3_ENDPOINT)) {
      const key = decodeURIComponent(new URL(url).pathname.split("/").slice(2).join("/"));
      await this.beforeS3Answer(method, key, headers);
    }
    if (this.loseNextDelete && method === "DELETE" && url.startsWith(S3_ENDPOINT)) {
      this.loseNextDelete = false;
      this.lostDeletes.push(decodeURIComponent(new URL(url).pathname.split("/").slice(2).join("/")));
      throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
    }
    return this.answer(method, url, headers, body);
  }

  s3Calls(): Recorded[] {
    return this.calls.filter((call) => call.url.startsWith(S3_ENDPOINT));
  }

  writes(): string[] {
    const lines: string[] = [];
    for (const call of this.s3Calls()) {
      if (call.method === "PUT" || call.method === "DELETE") {
        const key = decodeURIComponent(new URL(call.url).pathname.split("/").slice(2).join("/"));
        let line = `${call.method} ${key}`;
        const source = call.headers.get("x-amz-copy-source");
        if (source !== null) {
          line += ` <- ${decodeURIComponent(source.split("/").slice(2).join("/"))}`;
        }
        lines.push(line);
      }
    }
    return lines;
  }

  private cfJson(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }

  private answer(method: string, url: string, headers: Headers, body: string | null): Response {
    if (url === `${CF}/accounts?per_page=1`) {
      return this.cfJson({ success: true, result: [{ id: ACCOUNT_ID }] });
    }
    if (url === `${CF}/accounts/${ACCOUNT_ID}/tokens/verify`) {
      return this.cfJson({ success: true, result: { id: R2_TOKEN_ID, status: "active" } });
    }
    if (/^https:\/\/api\.cloudflare\.com\/client\/v4\/accounts\/[^/]+\/tokens\/verify$/.test(url)) {
      // Cloudflare verifies an account-owned token only under its own account.
      return this.cfJson({ success: false, errors: [{ code: 1000, message: "Invalid API Token" }] }, 401);
    }
    const bucketApi = `${CF}/accounts/${ACCOUNT_ID}/r2/buckets/${BUCKET}/`;
    if (method === "GET" && url === `${bucketApi}domains/custom`) {
      return this.cfJson({ success: true, result: this.customDomainsResult });
    }
    if (method === "GET" && url === `${bucketApi}domains/managed`) {
      return this.cfJson({ success: true, result: this.managedDomainResult });
    }
    if (url === `${bucketApi}lifecycle` || url === `${bucketApi}lock`) {
      const isLifecycle = url.endsWith("lifecycle");
      if (method === "GET") {
        return this.cfJson({ success: true, result: { rules: isLifecycle ? this.lifecycleRules : this.lockRules } });
      }
      const rules = (JSON.parse(body ?? "{}") as { rules: Record<string, unknown>[] }).rules;
      if (isLifecycle) {
        this.lifecycleRules = rules;
      } else {
        this.lockRules = rules;
      }
      return this.cfJson({ success: true, result: {} });
    }
    // agency-orchestrator#242: GET of one bucket on the Cloudflare API (does it exist in this account?).
    const bucketRead = /^https:\/\/api\.cloudflare\.com\/client\/v4\/accounts\/[0-9a-f]{32}\/r2\/buckets\/([^/]+)$/.exec(url);
    if (method === "GET" && bucketRead !== null) {
      const name = decodeURIComponent(bucketRead[1] as string);
      if (this.accountBuckets.has(name)) {
        return this.cfJson({ success: true, result: { name } });
      }
      return this.cfJson({ success: false, errors: [{ code: 10006, message: "The specified bucket does not exist." }] }, 404);
    }
    if (url === `${CF}/accounts/${ACCOUNT_ID}/r2/temp-access-credentials`) {
      return this.cfJson(this.tempCredentialReply.body, this.tempCredentialReply.status);
    }
    if (url.startsWith(`${CF}/accounts/${ACCOUNT_ID}/tokens/`)) {
      if (this.tokenRecord.status === 404) {
        return this.cfJson({ success: false, errors: [{ code: 1003, message: "not found" }] }, 404);
      }
      if (method === "GET") {
        return this.cfJson({ success: true, result: { id: "x", name: this.tokenRecord.name } });
      }
      return this.cfJson({ success: true, result: { id: "x" } });
    }
    if (url.startsWith(AGENT_URL) || url.startsWith(JOB_AGENT_URL)) {
      return this.cfJson(this.agentReply.body, this.agentReply.status);
    }
    if (url.startsWith(S3_ENDPOINT)) {
      return this.answerS3(method, url, headers);
    }
    return new Response("unexpected", { status: 599 });
  }

  private answerS3(method: string, url: string, headers: Headers): Response {
    const parsed = new URL(url);
    const segments = parsed.pathname.split("/");
    const bucket = segments[1];
    const key = decodeURIComponent(segments.slice(2).join("/"));
    if (bucket !== BUCKET) {
      return new Response("<Error><Code>AccessDenied</Code></Error>", { status: 403 });
    }
    if (method === "GET" && key === "") {
      return this.answerList(parsed);
    }
    const existing = this.objects.get(key);
    if (method === "HEAD") {
      if (existing === undefined) {
        return new Response(null, { status: 404 });
      }
      return new Response(null, {
        status: 200,
        headers: { etag: `"${existing.etag}"`, "content-type": existing.contentType, "content-length": String(existing.body.length) },
      });
    }
    if (method === "PUT") {
      const copySource = headers.get("x-amz-copy-source");
      if (copySource === null) {
        return new Response("<Error><Code>NotImplemented</Code></Error>", { status: 501 });
      }
      const sourceKey = decodeURIComponent(copySource.split("/").slice(2).join("/"));
      const source = this.objects.get(sourceKey);
      if (source === undefined) {
        return new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
      }
      const ifMatch = headers.get("x-amz-copy-source-if-match");
      if (ifMatch !== null && ifMatch !== `"${source.etag}"`) {
        return new Response("<Error><Code>PreconditionFailed</Code></Error>", { status: 412 });
      }
      if (headers.get("cf-copy-destination-if-none-match") === "*" && existing !== undefined) {
        // R2 checks the destination condition when it commits the copy.
        return new Response("<Error><Code>PreconditionFailed</Code></Error>", { status: 412 });
      }
      if (key.startsWith("trash/") && existing !== undefined) {
        // The bucket lock: a trash object can not be overwritten.
        return new Response("<Error><Code>ObjectLockedByBucketPolicy</Code></Error>", { status: 409 });
      }
      let contentType = source.contentType;
      if (headers.get("x-amz-metadata-directive") !== "COPY") {
        contentType = "application/octet-stream";
      }
      this.objects.set(key, { etag: source.etag, contentType, body: source.body });
      if (this.nextCopyAnswer !== null) {
        const answer = this.nextCopyAnswer;
        this.nextCopyAnswer = null;
        return answer();
      }
      return new Response("<CopyObjectResult><ETag>x</ETag></CopyObjectResult>", { status: 200 });
    }
    if (method === "DELETE") {
      if (this.failNextDelete) {
        this.failNextDelete = false;
        return new Response("<Error><Code>InternalError</Code></Error>", { status: 500 });
      }
      this.objects.delete(key);
      return new Response(null, { status: 204 });
    }
    return new Response("unexpected", { status: 599 });
  }

  private answerList(parsed: URL): Response {
    const prefix = parsed.searchParams.get("prefix") ?? "";
    const maxKeys = Number(parsed.searchParams.get("max-keys") ?? "1000");
    const continuationToken = parsed.searchParams.get("continuation-token");
    const start = Number(continuationToken ?? "0");
    // Like S3: start-after counts only on the first page; a continuation token already carries the position.
    const startAfter = parsed.searchParams.get("start-after");
    let keys = [...this.objects.keys()].filter((key) => key.startsWith(prefix)).sort();
    if (startAfter !== null && continuationToken === null) {
      keys = keys.filter((key) => key > startAfter);
    }
    const page = keys.slice(start, start + maxKeys);
    let xml = "<ListBucketResult>";
    for (const key of page) {
      const object = this.objects.get(key) as StoredObject;
      xml += `<Contents><Key>${key.replace(/&/g, "&amp;")}</Key><Size>${object.body.length}</Size><ETag>&quot;${object.etag}&quot;</ETag><LastModified>2026-11-04T00:00:00.000Z</LastModified></Contents>`;
    }
    const truncated = start + maxKeys < keys.length;
    xml += `<IsTruncated>${truncated}</IsTruncated>`;
    if (truncated) {
      xml += `<NextContinuationToken>${start + maxKeys}</NextContinuationToken>`;
    }
    xml += "</ListBucketResult>";
    return new Response(xml, { status: 200 });
  }
}

class FakeRateStore {
  counts = new Map<string, number>();
  leases = new Map<string, { holder: string; expiresAt: number }>();
  acquireLease(leaseKey: string, holder: string, ttlMs: number): "acquired" | "busy" {
    const held = this.leases.get(leaseKey);
    if (held !== undefined && held.expiresAt > Date.now()) {
      return "busy";
    }
    this.leases.set(leaseKey, { holder, expiresAt: Date.now() + ttlMs });
    return "acquired";
  }
  releaseLease(leaseKey: string, holder: string): void {
    if (this.leases.get(leaseKey)?.holder === holder) {
      this.leases.delete(leaseKey);
    }
  }
  // The same rules as NonceStore.acquireMediaKey / beginMediaDelete / finishMediaKey (test/nonce-store.worker.test.ts
  // runs those against the real Durable Object).
  pendingDeletes = new Map<string, { holder: string; revision: string; startedAtMs: number }>();
  acquireMediaKey(objectKey: string, holder: string, leaseTtlMs: number, quarantineMs: number) {
    if (this.acquireLease(objectKey, holder, leaseTtlMs) === "busy") {
      return { outcome: "busy" as const };
    }
    // Like production, the sweep is bucket-wide: it drops the aged records of every key, and returns them by key.
    const quarantineCutoff = Date.now() - quarantineMs;
    const expiredPendingDeletes: { objectKey: string; holder: string; revision: string; startedAtMs: number }[] = [];
    for (const [pendingKey, pending] of this.pendingDeletes) {
      if (pending.startedAtMs <= quarantineCutoff) {
        expiredPendingDeletes.push({ objectKey: pendingKey, ...pending });
      }
    }
    for (const expired of expiredPendingDeletes) {
      this.pendingDeletes.delete(expired.objectKey);
    }
    expiredPendingDeletes.sort((left, right) => left.objectKey.localeCompare(right.objectKey));
    return { outcome: "acquired" as const, pendingDelete: this.pendingDeletes.get(objectKey) ?? null, expiredPendingDeletes };
  }
  beginMediaDelete(objectKey: string, holder: string, revision: string, minLeaseRemainingMs: number): "recorded" | "lease-lost" {
    const lease = this.leases.get(objectKey);
    if (lease === undefined || lease.holder !== holder || lease.expiresAt - Date.now() < minLeaseRemainingMs) {
      return "lease-lost";
    }
    this.pendingDeletes.set(objectKey, { holder, revision, startedAtMs: Date.now() });
    return "recorded";
  }
  finishMediaKey(objectKey: string, holder: string, clearPendingOf: string | null): void {
    if (clearPendingOf !== null && this.pendingDeletes.get(objectKey)?.holder === clearPendingOf) {
      this.pendingDeletes.delete(objectKey);
    }
    this.releaseLease(objectKey, holder);
  }
  countRequest(rateKey: string, _windowMs: number, limit: number): { allowed: true } | { allowed: false; retryAfterMs: number } {
    const count = this.counts.get(rateKey) ?? 0;
    if (count >= limit) {
      return { allowed: false, retryAfterMs: 12_000 };
    }
    this.counts.set(rateKey, count + 1);
    return { allowed: true };
  }
}

function fakeNonceStore(): { namespace: unknown; instances: Map<string, FakeRateStore> } {
  const instances = new Map<string, FakeRateStore>();
  const namespace = {
    idFromName: (name: string) => name,
    get: (id: string) => {
      let store = instances.get(id);
      if (store === undefined) {
        store = new FakeRateStore();
        instances.set(id, store);
      }
      return store;
    },
  };
  return { namespace, instances };
}

function env(overrides: Partial<Env> = {}): Env {
  const nonce = fakeNonceStore();
  return {
    R2_PROVISION_API_TOKEN: R2_TOKEN,
    MEDIA_SITE_SECRET: SITE_SECRET,
    CELL_FILE_AGENT_URL: AGENT_URL,
    CELL_FILE_AGENT_TOKEN: AGENT_TOKEN,
    NONCE_STORE: nonce.namespace,
    ...overrides,
  } as unknown as Env;
}

async function siteRequest(action: string, body: unknown, credential: string | null, workerEnv: Env): Promise<Response> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (credential !== null) {
    headers.authorization = `Bearer ${credential}`;
  }
  const request = new Request(`https://worker.example/media/${action}`, { method: "POST", headers, body: JSON.stringify(body) });
  return worker.fetch(request, workerEnv);
}

async function expectNoSecrets(value: unknown): Promise<void> {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  expect(text).not.toContain(SITE_SECRET);
  expect(text).not.toContain(R2_TOKEN);
  expect(text).not.toContain(await sha256Hex(R2_TOKEN));
  expect(text).not.toContain(AGENT_TOKEN);
}

beforeEach(() => {
  resetMediaStoreIdentityCache();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

// ── registry + twin ────────────────────────────────────────────────────────────────────────────────────

describe("hub#222 registry and twin", () => {
  it("all ten ops are allowlisted and registered", () => {
    const ops = [
      "media-bucket-protect",
      "media-site-credential-install",
      "media-site-key-revoke",
      "media-trash-list",
      "media-restore",
      "media-bulk-credential",
      "media-backup-read-credential",
      "media-backup-drive-token",
      "media-backup-full-archive-read",
      "media-restore-write-credential",
    ] as const;
    for (const op of ops) {
      expect(DISPATCH_OPS).toContain(op);
      expect(typeof DISPATCH_OP_REGISTRY[op].validateParams).toBe("function");
      expect(typeof DISPATCH_OP_REGISTRY[op].actuate).toBe("function");
    }
  });

  it("dispatch-params-media.ts is byte-identical with the app copy (pinned sha256: change BOTH twins and BOTH pins)", async () => {
    expect(await sha256Hex(mediaParamsSource)).toBe(MEDIA_PARAMS_SHA256);
  });

  it("dispatch-params-media.ts imports nothing, so the same bytes compile in the app", () => {
    expect(mediaParamsSource).not.toMatch(/^import /m);
  });
});

// ── validators ─────────────────────────────────────────────────────────────────────────────────────────

describe("hub#222 key rules", () => {
  it("accepts a key under the site's prefix", () => {
    expect(mediaLiveKeyViolation(BUCKET, "acme/2026/11/photo.jpg", "key")).toBeNull();
    expect(mediaLiveKeyViolation(BUCKET, "acme/2026/11/a..b.jpg", "key")).toBeNull();
    expect(mediaLiveKeyViolation(BUCKET, "acme/2026/11/ünïcode file.jpg", "key")).toBeNull();
  });

  it.each([
    ["trash/2026-11-04/acme/a.jpg", "trash/"],
    ["acme/trash/a.jpg", "trash/"],
    ["acme/../other/a.jpg", ".."],
    ["acme/./a.jpg", "\".\""],
    ["/acme/a.jpg", "empty segment"],
    ["acme//a.jpg", "empty segment"],
    ["other/a.jpg", "site's prefix"],
    ["acmex/a.jpg", "site's prefix"],
    ["acme/", "empty segment"],
    ["acme", "site's prefix"],
    ["acme/a\\b.jpg", "backslash"],
    ["acme/a\nb.jpg", "control character"],
    ["", "empty"],
  ])("refuses %j", (key, fragment) => {
    const violation = mediaLiveKeyViolation(BUCKET, key, "key");
    expect(violation).not.toBeNull();
    expect(violation).toContain(fragment);
  });

  it("refuses a key that is too long and a key that is not a string", () => {
    expect(mediaLiveKeyViolation(BUCKET, `acme/${"a".repeat(900)}`, "key")).toContain("at most");
    expect(mediaLiveKeyViolation(BUCKET, 42, "key")).toContain("string");
  });
});

describe("hub#222 Direction-B validators", () => {
  it("media-bucket-protect: a media bucket only, no other field", () => {
    expect(validateMediaBucketProtectParams({ bucket: BUCKET })).toEqual({ ok: true, params: { bucket: BUCKET } });
    expect(validateMediaBucketProtectParams({ bucket: "agency-backups" }).ok).toBe(false);
    expect(validateMediaBucketProtectParams({ bucket: "doubleyoup-media-trash" }).ok).toBe(false);
    expect(validateMediaBucketProtectParams({ bucket: BUCKET, rules: [] }).ok).toBe(false);
    expect(validateMediaBucketProtectParams([BUCKET]).ok).toBe(false);
  });

  it("media-site-credential-install: slug, bucket, https worker origin; the agent pair goes together", () => {
    const base = { slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL };
    expect(validateMediaSiteCredentialInstallParams(base)).toEqual({ ok: true, params: base });
    const withAgent = { ...base, fileAgentUrl: JOB_AGENT_URL, fileAgentToken: JOB_AGENT_TOKEN };
    expect(validateMediaSiteCredentialInstallParams(withAgent)).toEqual({ ok: true, params: withAgent });
    expect(validateMediaSiteCredentialInstallParams({ ...base, fileAgentUrl: JOB_AGENT_URL }).ok).toBe(false);
    expect(validateMediaSiteCredentialInstallParams({ ...base, workerUrl: "http://agency.example" }).ok).toBe(false);
    expect(validateMediaSiteCredentialInstallParams({ ...base, workerUrl: `${WORKER_URL}/` }).ok).toBe(false);
    expect(validateMediaSiteCredentialInstallParams({ ...base, workerUrl: `${WORKER_URL}/media` }).ok).toBe(false);
    expect(validateMediaSiteCredentialInstallParams({ ...base, slug: "Acme" }).ok).toBe(false);
    // The credential is derived on the Worker: a job can never carry one.
    expect(validateMediaSiteCredentialInstallParams({ ...base, token: "x" }).ok).toBe(false);
  });

  it("media-site-key-revoke: slug, bucket and a 32-hex token id", () => {
    const params = { slug: "acme", bucket: BUCKET, tokenId: R2_TOKEN_ID };
    expect(validateMediaSiteKeyRevokeParams(params)).toEqual({ ok: true, params });
    expect(validateMediaSiteKeyRevokeParams({ ...params, tokenId: "nope" }).ok).toBe(false);
    expect(validateMediaSiteKeyRevokeParams({ ...params, bucket: "agency-backups" }).ok).toBe(false);
  });

  it("media-trash-list: optional relative prefix and cursor", () => {
    expect(validateMediaTrashListParams({ bucket: BUCKET })).toEqual({ ok: true, params: { bucket: BUCKET } });
    expect(validateMediaTrashListParams({ bucket: BUCKET, prefix: "" })).toEqual({ ok: true, params: { bucket: BUCKET } });
    expect(validateMediaTrashListParams({ bucket: BUCKET, prefix: "2026-11-04/", cursor: "abc=" })).toEqual({
      ok: true,
      params: { bucket: BUCKET, prefix: "2026-11-04/", cursor: "abc=" },
    });
    expect(validateMediaTrashListParams({ bucket: BUCKET, prefix: "../" }).ok).toBe(false);
    expect(validateMediaTrashListParams({ bucket: BUCKET, prefix: "/x" }).ok).toBe(false);
    expect(validateMediaTrashListParams({ bucket: BUCKET, cursor: "has space" }).ok).toBe(false);
  });

  it("media-restore: a trash key, and a target under the site's prefix (default: the original key)", () => {
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.jpg" })).toEqual({
      ok: true,
      params: { bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.jpg", targetKey: "acme/a.jpg" },
    });
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "trash/2026-11-04.etag9/acme/a.jpg" })).toEqual({
      ok: true,
      params: { bucket: BUCKET, trashKey: "trash/2026-11-04.etag9/acme/a.jpg", targetKey: "acme/a.jpg" },
    });
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "acme/a.jpg" }).ok).toBe(false);
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "trash/a.jpg" }).ok).toBe(false);
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "trash/2026-11-04/../x" }).ok).toBe(false);
    // The default target of another site's trash key is outside this site's prefix.
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "trash/2026-11-04/other/a.jpg" }).ok).toBe(false);
    expect(validateMediaRestoreParams({ bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.jpg", targetKey: "trash/x/acme/a.jpg" }).ok).toBe(false);
  });

  it("media-bulk-credential: the site prefix or a folder under it, ttl 60..43200", () => {
    const params = { bucket: BUCKET, prefix: "acme/", ttlSeconds: 43200 };
    expect(validateMediaBulkCredentialParams(params)).toEqual({ ok: true, params });
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "acme/2024/" }).ok).toBe(true);
    expect(validateMediaBulkCredentialParams({ ...params, ttlSeconds: 43201 }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, ttlSeconds: 59 }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, ttlSeconds: 600.5 }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "acme" }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "" }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "trash/" }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "acme/trash/" }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "acme/../" }).ok).toBe(false);
    expect(validateMediaBulkCredentialParams({ ...params, prefix: "other/" }).ok).toBe(false);
  });
});

// ── the site credential ────────────────────────────────────────────────────────────────────────────────

describe("hub#222 site credential", () => {
  it("is HMAC-SHA256(secret, bucket) in hex, and verifies only for its own bucket", async () => {
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(SITE_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const expected = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(BUCKET)));
    let expectedHex = "";
    for (const byte of expected) {
      expectedHex += byte.toString(16).padStart(2, "0");
    }
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    expect(credential).toBe(expectedHex);
    expect(await verifyMediaSiteCredential(SITE_SECRET, BUCKET, credential)).toBe(true);
    expect(await verifyMediaSiteCredential(SITE_SECRET, OTHER_BUCKET, credential)).toBe(false);
    expect(await verifyMediaSiteCredential(SITE_SECRET, BUCKET, credential.toUpperCase())).toBe(false);
    expect(await verifyMediaSiteCredential(SITE_SECRET, BUCKET, credential.slice(0, 63))).toBe(false);
  });
});

// ── sigv4: the create-once presign ────────────────────────────────────────────────────────────────────

describe("hub#222 presigned create-once PUT", () => {
  it("signs if-none-match, content-type and content-length next to host", async () => {
    const presigned = await presignS3Put({
      endpoint: S3_ENDPOINT,
      bucket: BUCKET,
      region: "auto",
      accessKeyId: "AKIDEXAMPLE",
      secretAccessKey: "SECRETEXAMPLE",
      key: "acme/2026/11/a b.jpg",
      expiresSeconds: 600,
      nowMs: NOW,
      signedHeaders: { "If-None-Match": "*", "content-type": "image/jpeg", "content-length": "12" },
    });
    const url = new URL(presigned.url);
    expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe("content-length;content-type;host;if-none-match");
    expect(presigned.canonicalRequest).toContain("\nif-none-match:*\n");
    expect(presigned.canonicalRequest).toContain("\ncontent-type:image/jpeg\n");
    expect(url.pathname).toBe(`/${BUCKET}/acme/2026/11/a%20b.jpg`);
  });
});

// ── the site-facing API ────────────────────────────────────────────────────────────────────────────────

describe("hub#222 /media/* auth and limits", () => {
  it("refuses a missing, wrong or other-bucket credential before touching R2", async () => {
    const fake = new FakeCloud().install();
    const workerEnv = env();
    const otherCredential = await mediaSiteCredential(SITE_SECRET, OTHER_BUCKET);
    const body = { bucket: BUCKET, key: "acme/a.jpg" };
    expect((await siteRequest("delete", body, null, workerEnv)).status).toBe(401);
    expect((await siteRequest("delete", body, "0".repeat(64), workerEnv)).status).toBe(401);
    expect((await siteRequest("delete", body, otherCredential, workerEnv)).status).toBe(401);
    expect((await siteRequest("delete", body, "not-hex", workerEnv)).status).toBe(401);
    expect(fake.calls).toEqual([]);
  });

  it("answers 503 when MEDIA_SITE_SECRET is unset or too short", async () => {
    new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const unset = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, credential, env({ MEDIA_SITE_SECRET: undefined }));
    expect(unset.status).toBe(503);
    const short = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, credential, env({ MEDIA_SITE_SECRET: "short" }));
    expect(short.status).toBe(503);
  });

  it("rate-limits per bucket, after the credential check", async () => {
    new FakeCloud().install();
    const nonce = fakeNonceStore();
    const workerEnv = env({ NONCE_STORE: nonce.namespace as Env["NONCE_STORE"] });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const store = new FakeRateStore();
    store.counts.set(BUCKET, MEDIA_SITE_RATE_LIMIT_PER_MINUTE);
    nonce.instances.set(`media-rate:${BUCKET}`, store);

    const wrong = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, "0".repeat(64), workerEnv);
    expect(wrong.status).toBe(401);
    const limited = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, credential, workerEnv);
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("12");

    // Another site has its own counter.
    const otherCredential = await mediaSiteCredential(SITE_SECRET, OTHER_BUCKET);
    const other = await siteRequest("sign-put", { bucket: OTHER_BUCKET, key: "other/a.jpg", contentType: "image/png", contentLength: 1 }, otherCredential, workerEnv);
    expect(other.status).toBe(200);
  });

  it("refuses bad keys, trash keys and unknown fields with 400", async () => {
    const fake = new FakeCloud().install();
    const workerEnv = env();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const cases: Array<[string, unknown]> = [
      ["sign-put", { bucket: BUCKET, key: "trash/2026-11-04/acme/a.jpg", contentType: "image/jpeg", contentLength: 1 }],
      ["sign-put", { bucket: BUCKET, key: "acme/../other/a.jpg", contentType: "image/jpeg", contentLength: 1 }],
      ["sign-put", { bucket: BUCKET, key: "other/a.jpg", contentType: "image/jpeg", contentLength: 1 }],
      ["sign-put", { bucket: BUCKET, key: "acme/a.jpg", contentType: "image/jpeg\r\nx: y", contentLength: 1 }],
      ["sign-put", { bucket: BUCKET, key: "acme/a.jpg", contentType: "image/jpeg", contentLength: -1 }],
      ["delete", { bucket: BUCKET, key: "trash/2026-11-04/acme/a.jpg" }],
      ["delete", { bucket: BUCKET, key: "acme/a.jpg", force: true }],
      ["rename", { bucket: BUCKET, from: "acme/a.jpg", to: "trash/x/acme/a.jpg" }],
      ["rename", { bucket: BUCKET, from: "acme/a.jpg", to: "acme/a.jpg" }],
      ["replace", { bucket: BUCKET, key: "acme/trash/a.jpg", contentType: "image/jpeg", contentLength: 1 }],
    ];
    for (const [action, body] of cases) {
      const response = await siteRequest(action, body, credential, workerEnv);
      expect(response.status, `${action} ${JSON.stringify(body)}`).toBe(400);
    }
    expect(fake.s3Calls()).toEqual([]);
  });

  it("refuses a body over 16 KiB without reading it whole", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg", padding: "x".repeat(20_000) }, credential, env());
    expect(response.status).toBe(400);
    expect(fake.calls).toEqual([]);
  });

  it("an unknown /media/ action is a 404", async () => {
    new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("purge", { bucket: BUCKET }, credential, env());
    expect(response.status).toBe(404);
  });
});

describe("hub#222 /media/sign-put", () => {
  it("returns a create-once presigned PUT of at most 15 minutes, and writes nothing", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("sign-put", { bucket: BUCKET, key: "acme/2026/11/a.jpg", contentType: "image/jpeg", contentLength: 1234 }, credential, env());
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const body = (await response.json()) as { ok: boolean; upload: { method: string; url: string; headers: Record<string, string>; expiresAt: string } };
    expect(body.ok).toBe(true);
    expect(body.upload.method).toBe("PUT");
    expect(body.upload.headers).toEqual({ "content-length": "1234", "content-type": "image/jpeg", "if-none-match": "*" });
    const url = new URL(body.upload.url);
    expect(url.origin).toBe(S3_ENDPOINT);
    expect(url.pathname).toBe(`/${BUCKET}/acme/2026/11/a.jpg`);
    expect(Number(url.searchParams.get("X-Amz-Expires"))).toBe(MEDIA_PRESIGN_TTL_SECONDS);
    expect(MEDIA_PRESIGN_TTL_SECONDS).toBeLessThanOrEqual(900);
    expect(url.searchParams.get("X-Amz-SignedHeaders")).toContain("if-none-match");
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(new RegExp(`^${R2_TOKEN_ID}/`));
    expect(Date.parse(body.upload.expiresAt) - NOW).toBe(MEDIA_PRESIGN_TTL_SECONDS * 1000);
    expect(fake.writes()).toEqual([]);
    await expectNoSecrets(body);
  });
});

describe("hub#222 /media/sign-put header values", () => {
  it("returns the content type as SigV4 signs it (inner whitespace collapsed), so the upload matches its signature", async () => {
    new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("sign-put", { bucket: BUCKET, key: "acme/a.txt", contentType: "text/plain;  charset=utf-8", contentLength: 5 }, credential, env());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { upload: { headers: Record<string, string> } };
    expect(body.upload.headers["content-type"]).toBe("text/plain; charset=utf-8");
  });
});

describe("hub#222 /media/delete", () => {
  it("copies to trash/<UTC day>/<key> keeping the content type, then deletes", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "png-bytes", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, env());
    const body = (await response.json()) as Record<string, unknown>;
    expect(response.status).toBe(200);
    expect(body).toMatchObject({ ok: true, status: "trashed", trashKey: "trash/2026-11-04/acme/a.png" });
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.png <- acme/a.png", "DELETE acme/a.png"]);
    const copy = fake.s3Calls().find((call) => call.method === "PUT");
    expect(copy?.headers.get("x-amz-metadata-directive")).toBe("COPY");
    expect(copy?.headers.get("x-amz-copy-source-if-match")).toBe(`"${fakeEtag("png-bytes")}"`);
    expect(copy?.headers.get("cf-copy-destination-if-none-match")).toBe("*");
    expect(copy?.headers.get("authorization")).toContain("cf-copy-destination-if-none-match");
    expect(copy?.headers.get("authorization")).toContain("x-amz-copy-source");
    expect(fake.objects.get("trash/2026-11-04/acme/a.png")?.contentType).toBe("image/png");
    expect(fake.objects.has("acme/a.png")).toBe(false);
  });

  it("a missing source is a no-op success", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/gone.png" }, credential, env());
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true, status: "already-absent", trashKey: null });
    expect(fake.writes()).toEqual([]);
  });

  it("a retry after a failed delete reuses the trash copy instead of copying again", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "png-bytes", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    fake.failNextDelete = true;
    const first = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(first.status).toBe(502);
    expect(fake.objects.has("acme/a.png")).toBe(true);
    // R2 may still apply the failed DELETE (a 5xx), so the key stays as it is while it holds the same revision.
    vi.setSystemTime(NOW + MEDIA_KEY_LEASE_TTL_MS + 1);
    // The drop of an aged pending-delete record is the accepted remaining risk, so it must reach the Worker log.
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const reopenWarnings = () =>
      warnSpy.mock.calls.map((call) => String(call[0])).filter((message) => message.includes("MEDIA_UNKNOWN_DELETE_QUARANTINE_MS"));
    const tooSoon = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(tooSoon.status).toBe(409);
    expect(reopenWarnings()).toEqual([]);
    vi.setSystemTime(NOW + MEDIA_UNKNOWN_DELETE_QUARANTINE_MS + 1);
    const second = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(second.status).toBe(200);
    const warnings = reopenWarnings();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(`${BUCKET}/acme/a.png`);
    expect(warnings[0]).toContain("60 min old");
    await expectNoSecrets(warnings[0]);
    expect(MEDIA_UNKNOWN_DELETE_QUARANTINE_MS).toBeGreaterThanOrEqual(60 * 60_000);
    expect(fake.writes()).toEqual([
      "PUT trash/2026-11-04/acme/a.png <- acme/a.png",
      "DELETE acme/a.png",
      "DELETE acme/a.png",
    ]);
  });

  it("a request on another key that sweeps an aged pending-delete record logs that record's key", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "a-bytes", "image/png");
    fake.put("acme/b.png", "b-bytes", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    // The DELETE of a.png fails with a 5xx, so its outcome is unknown and its record outlives the lease.
    fake.failNextDelete = true;
    const failed = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(failed.status).toBe(502);

    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const reopenWarnings = () =>
      warnSpy.mock.calls.map((call) => String(call[0])).filter((message) => message.includes("MEDIA_UNKNOWN_DELETE_QUARANTINE_MS"));
    vi.setSystemTime(NOW + MEDIA_UNKNOWN_DELETE_QUARANTINE_MS + 1);

    // A delete of b.png takes the lease on b.png; its bucket-wide sweep drops a.png's record and must log it.
    const otherKey = await siteRequest("delete", { bucket: BUCKET, key: "acme/b.png" }, credential, workerEnv);
    expect(otherKey.status).toBe(200);
    const warnings = reopenWarnings();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(`${BUCKET}/acme/a.png`);
    expect(warnings[0]).not.toContain("acme/b.png");
    await expectNoSecrets(warnings[0]);

    // a.png's record is gone, so its next delete proceeds without 409 and logs nothing more.
    const reopened = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(reopened.status).toBe(200);
    expect(reopenWarnings()).toHaveLength(1);
    expect(fake.objects.has("acme/a.png")).toBe(false);
  });

  it("a DELETE that lands after the client gave up and after the lease expired can not remove a newer upload", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "v1", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();

    // Request A copies v1 to trash, sends the DELETE and times out. R2 has not applied it yet.
    fake.loseNextDelete = true;
    const first = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.png", contentType: "image/png", contentLength: 2 }, credential, workerEnv);
    expect(first.status).toBe(502);
    expect(fake.objects.get("trash/2026-11-04/acme/a.png")?.body).toBe("v1");

    // The lease expired long ago. Request B retries the replace: v1 is still live and A's DELETE may still land, so B
    // must neither delete v1 nor hand out an upload URL. A delete and a rename are refused the same way.
    vi.setSystemTime(NOW + MEDIA_KEY_LEASE_TTL_MS * 5);
    const retry = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.png", contentType: "image/png", contentLength: 2 }, credential, workerEnv);
    expect(retry.status).toBe(409);
    expect(await retry.json()).not.toHaveProperty("upload");
    const deleteRetry = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(deleteRetry.status).toBe(409);
    const renameRetry = await siteRequest("rename", { bucket: BUCKET, from: "acme/a.png", to: "acme/b.png" }, credential, workerEnv);
    expect(renameRetry.status).toBe(409);
    expect(fake.objects.has("acme/b.png")).toBe(false);
    // Nothing can create a new revision on the key while v1 is there: a stray create-once upload gets 412.
    expect(fake.presignedUpload("acme/a.png", "v2", "image/png")).toBe(412);
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.png <- acme/a.png", "DELETE acme/a.png"]);

    // A's DELETE lands now. It removes v1, which is in trash. Nothing newer existed for it to hit.
    fake.landLostDeletes();
    expect(fake.objects.has("acme/a.png")).toBe(false);

    // The key is absent, which proves A's DELETE is done: the next replace goes ahead and the upload lands.
    const after = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.png", contentType: "image/png", contentLength: 2 }, credential, workerEnv);
    expect(after.status).toBe(200);
    expect(await after.json()).toMatchObject({ ok: true, previous: "already-absent" });
    expect(fake.presignedUpload("acme/a.png", "v2", "image/png")).toBe(200);
    // A later delete of v2 is not blocked by A's old record, and v2 reaches trash before it goes.
    const deleteV2 = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(deleteV2.status).toBe(200);
    const deleteV2Body = (await deleteV2.json()) as { trashKey: string };
    expect(fake.objects.get(deleteV2Body.trashKey)?.body).toBe("v2");
    expect(fake.objects.has("acme/a.png")).toBe(false);
  });

  it("a DELETE refused with a 4xx did not happen: the key is free again at once", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "v1", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      if ((init?.method ?? "GET") === "DELETE") {
        fake.calls.push({ method: "DELETE", url: String(input), headers: new Headers(init?.headers), body: null });
        return new Response("<Error><Code>AccessDenied</Code></Error>", { status: 403 });
      }
      return fake.handle(input, init);
    });
    const first = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(first.status).toBe(502);
    vi.restoreAllMocks();
    fake.install();
    const second = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(second.status).toBe(200);
    expect(fake.objects.has("acme/a.png")).toBe(false);
  });

  it("the same key deleted twice in one day goes to a second trash folder, never over the locked first copy", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    fake.put("acme/a.png", "first", "image/png");
    await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    fake.put("acme/a.png", "second", "image/png");
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    const body = (await response.json()) as { ok: boolean; trashKey: string };
    expect(body.ok).toBe(true);
    expect(body.trashKey).toMatch(/^trash\/2026-11-04\.[a-f0-9]{32}\/acme\/a\.png$/);
    expect(fake.objects.get("trash/2026-11-04/acme/a.png")?.body).toBe("first");
    expect(fake.objects.get(body.trashKey)?.body).toBe("second");
  });

  it("the same bytes with another content type are a new revision: both get a trash copy", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    fake.put("acme/a.jpg", "same-bytes", "application/octet-stream");
    await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, credential, workerEnv);
    fake.put("acme/a.jpg", "same-bytes", "image/jpeg");
    expect(fake.objects.get("acme/a.jpg")?.etag).toBe(fake.objects.get("trash/2026-11-04/acme/a.jpg")?.etag);

    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, credential, workerEnv);
    const body = (await response.json()) as { ok: boolean; status: string; trashKey: string };
    expect(body).toMatchObject({ ok: true, status: "trashed" });
    expect(body.trashKey).not.toBe("trash/2026-11-04/acme/a.jpg");
    expect(fake.objects.get("trash/2026-11-04/acme/a.jpg")?.contentType).toBe("application/octet-stream");
    expect(fake.objects.get(body.trashKey)?.contentType).toBe("image/jpeg");
    expect(fake.objects.has("acme/a.jpg")).toBe(false);
  });

  it("a second request for the same key waits its turn: a replace during a delete changes nothing (409)", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "v1", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    let competing: Response | null = null;
    let uploadStatus: number | null = null;
    fake.beforeS3Answer = async (method, key) => {
      if (method !== "DELETE" || key !== "acme/a.png" || competing !== null) {
        return;
      }
      // Request A has copied v1 to trash and is about to delete. Request B tries to replace the same key, and a
      // presigned upload of v2 races in.
      competing = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.png", contentType: "image/png", contentLength: 2 }, credential, workerEnv);
      uploadStatus = fake.presignedUpload("acme/a.png", "v2", "image/png");
    };
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(response.status).toBe(200);
    expect((competing as Response | null)?.status).toBe(409);
    // v1 still existed when the upload raced in, so create-once refused it: no version was lost unseen.
    expect(uploadStatus).toBe(412);
    expect(fake.objects.get("trash/2026-11-04/acme/a.png")?.body).toBe("v1");
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.png <- acme/a.png", "DELETE acme/a.png"]);
  });

  it("a request that took too long after its trash copy does not delete (its lease may have expired)", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "v1", "image/png");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    fake.beforeS3Answer = async (method, key) => {
      if (method === "PUT" && key.startsWith("trash/")) {
        vi.setSystemTime(NOW + MEDIA_KEY_LEASE_TTL_MS - 1000);
      }
    };
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, env());
    expect(response.status).toBe(503);
    expect(fake.objects.get("acme/a.png")?.body).toBe("v1");
    expect(fake.objects.get("trash/2026-11-04/acme/a.png")?.body).toBe("v1");
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.png <- acme/a.png"]);
  });

  it("an object that changes between the HEAD and the copy is not deleted (409)", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "v1");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const response = await fake.handle(input, init);
      if ((init?.method ?? "GET") === "HEAD" && String(input).endsWith("/acme/a.png")) {
        fake.put("acme/a.png", "v2");
      }
      return response;
    });
    const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, env());
    expect(response.status).toBe(409);
    expect(fake.objects.get("acme/a.png")?.body).toBe("v2");
  });
});

describe("hub#222 /media/replace", () => {
  it("moves the current object to trash, deletes it, then returns a create-once PUT", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.jpg", "old");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.jpg", contentType: "image/jpeg", contentLength: 3 }, credential, env());
    const body = (await response.json()) as { previous: string; trashKey: string; upload: { headers: Record<string, string> } };
    expect(response.status).toBe(200);
    expect(body.previous).toBe("trashed");
    expect(body.trashKey).toBe("trash/2026-11-04/acme/a.jpg");
    expect(body.upload.headers["if-none-match"]).toBe("*");
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.jpg <- acme/a.jpg", "DELETE acme/a.jpg"]);
    await expectNoSecrets(body);
  });

  it("with no current object it is a plain create-once PUT (a retry after the move)", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.jpg", contentType: "image/jpeg", contentLength: 3 }, credential, env());
    expect(await response.json()).toMatchObject({ ok: true, previous: "already-absent", trashKey: null });
    expect(fake.writes()).toEqual([]);
  });
});

describe("hub#222 /media/rename", () => {
  it("copies from -> to, moves from to trash, deletes from", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/old.jpg", "bytes", "image/jpeg");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.jpg", to: "acme/new.jpg" }, credential, env());
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true, status: "renamed", trashKey: "trash/2026-11-04/acme/old.jpg" });
    expect(fake.writes()).toEqual([
      "PUT acme/new.jpg <- acme/old.jpg",
      "PUT trash/2026-11-04/acme/old.jpg <- acme/old.jpg",
      "DELETE acme/old.jpg",
    ]);
    expect(fake.objects.get("acme/new.jpg")?.contentType).toBe("image/jpeg");
  });

  it("never overwrites a target that a presigned upload creates after the target HEAD (409, R2 refuses the copy)", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/old.jpg", "a");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    fake.beforeS3Answer = async (method, key, headers) => {
      if (method === "PUT" && key === "acme/new.jpg" && headers.get("x-amz-copy-source") !== null) {
        expect(fake.presignedUpload("acme/new.jpg", "uploaded", "image/png")).toBe(200);
      }
    };
    const response = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.jpg", to: "acme/new.jpg" }, credential, env());
    expect(response.status).toBe(409);
    expect(fake.objects.get("acme/new.jpg")?.body).toBe("uploaded");
    expect(fake.objects.get("acme/new.jpg")?.contentType).toBe("image/png");
    expect(fake.objects.get("acme/old.jpg")?.body).toBe("a");
    expect(fake.writes()).toEqual(["PUT acme/new.jpg <- acme/old.jpg"]);
  });

  it("never overwrites a target with other bytes (409)", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/old.jpg", "a");
    fake.put("acme/new.jpg", "b");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.jpg", to: "acme/new.jpg" }, credential, env());
    expect(response.status).toBe(409);
    expect(fake.writes()).toEqual([]);
  });

  it("a retry whose copy already landed skips the copy; a finished rename is a no-op", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/old.jpg", "a");
    const source = fake.objects.get("acme/old.jpg") as StoredObject;
    fake.objects.set("acme/new.jpg", { ...source });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    const retry = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.jpg", to: "acme/new.jpg" }, credential, workerEnv);
    expect(retry.status).toBe(200);
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/old.jpg <- acme/old.jpg", "DELETE acme/old.jpg"]);
    const again = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.jpg", to: "acme/new.jpg" }, credential, workerEnv);
    expect(await again.json()).toMatchObject({ ok: true, status: "already-absent" });
  });
});

// ── Direction-B actuators ──────────────────────────────────────────────────────────────────────────────

describe("hub#222 media-bucket-protect", () => {
  it("adds the trash/ lifecycle and lock rules and keeps every other rule", async () => {
    const fake = new FakeCloud().install();
    const foreignLifecycle = { id: "agency-own-rule", enabled: true, conditions: { prefix: "tmp/" }, deleteObjectsTransition: { condition: { type: "Age", maxAge: 86400 } } };
    const foreignLock = { id: "agency-own-lock", enabled: true, prefix: "legal/", condition: { type: "Indefinite" } };
    fake.lifecycleRules = [foreignLifecycle];
    fake.lockRules = [foreignLock];
    const result = await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    expect(result).toEqual({
      ok: true,
      op: "media-bucket-protect",
      bucket: BUCKET,
      lifecycle: "created",
      lock: "created",
      otherLifecycleRules: 1,
      otherLockRules: 1,
    });
    expect(fake.lifecycleRules).toEqual([
      foreignLifecycle,
      { id: "doubleyoup-trash-expire", enabled: true, conditions: { prefix: "trash/" }, deleteObjectsTransition: { condition: { type: "Age", maxAge: MEDIA_TRASH_EXPIRE_SECONDS } } },
    ]);
    expect(fake.lockRules).toEqual([
      foreignLock,
      { id: "doubleyoup-trash-lock", enabled: true, prefix: "trash/", condition: { type: "Age", maxAgeSeconds: MEDIA_TRASH_LOCK_SECONDS } },
    ]);
    expect(MEDIA_TRASH_LOCK_SECONDS).toBe(30 * 86400);
    expect(MEDIA_TRASH_EXPIRE_SECONDS).toBe(31 * 86400);
  });

  it("converges: a re-run writes nothing", async () => {
    const fake = new FakeCloud().install();
    await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    fake.calls = [];
    const result = await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    expect(result).toMatchObject({ ok: true, lifecycle: "unchanged", lock: "unchanged" });
    expect(fake.calls.filter((call) => call.method === "PUT")).toEqual([]);
  });

  it("repairs a drifted own rule in place", async () => {
    const fake = new FakeCloud().install();
    fake.lockRules = [{ id: "doubleyoup-trash-lock", enabled: false, prefix: "trash/", condition: { type: "Age", maxAgeSeconds: 60 } }];
    const result = await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    expect(result).toMatchObject({ ok: true, lock: "updated" });
    expect(fake.lockRules).toHaveLength(1);
    expect(fake.lockRules[0]).toMatchObject({ enabled: true, condition: { maxAgeSeconds: MEDIA_TRASH_LOCK_SECONDS } });
  });

  it("refuses to write over a rules answer it does not understand", async () => {
    const fake = new FakeCloud().install();
    fake.lifecycleRules = [{ enabled: true } as Record<string, unknown>];
    const result = await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    expect(result.ok).toBe(false);
    expect(fake.calls.filter((call) => call.method === "PUT")).toEqual([]);
  });

  it("hub#950: refuses a bucket with a custom domain, and writes no rule", async () => {
    const fake = new FakeCloud().install();
    fake.customDomainsResult = { domains: [{ domain: "acme-media.example.com", enabled: true, zoneId: "z" }] };
    const result = await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toContain("custom domain acme-media.example.com");
    }
    expect(fake.calls.filter((call) => call.method === "PUT")).toEqual([]);
    expect(fake.lifecycleRules).toEqual([]);
    expect(fake.lockRules).toEqual([]);
  });

  it("hub#950: refuses a bucket with a disabled custom domain too (it can be switched back on)", async () => {
    const fake = new FakeCloud().install();
    fake.customDomainsResult = { domains: [{ domain: "acme-media.example.com", enabled: false }] };
    expect((await actuateMediaBucketProtect({ bucket: BUCKET }, env())).ok).toBe(false);
    expect(fake.calls.filter((call) => call.method === "PUT")).toEqual([]);
  });

  it("hub#950: refuses a bucket with an enabled r2.dev URL, and writes no rule", async () => {
    const fake = new FakeCloud().install();
    fake.managedDomainResult = { bucketId: "b", domain: "pub-0123.r2.dev", enabled: true };
    const result = await actuateMediaBucketProtect({ bucket: BUCKET }, env());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toContain("r2.dev URL pub-0123.r2.dev");
    }
    expect(fake.calls.filter((call) => call.method === "PUT")).toEqual([]);
  });

  it("hub#950: fails closed on a binding answer it does not understand", async () => {
    const fake = new FakeCloud().install();
    fake.managedDomainResult = { domain: "pub-0123.r2.dev" };
    expect((await actuateMediaBucketProtect({ bucket: BUCKET }, env())).ok).toBe(false);
    fake.managedDomainResult = { enabled: false };
    fake.customDomainsResult = { domains: "acme-media.example.com" };
    expect((await actuateMediaBucketProtect({ bucket: BUCKET }, env())).ok).toBe(false);
    fake.customDomainsResult = { domains: [{ enabled: true }] };
    expect((await actuateMediaBucketProtect({ bucket: BUCKET }, env())).ok).toBe(false);
    expect(fake.calls.filter((call) => call.method === "PUT")).toEqual([]);
  });

  it("refuses without R2_PROVISION_API_TOKEN, and a token of another account when R2_EXPECTED_ACCOUNT_ID is set", async () => {
    new FakeCloud().install();
    expect((await actuateMediaBucketProtect({ bucket: BUCKET }, env({ R2_PROVISION_API_TOKEN: undefined }))).ok).toBe(false);
    const wrongAccount = await actuateMediaBucketProtect({ bucket: BUCKET }, env({ R2_EXPECTED_ACCOUNT_ID: "f".repeat(32) }));
    expect(wrongAccount.ok).toBe(false);
  });
});

describe("hub#222 media-site-credential-install", () => {
  it("posts the derived credential and the Worker URL to the job's file-node agent; the answer carries no credential", async () => {
    const fake = new FakeCloud().install();
    const params = { slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL, fileAgentUrl: JOB_AGENT_URL, fileAgentToken: JOB_AGENT_TOKEN };
    const result = await actuateMediaSiteCredentialInstall(params, env());
    expect(result).toEqual({
      ok: true,
      op: "media-site-credential-install",
      slug: "acme",
      bucket: BUCKET,
      workerUrl: WORKER_URL,
      constants: ["DOUBLEYOUP_MEDIA_WORKER_URL", "DOUBLEYOUP_MEDIA_SITE_TOKEN"],
    });
    const post = fake.calls.find((call) => call.url === `${JOB_AGENT_URL}/update-r2-config`);
    expect(post?.method).toBe("POST");
    expect(post?.headers.get("authorization")).toBe(`Bearer ${JOB_AGENT_TOKEN}`);
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    expect(JSON.parse(post?.body ?? "{}")).toEqual({ slug: "acme", bucket: BUCKET, media_worker_url: WORKER_URL, media_site_token: credential });
    expect(JSON.stringify(result)).not.toContain(credential);
    await expectNoSecrets(result);
  });

  it("falls back to CELL_FILE_AGENT_* and refuses with neither", async () => {
    const fake = new FakeCloud().install();
    const params = { slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL };
    expect((await actuateMediaSiteCredentialInstall(params, env())).ok).toBe(true);
    expect(fake.calls.some((call) => call.url === `${AGENT_URL}/update-r2-config`)).toBe(true);
    const refused = await actuateMediaSiteCredentialInstall(params, env({ CELL_FILE_AGENT_URL: undefined, CELL_FILE_AGENT_TOKEN: undefined }));
    expect(refused.ok).toBe(false);
  });

  it("refuses without MEDIA_SITE_SECRET, before any call", async () => {
    const fake = new FakeCloud().install();
    const result = await actuateMediaSiteCredentialInstall({ slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL }, env({ MEDIA_SITE_SECRET: undefined }));
    expect(result.ok).toBe(false);
    expect(fake.calls).toEqual([]);
  });

  it("reports a refusal of the agent without the credential or the bearer", async () => {
    const fake = new FakeCloud().install();
    fake.agentReply = { status: 500, body: { error: "update-r2-config failed", stderr: "!! bucket mismatch" } };
    const result = await actuateMediaSiteCredentialInstall({ slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL }, env());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toContain("bucket mismatch");
    }
    await expectNoSecrets(result);
    expect(JSON.stringify(result)).not.toContain(await mediaSiteCredential(SITE_SECRET, BUCKET));
  });

  it("returns the configSha256 of the file node when it is 64 lowercase hex", async () => {
    const fake = new FakeCloud().install();
    const configSha256 = "ab12".repeat(16);
    fake.agentReply = { status: 200, body: { ok: true, configSha256 } };
    const result = await actuateMediaSiteCredentialInstall({ slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL }, env());
    expect(result).toMatchObject({ ok: true, configSha256 });
    await expectNoSecrets(result);
  });

  it("returns ok with no configSha256 field when an older file node sends none", async () => {
    new FakeCloud().install();
    const result = await actuateMediaSiteCredentialInstall({ slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL }, env());
    expect(result.ok).toBe(true);
    expect("configSha256" in result).toBe(false);
  });

  it("fails on a malformed configSha256 without echoing it", async () => {
    const fake = new FakeCloud().install();
    const malformedValues: unknown[] = ["AB12".repeat(16), "ab12".repeat(15), `${"ab12".repeat(16)}0`, "zz".repeat(32), "", null, 42, ["ab12".repeat(16)]];
    for (const malformed of malformedValues) {
      fake.agentReply = { status: 200, body: { ok: true, configSha256: malformed } };
      const result = await actuateMediaSiteCredentialInstall({ slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL }, env());
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).toContain("configSha256");
        if (typeof malformed === "string" && malformed !== "") {
          expect(result.detail).not.toContain(malformed);
        }
      }
      expect("configSha256" in result).toBe(false);
      await expectNoSecrets(result);
    }
  });

  it("refuses to follow a redirect", async () => {
    const fake = new FakeCloud().install();
    fake.agentReply = { status: 302, body: {} };
    const result = await actuateMediaSiteCredentialInstall({ slug: "acme", bucket: BUCKET, workerUrl: WORKER_URL }, env());
    expect(result.ok).toBe(false);
    expect(fake.calls.find((call) => call.url.endsWith("/update-r2-config"))).toBeDefined();
  });
});

describe("hub#222 media-site-key-revoke", () => {
  it("revokes a key minted for the bucket, reports a missing key as already-absent, refuses a foreign key", async () => {
    const fake = new FakeCloud().install();
    const params = { slug: "acme", bucket: BUCKET, tokenId: R2_TOKEN_ID };
    expect(await actuateMediaSiteKeyRevoke(params, env())).toMatchObject({ ok: true, status: "revoked", slug: "acme" });
    fake.tokenRecord = { status: 404 };
    expect(await actuateMediaSiteKeyRevoke(params, env())).toMatchObject({ ok: true, status: "already-absent" });
    fake.tokenRecord = { status: 200, name: "agency-backup-key" };
    const foreign = await actuateMediaSiteKeyRevoke(params, env());
    expect(foreign.ok).toBe(false);
  });
});

describe("hub#222 media-trash-list", () => {
  it("lists trash/ only, one page at a time, with a cursor", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/live.jpg", "x");
    for (let index = 0; index < 1001; index += 1) {
      fake.put(`trash/2026-11-04/acme/${String(index).padStart(4, "0")}.jpg`, "x");
    }
    const first = await readMediaTrashList({ bucket: BUCKET }, env());
    if (!first.ok) throw new Error(first.detail);
    expect(first.entries).toHaveLength(1000);
    expect(first.entries.every((entry) => entry.key.startsWith("trash/"))).toBe(true);
    expect(first.cursor).toBe("1000");
    const second = await readMediaTrashList({ bucket: BUCKET, cursor: first.cursor as string }, env());
    if (!second.ok) throw new Error(second.detail);
    expect(second.entries).toHaveLength(1);
    expect(second.cursor).toBeNull();
    const listCall = fake.s3Calls().find((call) => call.method === "GET");
    expect(new URL(listCall?.url ?? "").searchParams.get("prefix")).toBe("trash/");
  });

  it("narrows to trash/<prefix>", async () => {
    const fake = new FakeCloud().install();
    fake.put("trash/2026-11-03/acme/a.jpg", "x");
    fake.put("trash/2026-11-04/acme/b.jpg", "x");
    const result = await readMediaTrashList({ bucket: BUCKET, prefix: "2026-11-04/" }, env());
    if (!result.ok) throw new Error(result.detail);
    expect(result.entries.map((entry) => entry.key)).toEqual(["trash/2026-11-04/acme/b.jpg"]);
    expect(result.entries[0]?.etag).toBe(fakeEtag("x"));
  });
});

describe("hub#588 /media/list", () => {
  interface ListAnswer {
    ok: boolean;
    action: string;
    entries: Array<{ key: string; size: number | null }>;
    nextCursor: string | null;
  }

  it("lists only the site's live keys under the prefix, with sizes, and writes nothing", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/2026/a.css", "abc");
    fake.put("acme/2026/b.woff2", "abcdef");
    fake.put("acme/trash/hidden.jpg", "x");
    fake.put("acmex/other-site.jpg", "x");
    fake.put("trash/2026-11-04/acme/old.jpg", "x");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("list", { bucket: BUCKET, prefix: "acme/" }, credential, env());
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const body = (await response.json()) as ListAnswer;
    expect(body).toEqual({
      ok: true,
      action: "list",
      entries: [
        { key: "acme/2026/a.css", size: 3 },
        { key: "acme/2026/b.woff2", size: 6 },
      ],
      nextCursor: null,
    });
    const listCall = fake.s3Calls().find((call) => call.method === "GET");
    const query = new URL(listCall?.url ?? "").searchParams;
    expect(query.get("prefix")).toBe("acme/");
    expect(query.get("max-keys")).toBe("1000");
    expect(query.get("start-after")).toBeNull();
    expect(fake.writes()).toEqual([]);
    // Read-only: no key lease is taken.
    expect(fake.s3Calls().every((call) => call.method === "GET")).toBe(true);
    await expectNoSecrets(body);
  });

  it("pages with nextCursor and passes maxKeys through", async () => {
    const fake = new FakeCloud().install();
    for (let index = 0; index < 5; index += 1) {
      fake.put(`acme/f${index}.css`, "x");
    }
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    const first = (await (await siteRequest("list", { bucket: BUCKET, prefix: "acme/", maxKeys: 2 }, credential, workerEnv)).json()) as ListAnswer;
    expect(first.entries.map((entry) => entry.key)).toEqual(["acme/f0.css", "acme/f1.css"]);
    expect(first.nextCursor).toBe("2");
    const keys = [...first.entries.map((entry) => entry.key)];
    let cursor = first.nextCursor;
    while (cursor !== null) {
      const response = await siteRequest("list", { bucket: BUCKET, prefix: "acme/", maxKeys: 2, cursor }, credential, workerEnv);
      expect(response.status).toBe(200);
      const page = (await response.json()) as ListAnswer;
      keys.push(...page.entries.map((entry) => entry.key));
      cursor = page.nextCursor;
    }
    expect(keys).toEqual(["acme/f0.css", "acme/f1.css", "acme/f2.css", "acme/f3.css", "acme/f4.css"]);
    const tokens = fake.s3Calls().map((call) => new URL(call.url).searchParams.get("continuation-token"));
    expect(tokens).toContain("2");
    expect(tokens).toContain("4");
  });

  it("passes startAfter through as start-after", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.css", "x");
    fake.put("acme/b.css", "x");
    fake.put("acme/c.css", "x");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("list", { bucket: BUCKET, prefix: "acme/", startAfter: "acme/a.css" }, credential, env());
    expect(response.status).toBe(200);
    const body = (await response.json()) as ListAnswer;
    expect(body.entries.map((entry) => entry.key)).toEqual(["acme/b.css", "acme/c.css"]);
    const listCall = fake.s3Calls().find((call) => call.method === "GET");
    expect(new URL(listCall?.url ?? "").searchParams.get("start-after")).toBe("acme/a.css");
  });

  it("a folder prefix lists only that folder", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/2025/a.css", "x");
    fake.put("acme/2026/b.css", "x");
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("list", { bucket: BUCKET, prefix: "acme/2026/" }, credential, env());
    const body = (await response.json()) as ListAnswer;
    expect(body.entries.map((entry) => entry.key)).toEqual(["acme/2026/b.css"]);
  });

  it("refuses a prefix outside the site, under trash/, a bad cursor, startAfter or maxKeys, and unknown fields with 400", async () => {
    const fake = new FakeCloud().install();
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    const bodies: unknown[] = [
      { bucket: BUCKET },
      { bucket: BUCKET, prefix: "" },
      { bucket: BUCKET, prefix: "acme" },
      { bucket: BUCKET, prefix: "other/" },
      { bucket: BUCKET, prefix: "acmex/" },
      { bucket: BUCKET, prefix: "trash/" },
      { bucket: BUCKET, prefix: "trash/2026-11-04/acme/" },
      { bucket: BUCKET, prefix: "acme/trash/" },
      { bucket: BUCKET, prefix: "acme/../other/" },
      { bucket: BUCKET, prefix: "acme//" },
      { bucket: BUCKET, prefix: `acme/${"a".repeat(900)}/` },
      { bucket: BUCKET, prefix: 7 },
      { bucket: BUCKET, prefix: "acme/", cursor: "has space" },
      { bucket: BUCKET, prefix: "acme/", cursor: "" },
      { bucket: BUCKET, prefix: "acme/", cursor: "x".repeat(1025) },
      { bucket: BUCKET, prefix: "acme/", startAfter: "other/a.css" },
      { bucket: BUCKET, prefix: "acme/", startAfter: "trash/2026-11-04/acme/a.css" },
      { bucket: BUCKET, prefix: "acme/", startAfter: "acme/a\nb" },
      { bucket: BUCKET, prefix: "acme/", startAfter: 3 },
      { bucket: BUCKET, prefix: "acme/", maxKeys: 0 },
      { bucket: BUCKET, prefix: "acme/", maxKeys: 1001 },
      { bucket: BUCKET, prefix: "acme/", maxKeys: 2.5 },
      { bucket: BUCKET, prefix: "acme/", maxKeys: "10" },
      { bucket: BUCKET, prefix: "acme/", delimiter: "/" },
      { bucket: BUCKET, prefix: "acme/", key: "acme/a.css" },
    ];
    for (const body of bodies) {
      const response = await siteRequest("list", body, credential, workerEnv);
      expect(response.status, JSON.stringify(body)).toBe(400);
    }
    expect(fake.s3Calls()).toEqual([]);
  });

  it("refuses a missing or wrong credential with 401 before touching R2", async () => {
    const fake = new FakeCloud().install();
    const workerEnv = env();
    const otherCredential = await mediaSiteCredential(SITE_SECRET, OTHER_BUCKET);
    const body = { bucket: BUCKET, prefix: "acme/" };
    expect((await siteRequest("list", body, null, workerEnv)).status).toBe(401);
    expect((await siteRequest("list", body, "0".repeat(64), workerEnv)).status).toBe(401);
    expect((await siteRequest("list", body, otherCredential, workerEnv)).status).toBe(401);
    expect(fake.calls).toEqual([]);
  });

  it("counts against the bucket's rate limit", async () => {
    const fake = new FakeCloud().install();
    const nonce = fakeNonceStore();
    const workerEnv = env({ NONCE_STORE: nonce.namespace as Env["NONCE_STORE"] });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const store = new FakeRateStore();
    store.counts.set(BUCKET, MEDIA_SITE_RATE_LIMIT_PER_MINUTE - 1);
    nonce.instances.set(`media-rate:${BUCKET}`, store);
    const allowed = await siteRequest("list", { bucket: BUCKET, prefix: "acme/" }, credential, workerEnv);
    expect(allowed.status).toBe(200);
    const limited = await siteRequest("list", { bucket: BUCKET, prefix: "acme/" }, credential, workerEnv);
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("12");
    expect(fake.s3Calls().filter((call) => call.method === "GET")).toHaveLength(1);
  });

  it("answers 502 without the signed URL when R2 refuses the listing", async () => {
    const fake = new FakeCloud().install();
    const original = fake.handle.bind(fake);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.startsWith(S3_ENDPOINT) && (init?.method ?? "GET") === "GET") {
        return new Response("<Error><Code>InternalError</Code></Error>", { status: 500 });
      }
      return original(input, init);
    });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const response = await siteRequest("list", { bucket: BUCKET, prefix: "acme/" }, credential, env());
    expect(response.status).toBe(502);
    const text = await response.text();
    expect(text).not.toContain(S3_ENDPOINT);
    expect(text).not.toContain("X-Amz");
    await expectNoSecrets(text);
  });
});

describe("hub#222 an unconfirmed CopyObject is never a backup", () => {
  // R2 sends the 200 of a CopyObject before the copy ends; only a complete CopyObjectResult proves it. Each answer
  // below must stop delete, replace and rename before their DELETE, and must fail rename and restore.
  function unreadableStream(): Response {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("<?xml version=\"1.0\"?><CopyObjectRes"));
        controller.error(new TypeError("network connection lost"));
      },
    });
    return new Response(body, { status: 200 });
  }
  const badAnswers: Array<[string, () => Response]> = [
    ["a body stream that fails", unreadableStream],
    ["an empty 200", () => new Response("", { status: 200 })],
    ["a cut-off 200", () => new Response("<?xml version=\"1.0\"?><CopyObjectResult><ETag>\"ab", { status: 200 })],
    ["a 200 without a CopyObjectResult", () => new Response("<Other/>", { status: 200 })],
  ];

  for (const [name, answer] of badAnswers) {
    it(`delete with ${name}: the original stays`, async () => {
      const fake = new FakeCloud().install();
      fake.put("acme/a.png", "v1", "image/png");
      fake.nextCopyAnswer = answer;
      const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
      const response = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, env());
      expect(response.status).toBe(502);
      expect(fake.objects.get("acme/a.png")?.body).toBe("v1");
      expect(fake.writes().filter((line) => line.startsWith("DELETE"))).toEqual([]);
    });

    it(`replace with ${name}: the original stays and no upload URL is handed out`, async () => {
      const fake = new FakeCloud().install();
      fake.put("acme/a.png", "v1", "image/png");
      fake.nextCopyAnswer = answer;
      const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
      const response = await siteRequest("replace", { bucket: BUCKET, key: "acme/a.png", contentType: "image/png", contentLength: 2 }, credential, env());
      expect(response.status).toBe(502);
      expect(await response.json()).not.toHaveProperty("upload");
      expect(fake.objects.get("acme/a.png")?.body).toBe("v1");
      expect(fake.writes().filter((line) => line.startsWith("DELETE"))).toEqual([]);
    });

    it(`rename with ${name} on the copy to the target: the source stays`, async () => {
      const fake = new FakeCloud().install();
      fake.put("acme/old.png", "v1", "image/png");
      fake.nextCopyAnswer = answer;
      const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
      const response = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.png", to: "acme/new.png" }, credential, env());
      expect(response.status).toBe(502);
      expect(fake.objects.get("acme/old.png")?.body).toBe("v1");
      expect(fake.writes().filter((line) => line.startsWith("DELETE"))).toEqual([]);
    });

    it(`rename with ${name} on the trash copy: the source stays`, async () => {
      const fake = new FakeCloud().install();
      fake.put("acme/old.png", "v1", "image/png");
      fake.beforeS3Answer = async (method, key) => {
        if (method === "PUT" && key.startsWith("trash/")) {
          fake.nextCopyAnswer = answer;
        }
      };
      const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
      const response = await siteRequest("rename", { bucket: BUCKET, from: "acme/old.png", to: "acme/new.png" }, credential, env());
      expect(response.status).toBe(502);
      expect(fake.objects.get("acme/old.png")?.body).toBe("v1");
      expect(fake.writes().filter((line) => line.startsWith("DELETE"))).toEqual([]);
    });

    it(`media-restore with ${name}: not reported as restored`, async () => {
      const fake = new FakeCloud().install();
      fake.put("trash/2026-11-04/acme/a.png", "bytes", "image/png");
      fake.nextCopyAnswer = answer;
      const result = await actuateMediaRestore({ bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.png", targetKey: "acme/a.png" }, env());
      expect(result.ok).toBe(false);
    });
  }

  it("a retry after an unconfirmed trash copy reuses that copy and then deletes", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.png", "v1", "image/png");
    fake.nextCopyAnswer = () => new Response("", { status: 200 });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const workerEnv = env();
    const first = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(first.status).toBe(502);
    const second = await siteRequest("delete", { bucket: BUCKET, key: "acme/a.png" }, credential, workerEnv);
    expect(second.status).toBe(200);
    expect(await second.json()).toMatchObject({ ok: true, status: "trashed", trashKey: "trash/2026-11-04/acme/a.png" });
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.png <- acme/a.png", "DELETE acme/a.png"]);
  });
});

describe("hub#222 media-restore", () => {
  it("copies the trash object back create-once, keeping its content type", async () => {
    const fake = new FakeCloud().install();
    fake.put("trash/2026-11-04/acme/a.png", "bytes", "image/png");
    const result = await actuateMediaRestore({ bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.png", targetKey: "acme/a.png" }, env());
    expect(result).toMatchObject({ ok: true, status: "restored" });
    expect(fake.writes()).toEqual(["PUT acme/a.png <- trash/2026-11-04/acme/a.png"]);
    expect(fake.objects.get("acme/a.png")?.contentType).toBe("image/png");
    expect(fake.objects.has("trash/2026-11-04/acme/a.png")).toBe(true);
  });

  it("a retry is already-restored; a target with other bytes is 409; a missing trash key is 404", async () => {
    const fake = new FakeCloud().install();
    fake.put("trash/2026-11-04/acme/a.png", "bytes");
    const params = { bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.png", targetKey: "acme/a.png" };
    await actuateMediaRestore(params, env());
    expect(await actuateMediaRestore(params, env())).toMatchObject({ ok: true, status: "already-restored" });
    fake.put("acme/a.png", "newer");
    expect(await actuateMediaRestore(params, env())).toMatchObject({ ok: false, code: 409 });
    expect(fake.objects.get("acme/a.png")?.body).toBe("newer");
    expect(await actuateMediaRestore({ ...params, trashKey: "trash/2026-11-04/acme/none.png" }, env())).toMatchObject({ ok: false, code: 404 });
  });

  it("never overwrites a live object that a presigned upload creates after the target HEAD (409)", async () => {
    const fake = new FakeCloud().install();
    fake.put("trash/2026-11-04/acme/a.png", "old", "image/png");
    fake.beforeS3Answer = async (method, key, headers) => {
      if (method === "PUT" && key === "acme/a.png" && headers.get("x-amz-copy-source") !== null) {
        expect(fake.presignedUpload("acme/a.png", "fresh-upload", "image/png")).toBe(200);
      }
    };
    const result = await actuateMediaRestore({ bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.png", targetKey: "acme/a.png" }, env());
    expect(result).toMatchObject({ ok: false, code: 409 });
    expect(fake.objects.get("acme/a.png")?.body).toBe("fresh-upload");
  });

  it("a target with the same bytes but other metadata is another revision (409), not already-restored", async () => {
    const fake = new FakeCloud().install();
    fake.put("trash/2026-11-04/acme/a.png", "bytes", "image/png");
    fake.put("acme/a.png", "bytes", "application/octet-stream");
    const result = await actuateMediaRestore({ bucket: BUCKET, trashKey: "trash/2026-11-04/acme/a.png", targetKey: "acme/a.png" }, env());
    expect(result).toMatchObject({ ok: false, code: 409 });
  });
});

describe("hub#222 media-bulk-credential", () => {
  it("asks Cloudflare for one bucket, one prefix, object-read-write, with the R2 token as parent", async () => {
    const fake = new FakeCloud().install();
    const result = await actuateMediaBulkCredential({ bucket: BUCKET, prefix: "acme/", ttlSeconds: 3600 }, env());
    expect(result).toEqual({
      ok: true,
      op: "media-bulk-credential",
      bucket: BUCKET,
      prefix: "acme/",
      endpoint: S3_ENDPOINT,
      region: "auto",
      accessKeyId: "tmp-akid",
      secretAccessKey: "tmp-secret",
      sessionToken: "tmp-session",
      expiresAt: new Date(NOW + 3600 * 1000).toISOString(),
    });
    const call = fake.calls.find((entry) => entry.url.endsWith("/r2/temp-access-credentials"));
    expect(JSON.parse(call?.body ?? "{}")).toEqual({
      bucket: BUCKET,
      parentAccessKeyId: R2_TOKEN_ID,
      permission: "object-read-write",
      ttlSeconds: 3600,
      prefixes: ["acme/"],
    });
    await expectNoSecrets(result);
  });

  it("fails closed on an incomplete answer", async () => {
    const fake = new FakeCloud().install();
    fake.tempCredentialReply = { status: 200, body: { success: true, result: { accessKeyId: "a" } } };
    expect((await actuateMediaBulkCredential({ bucket: BUCKET, prefix: "acme/", ttlSeconds: 3600 }, env())).ok).toBe(false);
  });
});

describe("agency-orchestrator#67 media-backup-read-credential", () => {
  const params = { bucket: BUCKET, prefixes: ["acme/", "trash/"], ttlSeconds: 3600 };

  it("the validator accepts the live prefix and/or trash/, and returns only the known keys", () => {
    expect(validateMediaBackupReadCredentialParams(params)).toEqual({ ok: true, params });
    expect(validateMediaBackupReadCredentialParams({ ...params, prefixes: ["acme/"] })).toEqual({
      ok: true,
      params: { ...params, prefixes: ["acme/"] },
    });
    expect(validateMediaBackupReadCredentialParams({ ...params, prefixes: ["trash/"] }).ok).toBe(true);
    expect(validateMediaBackupReadCredentialParams({ ...params, ttlSeconds: 60 }).ok).toBe(true);
  });

  it("the validator refuses any other prefix: a sub-folder, another site, the bucket root, a duplicate, none", () => {
    const refused = [
      [],
      ["acme/2024/"],
      ["acme"],
      [""],
      ["other/"],
      ["trash/2026-11-04/"],
      ["acme/trash/"],
      ["acme/", "acme/"],
      ["acme/", "trash/", "other/"],
      "acme/",
      [7],
    ];
    for (const prefixes of refused) {
      expect(validateMediaBackupReadCredentialParams({ ...params, prefixes }).ok).toBe(false);
    }
  });

  it("the validator refuses an excessive or malformed TTL", () => {
    expect(validateMediaBackupReadCredentialParams({ ...params, ttlSeconds: 3601 }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, ttlSeconds: 43200 }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, ttlSeconds: 59 }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, ttlSeconds: 600.5 }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, ttlSeconds: "600" }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ bucket: BUCKET, prefixes: ["acme/"] }).ok).toBe(false);
  });

  it("the validator refuses a caller-chosen permission, a single prefix field, or a bucket that is not a media bucket", () => {
    expect(validateMediaBackupReadCredentialParams({ ...params, permission: "object-read-write" }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, prefix: "acme/" }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, bucket: "some-other-bucket" }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, bucket: "doubleyoup-media-trash", prefixes: ["trash/"] }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, bucket: OTHER_BUCKET }).ok).toBe(false);
    expect(validateMediaBackupReadCredentialParams({ ...params, bucket: OTHER_BUCKET, prefixes: ["other/", "trash/"] }).ok).toBe(true);
    expect(validateMediaBackupReadCredentialParams(null).ok).toBe(false);
  });

  it("asks Cloudflare for object-read-only on one bucket and the allowlisted prefixes, and returns the binding facts", async () => {
    const fake = new FakeCloud().install();
    const result = await actuateMediaBackupReadCredential(params, env());
    expect(result).toEqual({
      ok: true,
      op: "media-backup-read-credential",
      accountId: ACCOUNT_ID,
      bucket: BUCKET,
      prefixes: ["acme/", "trash/"],
      permission: "object-read-only",
      endpoint: S3_ENDPOINT,
      region: "auto",
      ttlSeconds: 3600,
      accessKeyId: "tmp-akid",
      secretAccessKey: "tmp-secret",
      sessionToken: "tmp-session",
      expiresAt: new Date(NOW + 3600 * 1000).toISOString(),
    });
    const call = fake.calls.find((entry) => entry.url.endsWith("/r2/temp-access-credentials"));
    expect(call?.method).toBe("POST");
    expect(JSON.parse(call?.body ?? "{}")).toEqual({
      bucket: BUCKET,
      parentAccessKeyId: R2_TOKEN_ID,
      permission: "object-read-only",
      ttlSeconds: 3600,
      prefixes: ["acme/", "trash/"],
    });
    await expectNoSecrets(result);
  });

  it("the actuator refuses a prefix outside the allowlist even when the validator was skipped, and mints nothing", async () => {
    const fake = new FakeCloud().install();
    const result = await actuateMediaBackupReadCredential({ ...params, prefixes: ["acme/2024/"] }, env());
    expect(result).toMatchObject({ ok: false, op: "media-backup-read-credential", bucket: BUCKET });
    expect(fake.calls.some((entry) => entry.url.endsWith("/r2/temp-access-credentials"))).toBe(false);
  });

  it("fails closed on an incomplete answer, without the partial credential in the detail", async () => {
    const fake = new FakeCloud().install();
    fake.tempCredentialReply = { status: 200, body: { success: true, result: { accessKeyId: "partial-akid", secretAccessKey: "partial-secret" } } };
    const result = await actuateMediaBackupReadCredential(params, env());
    expect(result.ok).toBe(false);
    expect(JSON.stringify(result)).not.toContain("partial-secret");
    expect(JSON.stringify(result)).not.toContain("partial-akid");
    await expectNoSecrets(result);
  });

  it("a Cloudflare refusal is a redacted failure: the status and Cloudflare's message, no token", async () => {
    const fake = new FakeCloud().install();
    fake.tempCredentialReply = { status: 400, body: { success: false, errors: [{ code: 10000, message: "bad prefix" }] } };
    const refused = await actuateMediaBackupReadCredential(params, env());
    expect(refused).toMatchObject({ ok: false });
    if (!refused.ok) {
      expect(refused.detail).toContain("HTTP 400");
    }
    await expectNoSecrets(refused);

    fake.tempCredentialReply = { status: 403, body: { success: false, errors: [] } };
    const denied = await actuateMediaBackupReadCredential(params, env());
    expect(denied).toMatchObject({ ok: false });
    await expectNoSecrets(denied);
  });

  it("refuses without R2_PROVISION_API_TOKEN, and calls nothing", async () => {
    const fake = new FakeCloud().install();
    const result = await actuateMediaBackupReadCredential(params, env({ R2_PROVISION_API_TOKEN: undefined }));
    expect(result).toMatchObject({ ok: false, detail: expect.stringContaining("R2_PROVISION_API_TOKEN") });
    expect(fake.calls.length).toBe(0);
  });

  it("media-bulk-credential is unchanged: still object-read-write, one prefix, up to 12 hours", async () => {
    const fake = new FakeCloud().install();
    const result = await actuateMediaBulkCredential({ bucket: BUCKET, prefix: "acme/", ttlSeconds: 43200 }, env());
    expect(result).toMatchObject({ ok: true, op: "media-bulk-credential", prefix: "acme/" });
    const call = fake.calls.find((entry) => entry.url.endsWith("/r2/temp-access-credentials"));
    expect(JSON.parse(call?.body ?? "{}")).toMatchObject({ permission: "object-read-write", prefixes: ["acme/"], ttlSeconds: 43200 });
  });
});

// ── agency-orchestrator#90: media-backup-drive-token ──────────────────────────────────────────────────

const GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token";
const AGENCY_GCP_PROJECT = "agency-example-project";
const DRIVE_ACCESS_TOKEN = "ya29.drive-token-must-stay-in-the-answer-only";
const GOOGLE_ERROR_BODY_MARKER = "google-error-body-must-not-be-echoed";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** A REAL service-account key JSON with a fresh RSA key, so the RS256 JWT mint runs for real (only the fetch is mocked). */
async function makeServiceAccountKey(projectId: string): Promise<string> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer);
  const base64Lines = bytesToBase64(pkcs8).match(/.{1,64}/g) ?? [];
  const pem = `-----BEGIN PRIVATE KEY-----\n${base64Lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
  return JSON.stringify({
    type: "service_account",
    project_id: projectId,
    private_key: pem,
    client_email: `media-backup@${projectId}.iam.gserviceaccount.com`,
    token_uri: GOOGLE_TOKEN_URI,
  });
}

/** Decode the claims segment of a JWT assertion (base64url, no padding). */
function jwtClaimsOf(assertion: string): Record<string, unknown> {
  const claimsSegment = assertion.split(".")[1];
  const padded = claimsSegment
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(claimsSegment.length / 4) * 4, "=");
  return JSON.parse(atob(padded)) as Record<string, unknown>;
}

interface GoogleTokenCall {
  url: string;
  claims: Record<string, unknown>;
}

/** Mock Google's token endpoint. Every call is recorded with the claims of its JWT assertion. */
function mockGoogleTokenEndpoint(reply: () => Response): GoogleTokenCall[] {
  const calls: GoogleTokenCall[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const form = new URLSearchParams(String(init?.body ?? ""));
    const assertion = form.get("assertion") ?? "";
    calls.push({ url, claims: assertion === "" ? {} : jwtClaimsOf(assertion) });
    return reply();
  });
  return calls;
}

function googleTokenReply(): Response {
  return new Response(JSON.stringify({ access_token: DRIVE_ACCESS_TOKEN, expires_in: 3599, token_type: "Bearer" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

describe("agency-orchestrator#90 media-backup-drive-token", () => {
  let serviceAccountKey: string;
  beforeEach(async () => {
    serviceAccountKey = await makeServiceAccountKey(AGENCY_GCP_PROJECT);
  });

  it("the validator takes no params and refuses any field, also a scope, a subject or a Drive ID", () => {
    expect(validateMediaBackupDriveTokenParams({})).toEqual({ ok: true, params: {} });
    for (const field of ["scope", "sub", "serviceAccount", "sharedDriveId", "folderId", "anything"]) {
      expect(validateMediaBackupDriveTokenParams({ [field]: "x" })).toEqual({
        ok: false,
        reason: `media-backup-drive-token does not take "${field}"`,
      });
    }
    expect(validateMediaBackupDriveTokenParams(null).ok).toBe(false);
    expect(validateMediaBackupDriveTokenParams([]).ok).toBe(false);
    expect(validateMediaBackupDriveTokenParams("{}").ok).toBe(false);
  });

  it("mints with the fixed Drive scope and the agency's own service account, and answers the token facts", async () => {
    const calls = mockGoogleTokenEndpoint(googleTokenReply);
    const result = await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(result).toEqual({
      ok: true,
      op: "media-backup-drive-token",
      accessToken: DRIVE_ACCESS_TOKEN,
      tokenType: "Bearer",
      expiresAt: new Date(NOW + 3600 * 1000).toISOString(),
      serviceAccount: `media-backup@${AGENCY_GCP_PROJECT}.iam.gserviceaccount.com`,
      scope: "https://www.googleapis.com/auth/drive",
    });
    expect(calls.length).toBe(1);
    expect(calls[0].url).toBe(GOOGLE_TOKEN_URI);
    expect(calls[0].claims.scope).toBe("https://www.googleapis.com/auth/drive");
    expect(calls[0].claims.iss).toBe(`media-backup@${AGENCY_GCP_PROJECT}.iam.gserviceaccount.com`);
    expect(calls[0].claims.sub).toBeUndefined();
  });

  it("the scope stays fixed when a caller skips the validator and passes a scope", async () => {
    const calls = mockGoogleTokenEndpoint(googleTokenReply);
    const smuggled = { scope: "https://www.googleapis.com/auth/cloud-platform" } as unknown as Record<string, never>;
    const result = await actuateMediaBackupDriveToken(smuggled, env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(result).toMatchObject({ ok: true, scope: "https://www.googleapis.com/auth/drive" });
    expect(calls[0].claims.scope).toBe("https://www.googleapis.com/auth/drive");
  });

  it("an unset key is a clean ok:false that names the secret, and calls nothing", async () => {
    const calls = mockGoogleTokenEndpoint(googleTokenReply);
    const result = await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: undefined }));
    expect(result).toEqual({
      ok: false,
      op: "media-backup-drive-token",
      detail: "GCP_SERVICE_ACCOUNT_KEY is not configured on this Worker.",
    });
    expect(calls.length).toBe(0);
  });

  it("a malformed key is ok:false without the key's contents, and calls nothing", async () => {
    const calls = mockGoogleTokenEndpoint(googleTokenReply);
    const notJson = await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: "not-json-secret-material" }));
    expect(notJson).toMatchObject({ ok: false, op: "media-backup-drive-token" });
    expect(JSON.stringify(notJson)).not.toContain("not-json-secret-material");
    const noPrivateKey = await actuateMediaBackupDriveToken(
      {},
      env({ GCP_SERVICE_ACCOUNT_KEY: JSON.stringify({ client_email: "a@b.iam.gserviceaccount.com" }) }),
    );
    expect(noPrivateKey).toMatchObject({ ok: false, detail: expect.stringContaining("private_key") });
    expect(calls.length).toBe(0);
  });

  it("a Google refusal is a redacted failure: no Google response body, no token, no private key", async () => {
    mockGoogleTokenEndpoint(
      () =>
        new Response(JSON.stringify({ error: "invalid_grant", error_description: GOOGLE_ERROR_BODY_MARKER, access_token: DRIVE_ACCESS_TOKEN }), {
          status: 400,
          headers: { "content-type": "application/json" },
        }),
    );
    const result = await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(result).toMatchObject({ ok: false, op: "media-backup-drive-token" });
    const text = JSON.stringify(result);
    expect(text).not.toContain(GOOGLE_ERROR_BODY_MARKER);
    expect(text).not.toContain("invalid_grant");
    expect(text).not.toContain(DRIVE_ACCESS_TOKEN);
    expect(text).not.toContain("PRIVATE KEY");
  });

  it("a network failure is a redacted failure too", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error(`socket closed ${GOOGLE_ERROR_BODY_MARKER}`));
    const result = await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(result).toMatchObject({ ok: false, op: "media-backup-drive-token" });
    expect(JSON.stringify(result)).not.toContain(GOOGLE_ERROR_BODY_MARKER);
  });

  it("logs nothing: neither the token on success nor Google's body on failure", async () => {
    const consoleSpies = [
      vi.spyOn(console, "log"),
      vi.spyOn(console, "info"),
      vi.spyOn(console, "warn"),
      vi.spyOn(console, "error"),
      vi.spyOn(console, "debug"),
    ];
    mockGoogleTokenEndpoint(googleTokenReply);
    await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    vi.mocked(globalThis.fetch).mockImplementation(async () => new Response(GOOGLE_ERROR_BODY_MARKER, { status: 500 }));
    await actuateMediaBackupDriveToken({}, env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    for (const spy of consoleSpies) {
      expect(spy).not.toHaveBeenCalled();
    }
  });

  it("through POST /actuate: a signed job mints once, and its replay is refused and mints nothing", async () => {
    const signingKeys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const spki = new Uint8Array((await crypto.subtle.exportKey("spki", signingKeys.publicKey)) as ArrayBuffer);
    const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
    // The single-use nonce store, as the real NonceStore Durable Object answers. The Worker keeps no answer for a
    // replay: a replay is refused before the op runs.
    const spentNonces = new Set<string>();
    const nonceStore = {
      idFromName: (name: string) => name,
      get: () => ({
        consume: async (nonce: string) => {
          if (spentNonces.has(nonce)) {
            return "replay" as const;
          }
          spentNonces.add(nonce);
          return "fresh" as const;
        },
      }),
    };
    const job = {
      op: "media-backup-drive-token",
      params: "{}",
      accountId: ACCOUNT_ID,
      timestamp: new Date(NOW).toISOString(),
      nonce: "90a90a90a90a90a90a90a90a90a90a90",
    } as const;
    const canonical = canonicalizeDispatchJob(job);
    const signature = bytesToBase64(
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signingKeys.privateKey, new TextEncoder().encode(canonical))),
    );
    const workerEnv = env({
      DY_SIGNING_PUBLIC_KEY: publicKeyPem,
      GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey,
      NONCE_STORE: nonceStore as unknown as Env["NONCE_STORE"],
    });
    const calls = mockGoogleTokenEndpoint(googleTokenReply);
    const send = () =>
      worker.fetch(
        new Request("https://worker.example/actuate", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ job, signature }),
        }),
        workerEnv,
      );

    const first = await send();
    expect(first.status).toBe(200);
    expect(await first.json()).toMatchObject({ ok: true, op: "media-backup-drive-token", accessToken: DRIVE_ACCESS_TOKEN });

    const replay = await send();
    expect(replay.status).toBe(401);
    const replayText = await replay.text();
    expect(replayText).toContain("replay");
    expect(replayText).not.toContain(DRIVE_ACCESS_TOKEN);
    expect(calls.length).toBe(1);
  });

  it("the gcp-* key pin is unchanged: the key's own project passes, another project is refused", async () => {
    const pinned = readPinnedServiceAccountKey(env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }), AGENCY_GCP_PROJECT);
    expect(pinned).toMatchObject({
      ok: true,
      clientEmail: `media-backup@${AGENCY_GCP_PROJECT}.iam.gserviceaccount.com`,
      tokenUri: GOOGLE_TOKEN_URI,
    });
    expect(Object.keys(pinned).sort()).toEqual(["clientEmail", "ok", "privateKeyPem", "tokenUri"]);
    const otherProject = readPinnedServiceAccountKey(env({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }), "another-project");
    expect(otherProject).toEqual({
      ok: false,
      detail:
        `project "another-project" does not match the service-account key's own project ("${AGENCY_GCP_PROJECT}")` +
        " — a resource is only created in the agency's own project.",
    });
    expect(readPinnedServiceAccountKey(env({ GCP_SERVICE_ACCOUNT_KEY: undefined }), AGENCY_GCP_PROJECT)).toEqual({
      ok: false,
      detail: "GCP_SERVICE_ACCOUNT_KEY is not configured on this Worker.",
    });
  });
});

// ── agency-orchestrator#133: media-backup-full-archive-read ───────────────────────────────────────────

const TIER2_BUCKET = "agency-tier2-backups";
const TIER2_OTHER_BUCKET = "agency-tier1-restic";
const TIER2_ACCESS_KEY_ID = "AKIAEXAMPLETIER2KEY";
const TIER2_SECRET = "tier2-secret-access-key-must-never-be-echoed";
const TIER2_PROVIDER_BODY_MARKER = "provider-body-must-not-be-echoed";

interface Tier2Object {
  key: string;
  lastModified: string;
  size: number;
  etag: string;
}

interface Tier2Call {
  method: string;
  url: URL;
  authorization: string | null;
}

/**
 * A fake Tier-2 S3 store behind the fetch mock. It answers ListObjectsV2 (with `pageSize` keys per page and a
 * continuation token) and HEAD of one object. `refuse` answers 403 AccessDenied for the list or the HEAD.
 */
function mockTier2Store(
  objects: Tier2Object[],
  options: { pageSize?: number; refuse?: "list" | "head"; bucketHostStyle?: "path" | "virtual" } = {},
): Tier2Call[] {
  const calls: Tier2Call[] = [];
  const pageSize = options.pageSize ?? 1000;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl);
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);
    calls.push({ method, url, authorization: headers.get("authorization") });
    const denied = `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>${TIER2_PROVIDER_BODY_MARKER} ${TIER2_SECRET}</Message></Error>`;
    if (url.searchParams.get("list-type") === "2") {
      if (options.refuse === "list") {
        return new Response(denied, { status: 403 });
      }
      const prefix = url.searchParams.get("prefix") ?? "";
      const matching = objects.filter((object) => object.key.startsWith(prefix)).sort((a, b) => (a.key < b.key ? -1 : 1));
      const start = Number(url.searchParams.get("continuation-token") ?? "0");
      const page = matching.slice(start, start + pageSize);
      const truncated = start + pageSize < matching.length;
      let xml = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>${TIER2_BUCKET}</Name><Prefix>${prefix}</Prefix>`;
      xml += `<IsTruncated>${truncated ? "true" : "false"}</IsTruncated>`;
      if (truncated) {
        xml += `<NextContinuationToken>${start + pageSize}</NextContinuationToken>`;
      }
      for (const object of page) {
        xml += `<Contents><Key>${object.key}</Key><LastModified>${object.lastModified}</LastModified>`;
        xml += `<ETag>&quot;${object.etag}&quot;</ETag><Size>${object.size}</Size><StorageClass>STANDARD</StorageClass></Contents>`;
      }
      xml += "</ListBucketResult>";
      return new Response(xml, { status: 200, headers: { "content-type": "application/xml" } });
    }
    if (method === "HEAD") {
      if (options.refuse === "head") {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 200, headers: { etag: '"head-etag"' } });
    }
    return new Response("unexpected request", { status: 500 });
  });
  return calls;
}

function tier2Env(overrides: Partial<Env> = {}): Env {
  return env({
    S3_ACCESS_KEY_ID: TIER2_ACCESS_KEY_ID,
    S3_SECRET_ACCESS_KEY: TIER2_SECRET,
    S3_BUCKET: TIER2_BUCKET,
    S3_BACKUP_BUCKET: TIER2_OTHER_BUCKET,
    S3_ENDPOINT: S3_ENDPOINT,
    ...overrides,
  } as Partial<Env>);
}

function archive(key: string, lastModified: string, size = 1234): Tier2Object {
  return { key, lastModified, size, etag: fakeEtag(key) };
}

describe("agency-orchestrator#133 media-backup-full-archive-read", () => {
  it("the validator takes exactly { slug, ttlSeconds }", () => {
    expect(validateMediaBackupFullArchiveReadParams({ slug: "acme", ttlSeconds: 900 })).toEqual({
      ok: true,
      params: { slug: "acme", ttlSeconds: 900 },
    });
    for (const field of ["bucket", "prefix", "key", "endpoint", "method"]) {
      expect(validateMediaBackupFullArchiveReadParams({ slug: "acme", ttlSeconds: 900, [field]: "x" })).toEqual({
        ok: false,
        reason: `media-backup-full-archive-read does not take "${field}"`,
      });
    }
    expect(validateMediaBackupFullArchiveReadParams(null).ok).toBe(false);
    expect(validateMediaBackupFullArchiveReadParams([]).ok).toBe(false);
    expect(validateMediaBackupFullArchiveReadParams({ ttlSeconds: 900 }).ok).toBe(false);
  });

  it("the validator refuses a slug with / or .., or outside the platform slug rule", () => {
    for (const slug of ["acme/other", "../acme", "acme/..", "..", "acme.", "Acme", "-acme", "acme-", "", "a".repeat(47), 7]) {
      expect(validateMediaBackupFullArchiveReadParams({ slug, ttlSeconds: 900 }).ok).toBe(false);
    }
    expect(validateMediaBackupFullArchiveReadParams({ slug: "a", ttlSeconds: 900 }).ok).toBe(true);
    expect(validateMediaBackupFullArchiveReadParams({ slug: "a".repeat(46), ttlSeconds: 900 }).ok).toBe(true);
  });

  it("the validator holds ttlSeconds to a whole number from 60 to 3600", () => {
    expect(validateMediaBackupFullArchiveReadParams({ slug: "acme", ttlSeconds: 60 }).ok).toBe(true);
    expect(validateMediaBackupFullArchiveReadParams({ slug: "acme", ttlSeconds: 3600 }).ok).toBe(true);
    for (const ttlSeconds of [59, 3601, 0, -60, 600.5, "600", null, undefined]) {
      expect(validateMediaBackupFullArchiveReadParams({ slug: "acme", ttlSeconds })).toEqual({
        ok: false,
        reason: "ttlSeconds must be a whole number from 60 to 3600",
      });
    }
  });

  it("R2 (S3_ENDPOINT set): lists S3_BUCKET path-style and presigns a GET of the newest full archive", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const calls = mockTier2Store([
      archive("acme/2026-11-01-full.tar.gz", "2026-11-01T03:10:00.000Z"),
      archive("acme/2026-11-03-full.tar.gz", "2026-11-03T03:10:00.000Z", 98765),
      archive("acme/2026-11-02-full.tar.gz", "2026-11-02T03:10:00.000Z"),
    ]);
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 900 }, tier2Env());
    expect(result).toMatchObject({
      ok: true,
      op: "media-backup-full-archive-read",
      found: true,
      key: "acme/2026-11-03-full.tar.gz",
      size: 98765,
      etag: fakeEtag("acme/2026-11-03-full.tar.gz"),
      lastModified: "2026-11-03T03:10:00.000Z",
      expiresAt: new Date(NOW + 900 * 1000).toISOString(),
      ttlSeconds: 900,
    });
    if (!result.ok || !result.found) {
      throw new Error("expected a found archive");
    }
    const presigned = new URL(result.url);
    expect(`${presigned.origin}${presigned.pathname}`).toBe(`${S3_ENDPOINT}/${TIER2_BUCKET}/acme/2026-11-03-full.tar.gz`);
    expect(presigned.searchParams.get("X-Amz-Expires")).toBe("900");
    expect(presigned.searchParams.get("X-Amz-Credential")?.startsWith(`${TIER2_ACCESS_KEY_ID}/`)).toBe(true);
    expect(result.url).not.toContain(TIER2_SECRET);

    const list = calls[0];
    expect(list.method).toBe("GET");
    expect(`${list.url.origin}${list.url.pathname}`).toBe(`${S3_ENDPOINT}/${TIER2_BUCKET}`);
    expect(list.url.searchParams.get("prefix")).toBe("acme/");
    expect(calls[1].method).toBe("HEAD");
    expect(calls[1].url.pathname).toBe(`/${TIER2_BUCKET}/acme/2026-11-03-full.tar.gz`);
    // Only S3_BUCKET is ever touched; S3_BACKUP_BUCKET (Tier-1) is never read, and nothing is written or deleted.
    for (const call of calls) {
      expect(call.url.toString()).not.toContain(TIER2_OTHER_BUCKET);
      expect(["GET", "HEAD"]).toContain(call.method);
    }
  });

  it("AWS S3 (no S3_ENDPOINT): uses the virtual-hosted bucket URL in S3_REGION", async () => {
    const calls = mockTier2Store([archive("acme/2026-11-03-full.tar.gz", "2026-11-03T03:10:00.000Z")]);
    const result = await actuateMediaBackupFullArchiveRead(
      { slug: "acme", ttlSeconds: 600 },
      tier2Env({ S3_ENDPOINT: undefined, S3_REGION: "eu-west-2" }),
    );
    if (!result.ok || !result.found) {
      throw new Error("expected a found archive");
    }
    const awsHost = `${TIER2_BUCKET}.s3.eu-west-2.amazonaws.com`;
    const presigned = new URL(result.url);
    expect(presigned.host).toBe(awsHost);
    expect(presigned.pathname).toBe("/acme/2026-11-03-full.tar.gz");
    expect(presigned.searchParams.get("X-Amz-Credential")).toContain("/eu-west-2/s3/aws4_request");
    expect(calls[0].url.host).toBe(awsHost);
    expect(calls[0].url.pathname).toBe("/");
    expect(calls[0].authorization).toContain("/eu-west-2/s3/aws4_request");
    expect(calls[1].url.host).toBe(awsHost);
  });

  it("keeps only the full archives of this slug: the timestamp form counts, -db.sql.gz and other slugs do not", async () => {
    mockTier2Store([
      archive("acme/2026-11-03-full.tar.gz", "2026-11-03T03:10:00.000Z"),
      archive("acme/2026-11-03T151500Z-full.tar.gz", "2026-11-03T15:15:30.000Z"),
      archive("acme/2026-11-04-db.sql.gz", "2026-11-04T03:10:00.000Z"),
      archive("acme/2026-11-04-full.tar.gz.part", "2026-11-04T03:11:00.000Z"),
      archive("acme/nested/2026-11-04-full.tar.gz", "2026-11-04T03:12:00.000Z"),
      archive("acme-staging/2026-11-05-full.tar.gz", "2026-11-05T03:10:00.000Z"),
      archive("acmex/2026-11-05-full.tar.gz", "2026-11-05T03:10:00.000Z"),
    ]);
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toMatchObject({ ok: true, found: true, key: "acme/2026-11-03T151500Z-full.tar.gz" });
  });

  it("picks the newest by LastModified, not by key name", async () => {
    mockTier2Store([
      archive("acme/2026-11-05-full.tar.gz", "2026-11-05T03:10:00.000Z"),
      archive("acme/2026-11-04-full.tar.gz", "2026-11-06T09:00:00.000Z"),
    ]);
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toMatchObject({ ok: true, found: true, key: "acme/2026-11-04-full.tar.gz" });
  });

  it("follows continuation tokens across pages", async () => {
    const objects: Tier2Object[] = [];
    for (let day = 1; day <= 9; day += 1) {
      const date = `2026-10-0${day}`;
      objects.push(archive(`acme/${date}-db.sql.gz`, `${date}T03:00:00.000Z`));
      objects.push(archive(`acme/${date}-full.tar.gz`, `${date}T03:10:00.000Z`));
    }
    const calls = mockTier2Store(objects, { pageSize: 4 });
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toMatchObject({ ok: true, found: true, key: "acme/2026-10-09-full.tar.gz" });
    const listCalls = calls.filter((call) => call.url.searchParams.get("list-type") === "2");
    expect(listCalls.length).toBe(5);
    expect(listCalls[0].url.searchParams.has("continuation-token")).toBe(false);
    expect(listCalls[1].url.searchParams.get("continuation-token")).toBe("4");
  });

  it("answers found:false when no key matches, and presigns nothing", async () => {
    const calls = mockTier2Store([archive("acme/2026-11-04-db.sql.gz", "2026-11-04T03:10:00.000Z")]);
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toEqual({ ok: true, op: "media-backup-full-archive-read", found: false });
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("a 403 on the list is tier2-unreadable with one log line, and never echoes the secret or the provider body", async () => {
    mockTier2Store([], { refuse: "list" });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toMatchObject({ ok: false, op: "media-backup-full-archive-read", reason: "tier2-unreadable" });
    if (result.ok) {
      throw new Error("expected a refusal");
    }
    expect(result.detail).toContain("HTTP 403 (AccessDenied)");
    const text = JSON.stringify(result);
    expect(text).not.toContain(TIER2_SECRET);
    expect(text).not.toContain(TIER2_PROVIDER_BODY_MARKER);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0][0])).toContain("tier2-unreadable");
    expect(String(warn.mock.calls[0][0])).not.toContain(TIER2_SECRET);
  });

  it("a key that can list but not read the archive (403 on HEAD) is tier2-unreadable, with no URL", async () => {
    mockTier2Store([archive("acme/2026-11-03-full.tar.gz", "2026-11-03T03:10:00.000Z")], { refuse: "head" });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toMatchObject({ ok: false, reason: "tier2-unreadable" });
    expect(JSON.stringify(result)).not.toContain("X-Amz-Signature");
  });

  it("missing S3_* is tier2-not-configured, without a store call; S3_BACKUP_BUCKET alone does not count", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    for (const missing of ["S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "S3_BUCKET"] as const) {
      const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env({ [missing]: undefined }));
      expect(result).toMatchObject({ ok: false, op: "media-backup-full-archive-read", reason: "tier2-not-configured" });
    }
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledTimes(3);
  });

  it("refuses rather than guess when the prefix has more pages than the bound", async () => {
    const objects: Tier2Object[] = [];
    for (let index = 0; index < 25; index += 1) {
      objects.push(archive(`acme/x-${String(index).padStart(3, "0")}`, "2026-11-01T00:00:00.000Z"));
    }
    mockTier2Store(objects, { pageSize: 1 });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await actuateMediaBackupFullArchiveRead({ slug: "acme", ttlSeconds: 600 }, tier2Env());
    expect(result).toMatchObject({ ok: false, reason: "tier2-unreadable" });
  });

  it("is a registered dispatch op whose registry validator refuses a bucket field", () => {
    expect(DISPATCH_OPS).toContain("media-backup-full-archive-read");
    expect(DISPATCH_OP_REGISTRY["media-backup-full-archive-read"].validateParams({ slug: "acme", ttlSeconds: 600, bucket: "x" }).ok).toBe(
      false,
    );
  });
});

// ── agency-orchestrator#242: media-restore-write-credential and the restore token ─────────────────────

describe("agency-orchestrator#242 media-restore-write-credential params", () => {
  it("takes exactly { bucket, mode, ttlSeconds }, mode add or replace, ttl 60..3600", () => {
    const params = { bucket: BUCKET, mode: "add", ttlSeconds: 600 };
    expect(validateMediaRestoreWriteCredentialParams(params)).toEqual({ ok: true, params });
    expect(validateMediaRestoreWriteCredentialParams({ ...params, mode: "replace" }).ok).toBe(true);
    expect(validateMediaRestoreWriteCredentialParams({ ...params, ttlSeconds: 60 }).ok).toBe(true);
    expect(validateMediaRestoreWriteCredentialParams({ ...params, ttlSeconds: 3600 }).ok).toBe(true);
  });

  it("refuses an extra field, a bad mode, a bad bucket and a ttl out of bounds", () => {
    const params = { bucket: BUCKET, mode: "add", ttlSeconds: 600 };
    const refused: unknown[] = [
      { ...params, prefix: "acme/" },
      { ...params, permission: "object-read-write" },
      { ...params, mode: "delete" },
      { ...params, mode: "ADD" },
      { bucket: BUCKET, ttlSeconds: 600 },
      { ...params, ttlSeconds: 59 },
      { ...params, ttlSeconds: 3601 },
      { ...params, ttlSeconds: 600.5 },
      { ...params, ttlSeconds: "600" },
      { mode: "add", ttlSeconds: 600 },
      { ...params, bucket: "some-other-bucket" },
      { ...params, bucket: "doubleyoup-media-trash" },
      null,
      [],
    ];
    for (const raw of refused) {
      expect(validateMediaRestoreWriteCredentialParams(raw).ok, JSON.stringify(raw)).toBe(false);
    }
    const extra = validateMediaRestoreWriteCredentialParams({ ...params, prefix: "acme/" });
    expect(extra).toEqual({ ok: false, reason: 'media-restore-write-credential does not take "prefix"' });
  });
});

describe("agency-orchestrator#242 media-restore-write-credential op", () => {
  it("issues a token for the bucket and the mode, expiring after ttlSeconds, and logs nothing", async () => {
    const fake = new FakeCloud().install();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const result = await actuateMediaRestoreWriteCredential({ bucket: BUCKET, mode: "replace", ttlSeconds: 900 }, env());
    expect(result).toMatchObject({ ok: true, op: "media-restore-write-credential", bucket: BUCKET, mode: "replace" });
    if (!result.ok) {
      throw new Error("expected a token");
    }
    expect(result.expiresAt).toBe(new Date(NOW + 900_000).toISOString());
    expect(result.token).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    expect(Object.keys(result).sort()).toEqual(["bucket", "expiresAt", "mode", "ok", "op", "token"]);
    await expectNoSecrets(result);
    // No R2 write and no temporary R2 credential: the token is the only thing it hands out.
    expect(fake.writes()).toEqual([]);
    expect(fake.calls.some((call) => call.url.includes("temp-access-credentials"))).toBe(false);
    expect(warn).not.toHaveBeenCalled();
    expect(log).not.toHaveBeenCalled();
  });

  it("refuses a bucket that is not in the Worker's R2 account, with a reason and one log line", async () => {
    const fake = new FakeCloud().install();
    fake.accountBuckets.delete(OTHER_BUCKET);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const result = await actuateMediaRestoreWriteCredential({ bucket: OTHER_BUCKET, mode: "add", ttlSeconds: 600 }, env());
    expect(result).toMatchObject({ ok: false, op: "media-restore-write-credential", bucket: OTHER_BUCKET, reason: "bucket-not-in-account" });
    expect(JSON.stringify(result)).not.toContain('"token"');
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toContain("bucket-not-in-account");
    await expectNoSecrets(result);
  });

  it("refuses when the Worker's R2 identity cannot be reached (mediaStoreIdentity), with one log line", async () => {
    new FakeCloud().install();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const noToken = await actuateMediaRestoreWriteCredential({ bucket: BUCKET, mode: "add", ttlSeconds: 600 }, env({ R2_PROVISION_API_TOKEN: undefined }));
    expect(noToken).toMatchObject({ ok: false, reason: "store-unreachable" });
    // A pinned account the token does not belong to: Cloudflare refuses to verify the token there.
    const wrongAccount = await actuateMediaRestoreWriteCredential(
      { bucket: BUCKET, mode: "add", ttlSeconds: 600 },
      env({ R2_EXPECTED_ACCOUNT_ID: "0".repeat(32) }),
    );
    expect(wrongAccount).toMatchObject({ ok: false, reason: "store-unreachable" });
    expect(warn).toHaveBeenCalledTimes(2);
  });

  it("refuses when MEDIA_SITE_SECRET is not configured", async () => {
    new FakeCloud().install();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const result = await actuateMediaRestoreWriteCredential({ bucket: BUCKET, mode: "add", ttlSeconds: 600 }, env({ MEDIA_SITE_SECRET: "short" }));
    expect(result).toMatchObject({ ok: false, reason: "media-api-not-configured" });
  });
});

async function restoreToken(mode: "add" | "replace", bucket = BUCKET, ttlSeconds = 600): Promise<string> {
  const result = await actuateMediaRestoreWriteCredential({ bucket, mode, ttlSeconds }, env());
  if (!result.ok) {
    throw new Error(`no restore token: ${result.detail}`);
  }
  return result.token;
}

function uploadBody(key: string): Record<string, unknown> {
  return { bucket: BUCKET, key, contentType: "image/jpeg", contentLength: 3 };
}

function base64UrlOf(text: string): string {
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("agency-orchestrator#242 the restore token on /media/*", () => {
  it("an add token can sign-put, but cannot replace, delete, rename or list", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.jpg", "old");
    const token = await restoreToken("add");
    const workerEnv = env();

    const signPut = await siteRequest("sign-put", uploadBody("acme/new.jpg"), token, workerEnv);
    expect(signPut.status).toBe(200);
    const signed = (await signPut.json()) as { upload: { headers: Record<string, string> } };
    expect(signed.upload.headers["if-none-match"]).toBe("*");

    const refusedRequests: Array<[string, unknown]> = [
      ["replace", uploadBody("acme/a.jpg")],
      ["delete", { bucket: BUCKET, key: "acme/a.jpg" }],
      ["rename", { bucket: BUCKET, from: "acme/a.jpg", to: "acme/b.jpg" }],
      ["list", { bucket: BUCKET, prefix: "acme/" }],
    ];
    for (const [action, body] of refusedRequests) {
      const response = await siteRequest(action, body, token, workerEnv);
      expect(response.status, action).toBe(403);
    }
    expect(fake.writes()).toEqual([]);
    expect(fake.objects.get("acme/a.jpg")?.body).toBe("old");
  });

  it("a replace token can replace (the old bytes go to trash first) and can sign-put", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.jpg", "old");
    const token = await restoreToken("replace");
    const workerEnv = env();

    const replaced = await siteRequest("replace", uploadBody("acme/a.jpg"), token, workerEnv);
    expect(replaced.status).toBe(200);
    const body = (await replaced.json()) as { previous: string; trashKey: string; upload: { headers: Record<string, string> } };
    expect(body.previous).toBe("trashed");
    expect(body.trashKey).toBe("trash/2026-11-04/acme/a.jpg");
    expect(body.upload.headers["if-none-match"]).toBe("*");
    expect(fake.writes()).toEqual(["PUT trash/2026-11-04/acme/a.jpg <- acme/a.jpg", "DELETE acme/a.jpg"]);
    expect(fake.objects.get("trash/2026-11-04/acme/a.jpg")?.body).toBe("old");

    const signPut = await siteRequest("sign-put", uploadBody("acme/new.jpg"), token, workerEnv);
    expect(signPut.status).toBe(200);
  });

  it("a replace token cannot delete, rename or list", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.jpg", "old");
    const token = await restoreToken("replace");
    const workerEnv = env();
    const refusedRequests: Array<[string, unknown]> = [
      ["delete", { bucket: BUCKET, key: "acme/a.jpg" }],
      ["rename", { bucket: BUCKET, from: "acme/a.jpg", to: "acme/b.jpg" }],
      ["list", { bucket: BUCKET, prefix: "acme/" }],
    ];
    for (const [action, body] of refusedRequests) {
      const response = await siteRequest(action, body, token, workerEnv);
      expect(response.status, action).toBe(403);
    }
    expect(fake.s3Calls()).toEqual([]);
  });

  it("a token for bucket A is refused on bucket B", async () => {
    const fake = new FakeCloud().install();
    const otherToken = await restoreToken("replace", OTHER_BUCKET);
    const response = await siteRequest("sign-put", uploadBody("acme/new.jpg"), otherToken, env());
    expect(response.status).toBe(401);
    expect(fake.s3Calls()).toEqual([]);
  });

  it("an expired token is refused", async () => {
    const fake = new FakeCloud().install();
    const token = await restoreToken("add", BUCKET, 60);
    const workerEnv = env();
    vi.setSystemTime(NOW + 59_000);
    expect((await siteRequest("sign-put", uploadBody("acme/new.jpg"), token, workerEnv)).status).toBe(200);
    vi.setSystemTime(NOW + 60_000);
    const expired = await siteRequest("sign-put", uploadBody("acme/new.jpg"), token, workerEnv);
    expect(expired.status).toBe(401);
    expect(((await expired.json()) as { error: string }).error).toMatch(/expired/);
    expect(fake.writes()).toEqual([]);
  });

  it("a tampered or forged token is refused", async () => {
    new FakeCloud().install();
    const workerEnv = env();
    const addToken = await restoreToken("add");
    const [payload, mac] = addToken.split(".") as [string, string];

    // The same MAC on a payload that asks for replace mode, another bucket or a later expiry.
    const exp = Math.floor(NOW / 1000) + 600;
    const asReplace = `${base64UrlOf(JSON.stringify({ bucket: BUCKET, mode: "replace", exp }))}.${mac}`;
    const later = `${base64UrlOf(JSON.stringify({ bucket: BUCKET, mode: "add", exp: exp + 86400 }))}.${mac}`;
    // A flipped MAC character.
    const lastCharacter = mac.slice(-1);
    let flipped = "A";
    if (lastCharacter === "A") {
      flipped = "B";
    }
    const badMac = `${payload}.${mac.slice(0, -1)}${flipped}`;
    // A token minted under another secret.
    const otherSecret = await mintMediaRestoreToken("another-secret-that-is-long-enough-0123456789", { bucket: BUCKET, mode: "replace", exp });
    // The site-credential key (HMAC with MEDIA_SITE_SECRET itself) must not stand in for the restore-token key.
    const siteKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(SITE_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const replacePayload = base64UrlOf(JSON.stringify({ bucket: BUCKET, mode: "replace", exp }));
    const siteMac = new Uint8Array(await crypto.subtle.sign("HMAC", siteKey, new TextEncoder().encode(replacePayload)));
    let siteMacBinary = "";
    for (const byte of siteMac) {
      siteMacBinary += String.fromCharCode(byte);
    }
    const siteKeyForgery = `${replacePayload}.${base64UrlOf(siteMacBinary)}`;

    for (const forged of [asReplace, later, badMac, otherSecret, siteKeyForgery, `${payload}.`, `.${mac}`, `${addToken}.x`, "a.b"]) {
      const response = await siteRequest("replace", uploadBody("acme/a.jpg"), forged, workerEnv);
      expect(response.status, forged).toBe(401);
    }
    const tamperedPut = await siteRequest("sign-put", uploadBody("acme/new.jpg"), later, workerEnv);
    expect(tamperedPut.status).toBe(401);
  });

  it("a restore token never passes as a site credential, and a site credential is not a restore token", async () => {
    new FakeCloud().install();
    const token = await restoreToken("replace");
    const siteCredential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    expect(await verifyMediaSiteCredential(SITE_SECRET, BUCKET, token)).toBe(false);
    expect(token).not.toContain(siteCredential);
  });

  it("a site credential is still accepted exactly as before, on every route, counted on the site counter", async () => {
    const fake = new FakeCloud().install();
    fake.put("acme/a.jpg", "old");
    fake.put("acme/b.jpg", "bee");
    const nonce = fakeNonceStore();
    const workerEnv = env({ NONCE_STORE: nonce.namespace as Env["NONCE_STORE"] });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    expect((await siteRequest("sign-put", uploadBody("acme/new.jpg"), credential, workerEnv)).status).toBe(200);
    expect((await siteRequest("replace", uploadBody("acme/a.jpg"), credential, workerEnv)).status).toBe(200);
    expect((await siteRequest("delete", { bucket: BUCKET, key: "acme/b.jpg" }, credential, workerEnv)).status).toBe(200);
    expect((await siteRequest("list", { bucket: BUCKET, prefix: "acme/" }, credential, workerEnv)).status).toBe(200);
    expect(nonce.instances.get(`media-rate:${BUCKET}`)?.counts.get(BUCKET)).toBe(4);
    expect(nonce.instances.has(`media-restore-rate:${BUCKET}`)).toBe(false);
  });

  it("the restore counter is separate from the site counter", async () => {
    new FakeCloud().install();
    const nonce = fakeNonceStore();
    const workerEnv = env({ NONCE_STORE: nonce.namespace as Env["NONCE_STORE"] });
    const credential = await mediaSiteCredential(SITE_SECRET, BUCKET);
    const token = await restoreToken("add");

    // The live site has used its whole minute: the restore still runs, on its own counter.
    const siteStore = new FakeRateStore();
    siteStore.counts.set(BUCKET, MEDIA_SITE_RATE_LIMIT_PER_MINUTE);
    nonce.instances.set(`media-rate:${BUCKET}`, siteStore);
    expect((await siteRequest("sign-put", uploadBody("acme/site.jpg"), credential, workerEnv)).status).toBe(429);
    expect((await siteRequest("sign-put", uploadBody("acme/restored.jpg"), token, workerEnv)).status).toBe(200);
    expect(nonce.instances.get(`media-restore-rate:${BUCKET}`)?.counts.get(BUCKET)).toBe(1);
    expect(siteStore.counts.get(BUCKET)).toBe(MEDIA_SITE_RATE_LIMIT_PER_MINUTE);

    // The restore has used its whole minute: the live site's own budget is untouched by it.
    siteStore.counts.set(BUCKET, 0);
    const restoreStore = nonce.instances.get(`media-restore-rate:${BUCKET}`) as FakeRateStore;
    restoreStore.counts.set(BUCKET, MEDIA_RESTORE_RATE_LIMIT_PER_MINUTE);
    const limited = await siteRequest("sign-put", uploadBody("acme/restored-2.jpg"), token, workerEnv);
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("12");
    expect((await siteRequest("sign-put", uploadBody("acme/site.jpg"), credential, workerEnv)).status).toBe(200);
    expect(siteStore.counts.get(BUCKET)).toBe(1);
  });

  it("a refused token is not counted, so a wrong token cannot use up the restore budget", async () => {
    new FakeCloud().install();
    const nonce = fakeNonceStore();
    const workerEnv = env({ NONCE_STORE: nonce.namespace as Env["NONCE_STORE"] });
    const otherToken = await restoreToken("add", OTHER_BUCKET);
    expect((await siteRequest("sign-put", uploadBody("acme/a.jpg"), otherToken, workerEnv)).status).toBe(401);
    const addToken = await restoreToken("add");
    expect((await siteRequest("delete", { bucket: BUCKET, key: "acme/a.jpg" }, addToken, workerEnv)).status).toBe(403);
    expect(nonce.instances.has(`media-restore-rate:${BUCKET}`)).toBe(false);
  });
});
