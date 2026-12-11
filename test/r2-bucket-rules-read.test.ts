// agency-orchestrator#169 (hub#986) — the read-only r2-bucket-rules-read op.
//
// What these tests pin:
//   - the validator accepts any general R2 bucket name (no media prefix) and refuses bad names and unknown keys;
//   - a missing bucket is exists:false with empty lists, and the rule endpoints are not read;
//   - every lock condition (Age, Date, Indefinite), disabled rules and lifecycle rules come back, none dropped;
//   - a denied token, a Cloudflare error, a transport error and a malformed answer are ok:false, never empty lists;
//   - every Cloudflare request is a GET, to the right account and bucket.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import { validateR2BucketRulesReadParams } from "../src/dispatch-params-r2-bucket-rules.js";
import { readR2BucketRules } from "../src/actuate-r2-bucket-rules.js";
import { resetMediaStoreIdentityCache } from "../src/media-store.js";

const ACCOUNT_ID = "043e3bdaf4a6849a2d745269084c0e5f";
const R2_TOKEN = "r2-provision-token-must-not-be-echoed";
const R2_TOKEN_ID = "fedcba9876543210fedcba9876543210";
const BUCKET = "agency-backups-01";
const CF = "https://api.cloudflare.com/client/v4";
const BUCKET_API = `${CF}/accounts/${ACCOUNT_ID}/r2/buckets/${BUCKET}`;

interface Recorded {
  method: string;
  url: string;
}

type Reply = { status: number; body: unknown } | "network-error";

function envelope(result: unknown): Reply {
  return { status: 200, body: { success: true, errors: [], result } };
}

class FakeCloudflare {
  calls: Recorded[] = [];
  bucketReply: Reply = envelope({ name: BUCKET, creation_date: "2026-01-01T00:00:00.000Z" });
  lockReply: Reply = envelope({ rules: [] });
  lifecycleReply: Reply = envelope({ rules: [] });

  install(): this {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      this.calls.push({ method, url });
      return this.answer(url);
    });
    return this;
  }

  private answer(url: string): Response {
    if (url === `${CF}/accounts?per_page=1`) {
      return this.toResponse(envelope([{ id: ACCOUNT_ID }]));
    }
    if (url === `${CF}/accounts/${ACCOUNT_ID}/tokens/verify`) {
      return this.toResponse(envelope({ id: R2_TOKEN_ID, status: "active" }));
    }
    if (/^https:\/\/api\.cloudflare\.com\/client\/v4\/accounts\/[^/]+\/tokens\/verify$/.test(url)) {
      // Cloudflare verifies an account-owned token only under its own account.
      return this.toResponse({ status: 401, body: { success: false, errors: [{ code: 1000, message: "Invalid API Token" }] } });
    }
    if (url === BUCKET_API) {
      return this.toResponse(this.bucketReply);
    }
    if (url === `${BUCKET_API}/lock`) {
      return this.toResponse(this.lockReply);
    }
    if (url === `${BUCKET_API}/lifecycle`) {
      return this.toResponse(this.lifecycleReply);
    }
    return new Response("unexpected", { status: 599 });
  }

  private toResponse(reply: Reply): Response {
    if (reply === "network-error") {
      throw new TypeError("fetch failed");
    }
    return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "content-type": "application/json" } });
  }
}

function env(overrides: Partial<Env> = {}): Env {
  return { R2_PROVISION_API_TOKEN: R2_TOKEN, R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID, ...overrides } as Env;
}

beforeEach(() => {
  resetMediaStoreIdentityCache();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("r2-bucket-rules-read registration and params", () => {
  it("is a registered dispatch op", () => {
    expect(DISPATCH_OPS).toContain("r2-bucket-rules-read");
    expect(DISPATCH_OP_REGISTRY["r2-bucket-rules-read"].validateParams({ bucket: BUCKET })).toEqual({ ok: true, params: { bucket: BUCKET } });
  });

  it("accepts any general R2 bucket name, with no media prefix", () => {
    for (const bucket of ["abc", "doubleyoup-media-acme", "agency-backups-01", "a".repeat(63), "0-9"]) {
      expect(validateR2BucketRulesReadParams({ bucket })).toEqual({ ok: true, params: { bucket } });
    }
  });

  it("refuses invalid names, non-objects and unknown keys", () => {
    const badNames: unknown[] = ["", "ab", "a".repeat(64), "Upper-case", "-leading", "trailing-", "under_score", "dot.name", "a/b", 42, null, undefined];
    for (const bucket of badNames) {
      expect(validateR2BucketRulesReadParams({ bucket }).ok).toBe(false);
    }
    expect(validateR2BucketRulesReadParams(null).ok).toBe(false);
    expect(validateR2BucketRulesReadParams("agency-backups-01").ok).toBe(false);
    expect(validateR2BucketRulesReadParams([BUCKET]).ok).toBe(false);
    expect(validateR2BucketRulesReadParams({}).ok).toBe(false);
    expect(validateR2BucketRulesReadParams({ bucket: BUCKET, accountId: ACCOUNT_ID }).ok).toBe(false);
    expect(validateR2BucketRulesReadParams({ bucket: BUCKET, rules: [] }).ok).toBe(false);
  });
});

describe("r2-bucket-rules-read actuation", () => {
  it("a missing bucket is exists:false with empty lists, and the rule endpoints are not read", async () => {
    const fake = new FakeCloudflare().install();
    fake.bucketReply = { status: 404, body: { success: false, errors: [{ code: 10006, message: "The specified bucket does not exist." }] } };
    const result = await readR2BucketRules({ bucket: BUCKET }, env());
    expect(result).toEqual({ ok: true, op: "r2-bucket-rules-read", bucket: BUCKET, exists: false, lockRules: [], lifecycleRules: [] });
    expect(fake.calls.map((call) => call.url)).not.toContain(`${BUCKET_API}/lock`);
    expect(fake.calls.map((call) => call.url)).not.toContain(`${BUCKET_API}/lifecycle`);
  });

  it("an existing bucket with no rules is exists:true with empty lists (absent and null rules both mean none)", async () => {
    const fake = new FakeCloudflare().install();
    fake.lockReply = envelope({});
    fake.lifecycleReply = envelope({ rules: null });
    const result = await readR2BucketRules({ bucket: BUCKET }, env());
    expect(result).toEqual({ ok: true, op: "r2-bucket-rules-read", bucket: BUCKET, exists: true, lockRules: [], lifecycleRules: [] });
  });

  it("returns age, date and indefinite lock rules, disabled rules and lifecycle rules, none dropped", async () => {
    const fake = new FakeCloudflare().install();
    fake.lockReply = envelope({
      rules: [
        { id: "doubleyoup-trash-lock", enabled: true, prefix: "trash/", condition: { type: "Age", maxAgeSeconds: 2592000 } },
        { id: "legal-hold", enabled: true, prefix: "legal/", condition: { type: "Date", date: "2027-01-01T00:00:00.000Z" } },
        { id: "forever", enabled: false, condition: { type: "Indefinite" } },
      ],
    });
    const lifecycleRules = [
      { id: "doubleyoup-trash-expire", enabled: true, conditions: { prefix: "trash/" }, deleteObjectsTransition: { condition: { type: "Age", maxAge: 2678400 } } },
      { id: "old-uploads", enabled: false, conditions: { prefix: "" }, abortMultipartUploadsTransition: { condition: { type: "Age", maxAge: 604800 } } },
    ];
    fake.lifecycleReply = envelope({ rules: lifecycleRules });
    const result = await readR2BucketRules({ bucket: BUCKET }, env());
    expect(result).toEqual({
      ok: true,
      op: "r2-bucket-rules-read",
      bucket: BUCKET,
      exists: true,
      lockRules: [
        { id: "doubleyoup-trash-lock", prefix: "trash/", enabled: true, condition: { type: "Age", maxAgeSeconds: 2592000 } },
        { id: "legal-hold", prefix: "legal/", enabled: true, condition: { type: "Date", date: "2027-01-01T00:00:00.000Z" } },
        { id: "forever", prefix: "", enabled: false, condition: { type: "Indefinite" } },
      ],
      lifecycleRules,
    });
  });

  it("every Cloudflare request is a GET, to the pinned account and the named bucket", async () => {
    const fake = new FakeCloudflare().install();
    await readR2BucketRules({ bucket: BUCKET }, env());
    // R2_EXPECTED_ACCOUNT_ID is set, so no GET /accounts (agency-orchestrator#172).
    expect(fake.calls).toEqual([
      { method: "GET", url: `${CF}/accounts/${ACCOUNT_ID}/tokens/verify` },
      { method: "GET", url: BUCKET_API },
      { method: "GET", url: `${BUCKET_API}/lock` },
      { method: "GET", url: `${BUCKET_API}/lifecycle` },
    ]);
  });

  it("refuses a token of another account than R2_EXPECTED_ACCOUNT_ID, before any bucket read", async () => {
    const fake = new FakeCloudflare().install();
    const result = await readR2BucketRules({ bucket: BUCKET }, env({ R2_EXPECTED_ACCOUNT_ID: "f".repeat(32) }));
    expect(result.ok).toBe(false);
    expect(fake.calls.some((call) => call.url.includes("/r2/buckets/"))).toBe(false);
  });

  it("refuses without R2_PROVISION_API_TOKEN", async () => {
    new FakeCloudflare().install();
    const result = await readR2BucketRules({ bucket: BUCKET }, env({ R2_PROVISION_API_TOKEN: undefined }));
    expect(result).toMatchObject({ ok: false, op: "r2-bucket-rules-read", bucket: BUCKET });
  });

  it("a permission refusal on any read is ok:false with detail, never empty lists", async () => {
    const denied: Reply = { status: 403, body: { success: false, errors: [{ code: 10000, message: "Authentication error" }] } };
    for (const target of ["bucket", "lock", "lifecycle"] as const) {
      resetMediaStoreIdentityCache();
      vi.restoreAllMocks();
      const fake = new FakeCloudflare().install();
      if (target === "bucket") fake.bucketReply = denied;
      if (target === "lock") fake.lockReply = denied;
      if (target === "lifecycle") fake.lifecycleReply = denied;
      const result = await readR2BucketRules({ bucket: BUCKET }, env());
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).toContain("denied");
        expect(result.detail).not.toContain(R2_TOKEN);
      }
    }
  });

  it("a Cloudflare error, a rules 404 on an existing bucket and a transport error are ok:false", async () => {
    const serverError: Reply = { status: 500, body: { success: false, errors: [{ code: 10001, message: "internal" }] } };
    const notFound: Reply = { status: 404, body: { success: false, errors: [] } };
    const cases: Array<{ target: "bucket" | "lock" | "lifecycle"; reply: Reply }> = [
      { target: "bucket", reply: serverError },
      { target: "lock", reply: serverError },
      { target: "lifecycle", reply: notFound },
      { target: "bucket", reply: "network-error" },
      { target: "lock", reply: "network-error" },
      { target: "lifecycle", reply: "network-error" },
    ];
    for (const testCase of cases) {
      resetMediaStoreIdentityCache();
      vi.restoreAllMocks();
      const fake = new FakeCloudflare().install();
      if (testCase.target === "bucket") fake.bucketReply = testCase.reply;
      if (testCase.target === "lock") fake.lockReply = testCase.reply;
      if (testCase.target === "lifecycle") fake.lifecycleReply = testCase.reply;
      const result = await readR2BucketRules({ bucket: BUCKET }, env());
      expect(result.ok, JSON.stringify(testCase)).toBe(false);
    }
  });

  it("a malformed answer or rule is ok:false, never dropped and never reported as empty", async () => {
    const malformedLock: unknown[] = [
      { id: "no-condition", enabled: true, prefix: "a/" },
      { id: "unknown-type", enabled: true, condition: { type: "Forever" } },
      { id: "bad-age", enabled: true, condition: { type: "Age", maxAgeSeconds: "30" } },
      { id: "bad-date", enabled: true, condition: { type: "Date", date: "not-a-date" } },
      { id: "no-enabled", condition: { type: "Indefinite" } },
      { id: "bad-prefix", enabled: true, prefix: 7, condition: { type: "Indefinite" } },
      { enabled: true, condition: { type: "Indefinite" } },
      "not-an-object",
    ];
    for (const rule of malformedLock) {
      resetMediaStoreIdentityCache();
      vi.restoreAllMocks();
      const fake = new FakeCloudflare().install();
      fake.lockReply = envelope({ rules: [rule] });
      const result = await readR2BucketRules({ bucket: BUCKET }, env());
      expect(result.ok, JSON.stringify(rule)).toBe(false);
    }

    const malformedReplies: Array<{ target: "bucket" | "lock" | "lifecycle"; reply: Reply }> = [
      { target: "lock", reply: envelope({ rules: "none" }) },
      { target: "lifecycle", reply: envelope({ rules: [{ enabled: true }] }) },
      { target: "lifecycle", reply: envelope({ rules: [{ id: "x" }] }) },
      { target: "lifecycle", reply: { status: 200, body: { success: false, errors: [] } } },
      { target: "lock", reply: { status: 200, body: "not json envelope" } },
      { target: "lock", reply: envelope(null) },
      { target: "bucket", reply: { status: 200, body: { success: true, result: null } } },
    ];
    for (const testCase of malformedReplies) {
      resetMediaStoreIdentityCache();
      vi.restoreAllMocks();
      const fake = new FakeCloudflare().install();
      if (testCase.target === "bucket") fake.bucketReply = testCase.reply;
      if (testCase.target === "lock") fake.lockReply = testCase.reply;
      if (testCase.target === "lifecycle") fake.lifecycleReply = testCase.reply;
      const result = await readR2BucketRules({ bucket: BUCKET }, env());
      expect(result.ok, JSON.stringify(testCase)).toBe(false);
    }
  });
});
