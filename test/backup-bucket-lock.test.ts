// agency-orchestrator#181 (hub#987) — the backup-bucket-lock op.
//
// What these tests pin:
//   - the op refuses a bucket that is not S3_BUCKET, and the Tier-1 bucket (also when S3_BACKUP_BUCKET is unset);
//   - a non-R2 S3_ENDPOINT is code not-r2, and an endpoint of another account is refused, both with no write;
//   - a missing bucket is created and then locked; an existing one is only locked;
//   - the owned rule is created, left alone when right or longer, replaced when wrong; foreign rules are kept;
//   - a Cloudflare error on the create, the lock read or the lock write is ok:false with the reason.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import { validateBackupBucketLockParams } from "../src/dispatch-params-backup-lock.js";
import { actuateBackupBucketLock, BACKUP_BUCKET_LOCK_DEFAULT } from "../src/actuate-backup-lock.js";
import { resetMediaStoreIdentityCache } from "../src/media-store.js";
import { readRules } from "../src/actuate-media.js";

const ACCOUNT_ID = "043e3bdaf4a6849a2d745269084c0e5f";
const OTHER_ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const R2_TOKEN = "r2-provision-token-must-not-be-echoed";
const R2_TOKEN_ID = "fedcba9876543210fedcba9876543210";
const TIER2_BUCKET = "agency-backups-01";
const TIER1_BUCKET = "agency-restic-01";
const CF = "https://api.cloudflare.com/client/v4";
const CREATE_API = `${CF}/accounts/${ACCOUNT_ID}/r2/buckets`;
const LOCK_API = `${CF}/accounts/${ACCOUNT_ID}/r2/buckets/${TIER2_BUCKET}/lock`;

const OWNED_RULE = {
  id: "doubleyoup-backup-lock",
  enabled: true,
  prefix: "",
  condition: { type: "Age", maxAgeSeconds: 2592000 },
};
const FOREIGN_RULE = { id: "agency-backups-worm-30d", enabled: true, prefix: "", condition: { type: "Age", maxAgeSeconds: 2592000 } };

interface Recorded {
  method: string;
  url: string;
  body: unknown;
}

type Reply = { status: number; body: unknown } | "network-error";

function envelope(result: unknown): Reply {
  return { status: 200, body: { success: true, errors: [], result } };
}

function cloudflareError(status: number, code: number, message: string): Reply {
  return { status, body: { success: false, errors: [{ code, message }], result: null } };
}

class FakeCloudflare {
  calls: Recorded[] = [];
  createReply: Reply = cloudflareError(409, 10004, "The bucket you tried to create already exists, and you own it.");
  lockReply: Reply = envelope({ rules: [] });
  lockWriteReply: Reply = envelope({});

  install(): this {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      let body: unknown = undefined;
      if (typeof init?.body === "string") {
        body = JSON.parse(init.body);
      }
      this.calls.push({ method, url, body });
      return this.answer(method, url);
    });
    return this;
  }

  writes(): Recorded[] {
    return this.calls.filter((call) => call.method !== "GET");
  }

  lockWrites(): Recorded[] {
    return this.calls.filter((call) => call.method === "PUT" && call.url === LOCK_API);
  }

  private answer(method: string, url: string): Response {
    if (url === `${CF}/accounts?per_page=1`) {
      return this.toResponse(envelope([{ id: ACCOUNT_ID }]));
    }
    if (url === `${CF}/accounts/${ACCOUNT_ID}/tokens/verify`) {
      return this.toResponse(envelope({ id: R2_TOKEN_ID, status: "active" }));
    }
    if (method === "POST" && url === CREATE_API) {
      return this.toResponse(this.createReply);
    }
    if (method === "GET" && url === LOCK_API) {
      return this.toResponse(this.lockReply);
    }
    if (method === "PUT" && url === LOCK_API) {
      return this.toResponse(this.lockWriteReply);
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
  return {
    R2_PROVISION_API_TOKEN: R2_TOKEN,
    R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID,
    S3_BUCKET: TIER2_BUCKET,
    S3_BACKUP_BUCKET: TIER1_BUCKET,
    S3_ENDPOINT: `https://${ACCOUNT_ID}.r2.cloudflarestorage.com/`,
    ...overrides,
  } as Env;
}

beforeEach(() => {
  resetMediaStoreIdentityCache();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("backup-bucket-lock registration and params", () => {
  it("is a registered dispatch op", () => {
    expect(DISPATCH_OPS).toContain("backup-bucket-lock");
    expect(DISPATCH_OP_REGISTRY["backup-bucket-lock"].validateParams({ bucket: TIER2_BUCKET })).toEqual({
      ok: true,
      params: { bucket: TIER2_BUCKET },
    });
  });

  it("refuses invalid names, non-objects and unknown keys", () => {
    for (const bucket of ["", "ab", "Upper-case", "under_score", 42, null, undefined]) {
      expect(validateBackupBucketLockParams({ bucket }).ok).toBe(false);
    }
    expect(validateBackupBucketLockParams(null).ok).toBe(false);
    expect(validateBackupBucketLockParams([TIER2_BUCKET]).ok).toBe(false);
    expect(validateBackupBucketLockParams({}).ok).toBe(false);
    expect(validateBackupBucketLockParams({ bucket: TIER2_BUCKET, rule: OWNED_RULE }).ok).toBe(false);
  });

  it("the default lock is the syd Tier-2 rule: enabled, whole bucket, 30 days", () => {
    expect(BACKUP_BUCKET_LOCK_DEFAULT).toEqual({ enabled: true, prefix: "", condition: { type: "Age", maxAgeSeconds: 2592000 } });
  });
});

describe("backup-bucket-lock refusals", () => {
  it("refuses a bucket that is not S3_BUCKET, with no Cloudflare call", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock({ bucket: "some-other-bucket" }, env());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toMatch(/not this Worker's Tier-2 backup bucket/);
      expect(result.code).toBeUndefined();
    }
    expect(fake.calls).toEqual([]);
  });

  it("refuses the Tier-1 bucket (S3_BACKUP_BUCKET), with no Cloudflare call", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock({ bucket: TIER1_BUCKET }, env());
    expect(result.ok).toBe(false);
    expect(fake.calls).toEqual([]);
  });

  it("refuses S3_BUCKET when S3_BACKUP_BUCKET is unset: Tier-1 falls back to it", async () => {
    const fake = new FakeCloudflare().install();
    for (const unset of [undefined, ""]) {
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env({ S3_BACKUP_BUCKET: unset }));
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).toMatch(/Tier-1/);
        expect(result.detail).toMatch(/S3_BACKUP_BUCKET is not set/);
      }
    }
    expect(fake.calls).toEqual([]);
  });

  it("refuses S3_BUCKET when S3_BACKUP_BUCKET names the same bucket", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env({ S3_BACKUP_BUCKET: TIER2_BUCKET }));
    expect(result.ok).toBe(false);
    expect(fake.calls).toEqual([]);
  });

  it("refuses when S3_BUCKET is not set", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env({ S3_BUCKET: undefined }));
    expect(result.ok).toBe(false);
    expect(fake.calls).toEqual([]);
  });

  it("a missing or non-R2 S3_ENDPOINT is code not-r2, with no Cloudflare call", async () => {
    const fake = new FakeCloudflare().install();
    const endpoints = [
      undefined,
      "",
      "https://s3.us-east-2.amazonaws.com",
      "https://storage.googleapis.com",
      `https://${ACCOUNT_ID}.eu.r2.cloudflarestorage.com`,
      "not a url",
    ];
    for (const endpoint of endpoints) {
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env({ S3_ENDPOINT: endpoint }));
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("not-r2");
      }
    }
    expect(fake.calls).toEqual([]);
  });

  it("refuses an R2 endpoint of another account than the token's, with no write", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock(
      { bucket: TIER2_BUCKET },
      env({ S3_ENDPOINT: `https://${OTHER_ACCOUNT_ID}.r2.cloudflarestorage.com` }),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBeUndefined();
      expect(result.detail).toMatch(/another account/);
    }
    expect(fake.writes()).toEqual([]);
  });
});

describe("backup-bucket-lock actuation", () => {
  it("creates a missing bucket, then sets the owned rule", async () => {
    const fake = new FakeCloudflare().install();
    fake.createReply = envelope({ name: TIER2_BUCKET });
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toEqual({
      ok: true,
      op: "backup-bucket-lock",
      bucket: TIER2_BUCKET,
      bucketCreated: true,
      ruleId: "doubleyoup-backup-lock",
      change: "created",
      others: 0,
    });
    const writes = fake.writes();
    expect(writes.map((call) => `${call.method} ${call.url}`)).toEqual([`POST ${CREATE_API}`, `PUT ${LOCK_API}`]);
    expect(writes[0]?.body).toEqual({ name: TIER2_BUCKET });
    expect(writes[1]?.body).toEqual({ rules: [OWNED_RULE] });
  });

  it("an existing bucket with no rules gets the owned rule (bucketCreated:false, change:created)", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toMatchObject({ ok: true, bucketCreated: false, change: "created", others: 0 });
    expect(fake.lockWrites().map((call) => call.body)).toEqual([{ rules: [OWNED_RULE] }]);
  });

  it("the right rule already in place: no PUT, change:unchanged", async () => {
    const fake = new FakeCloudflare().install();
    fake.lockReply = envelope({ rules: [OWNED_RULE] });
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toMatchObject({ ok: true, bucketCreated: false, change: "unchanged", others: 0 });
    expect(fake.lockWrites()).toEqual([]);
  });

  it("a whole-bucket rule that Cloudflare returns with no prefix counts as right", async () => {
    const fake = new FakeCloudflare().install();
    fake.lockReply = envelope({ rules: [{ id: OWNED_RULE.id, enabled: true, condition: OWNED_RULE.condition }] });
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toMatchObject({ ok: true, change: "unchanged" });
    expect(fake.lockWrites()).toEqual([]);
  });

  it("keeps foreign rules as they are", async () => {
    const fake = new FakeCloudflare().install();
    const legalHold = { id: "legal-hold", enabled: false, prefix: "legal/", condition: { type: "Indefinite" } };
    fake.lockReply = envelope({ rules: [FOREIGN_RULE, legalHold] });
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toMatchObject({ ok: true, change: "created", others: 2 });
    expect(fake.lockWrites().map((call) => call.body)).toEqual([{ rules: [FOREIGN_RULE, legalHold, OWNED_RULE] }]);
  });

  it("an owned rule with a longer retention is left alone (unchanged, no PUT)", async () => {
    const fake = new FakeCloudflare().install();
    const longer = { ...OWNED_RULE, condition: { type: "Age", maxAgeSeconds: 2592000 * 3 } };
    fake.lockReply = envelope({ rules: [FOREIGN_RULE, longer] });
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toMatchObject({ ok: true, change: "unchanged", others: 1 });
    expect(fake.lockWrites()).toEqual([]);
  });

  it("an owned Indefinite rule is left alone (unchanged, no PUT)", async () => {
    const fake = new FakeCloudflare().install();
    fake.lockReply = envelope({ rules: [{ ...OWNED_RULE, condition: { type: "Indefinite" } }] });
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result).toMatchObject({ ok: true, change: "unchanged" });
    expect(fake.lockWrites()).toEqual([]);
  });

  it("replaces a shorter or disabled owned rule (change:updated) and keeps foreign rules", async () => {
    for (const wrong of [
      { ...OWNED_RULE, condition: { type: "Age", maxAgeSeconds: 86400 } },
      { ...OWNED_RULE, enabled: false, condition: { type: "Indefinite" } },
      { ...OWNED_RULE, prefix: "daily/" },
    ]) {
      vi.restoreAllMocks();
      resetMediaStoreIdentityCache();
      const fake = new FakeCloudflare().install();
      fake.lockReply = envelope({ rules: [wrong, FOREIGN_RULE] });
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
      expect(result).toMatchObject({ ok: true, change: "updated", others: 1 });
      expect(fake.lockWrites().map((call) => call.body)).toEqual([{ rules: [FOREIGN_RULE, OWNED_RULE] }]);
    }
  });

  it("refuses to replace an enabled owned rule it cannot compare (Date, or longer on another prefix)", async () => {
    for (const unclear of [
      { ...OWNED_RULE, condition: { type: "Date", date: "2030-01-01T00:00:00.000Z" } },
      { ...OWNED_RULE, prefix: "daily/", condition: { type: "Age", maxAgeSeconds: 2592000 * 2 } },
    ]) {
      vi.restoreAllMocks();
      resetMediaStoreIdentityCache();
      const fake = new FakeCloudflare().install();
      fake.lockReply = envelope({ rules: [unclear] });
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).toMatch(/shorten a lock/);
      }
      expect(fake.lockWrites()).toEqual([]);
      // The refusal is an edge-case fallback: it must leave a log line, with no secret in it.
      expect(warn).toHaveBeenCalledTimes(1);
      const logLine = String(warn.mock.calls[0]?.[0]);
      expect(logLine).toMatch(/backup-bucket-lock: .*shorten a lock/);
      expect(logLine).not.toContain(R2_TOKEN);
    }
  });
});

describe("backup-bucket-lock Cloudflare failures", () => {
  it("a denied or failed bucket create is ok:false, and the lock is not read or written", async () => {
    for (const reply of [cloudflareError(403, 10000, "Authentication error"), cloudflareError(500, 10001, "Internal error"), "network-error" as const]) {
      vi.restoreAllMocks();
      resetMediaStoreIdentityCache();
      const fake = new FakeCloudflare().install();
      fake.createReply = reply;
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).not.toContain(R2_TOKEN);
      }
      expect(fake.calls.map((call) => call.url)).not.toContain(LOCK_API);
    }
  });

  it("a failed lock read is ok:false with no lock write", async () => {
    for (const reply of [cloudflareError(403, 10000, "Authentication error"), cloudflareError(500, 10001, "Internal error"), "network-error" as const, envelope({ rules: "nope" })]) {
      vi.restoreAllMocks();
      resetMediaStoreIdentityCache();
      const fake = new FakeCloudflare().install();
      fake.lockReply = reply;
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).toMatch(/no lock rule was written/);
      }
      expect(fake.lockWrites()).toEqual([]);
    }
  });

  it("an HTTP 200 lock read with no result object is ok:false, logged, with no lock write (never read as no rules)", async () => {
    for (const reply of [envelope(null), envelope(undefined), envelope([]), envelope("rules")]) {
      vi.restoreAllMocks();
      resetMediaStoreIdentityCache();
      const fake = new FakeCloudflare().install();
      fake.lockReply = reply;
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.detail).toMatch(/no result object/);
        expect(result.detail).toMatch(/no lock rule was written/);
      }
      expect(fake.lockWrites()).toEqual([]);
      expect(warn).toHaveBeenCalled();
    }
  });

  it("the shared readRules (also used by media-bucket-protect) refuses a missing result, and reads an absent rules key as empty", async () => {
    const identity = { accountId: ACCOUNT_ID, apiToken: R2_TOKEN } as Parameters<typeof readRules>[0];
    const missingResult = new FakeCloudflare().install();
    missingResult.lockReply = envelope(null);
    vi.spyOn(console, "warn").mockImplementation(() => {});
    expect(await readRules(identity, TIER2_BUCKET, "lock")).toHaveProperty("error");

    vi.restoreAllMocks();
    const absentRules = new FakeCloudflare().install();
    absentRules.lockReply = envelope({});
    expect(await readRules(identity, TIER2_BUCKET, "lock")).toEqual([]);
  });

  it("a failed lock write is ok:false and says the lock is not set", async () => {
    const fake = new FakeCloudflare().install();
    fake.createReply = envelope({ name: TIER2_BUCKET });
    fake.lockWriteReply = cloudflareError(400, 10040, "Invalid lock rule");
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toMatch(/Invalid lock rule/);
      expect(result.detail).toMatch(/the bucket was created; the lock rule is NOT set/);
    }
  });

  it("a missing R2_PROVISION_API_TOKEN is ok:false with no Cloudflare call", async () => {
    const fake = new FakeCloudflare().install();
    const result = await actuateBackupBucketLock({ bucket: TIER2_BUCKET }, env({ R2_PROVISION_API_TOKEN: undefined }));
    expect(result.ok).toBe(false);
    expect(fake.calls).toEqual([]);
  });
});
