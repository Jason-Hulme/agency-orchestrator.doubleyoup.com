// agency-orchestrator#172 — the Worker's R2 identity (mediaStoreIdentity) on a cold isolate.
//
// What these tests pin:
//   - with R2_EXPECTED_ACCOUNT_ID set, the account is that value and no GET /accounts call is made;
//   - with it set, a token of another account is refused by the verify under the pinned account, with a clear error;
//   - with it unset, the token's account is resolved with GET /accounts, as before;
//   - a Cloudflare 5xx or a network error is retried (3 attempts), a 401 or 403 is not;
//   - a 5xx on every attempt gives an error that names the HTTP status;
//   - no error detail carries the token or its derived S3 secret.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import type { Env } from "../src/env.js";
import { mediaStoreIdentity, resetMediaStoreIdentityCache } from "../src/media-store.js";
import { CLOUDFLARE_MAX_ATTEMPTS } from "../src/cloudflare-retry.js";

const ACCOUNT_ID = "043e3bdaf4a6849a2d745269084c0e5f";
const OTHER_ACCOUNT_ID = "f".repeat(32);
const R2_TOKEN = "r2-provision-token-must-not-be-echoed";
const R2_TOKEN_ID = "fedcba9876543210fedcba9876543210";
const CF = "https://api.cloudflare.com/client/v4";
const ACCOUNTS_URL = `${CF}/accounts?per_page=1`;
const VERIFY_URL = `${CF}/accounts/${ACCOUNT_ID}/tokens/verify`;

/** A status to answer, or "network-error" to make fetch reject. */
type Scripted = number | "network-error";

function json(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/**
 * The token belongs to ACCOUNT_ID. Each URL can be given a script of answers for its first calls; after the script
 * the fake answers like Cloudflare does for that token.
 */
class FakeCloudflare {
  calls: string[] = [];
  scripts = new Map<string, Scripted[]>();

  install(): this {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      this.calls.push(url);
      return this.answer(url);
    });
    return this;
  }

  callsTo(url: string): number {
    return this.calls.filter((call) => call === url).length;
  }

  private answer(url: string): Response {
    const script = this.scripts.get(url);
    if (script !== undefined && script.length > 0) {
      const next = script.shift() as Scripted;
      if (next === "network-error") {
        throw new TypeError("fetch failed");
      }
      return json({ success: false, errors: [{ code: 10000, message: "scripted failure" }] }, next);
    }
    if (url === ACCOUNTS_URL) {
      return json({ success: true, result: [{ id: ACCOUNT_ID }] }, 200);
    }
    if (url === VERIFY_URL) {
      return json({ success: true, result: { id: R2_TOKEN_ID, status: "active" } }, 200);
    }
    if (url.endsWith("/tokens/verify")) {
      // Cloudflare verifies an account-owned token only under its own account.
      return json({ success: false, errors: [{ code: 1000, message: "Invalid API Token" }] }, 401);
    }
    return new Response("unexpected", { status: 599 });
  }
}

function env(overrides: Partial<Env> = {}): Env {
  return { R2_PROVISION_API_TOKEN: R2_TOKEN, ...overrides } as Env;
}

/** Moves fake time forward until the promise settles, so the retry waits pass without real sleeping. */
async function settleWithFakeTimers<T>(promise: Promise<T>): Promise<T> {
  let settled = false;
  const tracked = promise.finally(() => {
    settled = true;
  });
  tracked.catch(() => undefined);
  while (!settled) {
    await vi.advanceTimersByTimeAsync(500);
  }
  return tracked;
}

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let hex = "";
  for (const byte of digest) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

async function expectNoSecrets(value: unknown): Promise<void> {
  const text = JSON.stringify(value);
  expect(text).not.toContain(R2_TOKEN);
  expect(text).not.toContain(await sha256Hex(R2_TOKEN));
}

beforeEach(() => {
  resetMediaStoreIdentityCache();
  vi.useFakeTimers({ toFake: ["setTimeout"] });
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("agency-orchestrator#172 mediaStoreIdentity with R2_EXPECTED_ACCOUNT_ID", () => {
  it("uses the pinned account and makes no GET /accounts call", async () => {
    const fake = new FakeCloudflare().install();
    const identity = await mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID.toUpperCase() }));
    expect(identity).toMatchObject({
      accountId: ACCOUNT_ID,
      endpoint: `https://${ACCOUNT_ID}.r2.cloudflarestorage.com`,
      accessKeyId: R2_TOKEN_ID,
    });
    expect(fake.calls).toEqual([VERIFY_URL]);
  });

  it("refuses a token of another account: the verify under the pinned account fails, with a clear error", async () => {
    const fake = new FakeCloudflare().install();
    const result = await mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: OTHER_ACCOUNT_ID }));
    expect("error" in result).toBe(true);
    const detail = (result as { error: string }).error;
    expect(detail).toContain("R2_EXPECTED_ACCOUNT_ID");
    expect(detail).toContain("HTTP 401");
    expect(detail).toContain("Refusing");
    await expectNoSecrets(result);
    expect(fake.calls).toEqual([`${CF}/accounts/${OTHER_ACCOUNT_ID}/tokens/verify`]);
  });

  it("refuses a pinned value that is not a Cloudflare account id, before any call", async () => {
    const fake = new FakeCloudflare().install();
    const result = await mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: "evil.example/x" }));
    expect(result).toEqual({ error: "R2_EXPECTED_ACCOUNT_ID is not a Cloudflare account id (32 hex characters): refusing." });
    expect(fake.calls).toEqual([]);
  });

  it("caches the identity: a second call in the same isolate makes no Cloudflare call", async () => {
    const fake = new FakeCloudflare().install();
    await mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID }));
    await mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID }));
    expect(fake.calls).toEqual([VERIFY_URL]);
  });
});

describe("agency-orchestrator#172 mediaStoreIdentity without R2_EXPECTED_ACCOUNT_ID", () => {
  it("resolves the token's account with GET /accounts, then verifies the token", async () => {
    const fake = new FakeCloudflare().install();
    const identity = await mediaStoreIdentity(env());
    expect(identity).toMatchObject({ accountId: ACCOUNT_ID, accessKeyId: R2_TOKEN_ID });
    expect(fake.calls).toEqual([ACCOUNTS_URL, VERIFY_URL]);
  });
});

describe("agency-orchestrator#172 mediaStoreIdentity retries a transient Cloudflare failure", () => {
  it("GET /accounts: a 500 then a 200 gives the identity", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(ACCOUNTS_URL, [500]);
    const identity = await settleWithFakeTimers(mediaStoreIdentity(env()));
    expect(identity).toMatchObject({ accountId: ACCOUNT_ID, accessKeyId: R2_TOKEN_ID });
    expect(fake.callsTo(ACCOUNTS_URL)).toBe(2);
  });

  it("tokens/verify: a 500 then a network error then a 200 gives the identity", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(VERIFY_URL, [500, "network-error"]);
    const identity = await settleWithFakeTimers(mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID })));
    expect(identity).toMatchObject({ accountId: ACCOUNT_ID, accessKeyId: R2_TOKEN_ID });
    expect(fake.callsTo(VERIFY_URL)).toBe(3);
  });

  it("GET /accounts: a 500 on every attempt gives an error that names the HTTP status", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(ACCOUNTS_URL, [500, 500, 500, 500]);
    const result = await settleWithFakeTimers(mediaStoreIdentity(env()));
    expect(result).toEqual({ error: `could not resolve the token's account (HTTP 500, after ${CLOUDFLARE_MAX_ATTEMPTS} attempts)` });
    expect(fake.callsTo(ACCOUNTS_URL)).toBe(CLOUDFLARE_MAX_ATTEMPTS);
    expect(fake.callsTo(VERIFY_URL)).toBe(0);
  });

  it("tokens/verify: a 503 on every attempt gives an error that names the HTTP status", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(VERIFY_URL, [503, 503, 503, 503]);
    const result = await settleWithFakeTimers(mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID })));
    expect("error" in result).toBe(true);
    expect((result as { error: string }).error).toContain(`HTTP 503`);
    expect((result as { error: string }).error).toContain(`after ${CLOUDFLARE_MAX_ATTEMPTS} attempts`);
    await expectNoSecrets(result);
    expect(fake.callsTo(VERIFY_URL)).toBe(CLOUDFLARE_MAX_ATTEMPTS);
  });

  it("a network error on every attempt is an error, with no secret in it", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(ACCOUNTS_URL, ["network-error", "network-error", "network-error"]);
    const result = await settleWithFakeTimers(mediaStoreIdentity(env()));
    expect((result as { error: string }).error).toContain("could not reach Cloudflare to resolve account");
    await expectNoSecrets(result);
    expect(fake.callsTo(ACCOUNTS_URL)).toBe(CLOUDFLARE_MAX_ATTEMPTS);
  });

  it("a 403 is not retried, on either call", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(ACCOUNTS_URL, [403]);
    const accountsResult = await settleWithFakeTimers(mediaStoreIdentity(env()));
    expect("error" in accountsResult).toBe(true);
    expect(fake.callsTo(ACCOUNTS_URL)).toBe(1);
    expect(fake.callsTo(VERIFY_URL)).toBe(0);

    fake.scripts.set(VERIFY_URL, [403]);
    const verifyResult = await settleWithFakeTimers(mediaStoreIdentity(env()));
    expect((verifyResult as { error: string }).error).toContain("ACCOUNT-owned token");
    expect(fake.callsTo(VERIFY_URL)).toBe(1);
  });

  it("a 401 under the pinned account is not retried", async () => {
    const fake = new FakeCloudflare().install();
    fake.scripts.set(VERIFY_URL, [401]);
    const result = await settleWithFakeTimers(mediaStoreIdentity(env({ R2_EXPECTED_ACCOUNT_ID: ACCOUNT_ID })));
    expect("error" in result).toBe(true);
    expect(fake.callsTo(VERIFY_URL)).toBe(1);
  });
});
