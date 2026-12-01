// agency-orchestrator#67 — the platform-owned Drive token broker (src/drive-broker.ts).
//
// What these tests pin:
//   - a request must be ed25519-signed by the configured platform key, name the configured platform identity, be
//     fresh, and use a new nonce; anything else gets no token;
//   - the caller can not pick the scope, the service account, a subject or the destination (an extra field fails);
//   - a missing secret or var is a 503 that names what is missing, never a token;
//   - the Google token is minted for the pinned service account and scope, cached, and refreshed before it expires;
//   - no failure, log line or answer leaks the private key, the JWT assertion or a Google response body;
//   - the agency Worker (src/index.ts, wrangler.toml) has no route or binding of the broker.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
// @ts-ignore (see test/hub58-ops.test.ts for why this is ignored)
import rawAgencyWranglerToml from "../wrangler.toml?raw";
// @ts-ignore
import rawBrokerWranglerToml from "../wrangler.drive-broker.toml?raw";
// @ts-ignore
import rawAgencyIndexSource from "../src/index.ts?raw";
import broker, {
  DRIVE_BROKER_FRESHNESS_SECONDS,
  DRIVE_BROKER_MIN_TOKEN_REMAINING_SECONDS,
  resetDriveBrokerTokenCache,
  type DriveBrokerEnv,
} from "../src/drive-broker.js";

const NOW = Date.parse("2026-12-01T10:00:00.000Z");
const PLATFORM_IDENTITY = "platform-backup-runner";
const SERVICE_ACCOUNT = "drive-backup@example-project.iam.gserviceaccount.com";
const SHARED_DRIVE_ID = "0AExampleSharedDriveId";
const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive";
const GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token";
const GOOGLE_ACCESS_TOKEN = "ya29.google-access-token-for-the-runner";
const GOOGLE_ERROR_BODY_SECRET = "google-error-body-must-not-be-echoed";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function pem(label: string, der: ArrayBuffer): string {
  return `-----BEGIN ${label}-----\n${bytesToBase64(new Uint8Array(der))}\n-----END ${label}-----\n`;
}

interface PlatformKeypair {
  publicKeyPem: string;
  privateKey: CryptoKey;
}

async function makePlatformKeypair(): Promise<PlatformKeypair> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = (await crypto.subtle.exportKey("spki", pair.publicKey)) as ArrayBuffer;
  return { publicKeyPem: pem("PUBLIC KEY", spki), privateKey: pair.privateKey };
}

async function makeGooglePrivateKeyPem(): Promise<string> {
  const pair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = (await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer;
  return pem("PRIVATE KEY", pkcs8);
}

let platform: PlatformKeypair;
let otherKeypair: PlatformKeypair;
let googlePrivateKeyPem: string;

class FakeNonceStore {
  seen = new Set<string>();
  consume(nonce: string, _notAfterMs: number): "fresh" | "replay" {
    if (this.seen.has(nonce)) {
      return "replay";
    }
    this.seen.add(nonce);
    return "fresh";
  }
}

function brokerEnv(overrides: Partial<DriveBrokerEnv> = {}, nonceStore = new FakeNonceStore()): DriveBrokerEnv {
  const namespace = { idFromName: (name: string) => name, get: () => nonceStore };
  return {
    DRIVE_BROKER_NONCE_STORE: namespace,
    DRIVE_BROKER_PLATFORM_IDENTITY: PLATFORM_IDENTITY,
    DRIVE_BROKER_PLATFORM_PUBLIC_KEY: platform.publicKeyPem,
    DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT: SERVICE_ACCOUNT,
    DRIVE_BROKER_DRIVE_SCOPE: DRIVE_SCOPE,
    DRIVE_BROKER_SHARED_DRIVE_ID: SHARED_DRIVE_ID,
    DRIVE_BROKER_FOLDER_ID: "",
    DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY: JSON.stringify({
      type: "service_account",
      client_email: SERVICE_ACCOUNT,
      private_key: googlePrivateKeyPem,
      // A tampered token_uri must be ignored: the broker pins Google's own.
      token_uri: "https://attacker.example/token",
    }),
    ...overrides,
  } as unknown as DriveBrokerEnv;
}

let nonceCounter = 0;
function freshNonce(): string {
  nonceCounter += 1;
  return `nonce-${String(nonceCounter).padStart(12, "0")}`;
}

function requestFields(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    purpose: "drive-backup-token",
    issuer: PLATFORM_IDENTITY,
    timestamp: new Date(NOW).toISOString(),
    nonce: freshNonce(),
    ...overrides,
  };
}

async function signedBody(fields: Record<string, unknown>, signer: CryptoKey = platform.privateKey): Promise<string> {
  const requestText = JSON.stringify(fields);
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signer, new TextEncoder().encode(requestText)));
  return JSON.stringify({ request: requestText, signature: bytesToBase64(signature) });
}

async function callBroker(body: string, env: DriveBrokerEnv): Promise<{ status: number; json: Record<string, unknown>; text: string }> {
  const request = new Request("https://drive-broker.example.workers.dev/v1/token", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
  });
  const response = await broker.fetch(request, env);
  const text = await response.text();
  return { status: response.status, json: JSON.parse(text) as Record<string, unknown>, text };
}

interface GoogleCall {
  url: string;
  form: URLSearchParams;
}

function installGoogle(reply: () => Response): GoogleCall[] {
  const calls: GoogleCall[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    calls.push({ url, form: new URLSearchParams(String(init?.body ?? "")) });
    return reply();
  });
  return calls;
}

function googleOk(expiresIn = 3599): Response {
  return new Response(JSON.stringify({ access_token: GOOGLE_ACCESS_TOKEN, expires_in: expiresIn, token_type: "Bearer" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

function decodeJwtPart(part: string): Record<string, unknown> {
  const base64 = part.replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(atob(base64)) as Record<string, unknown>;
}

let loggedLines: string[] = [];

function expectNoBrokerSecrets(text: string): void {
  expect(text).not.toContain(GOOGLE_ACCESS_TOKEN);
  expect(text).not.toContain(googlePrivateKeyPem.split("\n")[1].slice(0, 40));
  expect(text).not.toContain(GOOGLE_ERROR_BODY_SECRET);
  expect(text).not.toContain("assertion");
}

beforeEach(async () => {
  if (platform === undefined) {
    platform = await makePlatformKeypair();
    otherKeypair = await makePlatformKeypair();
    googlePrivateKeyPem = await makeGooglePrivateKeyPem();
  }
  resetDriveBrokerTokenCache();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
  loggedLines = [];
  vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => {
    loggedLines.push(parts.map(String).join(" "));
  });
  vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => {
    loggedLines.push(parts.map(String).join(" "));
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("agency-orchestrator#67 drive broker: a signed, fresh, single-use request gets a pinned token", () => {
  it("answers v1 with the token and the pinned facts, minted for the pinned service account and scope", async () => {
    const calls = installGoogle(() => googleOk());
    const result = await callBroker(await signedBody(requestFields()), brokerEnv());
    expect(result.status).toBe(200);
    expect(result.json).toEqual({
      v: 1,
      ok: true,
      accessToken: GOOGLE_ACCESS_TOKEN,
      tokenType: "Bearer",
      expiresAt: new Date(NOW + 3599 * 1000).toISOString(),
      serviceAccount: SERVICE_ACCOUNT,
      scope: DRIVE_SCOPE,
      sharedDriveId: SHARED_DRIVE_ID,
      folderId: null,
    });
    expect(calls.length).toBe(1);
    expect(calls[0].url).toBe(GOOGLE_TOKEN_URI);
    expect(calls[0].form.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const assertionParts = (calls[0].form.get("assertion") ?? "").split(".");
    expect(decodeJwtPart(assertionParts[0])).toEqual({ alg: "RS256", typ: "JWT" });
    const claims = decodeJwtPart(assertionParts[1]);
    expect(claims).toMatchObject({ iss: SERVICE_ACCOUNT, scope: DRIVE_SCOPE, aud: GOOGLE_TOKEN_URI });
    expect(claims).not.toHaveProperty("sub");
    for (const line of loggedLines) {
      expectNoBrokerSecrets(line);
    }
  });

  it("returns the configured folder id when one is set", async () => {
    installGoogle(() => googleOk());
    const result = await callBroker(await signedBody(requestFields()), brokerEnv({ DRIVE_BROKER_FOLDER_ID: "folder-123" }));
    expect(result.json).toMatchObject({ ok: true, folderId: "folder-123" });
  });

  it("accepts the NEXT platform key during a rotation", async () => {
    installGoogle(() => googleOk());
    const env = brokerEnv({ DRIVE_BROKER_PLATFORM_PUBLIC_KEY_NEXT: otherKeypair.publicKeyPem });
    const result = await callBroker(await signedBody(requestFields(), otherKeypair.privateKey), env);
    expect(result.status).toBe(200);
  });
});

describe("agency-orchestrator#67 drive broker: refusals get no token", () => {
  it("refuses a signature by another key (401), and mints nothing", async () => {
    const calls = installGoogle(() => googleOk());
    const result = await callBroker(await signedBody(requestFields(), otherKeypair.privateKey), brokerEnv());
    expect(result.status).toBe(401);
    expect(result.json).toMatchObject({ v: 1, ok: false, error: "unverified" });
    expect(calls.length).toBe(0);
  });

  it("refuses a request whose bytes were changed after signing", async () => {
    const calls = installGoogle(() => googleOk());
    const body = JSON.parse(await signedBody(requestFields())) as { request: string; signature: string };
    body.request = body.request.replace(PLATFORM_IDENTITY, "platform-backup-runneR");
    const result = await callBroker(JSON.stringify(body), brokerEnv());
    expect(result.status).toBe(401);
    expect(calls.length).toBe(0);
  });

  it("refuses a wrong identity, even with a valid signature", async () => {
    const calls = installGoogle(() => googleOk());
    const result = await callBroker(await signedBody(requestFields({ issuer: "some-agency" })), brokerEnv());
    expect(result.status).toBe(401);
    expect(result.json).toMatchObject({ error: "wrong-identity" });
    expect(calls.length).toBe(0);
  });

  it("refuses an expired request and one from the future", async () => {
    const calls = installGoogle(() => googleOk());
    const tooOld = new Date(NOW - (DRIVE_BROKER_FRESHNESS_SECONDS + 1) * 1000).toISOString();
    const old = await callBroker(await signedBody(requestFields({ timestamp: tooOld })), brokerEnv());
    expect(old.status).toBe(401);
    expect(old.json).toMatchObject({ error: "expired" });
    const tooNew = new Date(NOW + (DRIVE_BROKER_FRESHNESS_SECONDS + 1) * 1000).toISOString();
    const future = await callBroker(await signedBody(requestFields({ timestamp: tooNew })), brokerEnv());
    expect(future.json).toMatchObject({ error: "expired" });
    expect(calls.length).toBe(0);
  });

  it("refuses a replayed request: the same signed bytes work once", async () => {
    installGoogle(() => googleOk());
    const nonceStore = new FakeNonceStore();
    const body = await signedBody(requestFields());
    const first = await callBroker(body, brokerEnv({}, nonceStore));
    expect(first.status).toBe(200);
    const replayed = await callBroker(body, brokerEnv({}, nonceStore));
    expect(replayed.status).toBe(401);
    expect(replayed.json).toMatchObject({ ok: false, error: "replay" });
    expect(replayed.text).not.toContain(GOOGLE_ACCESS_TOKEN);
  });

  it("refuses a caller-chosen scope, identity, subject or destination (unknown fields), before spending the nonce", async () => {
    const calls = installGoogle(() => googleOk());
    const nonceStore = new FakeNonceStore();
    const extras = [
      { scope: "https://www.googleapis.com/auth/cloud-platform" },
      { serviceAccount: "other@example-project.iam.gserviceaccount.com" },
      { sub: "someone@example.com" },
      { sharedDriveId: "0AnotherDrive" },
      { folderId: "folder-x" },
    ];
    for (const extra of extras) {
      const result = await callBroker(await signedBody(requestFields(extra)), brokerEnv({}, nonceStore));
      expect(result.status).toBe(400);
      expect(result.json).toMatchObject({ ok: false, error: "invalid-request" });
    }
    expect(calls.length).toBe(0);
    expect(nonceStore.seen.size).toBe(0);
  });

  it("refuses a wrong version, purpose or nonce shape, and a malformed body", async () => {
    installGoogle(() => googleOk());
    for (const override of [{ v: 2 }, { purpose: "other" }, { nonce: "short" }, { nonce: "has spaces in it!!!!" }]) {
      const result = await callBroker(await signedBody(requestFields(override)), brokerEnv());
      expect(result.status).toBe(400);
    }
    expect((await callBroker("not json", brokerEnv())).status).toBe(400);
    expect((await callBroker(JSON.stringify({ request: "{}" }), brokerEnv())).status).toBe(400);
    expect((await callBroker("x".repeat(9000), brokerEnv())).status).toBe(413);
  });

  it("answers 503 not-configured, naming what is missing and no value, for each missing secret or var", async () => {
    const calls = installGoogle(() => googleOk());
    const required = [
      "DRIVE_BROKER_PLATFORM_IDENTITY",
      "DRIVE_BROKER_PLATFORM_PUBLIC_KEY",
      "DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT",
      "DRIVE_BROKER_DRIVE_SCOPE",
      "DRIVE_BROKER_SHARED_DRIVE_ID",
      "DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY",
    ] as const;
    for (const name of required) {
      const result = await callBroker(await signedBody(requestFields()), brokerEnv({ [name]: "" }));
      expect(result.status).toBe(503);
      expect(result.json).toMatchObject({ ok: false, error: "not-configured" });
      expect(String(result.json.detail)).toContain(name);
      expectNoBrokerSecrets(result.text);
    }
    expect(calls.length).toBe(0);
  });

  it("refuses a pinned scope outside the Drive allowlist, and a key of another service account", async () => {
    const calls = installGoogle(() => googleOk());
    const wideScope = await callBroker(
      await signedBody(requestFields()),
      brokerEnv({ DRIVE_BROKER_DRIVE_SCOPE: "https://www.googleapis.com/auth/cloud-platform" }),
    );
    expect(wideScope.status).toBe(503);
    const otherAccount = await callBroker(
      await signedBody(requestFields()),
      brokerEnv({ DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT: "other@example-project.iam.gserviceaccount.com" }),
    );
    expect(otherAccount.status).toBe(503);
    expect(otherAccount.text).not.toContain(googlePrivateKeyPem.split("\n")[1].slice(0, 40));
    expect(calls.length).toBe(0);
  });

  it("a Google failure is redacted: the status and OAuth error code, never the body or the assertion", async () => {
    installGoogle(
      () =>
        new Response(JSON.stringify({ error: "invalid_grant", error_description: GOOGLE_ERROR_BODY_SECRET }), {
          status: 400,
          headers: { "content-type": "application/json" },
        }),
    );
    const result = await callBroker(await signedBody(requestFields()), brokerEnv());
    expect(result.status).toBe(502);
    expect(result.json).toMatchObject({ ok: false, error: "google-token-failed" });
    expect(String(result.json.detail)).toContain("HTTP 400 (invalid_grant)");
    expectNoBrokerSecrets(result.text);
    expect(loggedLines.length).toBeGreaterThan(0);
    for (const line of loggedLines) {
      expectNoBrokerSecrets(line);
    }
  });

  it("a Google answer without a token or expiry is a failure, not a success", async () => {
    installGoogle(() => new Response(JSON.stringify({ access_token: GOOGLE_ACCESS_TOKEN }), { status: 200 }));
    const result = await callBroker(await signedBody(requestFields()), brokerEnv());
    expect(result.status).toBe(502);
    expectNoBrokerSecrets(result.text);
  });
});

describe("agency-orchestrator#67 drive broker: token refresh", () => {
  it("reuses a cached token while it has enough time left, and mints a new one before it runs out", async () => {
    const calls = installGoogle(() => googleOk(3600));
    const env = brokerEnv();
    expect((await callBroker(await signedBody(requestFields()), env)).status).toBe(200);
    vi.setSystemTime(NOW + 30 * 60 * 1000);
    const cached = await callBroker(await signedBody(requestFields({ timestamp: new Date(Date.now()).toISOString() })), env);
    expect(cached.json).toMatchObject({ ok: true, expiresAt: new Date(NOW + 3600 * 1000).toISOString() });
    expect(calls.length).toBe(1);

    // Less than DRIVE_BROKER_MIN_TOKEN_REMAINING_SECONDS left: the broker refreshes.
    vi.setSystemTime(NOW + (3600 - DRIVE_BROKER_MIN_TOKEN_REMAINING_SECONDS + 1) * 1000);
    const refreshed = await callBroker(await signedBody(requestFields({ timestamp: new Date(Date.now()).toISOString() })), env);
    expect(refreshed.json).toMatchObject({ ok: true, expiresAt: new Date(Date.now() + 3600 * 1000).toISOString() });
    expect(calls.length).toBe(2);
  });

  it("does not reuse a token after the service-account key changes", async () => {
    const calls = installGoogle(() => googleOk(3600));
    expect((await callBroker(await signedBody(requestFields()), brokerEnv())).status).toBe(200);
    const rotatedPem = await makeGooglePrivateKeyPem();
    const rotated = brokerEnv({
      DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY: JSON.stringify({ client_email: SERVICE_ACCOUNT, private_key: rotatedPem }),
    });
    expect((await callBroker(await signedBody(requestFields()), rotated)).status).toBe(200);
    expect(calls.length).toBe(2);
  });

  it("a failed refresh hands out no stale token", async () => {
    let fail = false;
    installGoogle(() => (fail ? new Response("{}", { status: 500 }) : googleOk(3600)));
    const env = brokerEnv();
    expect((await callBroker(await signedBody(requestFields()), env)).status).toBe(200);
    fail = true;
    vi.setSystemTime(NOW + 3590 * 1000);
    const result = await callBroker(await signedBody(requestFields({ timestamp: new Date(Date.now()).toISOString() })), env);
    expect(result.status).toBe(502);
    expect(result.text).not.toContain(GOOGLE_ACCESS_TOKEN);
  });
});

describe("agency-orchestrator#67 drive broker: separate from the agency Worker", () => {
  const agencyToml = rawAgencyWranglerToml as string;
  const brokerToml = rawBrokerWranglerToml as string;
  const agencyIndex = rawAgencyIndexSource as string;

  it("the agency Worker config and entry carry no broker binding, var, secret or import", () => {
    expect(agencyToml).not.toContain("DRIVE_BROKER");
    expect(agencyToml).not.toContain("drive-broker");
    expect(agencyIndex).not.toContain("drive-broker");
    expect(agencyIndex).not.toContain("DRIVE_BROKER");
  });

  it("the broker config has its own entry, name and nonce binding, and commits no deployment-specific value", () => {
    expect(brokerToml).toMatch(/^main = "src\/drive-broker.ts"$/m);
    expect(brokerToml).toMatch(/^name = "doubleyoup-drive-broker"$/m);
    expect(brokerToml).toMatch(/name = "DRIVE_BROKER_NONCE_STORE"/);
    expect(brokerToml).toMatch(/^DRIVE_BROKER_PLATFORM_IDENTITY = ""$/m);
    expect(brokerToml).toMatch(/^DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT = ""$/m);
    expect(brokerToml).toMatch(/^DRIVE_BROKER_SHARED_DRIVE_ID = ""$/m);
    expect(brokerToml).not.toMatch(/^account_id/m);
    expect(brokerToml).not.toContain("PRIVATE KEY");
  });

  it("GET /health answers, and any other route is a 404 without a token", async () => {
    const env = brokerEnv();
    const health = await broker.fetch(new Request("https://drive-broker.example.workers.dev/health"), env);
    expect(health.status).toBe(200);
    const other = await broker.fetch(new Request("https://drive-broker.example.workers.dev/actuate", { method: "POST" }), env);
    expect(other.status).toBe(404);
  });
});
