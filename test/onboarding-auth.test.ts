// agency-orchestrator#79: POST /validate, GET /whoami and POST /complete need proof (the setup secret
// or a signed control-plane job) and share one per-Worker rate limit. A refused request must make NO
// outbound call: no validator probe, no S3 write probe, no call to the app.

import { describe, it, expect, vi, afterEach } from "vitest";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import { type DispatchJob, canonicalizeDispatchJob } from "../src/dispatch-verify.js";
import { DISPATCH_PROOF_HEADER, ONBOARDING_RATE_LIMIT_PER_MINUTE, setupSecretMatches } from "../src/onboarding-auth.js";

const SETUP_SECRET = "0123456789abcdef0123456789abcdef-setup";

const ONBOARDING_ROUTES: Array<{ method: string; path: string }> = [
  { method: "POST", path: "/validate" },
  { method: "GET", path: "/whoami" },
  { method: "POST", path: "/complete" },
];

interface StubCalls {
  consumedNonces: string[];
  rateCounts: number;
}

// A stand-in NONCE_STORE: nonces are single-use, and the rate window allows `rateLimitAllows` requests.
function stubNonceStore(calls: StubCalls, rateLimitAllows = Number.POSITIVE_INFINITY): Env["NONCE_STORE"] {
  const spentNonces = new Set<string>();
  return {
    idFromName: (name: string) => name,
    get: () => ({
      consume: async (nonce: string) => {
        calls.consumedNonces.push(nonce);
        if (spentNonces.has(nonce)) {
          return "replay" as const;
        }
        spentNonces.add(nonce);
        return "fresh" as const;
      },
      countRequest: async () => {
        calls.rateCounts += 1;
        if (calls.rateCounts > rateLimitAllows) {
          return { allowed: false as const, retryAfterMs: 42_000 };
        }
        return { allowed: true as const };
      },
    }),
  } as unknown as Env["NONCE_STORE"];
}

function envWith(overrides: Partial<Env>, calls: StubCalls): Env {
  return {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: "secret-xyz",
    DY_SETUP_SECRET: SETUP_SECRET,
    // Configured credentials, so an unguarded handler WOULD call out (and name the bucket/project).
    S3_ACCESS_KEY_ID: "AKIAEXAMPLE",
    S3_SECRET_ACCESS_KEY: "example-secret",
    S3_BUCKET: "example-agency-bucket",
    S3_REGION: "auto",
    S3_ENDPOINT: "https://s3.example.test",
    STRIPE_SECRET_KEY: "sk_test_example",
    NONCE_STORE: stubNonceStore(calls),
    ...overrides,
  };
}

function freshCalls(): StubCalls {
  return { consumedNonces: [], rateCounts: 0 };
}

function routeRequest(method: string, path: string, headers: Record<string, string> = {}): Request {
  return new Request(`https://worker.example.test${path}`, { method, headers });
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function makeKeypair(): Promise<{ publicKeyPem: string; privateKey: CryptoKey }> {
  const keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", keyPair.publicKey)) as ArrayBuffer);
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
  return { publicKeyPem, privateKey: keyPair.privateKey };
}

async function signedProofHeader(job: DispatchJob, privateKey: CryptoKey): Promise<string> {
  const canonical = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, canonical));
  const envelope = JSON.stringify({ job, signature: bytesToBase64(signature) });
  return bytesToBase64(new TextEncoder().encode(envelope));
}

function proofJob(nonce: string): DispatchJob {
  return {
    op: "cloudrun-service-get",
    params: "{}",
    accountId: "acct-example",
    timestamp: new Date().toISOString(),
    nonce,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("onboarding routes refuse a caller without proof", () => {
  for (const route of ONBOARDING_ROUTES) {
    it(`${route.method} ${route.path} without proof: 401 and no outbound fetch`, async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const calls = freshCalls();
      const response = await worker.fetch(routeRequest(route.method, route.path), envWith({}, calls));

      expect(response.status).toBe(401);
      expect(fetchSpy).not.toHaveBeenCalled();
      // Refused before the rate counter: an unproven caller cannot burn the operator's window.
      expect(calls.rateCounts).toBe(0);
      const bodyText = await response.text();
      expect(bodyText).not.toContain("example-agency-bucket");
      expect(bodyText).not.toContain("acct-example");
    });

    it(`${route.method} ${route.path} with a wrong setup secret: 401 and no outbound fetch`, async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(
        routeRequest(route.method, route.path, { authorization: `Bearer ${SETUP_SECRET}-wrong` }),
        envWith({}, freshCalls()),
      );
      expect(response.status).toBe(401);
      expect(fetchSpy).not.toHaveBeenCalled();
    });
  }

  it("refuses the setup-secret proof while DY_SETUP_SECRET is unset or too short", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const shortSecret = "too-short";
    const unset = await worker.fetch(
      routeRequest("POST", "/validate", { authorization: `Bearer ${shortSecret}` }),
      envWith({ DY_SETUP_SECRET: undefined }, freshCalls()),
    );
    const tooShort = await worker.fetch(
      routeRequest("POST", "/validate", { authorization: `Bearer ${shortSecret}` }),
      envWith({ DY_SETUP_SECRET: shortSecret }, freshCalls()),
    );
    expect(unset.status).toBe(401);
    expect(tooShort.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refuses a malformed signed-job header", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(
      routeRequest("POST", "/validate", { [DISPATCH_PROOF_HEADER]: "not base64 json !!" }),
      envWith({}, freshCalls()),
    );
    expect(response.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("onboarding routes accept a caller with proof", () => {
  it("POST /validate with the setup secret runs the validators", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 403 }));
    const calls = freshCalls();
    const response = await worker.fetch(
      routeRequest("POST", "/validate", { authorization: `Bearer ${SETUP_SECRET}` }),
      envWith({}, calls),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; s3: { ok: boolean } };
    expect(typeof body.ok).toBe("boolean");
    expect(body.s3).toBeDefined();
    expect(fetchSpy).toHaveBeenCalled();
    expect(calls.rateCounts).toBe(1);
  });

  it("POST /validate with a signed job runs once; the same job again is refused", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 403 }));
    const keypair = await makeKeypair();
    const calls = freshCalls();
    const env = envWith({ DY_SETUP_SECRET: undefined, DY_SIGNING_PUBLIC_KEY: keypair.publicKeyPem }, calls);
    const header = await signedProofHeader(proofJob("nonce-onboarding-1"), keypair.privateKey);

    const first = await worker.fetch(routeRequest("POST", "/validate", { [DISPATCH_PROOF_HEADER]: header }), env);
    const replay = await worker.fetch(routeRequest("POST", "/validate", { [DISPATCH_PROOF_HEADER]: header }), env);

    expect(first.status).toBe(200);
    expect(replay.status).toBe(401);
    expect(calls.consumedNonces).toEqual(["nonce-onboarding-1", "nonce-onboarding-1"]);
  });

  it("refuses a job signed by another key", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const trustedKeypair = await makeKeypair();
    const otherKeypair = await makeKeypair();
    const env = envWith({ DY_SIGNING_PUBLIC_KEY: trustedKeypair.publicKeyPem }, freshCalls());
    const header = await signedProofHeader(proofJob("nonce-onboarding-2"), otherKeypair.privateKey);

    const response = await worker.fetch(routeRequest("GET", "/whoami", { [DISPATCH_PROOF_HEADER]: header }), env);

    expect(response.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("onboarding rate limit", () => {
  it("answers 429 with retry-after and no outbound fetch once the per-Worker window is full", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 403 }));
    const calls = freshCalls();
    const env = envWith({ NONCE_STORE: stubNonceStore(calls, 1) }, calls);
    const proven = { authorization: `Bearer ${SETUP_SECRET}` };

    const allowed = await worker.fetch(routeRequest("POST", "/validate", proven), env);
    expect(allowed.status).toBe(200);
    fetchSpy.mockClear();

    const limited = await worker.fetch(routeRequest("GET", "/whoami", proven), env);
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("42");
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(ONBOARDING_RATE_LIMIT_PER_MINUTE).toBeGreaterThan(0);
  });
});

describe("setupSecretMatches", () => {
  it("matches only the exact secret", async () => {
    expect(await setupSecretMatches(SETUP_SECRET, SETUP_SECRET)).toBe(true);
    expect(await setupSecretMatches(`${SETUP_SECRET}x`, SETUP_SECRET)).toBe(false);
    expect(await setupSecretMatches("", SETUP_SECRET)).toBe(false);
  });
});
