// doubleyoup#1285 (hub planning/gateway-rebuild-cutover.md §6 PR 4): agent-cli-remove and
// agent-cli-event-key-install take the gateway cell-agent from the signed job, with the
// CELL_GATEWAY_AGENT_* Worker secrets as the fallback.
//
// Through the real POST /actuate route (signature, nonce, validator, actuator), with fetch captured:
//   - a job with the pair: the call goes to that URL with that token, and the secrets are not read;
//   - a job without the pair: the secrets are used, exactly as before; neither => ok:false, nothing sent;
//   - a half pair, a pair of bad grammar and any other key are refused, and nothing is sent;
//   - no detail, answer or request body repeats a token.

import { describe, it, expect, vi, afterEach, beforeAll } from "vitest";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import { canonicalizeDispatchJob, type DispatchJob } from "../src/dispatch-verify.js";
import { validateAgentCliEventKeyInstallParams, validateAgentCliRemoveParams } from "../src/dispatch-params-agent-cli.js";

interface Keypair {
  publicKeyPem: string;
  privateKey: CryptoKey;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function makeKeypair(): Promise<Keypair> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", pair.publicKey)) as ArrayBuffer);
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
  return { publicKeyPem, privateKey: pair.privateKey };
}

async function signJob(job: DispatchJob, privateKey: CryptoKey): Promise<string> {
  const canonical = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, canonical));
  return bytesToBase64(signature);
}

const ACCOUNT_ID = "acct_agency_1";
const CLIENT_SECRET = "client-secret-of-at-least-thirty-two-characters";
const CELL_ID = "ckcellid0123456789abcdef";
const SESSION_ID = "cksession0123456789abcdef";

const JOB_GATEWAY_URL = "https://cell-new-gw.agency.example";
const JOB_GATEWAY_TOKEN = "a".repeat(64);
const SECRET_GATEWAY_URL = "https://cell-old-gw.agency.example";
const SECRET_GATEWAY_TOKEN = "b".repeat(64);

const FREEZE_MS = Date.parse("2026-12-29T00:00:00.000Z");

let agencyKeys: Keypair;
let nonceCounter = 0;

beforeAll(async () => {
  agencyKeys = await makeKeypair();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const freshNonceStore = {
  idFromName: () => ({}),
  get: () => ({ consume: async () => "fresh" as const }),
} as unknown as Env["NONCE_STORE"];

/** An Env whose two gateway secret fields count each read, so a test can prove the secrets were not read. */
function envWithGatewaySecrets(secretReads: { count: number } | null): Env {
  const env: Env = {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: CLIENT_SECRET,
    DY_SIGNING_PUBLIC_KEY: agencyKeys.publicKeyPem,
    NONCE_STORE: freshNonceStore,
  };
  if (secretReads === null) {
    return env;
  }
  Object.defineProperty(env, "CELL_GATEWAY_AGENT_URL", {
    enumerable: true,
    get: () => {
      secretReads.count += 1;
      return SECRET_GATEWAY_URL;
    },
  });
  Object.defineProperty(env, "CELL_GATEWAY_AGENT_TOKEN", {
    enumerable: true,
    get: () => {
      secretReads.count += 1;
      return SECRET_GATEWAY_TOKEN;
    },
  });
  return env;
}

function nextNonce(): string {
  nonceCounter += 1;
  return nonceCounter.toString(16).padStart(32, "0");
}

async function actuate(op: string, params: Record<string, unknown>, env: Env): Promise<Response> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(FREEZE_MS));
  const job: DispatchJob = {
    op: op as DispatchJob["op"],
    params: JSON.stringify(params),
    accountId: ACCOUNT_ID,
    timestamp: new Date(FREEZE_MS).toISOString(),
    nonce: nextNonce(),
  };
  const signature = await signJob(job, agencyKeys.privateKey);
  const request = new Request("http://localhost/actuate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ job, signature }),
  });
  return worker.fetch(request, env);
}

interface CapturedRequest {
  url: string;
  auth: string | null;
  rawBody: string;
}

function captureGateway(): CapturedRequest[] {
  const captured: CapturedRequest[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    let url: string;
    if (typeof input === "string") {
      url = input;
    } else if (input instanceof URL) {
      url = input.toString();
    } else {
      url = input.url;
    }
    const rawBody = typeof init?.body === "string" ? init.body : "";
    captured.push({ url, auth: new Headers(init?.headers).get("authorization"), rawBody });
    const parsedBody = JSON.parse(rawBody) as Record<string, unknown>;
    // Echo the id the way the gateway cell-agent does.
    const answer: Record<string, unknown> = { ok: true };
    if (url.endsWith("/agent-cli-remove")) {
      answer.sessionId = parsedBody.sessionId;
      answer.removed = true;
    } else {
      answer.cellId = parsedBody.cellId;
    }
    return new Response(JSON.stringify(answer), { status: 200, headers: { "content-type": "application/json" } });
  });
  return captured;
}

interface WorkerResult {
  ok: boolean;
  op: string;
  detail?: string;
  removed?: boolean;
}

async function resultOf(response: Response): Promise<{ result: WorkerResult; text: string }> {
  expect(response.status).toBe(200);
  const text = await response.text();
  return { result: JSON.parse(text) as WorkerResult, text };
}

const JOB_PAIR = { gatewayAgentUrl: JOB_GATEWAY_URL, gatewayAgentToken: JOB_GATEWAY_TOKEN };

interface OpCase {
  op: "agent-cli-remove" | "agent-cli-event-key-install";
  endpoint: string;
  baseParams: Record<string, unknown>;
}

const OP_CASES: OpCase[] = [
  { op: "agent-cli-remove", endpoint: "/agent-cli-remove", baseParams: { slug: "acme", sessionId: SESSION_ID } },
  { op: "agent-cli-event-key-install", endpoint: "/agent-cli-event-key-install", baseParams: { cellId: CELL_ID } },
];

for (const opCase of OP_CASES) {
  describe(`${opCase.op}: which gateway`, () => {
    it("calls the job's gateway with the job's token and does not read the secrets", async () => {
      const captured = captureGateway();
      const secretReads = { count: 0 };
      const response = await actuate(opCase.op, { ...opCase.baseParams, ...JOB_PAIR }, envWithGatewaySecrets(secretReads));
      const { result, text } = await resultOf(response);
      expect(result.ok).toBe(true);
      expect(captured).toHaveLength(1);
      expect(captured[0].url).toBe(JOB_GATEWAY_URL + opCase.endpoint);
      expect(captured[0].auth).toBe(`Bearer ${JOB_GATEWAY_TOKEN}`);
      expect(secretReads.count).toBe(0);
      expect(captured[0].rawBody).not.toContain(JOB_GATEWAY_TOKEN);
      expect(text).not.toContain(JOB_GATEWAY_TOKEN);
    });

    it("uses the CELL_GATEWAY_AGENT_* secrets when the job has no pair, as before", async () => {
      const captured = captureGateway();
      const secretReads = { count: 0 };
      const response = await actuate(opCase.op, opCase.baseParams, envWithGatewaySecrets(secretReads));
      const { result } = await resultOf(response);
      expect(result.ok).toBe(true);
      expect(captured).toHaveLength(1);
      expect(captured[0].url).toBe(SECRET_GATEWAY_URL + opCase.endpoint);
      expect(captured[0].auth).toBe(`Bearer ${SECRET_GATEWAY_TOKEN}`);
      expect(secretReads.count).toBeGreaterThan(0);
    });

    it("answers ok:false and sends nothing with no pair and no secrets", async () => {
      const captured = captureGateway();
      const response = await actuate(opCase.op, opCase.baseParams, envWithGatewaySecrets(null));
      const { result } = await resultOf(response);
      expect(result.ok).toBe(false);
      expect(result.detail).toContain("nothing was sent");
      expect(captured).toHaveLength(0);
    });

    it("refuses a half pair and sends nothing", async () => {
      const captured = captureGateway();
      const urlOnly = await actuate(opCase.op, { ...opCase.baseParams, gatewayAgentUrl: JOB_GATEWAY_URL }, envWithGatewaySecrets({ count: 0 }));
      expect(urlOnly.status).toBeGreaterThanOrEqual(400);
      const tokenOnly = await actuate(opCase.op, { ...opCase.baseParams, gatewayAgentToken: JOB_GATEWAY_TOKEN }, envWithGatewaySecrets({ count: 0 }));
      expect(tokenOnly.status).toBeGreaterThanOrEqual(400);
      expect(captured).toHaveLength(0);
    });

    it("refuses a pair of bad grammar and sends nothing", async () => {
      const captured = captureGateway();
      const badPairs: Array<Record<string, unknown>> = [
        { gatewayAgentUrl: "http://cell-new-gw.agency.example", gatewayAgentToken: JOB_GATEWAY_TOKEN },
        { gatewayAgentUrl: JOB_GATEWAY_URL + "/path", gatewayAgentToken: JOB_GATEWAY_TOKEN },
        { gatewayAgentUrl: "https://10.0.0.5", gatewayAgentToken: JOB_GATEWAY_TOKEN },
        { gatewayAgentUrl: JOB_GATEWAY_URL, gatewayAgentToken: "short" },
        { gatewayAgentUrl: JOB_GATEWAY_URL, gatewayAgentToken: "A".repeat(64) },
        { gatewayAgentUrl: JOB_GATEWAY_URL, gatewayAgentToken: 12345 },
      ];
      for (const badPair of badPairs) {
        const response = await actuate(opCase.op, { ...opCase.baseParams, ...badPair }, envWithGatewaySecrets({ count: 0 }));
        expect(response.status).toBeGreaterThanOrEqual(400);
      }
      expect(captured).toHaveLength(0);
    });

    it("refuses any other key and sends nothing", async () => {
      const captured = captureGateway();
      const response = await actuate(opCase.op, { ...opCase.baseParams, ...JOB_PAIR, extra: "x" }, envWithGatewaySecrets({ count: 0 }));
      expect(response.status).toBeGreaterThanOrEqual(400);
      expect(captured).toHaveLength(0);
    });

    it("never repeats the job's token in a detail when the gateway rejects it", async () => {
      vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 401 }));
      const response = await actuate(opCase.op, { ...opCase.baseParams, ...JOB_PAIR }, envWithGatewaySecrets({ count: 0 }));
      const { result, text } = await resultOf(response);
      expect(result.ok).toBe(false);
      expect(result.detail).toContain("bearer auth failed");
      expect(text).not.toContain(JOB_GATEWAY_TOKEN);
    });
  });
}

describe("agent-cli validators: the gateway pair", () => {
  it("accepts the pair or no pair, and keeps the pair in the params", () => {
    const removeWith = validateAgentCliRemoveParams({ slug: "acme", sessionId: SESSION_ID, ...JOB_PAIR });
    expect(removeWith).toEqual({ ok: true, params: { slug: "acme", sessionId: SESSION_ID, ...JOB_PAIR } });
    const removeWithout = validateAgentCliRemoveParams({ slug: "acme", sessionId: SESSION_ID });
    expect(removeWithout).toEqual({ ok: true, params: { slug: "acme", sessionId: SESSION_ID } });
    const installWith = validateAgentCliEventKeyInstallParams({ cellId: CELL_ID, ...JOB_PAIR });
    expect(installWith).toEqual({ ok: true, params: { cellId: CELL_ID, ...JOB_PAIR } });
    const installWithout = validateAgentCliEventKeyInstallParams({ cellId: CELL_ID });
    expect(installWithout).toEqual({ ok: true, params: { cellId: CELL_ID } });
  });

  it("refuses a half pair, and no reason repeats the token", () => {
    const halfRemove = validateAgentCliRemoveParams({ slug: "acme", sessionId: SESSION_ID, gatewayAgentToken: JOB_GATEWAY_TOKEN });
    expect(halfRemove.ok).toBe(false);
    const halfInstall = validateAgentCliEventKeyInstallParams({ cellId: CELL_ID, gatewayAgentUrl: JOB_GATEWAY_URL });
    expect(halfInstall.ok).toBe(false);
    if (!halfRemove.ok) {
      expect(halfRemove.reason).not.toContain(JOB_GATEWAY_TOKEN);
    }
  });

  it("still refuses an unknown key", () => {
    expect(validateAgentCliRemoveParams({ slug: "acme", sessionId: SESSION_ID, other: 1 }).ok).toBe(false);
    expect(validateAgentCliEventKeyInstallParams({ cellId: CELL_ID, other: 1 }).ok).toBe(false);
  });
});
