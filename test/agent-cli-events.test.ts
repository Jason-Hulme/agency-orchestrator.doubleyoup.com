// agency-orchestrator#129 (hub planning/64 §6.2, §9): the signed agent-cli event routes and the two agent-cli ops.
//
// What these tests pin, through the real Worker fetch handler with fetch captured:
//   - a valid login, save and end is forwarded byte for byte to app's /api/agency/agent-cli-<action> with the
//     Worker's own bearer token, and app's answer comes back as it is;
//   - a bad signature, a signature of another action, a body naming another cell, a time outside the window and a
//     replayed nonce are refused with no app call; the nonce store instance is the cell's own;
//   - after a DY_CLIENT_SECRET rotation an old-key event is refused with "event key mismatch" and the cell id, and
//     agent-cli-event-key-install pushes the key of the new secret, which then verifies;
//   - the op validators refuse unknown params with the app twin reasons;
//   - no log line carries the body, a file, the MAC or the key.

import { describe, it, expect, vi, afterEach, beforeAll, beforeEach } from "vitest";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import { canonicalizeDispatchJob, type DispatchJob } from "../src/dispatch-verify.js";
import { _resetTokenCacheForTests } from "../src/app-client.js";
import { agentCliEventMac, deriveAgentCliEventKey, type AgentCliAction } from "../src/agent-cli-events.js";
import { validateAgentCliEventKeyInstallParams, validateAgentCliRemoveParams } from "../src/dispatch-params-agent-cli.js";

// ── fixtures ────────────────────────────────────────────────────────────────────────────────────

const APP_BASE_URL = "https://app.example.test";
const APP_ACCESS_TOKEN = "worker-own-app-token";
const CLIENT_SECRET = "s".repeat(43);
const ROTATED_CLIENT_SECRET = "r".repeat(43);
const CELL_A = "cella0000000000000001";
const CELL_B = "cellb0000000000000002";
const WORKER_ORIGIN = "https://agency-worker.example.workers.dev";
const GATEWAY_URL = "https://gateway.agency.example";
const GATEWAY_TOKEN = "g".repeat(64);
const ACCOUNT_ID = "acct_agency_1";
const FREEZE_MS = Date.parse("2026-12-08T00:00:00.000Z");
const NOW_SECONDS = Math.floor(FREEZE_MS / 1000);
// A file text that must never reach a log line.
const SECRET_FILE_TEXT = "PRIVATE-SETTINGS-DO-NOT-LOG";

// ── a nonce store namespace that remembers spent nonces per instance name ─────────────────────

interface FakeNonceNamespace {
  namespace: Env["NONCE_STORE"];
  instanceNames: string[];
}

function fakeNonceNamespace(): FakeNonceNamespace {
  const spentByName = new Map<string, Set<string>>();
  const instanceNames: string[] = [];
  const namespace = {
    idFromName: (name: string) => ({ name }),
    get: (id: { name: string }) => {
      instanceNames.push(id.name);
      return {
        consume: async (nonce: string) => {
          let spent = spentByName.get(id.name);
          if (spent === undefined) {
            spent = new Set();
            spentByName.set(id.name, spent);
          }
          if (spent.has(nonce)) {
            return "replay" as const;
          }
          spent.add(nonce);
          return "fresh" as const;
        },
      };
    },
  } as unknown as Env["NONCE_STORE"];
  return { namespace, instanceNames };
}

let nonceStore: FakeNonceNamespace;
let nonceCounter = 0;

function agencyEnv(overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL,
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: CLIENT_SECRET,
    NONCE_STORE: nonceStore.namespace,
    ...overrides,
  };
}

function nextNonce(): string {
  nonceCounter += 1;
  return `nonce${nonceCounter.toString(16).padStart(24, "0")}`;
}

// ── fetch capture ───────────────────────────────────────────────────────────────────────────────

interface CapturedRequest {
  url: string;
  auth: string | null;
  rawBody: string;
}

function captureFetch(replyFor: (request: CapturedRequest) => Response): CapturedRequest[] {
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
    if (url.endsWith("/oauth/token")) {
      return jsonReply({ access_token: APP_ACCESS_TOKEN, expires_in: 3600 });
    }
    const rawBody = typeof init?.body === "string" ? init.body : "";
    const request: CapturedRequest = { url, auth: new Headers(init?.headers).get("authorization"), rawBody };
    captured.push(request);
    return replyFor(request);
  });
  return captured;
}

function jsonReply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/** Every console line the Worker writes during a test, joined, for the "never log a body" checks. */
function captureLogs(): string[] {
  const lines: string[] = [];
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      lines.push(args.map((arg) => String(arg)).join(" "));
    });
  }
  return lines;
}

// ── events ──────────────────────────────────────────────────────────────────────────────────────

function loginBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    cellId: CELL_A,
    slug: "acme",
    fingerprint: "SHA256:" + "f".repeat(43),
    pid: 4242,
    bootId: "0f0e0d0c-0b0a-0908-0706-050403020100",
    time: NOW_SECONDS,
    nonce: nextNonce(),
    ...overrides,
  };
}

function saveBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    cellId: CELL_A,
    sessionId: "sess0000000000000001",
    tools: [{ tool: "claude", baseVersion: 3, files: [{ path: "settings.json", content: btoa(SECRET_FILE_TEXT) }] }],
    time: NOW_SECONDS,
    nonce: nextNonce(),
    ...overrides,
  };
}

async function signedEventRequest(
  action: AgentCliAction,
  body: Record<string, unknown>,
  options: { secret?: string; keyCellId?: string; macAction?: AgentCliAction; signature?: string | null } = {},
): Promise<{ request: Request; rawBody: string; mac: string }> {
  const rawBody = JSON.stringify(body);
  const keyCellId = options.keyCellId ?? (body.cellId as string);
  const key = await deriveAgentCliEventKey(options.secret ?? CLIENT_SECRET, keyCellId);
  const mac = await agentCliEventMac(key, options.macAction ?? action, rawBody);
  const headers: Record<string, string> = { "content-type": "application/json" };
  let signature: string | null = mac;
  if (options.signature !== undefined) {
    signature = options.signature;
  }
  if (signature !== null) {
    headers["x-dy-agent-cli-signature"] = signature;
  }
  const request = new Request(`${WORKER_ORIGIN}/agent-cli/${action}`, { method: "POST", headers, body: rawBody });
  return { request, rawBody, mac };
}

beforeAll(() => {
  nonceCounter = 0;
});

beforeEach(() => {
  nonceStore = fakeNonceNamespace();
  _resetTokenCacheForTests();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(FREEZE_MS));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("agent-cli event routes: a valid event is forwarded", () => {
  it("forwards a login byte for byte with the Worker's own token and returns app's answer", async () => {
    const appAnswer = { sessionId: "sess0000000000000001", tools: [] };
    const captured = captureFetch(() => jsonReply(appAnswer));
    const { request, rawBody } = await signedEventRequest("login", loginBody());

    const response = await worker.fetch(request, agencyEnv());

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(appAnswer);
    expect(captured).toHaveLength(1);
    expect(captured[0].url).toBe(`${APP_BASE_URL}/api/agency/agent-cli-login`);
    expect(captured[0].auth).toBe(`Bearer ${APP_ACCESS_TOKEN}`);
    expect(captured[0].rawBody).toBe(rawBody);
    expect(nonceStore.instanceNames).toEqual([CELL_A]);
  });

  it("forwards save and end to their own app routes", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));

    const save = await signedEventRequest("save", saveBody());
    expect((await worker.fetch(save.request, agencyEnv())).status).toBe(200);
    const end = await signedEventRequest("end", saveBody());
    expect((await worker.fetch(end.request, agencyEnv())).status).toBe(200);

    expect(captured.map((request) => request.url)).toEqual([
      `${APP_BASE_URL}/api/agency/agent-cli-save`,
      `${APP_BASE_URL}/api/agency/agent-cli-end`,
    ]);
  });

  it("passes an app refusal through with its status", async () => {
    captureFetch(() => jsonReply({ error: "invalid_request" }, 400));
    const { request } = await signedEventRequest("login", loginBody());

    const response = await worker.fetch(request, agencyEnv());

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("uses one nonce store instance per cell", async () => {
    captureFetch(() => jsonReply({ ok: true }));
    const env = agencyEnv();
    await worker.fetch((await signedEventRequest("login", loginBody())).request, env);
    await worker.fetch((await signedEventRequest("login", loginBody({ cellId: CELL_B }))).request, env);

    expect(nonceStore.instanceNames).toEqual([CELL_A, CELL_B]);
  });
});

describe("agent-cli event routes: refusals make no app call", () => {
  it("refuses a bad signature", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const { request } = await signedEventRequest("login", loginBody(), { signature: "A".repeat(43) });

    const response = await worker.fetch(request, agencyEnv());

    expect(response.status).toBe(401);
    expect(captured).toHaveLength(0);
    expect(nonceStore.instanceNames).toEqual([]);
  });

  it("refuses a missing signature", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const { request } = await signedEventRequest("login", loginBody(), { signature: null });

    expect((await worker.fetch(request, agencyEnv())).status).toBe(401);
    expect(captured).toHaveLength(0);
  });

  it("refuses a login signature replayed on the save route", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const { request } = await signedEventRequest("save", saveBody(), { macAction: "login" });

    expect((await worker.fetch(request, agencyEnv())).status).toBe(401);
    expect(captured).toHaveLength(0);
  });

  it("refuses a body that names another cell than the key that signed it", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const { request } = await signedEventRequest("login", loginBody({ cellId: CELL_B }), { keyCellId: CELL_A });

    expect((await worker.fetch(request, agencyEnv())).status).toBe(401);
    expect(captured).toHaveLength(0);
  });

  it("refuses a time outside the window, in the past and in the future", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const past = await signedEventRequest("login", loginBody({ time: NOW_SECONDS - 121 }));
    const future = await signedEventRequest("login", loginBody({ time: NOW_SECONDS + 121 }));

    const pastResponse = await worker.fetch(past.request, agencyEnv());
    const futureResponse = await worker.fetch(future.request, agencyEnv());

    expect(pastResponse.status).toBe(401);
    expect(await pastResponse.json()).toMatchObject({ reason: "stale" });
    expect(futureResponse.status).toBe(401);
    expect(captured).toHaveLength(0);
  });

  it("accepts a time at the edge of the window", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const edge = await signedEventRequest("login", loginBody({ time: NOW_SECONDS - 120 }));

    expect((await worker.fetch(edge.request, agencyEnv())).status).toBe(200);
    expect(captured).toHaveLength(1);
  });

  it("refuses a replayed nonce", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const body = loginBody();
    const env = agencyEnv();

    const first = await signedEventRequest("login", body);
    expect((await worker.fetch(first.request, env)).status).toBe(200);
    const replay = await signedEventRequest("login", body);
    const replayResponse = await worker.fetch(replay.request, env);

    expect(replayResponse.status).toBe(401);
    expect(await replayResponse.json()).toMatchObject({ reason: "replay" });
    expect(captured).toHaveLength(1);
  });

  it("refuses a body without a valid cellId, time or nonce", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const env = agencyEnv();
    const badBodies = [
      loginBody({ cellId: "Not_A_Cell" }),
      loginBody({ time: "now" }),
      loginBody({ time: 1.5 }),
      loginBody({ nonce: "short" }),
    ];
    for (const body of badBodies) {
      const { request } = await signedEventRequest("login", body, { keyCellId: CELL_A });
      expect((await worker.fetch(request, env)).status).toBe(400);
    }
    const notJson = new Request(`${WORKER_ORIGIN}/agent-cli/login`, { method: "POST", body: "not json" });
    expect((await worker.fetch(notJson, env)).status).toBe(400);
    expect(captured).toHaveLength(0);
  });

  it("answers 503 when DY_CLIENT_SECRET is too short to derive a key", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const { request } = await signedEventRequest("login", loginBody(), { secret: "short-secret" });

    expect((await worker.fetch(request, agencyEnv({ DY_CLIENT_SECRET: "short-secret" }))).status).toBe(503);
    expect(captured).toHaveLength(0);
  });

  it("answers 404 for an unknown action", async () => {
    const { request } = await signedEventRequest("login", loginBody());
    const unknown = new Request(`${WORKER_ORIGIN}/agent-cli/delete`, { method: "POST", headers: request.headers, body: await request.text() });

    expect((await worker.fetch(unknown, agencyEnv())).status).toBe(404);
  });
});

describe("agent-cli event routes: no log line carries the body", () => {
  it("logs refusals and app errors with the cell id only", async () => {
    const logs = captureLogs();
    captureFetch(() => jsonReply({ error: "invalid_request", echoed: SECRET_FILE_TEXT }, 400));
    const env = agencyEnv();

    const forwarded = await signedEventRequest("save", saveBody());
    await worker.fetch(forwarded.request, env);
    const badMac = await signedEventRequest("save", saveBody(), { signature: "B".repeat(43) });
    await worker.fetch(badMac.request, env);
    const stale = await signedEventRequest("save", saveBody({ time: NOW_SECONDS - 600 }));
    await worker.fetch(stale.request, env);
    await worker.fetch((await signedEventRequest("save", JSON.parse(forwarded.rawBody))).request, env);

    expect(logs.length).toBeGreaterThan(0);
    const eventKey = await deriveAgentCliEventKey(CLIENT_SECRET, CELL_A);
    for (const line of logs) {
      expect(line).not.toContain(SECRET_FILE_TEXT);
      expect(line).not.toContain(btoa(SECRET_FILE_TEXT));
      expect(line).not.toContain(forwarded.mac);
      expect(line).not.toContain(CLIENT_SECRET);
      expect(line).not.toContain(Buffer.from(eventKey).toString("hex"));
      expect(line).not.toContain("nonce0");
    }
    expect(logs.some((line) => line.includes(`cell=${CELL_A}`))).toBe(true);
  });
});

// ── the ops, through the real /actuate route ────────────────────────────────────────────────────

interface Keypair {
  publicKeyPem: string;
  privateKey: CryptoKey;
}

let agencyKeys: Keypair;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", pair.publicKey)) as ArrayBuffer);
  agencyKeys = {
    publicKeyPem: `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`,
    privateKey: pair.privateKey,
  };
});

function opEnv(overrides: Partial<Env> = {}): Env {
  return agencyEnv({
    DY_SIGNING_PUBLIC_KEY: agencyKeys.publicKeyPem,
    CELL_GATEWAY_AGENT_URL: GATEWAY_URL,
    CELL_GATEWAY_AGENT_TOKEN: GATEWAY_TOKEN,
    ...overrides,
  });
}

async function actuate(op: string, params: Record<string, unknown>, env: Env): Promise<Response> {
  const job: DispatchJob = {
    op: op as DispatchJob["op"],
    params: JSON.stringify(params),
    accountId: ACCOUNT_ID,
    timestamp: new Date(FREEZE_MS).toISOString(),
    nonce: nextNonce(),
  };
  const canonical = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = bytesToBase64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, agencyKeys.privateKey, canonical)));
  const request = new Request(`${WORKER_ORIGIN}/actuate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ job, signature }),
  });
  return worker.fetch(request, env);
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

describe("agent-cli-event-key-install", () => {
  it("posts the derived key and this Worker's event URL to the gateway, and never answers with the key", async () => {
    const captured = captureFetch((request) => jsonReply({ ok: true, cellId: JSON.parse(request.rawBody).cellId }));

    const response = await actuate("agent-cli-event-key-install", { cellId: CELL_A }, opEnv());
    const answerText = await response.text();

    expect(response.status).toBe(200);
    expect(JSON.parse(answerText)).toEqual({ ok: true, op: "agent-cli-event-key-install", cellId: CELL_A });
    expect(captured).toHaveLength(1);
    expect(captured[0].url).toBe(`${GATEWAY_URL}/agent-cli-event-key-install`);
    expect(captured[0].auth).toBe(`Bearer ${GATEWAY_TOKEN}`);
    const sent = JSON.parse(captured[0].rawBody) as { cellId: string; eventKey: string; eventUrl: string };
    const expectedKey = Buffer.from(await deriveAgentCliEventKey(CLIENT_SECRET, CELL_A)).toString("hex");
    expect(sent).toEqual({ cellId: CELL_A, eventKey: expectedKey, eventUrl: `${WORKER_ORIGIN}/agent-cli/` });
    expect(answerText).not.toContain(expectedKey);
    expect(answerText).not.toContain(GATEWAY_TOKEN);
  });

  it("re-installs the key of the new DY_CLIENT_SECRET after a rotation, and the old key is refused", async () => {
    const logs = captureLogs();
    const captured = captureFetch((request) => {
      if (new URL(request.url).origin === new URL(GATEWAY_URL).origin) {
        return jsonReply({ ok: true, cellId: JSON.parse(request.rawBody).cellId });
      }
      return jsonReply({ ok: true });
    });
    const rotatedEnv = opEnv({ DY_CLIENT_SECRET: ROTATED_CLIENT_SECRET });

    // The gateway still holds the key of the old secret: its event is refused with the mismatch line.
    const oldKeyEvent = await signedEventRequest("login", loginBody(), { secret: CLIENT_SECRET });
    expect((await worker.fetch(oldKeyEvent.request, rotatedEnv)).status).toBe(401);
    expect(logs.some((line) => line.includes("event key mismatch") && line.includes(CELL_A))).toBe(true);

    // App re-queues the install; the Worker pushes the key of the NEW secret.
    const install = await actuate("agent-cli-event-key-install", { cellId: CELL_A }, rotatedEnv);
    expect(await install.json()).toMatchObject({ ok: true });
    const installed = JSON.parse(captured[captured.length - 1].rawBody) as { eventKey: string };
    const oldKey = Buffer.from(await deriveAgentCliEventKey(CLIENT_SECRET, CELL_A)).toString("hex");
    expect(installed.eventKey).not.toBe(oldKey);

    // An event signed with the newly installed key verifies.
    const body = loginBody();
    const rawBody = JSON.stringify(body);
    const mac = await agentCliEventMac(hexToBytes(installed.eventKey), "login", rawBody);
    const newKeyEvent = new Request(`${WORKER_ORIGIN}/agent-cli/login`, {
      method: "POST",
      headers: { "x-dy-agent-cli-signature": mac },
      body: rawBody,
    });
    expect((await worker.fetch(newKeyEvent, rotatedEnv)).status).toBe(200);
  });

  it("refuses with no call when the gateway pair is not set", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const response = await actuate("agent-cli-event-key-install", { cellId: CELL_A }, opEnv({ CELL_GATEWAY_AGENT_URL: undefined }));

    expect(await response.json()).toMatchObject({ ok: false, op: "agent-cli-event-key-install" });
    expect(captured).toHaveLength(0);
  });

  it("is not confirmed when the gateway answers for another cell or refuses", async () => {
    captureFetch(() => jsonReply({ ok: true, cellId: CELL_B }));
    expect(await (await actuate("agent-cli-event-key-install", { cellId: CELL_A }, opEnv())).json()).toMatchObject({ ok: false });
    vi.restoreAllMocks();
    captureFetch(() => jsonReply({ error: "no watcher" }, 500));
    expect(await (await actuate("agent-cli-event-key-install", { cellId: CELL_A }, opEnv())).json()).toMatchObject({ ok: false });
  });
});

describe("agent-cli-remove", () => {
  it("asks the gateway to delete the session dir", async () => {
    const captured = captureFetch((request) => jsonReply({ ok: true, sessionId: JSON.parse(request.rawBody).sessionId, removed: true }));
    const params = { slug: "acme", sessionId: "sess0000000000000001" };

    const response = await actuate("agent-cli-remove", params, opEnv());

    expect(await response.json()).toEqual({ ok: true, op: "agent-cli-remove", ...params, removed: true });
    expect(captured[0].url).toBe(`${GATEWAY_URL}/agent-cli-remove`);
    expect(JSON.parse(captured[0].rawBody)).toEqual(params);
  });

  it("refuses with no call when the gateway pair is not set", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const response = await actuate("agent-cli-remove", { slug: "acme", sessionId: "sess0000000000000001" }, opEnv({ CELL_GATEWAY_AGENT_TOKEN: undefined }));

    expect(await response.json()).toMatchObject({ ok: false, op: "agent-cli-remove" });
    expect(captured).toHaveLength(0);
  });
});

describe("agent-cli op validators (twins of the app reasons)", () => {
  it("agent-cli-remove accepts slug and sessionId and refuses everything else", () => {
    expect(validateAgentCliRemoveParams({ slug: "acme", sessionId: "sess0000000000000001" })).toEqual({
      ok: true,
      params: { slug: "acme", sessionId: "sess0000000000000001" },
    });
    expect(validateAgentCliRemoveParams([])).toEqual({ ok: false, reason: "params must be a JSON object" });
    expect(validateAgentCliRemoveParams({ slug: "acme", sessionId: "sess0000000000000001", path: "/" })).toEqual({
      ok: false,
      reason: "agent-cli-remove accepts only slug, sessionId, gatewayAgentUrl and gatewayAgentToken",
    });
    expect(validateAgentCliRemoveParams({ slug: "a".repeat(28), sessionId: "sess0000000000000001" })).toEqual({
      ok: false,
      reason: "slug must be a storage-tier slug ([a-z0-9-], 1-27 chars)",
    });
    expect(validateAgentCliRemoveParams({ slug: "acme", sessionId: "short" })).toEqual({
      ok: false,
      reason: "sessionId must be an agent-cli session id ([a-z0-9], 16-40 chars)",
    });
  });

  it("agent-cli-event-key-install accepts only cellId, gatewayAgentUrl and gatewayAgentToken", () => {
    expect(validateAgentCliEventKeyInstallParams({ cellId: CELL_A })).toEqual({ ok: true, params: { cellId: CELL_A } });
    expect(validateAgentCliEventKeyInstallParams(null)).toEqual({ ok: false, reason: "params must be a JSON object" });
    expect(validateAgentCliEventKeyInstallParams({ cellId: CELL_A, eventKey: "x" })).toEqual({
      ok: false,
      reason: "agent-cli-event-key-install accepts only cellId, gatewayAgentUrl and gatewayAgentToken",
    });
    expect(validateAgentCliEventKeyInstallParams({ cellId: "CELL-A" })).toEqual({
      ok: false,
      reason: "cellId must be a cell id ([a-z0-9], 16-40 chars)",
    });
  });

  it("the /actuate route refuses unknown params before any call", async () => {
    const captured = captureFetch(() => jsonReply({ ok: true }));
    const response = await actuate("agent-cli-event-key-install", { cellId: CELL_A, gatewayUrl: "https://evil.example" }, opEnv());

    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ reason: "agent-cli-event-key-install accepts only cellId, gatewayAgentUrl and gatewayAgentToken" });
    expect(captured).toHaveLength(0);
  });
});
