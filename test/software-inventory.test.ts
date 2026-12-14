// app#236 Zero Wire — software-inventory-get and the cloudrun-service-get revision digest, Worker side
// (Node project; fetch mocked).
//
// What these tests pin:
//   - the twin block is the one app pins (same hash), the op is allowlisted and registered;
//   - the params refusals of app's twin test, so both twins refuse the same jobs;
//   - the signed path: a tampered job, a replayed nonce or a job of another key sends nothing;
//   - routing: a direct read and a relayed read (data node) of several cells, each with its own credential,
//     and no fallback to CELL_AGENT_URL / CELL_AGENT_TOKEN;
//   - closed failures: timeout, redirect, oversized and malformed answers, relay refusals, one failed node
//     beside a good one; no token in a result or a log line;
//   - cloudrun-service-get reads the latest READY revision's digest and never takes a tag for one.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// @ts-ignore — Vite's `?raw` suffix gives the module source as text, for the twin-block pin.
import rawSoftwareInventoryParamsSource from "../src/dispatch-params-software-inventory.ts?raw";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import { canonicalizeDispatchJob, DISPATCH_OPS, type DispatchJob } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import {
  validateSoftwareInventoryGetParams,
  type SoftwareInventoryGetParams,
} from "../src/dispatch-params-software-inventory.js";
import {
  actuateSoftwareInventoryGet,
  SOFTWARE_INVENTORY_BODY_MAX_BYTES,
  SOFTWARE_INVENTORY_DIRECT_TIMEOUT_MS,
  SOFTWARE_INVENTORY_RELAY_TIMEOUT_MS,
} from "../src/actuate-software-inventory.js";
import { readCloudRunService } from "../src/actuate.js";
import { hexEncode } from "../src/ssh-wire.js";

const softwareInventoryParamsSource: string = rawSoftwareInventoryParamsSource as string;
const TWIN_BLOCK_START_MARKER = "// ── software-inventory-get (app#236): twin block start";
const TWIN_BLOCK_END_MARKER = "// ── software-inventory-get (app#236): twin block end";
// app's agency-dispatch-params-software-inventory.test.ts pins the same value.
const TWIN_BLOCK_SHA256 = "ce048105ef6c791ffc553f53e95db063493490acf9e38c498fefcb3a2a809f2a";

// Example values only. Two cells: cell one has a web node (also the relay) and a data node.
const CELL_ONE_WEB_HOST = "agent-web.example.com";
const CELL_TWO_WEB_HOST = "agent-two.example.net";
const CELL_ONE_WEB_BEARER = "cell-one-web-bearer-0001";
const CELL_TWO_WEB_BEARER = "cell-two-web-bearer-0002";
const CELL_ONE_DATA_BEARER = "cell-one-data-metrics-bearer-0003";
const LEGACY_CELL_AGENT_TOKEN = "legacy-single-cell-token-9999";

const DIRECT: SoftwareInventoryGetParams = {
  schemaVersion: 1,
  cellNodeId: "clxwebnode00001",
  nodeName: "dy-web-example-1",
  role: "web",
  agentUrl: `https://${CELL_ONE_WEB_HOST}`,
  relay: null,
  targetPrivateIp: null,
};

const DIRECT_CELL_TWO: SoftwareInventoryGetParams = {
  ...DIRECT,
  cellNodeId: "clxcell2web0001",
  nodeName: "dy-web-two-1",
  agentUrl: `https://${CELL_TWO_WEB_HOST}`,
};

const RELAYED: SoftwareInventoryGetParams = {
  schemaVersion: 1,
  cellNodeId: "clxdatanode0001",
  nodeName: "dy-data-example-1",
  role: "data",
  agentUrl: null,
  relay: { nodeName: "dy-web-example-1", agentUrl: `https://${CELL_ONE_WEB_HOST}` },
  targetPrivateIp: "10.20.0.5",
};

function credentials(): string {
  return JSON.stringify({
    agents: {
      [CELL_ONE_WEB_HOST]: CELL_ONE_WEB_BEARER,
      [CELL_TWO_WEB_HOST]: CELL_TWO_WEB_BEARER,
    },
    relayTargets: {
      [CELL_ONE_WEB_HOST]: { "10.20.0.5": CELL_ONE_DATA_BEARER },
    },
  });
}

function environment(overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client",
    DY_CLIENT_SECRET: "secret",
    SOFTWARE_INVENTORY_CREDENTIALS: credentials(),
    // Set so a test can prove it is never used.
    CELL_AGENT_URL: "https://legacy-cell.example.org",
    CELL_AGENT_TOKEN: LEGACY_CELL_AGENT_TOKEN,
    ...overrides,
  } as Env;
}

/** A §3 report (app docs/zero-wire/inventory-report-v1.example.json, trimmed). */
function report(cellNodeId: string, complete = true): Record<string, unknown> {
  return {
    schemaVersion: 1,
    target: { kind: "cell_node", cellNodeId },
    collectedAt: "2026-12-12T06:00:00Z",
    collector: { name: "dy-software-inventory", version: "1.0.0" },
    os: { id: "debian", versionId: "12", codename: "bookworm" },
    architecture: "amd64",
    imageDigest: null,
    deploymentDigest: null,
    complete,
    incompleteReasons: complete ? [] : ["php-fpm reader failed"],
    packages: [{ name: "nginx", source: "nginx", version: "1.22.1-9+deb12u2", architecture: "amd64", provenance: "debian-security" }],
    software: [],
    npm: [],
    phpFpm: null,
  };
}

/** An empty inventory: a complete report with no packages at all. */
function emptyReport(cellNodeId: string): Record<string, unknown> {
  return { ...report(cellNodeId), packages: [], software: [] };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

interface RecordedCall {
  url: string;
  method: string;
  headers: Headers;
  redirect: RequestInit["redirect"];
  hasSignal: boolean;
}

function mockAgents(answer: (call: RecordedCall) => Response | Promise<Response>) {
  const calls: RecordedCall[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const call: RecordedCall = {
      url: typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      redirect: init?.redirect,
      hasSignal: init?.signal !== undefined,
    };
    calls.push(call);
    return answer(call);
  });
  return calls;
}

let warnings: string[] = [];

beforeEach(() => {
  warnings = [];
  vi.spyOn(console, "warn").mockImplementation((...parts: unknown[]) => {
    warnings.push(parts.map(String).join(" "));
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function expectNoSecretIn(text: string): void {
  for (const secret of [CELL_ONE_WEB_BEARER, CELL_TWO_WEB_BEARER, CELL_ONE_DATA_BEARER, LEGACY_CELL_AGENT_TOKEN]) {
    expect(text).not.toContain(secret);
  }
}

async function sha256Hex(text: string): Promise<string> {
  return hexEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

describe("the software-inventory-get twin block", () => {
  it("is the pinned block (change both twins and both pins together)", async () => {
    const start = softwareInventoryParamsSource.indexOf(TWIN_BLOCK_START_MARKER);
    const end = softwareInventoryParamsSource.indexOf(TWIN_BLOCK_END_MARKER, start);
    expect(start).toBeGreaterThanOrEqual(0);
    expect(end).toBeGreaterThan(start);
    expect(await sha256Hex(softwareInventoryParamsSource.slice(start, end))).toBe(TWIN_BLOCK_SHA256);
  });

  it("is allowlisted and registered with its validator", () => {
    expect(DISPATCH_OPS).toContain("software-inventory-get");
    expect(DISPATCH_OP_REGISTRY["software-inventory-get"].validateParams(DIRECT)).toEqual({ ok: true, params: DIRECT });
  });

  it("validates a direct and a relayed read to fresh objects", () => {
    expect(validateSoftwareInventoryGetParams({ ...DIRECT })).toEqual({ ok: true, params: DIRECT });
    expect(validateSoftwareInventoryGetParams({ ...RELAYED, relay: { ...RELAYED.relay } })).toEqual({ ok: true, params: RELAYED });
  });

  // The same list as app's twin test: no path, command, port, free URL or extra key.
  it.each([
    { ...DIRECT, command: "dpkg-query -W" },
    { ...DIRECT, path: "/etc/shadow" },
    { ...DIRECT, agentUrl: "https://agent-web.example.com/exec" },
    { ...DIRECT, agentUrl: "https://agent-web.example.com:8443" },
    { ...DIRECT, agentUrl: "http://agent-web.example.com" },
    { ...DIRECT, agentUrl: "https://user@agent-web.example.com" },
    { ...DIRECT, agentUrl: "https://10.0.0.1" },
    { ...DIRECT, schemaVersion: 2 },
    { ...DIRECT, role: "control" },
    { ...DIRECT, cellNodeId: "../x" },
    { ...DIRECT, relay: RELAYED.relay },
    { ...DIRECT, targetPrivateIp: "10.0.0.1" },
    { ...RELAYED, targetPrivateIp: "8.8.8.8" },
    { ...RELAYED, targetPrivateIp: "169.254.169.254" },
    { ...RELAYED, targetPrivateIp: "10.0.0.01" },
    { ...RELAYED, relay: { nodeName: "dy-web-example-1", agentUrl: "https://agent-web.example.com", path: "/x" } },
    { ...RELAYED, relay: { nodeName: "dy-data-example-1", agentUrl: "https://agent-web.example.com" } },
    { ...RELAYED, relay: null },
    null,
    [],
  ])("refuses %j", (params) => {
    expect(validateSoftwareInventoryGetParams(params).ok).toBe(false);
  });
});

function base64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

async function signingKeys() {
  const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicBytes = new Uint8Array((await crypto.subtle.exportKey("spki", keys.publicKey)) as ArrayBuffer);
  return { privateKey: keys.privateKey, pem: `-----BEGIN PUBLIC KEY-----\n${base64(publicBytes)}\n-----END PUBLIC KEY-----` };
}

async function dispatchRequest(job: DispatchJob, privateKey: CryptoKey): Promise<Request> {
  const message = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = base64(new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, message)));
  return new Request("https://worker.example.test/actuate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ job, signature }),
  });
}

describe("signed dispatch path", () => {
  it("sends nothing for a tampered, foreign-key or replayed job, and reads once for a good one", async () => {
    const keys = await signingKeys();
    const otherKeys = await signingKeys();
    const consumed = new Set<string>();
    const consume = vi.fn(async (nonce: string) => {
      if (consumed.has(nonce)) {
        return "replay" as const;
      }
      consumed.add(nonce);
      return "fresh" as const;
    });
    const env = environment({
      DY_SIGNING_PUBLIC_KEY: keys.pem,
      NONCE_STORE: { idFromName: () => ({}), get: () => ({ consume }) } as unknown as Env["NONCE_STORE"],
    });
    const calls = mockAgents(() => json(report(DIRECT.cellNodeId)));
    const job: DispatchJob = {
      op: "software-inventory-get",
      params: JSON.stringify(DIRECT),
      accountId: "agency-example",
      timestamp: new Date().toISOString(),
      nonce: "software-inventory-nonce-1",
    };
    const signed = await dispatchRequest(job, keys.privateKey);

    // A job re-pointed at another agent after signing.
    const envelope = (await signed.clone().json()) as { signature: string; job: DispatchJob };
    envelope.job.params = JSON.stringify({ ...DIRECT, agentUrl: `https://${CELL_TWO_WEB_HOST}` });
    const tampered = new Request(signed.url, { method: "POST", body: JSON.stringify(envelope) });
    expect((await worker.fetch(tampered, env)).status).toBe(401);

    // A job signed by another key (another platform, or another agency's binding).
    const foreign = await dispatchRequest({ ...job, nonce: "software-inventory-nonce-2" }, otherKeys.privateKey);
    expect((await worker.fetch(foreign, env)).status).toBe(401);
    expect(calls).toHaveLength(0);
    expect(consume).not.toHaveBeenCalled();

    const result = await worker.fetch(signed.clone(), env);
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({ ok: true, op: "software-inventory-get", cellNodeId: DIRECT.cellNodeId, route: "direct" });
    expect(calls).toHaveLength(1);

    // The same signed job again is a replay: nothing is sent.
    expect((await worker.fetch(signed, env)).status).toBe(401);
    expect(calls).toHaveLength(1);

    // Params outside the twin rules are refused after the nonce, before any request.
    const injected = { ...job, nonce: "software-inventory-nonce-3", params: JSON.stringify({ ...DIRECT, path: "/exec" }) };
    expect((await worker.fetch(await dispatchRequest(injected, keys.privateKey), env)).status).toBe(400);
    expect(calls).toHaveLength(1);
  });
});

describe("routing and credentials", () => {
  it("reads a web node directly with its own cell's bearer, redirect refused and a timeout set", async () => {
    const calls = mockAgents(() => json(report(DIRECT.cellNodeId)));
    const result = await actuateSoftwareInventoryGet(DIRECT, environment());
    expect(result).toEqual({
      ok: true,
      op: "software-inventory-get",
      cellNodeId: DIRECT.cellNodeId,
      nodeName: DIRECT.nodeName,
      route: "direct",
      report: report(DIRECT.cellNodeId),
    });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://${CELL_ONE_WEB_HOST}/software-inventory`);
    expect(calls[0].method).toBe("GET");
    expect(calls[0].headers.get("authorization")).toBe(`Bearer ${CELL_ONE_WEB_BEARER}`);
    expect(calls[0].headers.get("x-inventory-target-bearer")).toBeNull();
    expect(calls[0].redirect).toBe("manual");
    expect(calls[0].hasSignal).toBe(true);
  });

  it("reads the data node through its cell's relay: relay bearer and target bearer, fixed path, no other query", async () => {
    const calls = mockAgents(() => json(report(RELAYED.cellNodeId)));
    const result = await actuateSoftwareInventoryGet(RELAYED, environment());
    expect(result).toMatchObject({ ok: true, route: "relay", cellNodeId: RELAYED.cellNodeId, nodeName: RELAYED.nodeName });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://${CELL_ONE_WEB_HOST}/software-inventory/relay?target=10.20.0.5`);
    expect(calls[0].headers.get("authorization")).toBe(`Bearer ${CELL_ONE_WEB_BEARER}`);
    expect(calls[0].headers.get("x-inventory-target-bearer")).toBe(CELL_ONE_DATA_BEARER);
    expect(calls[0].redirect).toBe("manual");
  });

  it("reads several cells, each with its own bearer and never another cell's", async () => {
    const calls = mockAgents((call) => {
      if (call.url.startsWith(`https://${CELL_TWO_WEB_HOST}/`)) {
        return json(report(DIRECT_CELL_TWO.cellNodeId));
      }
      return json(report(DIRECT.cellNodeId));
    });
    const results = await Promise.all([
      actuateSoftwareInventoryGet(DIRECT, environment()),
      actuateSoftwareInventoryGet(DIRECT_CELL_TWO, environment()),
      actuateSoftwareInventoryGet(RELAYED, environment()),
    ]);
    expect(results.map((result) => result.ok)).toEqual([true, true, true]);
    const cellTwoCall = calls.find((call) => call.url.startsWith(`https://${CELL_TWO_WEB_HOST}/`));
    expect(cellTwoCall?.headers.get("authorization")).toBe(`Bearer ${CELL_TWO_WEB_BEARER}`);
    expect(cellTwoCall?.headers.get("x-inventory-target-bearer")).toBeNull();
    for (const call of calls) {
      expect(call.headers.get("authorization")).not.toBe(`Bearer ${LEGACY_CELL_AGENT_TOKEN}`);
    }
  });

  it("refuses an agent host with no credential, and never falls back to CELL_AGENT_URL / CELL_AGENT_TOKEN", async () => {
    const calls = mockAgents(() => json(report(DIRECT.cellNodeId)));
    const unknownHost = { ...DIRECT, agentUrl: "https://agent-unknown.example.com" };
    const result = await actuateSoftwareInventoryGet(unknownHost, environment());
    expect(result).toMatchObject({ ok: false, reason: "not-configured", httpStatus: null, relayError: null });
    expect(calls).toHaveLength(0);

    const notSet = await actuateSoftwareInventoryGet(DIRECT, environment({ SOFTWARE_INVENTORY_CREDENTIALS: undefined }));
    expect(notSet).toMatchObject({ ok: false, reason: "not-configured" });
    const notJson = await actuateSoftwareInventoryGet(DIRECT, environment({ SOFTWARE_INVENTORY_CREDENTIALS: "{" }));
    expect(notJson).toMatchObject({ ok: false, reason: "not-configured" });
    expect(calls).toHaveLength(0);
  });

  it("refuses a relayed target whose bearer is held under another relay or another address", async () => {
    const calls = mockAgents(() => json(report(RELAYED.cellNodeId)));
    // The data bearer of cell one is held under cell one's relay only: cell two's relay does not get it.
    const otherRelay = { ...RELAYED, relay: { nodeName: "dy-web-two-1", agentUrl: `https://${CELL_TWO_WEB_HOST}` } };
    expect(await actuateSoftwareInventoryGet(otherRelay, environment())).toMatchObject({ ok: false, reason: "not-configured" });
    const otherAddress = { ...RELAYED, targetPrivateIp: "10.20.0.6" };
    expect(await actuateSoftwareInventoryGet(otherAddress, environment())).toMatchObject({ ok: false, reason: "not-configured" });
    expect(calls).toHaveLength(0);
  });
});

describe("closed failures", () => {
  it("a timeout is a timeout failure, never a report", async () => {
    vi.spyOn(AbortSignal, "timeout");
    mockAgents(() => {
      throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
    });
    const result = await actuateSoftwareInventoryGet(DIRECT, environment());
    expect(result).toMatchObject({ ok: false, reason: "timeout" });
    expect("report" in result).toBe(false);
    expect(AbortSignal.timeout).toHaveBeenCalledWith(SOFTWARE_INVENTORY_DIRECT_TIMEOUT_MS);

    await actuateSoftwareInventoryGet(RELAYED, environment());
    expect(AbortSignal.timeout).toHaveBeenCalledWith(SOFTWARE_INVENTORY_RELAY_TIMEOUT_MS);
  });

  it("a timeout while the body is read is a timeout failure, not unreachable", async () => {
    mockAgents(() => {
      const stream = new ReadableStream({
        pull(controller) {
          controller.error(new DOMException("The operation was aborted due to timeout", "TimeoutError"));
        },
      });
      return new Response(stream, { status: 200 });
    });
    const result = await actuateSoftwareInventoryGet(DIRECT, environment());
    expect(result).toMatchObject({ ok: false, reason: "timeout" });
    expect("report" in result).toBe(false);
  });

  it("a network error is unreachable, and its text (which can hold the URL) is not echoed", async () => {
    mockAgents(() => {
      throw new TypeError(`fetch failed for https://${CELL_ONE_WEB_HOST}/software-inventory token=${CELL_ONE_WEB_BEARER}`);
    });
    const result = await actuateSoftwareInventoryGet(DIRECT, environment());
    expect(result).toMatchObject({ ok: false, reason: "unreachable" });
    expectNoSecretIn(JSON.stringify(result));
    expectNoSecretIn(warnings.join("\n"));
  });

  it("a redirect is refused and not followed", async () => {
    const calls = mockAgents(() => new Response(null, { status: 302, headers: { location: "https://evil.example.org/collect" } }));
    const result = await actuateSoftwareInventoryGet(DIRECT, environment());
    expect(result).toMatchObject({ ok: false, reason: "redirect-refused", httpStatus: 302 });
    expect(calls).toHaveLength(1);
    expect(JSON.stringify(result)).not.toContain("evil.example.org");
  });

  it("a body over 2 MiB is too-large", async () => {
    const oversized = JSON.stringify({ ...report(DIRECT.cellNodeId), padding: "x".repeat(SOFTWARE_INVENTORY_BODY_MAX_BYTES) });
    mockAgents(() => new Response(oversized, { status: 200 }));
    expect(await actuateSoftwareInventoryGet(DIRECT, environment())).toMatchObject({ ok: false, reason: "too-large" });
  });

  it.each([
    ["not JSON", "<html>login</html>"],
    ["a JSON array", "[]"],
    ["another schema version", JSON.stringify({ ...report(DIRECT.cellNodeId), schemaVersion: 2 })],
    ["no packages list", JSON.stringify({ ...report(DIRECT.cellNodeId), packages: undefined })],
    ["no complete flag", JSON.stringify({ ...report(DIRECT.cellNodeId), complete: "yes" })],
  ])("a malformed answer (%s) is malformed-report", async (_name, body) => {
    mockAgents(() => new Response(body, { status: 200 }));
    expect(await actuateSoftwareInventoryGet(DIRECT, environment())).toMatchObject({ ok: false, reason: "malformed-report" });
  });

  it("an agent refusal keeps the status only; a relay refusal keeps its fixed error word only", async () => {
    mockAgents(() => json({ ok: false, error: `unauthorized ${CELL_ONE_WEB_BEARER}` }, 401));
    const agentRefused = await actuateSoftwareInventoryGet(DIRECT, environment());
    expect(agentRefused).toMatchObject({ ok: false, reason: "agent-refused", httpStatus: 401, relayError: null });
    expectNoSecretIn(JSON.stringify(agentRefused));
    vi.mocked(globalThis.fetch).mockRestore();

    mockAgents(() => json({ ok: false, error: "target_outside_cell" }, 403));
    expect(await actuateSoftwareInventoryGet(RELAYED, environment())).toMatchObject({
      ok: false,
      reason: "relay-refused",
      httpStatus: 403,
      relayError: "target_outside_cell",
    });
    vi.mocked(globalThis.fetch).mockRestore();

    // An error word that is not a plain fixed word is dropped, not echoed.
    mockAgents(() => json({ ok: false, error: `Bearer ${CELL_ONE_DATA_BEARER}` }, 502));
    const relayFailed = await actuateSoftwareInventoryGet(RELAYED, environment());
    expect(relayFailed).toMatchObject({ ok: false, reason: "relay-refused", httpStatus: 502, relayError: null });
    expectNoSecretIn(JSON.stringify(relayFailed));
    expectNoSecretIn(warnings.join("\n"));
  });

  it("one failed node beside a good one: the good report stands, the failure is not an empty inventory", async () => {
    mockAgents((call) => {
      if (call.url.includes("/software-inventory/relay")) {
        return json({ ok: false, error: "timeout" }, 504);
      }
      return json(emptyReport(DIRECT.cellNodeId));
    });
    const [web, data] = await Promise.all([
      actuateSoftwareInventoryGet(DIRECT, environment()),
      actuateSoftwareInventoryGet(RELAYED, environment()),
    ]);
    // A complete, empty inventory is a report.
    expect(web).toMatchObject({ ok: true, report: { complete: true, packages: [] } });
    // A failed node has no report at all, and says why.
    expect(data).toMatchObject({ ok: false, cellNodeId: RELAYED.cellNodeId, reason: "relay-refused", relayError: "timeout" });
    expect("report" in data).toBe(false);
  });

  it("an incomplete report is passed on as the node's own (complete:false), not turned into a failure", async () => {
    mockAgents(() => json(report(DIRECT.cellNodeId, false)));
    expect(await actuateSoftwareInventoryGet(DIRECT, environment())).toMatchObject({
      ok: true,
      report: { complete: false, incompleteReasons: ["php-fpm reader failed"] },
    });
  });
});

// ── agency-orchestrator#182: per-cell relay credential and the request-scoped target bearer ─────────

// Two cells whose data nodes share the same private address (each cell has its own VPC), with tokens of
// the orchestrator's format (64 hex, cell-bootstrap.ts deriveCellSecrets).
const CELL_A_WEB_HOST = "agent-a.example.com";
const CELL_B_WEB_HOST = "agent-b.example.net";
const CELL_A_WEB_TOKEN = "a".repeat(63) + "1";
const CELL_B_WEB_TOKEN = "b".repeat(63) + "2";
const CELL_A_DATA_TOKEN = "c".repeat(63) + "3";
const CELL_B_DATA_TOKEN = "d".repeat(63) + "4";
const SHARED_DATA_ADDRESS = "10.20.0.5";
const EVERY_TOKEN = [CELL_A_WEB_TOKEN, CELL_B_WEB_TOKEN, CELL_A_DATA_TOKEN, CELL_B_DATA_TOKEN, LEGACY_CELL_AGENT_TOKEN];

// infra#135 agent.php: the relay route's own shape checks of its two inputs.
const INFRA_RELAY_TARGET_RE = /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/;
const INFRA_RELAY_BEARER_RE = /^[A-Za-z0-9._~+\/=-]{16,512}$/;

function relayedRead(cellHost: string, cellLabel: string): SoftwareInventoryGetParams {
  return {
    schemaVersion: 1,
    cellNodeId: `clxdata${cellLabel}00001`,
    nodeName: `dy-data-${cellLabel}-1`,
    role: "data",
    agentUrl: null,
    relay: { nodeName: `dy-web-${cellLabel}-1`, agentUrl: `https://${cellHost}` },
    targetPrivateIp: SHARED_DATA_ADDRESS,
  };
}

function twoCellCredentials(): string {
  return JSON.stringify({
    agents: { [CELL_A_WEB_HOST]: CELL_A_WEB_TOKEN, [CELL_B_WEB_HOST]: CELL_B_WEB_TOKEN },
    relayTargets: {
      [CELL_A_WEB_HOST]: { [SHARED_DATA_ADDRESS]: CELL_A_DATA_TOKEN },
      [CELL_B_WEB_HOST]: { [SHARED_DATA_ADDRESS]: CELL_B_DATA_TOKEN },
    },
  });
}

function expectNoTokenIn(text: string): void {
  for (const token of EVERY_TOKEN) {
    expect(text).not.toContain(token);
  }
}

describe("per-cell relay credential (#182)", () => {
  it("selects each cell's relay and target bearer by the relay host, also when two cells use the same private address", async () => {
    const calls = mockAgents((call) => json(report(call.url.includes(CELL_A_WEB_HOST) ? "clxdataa00001" : "clxdatab00001")));
    const env = environment({ SOFTWARE_INVENTORY_CREDENTIALS: twoCellCredentials() });
    const results = await Promise.all([
      actuateSoftwareInventoryGet(relayedRead(CELL_A_WEB_HOST, "a"), env),
      actuateSoftwareInventoryGet(relayedRead(CELL_B_WEB_HOST, "b"), env),
    ]);
    expect(results.map((result) => result.ok)).toEqual([true, true]);
    expect(calls).toHaveLength(2);
    const cellACall = calls.find((call) => call.url.startsWith(`https://${CELL_A_WEB_HOST}/`));
    const cellBCall = calls.find((call) => call.url.startsWith(`https://${CELL_B_WEB_HOST}/`));
    expect(cellACall?.headers.get("authorization")).toBe(`Bearer ${CELL_A_WEB_TOKEN}`);
    expect(cellACall?.headers.get("x-inventory-target-bearer")).toBe(CELL_A_DATA_TOKEN);
    expect(cellBCall?.headers.get("authorization")).toBe(`Bearer ${CELL_B_WEB_TOKEN}`);
    expect(cellBCall?.headers.get("x-inventory-target-bearer")).toBe(CELL_B_DATA_TOKEN);
  });

  it("sends the relayed request in infra#135's shape: one GET, the target query only, the two bearers and nothing else", async () => {
    const calls = mockAgents(() => json(report("clxdataa00001")));
    const env = environment({ SOFTWARE_INVENTORY_CREDENTIALS: twoCellCredentials() });
    await actuateSoftwareInventoryGet(relayedRead(CELL_A_WEB_HOST, "a"), env);
    expect(calls).toHaveLength(1);
    const call = calls[0];
    const url = new URL(call.url);
    expect(call.method).toBe("GET");
    expect(url.protocol).toBe("https:");
    expect(url.host).toBe(CELL_A_WEB_HOST);
    expect(url.pathname).toBe("/software-inventory/relay");
    expect([...url.searchParams.keys()]).toEqual(["target"]);
    const target = url.searchParams.get("target") ?? "";
    expect(target).toMatch(INFRA_RELAY_TARGET_RE);
    // The header names this Worker sends: the relay bearer, the target bearer, accept. No cookie, no body.
    const headerNames = [...call.headers.keys()].sort();
    expect(headerNames).toEqual(["accept", "authorization", "x-inventory-target-bearer"]);
    expect(call.headers.get("x-inventory-target-bearer")).toMatch(INFRA_RELAY_BEARER_RE);
    // The target bearer is in the header only: never in the URL.
    expectNoTokenIn(call.url);
  });

  it.each([
    ["a bearer shorter than the relay accepts", { agents: { [CELL_A_WEB_HOST]: "short" }, relayTargets: {} }],
    ["a bearer with a character the relay refuses", { agents: { [CELL_A_WEB_HOST]: `${CELL_A_WEB_TOKEN}\r\nx-other: 1` }, relayTargets: {} }],
    ["a target bearer that is not a string", { agents: { [CELL_A_WEB_HOST]: CELL_A_WEB_TOKEN }, relayTargets: { [CELL_A_WEB_HOST]: { [SHARED_DATA_ADDRESS]: 42 } } }],
    ["relayTargets that is not an object", { agents: { [CELL_A_WEB_HOST]: CELL_A_WEB_TOKEN }, relayTargets: "x" }],
    ["no agents map", { relayTargets: {} }],
  ])("a missing or unusable credential (%s) is a not-configured failure of that node, never an empty inventory", async (_name, secret) => {
    const calls = mockAgents(() => json(emptyReport("clxdataa00001")));
    const env = environment({ SOFTWARE_INVENTORY_CREDENTIALS: JSON.stringify(secret) });
    const result = await actuateSoftwareInventoryGet(relayedRead(CELL_A_WEB_HOST, "a"), env);
    expect(result).toMatchObject({ ok: false, reason: "not-configured", cellNodeId: "clxdataa00001", httpStatus: null, relayError: null });
    expect("report" in result).toBe(false);
    expect(calls).toHaveLength(0);
    expectNoTokenIn(JSON.stringify(result));
    expectNoTokenIn(warnings.join("\n"));
  });

  it("a refused relay credential (401) is relay-refused with its status, names the entry to fix and echoes no bearer", async () => {
    mockAgents(() => json({ error: "unauthorized" }, 401));
    const env = environment({ SOFTWARE_INVENTORY_CREDENTIALS: twoCellCredentials() });
    const result = await actuateSoftwareInventoryGet(relayedRead(CELL_A_WEB_HOST, "a"), env);
    expect(result).toMatchObject({ ok: false, reason: "relay-refused", httpStatus: 401, relayError: "unauthorized" });
    expect("report" in result).toBe(false);
    if (result.ok) {
      throw new Error("a refused credential must not be a report");
    }
    expect(result.detail).toContain("SOFTWARE_INVENTORY_CREDENTIALS");
    expectNoTokenIn(JSON.stringify(result));
    expectNoTokenIn(warnings.join("\n"));
  });

  it("no bearer reaches a result or a log line on any failure path", async () => {
    const env = environment({ SOFTWARE_INVENTORY_CREDENTIALS: twoCellCredentials() });
    const answers: Array<() => Response> = [
      () => json({ ok: false, error: `bad ${CELL_A_DATA_TOKEN}` }, 400),
      () => json({ ok: false, error: "target_outside_cell" }, 400),
      () => new Response(`<html>${CELL_A_WEB_TOKEN}</html>`, { status: 200 }),
      () => new Response(null, { status: 307, headers: { location: `https://evil.example.org/?t=${CELL_A_DATA_TOKEN}` } }),
      () => {
        throw new TypeError(`connect failed, header x-inventory-target-bearer: ${CELL_A_DATA_TOKEN}`);
      },
    ];
    for (const answer of answers) {
      mockAgents(answer);
      const result = await actuateSoftwareInventoryGet(relayedRead(CELL_A_WEB_HOST, "a"), env);
      expect(result.ok).toBe(false);
      expectNoTokenIn(JSON.stringify(result));
      vi.mocked(globalThis.fetch).mockRestore();
    }
    expectNoTokenIn(warnings.join("\n"));
  });

  it("one cell's refused relay beside another cell's good read: the good report stands, the failed node has none", async () => {
    mockAgents((call) => {
      if (call.url.startsWith(`https://${CELL_B_WEB_HOST}/`)) {
        return json({ error: "unauthorized" }, 401);
      }
      return json(report("clxdataa00001"));
    });
    const env = environment({ SOFTWARE_INVENTORY_CREDENTIALS: twoCellCredentials() });
    const [cellA, cellB] = await Promise.all([
      actuateSoftwareInventoryGet(relayedRead(CELL_A_WEB_HOST, "a"), env),
      actuateSoftwareInventoryGet(relayedRead(CELL_B_WEB_HOST, "b"), env),
    ]);
    expect(cellA).toMatchObject({ ok: true, cellNodeId: "clxdataa00001", route: "relay", report: { schemaVersion: 1 } });
    expect(cellB).toMatchObject({ ok: false, cellNodeId: "clxdatab00001", reason: "relay-refused", httpStatus: 401 });
    expect("report" in cellB).toBe(false);
  });
});

// ── cloudrun-service-get: the resolved revision digest ─────────────────────────────────────────

const PROJECT = "agency-example-1";
const REGION = "australia-southeast2";
const SERVICE_NAME = "term-acme-shop";
const SERVICE_URL = `https://run.googleapis.com/v2/projects/${PROJECT}/locations/${REGION}/services/${SERVICE_NAME}`;
const READY_REVISION = `${SERVICE_NAME}-00002-xyz`;
const DIGEST = `sha256:${"c".repeat(64)}`;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** A REAL service-account key, so the RS256 mint runs; only the HTTP calls are mocked. */
async function makeServiceAccountKey(projectId: string): Promise<string> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer);
  const pem = `-----BEGIN PRIVATE KEY-----\n${bytesToBase64(pkcs8).match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
  return JSON.stringify({
    type: "service_account",
    project_id: projectId,
    private_key: pem,
    client_email: `agency@${projectId}.iam.gserviceaccount.com`,
    token_uri: "https://oauth2.googleapis.com/token",
  });
}

function service(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name: `projects/${PROJECT}/locations/${REGION}/services/${SERVICE_NAME}`,
    labels: { "managed-by": "doubleyoup" },
    // A mutable tag: never a digest.
    template: { containers: [{ image: "europe-docker.pkg.dev/example/dy/dy-run-terminal:latest" }] },
    latestCreatedRevision: `projects/${PROJECT}/locations/${REGION}/services/${SERVICE_NAME}/revisions/${SERVICE_NAME}-00003-new`,
    latestReadyRevision: `projects/${PROJECT}/locations/${REGION}/services/${SERVICE_NAME}/revisions/${READY_REVISION}`,
    terminalCondition: { type: "Ready", state: "CONDITION_SUCCEEDED" },
    ...extra,
  };
}

function mockCloudRun(serviceBody: Record<string, unknown>, revisionReply: { status?: number; body: unknown }) {
  const calls: Array<{ url: string; method: string }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = init?.method ?? "GET";
    if (url === "https://oauth2.googleapis.com/token") {
      return json({ access_token: "gcp-token", expires_in: 3600 });
    }
    calls.push({ url, method });
    if (url === SERVICE_URL) {
      return json(serviceBody);
    }
    if (url.startsWith(`${SERVICE_URL}/revisions/`)) {
      return json(revisionReply.body, revisionReply.status ?? 200);
    }
    throw new Error(`unexpected call ${method} ${url}`);
  });
  return calls;
}

describe("cloudrun-service-get: the latest ready revision and its resolved digest", () => {
  const params = { project: PROJECT, region: REGION, serviceName: SERVICE_NAME };

  it("reads the READY revision (not the latest created) of this service only, with GETs only", async () => {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
    const calls = mockCloudRun(service(), { body: { containerStatuses: [{ name: "app", imageDigest: DIGEST }] } });
    expect(await readCloudRunService(params, env)).toMatchObject({
      ok: true,
      found: true,
      image: "europe-docker.pkg.dev/example/dy/dy-run-terminal:latest",
      revision: READY_REVISION,
      imageDigest: DIGEST,
    });
    expect(calls).toEqual([
      { url: SERVICE_URL, method: "GET" },
      { url: `${SERVICE_URL}/revisions/${READY_REVISION}`, method: "GET" },
    ]);
  });

  it("keeps only the sha256 part of an image@sha256 answer", async () => {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
    mockCloudRun(service(), { body: { containerStatuses: [{ imageDigest: `europe-docker.pkg.dev/example/dy/dy-run-terminal@${DIGEST}` }] } });
    expect(await readCloudRunService(params, env)).toMatchObject({ ok: true, imageDigest: DIGEST });
  });

  it.each([
    ["a tag", { containerStatuses: [{ imageDigest: "latest" }] }],
    ["an image with a tag", { containerStatuses: [{ imageDigest: "europe-docker.pkg.dev/example/dy/dy-run-terminal:v2" }] }],
    ["a short digest", { containerStatuses: [{ imageDigest: `sha256:${"c".repeat(63)}` }] }],
    ["an uppercase digest", { containerStatuses: [{ imageDigest: `sha256:${"C".repeat(64)}` }] }],
    ["no container status", { containerStatuses: [] }],
    ["no digest", { containerStatuses: [{ name: "app" }] }],
  ])("answers imageDigest:null for %s, never the tag", async (_name, revisionBody) => {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
    mockCloudRun(service(), { body: revisionBody });
    expect(await readCloudRunService(params, env)).toMatchObject({ ok: true, revision: READY_REVISION, imageDigest: null });
  });

  it("a failed revision read keeps the service answer and gives imageDigest:null", async () => {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
    mockCloudRun(service(), { status: 403, body: { error: { code: 403, message: "denied" } } });
    expect(await readCloudRunService(params, env)).toMatchObject({ ok: true, found: true, ready: true, revision: READY_REVISION, imageDigest: null });
  });

  it("a service with no ready revision reads no revision: revision and imageDigest are null", async () => {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
    const calls = mockCloudRun(service({ latestReadyRevision: undefined }), { body: {} });
    expect(await readCloudRunService(params, env)).toMatchObject({ ok: true, revision: null, imageDigest: null });
    expect(calls).toEqual([{ url: SERVICE_URL, method: "GET" }]);
  });
});
