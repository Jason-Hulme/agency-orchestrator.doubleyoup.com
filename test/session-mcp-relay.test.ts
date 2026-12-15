// agency-orchestrator#203 (epic doubleyoup#1099, part 3): the POST /mcp relay of session MCP calls.
//
// What these tests pin, through the real Worker fetch handler with fetch captured:
//   - a valid call reaches app's /api/agency/agent-cli-mcp with the Worker's own bearer and the session token, the
//     JSON-RPC body goes in unchanged, and app's status and body come back unchanged with cache-control no-store;
//   - a missing or malformed token gets 401 and an oversized body gets 413, with no app call;
//   - a body that carries its own "token" key cannot change the token that app sees;
//   - the rate limit counts each token on its own behind one IP;
//   - no log line carries the token or the body.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import { _resetTokenCacheForTests } from "../src/app-client.js";
import { SESSION_MCP_BODY_MAX_BYTES, sessionMcpTokenFingerprint } from "../src/session-mcp-relay.js";

const APP_BASE_URL = "https://app.example.test";
const APP_ACCESS_TOKEN = "worker-own-app-token";
const WORKER_ORIGIN = "https://agency-worker.example.workers.dev";
const SESSION_TOKEN = "dys_" + "A1b2C3d4".repeat(5) + "xyz";
const OTHER_SESSION_TOKEN = "dys_" + "Z9y8X7w6".repeat(5) + "xyz";
const CALLER_IP = "192.0.2.50";
// A secret in the JSON-RPC body that must never reach a log line.
const SECRET_BODY_TEXT = "PRIVATE-TOOL-ARGUMENT-DO-NOT-LOG";
const JSON_RPC_BODY = JSON.stringify({
  jsonrpc: "2.0",
  id: 7,
  method: "tools/call",
  params: { name: "site_status", arguments: { note: SECRET_BODY_TEXT } },
});

interface CapturedRequest {
  url: string;
  auth: string | null;
  contentType: string | null;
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
      return new Response(JSON.stringify({ access_token: APP_ACCESS_TOKEN, expires_in: 3600 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    const headers = new Headers(init?.headers);
    const request: CapturedRequest = {
      url,
      auth: headers.get("authorization"),
      contentType: headers.get("content-type"),
      rawBody: typeof init?.body === "string" ? init.body : "",
    };
    captured.push(request);
    return replyFor(request);
  });
  return captured;
}

function captureLogs(): string[] {
  const lines: string[] = [];
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      lines.push(args.map((arg) => String(arg)).join(" "));
    });
  }
  return lines;
}

class FakeRateLimit {
  readonly keys: string[] = [];
  async limit(options: { key: string }): Promise<{ success: boolean }> {
    this.keys.push(options.key);
    return { success: true };
  }
  asBinding(): RateLimit {
    return this as unknown as RateLimit;
  }
}

function relayEnv(overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL,
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: "s".repeat(43),
    ...overrides,
  } as Env;
}

function mcpRequest(body: string, authorization: string | null = `Bearer ${SESSION_TOKEN}`): Request {
  const headers: Record<string, string> = { "content-type": "application/json", "CF-Connecting-IP": CALLER_IP };
  if (authorization !== null) {
    headers.authorization = authorization;
  }
  return new Request(`${WORKER_ORIGIN}/mcp`, { method: "POST", headers, body });
}

beforeEach(() => {
  _resetTokenCacheForTests();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("POST /mcp: a valid call is relayed", () => {
  it("sends the session token and the body to app with the Worker's own bearer and returns app's answer unchanged", async () => {
    const appAnswerText = JSON.stringify({ jsonrpc: "2.0", id: 7, result: { content: [{ type: "text", text: "ok" }] } });
    const captured = captureFetch(
      () => new Response(appAnswerText, { status: 200, headers: { "content-type": "application/json" } }),
    );

    const response = await worker.fetch(mcpRequest(JSON_RPC_BODY), relayEnv());

    expect(response.status).toBe(200);
    expect(await response.text()).toBe(appAnswerText);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(captured).toHaveLength(1);
    expect(captured[0].url).toBe(`${APP_BASE_URL}/api/agency/agent-cli-mcp`);
    expect(captured[0].auth).toBe(`Bearer ${APP_ACCESS_TOKEN}`);
    expect(captured[0].auth).not.toContain(SESSION_TOKEN);
    expect(captured[0].contentType).toBe("application/json");
    expect(JSON.parse(captured[0].rawBody)).toEqual({ token: SESSION_TOKEN, payload: JSON.parse(JSON_RPC_BODY) });
  });

  it("relays a batch body", async () => {
    const batch = JSON.stringify([
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      { jsonrpc: "2.0", id: 2, method: "ping" },
    ]);
    const captured = captureFetch(() => new Response("[]", { status: 200 }));
    await worker.fetch(mcpRequest(batch), relayEnv());
    expect(JSON.parse(captured[0].rawBody)).toEqual({ token: SESSION_TOKEN, payload: JSON.parse(batch) });
  });

  it("returns an app refusal with its status and body unchanged", async () => {
    const expectedRefusals = [
      { status: 401, code: -32001 },
      { status: 403, code: -32003 },
      { status: 400, code: -32600 },
    ];
    for (const refusal of expectedRefusals) {
      const appAnswerText = JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: refusal.code, message: "no" } });
      captureFetch(() => new Response(appAnswerText, { status: refusal.status, headers: { "content-type": "application/json" } }));
      captureLogs();
      const response = await worker.fetch(mcpRequest(JSON_RPC_BODY), relayEnv());
      expect(response.status).toBe(refusal.status);
      expect(await response.text()).toBe(appAnswerText);
      expect(response.headers.get("cache-control")).toBe("no-store");
      vi.restoreAllMocks();
    }
  });

  it("a body with its own token key cannot change the token app sees", async () => {
    const sneaky = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", token: OTHER_SESSION_TOKEN });
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    await worker.fetch(mcpRequest(sneaky), relayEnv());
    const sent = JSON.parse(captured[0].rawBody);
    expect(Object.keys(sent).sort()).toEqual(["payload", "token"]);
    expect(sent.token).toBe(SESSION_TOKEN);
    expect(sent.payload.token).toBe(OTHER_SESSION_TOKEN);
  });

  it("answers 502 with a JSON-RPC error when the app call throws", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("network down"));
    captureLogs();
    const response = await worker.fetch(mcpRequest(JSON_RPC_BODY), relayEnv());
    expect(response.status).toBe(502);
    expect(response.headers.get("cache-control")).toBe("no-store");
  });
});

describe("POST /mcp: refusals never call app", () => {
  const badAuthorizations: Array<{ name: string; authorization: string | null }> = [
    { name: "no Authorization header", authorization: null },
    { name: "a Basic header", authorization: `Basic ${SESSION_TOKEN}` },
    { name: "a token without the dys_ prefix", authorization: "Bearer " + "A1b2C3d4".repeat(5) },
    { name: "a token that is too short", authorization: "Bearer dys_abc" },
    { name: "a token that is too long", authorization: `Bearer dys_${"a".repeat(200)}` },
    { name: "a token with a bad character", authorization: "Bearer dys_" + "a".repeat(20) + "!!" },
    { name: "an empty Bearer", authorization: "Bearer " },
  ];

  for (const badCase of badAuthorizations) {
    it(`401 for ${badCase.name}`, async () => {
      const captured = captureFetch(() => new Response("{}", { status: 200 }));
      captureLogs();
      const response = await worker.fetch(mcpRequest(JSON_RPC_BODY, badCase.authorization), relayEnv());
      expect(response.status).toBe(401);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const body = (await response.json()) as { error: { code: number } };
      expect(body.error.code).toBe(-32001);
      expect(captured).toEqual([]);
      expect(vi.mocked(globalThis.fetch)).not.toHaveBeenCalled();
    });
  }

  it("413 for a body over the cap, with no app call", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    captureLogs();
    const oversized = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "x", params: { pad: "a".repeat(SESSION_MCP_BODY_MAX_BYTES) } });
    const response = await worker.fetch(mcpRequest(oversized), relayEnv());
    expect(response.status).toBe(413);
    const body = (await response.json()) as { error: { code: number } };
    expect(body.error.code).toBe(-32013);
    expect(captured).toEqual([]);
  });

  it("413 for a streamed body over the cap that declares no length", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    captureLogs();
    const chunk = new TextEncoder().encode("a".repeat(256 * 1024));
    let sentChunks = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        sentChunks += 1;
        controller.enqueue(chunk);
        if (sentChunks >= 8) {
          controller.close();
        }
      },
    });
    const request = new Request(`${WORKER_ORIGIN}/mcp`, {
      method: "POST",
      headers: { authorization: `Bearer ${SESSION_TOKEN}`, "CF-Connecting-IP": CALLER_IP },
      body: stream,
      duplex: "half",
    } as RequestInit);
    const response = await worker.fetch(request, relayEnv());
    expect(response.status).toBe(413);
    expect(captured).toEqual([]);
  });

  it("400 for a body that is not JSON, with no app call", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    captureLogs();
    const response = await worker.fetch(mcpRequest("{not json"), relayEnv());
    expect(response.status).toBe(400);
    expect(captured).toEqual([]);
  });

  it("400 for an empty body, with no app call", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    captureLogs();
    const response = await worker.fetch(mcpRequest(""), relayEnv());
    expect(response.status).toBe(400);
    expect(captured).toEqual([]);
  });

  it("does not route GET /mcp", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    const response = await worker.fetch(
      new Request(`${WORKER_ORIGIN}/mcp`, { method: "GET", headers: { "CF-Connecting-IP": CALLER_IP } }),
      relayEnv(),
    );
    expect(response.status).toBe(404);
    expect(captured).toEqual([]);
  });
});

describe("POST /mcp: the rate limit key", () => {
  it("counts each session token on its own behind one IP, and holds the token hash, never the token", async () => {
    captureFetch(() => new Response("{}", { status: 200 }));
    const limiter = new FakeRateLimit();
    const env = relayEnv({ CALLER_LIMIT_SESSION_MCP: limiter.asBinding() });

    await worker.fetch(mcpRequest(JSON_RPC_BODY, `Bearer ${SESSION_TOKEN}`), env);
    await worker.fetch(mcpRequest(JSON_RPC_BODY, `Bearer ${OTHER_SESSION_TOKEN}`), env);
    await worker.fetch(mcpRequest(JSON_RPC_BODY, `Bearer ${SESSION_TOKEN}`), env);

    const firstHash = await sessionMcpTokenFingerprint(SESSION_TOKEN);
    const secondHash = await sessionMcpTokenFingerprint(OTHER_SESSION_TOKEN);
    expect(firstHash).not.toBe(secondHash);
    expect(limiter.keys).toEqual([
      `${CALLER_IP}|${firstHash}`,
      `${CALLER_IP}|${secondHash}`,
      `${CALLER_IP}|${firstHash}`,
    ]);
    for (const key of limiter.keys) {
      expect(key).not.toContain(SESSION_TOKEN);
      expect(key).not.toContain(OTHER_SESSION_TOKEN);
    }
  });

  it("answers 429 with no app call when the limit refuses", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    captureLogs();
    const refusingLimiter = { limit: async () => ({ success: false }) } as unknown as RateLimit;
    const response = await worker.fetch(mcpRequest(JSON_RPC_BODY), relayEnv({ CALLER_LIMIT_SESSION_MCP: refusingLimiter }));
    expect(response.status).toBe(429);
    expect(captured).toEqual([]);
  });
});

describe("POST /mcp: a flood of random tokens from one IP", () => {
  it("reaches 429 on the IP-only counter before any app call, though every token has a new key", async () => {
    const captured = captureFetch(() => new Response("{}", { status: 200 }));
    captureLogs();
    const ipLimit = 5;
    const countsByKey = new Map<string, number>();
    const ipOnlyLimiter = {
      limit: async (options: { key: string }) => {
        const count = (countsByKey.get(options.key) ?? 0) + 1;
        countsByKey.set(options.key, count);
        return { success: count <= ipLimit };
      },
    } as unknown as RateLimit;
    const perTokenLimiter = new FakeRateLimit();
    const env = relayEnv({
      CALLER_LIMIT_SESSION_MCP: perTokenLimiter.asBinding(),
      CALLER_LIMIT_SESSION_MCP_IP: ipOnlyLimiter,
    });

    const statuses: number[] = [];
    for (let attempt = 0; attempt < ipLimit + 3; attempt += 1) {
      const randomToken = `dys_${String(attempt).padStart(20, "x")}`;
      const response = await worker.fetch(mcpRequest(JSON_RPC_BODY, `Bearer ${randomToken}`), env);
      statuses.push(response.status);
    }

    expect(statuses.slice(0, ipLimit)).toEqual(Array(ipLimit).fill(200));
    expect(statuses.slice(ipLimit)).toEqual([429, 429, 429]);
    // Only the requests under the limit reached app (one /oauth/token call is cached, so count the MCP posts).
    const mcpPosts = captured.filter((request) => request.url.endsWith("/api/agency/agent-cli-mcp"));
    expect(mcpPosts).toHaveLength(ipLimit);
    // The IP-only key holds the caller IP and nothing else.
    expect([...countsByKey.keys()]).toEqual([CALLER_IP]);
  });
});

describe("POST /mcp: logs", () => {
  it("never writes the token or the body to a log line, for a relay, an app refusal and every refusal", async () => {
    const logLines = captureLogs();
    const appRefusalText = JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32001, message: "no" } });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/oauth/token")) {
        return new Response(JSON.stringify({ access_token: APP_ACCESS_TOKEN, expires_in: 3600 }), { status: 200 });
      }
      return new Response(appRefusalText, { status: 401 });
    });

    await worker.fetch(mcpRequest(JSON_RPC_BODY), relayEnv());
    await worker.fetch(mcpRequest(JSON_RPC_BODY, "Bearer dys_bad!"), relayEnv());
    await worker.fetch(mcpRequest("{not json"), relayEnv());
    const oversized = JSON.stringify({ pad: "a".repeat(SESSION_MCP_BODY_MAX_BYTES), note: SECRET_BODY_TEXT });
    await worker.fetch(mcpRequest(oversized), relayEnv());
    await worker.fetch(mcpRequest(JSON_RPC_BODY), relayEnv({ CALLER_LIMIT_SESSION_MCP: { limit: async () => ({ success: false }) } as unknown as RateLimit }));

    expect(logLines.length).toBeGreaterThan(0);
    const allLogs = logLines.join("\n");
    expect(allLogs).not.toContain(SESSION_TOKEN);
    expect(allLogs).not.toContain("dys_bad");
    expect(allLogs).not.toContain(SECRET_BODY_TEXT);
    expect(allLogs).not.toContain(APP_ACCESS_TOKEN);
    expect(allLogs).toContain("app answered HTTP 401");
  });
});
