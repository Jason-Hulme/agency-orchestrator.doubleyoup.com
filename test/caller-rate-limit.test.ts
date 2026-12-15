// hub#840: the per-IP rate limit after the IP lock and before any handler.

import { describe, it, expect, vi, afterEach } from "vitest";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import {
  callerRateLimitClassForRoute,
  CALLER_RATE_LIMITS,
  MISSING_CALLER_KEY,
} from "../src/caller-rate-limit.js";

const PLATFORM_IP = "198.51.100.10";
const OTHER_PLATFORM_IP = "198.51.100.11";
const STRANGER_IP = "198.51.100.99";
const SETUP_SECRET = "0123456789abcdef0123456789abcdef-setup";

afterEach(() => {
  vi.restoreAllMocks();
});

/** A stand-in Rate Limiting binding: it allows `limit` calls per key, then refuses. */
class FakeRateLimit {
  readonly keys: string[] = [];
  private readonly countByKey = new Map<string, number>();

  constructor(private readonly limitPerKey: number) {}

  async limit(options: { key: string }): Promise<{ success: boolean }> {
    this.keys.push(options.key);
    const nextCount = (this.countByKey.get(options.key) ?? 0) + 1;
    this.countByKey.set(options.key, nextCount);
    return { success: nextCount <= this.limitPerKey };
  }

  asBinding(): RateLimit {
    return this as unknown as RateLimit;
  }
}

class MemoryKv {
  async get(): Promise<unknown> {
    return null;
  }
  async put(): Promise<void> {}
  asBinding(): KVNamespace {
    return this as unknown as KVNamespace;
  }
}

interface NonceStoreSpy {
  binding: Env["NONCE_STORE"];
  calls: string[];
}

function nonceStoreSpy(): NonceStoreSpy {
  const calls: string[] = [];
  const binding = {
    idFromName: (name: string) => {
      calls.push(`idFromName:${name}`);
      return name;
    },
    get: () => ({
      consume: async () => {
        calls.push("consume");
        return "fresh" as const;
      },
      countRequest: async () => {
        calls.push("countRequest");
        return { allowed: true as const };
      },
    }),
  } as unknown as Env["NONCE_STORE"];
  return { binding, calls };
}

interface Limiters {
  setup: FakeRateLimit;
  actuate: FakeRateLimit;
  site: FakeRateLimit;
  sessionMcp: FakeRateLimit;
}

function realLimiters(): Limiters {
  return {
    setup: new FakeRateLimit(CALLER_RATE_LIMITS.setup),
    actuate: new FakeRateLimit(CALLER_RATE_LIMITS.actuate),
    site: new FakeRateLimit(CALLER_RATE_LIMITS.site),
    sessionMcp: new FakeRateLimit(CALLER_RATE_LIMITS.sessionMcp),
  };
}

function envWith(limiters: Limiters, nonceStore: NonceStoreSpy, overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: "secret-xyz",
    DY_SIGNING_PUBLIC_KEY: "unused",
    DY_SETUP_SECRET: SETUP_SECRET,
    PLATFORM_IPS: `${PLATFORM_IP}, ${OTHER_PLATFORM_IP}`,
    ALLOWED_ADMIN_IPS: PLATFORM_IP,
    IP_LOCK_MODE: "enforce",
    IP_LOCK: new MemoryKv().asBinding(),
    NONCE_STORE: nonceStore.binding,
    CALLER_LIMIT_SETUP: limiters.setup.asBinding(),
    CALLER_LIMIT_ACTUATE: limiters.actuate.asBinding(),
    CALLER_LIMIT_SITE: limiters.site.asBinding(),
    CALLER_LIMIT_SESSION_MCP: limiters.sessionMcp.asBinding(),
    ...overrides,
  };
}

function requestFrom(ip: string | null, method: string, path: string, body?: string): Request {
  const headers = new Headers({ "content-type": "application/json" });
  if (ip !== null) {
    headers.set("CF-Connecting-IP", ip);
  }
  // A GET request cannot carry a body.
  if (method === "GET") {
    return new Request(`https://worker.example.test${path}`, { method, headers });
  }
  return new Request(`https://worker.example.test${path}`, { method, headers, body });
}

describe("callerRateLimitClassForRoute", () => {
  it("gives each limited route its class and leaves the open routes alone", () => {
    expect(callerRateLimitClassForRoute("POST", "/validate")).toBe("setup");
    expect(callerRateLimitClassForRoute("GET", "/whoami")).toBe("setup");
    expect(callerRateLimitClassForRoute("POST", "/complete")).toBe("setup");
    expect(callerRateLimitClassForRoute("POST", "/enroll-host")).toBe("setup");
    expect(callerRateLimitClassForRoute("POST", "/actuate")).toBe("actuate");
    expect(callerRateLimitClassForRoute("POST", "/media/site-1/upload")).toBe("site");
    expect(callerRateLimitClassForRoute("POST", "/media/backup-actuate")).toBe("site");
    expect(callerRateLimitClassForRoute("POST", "/agent-cli/event")).toBe("site");
    expect(callerRateLimitClassForRoute("POST", "/mcp")).toBe("sessionMcp");
    expect(callerRateLimitClassForRoute("GET", "/mcp")).toBeNull();
    expect(callerRateLimitClassForRoute("GET", "/")).toBeNull();
    expect(callerRateLimitClassForRoute("GET", "/health")).toBeNull();
    expect(callerRateLimitClassForRoute("GET", "/enroll-host")).toBeNull();
  });

  it("uses the limits of the issue", () => {
    expect(CALLER_RATE_LIMITS).toEqual({ setup: 10, actuate: 600, site: 1200, sessionMcp: 600, sessionMcpIp: 6000 });
  });
});

describe("per-IP limit, each class", () => {
  const cases: Array<{ name: string; method: string; path: string; limiter: keyof Limiters; limit: number }> = [
    { name: "POST /validate", method: "POST", path: "/validate", limiter: "setup", limit: 10 },
    { name: "GET /whoami", method: "GET", path: "/whoami", limiter: "setup", limit: 10 },
    { name: "POST /complete", method: "POST", path: "/complete", limiter: "setup", limit: 10 },
    { name: "POST /enroll-host", method: "POST", path: "/enroll-host", limiter: "setup", limit: 10 },
    { name: "POST /actuate", method: "POST", path: "/actuate", limiter: "actuate", limit: 600 },
    { name: "POST /media/*", method: "POST", path: "/media/site-1/upload", limiter: "site", limit: 1200 },
    { name: "POST /media/backup-actuate", method: "POST", path: "/media/backup-actuate", limiter: "site", limit: 1200 },
    { name: "POST /agent-cli/*", method: "POST", path: "/agent-cli/event", limiter: "site", limit: 1200 },
  ];

  for (const testCase of cases) {
    it(`${testCase.name}: the ${testCase.limit + 1}th request in a window is a 429 with Retry-After`, async () => {
      vi.spyOn(console, "warn").mockImplementation(() => undefined);
      const limiters = realLimiters();
      const env = envWith(limiters, nonceStoreSpy(), { IP_LOCK_MODE: "log" });
      // Fill the window for this IP straight on the binding (one request is one call).
      for (let callIndex = 0; callIndex < testCase.limit; callIndex += 1) {
        await limiters[testCase.limiter].limit({ key: PLATFORM_IP });
      }

      const refused = await worker.fetch(requestFrom(PLATFORM_IP, testCase.method, testCase.path, "{}"), env);
      expect(refused.status).toBe(429);
      expect(refused.headers.get("retry-after")).toBe("60");
    });
  }

  it("a request inside the limit goes on to the handler", async () => {
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy());
    const response = await worker.fetch(requestFrom(PLATFORM_IP, "POST", "/actuate", "not json"), env);
    expect(response.status).not.toBe(429);
    expect(limiters.actuate.keys).toEqual([PLATFORM_IP]);
    expect(limiters.setup.keys).toEqual([]);
    expect(limiters.site.keys).toEqual([]);
  });

  it("GET / and GET /health are not limited", async () => {
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy());
    await worker.fetch(requestFrom(PLATFORM_IP, "GET", "/health"), env);
    await worker.fetch(requestFrom(PLATFORM_IP, "GET", "/"), env);
    expect(limiters.setup.keys).toEqual([]);
    expect(limiters.actuate.keys).toEqual([]);
    expect(limiters.site.keys).toEqual([]);
  });

  it("the 11th /validate from one IP is a 429 through the real counting path", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 403 }));
    const env = envWith(realLimiters(), nonceStoreSpy());
    const statuses: number[] = [];
    for (let requestIndex = 0; requestIndex < 11; requestIndex += 1) {
      const response = await worker.fetch(requestFrom(PLATFORM_IP, "POST", "/validate"), env);
      statuses.push(response.status);
    }
    expect(statuses.slice(0, 10).every((status) => status !== 429)).toBe(true);
    expect(statuses[10]).toBe(429);
  });
});

describe("per-IP isolation and the missing header", () => {
  it("a second IP is not affected by the first one's limit", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy());
    for (let callIndex = 0; callIndex < 10; callIndex += 1) {
      await limiters.setup.limit({ key: PLATFORM_IP });
    }
    const first = await worker.fetch(requestFrom(PLATFORM_IP, "GET", "/whoami"), env);
    const second = await worker.fetch(requestFrom(OTHER_PLATFORM_IP, "GET", "/whoami"), env);
    expect(first.status).toBe(429);
    expect(second.status).not.toBe(429);
  });

  it("a missing CF-Connecting-IP counts against one shared key and does not skip the limit (log mode)", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy(), { IP_LOCK_MODE: "log" });
    for (let requestIndex = 0; requestIndex < 10; requestIndex += 1) {
      await worker.fetch(requestFrom(null, "GET", "/whoami"), env);
    }
    const refused = await worker.fetch(requestFrom(null, "GET", "/whoami"), env);
    expect(refused.status).toBe(429);
    expect(new Set(limiters.setup.keys)).toEqual(new Set([MISSING_CALLER_KEY]));
  });

  it("an unreadable header value uses the shared missing key too", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy(), { IP_LOCK_MODE: "log" });
    await worker.fetch(requestFrom("not-an-ip", "GET", "/whoami"), env);
    expect(limiters.setup.keys).toEqual([MISSING_CALLER_KEY]);
  });

  it("two spellings of one IPv4 address share one counter", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy(), { IP_LOCK_MODE: "log" });
    await worker.fetch(requestFrom("192.0.2.9", "GET", "/whoami"), env);
    await worker.fetch(requestFrom("::ffff:192.0.2.9", "GET", "/whoami"), env);
    expect(limiters.setup.keys).toEqual(["192.0.2.9", "192.0.2.9"]);
  });

  it("a Worker without the bindings still serves (the limit is off, one log line)", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith(realLimiters(), nonceStoreSpy(), {
      CALLER_LIMIT_SETUP: undefined,
      CALLER_LIMIT_ACTUATE: undefined,
      CALLER_LIMIT_SITE: undefined,
      CALLER_LIMIT_SESSION_MCP: undefined,
    });
    const response = await worker.fetch(requestFrom(PLATFORM_IP, "POST", "/actuate", "not json"), env);
    expect(response.status).not.toBe(429);
  });
});

describe("order: IP lock, then the limit, then the handler", () => {
  it("enforce: an IP-lock miss is a bare 404 and never counts against the limit", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy());
    for (let callIndex = 0; callIndex < 50; callIndex += 1) {
      const response = await worker.fetch(requestFrom(STRANGER_IP, "POST", "/actuate", "{}"), env);
      expect(response.status).toBe(404);
      expect(await response.text()).toBe("");
    }
    expect(limiters.actuate.keys).toEqual([]);
  });

  it("an over-limit request reads no body, calls no nonce store and goes nowhere outbound", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}"));
    const limiters = realLimiters();
    const nonceStore = nonceStoreSpy();
    const env = envWith(limiters, nonceStore);
    for (let callIndex = 0; callIndex < CALLER_RATE_LIMITS.actuate; callIndex += 1) {
      await limiters.actuate.limit({ key: PLATFORM_IP });
    }

    const request = requestFrom(PLATFORM_IP, "POST", "/actuate", JSON.stringify({ job: {}, signature: "x" }));
    const readSpy = vi.spyOn(request, "text");
    const jsonSpy = vi.spyOn(request, "json");
    const cloneSpy = vi.spyOn(request, "clone");
    const response = await worker.fetch(request, env);

    expect(response.status).toBe(429);
    expect(request.bodyUsed).toBe(false);
    expect(readSpy).not.toHaveBeenCalled();
    expect(jsonSpy).not.toHaveBeenCalled();
    expect(cloneSpy).not.toHaveBeenCalled();
    expect(nonceStore.calls).toEqual([]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("the check order is lock, then limit: the limit sees only a caller that passed the lock", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy());
    await worker.fetch(requestFrom(STRANGER_IP, "POST", "/actuate", "{}"), env);
    expect(limiters.actuate.keys).toEqual([]);
    await worker.fetch(requestFrom(PLATFORM_IP, "POST", "/actuate", "{}"), env);
    expect(limiters.actuate.keys).toEqual([PLATFORM_IP]);
  });
});

describe("guard log lines hold no caller IP", () => {
  it("the 429 line has the route, the class, the limit and a count, and no IP", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const limiters = realLimiters();
    const env = envWith(limiters, nonceStoreSpy());
    for (let callIndex = 0; callIndex < 10; callIndex += 1) {
      await limiters.setup.limit({ key: PLATFORM_IP });
    }
    await worker.fetch(requestFrom(PLATFORM_IP, "GET", "/whoami"), env);

    const lines = warnSpy.mock.calls.map((call) => String(call[0])).filter((line) => line.startsWith("rate-limit: refused"));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^rate-limit: refused route=GET \/whoami class=setup limit=10\/60s refusals=\d+$/);
    expect(lines[0]).not.toContain(PLATFORM_IP);
  });

  it("no guard line of an IP-lock miss or a 429 contains the caller IP", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith(realLimiters(), nonceStoreSpy());
    await worker.fetch(requestFrom(STRANGER_IP, "POST", "/actuate", "{}"), env);
    const logEnv = envWith(realLimiters(), nonceStoreSpy(), { IP_LOCK_MODE: "log" });
    await worker.fetch(requestFrom(STRANGER_IP, "GET", "/health"), logEnv);
    for (const call of warnSpy.mock.calls) {
      expect(String(call[0])).not.toContain(STRANGER_IP);
    }
    expect(warnSpy).toHaveBeenCalled();
  });
});

describe("POST /validate callerGuard row", () => {
  async function validateBody(env: Env): Promise<{ ok: boolean; callerGuard: Record<string, unknown> & { ok: boolean; detail: string } }> {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 403 }));
    const request = requestFrom(PLATFORM_IP, "POST", "/validate");
    request.headers.set("authorization", `Bearer ${SETUP_SECRET}`);
    const response = await worker.fetch(request, env);
    expect(response.status).toBe(200);
    return (await response.json()) as never;
  }

  it("log mode: reports the mode, the platform count and a never-synced cell list, and stays green", async () => {
    const env = envWith(realLimiters(), nonceStoreSpy(), { IP_LOCK_MODE: "log", PLATFORM_IPS: undefined });
    const body = await validateBody(env);
    expect(body.callerGuard.ok).toBe(true);
    expect(body.callerGuard.mode).toBe("log");
    expect(body.callerGuard.platformIpCount).toBe(0);
    expect(body.callerGuard.detail).toContain("mode log");
    expect(body.callerGuard.detail).toContain("0 valid platform entries");
    expect(body.callerGuard.detail).toContain("cell list never synced");
  });

  it("enforce mode with a platform list: green, and the detail names the platform count", async () => {
    const env = envWith(realLimiters(), nonceStoreSpy());
    const body = await validateBody(env);
    expect(body.callerGuard.ok).toBe(true);
    expect(body.callerGuard.mode).toBe("enforce");
    expect(body.callerGuard.platformIpCount).toBe(2);
  });

  it("enforce mode with an empty platform list is red and turns the roll-up red", async () => {
    const env = envWith(realLimiters(), nonceStoreSpy(), { PLATFORM_IPS: undefined, ALLOWED_ADMIN_IPS: PLATFORM_IP });
    // The admin list lets the caller reach /validate; the platform list is empty.
    const body = await validateBody(env);
    expect(body.callerGuard.ok).toBe(false);
    expect(body.ok).toBe(false);
    expect(body.callerGuard.detail).toMatch(/no valid entry in enforce mode/);
  });

  it("reports the entry count and version of a synced cell list", async () => {
    const kv = {
      get: async () => ({ ips: ["192.0.2.1", "192.0.2.2"], version: 7, updatedAt: "2026-12-10T00:00:00.000Z" }),
      put: async () => undefined,
    } as unknown as KVNamespace;
    const env = envWith(realLimiters(), nonceStoreSpy(), { IP_LOCK: kv });
    const body = await validateBody(env);
    expect(body.callerGuard.detail).toContain("cell list 2 entries, version 7");
  });

  it("the row holds no IP address", async () => {
    const env = envWith(realLimiters(), nonceStoreSpy());
    const body = await validateBody(env);
    const text = JSON.stringify(body.callerGuard);
    expect(text).not.toContain(PLATFORM_IP);
    expect(text).not.toContain(OTHER_PLATFORM_IP);
  });
});
