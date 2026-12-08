import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import * as validators from "../src/validators.js";
import * as appClient from "../src/app-client.js";
import { actuateZoneCacheStats, probeAnalyticsScope } from "../src/actuate-zone-cache-stats.js";
import { validateZoneCacheStatsParams } from "../src/dispatch-params-zone-cache-stats.js";
import { canonicalizeDispatchJob, DISPATCH_OPS, type DispatchJob } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";

const WINDOW_END = "2026-12-04T10:00:00.000Z";
const WINDOW_START = "2026-12-03T10:00:00.000Z";
const TOKEN = "private-cloudflare-token";
const ZONE_ID = "a".repeat(32);
const SECOND_ZONE_ID = "b".repeat(32);
const ZONE = { id: ZONE_ID, name: "agency.example" };
const PARAMS = { windowEnd: WINDOW_END };

function environment(overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client",
    DY_CLIENT_SECRET: "secret",
    CF_DNS_API_TOKEN: TOKEN,
    CF_CUSTOM_HOSTNAME_ZONE: "agency.example",
    ...overrides,
  } as Env;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function row(host: string, count: number) {
  return { count, dimensions: { clientRequestHTTPHost: host } };
}

function analytics(all: unknown = [], cached: unknown = []): Response {
  return json({ data: { viewer: { zones: [{ all, cached }] } } });
}

interface Query {
  query: string;
  variables: {
    zoneTag: string;
    allFilter?: Record<string, unknown>;
    cachedFilter?: Record<string, unknown>;
  };
}

function queryFrom(init?: RequestInit): Query {
  return JSON.parse(String(init?.body)) as Query;
}

function mockAnalytics(answer: (query: Query) => Response, zones: unknown[] = [ZONE]) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = new URL(String(input));
    expect(url.origin).toBe("https://api.cloudflare.com");
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(init?.redirect).toBe("manual");
    expect(init?.signal).toBeDefined();
    if (url.pathname === "/client/v4/zones") {
      expect(init?.method).toBe("GET");
      return json({ success: true, result: zones });
    }
    expect(url.pathname).toBe("/client/v4/graphql");
    expect(init?.method).toBe("POST");
    return answer(queryFrom(init));
  });
}

beforeEach(() => {
  vi.spyOn(Date, "now").mockReturnValue(Date.parse(WINDOW_END));
  vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("zone-cache-stats parameter boundary", () => {
  it("is registered in both signed dispatch lists", () => {
    expect(DISPATCH_OPS).toContain("zone-cache-stats");
    expect(DISPATCH_OP_REGISTRY["zone-cache-stats"].validateParams(PARAMS)).toEqual({ ok: true, params: PARAMS });
  });

  it("accepts the current whole hour and exactly 31 days ago", () => {
    expect(validateZoneCacheStatsParams(PARAMS)).toEqual({ ok: true, params: PARAMS });
    expect(validateZoneCacheStatsParams({ windowEnd: "2026-11-03T10:00:00.000Z" }).ok).toBe(true);
    vi.mocked(Date.now).mockReturnValue(Date.parse(WINDOW_END) + 1);
    expect(validateZoneCacheStatsParams({ windowEnd: "2026-11-03T10:00:00.000Z" }).ok).toBe(false);
  });

  it.each([
    undefined, null, [], {}, { windowEnd: 42 },
    { windowEnd: "2026-12-04T11:00:00.000Z" },
    { windowEnd: "2026-11-03T09:00:00.000Z" },
    { windowEnd: "2026-12-04T10:01:00.000Z" },
    { windowEnd: "2026-12-04T10:00:01.000Z" },
    { windowEnd: "2026-12-04T10:00:00Z" },
    { windowEnd: "2026-12-04T10:00:00.000+00:00" },
    { windowEnd: "2026-02-30T10:00:00.000Z" },
    { windowEnd: "not-a-date" },
  ])("refuses invalid timestamps and shapes: %j", (params) => {
    expect(validateZoneCacheStatsParams(params).ok).toBe(false);
  });

  it.each(["zone", "zones", "hosts", "filters", "query", "token", "cursor", "windowStart", "__proto__"])(
    "refuses caller-supplied %s", (key) => {
      const params = JSON.parse(`{"windowEnd":"${WINDOW_END}","${key}":"injected"}`);
      expect(validateZoneCacheStatsParams(params).ok).toBe(false);
    },
  );
});

describe("collection query and scope", () => {
  it("uses the exact 24-hour HTML 200 eyeball filters and cached statuses, returning only counts", async () => {
    const fetchMock = mockAnalytics((query) => {
      const common = {
        datetime_geq: WINDOW_START,
        datetime_lt: WINDOW_END,
        requestSource: "eyeball",
        edgeResponseContentTypeName: "html",
        edgeResponseStatus: 200,
        clientRequestPath_notlike: "/wp-admin/%",
        userAgent_notlike: "%Uptime-Kuma%",
      };
      expect(query.variables).toEqual({
        zoneTag: ZONE_ID,
        allFilter: common,
        cachedFilter: { ...common, cacheStatus_in: ["hit", "stale", "updating"] },
      });
      expect(query.query).toContain("orderBy: [clientRequestHTTPHost_ASC]");
      expect(query.query).toContain("limit: 10000");
      expect(query.query).not.toMatch(/mutation|clientIP|cookie|URI|sampleInterval/);
      return analytics([row("customer.example", 200.5), row("www.customer.example", 100)], [row("customer.example", 125)]);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toEqual({
      ok: true, op: "zone-cache-stats", windowStart: WINDOW_START, windowEnd: WINDOW_END,
      hosts: [
        { host: "customer.example", pages200: 200.5, cached200: 125 },
        { host: "www.customer.example", pages200: 100, cached200: 0 },
      ],
    });
    expect(String(fetchMock.mock.calls[0][0])).toContain("name=agency.example");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });

  it("aggregates hosts across every visible zone when no zone is configured", async () => {
    const fetchMock = mockAnalytics(
      (query) => analytics([row("customer.example", query.variables.zoneTag === ZONE_ID ? 50 : 100)], [row("customer.example", 20)]),
      [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }],
    );
    const result = await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }));
    expect(result).toMatchObject({ ok: true, hosts: [{ host: "customer.example", pages200: 150, cached200: 40 }] });
    expect(String(fetchMock.mock.calls[0][0])).not.toContain("name=");
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("pages all zones, including a short final zone page", async () => {
    const zones = Array.from({ length: 50 }, (_, index) => ({ id: (index + 1).toString(16).padStart(32, "0"), name: `z${index}.example` }));
    const queried: string[] = [];
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/zones")) {
        const page = Number(url.searchParams.get("page"));
        return json({ success: true, result: page === 1 ? zones : [ZONE], result_info: { page, total_pages: 2 } });
      }
      queried.push(queryFrom(init).variables.zoneTag);
      return analytics();
    });
    // The bounded request budget must reject this agency rather than silently measuring only some zones.
    const result = await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }));
    expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(result).not.toHaveProperty("hosts");
    expect(fetchMock).toHaveBeenCalledTimes(40);
    expect(queried.length).toBe(38);
    expect(String(fetchMock.mock.calls[1][0])).toContain("page=2");
  });

  it("returns a successful empty measurement and excludes port hosts and IP literals", async () => {
    mockAnalytics(() => analytics([row("192.0.2.1", 10), row("[2001:db8::1]", 5), row("customer.example:443", 20)]));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toEqual({
      ok: true, op: "zone-cache-stats", windowStart: WINDOW_START, windowEnd: WINDOW_END, hosts: [],
    });
  });

  it("normalizes host casing without losing contributions", async () => {
    mockAnalytics(() => analytics([row("CUSTOMER.EXAMPLE", 10), row("customer.example", 20)], [row("customer.example", 5)]));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({
      ok: true, hosts: [{ host: "customer.example", pages200: 30, cached200: 5 }],
    });
  });

  it("pages total and cached aliases independently with host cursors", async () => {
    const firstPage = Array.from({ length: 10_000 }, (_, index) => row(`h${String(index).padStart(5, "0")}.example`, 10));
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      if (queries.length === 1) {
        return analytics(firstPage, firstPage.map((entry) => ({ ...entry, count: 2 })));
      }
      if (queries.length === 2) {
        expect(query.variables.allFilter?.clientRequestHTTPHost_gt).toBe("h09999.example");
        expect(query.variables.cachedFilter?.clientRequestHTTPHost_gt).toBe("h09999.example");
        return analytics(firstPage.map((entry, index) => row(`j${String(index).padStart(5, "0")}.example`, 10)), []);
      }
      expect(query.variables.allFilter?.clientRequestHTTPHost_gt).toBe("j09999.example");
      expect(query.variables).not.toHaveProperty("cachedFilter");
      expect(query.query).not.toContain("cached:");
      return analytics([row("last.example", 50)]);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.hosts).toHaveLength(20_001);
    expect(result.hosts[0]).toEqual({ host: "h00000.example", pages200: 10, cached200: 2 });
    expect(result.hosts.at(-1)).toEqual({ host: "last.example", pages200: 50, cached200: 0 });
    expect(queries).toHaveLength(3);
  });

  it("continues the cached alias when total alias finishes first", async () => {
    const cachedPage = Array.from({ length: 10_000 }, (_, index) => row(`h${String(index).padStart(5, "0")}.example`, 1));
    let page = 0;
    mockAnalytics((query) => {
      page += 1;
      if (page === 1) return analytics(cachedPage.map((entry) => ({ ...entry, count: 2 })), cachedPage);
      if (page === 2) return analytics([], cachedPage.map((entry, index) => row(`j${String(index).padStart(5, "0")}.example`, 1)));
      expect(query.variables).not.toHaveProperty("allFilter");
      expect(query.variables.cachedFilter?.clientRequestHTTPHost_gt).toBe("j09999.example");
      return analytics([], []);
    });
    // These later cached-only hosts have no total count. Never turn that inconsistency into a success.
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(page).toBe(3);
  });
});

describe("closed failures and privacy", () => {
  it.each([
    ["missing alias", { data: { viewer: { zones: [{ all: [] }] } } }],
    ["unavailable zone", { data: { viewer: { zones: [] } } }],
    ["null zone", { data: { viewer: { zones: [null] } } }],
    ["missing data", {}],
    ["malformed errors", { errors: "provider-secret", data: { viewer: { zones: [{ all: [], cached: [] }] } } }],
    ["GraphQL errors with data", { errors: [{ message: "provider-secret" }], data: { viewer: { zones: [{ all: [], cached: [] }] } } }],
  ])("rejects %s", async (_name, body) => {
    mockAnalytics(() => json(body));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(result).not.toHaveProperty("hosts");
    expect(JSON.stringify(result)).not.toContain("provider-secret");
    expect(JSON.stringify(vi.mocked(console.warn).mock.calls)).not.toContain("provider-secret");
  });

  it.each([-1, Number.POSITIVE_INFINITY, Number.NaN, Number.MAX_SAFE_INTEGER + 1, "123", null])(
    "rejects unusable counts: %s", async (count) => {
      mockAnalytics(() => analytics([{ count, dimensions: { clientRequestHTTPHost: "customer.example" } }]));
      expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    },
  );

  it.each([
    [[row("customer.example", 1)], [row("customer.example", 2)]],
    [[], [row("customer.example", 1)]],
    [[row("customer.example", 1), row("customer.example", 1)], []],
    [[row("z.example", 1), row("a.example", 1)], []],
    [[row("customer.example/private", 1)], []],
  ])("rejects inconsistent or non-progressing rows", async (all, cached) => {
    mockAnalytics(() => analytics(all, cached));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
  });

  it("rejects a repeating host cursor on a later page", async () => {
    const rows = Array.from({ length: 10_000 }, (_, index) => row(`h${String(index).padStart(5, "0")}.example`, 1));
    mockAnalytics(() => analytics(rows));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
  });

  it.each([401, 403])("maps HTTP %s analytics denial to analytics-read-missing", async (status) => {
    mockAnalytics(() => json({ errors: [{ message: TOKEN }] }, status));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "analytics-read-missing" });
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });

  it("maps GraphQL authorization errors without exposing their contents", async () => {
    mockAnalytics(() => json({ errors: [{ message: `not authorized: ${TOKEN} https://private.example/path` }] }));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "analytics-read-missing" });
    const output = JSON.stringify([result, vi.mocked(console.warn).mock.calls]);
    expect(output).not.toContain(TOKEN);
    expect(output).not.toContain("private.example");
  });

  it("discards all successful zones when a later zone fails", async () => {
    mockAnalytics((query) => {
      if (query.variables.zoneTag === ZONE_ID) return analytics([row("customer.example", 10)]);
      return json({ errors: [{ message: "not authorized" }] });
    }, [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }]);
    const result = await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }));
    expect(result).toMatchObject({ ok: false, reason: "analytics-read-missing" });
    expect(result).not.toHaveProperty("hosts");
  });

  it.each([
    { success: false, result: [ZONE] },
    { success: true, result: [] },
    { success: true, result: [ZONE, ZONE] },
    { success: true, result: [{ ...ZONE, name: "outside.example" }] },
    { success: true, result: [ZONE], result_info: { page: 2, total_pages: 2 } },
    { success: true, result: [ZONE], result_info: { page: 1, total_pages: 2 } },
    { success: true, result: [ZONE], errors: [{ message: TOKEN }] },
  ])("fails malformed, missing or out-of-scope zone discovery", async (body) => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(json(body));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("does not discover zones when configuration is invalid or the token is missing", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    expect(await actuateZoneCacheStats(PARAMS, environment({ CF_DNS_API_TOKEN: undefined }))).toMatchObject({ ok: false });
    expect(await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: "not a zone" }))).toMatchObject({ ok: false });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("fails oversized bodies, invalid JSON, network errors and non-success HTTP without leaking bodies", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    for (const response of [new Response("x".repeat(8 * 1024 * 1024 + 1)), new Response(TOKEN), new Response(TOKEN, { status: 429 })]) {
      fetchMock.mockResolvedValueOnce(response);
      const result = await actuateZoneCacheStats(PARAMS, environment());
      expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
      expect(JSON.stringify(result)).not.toContain(TOKEN);
    }
    fetchMock.mockRejectedValueOnce(new Error(TOKEN));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(JSON.stringify(vi.mocked(console.warn).mock.calls)).not.toContain(TOKEN);
  });

  it("fails when accumulated counts overflow", async () => {
    mockAnalytics(() => analytics([row("customer.example", Number.MAX_SAFE_INTEGER)]), [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }]);
    expect(await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }))).toMatchObject({ ok: false, reason: "collection-failed" });
  });

  it("stops at the elapsed runtime budget without starting another request", async () => {
    mockAnalytics(() => analytics());
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementationOnce(async () => {
      vi.mocked(Date.now).mockReturnValue(Date.parse(WINDOW_END) + 60_000);
      return json({ success: true, result: [ZONE] });
    });
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

function base64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

async function signingKeys() {
  const keys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const publicBytes = new Uint8Array(await crypto.subtle.exportKey("spki", keys.publicKey) as ArrayBuffer);
  return { privateKey: keys.privateKey, pem: `-----BEGIN PUBLIC KEY-----\n${base64(publicBytes)}\n-----END PUBLIC KEY-----` };
}

async function dispatchRequest(job: DispatchJob, privateKey: CryptoKey): Promise<Request> {
  const message = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = base64(new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, message)));
  return new Request("https://worker.example.test/actuate", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ job, signature }),
  });
}

describe("signed dispatch path", () => {
  it("requires a valid signature, burns the nonce, validates params, and returns the normal operation envelope", async () => {
    const keys = await signingKeys();
    const consumed = new Set<string>();
    const consume = vi.fn(async (nonce: string) => {
      if (consumed.has(nonce)) return "replay" as const;
      consumed.add(nonce);
      return "fresh" as const;
    });
    const env = environment({
      DY_SIGNING_PUBLIC_KEY: keys.pem,
      NONCE_STORE: { idFromName: () => ({}), get: () => ({ consume }) } as unknown as Env["NONCE_STORE"],
    });
    const job: DispatchJob = { op: "zone-cache-stats", params: JSON.stringify(PARAMS), accountId: "agency-example", timestamp: WINDOW_END, nonce: "cache-stats-nonce-1" };
    const fetchMock = mockAnalytics(() => analytics([row("customer.example", 5)]));
    const signed = await dispatchRequest(job, keys.privateKey);
    const envelope = await signed.clone().json() as { signature: string; job: DispatchJob };
    envelope.job.params = JSON.stringify({ ...PARAMS, token: "injection" });
    const tampered = new Request(signed.url, { method: "POST", body: JSON.stringify(envelope) });
    expect((await worker.fetch(tampered, env)).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(consume).not.toHaveBeenCalled();

    const result = await worker.fetch(signed.clone(), env);
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({ ok: true, op: "zone-cache-stats", hosts: [{ host: "customer.example", pages200: 5, cached200: 0 }] });
    expect(consume).toHaveBeenCalledTimes(1);
    expect((await worker.fetch(signed, env)).status).toBe(401);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const invalid = { ...job, nonce: "cache-stats-nonce-2", params: JSON.stringify({ ...PARAMS, query: "injection" }) };
    expect((await worker.fetch(await dispatchRequest(invalid, keys.privateKey), env)).status).toBe(400);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});

describe("Analytics Read advisory", () => {
  it("probes every selected zone using the same filters with one row per alias", async () => {
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      expect(query.query).toContain("limit: 1");
      expect(query.variables.allFilter).toMatchObject({ datetime_geq: WINDOW_START, datetime_lt: WINDOW_END, edgeResponseStatus: 200, edgeResponseContentTypeName: "html", requestSource: "eyeball", clientRequestPath_notlike: "/wp-admin/%", userAgent_notlike: "%Uptime-Kuma%" });
      expect(query.variables.cachedFilter).toMatchObject({ clientRequestPath_notlike: "/wp-admin/%", userAgent_notlike: "%Uptime-Kuma%" });
      expect(query.variables.cachedFilter?.cacheStatus_in).toEqual(["hit", "stale", "updating"]);
      return analytics();
    }, [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }]);
    expect(await probeAnalyticsScope(environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }))).toMatchObject({ canReadAnalytics: true });
    expect(queries.map((query) => query.variables.zoneTag)).toEqual([ZONE_ID, SECOND_ZONE_ID]);
  });

  it("reports a later denied zone without declaring analytics readable", async () => {
    mockAnalytics((query) => query.variables.zoneTag === ZONE_ID ? analytics() : json({ errors: [{ message: "permission denied" }] }), [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }]);
    expect(await probeAnalyticsScope(environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }))).toMatchObject({ canReadAnalytics: false, reason: "analytics-read-missing" });
  });

  it("keeps successful DNS validation green when Analytics Read is missing", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = new URL(String(input));
      if (url.pathname === "/client/v4/graphql") return json({ errors: [{ message: `not authorized ${TOKEN}` }] });
      if (url.pathname === "/client/v4/zones") return json({ success: true, result: [ZONE] });
      return json({ success: true, result: [] });
    });
    const result = await validators.validateCfDns(environment());
    expect(result.ok).toBe(true);
    expect(result.analytics).toMatchObject({ canReadAnalytics: false, reason: "analytics-read-missing" });
    expect(result.detail).toContain("Zone → Analytics → Read");
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });

  it("does not block /complete when all credentials are green but the advisory is negative", async () => {
    const green = { ok: true, detail: "validated" };
    vi.spyOn(validators, "validateAll").mockResolvedValue({
      gcp: green, s3: green, stripe: green, ai: green, r2Provision: green,
      cfDns: { ...green, analytics: { canReadAnalytics: false, reason: "analytics-read-missing", detail: "Analytics Read missing (advisory)." } },
    });
    const callback = vi.spyOn(appClient, "callApp").mockResolvedValue(json({ ok: true }));
    const secret = "0123456789abcdef0123456789abcdef";
    const response = await worker.fetch(new Request("https://worker.example.test/complete", {
      method: "POST", headers: { authorization: `Bearer ${secret}` },
    }), environment({
      DY_SETUP_SECRET: secret,
      // hub#837: /complete refuses until the admin IP allow list is set.
      ALLOWED_ADMIN_IPS: "203.0.113.7",
      NONCE_STORE: { idFromName: () => ({}), get: () => ({ countRequest: async () => ({ allowed: true }) }) } as unknown as Env["NONCE_STORE"],
    }));
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true });
    expect(callback).toHaveBeenCalledWith(expect.anything(), "/api/agency/onboarding-complete", expect.anything());
  });
});
