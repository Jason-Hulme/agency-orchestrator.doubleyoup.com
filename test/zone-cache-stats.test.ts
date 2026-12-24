import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import * as validators from "../src/validators.js";
import * as appClient from "../src/app-client.js";
import { actuateZoneCacheStats, probeAnalyticsScope, type HostCacheStats } from "../src/actuate-zone-cache-stats.js";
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

// A row of the cached alias: grouped by host only.
function row(host: string, count: number) {
  return { count, dimensions: { clientRequestHTTPHost: host } };
}

// A row of the all alias: grouped by host and cache status.
function statusRow(host: string, cacheStatus: string, count: number) {
  return { count, dimensions: { clientRequestHTTPHost: host, cacheStatus } };
}

function statusCounts(values: Record<string, number> = {}) {
  return { hit: 0, stale: 0, updating: 0, miss: 0, expired: 0, revalidated: 0, dynamic: 0, bypass: 0, other: 0, ...values };
}

// Hour 0 is the first hour of the window.
function hourStart(hourIndex: number): string {
  return new Date(Date.parse(WINDOW_START) + hourIndex * 3_600_000).toISOString();
}

function originRow(host: string, hourIndex: number, count: number, averageMs: number) {
  return { count, avg: { originResponseDurationMs: averageMs }, dimensions: { clientRequestHTTPHost: host, datetimeHour: hourStart(hourIndex) } };
}

function secondsByHour(values: Record<number, number>): number[] {
  const hours = new Array<number>(24).fill(0);
  for (const [hourIndex, seconds] of Object.entries(values)) {
    hours[Number(hourIndex)] = seconds;
  }
  return hours;
}

const NO_STATUS = statusCounts();
const NO_ORIGIN = { originRequests: 0, originSecondsByHour: secondsByHour({}) };

function analytics(all: unknown = [], cached: unknown = [], origin: unknown = []): Response {
  return json({ data: { viewer: { zones: [{ all, cached, origin }] } } });
}

interface Query {
  query: string;
  variables: {
    zoneTag: string;
    allFilter?: Record<string, unknown>;
    cachedFilter?: Record<string, unknown>;
    originFilter?: Record<string, unknown>;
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
        // Exactly these clauses: all origin work is load, so no source, type, status, path, agent or cache filter.
        originFilter: { datetime_geq: WINDOW_START, datetime_lt: WINDOW_END, originResponseDurationMs_gt: 0 },
      });
      expect(query.query).toContain("orderBy: [clientRequestHTTPHost_ASC, cacheStatus_ASC]");
      expect(query.query).toContain("dimensions { clientRequestHTTPHost cacheStatus }");
      expect(query.query).toContain("orderBy: [clientRequestHTTPHost_ASC]");
      expect(query.query).toContain("orderBy: [clientRequestHTTPHost_ASC, datetimeHour_ASC]");
      expect(query.query).toContain("origin: httpRequestsAdaptiveGroups(limit: 10000");
      expect(query.query).toContain("avg { originResponseDurationMs }");
      expect(query.query).toContain("dimensions { clientRequestHTTPHost datetimeHour }");
      expect(query.query).toContain("$originFilter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject!");
      expect(query.query).toContain("limit: 10000");
      expect(query.query).not.toMatch(/mutation|clientIP|cookie|URI|sampleInterval/);
      return analytics(
        [statusRow("customer.example", "hit", 125), statusRow("customer.example", "miss", 75.5), statusRow("www.customer.example", "dynamic", 100)],
        [row("customer.example", 125)],
      );
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toEqual({
      ok: true, op: "zone-cache-stats", windowStart: WINDOW_START, windowEnd: WINDOW_END,
      hosts: [
        { host: "customer.example", pages200: 200.5, cached200: 125, cacheStatusCounts: statusCounts({ hit: 125, miss: 75.5 }), ...NO_ORIGIN },
        { host: "www.customer.example", pages200: 100, cached200: 0, cacheStatusCounts: statusCounts({ dynamic: 100 }), ...NO_ORIGIN },
      ],
    });
    expect(String(fetchMock.mock.calls[0][0])).toContain("name=agency.example");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });

  it("aggregates hosts across every visible zone when no zone is configured", async () => {
    const fetchMock = mockAnalytics(
      (query) => analytics(
        [statusRow("customer.example", "expired", query.variables.zoneTag === ZONE_ID ? 30 : 80), statusRow("customer.example", "hit", 20)],
        [row("customer.example", 20)],
      ),
      [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }],
    );
    const result = await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }));
    expect(result).toMatchObject({ ok: true, hosts: [{ host: "customer.example", pages200: 150, cached200: 40, cacheStatusCounts: statusCounts({ hit: 40, expired: 110 }), ...NO_ORIGIN }] });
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
    mockAnalytics(() => analytics([statusRow("192.0.2.1", "hit", 10), statusRow("[2001:db8::1]", "hit", 5), statusRow("customer.example:443", "hit", 20)]));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toEqual({
      ok: true, op: "zone-cache-stats", windowStart: WINDOW_START, windowEnd: WINDOW_END, hosts: [],
    });
  });

  it("normalizes host casing without losing contributions", async () => {
    mockAnalytics(() => analytics([statusRow("CUSTOMER.EXAMPLE", "hit", 5), statusRow("CUSTOMER.EXAMPLE", "miss", 5), statusRow("customer.example", "miss", 20)], [row("customer.example", 5)]));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({
      ok: true, hosts: [{ host: "customer.example", pages200: 30, cached200: 5, cacheStatusCounts: statusCounts({ hit: 5, miss: 25 }), ...NO_ORIGIN }],
    });
  });

  it("pages total and cached aliases independently with their own cursors", async () => {
    const allFirstPage = Array.from({ length: 10_000 }, (_, index) => statusRow(`h${String(index).padStart(5, "0")}.example`, "hit", 1));
    const cachedFirstPage = Array.from({ length: 10_000 }, (_, index) => row(`h${String(index).padStart(5, "0")}.example`, 1));
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      if (queries.length === 1) {
        expect(query.variables.allFilter).not.toHaveProperty("clientRequestHTTPHost_geq");
        expect(query.variables.cachedFilter).not.toHaveProperty("clientRequestHTTPHost_gt");
        return analytics(allFirstPage, cachedFirstPage);
      }
      expect(query.variables.allFilter?.clientRequestHTTPHost_geq).toBe("h09999.example");
      expect(query.variables.cachedFilter?.clientRequestHTTPHost_gt).toBe("h09999.example");
      return analytics([statusRow("h09999.example", "hit", 1), statusRow("j00000.example", "miss", 7)], []);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.hosts).toHaveLength(10_001);
    expect(result.hosts[0]).toEqual({ host: "h00000.example", pages200: 1, cached200: 1, cacheStatusCounts: statusCounts({ hit: 1 }), ...NO_ORIGIN });
    expect(result.hosts.at(-1)).toEqual({ host: "j00000.example", pages200: 7, cached200: 0, cacheStatusCounts: statusCounts({ miss: 7 }), ...NO_ORIGIN });
    expect(queries).toHaveLength(2);
  });

  it("continues the all alias from the last (host, status) and counts a page boundary inside a host once", async () => {
    // 5,000 hosts with a hit row and a miss row fill the page, so it ends at (h04999.example, miss), inside that host.
    const firstPage = Array.from({ length: 10_000 }, (_, index) => {
      const host = `h${String(Math.floor(index / 2)).padStart(5, "0")}.example`;
      return statusRow(host, index % 2 === 0 ? "hit" : "miss", 5);
    });
    const cachedFirstPage = Array.from({ length: 5_000 }, (_, index) => row(`h${String(index).padStart(5, "0")}.example`, 5));
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      if (queries.length === 1) {
        return analytics(firstPage, cachedFirstPage);
      }
      // The next page restarts at the last host (inclusive) and repeats its already counted rows.
      expect(query.variables.allFilter?.clientRequestHTTPHost_geq).toBe("h04999.example");
      expect(query.variables.allFilter).not.toHaveProperty("clientRequestHTTPHost_gt");
      expect(query.variables.cachedFilter).toBeUndefined();
      return analytics([
        statusRow("h04999.example", "hit", 5), statusRow("h04999.example", "miss", 5),
        statusRow("h04999.example", "revalidated", 3), statusRow("h05000.example", "dynamic", 4),
      ]);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(queries).toHaveLength(2);
    const byHost = new Map(result.hosts.map((entry) => [entry.host, entry]));
    expect(byHost.get("h00000.example")).toEqual({
      host: "h00000.example", pages200: 10, cached200: 5, cacheStatusCounts: statusCounts({ hit: 5, miss: 5 }), ...NO_ORIGIN,
    });
    // hit and miss once (not twice), plus the row that is new on the second page.
    expect(byHost.get("h04999.example")).toMatchObject({ pages200: 13, cached200: 5, cacheStatusCounts: statusCounts({ hit: 5, miss: 5, revalidated: 3 }) });
    expect(byHost.get("h05000.example")).toMatchObject({ pages200: 4, cached200: 0, cacheStatusCounts: statusCounts({ dynamic: 4 }) });
    expect(result.hosts.reduce((sum, entry) => sum + entry.pages200, 0)).toBe(10_000 * 5 + 3 + 4);
  });

  it("continues the cached alias when total alias finishes first", async () => {
    const cachedPage = Array.from({ length: 10_000 }, (_, index) => row(`h${String(index).padStart(5, "0")}.example`, 1));
    let page = 0;
    mockAnalytics((query) => {
      page += 1;
      if (page === 1) return analytics(cachedPage.map((entry) => statusRow(entry.dimensions.clientRequestHTTPHost, "hit", 1)), cachedPage);
      if (page === 2) return analytics([statusRow("h09999.example", "hit", 1)], cachedPage.map((entry, index) => row(`j${String(index).padStart(5, "0")}.example`, 1)));
      expect(query.variables).not.toHaveProperty("allFilter");
      expect(query.variables.cachedFilter?.clientRequestHTTPHost_gt).toBe("j09999.example");
      return analytics([], []);
    });
    // These later cached-only hosts have no total count. Never turn that inconsistency into a success.
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(page).toBe(3);
  });
});

describe("cache status breakdown", () => {
  it("sums the rows of one host across statuses and pages, and keeps every listed status under its own key", async () => {
    const hostRows = ["bypass", "dynamic", "expired", "hit", "miss", "revalidated", "stale", "updating"].map((status, index) =>
      statusRow("customer.example", status, index + 1));
    mockAnalytics(() => analytics(hostRows, [row("customer.example", 4 + 7 + 8)]));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({
      ok: true,
      hosts: [{
        host: "customer.example", pages200: 36, cached200: 19,
        cacheStatusCounts: { bypass: 1, dynamic: 2, expired: 3, hit: 4, miss: 5, revalidated: 6, stale: 7, updating: 8, other: 0 },
      }],
    });
  });

  it("sums a host that spans two pages and keeps the sum equal to pages200", async () => {
    // The page ends inside the host: its other statuses come on the next page.
    const firstPage = Array.from({ length: 10_000 }, (_, index) => statusRow(`h${String(index).padStart(5, "0")}.example`, "hit", 1));
    let call = 0;
    mockAnalytics(() => {
      call += 1;
      if (call === 1) return analytics(firstPage, firstPage.map((entry) => row(entry.dimensions.clientRequestHTTPHost, 1)));
      return analytics([statusRow("h09999.example", "hit", 1), statusRow("h09999.example", "miss", 4), statusRow("h09999.example", "other-status", 2)], []);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const lastHost = result.hosts.find((entry) => entry.host === "h09999.example");
    expect(lastHost).toEqual({
      host: "h09999.example", pages200: 7, cached200: 1, cacheStatusCounts: statusCounts({ hit: 1, miss: 4, other: 2 }), ...NO_ORIGIN,
    });
  });

  it("counts a status that is not in the list under other", async () => {
    mockAnalytics(() => analytics(
      [statusRow("customer.example", "hit", 3), statusRow("customer.example", "unknown", 2), statusRow("customer.example", "zzz-new-status", 1)],
      [row("customer.example", 3)],
    ));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({
      ok: true, hosts: [{ host: "customer.example", pages200: 6, cached200: 3, cacheStatusCounts: statusCounts({ hit: 3, other: 3 }) }],
    });
  });

  it("does not let a Cloudflare status named other or __proto__ break the object", async () => {
    mockAnalytics(() => analytics([statusRow("customer.example", "__proto__", 1), statusRow("customer.example", "other", 1)]));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: true, hosts: [{ pages200: 2, cacheStatusCounts: statusCounts({ other: 2 }) }] });
  });

  it("fails closed when the cached total does not match hit + stale + updating", async () => {
    // The cached alias says 5 cached requests; the breakdown has only 2 of them.
    mockAnalytics(() => analytics([statusRow("customer.example", "hit", 2), statusRow("customer.example", "miss", 10)], [row("customer.example", 5)]));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(result).not.toHaveProperty("hosts");
  });

  it("fails closed when the cached total is lower than hit + stale + updating", async () => {
    mockAnalytics(() => analytics([statusRow("customer.example", "hit", 9), statusRow("customer.example", "miss", 1)], [row("customer.example", 2)]));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(result).not.toHaveProperty("hosts");
  });

  it.each([
    ["a missing cache status", { count: 1, dimensions: { clientRequestHTTPHost: "customer.example" } }],
    ["a non-string cache status", { count: 1, dimensions: { clientRequestHTTPHost: "customer.example", cacheStatus: 5 } }],
    ["a negative count", statusRow("customer.example", "hit", -1)],
  ])("fails closed on %s", async (_name, badRow) => {
    mockAnalytics(() => analytics([badRow]));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(result).not.toHaveProperty("hosts");
  });

  it("sums the breakdown across zones", async () => {
    mockAnalytics(
      (query) => analytics([
        statusRow("customer.example", "hit", 5),
        statusRow("customer.example", "miss", query.variables.zoneTag === ZONE_ID ? 1 : 2),
      ], [row("customer.example", 5)]),
      [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }],
    );
    expect(await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }))).toMatchObject({
      ok: true, hosts: [{ host: "customer.example", pages200: 13, cached200: 10, cacheStatusCounts: statusCounts({ hit: 10, miss: 3 }) }],
    });
  });

  it("adds no request: the breakdown is a dimension of the existing all query", async () => {
    const fetchMock = mockAnalytics(() => analytics([statusRow("customer.example", "miss", 1)]));
    await actuateZoneCacheStats(PARAMS, environment());
    // One zone request and one analytics request, as before the breakdown.
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("stays valid for a consumer when a Worker sends no breakdown (the field is optional)", () => {
    const withoutBreakdown: HostCacheStats = { host: "customer.example", pages200: 1, cached200: 0, ...NO_ORIGIN };
    expect(withoutBreakdown.cacheStatusCounts).toBeUndefined();
    expect(JSON.parse(JSON.stringify(withoutBreakdown))).toEqual(withoutBreakdown);
  });
});

describe("origin alias", () => {
  it("reports origin requests and origin seconds per hour (count x average / 1000)", async () => {
    mockAnalytics(() => analytics(
      [statusRow("customer.example", "dynamic", 10)],
      [],
      [originRow("customer.example", 0, 100, 200), originRow("customer.example", 5, 10, 1500), originRow("customer.example", 23, 4, 250)],
    ));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toEqual({
      ok: true, op: "zone-cache-stats", windowStart: WINDOW_START, windowEnd: WINDOW_END,
      hosts: [{
        host: "customer.example", pages200: 10, cached200: 0, cacheStatusCounts: statusCounts({ dynamic: 10 }),
        originRequests: 114, originSecondsByHour: secondsByHour({ 0: 20, 5: 15, 23: 1 }),
      }],
    });
  });

  it("lists an origin-only host with zero pages and a host without origin rows with zero origin work", async () => {
    mockAnalytics(() => analytics(
      [statusRow("pages.example", "hit", 4), statusRow("pages.example", "miss", 6)],
      [row("pages.example", 4)],
      [originRow("admin-only.example", 3, 8, 500)],
    ));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toEqual({
      ok: true, op: "zone-cache-stats", windowStart: WINDOW_START, windowEnd: WINDOW_END,
      hosts: [
        { host: "admin-only.example", pages200: 0, cached200: 0, cacheStatusCounts: NO_STATUS, originRequests: 8, originSecondsByHour: secondsByHour({ 3: 4 }) },
        { host: "pages.example", pages200: 10, cached200: 4, cacheStatusCounts: statusCounts({ hit: 4, miss: 6 }), ...NO_ORIGIN },
      ],
    });
  });

  it("sums case-folded hosts, also within one hour, and drops ports and IP literals", async () => {
    mockAnalytics(() => analytics([], [], [
      originRow("192.0.2.1", 0, 5, 100),
      originRow("CUSTOMER.EXAMPLE", 2, 10, 100),
      originRow("CUSTOMER.EXAMPLE", 4, 10, 100),
      originRow("customer.example", 2, 30, 100),
      originRow("customer.example:8443", 2, 7, 100),
    ]));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({
      ok: true,
      hosts: [{ host: "customer.example", pages200: 0, cached200: 0, cacheStatusCounts: NO_STATUS, originRequests: 50, originSecondsByHour: secondsByHour({ 2: 4, 4: 1 }) }],
    });
    if (result.ok) expect(result.hosts).toHaveLength(1);
  });

  it("sums origin work across zones", async () => {
    mockAnalytics(
      (query) => analytics([], [], [originRow("customer.example", 1, query.variables.zoneTag === ZONE_ID ? 10 : 20, 100)]),
      [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }],
    );
    expect(await actuateZoneCacheStats(PARAMS, environment({ CF_CUSTOM_HOSTNAME_ZONE: undefined }))).toMatchObject({
      ok: true, hosts: [{ host: "customer.example", originRequests: 30, originSecondsByHour: secondsByHour({ 1: 3 }) }],
    });
  });

  it("pages by (host, hour): a page that ends in the middle of a host loses no row and counts none twice", async () => {
    // 5,000 hosts with hours 0 and 1 fill the page, so it ends at (h04999.example, hour 1), inside that host.
    const firstPage = Array.from({ length: 10_000 }, (_, index) => originRow(`h${String(Math.floor(index / 2)).padStart(5, "0")}.example`, index % 2, 1, 1000));
    expect(firstPage.at(-1)!.dimensions).toEqual({ clientRequestHTTPHost: "h04999.example", datetimeHour: hourStart(1) });
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      if (queries.length === 1) {
        expect(query.variables.originFilter).toEqual({ datetime_geq: WINDOW_START, datetime_lt: WINDOW_END, originResponseDurationMs_gt: 0 });
        return analytics([], [], firstPage);
      }
      // The next page restarts at the last host (inclusive) and repeats its already counted hours 0 and 1.
      expect(query.variables.originFilter).toEqual({
        datetime_geq: WINDOW_START, datetime_lt: WINDOW_END, originResponseDurationMs_gt: 0, clientRequestHTTPHost_geq: "h04999.example",
      });
      expect(query.variables).not.toHaveProperty("allFilter");
      expect(query.variables).not.toHaveProperty("cachedFilter");
      return analytics([], [], [originRow("h04999.example", 0, 1, 1000), originRow("h04999.example", 1, 1, 1000), originRow("h04999.example", 7, 2, 1000), originRow("h05000.example", 3, 4, 500)]);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(queries).toHaveLength(2);
    const byHost = new Map(result.hosts.map((entry) => [entry.host, entry]));
    // hours 0 and 1 once (not twice) plus the new row on the second page.
    expect(byHost.get("h04999.example")).toMatchObject({ originRequests: 4, originSecondsByHour: secondsByHour({ 0: 1, 1: 1, 7: 2 }) });
    expect(byHost.get("h05000.example")).toMatchObject({ originRequests: 4, originSecondsByHour: secondsByHour({ 3: 2 }) });
    const totalRequests = result.hosts.reduce((sum, entry) => sum + entry.originRequests, 0);
    // 10,000 first-page rows of count 1, plus 2 + 4 new on the second page (the repeated rows are not counted again).
    expect(totalRequests).toBe(10_000 + 6);
  });

  it("keeps the host cursor of all and cached independent of the origin cursor", async () => {
    const hostRows = Array.from({ length: 10_000 }, (_, index) => statusRow(`h${String(index).padStart(5, "0")}.example`, "miss", 1));
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      if (queries.length === 1) {
        return analytics(hostRows, [], [originRow("a.example", 0, 1, 1000)]);
      }
      expect(query.variables.allFilter?.clientRequestHTTPHost_geq).toBe("h09999.example");
      expect(query.variables).not.toHaveProperty("originFilter");
      expect(query.query).not.toContain("origin:");
      return analytics([], [], undefined);
    });
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result.ok).toBe(true);
    expect(queries).toHaveLength(2);
  });

  it("fails closed when an origin page makes no progress", async () => {
    const firstPage = Array.from({ length: 10_000 }, (_, index) => originRow(`h${String(Math.floor(index / 24)).padStart(5, "0")}.example`, index % 24, 1, 100));
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      // The second page repeats the same full page: everything is at or before the cursor.
      return analytics([], [], firstPage);
    });
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(queries).toHaveLength(2);
  });

  it.each([
    ["rows out of host order", [originRow("z.example", 0, 1, 100), originRow("a.example", 0, 1, 100)]],
    ["rows out of hour order", [originRow("a.example", 3, 1, 100), originRow("a.example", 2, 1, 100)]],
    ["a repeated (host, hour)", [originRow("a.example", 3, 1, 100), originRow("a.example", 3, 1, 100)]],
    ["a hour before the window", [originRow("a.example", -1, 1, 100)]],
    ["the hour that ends the window", [originRow("a.example", 24, 1, 100)]],
    ["an hour that is not on the hour", [{ ...originRow("a.example", 3, 1, 100), dimensions: { clientRequestHTTPHost: "a.example", datetimeHour: "2026-12-03T13:30:00.000Z" } }]],
    ["an unparsable hour", [{ ...originRow("a.example", 3, 1, 100), dimensions: { clientRequestHTTPHost: "a.example", datetimeHour: "not-a-date" } }]],
    ["a missing hour", [{ ...originRow("a.example", 3, 1, 100), dimensions: { clientRequestHTTPHost: "a.example" } }]],
    ["a missing average", [{ count: 1, dimensions: originRow("a.example", 3, 1, 100).dimensions }]],
    ["an invalid host", [originRow("a.example/private", 3, 1, 100)]],
    ["a negative count", [originRow("a.example", 3, -1, 100)]],
    ["a non-finite count", [originRow("a.example", 3, Number.POSITIVE_INFINITY, 100)]],
    ["a string count", [originRow("a.example", 3, "1" as unknown as number, 100)]],
    ["a negative average", [originRow("a.example", 3, 1, -5)]],
    ["a non-finite average", [originRow("a.example", 3, 1, Number.POSITIVE_INFINITY)]],
    ["a string average", [originRow("a.example", 3, 1, "5" as unknown as number)]],
    ["seconds that overflow", [originRow("a.example", 3, Number.MAX_SAFE_INTEGER, Number.MAX_VALUE)]],
  ])("fails closed on %s", async (_name, originRows) => {
    mockAnalytics(() => analytics([], [], originRows));
    const result = await actuateZoneCacheStats(PARAMS, environment());
    expect(result).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(result).not.toHaveProperty("hosts");
  });

  it("fails closed when origin hosts push the union past the host limit", async () => {
    const pageSize = 10_000;
    const queries: Query[] = [];
    mockAnalytics((query) => {
      queries.push(query);
      const page = queries.length;
      const originRows = Array.from({ length: pageSize }, (_, index) => originRow(`o${String(page).padStart(2, "0")}${String(index).padStart(5, "0")}.example`, 0, 1, 100));
      if (page === 1) {
        // 10,000 hosts from all alone, with different names than the origin hosts.
        return analytics(Array.from({ length: pageSize }, (_, index) => statusRow(`a${String(index).padStart(5, "0")}.example`, "miss", 1)), [], originRows);
      }
      return analytics([], [], originRows);
    });
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    expect(JSON.stringify(vi.mocked(console.warn).mock.calls)).toContain("Analytics host limit exceeded");
    // Several 10,000-row pages take 3-5 s alone, so the default 5 s limit fails under full-suite load.
  }, 30_000);
});

describe("closed failures and privacy", () => {
  it.each([
    ["missing alias", { data: { viewer: { zones: [{ all: [] }] } } }],
    ["missing origin alias", { data: { viewer: { zones: [{ all: [], cached: [] }] } } }],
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
      mockAnalytics(() => analytics([{ count, dimensions: { clientRequestHTTPHost: "customer.example", cacheStatus: "hit" } }]));
      expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
    },
  );

  it.each([
    [[statusRow("customer.example", "hit", 1)], [row("customer.example", 2)]],
    [[], [row("customer.example", 1)]],
    [[statusRow("customer.example", "hit", 1), statusRow("customer.example", "hit", 1)], []],
    [[statusRow("z.example", "hit", 1), statusRow("a.example", "hit", 1)], []],
    [[statusRow("customer.example", "miss", 1), statusRow("customer.example", "hit", 1)], []],
    [[statusRow("customer.example/private", "hit", 1)], []],
    [[row("customer.example", 1)], []],
  ])("rejects inconsistent or non-progressing rows", async (all, cached) => {
    mockAnalytics(() => analytics(all, cached));
    expect(await actuateZoneCacheStats(PARAMS, environment())).toMatchObject({ ok: false, reason: "collection-failed" });
  });

  it("rejects a repeating host cursor on a later page", async () => {
    const rows = Array.from({ length: 10_000 }, (_, index) => statusRow(`h${String(index).padStart(5, "0")}.example`, "miss", 1));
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
      if (query.variables.zoneTag === ZONE_ID) return analytics([statusRow("customer.example", "miss", 10)]);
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
    mockAnalytics(() => analytics([statusRow("customer.example", "miss", Number.MAX_SAFE_INTEGER)]), [ZONE, { id: SECOND_ZONE_ID, name: "second.example" }]);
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
    const fetchMock = mockAnalytics(() => analytics([statusRow("customer.example", "miss", 5)]));
    const signed = await dispatchRequest(job, keys.privateKey);
    const envelope = await signed.clone().json() as { signature: string; job: DispatchJob };
    envelope.job.params = JSON.stringify({ ...PARAMS, token: "injection" });
    const tampered = new Request(signed.url, { method: "POST", body: JSON.stringify(envelope) });
    expect((await worker.fetch(tampered, env)).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(consume).not.toHaveBeenCalled();

    const result = await worker.fetch(signed.clone(), env);
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({ ok: true, op: "zone-cache-stats", hosts: [{ host: "customer.example", pages200: 5, cached200: 0, cacheStatusCounts: statusCounts({ miss: 5 }), ...NO_ORIGIN }] });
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
      expect(query.variables.originFilter).toEqual({ datetime_geq: WINDOW_START, datetime_lt: WINDOW_END, originResponseDurationMs_gt: 0 });
      expect(query.query).toContain("origin: httpRequestsAdaptiveGroups(limit: 1,");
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
