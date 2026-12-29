// agency-orchestrator#261 (doubleyoup#1277) — the tiered-cache-set op and its advisory /validate probe.
//
// What these tests pin:
//   - the params: exactly { zone, enabled }, a bare zone apex and the string "true" or "false"; an extra key is refused;
//   - already on => no write; off => on with the writes of the settings that differ; enabled "false" turns the Smart
//     topology off and leaves Tiered Cache alone;
//   - a 401/403 on a read or a write is token-scope-missing, and a denied read writes nothing;
//   - a zone the token cannot see fails cleanly with no setting call; a missing token touches no API;
//   - the /validate probe is one GET, never a write, and a denied read does not turn cfDns red.

import { describe, it, expect, vi, afterEach } from "vitest";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import { validateTieredCacheSetParams } from "../src/dispatch-params-tiered-cache.js";
import { actuateTieredCacheSet, probeTieredCacheScope } from "../src/actuate-tiered-cache.js";
import { validateCfDns } from "../src/validators.js";

const TOKEN = "cf-dns-token-tiered";
const ZONE_ID = "zone-tiered-1";
const TIERED_PATH = `/client/v4/zones/${ZONE_ID}/argo/tiered_caching`;
const SMART_PATH = `/client/v4/zones/${ZONE_ID}/cache/tiered_cache_smart_topology_enable`;

interface Call {
  method: string;
  path: string;
  body?: unknown;
}

interface ApiState {
  tieredCaching: "on" | "off";
  smartTopology: "on" | "off";
  /** A status for the GET of one setting, or for its PATCH. */
  readStatus?: { tiered?: number; smart?: number };
  writeStatus?: { tiered?: number; smart?: number };
  zoneVisible?: boolean;
  /** A status for the zone lookup itself (a revoked token, or a token with no zone-list access). */
  zoneListStatus?: number;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function settingBody(id: string, value: string) {
  return { success: true, result: { id, value, editable: true } };
}

const DENIED_BODY = { success: false, errors: [{ code: 10000, message: "Authentication error" }] };

function mockApi(state: ApiState): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as unknown) : undefined;
    calls.push({ method, path: url.pathname, body });
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);

    if (url.pathname === "/client/v4/zones" && method === "GET") {
      if (state.zoneListStatus !== undefined) {
        return jsonResponse(DENIED_BODY, state.zoneListStatus);
      }
      if (state.zoneVisible === false) {
        return jsonResponse({ success: true, result: [] });
      }
      return jsonResponse({ success: true, result: [{ id: ZONE_ID, name: "example.com" }] });
    }
    if (url.pathname === TIERED_PATH) {
      const status = (method === "GET" ? state.readStatus?.tiered : state.writeStatus?.tiered) ?? 200;
      if (status !== 200) {
        return jsonResponse(DENIED_BODY, status);
      }
      if (method === "PATCH") {
        state.tieredCaching = (body as { value: "on" | "off" }).value;
      }
      return jsonResponse(settingBody("tiered_caching", state.tieredCaching));
    }
    if (url.pathname === SMART_PATH) {
      const status = (method === "GET" ? state.readStatus?.smart : state.writeStatus?.smart) ?? 200;
      if (status !== 200) {
        return jsonResponse(DENIED_BODY, status);
      }
      if (method === "PATCH") {
        state.smartTopology = (body as { value: "on" | "off" }).value;
      }
      return jsonResponse(settingBody("tiered_cache_smart_topology_enable", state.smartTopology));
    }
    throw new Error(`unexpected fetch ${method} ${url.toString()}`);
  });
  return calls;
}

function envWith(overrides: Partial<Env> = {}): Env {
  return { CF_DNS_API_TOKEN: TOKEN, ...overrides } as Env;
}

function writesOf(calls: Call[]): Call[] {
  return calls.filter((call) => call.method !== "GET");
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("tiered-cache-set params", () => {
  it("accepts a zone apex with enabled as a string, and returns only the known keys", () => {
    expect(validateTieredCacheSetParams({ zone: "example.com", enabled: "true" })).toEqual({
      ok: true,
      params: { zone: "example.com", enabled: "true" },
    });
    expect(validateTieredCacheSetParams({ zone: "example.com", enabled: "false" })).toEqual({
      ok: true,
      params: { zone: "example.com", enabled: "false" },
    });
  });

  it("refuses an extra key, a missing key, a bad zone and a bad enabled value", () => {
    const base = { zone: "example.com", enabled: "true" };
    expect(validateTieredCacheSetParams({ ...base, extra: "x" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, value: "on" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ enabled: "true" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ zone: "example.com" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, zone: "Example.com" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, zone: "localhost" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, zone: "www.example.com/x" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, zone: 5 }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, enabled: true }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, enabled: "on" }).ok).toBe(false);
    expect(validateTieredCacheSetParams({ ...base, enabled: "TRUE" }).ok).toBe(false);
    expect(validateTieredCacheSetParams(null).ok).toBe(false);
    expect(validateTieredCacheSetParams([]).ok).toBe(false);
    expect(validateTieredCacheSetParams("example.com").ok).toBe(false);
  });

  it("is in the allowlist and the registry", () => {
    expect(DISPATCH_OPS).toContain("tiered-cache-set");
    const entry = DISPATCH_OP_REGISTRY["tiered-cache-set"];
    expect(typeof entry.validateParams).toBe("function");
    expect(typeof entry.actuate).toBe("function");
  });
});

describe("tiered-cache-set actuator", () => {
  it("already on: writes nothing and reports unchanged", async () => {
    const calls = mockApi({ tieredCaching: "on", smartTopology: "on" });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toEqual({
      ok: true,
      op: "tiered-cache-set",
      zone: "example.com",
      action: "unchanged",
      smartTieredCache: "on",
      tieredCaching: "on",
      written: [],
    });
    expect(writesOf(calls)).toHaveLength(0);
  });

  it("off to on: reads first, then writes Tiered Cache and the Smart topology once each", async () => {
    const calls = mockApi({ tieredCaching: "off", smartTopology: "off" });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: true, action: "enabled", smartTieredCache: "on", tieredCaching: "on" });
    const writes = writesOf(calls);
    expect(writes).toEqual([
      { method: "PATCH", path: TIERED_PATH, body: { value: "on" } },
      { method: "PATCH", path: SMART_PATH, body: { value: "on" } },
    ]);
    // Every read comes before the first write.
    const firstWriteIndex = calls.findIndex((call) => call.method === "PATCH");
    expect(calls.slice(0, firstWriteIndex).every((call) => call.method === "GET")).toBe(true);
    expect(calls.slice(0, firstWriteIndex).map((call) => call.path)).toEqual(
      expect.arrayContaining([TIERED_PATH, SMART_PATH]),
    );
  });

  it("Tiered Cache already on, Smart topology off: one write, the Smart topology", async () => {
    const calls = mockApi({ tieredCaching: "on", smartTopology: "off" });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: true, action: "enabled", written: ["smart_topology"] });
    expect(writesOf(calls)).toEqual([{ method: "PATCH", path: SMART_PATH, body: { value: "on" } }]);
  });

  it("enabled false: turns only the Smart topology off, once, and leaves Tiered Cache on", async () => {
    const calls = mockApi({ tieredCaching: "on", smartTopology: "on" });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "false" }, envWith());
    expect(result).toMatchObject({ ok: true, action: "disabled", smartTieredCache: "off", tieredCaching: "on" });
    expect(writesOf(calls)).toEqual([{ method: "PATCH", path: SMART_PATH, body: { value: "off" } }]);
  });

  it("enabled false with the Smart topology already off: unchanged, no write", async () => {
    const calls = mockApi({ tieredCaching: "off", smartTopology: "off" });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "false" }, envWith());
    expect(result).toMatchObject({ ok: true, action: "unchanged" });
    expect(writesOf(calls)).toHaveLength(0);
  });

  it("a 403 on a read is token-scope-missing and writes nothing", async () => {
    const calls = mockApi({ tieredCaching: "off", smartTopology: "off", readStatus: { tiered: 403 } });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: false, code: "token-scope-missing", written: [] });
    expect(JSON.stringify(result)).toContain("Zone Settings");
    expect(writesOf(calls)).toHaveLength(0);
  });

  it("a 401 on the Smart topology read is token-scope-missing and writes nothing", async () => {
    const calls = mockApi({ tieredCaching: "off", smartTopology: "off", readStatus: { smart: 401 } });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: false, code: "token-scope-missing", written: [] });
    expect(writesOf(calls)).toHaveLength(0);
  });

  it("a 403 on the first write is token-scope-missing with nothing written", async () => {
    const calls = mockApi({ tieredCaching: "off", smartTopology: "off", writeStatus: { tiered: 403 } });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: false, code: "token-scope-missing", written: [] });
    // The one write that was tried was refused; the second setting was never tried.
    expect(writesOf(calls)).toHaveLength(1);
  });

  it("a failure on the second write reports the first as written", async () => {
    mockApi({ tieredCaching: "off", smartTopology: "off", writeStatus: { smart: 500 } });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: false, code: "cloudflare", written: ["tiered_caching"] });
  });

  it("a zone the token cannot see fails cleanly with no setting call", async () => {
    const calls = mockApi({ tieredCaching: "off", smartTopology: "off", zoneVisible: false });
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(result).toMatchObject({ ok: false, code: "zone-unavailable", zone: "example.com" });
    expect(calls.every((call) => call.path === "/client/v4/zones")).toBe(true);
    expect(writesOf(calls)).toHaveLength(0);
  });

  it("a 403 or 401 on the zone lookup is token-scope-missing with no write", async () => {
    for (const zoneListStatus of [401, 403]) {
      const calls = mockApi({ tieredCaching: "off", smartTopology: "off", zoneListStatus });
      const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
      expect(result).toMatchObject({ ok: false, code: "token-scope-missing", written: [] });
      expect(calls.every((call) => call.path === "/client/v4/zones")).toBe(true);
      vi.restoreAllMocks();
    }
  });

  it("logs a failure of the op without the token", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    mockApi({ tieredCaching: "off", smartTopology: "off", readStatus: { tiered: 403 } });
    await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith());
    expect(warnSpy).toHaveBeenCalledTimes(1);
    const line = String(warnSpy.mock.calls[0][0]);
    expect(line).toContain("tiered-cache-set");
    expect(line).toContain("token-scope-missing");
    expect(line).not.toContain(TOKEN);
  });

  it("a missing token touches no API", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const result = await actuateTieredCacheSet({ zone: "example.com", enabled: "true" }, envWith({ CF_DNS_API_TOKEN: undefined }));
    expect(result).toMatchObject({ ok: false, code: "not-configured" });
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("tiered-cache /validate probe", () => {
  it("reads the Smart topology with one GET and never writes", async () => {
    const calls = mockApi({ tieredCaching: "on", smartTopology: "on" });
    const report = await probeTieredCacheScope(TOKEN, ZONE_ID);
    expect(report.state).toBe("on");
    expect(calls).toEqual([{ method: "GET", path: SMART_PATH, body: undefined }]);
  });

  it("names the missing permission on a 403, as advisory text", async () => {
    mockApi({ tieredCaching: "on", smartTopology: "on", readStatus: { smart: 403 } });
    const report = await probeTieredCacheScope(TOKEN, ZONE_ID);
    expect(report.state).toBe("denied");
    expect(report.detail).toContain("Zone Settings");
    expect(report.detail).toContain("advisory");
  });

  it("logs a denied probe", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    mockApi({ tieredCaching: "on", smartTopology: "on", readStatus: { smart: 403 } });
    await probeTieredCacheScope(TOKEN, ZONE_ID);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(String(warnSpy.mock.calls[0][0])).not.toContain(TOKEN);
  });

  it("reads inconclusive when the zone list gave no id, with no call", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const report = await probeTieredCacheScope(TOKEN, undefined);
    expect(report.state).toBe("unknown");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("a denied tiered-cache read keeps cfDns green and is folded into the detail", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "https://api.cloudflare.com/client/v4/zones?per_page=1") {
        return jsonResponse({ success: true, result: [{ id: ZONE_ID, name: "example.com" }] });
      }
      if (url.endsWith("/cache/tiered_cache_smart_topology_enable")) {
        return jsonResponse(DENIED_BODY, 403);
      }
      // Every other probe: not found / empty, which each probe reads as a non-fatal state.
      return jsonResponse({ success: false, errors: [] }, 404);
    });
    const result = await validateCfDns(envWith());
    expect(result.ok).toBe(true);
    expect(result.tieredCache).toMatchObject({ state: "denied" });
    expect(result.detail).toContain("Smart Tiered Cache (advisory");
    expect(result.detail).toContain("Zone Settings");
  });
});
