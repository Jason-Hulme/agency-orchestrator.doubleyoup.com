// hub#837: the IP lock. The address matcher, the list for each route, `log` versus `enforce`, the miss
// log line, the setup refusal without an admin list, and the three signed ops.

import { describe, it, expect, vi, afterEach, beforeAll } from "vitest";
// Vite's `?raw` suffix: the shipped wrangler.toml as text, so the test reads the real PLATFORM_IPS value.
import wranglerTomlText from "../wrangler.toml?raw";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import { type DispatchJob, canonicalizeDispatchJob } from "../src/dispatch-verify.js";
import {
  CELL_IPS_KV_KEY,
  formatIpNetwork,
  ipLockListsForRoute,
  listContains,
  parseIpAddress,
  parseIpList,
  parseIpNetwork,
} from "../src/ip-lock.js";
import {
  CELL_IPS_MAX_ENTRIES,
  validateIpLockCellIpsSetParams,
  validateIpLockStateParams,
} from "../src/dispatch-params-ip-lock.js";
import { ENROLL_HOST_PATH } from "../src/enroll-host.js";

const PLATFORM_IP = "198.51.100.10";
const ADMIN_IP = "203.0.113.7";
const CELL_IP = "192.0.2.44";
const STRANGER_IP = "198.51.100.99";
const SETUP_SECRET = "0123456789abcdef0123456789abcdef-setup";

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

// ── helpers ─────────────────────────────────────────────────────────────────────────────────────

/** A stand-in KV namespace: a Map behind get(key, "json") and put(key, value). */
class MemoryKv {
  values = new Map<string, string>();
  putCount = 0;

  async get(key: string, type?: string): Promise<unknown> {
    const value = this.values.get(key);
    if (value === undefined) {
      return null;
    }
    if (type === "json") {
      return JSON.parse(value) as unknown;
    }
    return value;
  }

  async put(key: string, value: string): Promise<void> {
    this.putCount += 1;
    this.values.set(key, value);
  }

  asBinding(): KVNamespace {
    return this as unknown as KVNamespace;
  }
}

/** A stand-in NONCE_STORE: nonces are single-use, leases always granted, the rate window has room. */
function nonceStore(): Env["NONCE_STORE"] {
  const spentNonces = new Set<string>();
  return {
    idFromName: (name: string) => name,
    get: () => ({
      consume: async (nonce: string) => {
        if (spentNonces.has(nonce)) {
          return "replay" as const;
        }
        spentNonces.add(nonce);
        return "fresh" as const;
      },
      countRequest: async () => ({ allowed: true as const }),
      acquireLease: async () => "acquired" as const,
      releaseLease: async () => undefined,
    }),
  } as unknown as Env["NONCE_STORE"];
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

let publicKeyPem: string;
let privateKey: CryptoKey;
let serviceAccountKey: string;

beforeAll(async () => {
  const keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", keyPair.publicKey)) as ArrayBuffer);
  publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
  privateKey = keyPair.privateKey;

  // A real RSA key, so the GCP token mint runs (the token endpoint itself is mocked).
  const rsaKeyPair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", rsaKeyPair.privateKey)) as ArrayBuffer);
  const pemBody = bytesToBase64(pkcs8).match(/.{1,64}/g)!.join("\n");
  serviceAccountKey = JSON.stringify({
    type: "service_account",
    project_id: "dy-agency-proof",
    private_key: `-----BEGIN PRIVATE KEY-----\n${pemBody}\n-----END PRIVATE KEY-----\n`,
    client_email: "sa@dy-agency-proof.iam.gserviceaccount.com",
    token_uri: "https://oauth2.googleapis.com/token",
  });
});

function envWith(overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: "secret-xyz",
    DY_SIGNING_PUBLIC_KEY: publicKeyPem,
    DY_SETUP_SECRET: SETUP_SECRET,
    PLATFORM_IPS: PLATFORM_IP,
    ALLOWED_ADMIN_IPS: ADMIN_IP,
    IP_LOCK_MODE: "enforce",
    IP_LOCK: new MemoryKv().asBinding(),
    NONCE_STORE: nonceStore(),
    ...overrides,
  };
}

function requestFrom(ip: string | null, method: string, path: string, headers: Record<string, string> = {}): Request {
  const allHeaders = new Headers(headers);
  if (ip !== null) {
    allHeaders.set("CF-Connecting-IP", ip);
  }
  return new Request(`https://worker.example.test${path}`, { method, headers: allHeaders });
}

let nonceCounter = 0;
function freshNonce(): string {
  nonceCounter += 1;
  return nonceCounter.toString(16).padStart(32, "0");
}

function signedJob(op: string, params: unknown, nonce = freshNonce()): DispatchJob {
  return {
    op,
    params: JSON.stringify(params),
    accountId: "acct-example",
    timestamp: new Date().toISOString(),
    nonce,
  } as DispatchJob;
}

async function actuateRequest(job: DispatchJob, ip: string | null = PLATFORM_IP, path = "/actuate"): Promise<Request> {
  const canonical = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, canonical));
  const headers = new Headers({ "content-type": "application/json" });
  if (ip !== null) {
    headers.set("CF-Connecting-IP", ip);
  }
  return new Request(`https://worker.example.test${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify({ job, signature: bytesToBase64(signature) }),
  });
}

function missLines(warnSpy: ReturnType<typeof vi.spyOn>): string[] {
  const lines: string[] = [];
  for (const call of warnSpy.mock.calls) {
    const text = String(call[0]);
    if (text.startsWith("ip-lock: miss")) {
      lines.push(text);
    }
  }
  return lines;
}

function contains(listText: string, addressText: string): boolean {
  const address = parseIpAddress(addressText);
  if (address === null) {
    return false;
  }
  return listContains(parseIpList(listText, "platform"), address);
}

// ── the matcher ─────────────────────────────────────────────────────────────────────────────────

describe("ip-lock matcher", () => {
  it("matches a single IPv4 address and nothing else", () => {
    expect(contains("192.0.2.7", "192.0.2.7")).toBe(true);
    expect(contains("192.0.2.7", "192.0.2.8")).toBe(false);
  });

  it("matches an IPv4 CIDR range at its edges", () => {
    expect(contains("192.0.2.0/24", "192.0.2.0")).toBe(true);
    expect(contains("192.0.2.0/24", "192.0.2.255")).toBe(true);
    expect(contains("192.0.2.0/24", "192.0.3.0")).toBe(false);
  });

  it("treats /32 as one address and /0 as every address of the family", () => {
    expect(contains("192.0.2.7/32", "192.0.2.7")).toBe(true);
    expect(contains("192.0.2.7/32", "192.0.2.6")).toBe(false);
    expect(contains("0.0.0.0/0", "8.8.8.8")).toBe(true);
    expect(contains("0.0.0.0/0", "2001:db8::1")).toBe(false);
    expect(contains("::/0", "2001:db8::1")).toBe(true);
    expect(contains("::/0", "8.8.8.8")).toBe(false);
  });

  it("matches IPv6 addresses and CIDR ranges, including /128", () => {
    expect(contains("2001:db8::1", "2001:0db8:0000::0001")).toBe(true);
    expect(contains("2001:db8::/32", "2001:db8:ffff::1")).toBe(true);
    expect(contains("2001:db8::/32", "2001:db9::1")).toBe(false);
    expect(contains("2001:db8::1/128", "2001:db8::1")).toBe(true);
    expect(contains("2001:db8::1/128", "2001:db8::2")).toBe(false);
  });

  it("matches an IPv4-mapped IPv6 caller against an IPv4 entry, and the reverse", () => {
    expect(contains("192.0.2.0/24", "::ffff:192.0.2.9")).toBe(true);
    expect(contains("::ffff:192.0.2.9", "192.0.2.9")).toBe(true);
    expect(formatIpNetwork(parseIpAddress("::ffff:192.0.2.9")!)).toBe("192.0.2.9");
  });

  it("drops a bad entry with a log line and keeps the rest; a bad entry never widens the list", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const list = parseIpList("192.0.2.7, not-an-ip, 10.0.0.0/33, 192.0.2.300, 2001:db8::/129, 01.2.3.4", "admin");
    expect(list.map(formatIpNetwork)).toEqual(["192.0.2.7"]);
    expect(warnSpy).toHaveBeenCalledTimes(5);
    expect(String(warnSpy.mock.calls[0][0])).toContain("admin list");
    expect(String(warnSpy.mock.calls[0][0])).toContain("position 2");
    expect(String(warnSpy.mock.calls[0][0])).not.toContain("not-an-ip");
    expect(contains("garbage", "192.0.2.7")).toBe(false);
  });

  it("an empty or unset list matches nothing", () => {
    expect(contains("", "192.0.2.7")).toBe(false);
    expect(listContains(parseIpList(undefined, "admin"), parseIpAddress("192.0.2.7")!)).toBe(false);
  });

  it("reads the shipped PLATFORM_IPS from wrangler.toml as the two platform addresses", () => {
    const match = wranglerTomlText.match(/^PLATFORM_IPS = "([^"]*)"/m);
    expect(match).not.toBeNull();
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const list = parseIpList(match![1], "platform");
    expect(list.map(formatIpNetwork)).toEqual(["34.116.81.90", "34.116.116.128"]);
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it("defines no IP_LOCK_MODE var in wrangler.toml, so a deploy never resets an agency's secret (hub#1291)", () => {
    // Any uncommented `IP_LOCK_MODE = ...` line counts, in [vars] or in any other table such as [env.x.vars].
    const varLine = wranglerTomlText.match(/^\s*IP_LOCK_MODE\s*=.*$/m);
    expect(varLine?.[0]).toBeUndefined();
  });

  it("refuses a prefix on a caller address and an over-long value", () => {
    expect(parseIpAddress("192.0.2.0/24")).toBeNull();
    expect(parseIpNetwork("1".repeat(100))).toBeNull();
  });
});

// ── routes and modes ────────────────────────────────────────────────────────────────────────────

describe("ip-lock routes", () => {
  it("gives each route its lists", () => {
    expect(ipLockListsForRoute("/actuate")).toEqual(["platform"]);
    expect(ipLockListsForRoute("/health")).toEqual(["platform"]);
    expect(ipLockListsForRoute("/validate")).toEqual(["platform", "admin"]);
    expect(ipLockListsForRoute("/whoami")).toEqual(["platform", "admin"]);
    expect(ipLockListsForRoute("/complete")).toEqual(["platform", "admin"]);
    expect(ipLockListsForRoute("/")).toEqual(["admin"]);
    expect(ipLockListsForRoute(ENROLL_HOST_PATH)).toEqual(["admin"]);
    expect(ipLockListsForRoute("/media/site-123/upload")).toEqual(["cell", "platform"]);
    expect(ipLockListsForRoute("/media/backup-actuate")).toEqual(["cell", "platform"]);
    expect(ipLockListsForRoute("/agent-cli/login")).toEqual(["cell", "platform"]);
    expect(ipLockListsForRoute("/agent-cli/save")).toEqual(["cell", "platform"]);
    expect(ipLockListsForRoute("/agent-cli/end")).toEqual(["cell", "platform"]);
    expect(ipLockListsForRoute("/nope")).toBeNull();
  });

  it("enforce: /health answers the platform and a bare 404 to anyone else", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const allowed = await worker.fetch(requestFrom(PLATFORM_IP, "GET", "/health"), envWith());
    expect(allowed.status).toBe(200);
    expect(missLines(warnSpy)).toEqual([]);

    const refused = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/health"), envWith());
    expect(refused.status).toBe(404);
    expect(await refused.text()).toBe("");
    expect(refused.headers.get("content-type")).toBeNull();
  });

  it("enforce: the admin IP cannot reach /actuate, the platform IP cannot reach the setup page", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const adminToActuate = await worker.fetch(requestFrom(ADMIN_IP, "POST", "/actuate"), envWith());
    expect(adminToActuate.status).toBe(404);

    const platformToSetup = await worker.fetch(requestFrom(PLATFORM_IP, "GET", "/"), envWith());
    expect(platformToSetup.status).toBe(404);

    const adminToSetup = await worker.fetch(requestFrom(ADMIN_IP, "GET", "/"), envWith());
    expect(adminToSetup.status).toBe(200);
  });

  it("enforce: /validate takes the platform list and the admin list", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 403 }));
    const headers = { authorization: `Bearer ${SETUP_SECRET}` };
    const fromAdmin = await worker.fetch(requestFrom(ADMIN_IP, "POST", "/validate", headers), envWith());
    const fromPlatform = await worker.fetch(requestFrom(PLATFORM_IP, "POST", "/validate", headers), envWith());
    const fromStranger = await worker.fetch(requestFrom(STRANGER_IP, "POST", "/validate", headers), envWith());
    expect(fromAdmin.status).toBe(200);
    expect(fromPlatform.status).toBe(200);
    expect(fromStranger.status).toBe(404);
  });

  it("enforce: /media/* takes the cell list (from KV) and the platform list", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const kv = new MemoryKv();
    kv.values.set(CELL_IPS_KV_KEY, JSON.stringify({ ips: [CELL_IP], version: 1, updatedAt: "2026-12-01T00:00:00.000Z" }));
    const env = envWith({ IP_LOCK: kv.asBinding() });

    const fromCell = await worker.fetch(requestFrom(CELL_IP, "POST", "/media/presign"), env);
    const fromPlatform = await worker.fetch(requestFrom(PLATFORM_IP, "POST", "/media/presign"), env);
    const fromAdmin = await worker.fetch(requestFrom(ADMIN_IP, "POST", "/media/presign"), env);
    // Past the lock, the media route answers with its own (non-lock) status; the lock's refusal is a bare 404.
    expect(await isBareLockRefusal(fromCell)).toBe(false);
    expect(await isBareLockRefusal(fromPlatform)).toBe(false);
    expect(await isBareLockRefusal(fromAdmin)).toBe(true);
  });

  it("a missing CF-Connecting-IP header is a miss, logged without any IP", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const refused = await worker.fetch(requestFrom(null, "GET", "/health"), envWith());
    expect(refused.status).toBe(404);
    expect(missLines(warnSpy)).toHaveLength(1);
    expect(missLines(warnSpy)[0]).toMatch(/^ip-lock: miss route=GET \/health lists=platform mode=enforce misses=\d+$/);
  });

  it("log mode never refuses, and writes one miss line with the route, the list and a count, and no IP", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const response = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/health"), envWith({ IP_LOCK_MODE: "log" }));
    expect(response.status).toBe(200);
    expect(missLines(warnSpy)).toHaveLength(1);
    expect(missLines(warnSpy)[0]).toMatch(/^ip-lock: miss route=GET \/health lists=platform mode=log misses=\d+$/);
    expect(missLines(warnSpy)[0]).not.toContain(STRANGER_IP);
  });

  it("an unset or unknown IP_LOCK_MODE is log mode", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const unset = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/health"), envWith({ IP_LOCK_MODE: undefined }));
    const typo = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/health"), envWith({ IP_LOCK_MODE: "enforec" }));
    expect(unset.status).toBe(200);
    expect(typo.status).toBe(200);
  });

  it("an unknown path keeps its normal 404 and logs no miss", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const response = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/nope"), envWith());
    expect(response.status).toBe(404);
    expect(missLines(warnSpy)).toEqual([]);
  });

  it("before ALLOWED_ADMIN_IPS is set, the setup page stays open and shows the visitor's IP in the command", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const response = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/"), envWith({ ALLOWED_ADMIN_IPS: undefined }));
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain(`echo &quot;${STRANGER_IP}&quot; | npx wrangler secret put ALLOWED_ADMIN_IPS`);
    expect(missLines(warnSpy)).toEqual([]);
  });

  it("the setup page puts only a parsed IP in the command, never raw header text", async () => {
    const response = await worker.fetch(
      requestFrom("1.2.3.4; rm -rf ~", "GET", "/"),
      envWith({ ALLOWED_ADMIN_IPS: undefined }),
    );
    const html = await response.text();
    expect(html).not.toContain("rm -rf");
    expect(html).toContain("&lt;your office IP&gt;");
  });
});

/** The lock's refusal is a 404 with an empty body; every route's own answer has a body. */
async function isBareLockRefusal(response: Response): Promise<boolean> {
  const body = await response.text();
  return response.status === 404 && body === "";
}

// ── setup refuses without an admin list ─────────────────────────────────────────────────────────

describe("setup without ALLOWED_ADMIN_IPS", () => {
  it("POST /complete refuses with a clear message and calls nothing", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(
      requestFrom(STRANGER_IP, "POST", "/complete", { authorization: `Bearer ${SETUP_SECRET}` }),
      envWith({ ALLOWED_ADMIN_IPS: undefined }),
    );
    expect(response.status).toBe(409);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/ALLOWED_ADMIN_IPS is not set/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("POST /validate reports the adminIps row red and the roll-up not ok", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 403 }));
    const response = await worker.fetch(
      requestFrom(STRANGER_IP, "POST", "/validate", { authorization: `Bearer ${SETUP_SECRET}` }),
      envWith({ ALLOWED_ADMIN_IPS: undefined }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; adminIps: { ok: boolean; detail: string } };
    expect(body.ok).toBe(false);
    expect(body.adminIps.ok).toBe(false);
    expect(body.adminIps.detail).toMatch(/ALLOWED_ADMIN_IPS is not set/);
  });

  it("an admin list of only bad entries counts as empty", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const response = await worker.fetch(
      requestFrom(PLATFORM_IP, "POST", "/complete", { authorization: `Bearer ${SETUP_SECRET}` }),
      envWith({ ALLOWED_ADMIN_IPS: "not-an-ip" }),
    );
    expect(response.status).toBe(409);
  });

  it("enforce: an admin list of only bad entries never opens the admin routes", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith({ ALLOWED_ADMIN_IPS: "203.0.113.5x, office" });
    const setupPage = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/"), env);
    expect(setupPage.status).toBe(404);
    expect(await setupPage.text()).toBe("");
    const enroll = await worker.fetch(requestFrom(STRANGER_IP, "GET", ENROLL_HOST_PATH), env);
    expect(enroll.status).toBe(404);
    const complete = await worker.fetch(
      requestFrom(STRANGER_IP, "POST", "/complete", { authorization: `Bearer ${SETUP_SECRET}` }),
      env,
    );
    expect(complete.status).toBe(404);
    expect(missLines(warnSpy).some((line) => /^ip-lock: miss route=GET \/ lists=admin mode=enforce misses=\d+$/.test(line))).toBe(true);
  });

  it("enforce: a blank ALLOWED_ADMIN_IPS leaves the setup page open", async () => {
    const response = await worker.fetch(requestFrom(STRANGER_IP, "GET", "/"), envWith({ ALLOWED_ADMIN_IPS: "  " }));
    expect(response.status).toBe(200);
  });
});

// ── params validation ───────────────────────────────────────────────────────────────────────────

describe("ip-lock op params", () => {
  it("ip-lock-cell-ips-set accepts public IPs and CIDRs, canonicalised and de-duplicated", () => {
    const verdict = validateIpLockCellIpsSetParams({
      ips: ["192.0.2.44", "192.0.2.44/32", "2001:DB8::1", "198.51.100.0/24", "::ffff:192.0.2.44"],
      version: 3,
    });
    expect(verdict).toEqual({ ok: true, params: { ips: ["192.0.2.44", "2001:db8::1", "198.51.100.0/24"], version: 3 } });
  });

  it("ip-lock-cell-ips-set accepts an empty list", () => {
    expect(validateIpLockCellIpsSetParams({ ips: [], version: 1 })).toEqual({ ok: true, params: { ips: [], version: 1 } });
  });

  const refusedCases: Array<{ name: string; params: unknown; reason: RegExp }> = [
    { name: "not an object", params: [], reason: /JSON object/ },
    { name: "an unknown key", params: { ips: [], version: 1, extra: true }, reason: /unknown key "extra"/ },
    { name: "a missing version", params: { ips: [] }, reason: /version/ },
    { name: "a zero version", params: { ips: [], version: 0 }, reason: /version/ },
    { name: "a fractional version", params: { ips: [], version: 1.5 }, reason: /version/ },
    { name: "ips not an array", params: { ips: "192.0.2.44", version: 1 }, reason: /ips must be an array/ },
    { name: "a non-string entry", params: { ips: [42], version: 1 }, reason: /must be a string/ },
    { name: "a bad entry", params: { ips: ["nope"], version: 1 }, reason: /not an IPv4 or IPv6/ },
    { name: "a too-wide IPv4 range", params: { ips: ["0.0.0.0/0"], version: 1 }, reason: /too wide/ },
    { name: "a too-wide IPv6 range", params: { ips: ["2001::/16"], version: 1 }, reason: /too wide/ },
    { name: "a private IPv4", params: { ips: ["10.1.2.3"], version: 1 }, reason: /private, loopback or link-local/ },
    { name: "a CGNAT IPv4", params: { ips: ["100.64.0.1"], version: 1 }, reason: /private/ },
    { name: "a loopback IPv4", params: { ips: ["127.0.0.1"], version: 1 }, reason: /private/ },
    { name: "a link-local IPv4", params: { ips: ["169.254.169.254"], version: 1 }, reason: /private/ },
    { name: "a 172.16/12 IPv4", params: { ips: ["172.20.0.1"], version: 1 }, reason: /private/ },
    { name: "a 192.168/16 IPv4", params: { ips: ["192.168.1.1"], version: 1 }, reason: /private/ },
    { name: "a mapped private IPv4", params: { ips: ["::ffff:10.0.0.1"], version: 1 }, reason: /private/ },
    { name: "IPv6 loopback", params: { ips: ["::1"], version: 1 }, reason: /private/ },
    { name: "IPv6 unique-local", params: { ips: ["fd00::1"], version: 1 }, reason: /private/ },
    { name: "IPv6 link-local", params: { ips: ["fe80::1"], version: 1 }, reason: /private/ },
    {
      name: "too many entries",
      params: { ips: Array.from({ length: CELL_IPS_MAX_ENTRIES + 1 }, (_, index) => `192.0.2.${index % 256}`), version: 1 },
      reason: /at most/,
    },
  ];
  for (const refusedCase of refusedCases) {
    it(`ip-lock-cell-ips-set refuses ${refusedCase.name}`, () => {
      const verdict = validateIpLockCellIpsSetParams(refusedCase.params);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toMatch(refusedCase.reason);
      }
    });
  }

  it("ip-lock-state takes no params", () => {
    expect(validateIpLockStateParams({}).ok).toBe(true);
    expect(validateIpLockStateParams({ verbose: true }).ok).toBe(false);
    expect(validateIpLockStateParams("x").ok).toBe(false);
  });
});

// ── the signed ops through /actuate ─────────────────────────────────────────────────────────────

describe("ip-lock ops through /actuate", () => {
  it("ip-lock-cell-ips-set stores the list and the cell IP then reaches /media/*", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const kv = new MemoryKv();
    const env = envWith({ IP_LOCK: kv.asBinding() });

    const before = await worker.fetch(requestFrom(CELL_IP, "POST", "/media/presign"), env);
    expect(await isBareLockRefusal(before)).toBe(true);

    const response = await worker.fetch(await actuateRequest(signedJob("ip-lock-cell-ips-set", { ips: [CELL_IP], version: 5 })), env);
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; version: number; count: number };
    expect(body).toMatchObject({ ok: true, op: "ip-lock-cell-ips-set", version: 5, count: 1 });

    const stored = JSON.parse(kv.values.get(CELL_IPS_KV_KEY)!) as { ips: string[]; version: number };
    expect(stored.ips).toEqual([CELL_IP]);
    expect(stored.version).toBe(5);

    // The write drops this isolate's cached (empty) list, so the new cell IP gets through at once.
    const after = await worker.fetch(requestFrom(CELL_IP, "POST", "/media/presign"), env);
    expect(await isBareLockRefusal(after)).toBe(false);
  });

  it("ip-lock-cell-ips-set refuses an older version and keeps the stored list", async () => {
    const kv = new MemoryKv();
    kv.values.set(CELL_IPS_KV_KEY, JSON.stringify({ ips: [CELL_IP], version: 7, updatedAt: "2026-12-01T00:00:00.000Z" }));
    const env = envWith({ IP_LOCK: kv.asBinding() });

    const response = await worker.fetch(await actuateRequest(signedJob("ip-lock-cell-ips-set", { ips: ["198.51.100.1"], version: 6 })), env);
    const body = (await response.json()) as { ok: boolean; storedVersion: number; detail: string };
    expect(body.ok).toBe(false);
    expect(body.storedVersion).toBe(7);
    expect(body.detail).toMatch(/older than the stored version 7/);
    expect(kv.putCount).toBe(0);

    const sameVersion = await worker.fetch(await actuateRequest(signedJob("ip-lock-cell-ips-set", { ips: [CELL_IP], version: 7 })), env);
    expect(((await sameVersion.json()) as { ok: boolean }).ok).toBe(true);
  });

  it("ip-lock-cell-ips-set refuses a replayed job (the nonce is spent)", async () => {
    const kv = new MemoryKv();
    const env = envWith({ IP_LOCK: kv.asBinding() });
    const job = signedJob("ip-lock-cell-ips-set", { ips: [CELL_IP], version: 1 });

    const first = await worker.fetch(await actuateRequest(job), env);
    expect(first.status).toBe(200);
    const replay = await worker.fetch(await actuateRequest(job), env);
    expect(replay.status).toBe(401);
    expect(((await replay.json()) as { reason: string }).reason).toBe("replay");
    expect(kv.putCount).toBe(1);
  });

  it("ip-lock-cell-ips-set with bad params is a 400 and writes nothing", async () => {
    const kv = new MemoryKv();
    const env = envWith({ IP_LOCK: kv.asBinding() });
    const response = await worker.fetch(await actuateRequest(signedJob("ip-lock-cell-ips-set", { ips: ["10.0.0.1"], version: 1 })), env);
    expect(response.status).toBe(400);
    expect(kv.putCount).toBe(0);
  });

  it("ip-lock-cell-ips-set without the IP_LOCK binding is ok:false naming the binding", async () => {
    const response = await worker.fetch(
      await actuateRequest(signedJob("ip-lock-cell-ips-set", { ips: [CELL_IP], version: 1 })),
      envWith({ IP_LOCK: undefined }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/IP_LOCK KV binding/);
  });

  it("ip-lock-state reports the mode, counts and cell version, and never an admin IP", async () => {
    const kv = new MemoryKv();
    kv.values.set(
      CELL_IPS_KV_KEY,
      JSON.stringify({ ips: [CELL_IP, "198.51.100.0/24"], version: 4, updatedAt: "2026-12-01T00:00:00.000Z" }),
    );
    const env = envWith({ IP_LOCK: kv.asBinding(), ALLOWED_ADMIN_IPS: `${ADMIN_IP}, 2001:db8:abcd::/48` });

    const response = await worker.fetch(await actuateRequest(signedJob("ip-lock-state", {})), env);
    expect(response.status).toBe(200);
    const bodyText = await response.text();
    expect(JSON.parse(bodyText)).toEqual({
      ok: true,
      op: "ip-lock-state",
      mode: "enforce",
      platformIpCount: 1,
      adminIpCount: 2,
      cellIpCount: 2,
      cellVersion: 4,
      cellUpdatedAt: "2026-12-01T00:00:00.000Z",
    });
    expect(bodyText).not.toContain(ADMIN_IP);
    expect(bodyText).not.toContain("2001:db8:abcd");
  });

  it("ip-lock-state with no stored cell list reports zero and null", async () => {
    const response = await worker.fetch(await actuateRequest(signedJob("ip-lock-state", {})), envWith({ IP_LOCK_MODE: "log" }));
    expect(await response.json()).toMatchObject({ ok: true, mode: "log", cellIpCount: 0, cellVersion: null, cellUpdatedAt: null });
  });

  it("ip-lock-state with params is a 400", async () => {
    const response = await worker.fetch(await actuateRequest(signedJob("ip-lock-state", { all: true })), envWith());
    expect(response.status).toBe(400);
  });

  it("an /actuate call from outside the platform list is a bare 404 in enforce mode and changes nothing", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const kv = new MemoryKv();
    const env = envWith({ IP_LOCK: kv.asBinding() });
    const response = await worker.fetch(
      await actuateRequest(signedJob("ip-lock-cell-ips-set", { ips: [CELL_IP], version: 1 }), STRANGER_IP),
      env,
    );
    expect(await isBareLockRefusal(response)).toBe(true);
    expect(kv.putCount).toBe(0);
  });

  describe("gcp-router-nat-ips-get", () => {
    const ROUTER_PARAMS = {
      project: "dy-agency-proof",
      region: "australia-southeast1",
      routerName: "dy-cell-australia-southeast1-router",
    };
    const STATUS_URL =
      "https://compute.googleapis.com/compute/v1/projects/dy-agency-proof/regions/australia-southeast1/routers/dy-cell-australia-southeast1-router/getRouterStatus";
    const ACCESS_TOKEN = "ya29.agency-token-never-echoed";

    function mockGoogle(statusReply: { status?: number; body: unknown }): string[] {
      const computeUrls: string[] = [];
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        let url: string;
        if (typeof input === "string") {
          url = input;
        } else if (input instanceof URL) {
          url = input.toString();
        } else {
          url = input.url;
        }
        if (url === "https://oauth2.googleapis.com/token") {
          return new Response(JSON.stringify({ access_token: ACCESS_TOKEN, expires_in: 3600, token_type: "Bearer" }));
        }
        if (url.startsWith("https://compute.googleapis.com/")) {
          computeUrls.push(url);
          return new Response(JSON.stringify(statusReply.body), { status: statusReply.status ?? 200 });
        }
        throw new Error(`unexpected fetch ${url}`);
      });
      return computeUrls;
    }

    it("reads routers.getRouterStatus and returns each NAT's auto and user IPs", async () => {
      const computeUrls = mockGoogle({
        body: {
          result: {
            natStatus: [
              {
                name: "dy-cell-australia-southeast1-nat",
                autoAllocatedNatIps: ["34.0.0.1", "34.0.0.2", "not-an-ip"],
                userAllocatedNatIps: [],
              },
            ],
          },
        },
      });
      const response = await worker.fetch(
        await actuateRequest(signedJob("gcp-router-nat-ips-get", ROUTER_PARAMS)),
        envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
      );
      expect(await response.json()).toEqual({
        ok: true,
        op: "gcp-router-nat-ips-get",
        routerName: "dy-cell-australia-southeast1-router",
        found: true,
        nats: [
          {
            natName: "dy-cell-australia-southeast1-nat",
            autoAllocatedNatIps: ["34.0.0.1", "34.0.0.2"],
            userAllocatedNatIps: [],
          },
        ],
      });
      expect(computeUrls).toEqual([STATUS_URL]);
    });

    it("a 404 is found:false with no NATs", async () => {
      mockGoogle({ status: 404, body: { error: { code: 404, message: "not found" } } });
      const response = await worker.fetch(
        await actuateRequest(signedJob("gcp-router-nat-ips-get", ROUTER_PARAMS)),
        envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
      );
      expect(await response.json()).toEqual({
        ok: true,
        op: "gcp-router-nat-ips-get",
        routerName: "dy-cell-australia-southeast1-router",
        found: false,
        nats: [],
      });
    });

    it("a 403 is ok:false naming the permission, the token not echoed", async () => {
      mockGoogle({ status: 403, body: { error: { code: 403, message: "denied" } } });
      const response = await worker.fetch(
        await actuateRequest(signedJob("gcp-router-nat-ips-get", ROUTER_PARAMS)),
        envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
      );
      const bodyText = await response.text();
      const body = JSON.parse(bodyText) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/compute\.routers\.get/);
      expect(bodyText).not.toContain(ACCESS_TOKEN);
    });

    it("refuses bad params with a 400 and calls nothing", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(
        await actuateRequest(signedJob("gcp-router-nat-ips-get", { ...ROUTER_PARAMS, routerName: "../evil" })),
        envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
      );
      expect(response.status).toBe(400);
      expect(fetchSpy).not.toHaveBeenCalled();
    });
  });
});

// ── agency-orchestrator#122: the backup runner's route ──────────────────────────────────────────

describe("/media/backup-actuate (the cell backup runner)", () => {
  const BACKUP_ROUTE = "/media/backup-actuate";
  const GOOGLE_TOKEN = "ya29.drive-token-for-the-runner";

  function cellKv(): MemoryKv {
    const kv = new MemoryKv();
    kv.values.set(CELL_IPS_KV_KEY, JSON.stringify({ ips: [CELL_IP], version: 1, updatedAt: "2026-12-01T00:00:00.000Z" }));
    return kv;
  }

  /** Answers Google's token endpoint; any other outbound call is recorded and fails the test. */
  function mockGoogleToken(): string[] {
    const otherUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      let url: string;
      if (typeof input === "string") {
        url = input;
      } else if (input instanceof URL) {
        url = input.toString();
      } else {
        url = input.url;
      }
      if (url === "https://oauth2.googleapis.com/token") {
        return new Response(JSON.stringify({ access_token: GOOGLE_TOKEN, expires_in: 3600, token_type: "Bearer" }));
      }
      otherUrls.push(url);
      throw new Error(`unexpected fetch ${url}`);
    });
    return otherUrls;
  }

  it("enforce: a cell IP redeems a signed media-backup-drive-token job", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const otherUrls = mockGoogleToken();
    const env = envWith({ IP_LOCK: cellKv().asBinding(), GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey });

    const response = await worker.fetch(await actuateRequest(signedJob("media-backup-drive-token", {}), CELL_IP, BACKUP_ROUTE), env);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true, op: "media-backup-drive-token", accessToken: GOOGLE_TOKEN });
    expect(otherUrls).toEqual([]);
  });

  it("enforce: media-backup-read-credential is allowed on the route (its params are validated as on /actuate)", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith({ IP_LOCK: cellKv().asBinding() });
    // A bucket that is not a media bucket: the job got past the op check and failed only on its params.
    const response = await worker.fetch(
      await actuateRequest(
        signedJob("media-backup-read-credential", { bucket: "not-media", prefixes: ["trash/"], ttlSeconds: 600 }),
        CELL_IP,
        BACKUP_ROUTE,
      ),
      env,
    );
    expect(response.status).toBe(400);
    expect(((await response.json()) as { error: string }).error).toBe("invalid params");
  });

  it("enforce: media-restore-write-credential is allowed on the route (agency-orchestrator#242)", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith({ IP_LOCK: cellKv().asBinding() });
    // An unknown mode: the job got past the op check and failed only on its params.
    const response = await worker.fetch(
      await actuateRequest(
        signedJob("media-restore-write-credential", { bucket: "doubleyoup-media-acme", mode: "delete", ttlSeconds: 600 }),
        CELL_IP,
        BACKUP_ROUTE,
      ),
      env,
    );
    expect(response.status).toBe(400);
    expect(((await response.json()) as { error: string }).error).toBe("invalid params");
  });

  it("enforce: a cell IP still cannot reach /actuate, even with a job the backup route would run", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith({ IP_LOCK: cellKv().asBinding(), GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey });
    const response = await worker.fetch(await actuateRequest(signedJob("media-backup-drive-token", {}), CELL_IP), env);
    expect(await isBareLockRefusal(response)).toBe(true);
  });

  it("enforce: an IP on no list gets the bare lock 404 and nothing runs", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const otherUrls = mockGoogleToken();
    const env = envWith({ IP_LOCK: cellKv().asBinding(), GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey });
    for (const ip of [STRANGER_IP, ADMIN_IP]) {
      const response = await worker.fetch(await actuateRequest(signedJob("media-backup-drive-token", {}), ip, BACKUP_ROUTE), env);
      expect(await isBareLockRefusal(response)).toBe(true);
    }
    expect(vi.mocked(globalThis.fetch)).not.toHaveBeenCalled();
    expect(otherUrls).toEqual([]);
  });

  it("refuses every other signed op with 403 and runs nothing, and leaves its nonce unspent", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const kv = cellKv();
    const env = envWith({ IP_LOCK: kv.asBinding() });
    const job = signedJob("ip-lock-cell-ips-set", { ips: [STRANGER_IP], version: 9 });

    const response = await worker.fetch(await actuateRequest(job, CELL_IP, BACKUP_ROUTE), env);
    expect(response.status).toBe(403);
    expect(((await response.json()) as { error: string }).error).toMatch(/not allowed on this route/);
    expect(kv.putCount).toBe(0);

    for (const op of ["gcp-instance-restart", "ip-lock-state", "media-bulk-credential", "dns-record-upsert"]) {
      const other = await worker.fetch(await actuateRequest(signedJob(op, {}), CELL_IP, BACKUP_ROUTE), env);
      expect(other.status).toBe(403);
    }

    // The refused job's nonce was not spent: the platform can still run it through /actuate.
    const fromPlatform = await worker.fetch(await actuateRequest(job, PLATFORM_IP), env);
    expect(fromPlatform.status).toBe(200);
    expect(kv.putCount).toBe(1);
  });

  it("refuses an unsigned or wrongly signed job with 401", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith({ IP_LOCK: cellKv().asBinding(), GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey });
    const job = signedJob("media-backup-drive-token", {});

    const unsigned = await worker.fetch(
      new Request(`https://worker.example.test${BACKUP_ROUTE}`, {
        method: "POST",
        headers: { "content-type": "application/json", "CF-Connecting-IP": CELL_IP },
        body: JSON.stringify({ job }),
      }),
      env,
    );
    expect(unsigned.status).toBe(401);

    // A real signature over a different job does not verify for this one.
    const signedOther = await actuateRequest(signedJob("media-backup-drive-token", {}), CELL_IP, BACKUP_ROUTE);
    const { signature } = (await signedOther.json()) as { signature: string };
    const wronglySigned = await worker.fetch(
      new Request(`https://worker.example.test${BACKUP_ROUTE}`, {
        method: "POST",
        headers: { "content-type": "application/json", "CF-Connecting-IP": CELL_IP },
        body: JSON.stringify({ job, signature }),
      }),
      env,
    );
    expect(wronglySigned.status).toBe(401);
    expect(((await wronglySigned.json()) as { error: string }).error).toBe("unverified dispatch");
  });

  it("refuses a replayed job, also one first redeemed on /actuate", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    mockGoogleToken();
    const env = envWith({ IP_LOCK: cellKv().asBinding(), GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey });
    const job = signedJob("media-backup-drive-token", {});

    const first = await worker.fetch(await actuateRequest(job, CELL_IP, BACKUP_ROUTE), env);
    expect(first.status).toBe(200);
    const replay = await worker.fetch(await actuateRequest(job, CELL_IP, BACKUP_ROUTE), env);
    expect(replay.status).toBe(401);
    expect(((await replay.json()) as { reason: string }).reason).toBe("replay");

    const otherJob = signedJob("media-backup-drive-token", {});
    expect((await worker.fetch(await actuateRequest(otherJob, PLATFORM_IP), env)).status).toBe(200);
    const crossRoute = await worker.fetch(await actuateRequest(otherJob, CELL_IP, BACKUP_ROUTE), env);
    expect(crossRoute.status).toBe(401);
  });

  it("refuses a body over its small size cap before any signature check", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const env = envWith({ IP_LOCK: cellKv().asBinding() });
    const response = await worker.fetch(
      new Request(`https://worker.example.test${BACKUP_ROUTE}`, {
        method: "POST",
        headers: { "content-type": "application/json", "CF-Connecting-IP": CELL_IP },
        body: "x".repeat(20 * 1024),
      }),
      env,
    );
    expect(response.status).toBe(400);
  });
});
