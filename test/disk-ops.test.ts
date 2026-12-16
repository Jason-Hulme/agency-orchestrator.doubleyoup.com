// agency-orchestrator#208 (hub#785) — gcp-instance-disks-get, gcp-disk-quota-get, gcp-disk-resize and the
// optional bootDiskGb of gcp-instance-create, Worker side.
//
// The ops run against a FAKED Compute API with a REAL service-account key (so the RS256 mint runs). What
// these tests pin:
//   - the three validators: bounds, grammar, the disk-type allowlist, a fresh object of the known keys;
//   - the quota mapping per disk type, and fail-closed on a missing, duplicate or non-numeric quota;
//   - the resize: `unchanged` and `not-larger` make no resize call; a quota shortfall is refused with the
//     quota facts and the largest size that fits, and NO disks.resize request; an unattached disk is refused;
//   - bootDiskGb: bounds, and the boot disk's initializeParams with and without it.
// Every fixture value is an example.

import { describe, it, expect, vi, afterEach } from "vitest";
import type { Env } from "../src/env.js";
import {
  validateGcpDiskQuotaGetParams,
  validateGcpDiskResizeParams,
  validateGcpInstanceCreateParams,
  validateGcpInstanceDisksGetParams,
} from "../src/dispatch-params.js";
import { actuateGcpDiskResize, readGcpDiskQuota, readGcpInstanceDisks } from "../src/actuate-disks.js";
import { actuateGcpInstanceCreate } from "../src/actuate.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";

const PROJECT = "example-agency-project";
const ZONE = "australia-southeast2-a";
const REGION = "australia-southeast2";
const NODE = "dy-file-australia-southeast2-1";
const OTHER_NODE = "dy-web-australia-southeast2-1";
const BOOT_DISK = NODE;
const DATA_DISK = `${NODE}-data`;
const GCP_ACCESS_TOKEN = "ya29.example-token";
const COMPUTE = "https://compute.googleapis.com/compute/v1";
const ZONE_PATH = `${COMPUTE}/projects/${PROJECT}/zones/${ZONE}`;
const INSTANCE_URL = `${ZONE_PATH}/instances/${NODE}`;
const OTHER_INSTANCE_URL = `${ZONE_PATH}/instances/${OTHER_NODE}`;
const REGION_URL = `${COMPUTE}/projects/${PROJECT}/regions/${REGION}`;
const TOKEN_URL = "https://oauth2.googleapis.com/token";

function diskUrl(disk: string): string {
  return `${ZONE_PATH}/disks/${disk}`;
}

function diskTypeUrl(type: string): string {
  return `${ZONE_PATH}/diskTypes/${type}`;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** A REAL service-account key, so the RS256 mint runs; only the HTTP calls are faked. */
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
    token_uri: TOKEN_URL,
  });
}

let serviceAccountKey: string | null = null;
async function sharedServiceAccountKey(): Promise<string> {
  if (serviceAccountKey === null) {
    serviceAccountKey = await makeServiceAccountKey(PROJECT);
  }
  return serviceAccountKey;
}

interface RecordedCall {
  url: string;
  method: string;
  body: string | null;
}

interface FakeDisk {
  type: string;
  sizeGb: string;
  users: string[];
}

interface FakeComputeOptions {
  disks?: Record<string, FakeDisk>;
  /** The instance's disks[] as instances.get answers it. */
  attached?: Array<{ boot: boolean; source: string; deviceName: string }>;
  /** regions.get quotas[]; default: room to spare on both metrics. */
  quotas?: unknown;
  /** The status the disks.resize POST answers; default 200. */
  resizeStatus?: number;
  /** The status the zone operation wait answers; default "DONE". */
  waitStatus?: string;
}

const DEFAULT_QUOTAS = [
  { metric: "SSD_TOTAL_GB", limit: 500, usage: 120 },
  { metric: "DISKS_TOTAL_GB", limit: 4096, usage: 100 },
  { metric: "CPUS", limit: 24, usage: 4 },
];

/** A faked Compute API: the token mint, instances.get, disks.get, regions.get, disks.resize and its wait. */
async function fakeCompute(options: FakeComputeOptions) {
  const env = { GCP_SERVICE_ACCOUNT_KEY: await sharedServiceAccountKey() } as Env;
  const calls: RecordedCall[] = [];
  const disks = options.disks ?? {};
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const call: RecordedCall = { url: String(input), method: init?.method ?? "GET", body: typeof init?.body === "string" ? init.body : null };
    calls.push(call);
    let status = 200;
    let body: unknown = { error: { message: `unexpected ${call.method} ${call.url}` } };
    const diskName = call.url.startsWith(`${ZONE_PATH}/disks/`) ? call.url.slice(`${ZONE_PATH}/disks/`.length) : null;
    if (call.url === TOKEN_URL) {
      body = { access_token: GCP_ACCESS_TOKEN, expires_in: 3600, token_type: "Bearer" };
    } else if (call.url === INSTANCE_URL && call.method === "GET") {
      body = { name: NODE, disks: options.attached ?? [] };
    } else if (call.url === REGION_URL && call.method === "GET") {
      body = { name: REGION, quotas: options.quotas ?? DEFAULT_QUOTAS };
    } else if (diskName !== null && call.method === "GET" && disks[diskName] !== undefined) {
      const disk = disks[diskName] as FakeDisk;
      body = { name: diskName, type: diskTypeUrl(disk.type), sizeGb: disk.sizeGb, users: disk.users };
    } else if (diskName !== null && call.method === "GET") {
      status = 404;
      body = { error: { code: 404, message: "not found" } };
    } else if (call.url.endsWith("/resize") && call.method === "POST") {
      status = options.resizeStatus ?? 200;
      body = { name: "operation-resize-1", status: "RUNNING" };
    } else if (call.url === `${ZONE_PATH}/operations/operation-resize-1/wait` && call.method === "POST") {
      body = { name: "operation-resize-1", status: options.waitStatus ?? "DONE" };
    } else {
      status = 500;
    }
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  });
  const resizeCalls = () => calls.filter((call) => call.url.endsWith("/resize"));
  const googleCalls = () => calls.filter((call) => call.url !== TOKEN_URL);
  return { env, calls, resizeCalls, googleCalls };
}

afterEach(() => {
  vi.restoreAllMocks();
});

// ── Registration ─────────────────────────────────────────────────────────────────────

describe("disk ops registration", () => {
  it("all three ops are allowlisted and registered with their own validators", () => {
    expect(DISPATCH_OPS).toContain("gcp-instance-disks-get");
    expect(DISPATCH_OPS).toContain("gcp-disk-quota-get");
    expect(DISPATCH_OPS).toContain("gcp-disk-resize");
    expect(DISPATCH_OP_REGISTRY["gcp-instance-disks-get"].validateParams).toBe(validateGcpInstanceDisksGetParams);
    expect(DISPATCH_OP_REGISTRY["gcp-disk-quota-get"].validateParams).toBe(validateGcpDiskQuotaGetParams);
    expect(DISPATCH_OP_REGISTRY["gcp-disk-resize"].validateParams).toBe(validateGcpDiskResizeParams);
  });
});

// ── Validators ───────────────────────────────────────────────────────────────────────

describe("validateGcpInstanceDisksGetParams", () => {
  it("accepts the three params and returns a fresh object of only them", () => {
    const raw = { project: PROJECT, zone: ZONE, instance: NODE, extra: "dropped" };
    const verdict = validateGcpInstanceDisksGetParams(raw);
    expect(verdict).toEqual({ ok: true, params: { project: PROJECT, zone: ZONE, instance: NODE } });
  });

  it("refuses a bad project, zone or instance", () => {
    expect(validateGcpInstanceDisksGetParams(null).ok).toBe(false);
    expect(validateGcpInstanceDisksGetParams({ project: "X", zone: ZONE, instance: NODE }).ok).toBe(false);
    expect(validateGcpInstanceDisksGetParams({ project: PROJECT, zone: REGION, instance: NODE }).ok).toBe(false);
    expect(validateGcpInstanceDisksGetParams({ project: PROJECT, zone: ZONE, instance: "Bad/Name" }).ok).toBe(false);
  });
});

describe("validateGcpDiskQuotaGetParams", () => {
  it("accepts each of the three disk types", () => {
    for (const diskType of ["pd-balanced", "pd-ssd", "pd-standard"]) {
      const verdict = validateGcpDiskQuotaGetParams({ project: PROJECT, region: REGION, diskType });
      expect(verdict).toEqual({ ok: true, params: { project: PROJECT, region: REGION, diskType } });
    }
  });

  it("refuses an unknown disk type and a zone given as the region", () => {
    const unknownType = validateGcpDiskQuotaGetParams({ project: PROJECT, region: REGION, diskType: "hyperdisk-balanced" });
    expect(unknownType.ok).toBe(false);
    if (!unknownType.ok) {
      expect(unknownType.reason).toMatch(/^diskType/);
    }
    expect(validateGcpDiskQuotaGetParams({ project: PROJECT, region: ZONE, diskType: "pd-ssd" }).ok).toBe(false);
  });
});

describe("validateGcpDiskResizeParams", () => {
  const valid = { project: PROJECT, zone: ZONE, instance: NODE, disk: DATA_DISK, newSizeGb: 200 };

  it("accepts the bounds 10 and 65536", () => {
    expect(validateGcpDiskResizeParams({ ...valid, newSizeGb: 10 }).ok).toBe(true);
    expect(validateGcpDiskResizeParams({ ...valid, newSizeGb: 65536 }).ok).toBe(true);
    expect(validateGcpDiskResizeParams({ ...valid, extra: 1 })).toEqual({ ok: true, params: valid });
  });

  it("refuses a size out of range, fractional, or not a number; and a bad disk name", () => {
    for (const newSizeGb of [9, 65537, 20.5, "200", null]) {
      const verdict = validateGcpDiskResizeParams({ ...valid, newSizeGb });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toMatch(/^newSizeGb/);
      }
    }
    expect(validateGcpDiskResizeParams({ ...valid, disk: "../x" }).ok).toBe(false);
  });
});

// ── gcp-instance-disks-get ───────────────────────────────────────────────────────────

describe("gcp-instance-disks-get", () => {
  it("reports each attached disk: name, boot, device name, type, size and users", async () => {
    const fake = await fakeCompute({
      attached: [
        { boot: true, source: diskUrl(BOOT_DISK), deviceName: "persistent-disk-0" },
        { boot: false, source: diskUrl(DATA_DISK), deviceName: "data" },
      ],
      disks: {
        [BOOT_DISK]: { type: "pd-balanced", sizeGb: "10", users: [INSTANCE_URL] },
        [DATA_DISK]: { type: "hyperdisk-balanced", sizeGb: "200", users: [INSTANCE_URL, OTHER_INSTANCE_URL] },
      },
    });
    const result = await readGcpInstanceDisks({ project: PROJECT, zone: ZONE, instance: NODE }, fake.env);
    expect(result).toEqual({
      ok: true,
      op: "gcp-instance-disks-get",
      instanceName: NODE,
      disks: [
        { name: BOOT_DISK, boot: true, deviceName: "persistent-disk-0", type: "pd-balanced", typeName: "pd-balanced", sizeGb: 10, users: [NODE] },
        { name: DATA_DISK, boot: false, deviceName: "data", type: "other", typeName: "hyperdisk-balanced", sizeGb: 200, users: [NODE, OTHER_NODE] },
      ],
    });
    expect(fake.googleCalls().every((call) => call.method === "GET")).toBe(true);
  });
});

// ── gcp-disk-quota-get ───────────────────────────────────────────────────────────────

describe("gcp-disk-quota-get", () => {
  it("maps pd-balanced and pd-ssd to SSD_TOTAL_GB and pd-standard to DISKS_TOTAL_GB", async () => {
    const fake = await fakeCompute({});
    for (const diskType of ["pd-balanced", "pd-ssd"] as const) {
      const result = await readGcpDiskQuota({ project: PROJECT, region: REGION, diskType }, fake.env);
      expect(result).toEqual({
        ok: true,
        op: "gcp-disk-quota-get",
        diskType,
        metric: "SSD_TOTAL_GB",
        region: REGION,
        limit: 500,
        usage: 120,
        freeGb: 380,
      });
    }
    const standard = await readGcpDiskQuota({ project: PROJECT, region: REGION, diskType: "pd-standard" }, fake.env);
    expect(standard).toMatchObject({ ok: true, metric: "DISKS_TOTAL_GB", limit: 4096, usage: 100, freeGb: 3996 });
  });

  it("fails closed on a missing, duplicate or non-numeric quota entry, and on no quotas list", async () => {
    const cases: unknown[] = [
      [{ metric: "CPUS", limit: 24, usage: 4 }],
      [
        { metric: "SSD_TOTAL_GB", limit: 500, usage: 120 },
        { metric: "SSD_TOTAL_GB", limit: 500, usage: 120 },
      ],
      [{ metric: "SSD_TOTAL_GB", limit: "500", usage: 120 }],
      [{ metric: "SSD_TOTAL_GB", limit: 500 }],
      "not-a-list",
    ];
    for (const quotas of cases) {
      vi.restoreAllMocks();
      const fake = await fakeCompute({ quotas });
      const result = await readGcpDiskQuota({ project: PROJECT, region: REGION, diskType: "pd-ssd" }, fake.env);
      expect(result.ok).toBe(false);
    }
  });

  it("refuses an unknown disk type at the actuator too, with no Google call", async () => {
    const fake = await fakeCompute({});
    const result = await readGcpDiskQuota(
      { project: PROJECT, region: REGION, diskType: "hyperdisk-balanced" as unknown as "pd-ssd" },
      fake.env,
    );
    expect(result.ok).toBe(false);
    expect(fake.calls).toHaveLength(0);
  });
});

// ── gcp-disk-resize ──────────────────────────────────────────────────────────────────

describe("gcp-disk-resize", () => {
  const resizeParams = { project: PROJECT, zone: ZONE, instance: NODE, disk: DATA_DISK };
  const attachedDataDisk = { [DATA_DISK]: { type: "pd-balanced", sizeGb: "100", users: [INSTANCE_URL] } };

  it("resizes a disk that fits the quota and waits on its zone operation", async () => {
    const fake = await fakeCompute({ disks: attachedDataDisk });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 200 }, fake.env);
    expect(result).toEqual({
      ok: true,
      op: "gcp-disk-resize",
      instanceName: NODE,
      diskName: DATA_DISK,
      outcome: "resized",
      oldSizeGb: 100,
      newSizeGb: 200,
    });
    const resizes = fake.resizeCalls();
    expect(resizes).toHaveLength(1);
    expect(resizes[0]?.url).toBe(`${diskUrl(DATA_DISK)}/resize`);
    expect(JSON.parse(resizes[0]?.body ?? "null")).toEqual({ sizeGb: "200" });
    expect(fake.calls.some((call) => call.url.endsWith("/operations/operation-resize-1/wait"))).toBe(true);
  });

  it("a resize whose bounded wait does not see DONE answers `unconfirmed`, with one resize and one wait", async () => {
    const fake = await fakeCompute({ disks: attachedDataDisk, waitStatus: "RUNNING" });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 200 }, fake.env);
    expect(result).toMatchObject({ ok: false, unconfirmed: true, currentSizeGb: 100 });
    expect(result).not.toHaveProperty("refusal");
    expect(fake.resizeCalls()).toHaveLength(1);
    const waitCalls = fake.calls.filter((call) => call.url.endsWith("/operations/operation-resize-1/wait"));
    expect(waitCalls).toHaveLength(1);
  });

  it("an equal size is `unchanged` with no quota read and no resize", async () => {
    const fake = await fakeCompute({ disks: attachedDataDisk });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 100 }, fake.env);
    expect(result).toMatchObject({ ok: true, outcome: "unchanged", oldSizeGb: 100, newSizeGb: 100 });
    expect(fake.googleCalls().map((call) => call.url)).toEqual([diskUrl(DATA_DISK)]);
  });

  it("a smaller size is refused `not-larger` with no resize", async () => {
    const fake = await fakeCompute({ disks: attachedDataDisk });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 50 }, fake.env);
    expect(result).toMatchObject({ ok: false, refusal: "not-larger", currentSizeGb: 100 });
    expect(fake.resizeCalls()).toHaveLength(0);
  });

  it("a growth beyond the free quota is refused with the quota facts and the largest fitting size, and NO disks.resize request", async () => {
    // 500 - 120 = 380 GB free; growing 100 -> 500 needs 400.
    const fake = await fakeCompute({ disks: attachedDataDisk });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 500 }, fake.env);
    expect(result).toMatchObject({
      ok: false,
      refusal: "quota",
      currentSizeGb: 100,
      quota: { metric: "SSD_TOTAL_GB", region: REGION, limit: 500, usage: 120, freeGb: 380, largestFittingSizeGb: 480 },
    });
    expect(fake.resizeCalls()).toHaveLength(0);
  });

  it("a growth that exactly uses the free quota is allowed", async () => {
    const fake = await fakeCompute({ disks: attachedDataDisk });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 480 }, fake.env);
    expect(result).toMatchObject({ ok: true, outcome: "resized" });
  });

  it("a pd-standard disk is checked against DISKS_TOTAL_GB", async () => {
    const fake = await fakeCompute({
      disks: { [DATA_DISK]: { type: "pd-standard", sizeGb: "100", users: [INSTANCE_URL] } },
    });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 1000 }, fake.env);
    expect(result).toMatchObject({ ok: true, outcome: "resized" });
  });

  it("an unreadable quota fails closed with no resize", async () => {
    const fake = await fakeCompute({ disks: attachedDataDisk, quotas: [] });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 200 }, fake.env);
    expect(result.ok).toBe(false);
    expect(fake.resizeCalls()).toHaveLength(0);
  });

  it("a disk not attached to the named instance is refused `not-attached` with no resize", async () => {
    const fake = await fakeCompute({
      disks: { [DATA_DISK]: { type: "pd-balanced", sizeGb: "100", users: [OTHER_INSTANCE_URL] } },
    });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 200 }, fake.env);
    expect(result).toMatchObject({ ok: false, refusal: "not-attached" });
    expect(fake.resizeCalls()).toHaveLength(0);

    vi.restoreAllMocks();
    const detached = await fakeCompute({ disks: { [DATA_DISK]: { type: "pd-balanced", sizeGb: "100", users: [] } } });
    const detachedResult = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 200 }, detached.env);
    expect(detachedResult).toMatchObject({ ok: false, refusal: "not-attached" });
    expect(detached.resizeCalls()).toHaveLength(0);
  });

  it("a disk type with no quota mapping is refused with no resize", async () => {
    const fake = await fakeCompute({
      disks: { [DATA_DISK]: { type: "hyperdisk-balanced", sizeGb: "100", users: [INSTANCE_URL] } },
    });
    const result = await actuateGcpDiskResize({ ...resizeParams, newSizeGb: 200 }, fake.env);
    expect(result).toMatchObject({ ok: false, refusal: "unknown-disk-type" });
    expect(fake.resizeCalls()).toHaveLength(0);
  });
});

// ── gcp-instance-create: bootDiskGb ──────────────────────────────────────────────────

describe("gcp-instance-create bootDiskGb", () => {
  const createParams = { project: PROJECT, zone: ZONE, name: NODE, machineType: "e2-small" };

  it("the validator accepts 10..65536 and keeps an absent bootDiskGb absent", () => {
    expect(validateGcpInstanceCreateParams({ ...createParams, bootDiskGb: 10 })).toEqual({
      ok: true,
      params: { ...createParams, bootDiskGb: 10 },
    });
    expect(validateGcpInstanceCreateParams({ ...createParams, bootDiskGb: 65536 }).ok).toBe(true);
    const absent = validateGcpInstanceCreateParams(createParams);
    expect(absent.ok).toBe(true);
    if (absent.ok) {
      expect("bootDiskGb" in absent.params).toBe(false);
    }
  });

  it("the validator refuses an out-of-range, fractional or non-number bootDiskGb", () => {
    for (const bootDiskGb of [9, 65537, 20.5, "20", null]) {
      const verdict = validateGcpInstanceCreateParams({ ...createParams, bootDiskGb });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toMatch(/^bootDiskGb/);
      }
    }
  });

  async function insertedBootDisk(params: Record<string, unknown>): Promise<unknown> {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await sharedServiceAccountKey() } as Env;
    const inserted: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === TOKEN_URL) {
        return new Response(JSON.stringify({ access_token: GCP_ACCESS_TOKEN, expires_in: 3600 }), { status: 200 });
      }
      if (url === `${ZONE_PATH}/instances` && init?.method === "POST" && typeof init.body === "string") {
        inserted.push(init.body);
      }
      return new Response(JSON.stringify({ name: "operation-insert-1", status: "DONE" }), { status: 200 });
    });
    const verdict = validateGcpInstanceCreateParams(params);
    if (!verdict.ok) {
      throw new Error(verdict.reason);
    }
    await actuateGcpInstanceCreate(verdict.params, env);
    expect(inserted).toHaveLength(1);
    const body = JSON.parse(inserted[0] as string) as { disks: Array<{ boot: boolean; initializeParams: unknown }> };
    return body.disks.find((disk) => disk.boot)?.initializeParams;
  }

  it("bootDiskGb maps to the boot disk's initializeParams.diskSizeGb; absent leaves initializeParams unchanged", async () => {
    const sized = await insertedBootDisk({ ...createParams, bootDiskGb: 40 });
    expect(sized).toEqual({ sourceImage: "projects/debian-cloud/global/images/family/debian-12", diskSizeGb: 40 });

    vi.restoreAllMocks();
    const unsized = await insertedBootDisk(createParams);
    expect(unsized).toEqual({ sourceImage: "projects/debian-cloud/global/images/family/debian-12" });
  });
});
