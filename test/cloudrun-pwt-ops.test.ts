// hub#817 / planning/65 §12 — the three Cloud Run Playwright-run ops, Worker side (Node project; fetch mocked).
//
// What these tests pin:
//   - the twin block is the pinned one (this repo is the source of the hash; app and the orchestrator pin the same value);
//   - the three op names are allowlisted and registered, exactly as planning/65 §12.3 names them;
//   - each param rule of §12.5 passes the good value and refuses the bad ones;
//   - buildCloudRunPwtServiceBody differs from the session body only where §12.5 says;
//   - cloudrun-pwt-upsert creates, keeps the same spec, replaces another spec, and refuses an unmanaged or public service;
//   - cloudrun-pwt-get reads; cloudrun-pwt-delete treats an absent service as "already-absent" and refuses an unmanaged one.

import { afterEach, describe, expect, it, vi } from "vitest";
// @ts-ignore — Vite's `?raw` suffix gives the module source as text, for the twin-block pin.
import rawCloudRunPwtParamsSource from "../src/dispatch-params-cloudrun-pwt.ts?raw";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import { SESSION_IMAGE_REPO } from "../src/dispatch-params.js";
import {
  CLOUDRUN_PWT_OPS,
  validateCloudRunPwtDeleteParams,
  validateCloudRunPwtGetParams,
  validateCloudRunPwtUpsertParams,
  type CloudRunPwtUpsertParams,
} from "../src/dispatch-params-cloudrun-pwt.js";
import {
  actuateCloudRunPwtDelete,
  actuateCloudRunPwtUpsert,
  buildCloudRunPwtServiceBody,
  readCloudRunPwt,
} from "../src/actuate.js";
import { hexEncode } from "../src/ssh-wire.js";

const cloudRunPwtParamsSource: string = rawCloudRunPwtParamsSource as string;
const TWIN_BLOCK_START_MARKER = "// ── Cloud Run Playwright-run ops (hub#817): twin block start";
const TWIN_BLOCK_END_MARKER = "// ── Cloud Run Playwright-run ops (hub#817): twin block end";
// This repo is the source of the hash (planning/65 §12.5): app and the orchestrator pin the same value.
const TWIN_BLOCK_SHA256 = "d6a1c545c0bf827360cf39556395b430e05c7789f25cf2cf9f7b553827dbde45";

// Example values only.
const PROJECT = "agency-example-1";
const REGION = "australia-southeast2";
const SLUG = "acme-shop";
const SERVICE_NAME = `pwt-${SLUG}`;
const NETWORK = "dy-cell-net";
const SLOT = 7;
const SUBNET = "dy-cell-australia-southeast2-run-s007";
const SUBNET_RANGE = "10.20.135.0/24";
const DIGEST = "a".repeat(64);
const IMAGE = `${SESSION_IMAGE_REPO}/dy-run-playwright@sha256:${DIGEST}`;
const SPEC_LABEL = "run-0001";

function goodEnv(): Array<{ name: string; value: string }> {
  return [
    { name: "RUN_AS_UID", value: "100123" },
    { name: "RUN_AS_GID", value: "100123" },
    { name: "DY_SLUG", value: SLUG },
    { name: "DY_RUN_ID", value: "0f8fad5b-d9cb-469f-a165-70867728950e" },
    { name: "BASE_URL", value: "https://acme.example.com" },
    { name: "DY_RUN_TIMEOUT_SECONDS", value: "900" },
  ];
}

function goodVolume(): Record<string, unknown> {
  return {
    name: "sites",
    server: "10.10.0.5",
    path: `/srv/dy-storage/sites/${SLUG}`,
    mountPath: `/sites/${SLUG}`,
    readOnly: false,
  };
}

function goodUpsert(): Record<string, unknown> {
  return {
    project: PROJECT,
    region: REGION,
    serviceName: SERVICE_NAME,
    image: IMAGE,
    runServiceAccount: `dy-run@${PROJECT}.iam.gserviceaccount.com`,
    network: NETWORK,
    subnet: SUBNET,
    slot: SLOT,
    env: goodEnv(),
    nfsVolumes: [goodVolume()],
    specLabel: SPEC_LABEL,
  };
}

function withEnv(name: string, value: string): Array<{ name: string; value: string }> {
  return goodEnv().map((entry) => (entry.name === name ? { name, value } : entry));
}

function validatedUpsert(): CloudRunPwtUpsertParams {
  const verdict = validateCloudRunPwtUpsertParams(goodUpsert());
  if (!verdict.ok) {
    throw new Error(`the good upsert params were refused: ${verdict.reason}`);
  }
  return verdict.params;
}

async function sha256Hex(text: string): Promise<string> {
  return hexEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the cloudrun-pwt twin block", () => {
  it("is the pinned block (change every twin, the doc and every pin together)", async () => {
    const start = cloudRunPwtParamsSource.indexOf(TWIN_BLOCK_START_MARKER);
    const end = cloudRunPwtParamsSource.indexOf(TWIN_BLOCK_END_MARKER, start);
    expect(start).toBeGreaterThanOrEqual(0);
    expect(end).toBeGreaterThan(start);
    expect(await sha256Hex(cloudRunPwtParamsSource.slice(start, end))).toBe(TWIN_BLOCK_SHA256);
  });

  it("allowlists and registers exactly the three op names of planning/65 §12.3", () => {
    expect([...CLOUDRUN_PWT_OPS]).toEqual(["cloudrun-pwt-upsert", "cloudrun-pwt-get", "cloudrun-pwt-delete"]);
    for (const op of CLOUDRUN_PWT_OPS) {
      expect(DISPATCH_OPS).toContain(op);
      expect(DISPATCH_OP_REGISTRY[op]).toBeDefined();
    }
  });
});

describe("validateCloudRunPwtUpsertParams", () => {
  it("passes the good params and returns only the known keys", () => {
    const verdict = validateCloudRunPwtUpsertParams(goodUpsert());
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) {
      return;
    }
    expect(Object.keys(verdict.params).sort()).toEqual(Object.keys(goodUpsert()).sort());
    expect(verdict.params.nfsVolumes).toEqual([goodVolume()]);
  });

  it("passes a volume without readOnly and an env with DY_SPECS", () => {
    const volume = goodVolume();
    delete volume.readOnly;
    const env = [...goodEnv(), { name: "DY_SPECS", value: "tests/home.spec.ts,tests/cart/checkout.spec.ts" }];
    expect(validateCloudRunPwtUpsertParams({ ...goodUpsert(), env, nfsVolumes: [volume] }).ok).toBe(true);
  });

  const refusals: Array<[string, Record<string, unknown>]> = [
    // Keys
    ["an unknown key", { extra: 1 }],
    ["secretEnv", { secretEnv: [{ name: "X", secret: "s", version: "1" }] }],
    // project, region
    ["a bad project", { project: "Agency" }],
    ["a bad region", { region: "australia southeast2" }],
    // serviceName
    ["a session prefix", { serviceName: `term-${SLUG}` }],
    ["no prefix", { serviceName: SLUG }],
    ["a pwt name without a slug", { serviceName: "pwt-" }],
    ["a staging slug", { serviceName: "pwt-acme-staging" }],
    ["an sg- slug", { serviceName: "pwt-sg-acme" }],
    ["a name over 49 characters", { serviceName: `pwt-${"a".repeat(46)}` }],
    // image
    ["another purpose's image", { image: `${SESSION_IMAGE_REPO}/dy-run-terminal@sha256:${DIGEST}` }],
    ["another repo", { image: `evil.example/dy-run-playwright@sha256:${DIGEST}` }],
    ["a tag image", { image: `${SESSION_IMAGE_REPO}/dy-run-playwright:latest` }],
    ["a short digest", { image: `${SESSION_IMAGE_REPO}/dy-run-playwright@sha256:${"a".repeat(63)}` }],
    // runServiceAccount
    ["another project's run identity", { runServiceAccount: "dy-run@other-project-1.iam.gserviceaccount.com" }],
    ["another run identity", { runServiceAccount: `agency@${PROJECT}.iam.gserviceaccount.com` }],
    // network, slot, subnet
    ["a bad network", { network: "Net_1" }],
    ["a slot over 127", { slot: 128 }],
    ["a fractional slot", { slot: 7.5 }],
    ["a subnet of another slot", { subnet: "dy-cell-australia-southeast2-run-s008" }],
    // specLabel
    ["an uppercase specLabel", { specLabel: "Run-1" }],
    ["an empty specLabel", { specLabel: "" }],
    // env
    ["a disallowed env name", { env: [...goodEnv(), { name: "NODE_OPTIONS", value: "--inspect" }] }],
    ["a duplicate env name", { env: [...goodEnv(), { name: "DY_SLUG", value: SLUG }] }],
    ["a missing required env name", { env: goodEnv().filter((entry) => entry.name !== "BASE_URL") }],
    ["an env entry with an extra key", { env: [...goodEnv().slice(1), { name: "RUN_AS_UID", value: "100123", extra: "x" }] }],
    ["a root uid", { env: withEnv("RUN_AS_UID", "0").map((entry) => (entry.name === "RUN_AS_GID" ? { name: "RUN_AS_GID", value: "0" } : entry)) }],
    ["a system uid", { env: withEnv("RUN_AS_UID", "1000").map((entry) => (entry.name === "RUN_AS_GID" ? { name: "RUN_AS_GID", value: "1000" } : entry)) }],
    ["a gid not equal to the uid", { env: withEnv("RUN_AS_GID", "100124") }],
    ["DY_SLUG of another site", { env: withEnv("DY_SLUG", "other-shop") }],
    ["DY_RUN_ID not a UUID", { env: withEnv("DY_RUN_ID", "run-1") }],
    ["an http BASE_URL", { env: withEnv("BASE_URL", "http://acme.example.com") }],
    ["a BASE_URL with a path", { env: withEnv("BASE_URL", "https://acme.example.com/wp-admin") }],
    ["a BASE_URL with a port", { env: withEnv("BASE_URL", "https://acme.example.com:8443") }],
    ["a BASE_URL with a user part", { env: withEnv("BASE_URL", "https://user@acme.example.com") }],
    ["a timeout under 60", { env: withEnv("DY_RUN_TIMEOUT_SECONDS", "59") }],
    ["a timeout over 3600", { env: withEnv("DY_RUN_TIMEOUT_SECONDS", "3601") }],
    ["a timeout that is not a whole number", { env: withEnv("DY_RUN_TIMEOUT_SECONDS", "90.5") }],
    ["an LF in an env value", { env: withEnv("BASE_URL", "https://acme.example.com\nX: y") }],
    ["a NUL in an env value", { env: withEnv("DY_RUN_ID", "0f8fad5b-d9cb-469f-a165-70867728950e\u0000") }],
    ["DY_SPECS with an absolute path", { env: [...goodEnv(), { name: "DY_SPECS", value: "/etc/passwd" }] }],
    ["DY_SPECS with a .. segment", { env: [...goodEnv(), { name: "DY_SPECS", value: "tests/../../x.spec.ts" }] }],
    ["DY_SPECS with a backslash .. segment", { env: [...goodEnv(), { name: "DY_SPECS", value: "tests\\..\\x.spec.ts" }] }],
    ["DY_SPECS with an empty entry", { env: [...goodEnv(), { name: "DY_SPECS", value: "a.spec.ts,,b.spec.ts" }] }],
    // nfsVolumes
    ["no volume", { nfsVolumes: [] }],
    ["a second volume", { nfsVolumes: [goodVolume(), { ...goodVolume(), name: "platform" }] }],
    ["another volume name", { nfsVolumes: [{ ...goodVolume(), name: "data" }] }],
    ["a public IP server", { nfsVolumes: [{ ...goodVolume(), server: "8.8.8.8" }] }],
    ["a host-name server", { nfsVolumes: [{ ...goodVolume(), server: "nfs.example.com" }] }],
    ["a volume path of another slug", { nfsVolumes: [{ ...goodVolume(), path: "/srv/dy-storage/sites/other-shop" }] }],
    ["a mountPath of another slug", { nfsVolumes: [{ ...goodVolume(), mountPath: "/sites/other-shop" }] }],
    ["the storage root as path", { nfsVolumes: [{ ...goodVolume(), path: "/srv/dy-storage" }] }],
    ["a read-only volume", { nfsVolumes: [{ ...goodVolume(), readOnly: true }] }],
    // hub#898 lets term- mount the staging config dir; pwt still may not, alone or as a second volume.
    ["the staging config dir as path", { nfsVolumes: [{ ...goodVolume(), path: `/srv/dy-storage/platform/${SLUG}-staging`, readOnly: true }] }],
    [
      "the staging config dir as a second volume",
      { nfsVolumes: [goodVolume(), { ...goodVolume(), name: "platstaging", path: `/srv/dy-storage/platform/${SLUG}-staging`, mountPath: `/platform/${SLUG}-staging`, readOnly: true }] },
    ],
    ["a volume with an extra key", { nfsVolumes: [{ ...goodVolume(), extra: "x" }] }],
  ];

  it.each(refusals)("refuses %s", (_label, patch) => {
    const verdict = validateCloudRunPwtUpsertParams({ ...goodUpsert(), ...patch });
    expect(verdict.ok).toBe(false);
  });

  it("refuses a missing key and a non-object", () => {
    const params = goodUpsert();
    delete params.specLabel;
    expect(validateCloudRunPwtUpsertParams(params).ok).toBe(false);
    expect(validateCloudRunPwtUpsertParams([]).ok).toBe(false);
    expect(validateCloudRunPwtUpsertParams(null).ok).toBe(false);
  });
});

describe("validateCloudRunPwtGetParams / validateCloudRunPwtDeleteParams", () => {
  const ref = { project: PROJECT, region: REGION, serviceName: SERVICE_NAME };

  it("pass exactly project, region and serviceName", () => {
    expect(validateCloudRunPwtGetParams(ref)).toEqual({ ok: true, params: ref });
    expect(validateCloudRunPwtDeleteParams(ref)).toEqual({ ok: true, params: ref });
  });

  it("refuse an extra key and a session service name", () => {
    expect(validateCloudRunPwtGetParams({ ...ref, slot: 1 }).ok).toBe(false);
    expect(validateCloudRunPwtDeleteParams({ ...ref, serviceName: `term-${SLUG}` }).ok).toBe(false);
    expect(validateCloudRunPwtDeleteParams({ ...ref, serviceName: "pwt-acme-dev1" }).ok).toBe(false);
  });
});

describe("buildCloudRunPwtServiceBody", () => {
  it("builds the session body with the §12.5 differences", () => {
    const body = buildCloudRunPwtServiceBody(validatedUpsert());
    expect(body).toEqual({
      labels: { "managed-by": "doubleyoup", "dy-spec": SPEC_LABEL },
      ingress: "INGRESS_TRAFFIC_INTERNAL_ONLY",
      invokerIamDisabled: false,
      template: {
        serviceAccount: `dy-run@${PROJECT}.iam.gserviceaccount.com`,
        timeout: "3600s",
        executionEnvironment: "EXECUTION_ENVIRONMENT_GEN2",
        scaling: { minInstanceCount: 1, maxInstanceCount: 1 },
        vpcAccess: { networkInterfaces: [{ network: NETWORK, subnetwork: SUBNET }], egress: "PRIVATE_RANGES_ONLY" },
        containers: [
          {
            image: IMAGE,
            command: ["/opt/dy/service-entrypoint.sh"],
            ports: [{ name: "http1", containerPort: 8080 }],
            resources: { limits: { cpu: "2", memory: "2Gi" }, cpuIdle: false },
            env: goodEnv(),
            volumeMounts: [{ name: "sites", mountPath: `/sites/${SLUG}` }],
          },
        ],
        volumes: [{ name: "sites", nfs: { server: "10.10.0.5", path: `/srv/dy-storage/sites/${SLUG}`, readOnly: false } }],
      },
    });
  });
});

// ── The actuators ────────────────────────────────────────────────────────────────

interface RecordedCall {
  url: string;
  method: string;
  body: string | null;
}

type Answer = { status?: number; body: unknown };

function mockFetch(handler: (call: RecordedCall) => Answer): RecordedCall[] {
  const calls: RecordedCall[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const call: RecordedCall = { url: String(input), method: init?.method ?? "GET", body: typeof init?.body === "string" ? init.body : null };
    calls.push(call);
    const answer = handler(call);
    return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200, headers: { "content-type": "application/json" } });
  });
  return calls;
}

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

const SERVICE_URL = `https://run.googleapis.com/v2/projects/${PROJECT}/locations/${REGION}/services/${SERVICE_NAME}`;
const COLLECTION_URL = `https://run.googleapis.com/v2/projects/${PROJECT}/locations/${REGION}/services`;
const OPERATION_NAME = `projects/${PROJECT}/locations/${REGION}/operations/op-1`;

interface FakeCloud {
  /** The service Cloud Run holds now, or null when it is absent. */
  service: Record<string, unknown> | null;
  publicMembers: string[];
}

function managedService(specLabel: string): Record<string, unknown> {
  return {
    name: `projects/${PROJECT}/locations/${REGION}/services/${SERVICE_NAME}`,
    labels: { "managed-by": "doubleyoup", "dy-spec": specLabel },
    terminalCondition: { type: "Ready", state: "CONDITION_SUCCEEDED" },
  };
}

/** A fake GCP: the token, the site subnet, one Cloud Run service with its IAM policy, and operations that finish at once. */
async function setUp(cloud: FakeCloud): Promise<{ env: Env; calls: RecordedCall[] }> {
  const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
  const calls = mockFetch((call) => {
    if (call.url === "https://oauth2.googleapis.com/token") {
      return { body: { access_token: "gcp-token", expires_in: 3600 } };
    }
    if (call.url.endsWith(`/subnetworks/${SUBNET}`)) {
      return {
        body: {
          name: SUBNET,
          network: `https://www.googleapis.com/compute/v1/projects/${PROJECT}/global/networks/${NETWORK}`,
          ipCidrRange: SUBNET_RANGE,
          description: `doubleyoup site subnet: ${SLUG}`,
        },
      };
    }
    if (call.url === `${SERVICE_URL}:getIamPolicy`) {
      const bindings = cloud.publicMembers.length > 0 ? [{ role: "roles/run.invoker", members: cloud.publicMembers }] : [];
      return { body: { bindings } };
    }
    if (call.url === SERVICE_URL && call.method === "GET") {
      if (cloud.service === null) {
        return { status: 404, body: { error: { code: 404, message: "not found" } } };
      }
      return { body: cloud.service };
    }
    if (call.url === SERVICE_URL && call.method === "DELETE") {
      if (cloud.service === null) {
        return { status: 404, body: { error: { code: 404, message: "not found" } } };
      }
      cloud.service = null;
      return { body: { name: OPERATION_NAME } };
    }
    if (call.url.startsWith(`${COLLECTION_URL}?serviceId=`) && call.method === "POST") {
      const created = JSON.parse(call.body ?? "{}") as Record<string, unknown>;
      cloud.service = { ...created, terminalCondition: { type: "Ready", state: "CONDITION_SUCCEEDED" } };
      return { body: { name: OPERATION_NAME } };
    }
    if (call.url === `https://run.googleapis.com/v2/${OPERATION_NAME}:wait`) {
      return { body: { name: OPERATION_NAME, done: true } };
    }
    return { status: 500, body: { error: { message: `unexpected ${call.method} ${call.url}` } } };
  });
  return { env, calls };
}

function writes(calls: RecordedCall[]): string[] {
  return calls.filter((call) => call.method === "POST" || call.method === "DELETE" || call.method === "PATCH").map((call) => `${call.method} ${call.url.split("?")[0]}`);
}

describe("actuateCloudRunPwtUpsert", () => {
  it("creates an absent service with the pwt body and writes no IAM binding", async () => {
    const cloud: FakeCloud = { service: null, publicMembers: [] };
    const { env, calls } = await setUp(cloud);
    const result = await actuateCloudRunPwtUpsert(validatedUpsert(), env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-upsert", serviceName: SERVICE_NAME, created: true, specLabel: SPEC_LABEL });
    const create = calls.find((call) => call.method === "POST" && call.url.startsWith(`${COLLECTION_URL}?`));
    expect(create?.url).toBe(`${COLLECTION_URL}?serviceId=${SERVICE_NAME}`);
    expect(JSON.parse(create?.body ?? "{}")).toEqual(buildCloudRunPwtServiceBody(validatedUpsert()));
    expect(calls.some((call) => call.url.includes(":setIamPolicy"))).toBe(false);
  });

  it("answers created:false for a managed service with the same dy-spec, and writes nothing", async () => {
    const cloud: FakeCloud = { service: managedService(SPEC_LABEL), publicMembers: [] };
    const { env, calls } = await setUp(cloud);
    const result = await actuateCloudRunPwtUpsert(validatedUpsert(), env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-upsert", serviceName: SERVICE_NAME, created: false, specLabel: SPEC_LABEL });
    expect(writes(calls).filter((write) => !write.includes("oauth2"))).toEqual([]);
  });

  it("replaces a managed service with another dy-spec: delete, wait, then create", async () => {
    const cloud: FakeCloud = { service: managedService("run-0000"), publicMembers: [] };
    const { env, calls } = await setUp(cloud);
    const result = await actuateCloudRunPwtUpsert(validatedUpsert(), env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-upsert", serviceName: SERVICE_NAME, created: true, specLabel: SPEC_LABEL });
    expect(writes(calls).filter((write) => !write.includes("oauth2"))).toEqual([
      `DELETE ${SERVICE_URL}`,
      `POST https://run.googleapis.com/v2/${OPERATION_NAME}:wait`,
      `POST ${COLLECTION_URL}`,
      `POST https://run.googleapis.com/v2/${OPERATION_NAME}:wait`,
    ]);
  });

  it("refuses an unmanaged service and writes nothing", async () => {
    const cloud: FakeCloud = { service: { name: SERVICE_NAME, labels: { "dy-spec": "run-0000" } }, publicMembers: [] };
    const { env, calls } = await setUp(cloud);
    const result = await actuateCloudRunPwtUpsert(validatedUpsert(), env);
    expect(result.ok).toBe(false);
    if (result.ok) {
      return;
    }
    expect(result.detail).toContain("managed-by=doubleyoup");
    expect(writes(calls).filter((write) => !write.includes("oauth2"))).toEqual([]);
  });

  it("refuses a managed service with a public binding and writes nothing", async () => {
    const cloud: FakeCloud = { service: managedService("run-0000"), publicMembers: ["allUsers"] };
    const { env, calls } = await setUp(cloud);
    const result = await actuateCloudRunPwtUpsert(validatedUpsert(), env);
    expect(result.ok).toBe(false);
    if (result.ok) {
      return;
    }
    expect(result.detail).toContain("allUsers");
    expect(writes(calls).filter((write) => !write.includes("oauth2"))).toEqual([]);
  });

  it("refuses a subnet bound to another site, before any Cloud Run call", async () => {
    const cloud: FakeCloud = { service: null, publicMembers: [] };
    const { env, calls } = await setUp(cloud);
    const params = { ...validatedUpsert(), serviceName: "pwt-other-shop" };
    const result = await actuateCloudRunPwtUpsert(params, env);
    expect(result.ok).toBe(false);
    expect(calls.some((call) => call.url.startsWith("https://run.googleapis.com/"))).toBe(false);
  });

  it("never puts the access token in a failure detail", async () => {
    const env = { GCP_SERVICE_ACCOUNT_KEY: await makeServiceAccountKey(PROJECT) } as Env;
    mockFetch((call) => {
      if (call.url === "https://oauth2.googleapis.com/token") {
        return { body: { access_token: "secret-gcp-token", expires_in: 3600 } };
      }
      return { status: 403, body: { error: { message: "denied" } } };
    });
    const result = await actuateCloudRunPwtUpsert(validatedUpsert(), env);
    expect(result.ok).toBe(false);
    expect(JSON.stringify(result)).not.toContain("secret-gcp-token");
  });
});

describe("readCloudRunPwt", () => {
  it("reads a managed, ready service and its dy-spec", async () => {
    const { env, calls } = await setUp({ service: managedService(SPEC_LABEL), publicMembers: [] });
    const result = await readCloudRunPwt({ project: PROJECT, region: REGION, serviceName: SERVICE_NAME }, env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-get", serviceName: SERVICE_NAME, found: true, managed: true, ready: true, specLabel: SPEC_LABEL });
    expect(writes(calls).filter((write) => !write.includes("oauth2"))).toEqual([]);
  });

  it("answers found:false for an absent service", async () => {
    const { env } = await setUp({ service: null, publicMembers: [] });
    const result = await readCloudRunPwt({ project: PROJECT, region: REGION, serviceName: SERVICE_NAME }, env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-get", serviceName: SERVICE_NAME, found: false, managed: false, ready: false, specLabel: null });
  });
});

describe("actuateCloudRunPwtDelete", () => {
  it("answers already-absent for an absent service, and deletes nothing", async () => {
    const { env, calls } = await setUp({ service: null, publicMembers: [] });
    const result = await actuateCloudRunPwtDelete({ project: PROJECT, region: REGION, serviceName: SERVICE_NAME }, env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-delete", serviceName: SERVICE_NAME, status: "already-absent" });
    expect(calls.some((call) => call.method === "DELETE")).toBe(false);
  });

  it("deletes a managed service and waits for the operation", async () => {
    const cloud: FakeCloud = { service: managedService(SPEC_LABEL), publicMembers: [] };
    const { env } = await setUp(cloud);
    const result = await actuateCloudRunPwtDelete({ project: PROJECT, region: REGION, serviceName: SERVICE_NAME }, env);
    expect(result).toEqual({ ok: true, op: "cloudrun-pwt-delete", serviceName: SERVICE_NAME, status: "deleted" });
    expect(cloud.service).toBeNull();
  });

  it("refuses an unmanaged service", async () => {
    const { env, calls } = await setUp({ service: { name: SERVICE_NAME, labels: {} }, publicMembers: [] });
    const result = await actuateCloudRunPwtDelete({ project: PROJECT, region: REGION, serviceName: SERVICE_NAME }, env);
    expect(result.ok).toBe(false);
    expect(calls.some((call) => call.method === "DELETE")).toBe(false);
  });
});
