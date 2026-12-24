// hub#1253 (planning/gateway-rebuild-cutover.md §4, V12a) — gcp-gateway-address-move, Worker side.
//
// The op runs against a STATEFUL FAKE of the Compute API with a REAL service-account key (so the RS256 mint
// runs). The fake keeps the address and both VMs, so a second run sees what the first one wrote. What these
// tests pin:
//   - the validator: the exact keys, grammars, from != to, an unknown param refused;
//   - the move: detach, attach, stop, in that order; a SECOND run answers already-done and writes nothing;
//   - the reserved-address guard: no reservation, an INTERNAL address, another IP and a foreign holder are all
//     refused with NO write;
//   - resume: an address detached by an earlier run (no holder) is attached by the next run;
//   - compareOnly: writes nothing; `to` absent is would-move with toState absent; a missing permission is a
//     refusal that names it;
//   - a failed write names the steps already done.
// Every fixture value is an example.

import { describe, it, expect, vi, afterEach } from "vitest";
import type { Env } from "../src/env.js";
import { validateGcpGatewayAddressMoveParams } from "../src/dispatch-params.js";
import { actuateGcpGatewayAddressMove, addressHolderOf } from "../src/actuate-gateway-address-move.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";

const PROJECT = "example-agency-project";
const ZONE = "australia-southeast2-a";
const REGION = "australia-southeast2";
const ADDRESS = "203.0.113.10";
const OTHER_ADDRESS = "203.0.113.99";
const ADDRESS_NAME = "example-cell-gw-ip";
const FROM = "example-cell-gateway-1";
const TO = "example-cell-gateway-2";
const GCP_ACCESS_TOKEN = "ya29.example-token";
const COMPUTE = "https://compute.googleapis.com/compute/v1";
const PROJECT_PATH = `${COMPUTE}/projects/${PROJECT}`;
const ZONE_PATH = `${PROJECT_PATH}/zones/${ZONE}`;
const ADDRESS_URL = `${PROJECT_PATH}/regions/${REGION}/addresses/${ADDRESS_NAME}`;
const TOKEN_URL = "https://oauth2.googleapis.com/token";

const VALID_PARAMS = { project: PROJECT, zone: ZONE, address: ADDRESS, addressName: ADDRESS_NAME, from: FROM, to: TO };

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
async function sharedEnv(): Promise<Env> {
  if (serviceAccountKey === null) {
    serviceAccountKey = await makeServiceAccountKey(PROJECT);
  }
  return { GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey } as Env;
}

interface FakeInstance {
  status: "RUNNING" | "TERMINATED" | "STOPPING";
  /** The natIP of the first access config, or null when the VM has no external address. */
  externalIp: string | null;
}

interface FakeState {
  /** Instances by name; a name that is missing answers 404. */
  instances: Record<string, FakeInstance>;
  /** The reserved address; null answers 404 (an ephemeral address has no resource). */
  reservation: { address: string; addressType: string } | null;
  /** Overrides the users[] the reservation reports (a foreign holder). */
  usersOverride: string[] | null;
  /** Permissions the key lacks on testIamPermissions. */
  deniedPermissions: string[];
  /** A write path suffix that answers 403, e.g. "/addAccessConfig". */
  denyWriteSuffix: string | null;
  /** Makes testIamPermissions itself fail with HTTP 500. */
  permissionTestFails: boolean;
}

interface RecordedCall {
  url: string;
  method: string;
  body: string | null;
}

function freshState(): FakeState {
  return {
    instances: {
      [FROM]: { status: "RUNNING", externalIp: ADDRESS },
      [TO]: { status: "RUNNING", externalIp: null },
    },
    reservation: { address: ADDRESS, addressType: "EXTERNAL" },
    usersOverride: null,
    deniedPermissions: [],
    denyWriteSuffix: null,
    permissionTestFails: false,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function instanceBody(name: string, instance: FakeInstance) {
  const accessConfigs = instance.externalIp === null ? [] : [{ name: "External NAT", type: "ONE_TO_ONE_NAT", natIP: instance.externalIp }];
  return { name, status: instance.status, networkInterfaces: [{ name: "nic0", networkIP: "10.20.0.2", accessConfigs }] };
}

/** A stateful fake of the Compute calls this op makes. Every write changes the state the next read shows. */
function fakeCompute(state: FakeState) {
  const calls: RecordedCall[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? init.body : null;
    if (url === TOKEN_URL) {
      return jsonResponse({ access_token: GCP_ACCESS_TOKEN, expires_in: 3600, token_type: "Bearer" });
    }
    calls.push({ url, method, body });
    const [path, query] = url.split("?");
    const queryParams = new URLSearchParams(query ?? "");

    if (method === "GET" && path === ADDRESS_URL) {
      if (state.reservation === null) {
        return jsonResponse({ error: { code: 404, message: "not found" } }, 404);
      }
      let users: string[] = [];
      for (const [name, instance] of Object.entries(state.instances)) {
        if (instance.externalIp === state.reservation.address) {
          users.push(`https://www.googleapis.com/compute/v1/projects/${PROJECT}/zones/${ZONE}/instances/${name}`);
        }
      }
      if (state.usersOverride !== null) {
        users = state.usersOverride;
      }
      return jsonResponse({ address: state.reservation.address, addressType: state.reservation.addressType, networkTier: "PREMIUM", users });
    }

    const instancePath = `${ZONE_PATH}/instances/`;
    if (path.startsWith(instancePath)) {
      const rest = path.slice(instancePath.length);
      const [name, action] = rest.split("/");
      const instance = state.instances[name as string];
      if (method === "GET" && action === undefined) {
        if (instance === undefined) {
          return jsonResponse({ error: { code: 404, message: "not found" } }, 404);
        }
        return jsonResponse(instanceBody(name as string, instance));
      }
      if (instance === undefined) {
        return jsonResponse({ error: { code: 404, message: "not found" } }, 404);
      }
      if (action === "testIamPermissions") {
        if (state.permissionTestFails) {
          return jsonResponse({ error: { code: 500, message: "boom" } }, 500);
        }
        const asked = (JSON.parse(body ?? "{}") as { permissions: string[] }).permissions;
        const granted = asked.filter((permission) => !state.deniedPermissions.includes(permission));
        return jsonResponse(granted.length === 0 ? {} : { permissions: granted });
      }
      if (state.denyWriteSuffix !== null && `/${action}` === state.denyWriteSuffix) {
        return jsonResponse({ error: { code: 403, message: "denied" } }, 403);
      }
      if (action === "deleteAccessConfig") {
        expect(queryParams.get("accessConfig")).toBe("External NAT");
        expect(queryParams.get("networkInterface")).toBe("nic0");
        instance.externalIp = null;
        return jsonResponse({ name: "op-detach", status: "RUNNING" });
      }
      if (action === "addAccessConfig") {
        const config = JSON.parse(body ?? "{}") as { natIP: string; type: string; networkTier?: string };
        expect(config.type).toBe("ONE_TO_ONE_NAT");
        expect(config.networkTier).toBe("PREMIUM");
        instance.externalIp = config.natIP;
        return jsonResponse({ name: "op-attach", status: "RUNNING" });
      }
      if (action === "stop") {
        instance.status = "TERMINATED";
        return jsonResponse({ name: "op-stop", status: "RUNNING" });
      }
    }
    if (method === "POST" && path.startsWith(`${ZONE_PATH}/operations/`) && path.endsWith("/wait")) {
      return jsonResponse({ status: "DONE" });
    }
    return jsonResponse({ error: { code: 500, message: `unexpected ${method} ${url}` } }, 500);
  });
  const writes = () => calls.filter((call) => call.method === "POST" && !call.url.includes("/operations/") && !call.url.includes("testIamPermissions"));
  return { calls, writes };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("validateGcpGatewayAddressMoveParams", () => {
  it("is allowlisted and registered with its own validator", () => {
    expect(DISPATCH_OPS).toContain("gcp-gateway-address-move");
    expect(DISPATCH_OP_REGISTRY["gcp-gateway-address-move"].validateParams).toBe(validateGcpGatewayAddressMoveParams);
    expect(typeof DISPATCH_OP_REGISTRY["gcp-gateway-address-move"].actuate).toBe("function");
  });

  it("accepts the exact keys and returns a fresh object of only those", () => {
    const input = { ...VALID_PARAMS };
    const verdict = validateGcpGatewayAddressMoveParams(input);
    expect(verdict).toEqual({ ok: true, params: VALID_PARAMS });
    if (verdict.ok) {
      expect(verdict.params).not.toBe(input);
    }
  });

  it("carries compareOnly only when the caller sent it", () => {
    expect(validateGcpGatewayAddressMoveParams({ ...VALID_PARAMS, compareOnly: true })).toEqual({
      ok: true,
      params: { ...VALID_PARAMS, compareOnly: true },
    });
    expect(validateGcpGatewayAddressMoveParams({ ...VALID_PARAMS, compareOnly: false })).toEqual({
      ok: true,
      params: { ...VALID_PARAMS, compareOnly: false },
    });
    const without = validateGcpGatewayAddressMoveParams(VALID_PARAMS);
    expect(without.ok && "compareOnly" in without.params).toBe(false);
  });

  it("refuses wrong params, field by field", () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ project: undefined }, /^project must be/],
      [{ zone: "australia-southeast2" }, /^zone must be/],
      [{ address: "203.0.113.256" }, /^address must be one IPv4/],
      [{ address: "203.0.113.0/24" }, /^address must be one IPv4/],
      [{ address: "2001:db8::1" }, /^address must be one IPv4/],
      [{ address: undefined }, /^address must be one IPv4/],
      [{ addressName: "Bad_Name" }, /^addressName must be/],
      [{ addressName: "a/b" }, /^addressName must be/],
      [{ from: "Bad_Name" }, /^from must be/],
      [{ from: undefined }, /^from must be/],
      [{ to: "a/b" }, /^to must be/],
      [{ to: undefined }, /^to must be/],
      [{ to: FROM }, /^from and to must name two different instances/],
      [{ compareOnly: "yes" }, /^compareOnly must be a boolean/],
      [{ compareOnly: 1 }, /^compareOnly must be a boolean/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = validateGcpGatewayAddressMoveParams({ ...VALID_PARAMS, ...overrides });
      expect(verdict.ok, JSON.stringify(overrides)).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toMatch(expected);
      }
    }
    expect(validateGcpGatewayAddressMoveParams(null).ok).toBe(false);
    expect(validateGcpGatewayAddressMoveParams([]).ok).toBe(false);
    expect(validateGcpGatewayAddressMoveParams("x").ok).toBe(false);
  });

  it("refuses an unknown param instead of dropping it, and never echoes its name", () => {
    const verdict = validateGcpGatewayAddressMoveParams({ ...VALID_PARAMS, serviceAccount: "x" });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) {
      expect(verdict.reason).toMatch(/^unknown param: this op takes only/);
      expect(verdict.reason).not.toContain("serviceAccount");
    }
  });
});

describe("addressHolderOf", () => {
  const userUrl = (name: string) => `https://www.googleapis.com/compute/v1/projects/${PROJECT}/zones/${ZONE}/instances/${name}`;

  it("names the holder only when users[] is exactly one of the two instances of this project and zone", () => {
    expect(addressHolderOf([userUrl(FROM)], PROJECT, ZONE, FROM, TO)).toBe("from");
    expect(addressHolderOf([userUrl(TO)], PROJECT, ZONE, FROM, TO)).toBe("to");
    expect(addressHolderOf([], PROJECT, ZONE, FROM, TO)).toBe("none");
    expect(addressHolderOf(null, PROJECT, ZONE, FROM, TO)).toBe("other");
    expect(addressHolderOf([userUrl("other-vm")], PROJECT, ZONE, FROM, TO)).toBe("other");
    expect(addressHolderOf([userUrl(FROM), userUrl(TO)], PROJECT, ZONE, FROM, TO)).toBe("other");
    // The same name in another project or zone is not the instance.
    expect(addressHolderOf([userUrl(FROM).replace(PROJECT, "another-project")], PROJECT, ZONE, FROM, TO)).toBe("other");
    expect(addressHolderOf([userUrl(FROM).replace(ZONE, "australia-southeast2-b")], PROJECT, ZONE, FROM, TO)).toBe("other");
    // A name that only ends like the instance's name is not the instance.
    expect(addressHolderOf([userUrl(`x-${FROM}`)], PROJECT, ZONE, FROM, TO)).toBe("other");
  });
});

describe("gcp-gateway-address-move: the move", () => {
  it("detaches, attaches and stops in that order, and a second run reports already-done with no write", async () => {
    const state = freshState();
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);

    const first = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(first).toEqual({
      ok: true,
      op: "gcp-gateway-address-move",
      outcome: "moved",
      from: FROM,
      to: TO,
      addressName: ADDRESS_NAME,
      steps: ["detached", "attached", "stopped"],
    });
    expect(writes().map((call) => call.url.slice(ZONE_PATH.length).split("?")[0])).toEqual([
      `/instances/${FROM}/deleteAccessConfig`,
      `/instances/${TO}/addAccessConfig`,
      `/instances/${FROM}/stop`,
    ]);
    expect(state.instances[FROM]).toEqual({ status: "TERMINATED", externalIp: null });
    expect(state.instances[TO]).toEqual({ status: "RUNNING", externalIp: ADDRESS });

    vi.restoreAllMocks();
    const secondFake = fakeCompute(state);
    const second = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(second).toEqual({
      ok: true,
      op: "gcp-gateway-address-move",
      outcome: "already-done",
      from: FROM,
      to: TO,
      addressName: ADDRESS_NAME,
      steps: [],
    });
    expect(secondFake.writes()).toEqual([]);
  });

  it("resumes: an address detached by an earlier run, with no holder, is attached and the old VM stopped", async () => {
    const state = freshState();
    (state.instances[FROM] as FakeInstance).externalIp = null;
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);

    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(result).toMatchObject({ ok: true, outcome: "moved", steps: ["attached", "stopped"] });
    expect(writes()).toHaveLength(2);
    expect(state.instances[TO]?.externalIp).toBe(ADDRESS);
    expect(state.instances[FROM]?.status).toBe("TERMINATED");
  });

  it("resumes: an address already on the new VM with the old VM still running only stops the old VM", async () => {
    const state = freshState();
    (state.instances[FROM] as FakeInstance).externalIp = null;
    (state.instances[TO] as FakeInstance).externalIp = ADDRESS;
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);

    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(result).toMatchObject({ ok: true, outcome: "moved", steps: ["stopped"] });
    expect(writes().map((call) => call.url.endsWith(`/instances/${FROM}/stop`))).toEqual([true]);
  });

  it("an old VM that is already stopped is not stopped again", async () => {
    const state = freshState();
    (state.instances[FROM] as FakeInstance).status = "TERMINATED";
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);

    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(result).toMatchObject({ ok: true, outcome: "moved", steps: ["detached", "attached"] });
    expect(writes().some((call) => call.url.endsWith("/stop"))).toBe(false);
  });

  it("derives the address region from the zone and reads the reservation there", async () => {
    const state = freshState();
    const env = await sharedEnv();
    const { calls } = fakeCompute(state);
    await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(calls.some((call) => call.url === ADDRESS_URL && call.method === "GET")).toBe(true);
  });
});

describe("gcp-gateway-address-move: the reserved-address guard refuses with no write", () => {
  async function expectRefusedWithNoWrite(state: FakeState, expectedDetail: RegExp, params = VALID_PARAMS) {
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove(params, env);
    expect(result).toMatchObject({ ok: false, outcome: "refused" });
    if (!result.ok) {
      expect(result.detail).toMatch(expectedDetail);
      expect(result.detail).toMatch(/Nothing was written/);
    }
    expect(writes()).toEqual([]);
    return result;
  }

  it("no reservation under that name (an ephemeral address)", async () => {
    const state = freshState();
    state.reservation = null;
    await expectRefusedWithNoWrite(state, /is not a reserved address/);
  });

  it("an INTERNAL reservation", async () => {
    const state = freshState();
    state.reservation = { address: ADDRESS, addressType: "INTERNAL" };
    await expectRefusedWithNoWrite(state, /is not an EXTERNAL address/);
  });

  it("a reservation that holds another IP than the signed one", async () => {
    const state = freshState();
    state.reservation = { address: OTHER_ADDRESS, addressType: "EXTERNAL" };
    await expectRefusedWithNoWrite(state, /is not the signed address/);
  });

  it("a reservation held by a VM that is neither from nor to", async () => {
    const state = freshState();
    state.usersOverride = [`https://www.googleapis.com/compute/v1/projects/${PROJECT}/zones/${ZONE}/instances/another-vm`];
    await expectRefusedWithNoWrite(state, /in use by something other than/);
  });

  it("a reservation held by both VMs at once", async () => {
    const state = freshState();
    state.usersOverride = [FROM, TO].map((name) => `https://www.googleapis.com/compute/v1/projects/${PROJECT}/zones/${ZONE}/instances/${name}`);
    await expectRefusedWithNoWrite(state, /in use by something other than/);
  });

  it("a new VM that is missing", async () => {
    const state = freshState();
    delete state.instances[TO];
    await expectRefusedWithNoWrite(state, /instance "example-cell-gateway-2" was not found/);
  });

  it("an old VM that is missing while it should hold the address", async () => {
    const state = freshState();
    delete state.instances[FROM];
    await expectRefusedWithNoWrite(state, /instance "example-cell-gateway-1" was not found/);
  });

  it("a new VM that already has another external address", async () => {
    const state = freshState();
    (state.instances[TO] as FakeInstance).externalIp = OTHER_ADDRESS;
    await expectRefusedWithNoWrite(state, /already has an external address/);
  });

  it("an old VM that is in a transitional state", async () => {
    const state = freshState();
    (state.instances[FROM] as FakeInstance).status = "STOPPING";
    await expectRefusedWithNoWrite(state, /is STOPPING/);
  });

  it("a reservation that names the old VM as user when the VM has no access config with that address", async () => {
    const state = freshState();
    (state.instances[FROM] as FakeInstance).externalIp = OTHER_ADDRESS;
    state.usersOverride = [`https://www.googleapis.com/compute/v1/projects/${PROJECT}/zones/${ZONE}/instances/${FROM}`];
    await expectRefusedWithNoWrite(state, /has no access config with that address/);
  });
});

describe("gcp-gateway-address-move: compareOnly", () => {
  it("answers would-move with the steps a real run would make, and writes nothing", async () => {
    const state = freshState();
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toEqual({
      ok: true,
      op: "gcp-gateway-address-move",
      outcome: "would-move",
      compareOnly: true,
      from: FROM,
      to: TO,
      addressName: ADDRESS_NAME,
      toState: "present",
      wouldDo: ["detached", "attached", "stopped"],
    });
    expect(writes()).toEqual([]);
    expect(state.instances[FROM]).toEqual({ status: "RUNNING", externalIp: ADDRESS });
  });

  it("with `to` absent (the inventory call, before the replacement exists) is would-move, not a refusal", async () => {
    const state = freshState();
    delete state.instances[TO];
    const env = await sharedEnv();
    const { writes, calls } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toMatchObject({ ok: true, outcome: "would-move", toState: "absent", wouldDo: ["detached", "attached", "stopped"] });
    expect(writes()).toEqual([]);
    // It tests the old VM's permissions, and cannot test the new VM's, which does not exist.
    const permissionCalls = calls.filter((call) => call.url.endsWith("/testIamPermissions"));
    expect(permissionCalls.map((call) => call.url.slice(ZONE_PATH.length))).toEqual([`/instances/${FROM}/testIamPermissions`]);
  });

  it("tests the permissions of both VMs once the replacement exists", async () => {
    const state = freshState();
    const env = await sharedEnv();
    const { calls } = fakeCompute(state);
    await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    const permissionCalls = calls.filter((call) => call.url.endsWith("/testIamPermissions"));
    expect(permissionCalls.map((call) => call.url.slice(ZONE_PATH.length))).toEqual([
      `/instances/${FROM}/testIamPermissions`,
      `/instances/${TO}/testIamPermissions`,
    ]);
    expect(JSON.parse(permissionCalls[0]?.body ?? "{}")).toEqual({
      permissions: ["compute.instances.deleteAccessConfig", "compute.instances.stop"],
    });
    expect(JSON.parse(permissionCalls[1]?.body ?? "{}")).toEqual({ permissions: ["compute.instances.addAccessConfig"] });
  });

  it("refuses and names the missing permission, with nothing written", async () => {
    const state = freshState();
    state.deniedPermissions = ["compute.instances.addAccessConfig"];
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toMatchObject({
      ok: false,
      outcome: "refused",
      missingPermissions: [`${TO}: compute.instances.addAccessConfig`],
    });
    if (!result.ok) {
      expect(result.detail).toContain("compute.instances.addAccessConfig");
    }
    expect(writes()).toEqual([]);
  });

  it("refuses on a missing permission of the old VM, naming it", async () => {
    const state = freshState();
    state.deniedPermissions = ["compute.instances.stop"];
    const env = await sharedEnv();
    fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toMatchObject({ ok: false, outcome: "refused", missingPermissions: [`${FROM}: compute.instances.stop`] });
  });

  it("answers already-done, with no write, once the move is complete", async () => {
    const state = freshState();
    (state.instances[FROM] as FakeInstance).externalIp = null;
    (state.instances[FROM] as FakeInstance).status = "TERMINATED";
    (state.instances[TO] as FakeInstance).externalIp = ADDRESS;
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toMatchObject({ ok: true, outcome: "already-done", compareOnly: true, toState: "present", wouldDo: [] });
    expect(writes()).toEqual([]);
  });

  it("still applies the reserved-address guard", async () => {
    const state = freshState();
    state.reservation = { address: ADDRESS, addressType: "INTERNAL" };
    const env = await sharedEnv();
    const { writes } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toMatchObject({ ok: false, outcome: "refused" });
    expect(writes()).toEqual([]);
  });

  it("fails closed when the permission test itself fails", async () => {
    const state = freshState();
    state.permissionTestFails = true;
    const env = await sharedEnv();
    fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, compareOnly: true }, env);
    expect(result).toMatchObject({ ok: false, outcome: "failed" });
  });
});

describe("gcp-gateway-address-move: failures", () => {
  it("a denied attach names the step already written and says the address is still reserved", async () => {
    const state = freshState();
    state.denyWriteSuffix = "/addAccessConfig";
    const env = await sharedEnv();
    fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(result).toMatchObject({ ok: false, outcome: "failed", steps: ["detached"] });
    if (!result.ok) {
      expect(result.detail).toMatch(/compute\.instances\.addAccessConfig/);
      expect(result.detail).toMatch(/still reserved; re-run to attach it/);
    }
    // The address is detached but reserved: the next run, with the grant fixed, resumes at the attach.
    state.denyWriteSuffix = null;
    vi.restoreAllMocks();
    fakeCompute(state);
    const resumed = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(resumed).toMatchObject({ ok: true, outcome: "moved", steps: ["attached", "stopped"] });
  });

  it("a denied detach writes nothing and says to re-run", async () => {
    const state = freshState();
    state.denyWriteSuffix = "/deleteAccessConfig";
    const env = await sharedEnv();
    fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(result).toMatchObject({ ok: false, outcome: "failed", steps: [] });
    expect(state.instances[FROM]?.externalIp).toBe(ADDRESS);
  });

  it("a denied stop reports that the address move itself is in place", async () => {
    const state = freshState();
    state.denyWriteSuffix = "/stop";
    const env = await sharedEnv();
    fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(result).toMatchObject({ ok: false, outcome: "failed", steps: ["detached", "attached"] });
    if (!result.ok) {
      expect(result.detail).toMatch(/address move itself is in place/);
    }
  });

  it("is pinned to the SA key's own project: another project makes no Compute call", async () => {
    const state = freshState();
    const env = await sharedEnv();
    const { calls } = fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove({ ...VALID_PARAMS, project: "some-other-project" }, env);
    expect(result).toMatchObject({ ok: false, outcome: "failed" });
    expect(calls).toEqual([]);
  });

  it("never echoes the access token", async () => {
    const state = freshState();
    state.denyWriteSuffix = "/stop";
    const env = await sharedEnv();
    fakeCompute(state);
    const result = await actuateGcpGatewayAddressMove(VALID_PARAMS, env);
    expect(JSON.stringify(result)).not.toContain(GCP_ACCESS_TOKEN);
  });
});
