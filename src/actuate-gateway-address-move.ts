// hub#1253 (planning/gateway-rebuild-cutover.md §4) — `gcp-gateway-address-move`: move ONE reserved static
// external address from a cell's old gateway VM (`from`) to its replacement (`to`), then stop `from`.
//
// WHY AN OP OF ITS OWN. No other op detaches or attaches an access config on a running VM, and none only stops
// a VM. The op is bound to one address and two instances of the key's own project and zone, so a signed job can
// move no other address and touch no other VM.
//
// THE RESERVED-ADDRESS GUARD. Detaching an EPHEMERAL external address releases it, and the cell's public SFTP
// address would be lost for good. So the op first reads the address by `addressName` (regional addresses.get)
// and requires: addressType EXTERNAL, `address` equal to the signed IP, and users[] naming `from` (a move is
// due), `to` (already moved) or nothing (an earlier run detached it and stopped before the attach: resume). Any
// other holder, or no reservation at all, is refused with nothing written.
//
// ORDER OF WRITES: detach from `from`, attach to `to`, stop `from`. The address stays reserved the whole time,
// so a run that stops half-way loses nothing: the next run reads the live state and continues from the first
// step that is not yet in place.
//
// CONVERGES. The address already on `to` with `from` stopped (or gone) answers `already-done` and writes nothing.
//
// compareOnly: the same reads, plus instances.testIamPermissions for each write the run would make, and the
// answer says what a real run would do. It writes NOTHING. `to` may not exist yet when the platform's
// inventory runs: a 404 for `to` is reported as `to: "absent"` and is not a refusal in compareOnly (a real run
// refuses it). A permission on `to` cannot be tested before `to` exists.
//
// NO VALUE LEAVES THIS FILE but names, the signed address and Google's own status words. Nothing here logs.

import type { Env } from "./env.js";
import type { GcpGatewayAddressMoveParams } from "./dispatch-params.js";
import {
  GCP_COMPUTE_API,
  gcpHeaders,
  googleErrorMessage,
  mintPinnedGcpAccessToken,
  operationErrorMessages,
  runInstanceLifecycleOperation,
  waitForComputeOperation,
  type ComputeInsertResponse,
} from "./actuate.js";
import { regionOfZone } from "./actuate-hub58.js";
import { errorMessage } from "./util.js";

const OP = "gcp-gateway-address-move";

/** Which write steps a real run made, in order. */
export type GatewayAddressMoveStep = "detached" | "attached" | "stopped";

export type GcpGatewayAddressMoveResult =
  | {
      ok: true;
      op: "gcp-gateway-address-move";
      /** `moved`: a run wrote at least one step. `already-done`: nothing to write. */
      outcome: "moved" | "already-done";
      from: string;
      to: string;
      addressName: string;
      steps: GatewayAddressMoveStep[];
    }
  | {
      /** compareOnly: what a real run would do now. Nothing was written. */
      ok: true;
      op: "gcp-gateway-address-move";
      outcome: "would-move" | "already-done";
      compareOnly: true;
      from: string;
      to: string;
      addressName: string;
      /** `absent` only when `to` does not exist yet (the inventory call, before the replacement is built). */
      toState: "present" | "absent";
      /** The write steps a real run would make now. */
      wouldDo: GatewayAddressMoveStep[];
    }
  | {
      /** A deliberate refusal, before any write. */
      ok: false;
      op: "gcp-gateway-address-move";
      outcome: "refused";
      from: string;
      to: string;
      addressName: string;
      detail: string;
      /** compareOnly only: `<instance>: <permission>` for each permission the key lacks. */
      missingPermissions?: string[];
    }
  | {
      ok: false;
      op: "gcp-gateway-address-move";
      outcome: "failed";
      from: string;
      to: string;
      addressName: string;
      detail: string;
      /** Steps that were written before the failure. A re-run resumes from the live state. */
      steps: GatewayAddressMoveStep[];
      /** True when Google accepted the last write but the wait could not confirm it. */
      unconfirmed?: true;
    };

// ── What Google answers ───────────────────────────────────────────────────────────────────────

interface ComputeReservedAddressResponse {
  address?: unknown;
  addressType?: unknown;
  networkTier?: unknown;
  users?: unknown;
  error?: ComputeInsertResponse["error"];
}

interface ComputeAccessConfig {
  name?: unknown;
  natIP?: unknown;
}

interface ComputeNetworkInterface {
  name?: unknown;
  accessConfigs?: unknown;
}

interface ComputeGatewayInstanceResponse {
  status?: string;
  networkInterfaces?: unknown;
  error?: ComputeInsertResponse["error"];
}

/** What this op needs from one instances.get answer. */
interface GatewayInstanceFacts {
  status: string | null;
  /** The first interface's name, "nic0" when Google gave none. */
  interfaceName: string;
  /** Every external access config of the first interface: its name and natIP. */
  externalConfigs: Array<{ name: string; natIp: string | null }>;
}

type InstanceReadOutcome =
  | { kind: "found"; facts: GatewayInstanceFacts }
  | { kind: "absent" }
  | { kind: "failed"; detail: string };

type AddressReadOutcome =
  | { kind: "found"; address: string | null; addressType: string | null; networkTier: string | null; users: string[] | null }
  | { kind: "absent" }
  | { kind: "failed"; detail: string };

const DEFAULT_INTERFACE_NAME = "nic0";
const DEFAULT_ACCESS_CONFIG_NAME = "External NAT";
/** One wait call (up to about two minutes) is ample for an access-config change or a stop; the op feeds a sync endpoint. */
const GATEWAY_ADDRESS_MOVE_WAIT_ATTEMPTS = 1;
const GATEWAY_ADDRESS_MOVE_STOP_WAIT_ATTEMPTS = 2;

const PERMISSION_DELETE_ACCESS_CONFIG = "compute.instances.deleteAccessConfig";
const PERMISSION_ADD_ACCESS_CONFIG = "compute.instances.addAccessConfig";
const PERMISSION_STOP = "compute.instances.stop";

// ── Pure helpers (exported for the unit tests) ────────────────────────────────────────────────

/**
 * The facts of one instances.get body. PURE. The access configs are those of the FIRST interface (a cell node
 * has exactly one).
 */
export function gatewayInstanceFactsOf(body: ComputeGatewayInstanceResponse | null): GatewayInstanceFacts {
  let status: string | null = null;
  if (typeof body?.status === "string" && body.status.length > 0) {
    status = body.status;
  }
  let interfaceName = DEFAULT_INTERFACE_NAME;
  const externalConfigs: Array<{ name: string; natIp: string | null }> = [];

  const interfaces = Array.isArray(body?.networkInterfaces) ? (body?.networkInterfaces as ComputeNetworkInterface[]) : [];
  const firstInterface = interfaces[0];
  if (firstInterface === undefined || firstInterface === null || typeof firstInterface !== "object") {
    return { status, interfaceName, externalConfigs };
  }
  if (typeof firstInterface.name === "string" && firstInterface.name.length > 0) {
    interfaceName = firstInterface.name;
  }
  const accessConfigs = Array.isArray(firstInterface.accessConfigs) ? (firstInterface.accessConfigs as ComputeAccessConfig[]) : [];
  for (const accessConfig of accessConfigs) {
    if (accessConfig === null || typeof accessConfig !== "object") {
      continue;
    }
    let name = DEFAULT_ACCESS_CONFIG_NAME;
    if (typeof accessConfig.name === "string" && accessConfig.name.length > 0) {
      name = accessConfig.name;
    }
    let natIp: string | null = null;
    if (typeof accessConfig.natIP === "string" && accessConfig.natIP.length > 0) {
      natIp = accessConfig.natIP;
    }
    externalConfigs.push({ name, natIp });
  }
  return { status, interfaceName, externalConfigs };
}

/** True when `userUrl` is the URL of instance `name` in `project` / `zone`. PURE. */
export function isInstanceUrlOf(userUrl: string, project: string, zone: string, name: string): boolean {
  if (!userUrl.startsWith("https://")) {
    return false;
  }
  const expectedPath = `/projects/${project}/zones/${zone}/instances/${name}`;
  return userUrl.endsWith(expectedPath);
}

/** Who holds the reserved address now, by the address's own users[]. */
export type AddressHolder = "from" | "to" | "none" | "other";

/**
 * Read the holder of a reserved address from its `users[]` (instance URLs). An empty or absent list is `none`
 * (reserved, not attached). A list that is not exactly one instance URL of `from` or `to` is `other`, which the
 * op refuses: the address is in use by something this op must not touch. PURE.
 */
export function addressHolderOf(users: string[] | null, project: string, zone: string, from: string, to: string): AddressHolder {
  if (users === null) {
    return "other";
  }
  if (users.length === 0) {
    return "none";
  }
  if (users.length !== 1) {
    return "other";
  }
  const onlyUser = users[0] as string;
  if (isInstanceUrlOf(onlyUser, project, zone, from)) {
    return "from";
  }
  if (isInstanceUrlOf(onlyUser, project, zone, to)) {
    return "to";
  }
  return "other";
}

/** A string list when `value` is absent (empty list) or an array of strings; null for any other shape. PURE. */
function stringListOf(value: unknown): string[] | null {
  if (value === undefined) {
    return [];
  }
  if (!Array.isArray(value)) {
    return null;
  }
  const strings: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string") {
      return null;
    }
    strings.push(entry);
  }
  return strings;
}

// ── Reads ─────────────────────────────────────────────────────────────────────────────────────

async function readReservedAddress(input: {
  url: string;
  accessToken: string;
  addressName: string;
  project: string;
}): Promise<AddressReadOutcome> {
  const { url, accessToken, addressName, project } = input;
  let response: Response;
  try {
    response = await fetch(url, { headers: gcpHeaders(accessToken) });
  } catch (err) {
    return { kind: "failed", detail: `could not reach Google Compute Engine to read address "${addressName}": ${errorMessage(err)}` };
  }
  const body = (await response.json().catch(() => null)) as ComputeReservedAddressResponse | null;

  if (response.status === 404) {
    return { kind: "absent" };
  }
  if (response.status === 401 || response.status === 403) {
    return {
      kind: "failed",
      detail:
        `Google Cloud denied reading address "${addressName}" (HTTP ${response.status})${googleErrorMessage(body)} — the service ` +
        `account needs compute.addresses.get (e.g. roles/compute.networkViewer) on project "${project}".`,
    };
  }
  if (!response.ok || body === null) {
    return { kind: "failed", detail: `reading address "${addressName}" failed with HTTP ${response.status}${googleErrorMessage(body)}.` };
  }
  let address: string | null = null;
  if (typeof body.address === "string" && body.address.length > 0) {
    address = body.address;
  }
  let addressType: string | null = null;
  if (typeof body.addressType === "string" && body.addressType.length > 0) {
    addressType = body.addressType;
  }
  let networkTier: string | null = null;
  if (typeof body.networkTier === "string" && body.networkTier.length > 0) {
    networkTier = body.networkTier;
  }
  return { kind: "found", address, addressType, networkTier, users: stringListOf(body.users) };
}

async function readGatewayInstance(input: {
  url: string;
  accessToken: string;
  instanceName: string;
  project: string;
}): Promise<InstanceReadOutcome> {
  const { url, accessToken, instanceName, project } = input;
  let response: Response;
  try {
    response = await fetch(url, { headers: gcpHeaders(accessToken) });
  } catch (err) {
    return { kind: "failed", detail: `could not reach Google Compute Engine to read instance "${instanceName}": ${errorMessage(err)}` };
  }
  const body = (await response.json().catch(() => null)) as ComputeGatewayInstanceResponse | null;

  if (response.status === 404) {
    return { kind: "absent" };
  }
  if (response.status === 401 || response.status === 403) {
    return {
      kind: "failed",
      detail:
        `Google Cloud denied reading instance "${instanceName}" (HTTP ${response.status})${googleErrorMessage(body)} — the service ` +
        `account needs compute.instances.get (e.g. roles/compute.viewer) on project "${project}".`,
    };
  }
  if (!response.ok || body === null) {
    return { kind: "failed", detail: `reading instance "${instanceName}" failed with HTTP ${response.status}${googleErrorMessage(body)}.` };
  }
  return { kind: "found", facts: gatewayInstanceFactsOf(body) };
}

/**
 * Ask Google which of `permissions` the key holds on one instance. Returns the MISSING ones, or null when the
 * check itself failed (the caller then fails closed: an unknown is never "granted").
 */
async function missingInstancePermissions(input: {
  instanceUrl: string;
  accessToken: string;
  permissions: string[];
}): Promise<string[] | null> {
  const { instanceUrl, accessToken, permissions } = input;
  let response: Response;
  try {
    response = await fetch(`${instanceUrl}/testIamPermissions`, {
      method: "POST",
      headers: gcpHeaders(accessToken),
      body: JSON.stringify({ permissions }),
    });
  } catch {
    return null;
  }
  if (!response.ok) {
    return null;
  }
  const body = (await response.json().catch(() => null)) as { permissions?: unknown } | null;
  if (body === null) {
    return null;
  }
  // Google leaves `permissions` out when the caller holds none of the asked permissions.
  let granted: unknown[] = [];
  if (Array.isArray(body.permissions)) {
    granted = body.permissions;
  }
  return permissions.filter((permission) => !granted.includes(permission));
}

// ── One access-config write ───────────────────────────────────────────────────────────────────

/**
 * POST one access-config change (deleteAccessConfig / addAccessConfig) on an instance and WAIT for its zonal
 * operation. `unconfirmed` is true only when Google ACCEPTED the change but the wait could not confirm DONE.
 */
async function postAccessConfigChange(input: {
  url: string;
  body: unknown;
  zonePath: string;
  accessToken: string;
  what: string;
  verb: string;
  project: string;
  permissionHint: string;
}): Promise<{ ok: true } | { ok: false; detail: string; unconfirmed: boolean }> {
  const { url, body, zonePath, accessToken, what, verb, project, permissionHint } = input;

  let response: Response;
  try {
    const init: RequestInit = { method: "POST", headers: gcpHeaders(accessToken) };
    if (body !== undefined) {
      init.body = JSON.stringify(body);
    }
    response = await fetch(url, init);
  } catch (err) {
    return { ok: false, detail: `could not reach Google Compute Engine to ${verb} (${what}): ${errorMessage(err)}`, unconfirmed: false };
  }
  const reply = (await response.json().catch(() => null)) as ComputeInsertResponse | null;

  if (response.status === 401 || response.status === 403) {
    return {
      ok: false,
      detail:
        `Google Cloud denied the ${verb} (${what}) (HTTP ${response.status})${googleErrorMessage(reply)} — the service account ` +
        `needs ${permissionHint} on project "${project}".`,
      unconfirmed: false,
    };
  }
  if (!response.ok) {
    return { ok: false, detail: `the ${verb} (${what}) failed with HTTP ${response.status}${googleErrorMessage(reply)}.`, unconfirmed: false };
  }
  const operationName = reply?.name;
  if (!operationName) {
    return {
      ok: false,
      detail: `Compute Engine returned HTTP ${response.status} but no operation — cannot confirm the ${verb} (${what}) was accepted.`,
      unconfirmed: true,
    };
  }
  const operationErrors = reply?.error?.errors ?? [];
  if (operationErrors.length > 0) {
    return { ok: false, detail: `the ${verb} (${what}) operation ${operationName} failed: ${operationErrorMessages(operationErrors)}.`, unconfirmed: false };
  }

  const waited = await waitForComputeOperation({
    waitUrl: `${zonePath}/operations/${encodeURIComponent(operationName)}/wait`,
    accessToken,
    what,
    maxAttempts: GATEWAY_ADDRESS_MOVE_WAIT_ATTEMPTS,
    verb,
  });
  if (waited.ok) {
    return { ok: true };
  }
  return { ok: false, detail: waited.detail, unconfirmed: !waited.completed };
}

// ── The op ────────────────────────────────────────────────────────────────────────────────────

export async function actuateGcpGatewayAddressMove(
  params: GcpGatewayAddressMoveParams,
  env: Env,
): Promise<GcpGatewayAddressMoveResult> {
  const { project, zone, address, addressName, from, to } = params;
  const compareOnly = params.compareOnly === true;
  const identity = { op: OP, from, to, addressName } as const;
  const refused = (detail: string, missingPermissions?: string[]): GcpGatewayAddressMoveResult => {
    const refusal: GcpGatewayAddressMoveResult = { ok: false, ...identity, outcome: "refused", detail };
    if (missingPermissions !== undefined) {
      refusal.missingPermissions = missingPermissions;
    }
    return refusal;
  };
  const failed = (detail: string, steps: GatewayAddressMoveStep[] = [], unconfirmed = false): GcpGatewayAddressMoveResult => {
    const failure: GcpGatewayAddressMoveResult = { ok: false, ...identity, outcome: "failed", detail, steps };
    if (unconfirmed) {
      failure.unconfirmed = true;
    }
    return failure;
  };

  const token = await mintPinnedGcpAccessToken(env, project);
  if (!token.ok) {
    return failed(token.detail);
  }
  const accessToken = token.accessToken;
  // Path segments are grammar-checked upstream AND URL-encoded here.
  const projectPath = `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}`;
  const zonePath = `${projectPath}/zones/${encodeURIComponent(zone)}`;
  const region = regionOfZone(zone);
  const addressUrl = `${projectPath}/regions/${encodeURIComponent(region)}/addresses/${encodeURIComponent(addressName)}`;
  const fromUrl = `${zonePath}/instances/${encodeURIComponent(from)}`;
  const toUrl = `${zonePath}/instances/${encodeURIComponent(to)}`;

  // Step 1 — the reserved-address guard. Nothing is written before every check here passes.
  const addressRead = await readReservedAddress({ url: addressUrl, accessToken, addressName, project });
  if (addressRead.kind === "failed") {
    return failed(addressRead.detail);
  }
  if (addressRead.kind === "absent") {
    return refused(
      `address "${addressName}" is not a reserved address in region ${region} of project "${project}" — refusing to move it, ` +
        "because detaching an ephemeral address releases it. Nothing was written.",
    );
  }
  if (addressRead.addressType !== "EXTERNAL") {
    return refused(`address "${addressName}" is not an EXTERNAL address (Google reports ${addressRead.addressType ?? "no type"}). Nothing was written.`);
  }
  if (addressRead.address !== address) {
    return refused(`address "${addressName}" is not the signed address (the reservation holds another IP). Nothing was written.`);
  }
  const holder = addressHolderOf(addressRead.users, project, zone, from, to);
  if (holder === "other") {
    return refused(
      `address "${addressName}" is in use by something other than "${from}" or "${to}", so this op will not touch it. Nothing was written.`,
    );
  }

  // Step 2 — the two instances, as they are now.
  const fromRead = await readGatewayInstance({ url: fromUrl, accessToken, instanceName: from, project });
  if (fromRead.kind === "failed") {
    return failed(fromRead.detail);
  }
  const toRead = await readGatewayInstance({ url: toUrl, accessToken, instanceName: to, project });
  if (toRead.kind === "failed") {
    return failed(toRead.detail);
  }
  if (toRead.kind === "absent" && !compareOnly) {
    return refused(`instance "${to}" was not found in project "${project}" — nothing to attach the address to. Nothing was written.`);
  }
  if (toRead.kind === "absent" && holder === "to") {
    return refused(`address "${addressName}" names "${to}" as its user, but "${to}" was not found. Nothing was written.`);
  }
  if (fromRead.kind === "absent" && holder !== "to") {
    return refused(`instance "${from}" was not found in project "${project}" — it does not hold the address. Nothing was written.`);
  }
  const toState: "present" | "absent" = toRead.kind === "found" ? "present" : "absent";

  // Step 3 — decide the writes from the live state.
  const wouldDo: GatewayAddressMoveStep[] = [];
  let fromAccessConfigName: string | null = null;
  let fromInterfaceName = DEFAULT_INTERFACE_NAME;

  if (fromRead.kind === "found") {
    const fromStatus = fromRead.facts.status;
    if (fromStatus !== "RUNNING" && fromStatus !== "TERMINATED") {
      return refused(
        `instance "${from}" is ${fromStatus ?? "in an unknown state"} — this op needs it RUNNING or TERMINATED; re-run once it settles. Nothing was written.`,
      );
    }
    const heldConfig = fromRead.facts.externalConfigs.find((config) => config.natIp === address);
    if (holder === "from" && heldConfig === undefined) {
      return refused(`address "${addressName}" names "${from}" as its user, but "${from}" has no access config with that address. Nothing was written.`);
    }
    if (heldConfig !== undefined) {
      fromAccessConfigName = heldConfig.name;
      fromInterfaceName = fromRead.facts.interfaceName;
      wouldDo.push("detached");
    }
  }

  let toInterfaceName = DEFAULT_INTERFACE_NAME;
  if (toRead.kind === "found") {
    toInterfaceName = toRead.facts.interfaceName;
    if (holder !== "to" && toRead.facts.externalConfigs.length > 0) {
      return refused(`instance "${to}" already has an external address, so the gateway address cannot be attached. Nothing was written.`);
    }
  }
  if (holder !== "to") {
    wouldDo.push("attached");
  }
  if (fromRead.kind === "found" && fromRead.facts.status === "RUNNING") {
    wouldDo.push("stopped");
  }

  if (wouldDo.length === 0) {
    if (compareOnly) {
      return { ok: true, op: OP, outcome: "already-done", compareOnly: true, from, to, addressName, toState, wouldDo };
    }
    return { ok: true, op: OP, outcome: "already-done", from, to, addressName, steps: [] };
  }

  // Step 4a — compareOnly: test the permissions of the writes a real run would make, then answer.
  if (compareOnly) {
    const missingPermissions: string[] = [];
    if (fromRead.kind === "found") {
      const fromPermissions: string[] = [];
      if (wouldDo.includes("detached")) {
        fromPermissions.push(PERMISSION_DELETE_ACCESS_CONFIG);
      }
      if (wouldDo.includes("stopped")) {
        fromPermissions.push(PERMISSION_STOP);
      }
      if (fromPermissions.length > 0) {
        const missing = await missingInstancePermissions({ instanceUrl: fromUrl, accessToken, permissions: fromPermissions });
        if (missing === null) {
          return failed(`could not test the permissions of instance "${from}" (instances.testIamPermissions failed). Nothing was written.`);
        }
        for (const permission of missing) {
          missingPermissions.push(`${from}: ${permission}`);
        }
      }
    }
    if (toRead.kind === "found" && wouldDo.includes("attached")) {
      const missing = await missingInstancePermissions({ instanceUrl: toUrl, accessToken, permissions: [PERMISSION_ADD_ACCESS_CONFIG] });
      if (missing === null) {
        return failed(`could not test the permissions of instance "${to}" (instances.testIamPermissions failed). Nothing was written.`);
      }
      for (const permission of missing) {
        missingPermissions.push(`${to}: ${permission}`);
      }
    }
    if (missingPermissions.length > 0) {
      return refused(
        `the service account lacks ${missingPermissions.join(", ")} on project "${project}". Nothing was written.`,
        missingPermissions,
      );
    }
    return { ok: true, op: OP, outcome: "would-move", compareOnly: true, from, to, addressName, toState, wouldDo };
  }

  // Step 4b — the writes, in order. A failure names the steps already written; a re-run resumes from live state.
  const steps: GatewayAddressMoveStep[] = [];

  if (wouldDo.includes("detached") && fromAccessConfigName !== null) {
    const detach = await postAccessConfigChange({
      url:
        `${fromUrl}/deleteAccessConfig?accessConfig=${encodeURIComponent(fromAccessConfigName)}` +
        `&networkInterface=${encodeURIComponent(fromInterfaceName)}`,
      body: undefined,
      zonePath,
      accessToken,
      what: `instance "${from}"`,
      verb: "detach the external address",
      project,
      permissionHint: `${PERMISSION_DELETE_ACCESS_CONFIG} (e.g. roles/compute.instanceAdmin.v1)`,
    });
    if (!detach.ok) {
      return failed(`${detach.detail} Nothing was moved; re-run to resume.`, steps, detach.unconfirmed);
    }
    steps.push("detached");
  }

  if (wouldDo.includes("attached")) {
    const accessConfigBody: Record<string, string> = { name: DEFAULT_ACCESS_CONFIG_NAME, type: "ONE_TO_ONE_NAT", natIP: address };
    // The access config must be on the reservation's own network tier, or Google refuses the attach.
    if (addressRead.networkTier === "PREMIUM" || addressRead.networkTier === "STANDARD") {
      accessConfigBody.networkTier = addressRead.networkTier;
    }
    const attach = await postAccessConfigChange({
      url: `${toUrl}/addAccessConfig?networkInterface=${encodeURIComponent(toInterfaceName)}`,
      body: accessConfigBody,
      zonePath,
      accessToken,
      what: `instance "${to}"`,
      verb: "attach the external address",
      project,
      permissionHint: `${PERMISSION_ADD_ACCESS_CONFIG} (e.g. roles/compute.instanceAdmin.v1)`,
    });
    if (!attach.ok) {
      const stateNote = steps.includes("detached")
        ? ` The address is detached from "${from}" and still reserved; re-run to attach it.`
        : " Re-run to resume.";
      return failed(`${attach.detail}${stateNote}`, steps, attach.unconfirmed);
    }
    steps.push("attached");
  }

  if (wouldDo.includes("stopped")) {
    const stop = await runInstanceLifecycleOperation({
      url: `${fromUrl}/stop`,
      waitUrlBase: `${zonePath}/operations`,
      accessToken,
      what: `instance "${from}"`,
      verb: "stop",
      maxWaitAttempts: GATEWAY_ADDRESS_MOVE_STOP_WAIT_ATTEMPTS,
      project,
      permissionHint: `${PERMISSION_STOP} (e.g. roles/compute.instanceAdmin.v1)`,
    });
    if (!stop.ok) {
      return failed(`${stop.detail} The address move itself is in place; re-run to stop "${from}".`, steps, stop.unconfirmed);
    }
    steps.push("stopped");
  }

  return { ok: true, op: OP, outcome: "moved", from, to, addressName, steps };
}
