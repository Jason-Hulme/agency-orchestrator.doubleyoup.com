// hub#837: the actuators of the IP lock ops.
//
//   ip-lock-cell-ips-set    replace the cell list in the IP_LOCK KV (one value, so the swap is atomic)
//   ip-lock-state           report the mode, the list sizes and the cell list version (never an admin IP)
//   gcp-router-nat-ips-get  read the egress IPs of a cell's Cloud NAT (routers.getRouterStatus)
//
// Each one runs only after index.ts::handleActuate verified the signature, spent the nonce and
// validated the params. Each returns ok:false + detail for a failure and never throws.

import type { Env } from "./env.js";
import type { GcpRouterGetParams } from "./dispatch-params.js";
import type { IpLockCellIpsSetParams, IpLockStateParams } from "./dispatch-params-ip-lock.js";
import {
  adminIpList,
  CELL_IPS_KV_KEY,
  forgetCachedCellList,
  formatIpNetwork,
  ipLockMode,
  parseIpAddress,
  platformIpList,
  readCellIpRecord,
  type CellIpRecord,
  type IpLockMode,
} from "./ip-lock.js";
import { GCP_COMPUTE_API, gcpHeaders, googleErrorMessage, mintPinnedGcpAccessToken, type ComputeInsertResponse } from "./actuate.js";
import { errorMessage } from "./util.js";

const IP_LOCK_BINDING_MISSING =
  "the IP_LOCK KV binding is missing — redeploy the Worker from the current wrangler.toml so wrangler provisions it";

// ── ip-lock-cell-ips-set ───────────────────────────────────────────────────────────────────────

export type IpLockCellIpsSetResult =
  | { ok: true; op: "ip-lock-cell-ips-set"; version: number; count: number; updatedAt: string }
  | { ok: false; op: "ip-lock-cell-ips-set"; version: number; detail: string; storedVersion?: number };

/**
 * Replace the cell list. A version older than the stored one is refused, so a late job never puts back
 * an old list. The same version is written again (a retry of the same job is harmless).
 *
 * KV has no compare-and-swap, so two jobs that run at the same moment can both pass the check. The
 * platform sends one reconcile job per agency at a time, so that race does not occur in practice, and
 * the next reconcile corrects it.
 */
export async function actuateIpLockCellIpsSet(params: IpLockCellIpsSetParams, env: Env): Promise<IpLockCellIpsSetResult> {
  const { ips, version } = params;
  const namespace = env.IP_LOCK;
  if (namespace === undefined) {
    return { ok: false, op: "ip-lock-cell-ips-set", version, detail: IP_LOCK_BINDING_MISSING };
  }

  let stored: CellIpRecord | null;
  try {
    stored = await readCellIpRecord(env);
  } catch (error) {
    return { ok: false, op: "ip-lock-cell-ips-set", version, detail: `could not read the stored cell list: ${errorMessage(error)}` };
  }
  if (stored !== null && version < stored.version) {
    return {
      ok: false,
      op: "ip-lock-cell-ips-set",
      version,
      storedVersion: stored.version,
      detail: `version ${version} is older than the stored version ${stored.version}; the stored list stays`,
    };
  }

  const updatedAt = new Date().toISOString();
  const record: CellIpRecord = { ips, version, updatedAt };
  try {
    await namespace.put(CELL_IPS_KV_KEY, JSON.stringify(record));
  } catch (error) {
    return { ok: false, op: "ip-lock-cell-ips-set", version, detail: `could not write the cell list: ${errorMessage(error)}` };
  }
  forgetCachedCellList(namespace);
  return { ok: true, op: "ip-lock-cell-ips-set", version, count: ips.length, updatedAt };
}

// ── ip-lock-state ──────────────────────────────────────────────────────────────────────────────

export type IpLockStateResult =
  | {
      ok: true;
      op: "ip-lock-state";
      mode: IpLockMode;
      platformIpCount: number;
      adminIpCount: number;
      cellIpCount: number;
      cellVersion: number | null;
      cellUpdatedAt: string | null;
    }
  | { ok: false; op: "ip-lock-state"; detail: string };

/** Read-only. Reports counts only: the admin IPs are the agency's own and never leave the Worker. */
export async function actuateIpLockState(_params: IpLockStateParams, env: Env): Promise<IpLockStateResult> {
  if (env.IP_LOCK === undefined) {
    return { ok: false, op: "ip-lock-state", detail: IP_LOCK_BINDING_MISSING };
  }
  let stored: CellIpRecord | null;
  try {
    stored = await readCellIpRecord(env);
  } catch (error) {
    return { ok: false, op: "ip-lock-state", detail: `could not read the stored cell list: ${errorMessage(error)}` };
  }

  let cellIpCount = 0;
  let cellVersion: number | null = null;
  let cellUpdatedAt: string | null = null;
  if (stored !== null) {
    cellIpCount = stored.ips.length;
    cellVersion = stored.version;
    cellUpdatedAt = stored.updatedAt;
  }
  return {
    ok: true,
    op: "ip-lock-state",
    mode: ipLockMode(env),
    platformIpCount: platformIpList(env).length,
    adminIpCount: adminIpList(env).length,
    cellIpCount,
    cellVersion,
    cellUpdatedAt,
  };
}

// ── gcp-router-nat-ips-get ─────────────────────────────────────────────────────────────────────
// READ-ONLY: the egress IPs of every Cloud NAT on one cell router, so the platform can put them on the
// cell list. Same agency-token, read-only contract as gcp-router-get: a 404 is a clean found:false,
// only auth, an unreachable API or an unexpected non-2xx is ok:false.

export interface RouterNatIps {
  natName: string;
  /** The IPs Google picked (AUTO_ONLY NAT, which the cell build uses). */
  autoAllocatedNatIps: string[];
  /** The reserved IPs the NAT was given by hand (MANUAL_ONLY NAT). */
  userAllocatedNatIps: string[];
}

export type GcpRouterNatIpsGetResult =
  | { ok: true; op: "gcp-router-nat-ips-get"; routerName: string; found: boolean; nats: RouterNatIps[] }
  | { ok: false; op: "gcp-router-nat-ips-get"; routerName: string; detail: string };

/** What routers.getRouterStatus answers with (the fields this op reads). */
interface ComputeRouterStatusResponse {
  result?: {
    natStatus?: Array<{
      name?: unknown;
      autoAllocatedNatIps?: unknown;
      userAllocatedNatIps?: unknown;
    }>;
  };
  error?: ComputeInsertResponse["error"];
}

/** Keep only the entries that are real IP addresses, in canonical text. Anything else is dropped. */
function natIpList(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const addresses: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string") {
      continue;
    }
    const address = parseIpAddress(entry);
    if (address === null) {
      continue;
    }
    addresses.push(formatIpNetwork(address));
  }
  return addresses;
}

export async function readComputeRouterNatIps(params: GcpRouterGetParams, env: Env): Promise<GcpRouterNatIpsGetResult> {
  const { project, region, routerName } = params;
  const failure = (detail: string): GcpRouterNatIpsGetResult => ({ ok: false, op: "gcp-router-nat-ips-get", routerName, detail });

  const token = await mintPinnedGcpAccessToken(env, project);
  if (!token.ok) {
    return failure(token.detail);
  }
  // Path segments are grammar-checked upstream AND URL-encoded here.
  const url =
    `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}` +
    `/regions/${encodeURIComponent(region)}/routers/${encodeURIComponent(routerName)}/getRouterStatus`;

  let response: Response;
  try {
    response = await fetch(url, { headers: gcpHeaders(token.accessToken) });
  } catch (error) {
    return failure(`could not reach Google Compute Engine to read the status of router "${routerName}": ${errorMessage(error)}`);
  }
  const body = (await response.json().catch(() => null)) as ComputeRouterStatusResponse | null;

  if (response.status === 404) {
    return { ok: true, op: "gcp-router-nat-ips-get", routerName, found: false, nats: [] };
  }
  if (response.status === 401 || response.status === 403) {
    return failure(
      `Google Cloud denied reading the status of router "${routerName}" (HTTP ${response.status})${googleErrorMessage(body)} — the ` +
        `service account needs compute.routers.get (e.g. roles/compute.viewer) on project "${project}".`,
    );
  }
  if (!response.ok) {
    return failure(`reading the status of router "${routerName}" failed with HTTP ${response.status}${googleErrorMessage(body)}.`);
  }

  const nats: RouterNatIps[] = [];
  const natStatusList = body?.result?.natStatus;
  if (Array.isArray(natStatusList)) {
    for (const natStatus of natStatusList) {
      let natName = "";
      if (typeof natStatus?.name === "string") {
        natName = natStatus.name;
      }
      nats.push({
        natName,
        autoAllocatedNatIps: natIpList(natStatus?.autoAllocatedNatIps),
        userAllocatedNatIps: natIpList(natStatus?.userAllocatedNatIps),
      });
    }
  }
  return { ok: true, op: "gcp-router-nat-ips-get", routerName, found: true, nats };
}

/** Every result the IP lock ops return (the op registry's actuate union). */
export type IpLockOpResult = IpLockCellIpsSetResult | IpLockStateResult | GcpRouterNatIpsGetResult;
