// hub#837: the actuators of the IP lock ops.
//
//   ip-lock-cell-ips-set    replace the cell list in the IP_LOCK KV (one value, so the swap is atomic)
//   ip-lock-state           report the mode, the list sizes and the cell list version (never an admin IP)
//   gcp-router-nat-ips-get  read the egress IPs of a cell's Cloud NAT (routers.getRouterStatus)
//   ip-lock-egress-list-set make the account IP list doubleyoup_cell_egress hold the cell IPs (agency-orchestrator#220)
//   waf-cell-ip-audit       read a zone's custom rules and report the agency rules that name a retired cell IP
//
// Each one runs only after index.ts::handleActuate verified the signature, spent the nonce and
// validated the params. Each returns ok:false + detail for a failure and never throws.

import type { Env } from "./env.js";
import type { GcpRouterGetParams } from "./dispatch-params.js";
import type {
  IpLockCellIpsSetParams,
  IpLockEgressListSetParams,
  IpLockStateParams,
  WafCellIpAuditParams,
} from "./dispatch-params-ip-lock.js";
import {
  adminIpList,
  CELL_IPS_KV_KEY,
  forgetCachedCellList,
  formatIpNetwork,
  ipLockMode,
  networkContains,
  parseIpAddress,
  parseIpNetwork,
  platformIpList,
  readCellIpRecord,
  type CellIpRecord,
  type IpLockMode,
} from "./ip-lock.js";
import {
  CF_API,
  DNS_GUARDED_REQUEST_TIMEOUT_MS,
  EDGE_LIST_ITEMS_PAGE_SIZE,
  EDGE_LISTS_DENIED_DETAIL,
  GCP_COMPUTE_API,
  callEdgeListApi,
  cloudflareErrorMessage,
  edgeListOperationId,
  gcpHeaders,
  googleErrorMessage,
  mintPinnedGcpAccessToken,
  resolveZoneId,
  type CloudflareEnvelope,
  type CloudflareIpList,
  type CloudflareIpListItem,
  type ComputeInsertResponse,
} from "./actuate.js";
import { CELL_EGRESS_LIST_DESCRIPTION, CELL_EGRESS_LIST_NAME, WAF_PHASE } from "./edge-waf-rule.js";
import { auditWafRulesForCellIps, type AuditedWafRule, type WafCellIpAuditFinding } from "./edge-waf-sync.js";
import { resolveMediaAccountId } from "./media-account.js";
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
export type IpLockOpResult =
  | IpLockCellIpsSetResult
  | IpLockStateResult
  | GcpRouterNatIpsGetResult
  | IpLockEgressListSetResult
  | WafCellIpAuditResult;

// ── ip-lock-egress-list-set (agency-orchestrator#220) ──────────────────────────────────────────
// The account IP list `doubleyoup_cell_egress` holds the agency's cell egress IPs, so the platform's
// WAF rules (waf-edge-sync with cellEgressList) never challenge or block a cell's own calls to its
// sites. The op makes the list hold exactly `ips`: it creates the list when it is missing, removes the
// extra items in one call and adds the missing ones in one call. A run with the list already right
// writes nothing. The version is kept in the IP_LOCK KV, like the cell list's, so a late job never
// puts back an older list.

/** The KV key of the version record of the last list the op wrote (the cell list uses CELL_IPS_KV_KEY). */
export const CELL_EGRESS_LIST_KV_KEY = "cell-egress-list";

/** The stored record: the entries, the version of the job that wrote them and when. */
interface CellEgressListRecord {
  ips: string[];
  version: number;
  updatedAt: string;
}

export type IpLockEgressListSetResult =
  | {
      ok: true;
      op: "ip-lock-egress-list-set";
      version: number;
      listId: string;
      /** True when this run created the list. */
      created: boolean;
      added: number;
      removed: number;
      count: number;
      /** Cloudflare's operation ids of the item writes (the bulk item calls run asynchronously). */
      operationIds: string[];
      updatedAt: string;
    }
  | {
      ok: false;
      op: "ip-lock-egress-list-set";
      version: number;
      detail: string;
      storedVersion?: number;
      /** Cloudflare answered 401 or 403: the token lacks Account Filter Lists Edit. */
      denied?: true;
    };

async function readCellEgressListVersion(namespace: KVNamespace): Promise<number | null> {
  const value = (await namespace.get(CELL_EGRESS_LIST_KV_KEY, "json")) as unknown;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const version = (value as Record<string, unknown>).version;
  if (typeof version !== "number") {
    console.warn("ip-lock: the stored cell egress list record has no version; it is read as none");
    return null;
  }
  return version;
}

/** The canonical text of a list item's IP, so "2001:DB8::1" and "2001:db8::1" are one entry. */
function canonicalListItemIp(ip: string): string {
  const network = parseIpNetwork(ip);
  if (network === null) {
    return ip;
  }
  return formatIpNetwork(network);
}

// Cloudflare stores an IPv6 list item no narrower than /64: a single IPv6 address comes back as its /64.
const CLOUDFLARE_LIST_IPV6_PREFIX_MAX = 64;

/**
 * The wanted IPv6 entry that a stored /64 item stands for, or null. Without this, a wanted IPv6 address
 * would never match its stored /64, and every run would remove and add it again.
 */
function wantedIpv6InsideStoredRange(itemIp: string, wantedIps: readonly string[], held: ReadonlySet<string>): string | null {
  const itemNetwork = parseIpNetwork(itemIp);
  if (itemNetwork === null || itemNetwork.family !== 6 || itemNetwork.prefixLength !== CLOUDFLARE_LIST_IPV6_PREFIX_MAX) {
    return null;
  }
  for (const wantedIp of wantedIps) {
    if (held.has(wantedIp)) {
      continue;
    }
    const wantedNetwork = parseIpNetwork(wantedIp);
    if (wantedNetwork === null || wantedNetwork.prefixLength <= CLOUDFLARE_LIST_IPV6_PREFIX_MAX) {
      continue;
    }
    if (networkContains(itemNetwork, wantedNetwork)) {
      return wantedIp;
    }
  }
  return null;
}

export async function actuateIpLockEgressListSet(params: IpLockEgressListSetParams, env: Env): Promise<IpLockEgressListSetResult> {
  const { ips, version } = params;
  const failure = (detail: string, extra: { storedVersion?: number; denied?: true } = {}): IpLockEgressListSetResult => ({
    ok: false,
    op: "ip-lock-egress-list-set",
    version,
    detail,
    ...extra,
  });

  const namespace = env.IP_LOCK;
  if (namespace === undefined) {
    return failure(IP_LOCK_BINDING_MISSING);
  }
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure("CF_DNS_API_TOKEN is not configured on this Worker.");
  }

  let storedVersion: number | null;
  try {
    storedVersion = await readCellEgressListVersion(namespace);
  } catch (error) {
    return failure(`could not read the stored cell egress list version: ${errorMessage(error)}`);
  }
  if (storedVersion !== null && version < storedVersion) {
    return failure(`version ${version} is older than the stored version ${storedVersion}; the list stays as it is`, {
      storedVersion,
    });
  }

  // The list lives in the account of the zones, not in a zone: MEDIA_ACCOUNT_ID, or the token's only account.
  const account = await resolveMediaAccountId(token, env, EDGE_LISTS_DENIED_DETAIL);
  if (!account.ok) {
    if (account.reason === "denied") {
      return failure(account.error, { denied: true });
    }
    return failure(account.error);
  }
  const listsPath = `${CF_API}/accounts/${encodeURIComponent(account.id)}/rules/lists`;
  const callFailure = (step: string, callError: { error: string; denied?: true; unanswered?: true }): IpLockEgressListSetResult => {
    if (callError.denied === true) {
      return failure(callError.error, { denied: true });
    }
    if (callError.unanswered === true) {
      return failure(`could not ${step}, and the outcome is unknown (Cloudflare may still apply it): ${callError.error}`);
    }
    return failure(`could not ${step}: ${callError.error}`);
  };
  const newSignal = (): AbortSignal => AbortSignal.timeout(DNS_GUARDED_REQUEST_TIMEOUT_MS);

  const listsReply = await callEdgeListApi(token, "GET", listsPath, undefined, newSignal());
  if ("error" in listsReply) {
    return callFailure("read the account's IP lists", listsReply);
  }
  if (!Array.isArray(listsReply.result)) {
    return failure("Cloudflare returned the account's IP lists in an unexpected shape.");
  }
  const existingList = (listsReply.result as CloudflareIpList[]).find((candidate) => candidate.name === CELL_EGRESS_LIST_NAME);

  let listId: string | null = null;
  const addIps: string[] = [];
  const removeItemIds: string[] = [];
  if (existingList === undefined) {
    addIps.push(...ips);
  } else {
    // Ours only when the description carries the platform marker: a hand list of the same name is the
    // agency's own, and the op never writes to it.
    const description = existingList.description ?? "";
    if (!description.startsWith(CELL_EGRESS_LIST_DESCRIPTION) || existingList.kind !== "ip") {
      return failure(
        `refusing to change anything: the account already holds a list named "${CELL_EGRESS_LIST_NAME}" that the platform ` +
          "did not create (its description has no doubleyoup cell egress marker, or it is not an IP list). The op never " +
          "writes to a hand list: rename or delete that list in the Cloudflare dashboard, then re-run.",
      );
    }
    if (typeof existingList.id !== "string" || existingList.id.length === 0) {
      return failure(`Cloudflare returned the list "${CELL_EGRESS_LIST_NAME}" without an id.`);
    }
    listId = existingList.id;

    const items: CloudflareIpListItem[] = [];
    let cursor: string | null = null;
    for (;;) {
      const query = new URLSearchParams({ per_page: String(EDGE_LIST_ITEMS_PAGE_SIZE) });
      if (cursor !== null) {
        query.set("cursor", cursor);
      }
      const itemsUrl = `${listsPath}/${encodeURIComponent(listId)}/items?${query.toString()}`;
      const page = await callEdgeListApi(token, "GET", itemsUrl, undefined, newSignal());
      if ("error" in page) {
        return callFailure(`read the items of list "${CELL_EGRESS_LIST_NAME}"`, page);
      }
      if (!Array.isArray(page.result)) {
        return failure(`Cloudflare returned the items of list "${CELL_EGRESS_LIST_NAME}" in an unexpected shape.`);
      }
      items.push(...(page.result as CloudflareIpListItem[]));
      if (page.nextCursor === null) {
        break;
      }
      cursor = page.nextCursor;
    }

    const wanted = new Set(ips);
    const held = new Set<string>();
    for (const item of items) {
      if (typeof item.id !== "string" || item.id.length === 0 || typeof item.ip !== "string") {
        return failure(`Cloudflare returned an item of list "${CELL_EGRESS_LIST_NAME}" without an id or IP.`);
      }
      const itemIp = canonicalListItemIp(item.ip);
      // A duplicate of an entry already held is extra too, so the list ends with each entry once.
      if (wanted.has(itemIp) && !held.has(itemIp)) {
        held.add(itemIp);
        continue;
      }
      const storedAsWiderIpv6 = wantedIpv6InsideStoredRange(itemIp, ips, held);
      if (storedAsWiderIpv6 !== null) {
        held.add(storedAsWiderIpv6);
        continue;
      }
      removeItemIds.push(item.id);
    }
    for (const ip of ips) {
      if (!held.has(ip)) {
        addIps.push(ip);
      }
    }
  }

  let created = false;
  if (listId === null) {
    const createReply = await callEdgeListApi(
      token,
      "POST",
      listsPath,
      { name: CELL_EGRESS_LIST_NAME, kind: "ip", description: CELL_EGRESS_LIST_DESCRIPTION },
      newSignal(),
    );
    if ("error" in createReply) {
      return callFailure(`create the IP list "${CELL_EGRESS_LIST_NAME}"`, createReply);
    }
    const newListId = (createReply.result as CloudflareIpList | null)?.id;
    if (typeof newListId !== "string" || newListId.length === 0) {
      return failure(`Cloudflare created the IP list "${CELL_EGRESS_LIST_NAME}" but did not return its id.`);
    }
    listId = newListId;
    created = true;
  }

  // Removals first, then additions: one bulk call each, and none when there is nothing to change.
  const itemsPath = `${listsPath}/${encodeURIComponent(listId)}/items`;
  const operationIds: string[] = [];
  if (removeItemIds.length > 0) {
    const removeBody = { items: removeItemIds.map((itemId) => ({ id: itemId })) };
    const removeReply = await callEdgeListApi(token, "DELETE", itemsPath, removeBody, newSignal());
    if ("error" in removeReply) {
      return callFailure(`remove items from the IP list "${CELL_EGRESS_LIST_NAME}"`, removeReply);
    }
    operationIds.push(edgeListOperationId(removeReply.result));
  }
  if (addIps.length > 0) {
    const addBody = addIps.map((ip) => ({ ip }));
    const addReply = await callEdgeListApi(token, "POST", itemsPath, addBody, newSignal());
    if ("error" in addReply) {
      return callFailure(`add items to the IP list "${CELL_EGRESS_LIST_NAME}"`, addReply);
    }
    operationIds.push(edgeListOperationId(addReply.result));
  }

  // The version is stored only after the list holds the job's entries, so a failed run is retried in full.
  const updatedAt = new Date().toISOString();
  const record: CellEgressListRecord = { ips, version, updatedAt };
  try {
    await namespace.put(CELL_EGRESS_LIST_KV_KEY, JSON.stringify(record));
  } catch (error) {
    return failure(`the list was written, but its version could not be stored: ${errorMessage(error)}`);
  }
  return {
    ok: true,
    op: "ip-lock-egress-list-set",
    version,
    listId,
    created,
    added: addIps.length,
    removed: removeItemIds.length,
    count: ips.length,
    operationIds,
    updatedAt,
  };
}

// ── waf-cell-ip-audit (agency-orchestrator#220) ────────────────────────────────────────────────
// One GET of the zone's custom-rules entrypoint; the op never writes. The findings are for the
// agency: the app shows each rule that still names a retired cell IP, and the agency fixes it.

// The audit reads the rules only, so it names the read permission. Cloudflare's API name for it is
// "Zone WAF Read" (Zone → WAF → Read in the API-token editor).
const WAF_RULES_READ_DENIED_DETAIL =
  'Cloudflare denied the WAF rules read — CF_DNS_API_TOKEN needs the "Zone WAF Read" permission ' +
  "(shown as Zone → WAF → Read in the API-token editor) on this zone, on top of Zone:Read.";

export type WafCellIpAuditResult =
  | {
      ok: true;
      op: "waf-cell-ip-audit";
      zone: string;
      /** How many custom rules the zone has (all of them, ours included). */
      rulesRead: number;
      findings: WafCellIpAuditFinding[];
    }
  | {
      ok: false;
      op: "waf-cell-ip-audit";
      zone: string;
      detail: string;
      /** Cloudflare answered 401 or 403 to the rules read: the token lacks Zone WAF Read. */
      denied?: true;
    };

export async function actuateWafCellIpAudit(params: WafCellIpAuditParams, env: Env): Promise<WafCellIpAuditResult> {
  const { zone, currentIps, retiredIps } = params;
  const failure = (detail: string, denied?: true): WafCellIpAuditResult => {
    if (denied === true) {
      return { ok: false, op: "waf-cell-ip-audit", zone, detail, denied };
    }
    return { ok: false, op: "waf-cell-ip-audit", zone, detail };
  };
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure("CF_DNS_API_TOKEN is not configured on this Worker.");
  }

  const zoneResolution = await resolveZoneId(token, zone, AbortSignal.timeout(DNS_GUARDED_REQUEST_TIMEOUT_MS));
  if ("error" in zoneResolution) {
    return failure(zoneResolution.error);
  }

  const entrypointUrl = `${CF_API}/zones/${encodeURIComponent(zoneResolution.id)}/rulesets/phases/${WAF_PHASE}/entrypoint`;
  let response: Response;
  try {
    response = await fetch(entrypointUrl, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      signal: AbortSignal.timeout(DNS_GUARDED_REQUEST_TIMEOUT_MS),
    });
  } catch (error) {
    return failure(`could not reach Cloudflare to read the zone's custom rules: ${errorMessage(error)}`);
  }
  // No entrypoint: the zone has no custom rules, so no rule can name a retired IP.
  if (response.status === 404) {
    await response.text().catch(() => "");
    return { ok: true, op: "waf-cell-ip-audit", zone, rulesRead: 0, findings: [] };
  }
  if (response.status === 401 || response.status === 403) {
    await response.text().catch(() => "");
    return failure(WAF_RULES_READ_DENIED_DETAIL, true);
  }
  const envelope = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  const ruleset = envelope?.result as { rules?: unknown } | undefined;
  if (!envelope?.success || ruleset === undefined || ruleset === null) {
    return failure(`custom rules read failed with HTTP ${response.status}${cloudflareErrorMessage(envelope)}.`);
  }
  let rules: AuditedWafRule[] = [];
  if (Array.isArray(ruleset.rules)) {
    rules = ruleset.rules as AuditedWafRule[];
  }
  const findings = auditWafRulesForCellIps(rules, currentIps, retiredIps);
  return { ok: true, op: "waf-cell-ip-audit", zone, rulesRead: rules.length, findings };
}
