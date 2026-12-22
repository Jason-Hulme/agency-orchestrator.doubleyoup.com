// hub#837: params of the IP lock ops (src/actuate-ip-lock.ts).
//
//   ip-lock-cell-ips-set  { ips: string[], version: number }  replace the cell list in the IP_LOCK KV
//   ip-lock-state         {}                                   read the lock's mode and list sizes
//   ip-lock-egress-list-set { ips: string[], version: number } make the account IP list doubleyoup_cell_egress hold ips
//   waf-cell-ip-audit     { zone, currentIps, retiredIps }     read-only: agency rules that still name a retired cell IP
//
// TWIN of the app's agency-dispatch-params.ts rules for the same ops: keep them in lockstep.

import { isDnsZoneName, type ParamsVerdict } from "./dispatch-params.js";
import { formatIpNetwork, parseIpNetwork, type IpNetwork } from "./ip-lock.js";

// ── ip-lock-cell-ips-set ───────────────────────────────────────────────────────────────────────

/** The most entries the cell list may hold: a few NAT IPs for each cell of one agency. */
export const CELL_IPS_MAX_ENTRIES = 256;
// The widest network an entry may name. A cell egresses from a few addresses, so a wider entry is a
// mistake that would open /media/* to a large share of the internet.
const IPV4_CELL_PREFIX_MIN = 16;
const IPV6_CELL_PREFIX_MIN = 32;

export interface IpLockCellIpsSetParams {
  /** The full cell list, canonical text (dotted IPv4, RFC 5952 IPv6, "/n" for a CIDR), without duplicates. */
  ips: string[];
  /** Grows with each new list. The Worker refuses a version older than the stored one. */
  version: number;
}

// Networks a cell egress IP can never be in: the list must name public addresses only.
const NON_PUBLIC_NETWORK_TEXTS = [
  "0.0.0.0/8", // "this network"
  "10.0.0.0/8", // private
  "100.64.0.0/10", // carrier-grade NAT
  "127.0.0.0/8", // loopback
  "169.254.0.0/16", // link-local
  "172.16.0.0/12", // private
  "192.168.0.0/16", // private
  "::/128", // unspecified
  "::1/128", // loopback
  "fc00::/7", // unique local (private)
  "fe80::/10", // link-local
];

function nonPublicNetworks(): IpNetwork[] {
  const networks: IpNetwork[] = [];
  for (const text of NON_PUBLIC_NETWORK_TEXTS) {
    const network = parseIpNetwork(text);
    if (network !== null) {
      networks.push(network);
    }
  }
  return networks;
}

/** True when the two networks share at least one address. */
function networksOverlap(first: IpNetwork, second: IpNetwork): boolean {
  if (first.family !== second.family) {
    return false;
  }
  const shorterPrefixLength = Math.min(first.prefixLength, second.prefixLength);
  // Two networks overlap when their addresses agree on the bits of the shorter prefix.
  for (let bitIndex = 0; bitIndex < shorterPrefixLength; bitIndex += 1) {
    const byteIndex = Math.floor(bitIndex / 8);
    const bitMask = 0x80 >> (bitIndex % 8);
    if ((first.bytes[byteIndex] & bitMask) !== (second.bytes[byteIndex] & bitMask)) {
      return false;
    }
  }
  return true;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Check one list of cell egress entries and return its canonical text without duplicates: public IPs
 * only, the cell prefix limits, at most CELL_IPS_MAX_ENTRIES. Shared by every op that carries cell IPs
 * (ip-lock-cell-ips-set, ip-lock-egress-list-set, waf-cell-ip-audit), so all of them accept the same entries.
 */
function cleanCellIpEntries(
  value: unknown,
  label: string,
): { ok: true; entries: string[] } | { ok: false; reason: string } {
  if (!Array.isArray(value)) {
    return { ok: false, reason: `${label} must be an array of IP addresses or CIDR ranges` };
  }
  if (value.length > CELL_IPS_MAX_ENTRIES) {
    return { ok: false, reason: `${label} may hold at most ${CELL_IPS_MAX_ENTRIES} entries` };
  }

  const forbiddenNetworks = nonPublicNetworks();
  const canonicalEntries: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string") {
      return { ok: false, reason: `each ${label} entry must be a string` };
    }
    const network = parseIpNetwork(entry);
    if (network === null) {
      return { ok: false, reason: `"${entry.slice(0, 64)}" is not an IPv4 or IPv6 address or CIDR range` };
    }
    let minimumPrefixLength = IPV4_CELL_PREFIX_MIN;
    if (network.family === 6) {
      minimumPrefixLength = IPV6_CELL_PREFIX_MIN;
    }
    if (network.prefixLength < minimumPrefixLength) {
      return {
        ok: false,
        reason: `"${entry}" is too wide — an IPv4 range must be /${IPV4_CELL_PREFIX_MIN} or narrower, an IPv6 range /${IPV6_CELL_PREFIX_MIN} or narrower`,
      };
    }
    for (const forbiddenNetwork of forbiddenNetworks) {
      if (networksOverlap(network, forbiddenNetwork)) {
        return {
          ok: false,
          reason: `"${entry}" is in a private, loopback or link-local range (${formatIpNetwork(forbiddenNetwork)}) — a cell egresses from public IPs only`,
        };
      }
    }
    const canonicalText = formatIpNetwork(network);
    if (!canonicalEntries.includes(canonicalText)) {
      canonicalEntries.push(canonicalText);
    }
  }
  return { ok: true, entries: canonicalEntries };
}

export function validateIpLockCellIpsSetParams(raw: unknown): ParamsVerdict<IpLockCellIpsSetParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  for (const key of Object.keys(raw)) {
    if (key !== "ips" && key !== "version") {
      return { ok: false, reason: `unknown key "${key}" — ip-lock-cell-ips-set takes only ips, version` };
    }
  }
  const { ips, version } = raw;

  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
    return { ok: false, reason: "version must be a positive whole number" };
  }
  const cleanedIps = cleanCellIpEntries(ips, "ips");
  if (!cleanedIps.ok) {
    return cleanedIps;
  }
  // A FRESH object of only the known keys — never the caller's object.
  return { ok: true, params: { ips: cleanedIps.entries, version } };
}

// ── ip-lock-state ──────────────────────────────────────────────────────────────────────────────

/** ip-lock-state takes no params: the job's params are "{}". */
export type IpLockStateParams = Record<string, never>;

export function validateIpLockStateParams(raw: unknown): ParamsVerdict<IpLockStateParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const keys = Object.keys(raw);
  if (keys.length > 0) {
    return { ok: false, reason: `unknown key "${keys[0]}" — ip-lock-state takes no params` };
  }
  return { ok: true, params: {} };
}

// ── ip-lock-egress-list-set (agency-orchestrator#220) ──────────────────────────────────────────

/** The same shape and rules as ip-lock-cell-ips-set: the app sends the same IPs and version to both. */
export type IpLockEgressListSetParams = IpLockCellIpsSetParams;

export function validateIpLockEgressListSetParams(raw: unknown): ParamsVerdict<IpLockEgressListSetParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  for (const key of Object.keys(raw)) {
    if (key !== "ips" && key !== "version") {
      return { ok: false, reason: `unknown key "${key}" — ip-lock-egress-list-set takes only ips, version` };
    }
  }
  // The entry and version rules are the cell list's: one validator, so the two lists never drift apart.
  return validateIpLockCellIpsSetParams(raw);
}

// ── waf-cell-ip-audit (agency-orchestrator#220) ────────────────────────────────────────────────

export interface WafCellIpAuditParams {
  /** The agency zone whose custom rules are read. */
  zone: string;
  /** The agency's cell egress IPs now (canonical text). */
  currentIps: string[];
  /** Cell egress IPs the agency had before and no longer has (canonical text). */
  retiredIps: string[];
}

export function validateWafCellIpAuditParams(raw: unknown): ParamsVerdict<WafCellIpAuditParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  for (const key of Object.keys(raw)) {
    if (key !== "zone" && key !== "currentIps" && key !== "retiredIps") {
      return { ok: false, reason: `unknown key "${key}" — waf-cell-ip-audit takes only zone, currentIps, retiredIps` };
    }
  }
  const { zone, currentIps, retiredIps } = raw;
  if (!isDnsZoneName(zone)) {
    return { ok: false, reason: "zone must be a lowercase DNS zone name (e.g. example.com)" };
  }
  const cleanedCurrentIps = cleanCellIpEntries(currentIps, "currentIps");
  if (!cleanedCurrentIps.ok) {
    return cleanedCurrentIps;
  }
  const cleanedRetiredIps = cleanCellIpEntries(retiredIps, "retiredIps");
  if (!cleanedRetiredIps.ok) {
    return cleanedRetiredIps;
  }
  return { ok: true, params: { zone, currentIps: cleanedCurrentIps.entries, retiredIps: cleanedRetiredIps.entries } };
}
