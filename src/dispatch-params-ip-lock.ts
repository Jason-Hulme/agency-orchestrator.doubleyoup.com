// hub#837: params of the IP lock ops (src/actuate-ip-lock.ts).
//
//   ip-lock-cell-ips-set  { ips: string[], version: number }  replace the cell list in the IP_LOCK KV
//   ip-lock-state         {}                                   read the lock's mode and list sizes
//
// TWIN of the app's agency-dispatch-params.ts rules for the same ops: keep them in lockstep.

import type { ParamsVerdict } from "./dispatch-params.js";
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
  if (!Array.isArray(ips)) {
    return { ok: false, reason: "ips must be an array of IP addresses or CIDR ranges" };
  }
  if (ips.length > CELL_IPS_MAX_ENTRIES) {
    return { ok: false, reason: `ips may hold at most ${CELL_IPS_MAX_ENTRIES} entries` };
  }

  const forbiddenNetworks = nonPublicNetworks();
  const canonicalEntries: string[] = [];
  for (const entry of ips) {
    if (typeof entry !== "string") {
      return { ok: false, reason: "each ips entry must be a string" };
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

  // A FRESH object of only the known keys — never the caller's object.
  return { ok: true, params: { ips: canonicalEntries, version } };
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
