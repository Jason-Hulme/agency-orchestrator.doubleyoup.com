// hub#837: the IP lock of the agency Worker.
//
// Every known route answers only callers on its allow list. There are three lists:
//   - platform: the `PLATFORM_IPS` var in wrangler.toml (the platform's egress IPs).
//   - admin:    the `ALLOWED_ADMIN_IPS` secret (the agency's own office or home IPs).
//   - cell:     one value in the `IP_LOCK` KV namespace (the agency's cell egress IPs), which the
//               platform replaces with the signed op `ip-lock-cell-ips-set`.
//
// `IP_LOCK_MODE` decides what a miss does. `log` (the default, also for an unset or unknown value) only
// writes one log line. `enforce` writes the same line and answers a bare 404. A hit writes nothing.
//
// The caller IP is `CF-Connecting-IP`: Cloudflare sets it, and a client cannot.
//
// A list entry is an IPv4 or IPv6 address, or a CIDR of either family. A bad entry is dropped with a log
// line, so a typo can never widen a list. An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is matched as the
// IPv4 address it carries.

import type { Env } from "./env.js";
import { ENROLL_HOST_PATH } from "./enroll-host.js";

// ── addresses and networks ─────────────────────────────────────────────────────────────────────

/** One parsed network: the address bytes (4 or 16) and the prefix length in bits. */
export interface IpNetwork {
  family: 4 | 6;
  bytes: number[];
  prefixLength: number;
}

const IPV4_BITS = 32;
const IPV6_BITS = 128;
// The longest text a list entry or a header value may have. The longest IPv6 CIDR is 43 characters.
const ENTRY_TEXT_MAX_LENGTH = 64;

/** The four octets of a dotted-decimal IPv4 address, or null. A leading zero is refused (it can mean octal). */
function parseIpv4Bytes(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    octets.push(octet);
  }
  return octets;
}

/** The 16-bit groups of one side of a "::" (an empty side has none), or null. Upper-case hex is accepted. */
function parseIpv6GroupList(text: string, allowTrailingIpv4: boolean): number[] | null {
  if (text.length === 0) {
    return [];
  }
  const parts = text.split(":");
  const groups: number[] = [];
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    const isLastPart = index === parts.length - 1;
    // An address may end in dotted IPv4, e.g. ::ffff:192.0.2.1. It stands for two groups.
    if (isLastPart && allowTrailingIpv4 && part.includes(".")) {
      const ipv4 = parseIpv4Bytes(part);
      if (ipv4 === null) {
        return null;
      }
      groups.push(ipv4[0] * 256 + ipv4[1]);
      groups.push(ipv4[2] * 256 + ipv4[3]);
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) {
      return null;
    }
    groups.push(parseInt(part, 16));
  }
  return groups;
}

/** The sixteen bytes of an IPv6 address, or null. A zone id ("%eth0") is refused. */
function parseIpv6Bytes(text: string): number[] | null {
  if (!/^[0-9a-fA-F:.]+$/.test(text)) {
    return null;
  }
  let groups: number[];
  const doubleColonIndex = text.indexOf("::");
  if (doubleColonIndex === -1) {
    const parsed = parseIpv6GroupList(text, true);
    if (parsed === null || parsed.length !== 8) {
      return null;
    }
    groups = parsed;
  } else {
    // A second "::" or a ":::" is malformed.
    if (text.indexOf("::", doubleColonIndex + 1) !== -1 || text.includes(":::")) {
      return null;
    }
    const headText = text.slice(0, doubleColonIndex);
    const tailText = text.slice(doubleColonIndex + 2);
    const headGroups = parseIpv6GroupList(headText, false);
    const tailGroups = parseIpv6GroupList(tailText, true);
    if (headGroups === null || tailGroups === null) {
      return null;
    }
    // "::" stands for at least one zero group.
    const zeroGroupCount = 8 - headGroups.length - tailGroups.length;
    if (zeroGroupCount < 1) {
      return null;
    }
    groups = [...headGroups];
    for (let index = 0; index < zeroGroupCount; index += 1) {
      groups.push(0);
    }
    groups.push(...tailGroups);
  }
  const bytes: number[] = [];
  for (const group of groups) {
    bytes.push(Math.floor(group / 256));
    bytes.push(group % 256);
  }
  return bytes;
}

/** True when sixteen IPv6 bytes are an IPv4-mapped address (::ffff:0:0/96). */
function isIpv4MappedBytes(bytes: number[]): boolean {
  for (let index = 0; index < 10; index += 1) {
    if (bytes[index] !== 0) {
      return false;
    }
  }
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

/** Zero every bit after `prefixLength`, so two spellings of one network compare equal. */
function maskBytes(bytes: number[], prefixLength: number): number[] {
  const masked: number[] = [];
  for (let index = 0; index < bytes.length; index += 1) {
    const bitsBeforeThisByte = index * 8;
    const bitsKeptInThisByte = Math.max(0, Math.min(8, prefixLength - bitsBeforeThisByte));
    const byteMask = (0xff << (8 - bitsKeptInThisByte)) & 0xff;
    masked.push(bytes[index] & byteMask);
  }
  return masked;
}

/**
 * Parse one address or CIDR ("192.0.2.7", "2001:db8::/32", "::ffff:192.0.2.7"). An address without a
 * prefix is a /32 or a /128. An IPv4-mapped IPv6 network of /96 or longer becomes the IPv4 network it
 * carries. Host bits after the prefix are cleared. Returns null for anything else.
 */
export function parseIpNetwork(rawText: string): IpNetwork | null {
  const text = rawText.trim();
  if (text.length === 0 || text.length > ENTRY_TEXT_MAX_LENGTH) {
    return null;
  }
  const slashIndex = text.indexOf("/");
  let addressText = text;
  let prefixText: string | null = null;
  if (slashIndex !== -1) {
    addressText = text.slice(0, slashIndex);
    prefixText = text.slice(slashIndex + 1);
  }

  let family: 4 | 6;
  let bytes: number[] | null;
  if (addressText.includes(":")) {
    family = 6;
    bytes = parseIpv6Bytes(addressText);
  } else {
    family = 4;
    bytes = parseIpv4Bytes(addressText);
  }
  if (bytes === null) {
    return null;
  }

  let maximumPrefixLength = IPV4_BITS;
  if (family === 6) {
    maximumPrefixLength = IPV6_BITS;
  }
  let prefixLength = maximumPrefixLength;
  if (prefixText !== null) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(prefixText)) {
      return null;
    }
    prefixLength = Number(prefixText);
    if (prefixLength > maximumPrefixLength) {
      return null;
    }
  }

  // An IPv4-mapped IPv6 address is the IPv4 address it carries. A mapped network shorter than /96 also
  // covers non-mapped IPv6 space, so it stays an IPv6 network.
  if (family === 6 && isIpv4MappedBytes(bytes) && prefixLength >= 96) {
    family = 4;
    bytes = bytes.slice(12);
    prefixLength = prefixLength - 96;
  }

  return { family, bytes: maskBytes(bytes, prefixLength), prefixLength };
}

/** Parse the caller's address (no prefix allowed), canonicalising an IPv4-mapped IPv6 address. */
export function parseIpAddress(rawText: string): IpNetwork | null {
  if (rawText.includes("/")) {
    return null;
  }
  return parseIpNetwork(rawText);
}

/** True when `address` is inside `network`. Families never match each other. */
export function networkContains(network: IpNetwork, address: IpNetwork): boolean {
  if (network.family !== address.family) {
    return false;
  }
  if (address.prefixLength < network.prefixLength) {
    return false;
  }
  const maskedAddress = maskBytes(address.bytes, network.prefixLength);
  for (let index = 0; index < network.bytes.length; index += 1) {
    if (maskedAddress[index] !== network.bytes[index]) {
      return false;
    }
  }
  return true;
}

/** True when `address` is inside at least one network of `list`. An empty list matches nothing. */
export function listContains(list: readonly IpNetwork[], address: IpNetwork): boolean {
  for (const network of list) {
    if (networkContains(network, address)) {
      return true;
    }
  }
  return false;
}

/** The canonical text of a network: dotted IPv4 or compressed lower-case IPv6, with "/n" unless it is one address. */
export function formatIpNetwork(network: IpNetwork): string {
  let addressText: string;
  if (network.family === 4) {
    addressText = network.bytes.join(".");
  } else {
    const groups: number[] = [];
    for (let index = 0; index < 16; index += 2) {
      groups.push(network.bytes[index] * 256 + network.bytes[index + 1]);
    }
    addressText = compressIpv6Groups(groups);
  }
  let singleAddressLength = IPV4_BITS;
  if (network.family === 6) {
    singleAddressLength = IPV6_BITS;
  }
  if (network.prefixLength === singleAddressLength) {
    return addressText;
  }
  return `${addressText}/${network.prefixLength}`;
}

/** RFC 5952 text: the longest run (of two or more) of zero groups becomes "::". */
function compressIpv6Groups(groups: number[]): string {
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  for (let index = 0; index <= groups.length; index += 1) {
    const isZero = index < groups.length && groups[index] === 0;
    if (isZero && runStart === -1) {
      runStart = index;
    }
    if (!isZero && runStart !== -1) {
      const runLength = index - runStart;
      if (runLength > bestLength) {
        bestStart = runStart;
        bestLength = runLength;
      }
      runStart = -1;
    }
  }
  const hexGroups = groups.map((group) => group.toString(16));
  if (bestLength < 2) {
    return hexGroups.join(":");
  }
  const head = hexGroups.slice(0, bestStart).join(":");
  const tail = hexGroups.slice(bestStart + bestLength).join(":");
  return `${head}::${tail}`;
}

// ── lists ───────────────────────────────────────────────────────────────────────────────────────

export type IpLockListName = "platform" | "admin" | "cell";

/**
 * Parse a list of entries. A string is split on commas and white space. A bad entry is dropped and logged
 * (with the list name, so the agency can find it), and the rest of the list still works.
 */
export function parseIpList(source: string | readonly string[] | undefined, listName: IpLockListName): IpNetwork[] {
  if (source === undefined) {
    return [];
  }
  let entries: readonly string[];
  if (typeof source === "string") {
    entries = source.split(/[\s,]+/);
  } else {
    entries = source;
  }
  const networks: IpNetwork[] = [];
  for (let entryIndex = 0; entryIndex < entries.length; entryIndex += 1) {
    const entry = entries[entryIndex];
    const position = entryIndex + 1;
    if (typeof entry !== "string" || entry.trim().length === 0) {
      continue;
    }
    const network = parseIpNetwork(entry);
    if (network === null) {
      // hub#840: name the position, not the text. A bad entry is often a typo of a real admin or platform IP,
      // and guard logs hold counts only, never an IP.
      console.warn(`ip-lock: dropped a bad entry (position ${position}) in the ${listName} list`);
      continue;
    }
    networks.push(network);
  }
  return networks;
}

export type IpLockMode = "log" | "enforce";

/** `enforce` only when the var says exactly that. Anything else (unset, a typo) is `log`, which refuses nothing. */
export function ipLockMode(env: Env): IpLockMode {
  if (env.IP_LOCK_MODE?.trim().toLowerCase() === "enforce") {
    return "enforce";
  }
  return "log";
}

export function platformIpList(env: Env): IpNetwork[] {
  return parseIpList(env.PLATFORM_IPS, "platform");
}

export function adminIpList(env: Env): IpNetwork[] {
  return parseIpList(env.ALLOWED_ADMIN_IPS, "admin");
}

/** True when ALLOWED_ADMIN_IPS holds any text, valid or not. Unset or blank means setup is not done. */
export function isAdminIpSecretConfigured(env: Env): boolean {
  const secretText = env.ALLOWED_ADMIN_IPS;
  if (secretText === undefined) {
    return false;
  }
  return secretText.trim().length > 0;
}

// ── the cell list in KV ─────────────────────────────────────────────────────────────────────────

/** The one KV key that holds the cell list. One value, so a write replaces the whole list at once. */
export const CELL_IPS_KV_KEY = "cell-ips";

/** The stored cell list: the canonical entries, the version of the job that wrote them and when. */
export interface CellIpRecord {
  ips: string[];
  version: number;
  updatedAt: string;
}

/** Read the stored record, or null when none is stored yet or the value is not a record. */
export async function readCellIpRecord(env: Env): Promise<CellIpRecord | null> {
  if (env.IP_LOCK === undefined) {
    return null;
  }
  const value = (await env.IP_LOCK.get(CELL_IPS_KV_KEY, "json")) as unknown;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const record = value as Record<string, unknown>;
  if (!Array.isArray(record.ips) || typeof record.version !== "number" || typeof record.updatedAt !== "string") {
    console.warn("ip-lock: the stored cell list is not a valid record; it is read as empty");
    return null;
  }
  const ips = record.ips.filter((entry): entry is string => typeof entry === "string");
  return { ips, version: record.version, updatedAt: record.updatedAt };
}

// A /media/* request comes from a site on a cell, so the cell list is read often. Each isolate keeps the
// parsed list for a short time to save a KV read on each request. The key is the binding object, so each
// deployment (and each test) has its own cache. A new list reaches every isolate within this time, which
// is about as long as KV itself takes to spread a write.
const CELL_LIST_CACHE_MS = 30_000;
const cellListCache = new WeakMap<object, { networks: IpNetwork[]; readAtMs: number }>();

/** Drop this isolate's cached cell list, so the next request reads the list that was just written. */
export function forgetCachedCellList(namespace: KVNamespace): void {
  cellListCache.delete(namespace);
}

async function cellIpList(env: Env): Promise<IpNetwork[]> {
  const namespace = env.IP_LOCK;
  if (namespace === undefined) {
    return [];
  }
  const cached = cellListCache.get(namespace);
  if (cached !== undefined && Date.now() - cached.readAtMs < CELL_LIST_CACHE_MS) {
    return cached.networks;
  }
  // try/catch is needed: a KV outage must not turn into a failed request in `log` mode. The list then
  // counts as empty, so `enforce` mode fails closed for the cell list only (the platform list still works).
  let record: CellIpRecord | null;
  try {
    record = await readCellIpRecord(env);
  } catch (error) {
    console.warn(`ip-lock: could not read the cell list from KV: ${error instanceof Error ? error.message : String(error)}`);
    return [];
  }
  let networks: IpNetwork[] = [];
  if (record !== null) {
    networks = parseIpList(record.ips, "cell");
  }
  cellListCache.set(namespace, { networks, readAtMs: Date.now() });
  return networks;
}

// ── routes ──────────────────────────────────────────────────────────────────────────────────────

/**
 * The prefix of the site-facing media routes (src/media-site-api.ts) and of the backup runner's signed
 * route /media/backup-actuate (agency-orchestrator#122, src/index.ts).
 */
export const MEDIA_ROUTE_PREFIX = "/media/";
/** agency-orchestrator#129: the signed agent-cli event routes of the cell's gateway watcher (agent-cli-events.ts). */
export const AGENT_CLI_ROUTE_PREFIX = "/agent-cli/";

/**
 * The lists a route accepts, or null when the route is not locked (an unknown path, which gets the
 * normal 404). The path is already normalised (no trailing slash). The method does not matter: a
 * route with the wrong method gets the normal 404 after the lock.
 *
 * /validate, /whoami and /complete accept the admin list as well as the platform list: the app calls
 * them from the platform, and the setup page's "Check my setup" button calls /validate from the
 * agency admin's browser.
 *
 * /media/* takes the cell list: the sites and the cell's backup runner call it from the cell's own egress
 * IPs. /actuate never takes the cell list; the runner's two signed ops go through /media/backup-actuate.
 *
 * /agent-cli/* takes the same lists as /media/*: the gateway watcher calls it from the cell's own egress IPs.
 */
export function ipLockListsForRoute(path: string): IpLockListName[] | null {
  if (path === "/actuate" || path === "/health") {
    return ["platform"];
  }
  if (path === "/validate" || path === "/whoami" || path === "/complete") {
    return ["platform", "admin"];
  }
  if (path === "/" || path === ENROLL_HOST_PATH) {
    return ["admin"];
  }
  if (path.startsWith(MEDIA_ROUTE_PREFIX)) {
    return ["cell", "platform"];
  }
  if (path.startsWith(AGENT_CLI_ROUTE_PREFIX)) {
    return ["cell", "platform"];
  }
  return null;
}

// How many misses this isolate has seen. It is the count in the miss log line: it shows how busy the
// misses are without naming a caller. It restarts with the isolate.
let missCountInThisIsolate = 0;

/**
 * Check the caller against the lists of its route. Returns the response to send in its place (a bare
 * 404 in `enforce` mode) or null to go on to the route.
 *
 * Until ALLOWED_ADMIN_IPS is set, setup is not complete: the routes that take the admin list (the setup
 * page, its /validate, /whoami and /complete calls, and /enroll-host) stay open as before, so the agency
 * can reach the setup page, check its credentials and set the secret. Each of these routes keeps its own
 * proof check. /actuate, /health and /media/* are always checked.
 */
export async function checkIpLock(request: Request, env: Env, path: string): Promise<Response | null> {
  const listNames = ipLockListsForRoute(path);
  if (listNames === null) {
    return null;
  }
  // Skip the lock on the admin routes only while the secret is not configured at all. A secret that is
  // set but holds only bad entries parses to an empty list and stays locked: a typo must never open
  // the setup page and /enroll-host to everyone.
  const adminSecretConfigured = isAdminIpSecretConfigured(env);
  if (listNames.includes("admin") && !adminSecretConfigured) {
    return null;
  }

  const callerText = request.headers.get("CF-Connecting-IP");
  let caller: IpNetwork | null = null;
  if (callerText !== null) {
    caller = parseIpAddress(callerText);
  }

  if (caller !== null) {
    for (const listName of listNames) {
      let list: IpNetwork[];
      if (listName === "platform") {
        list = platformIpList(env);
      } else if (listName === "admin") {
        list = adminIpList(env);
      } else {
        list = await cellIpList(env);
      }
      if (listContains(list, caller)) {
        return null;
      }
    }
  }

  // A missing or unreadable header is a miss too: Cloudflare always sets it, so its absence is not a
  // normal caller. The log line holds no caller IP (hub#840): the route, the lists, the mode and a count.
  missCountInThisIsolate += 1;
  const mode = ipLockMode(env);
  console.warn(
    `ip-lock: miss route=${request.method} ${path} lists=${listNames.join("+")} mode=${mode} misses=${missCountInThisIsolate}`,
  );
  if (mode !== "enforce") {
    return null;
  }
  return new Response(null, { status: 404 });
}
