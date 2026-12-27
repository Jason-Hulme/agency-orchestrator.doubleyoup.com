// hub#622 / planning/62 §9 — the PARAMS of the six self-hosted session ops (agency Worker side):
//   host-agent ops (sealed, planning/58 §5.2): host-container-upsert, host-container-get, host-container-delete
//   Cloudflare ops (CF_DNS_API_TOKEN):         host-session-gate-deploy, host-session-route-upsert,
//                                              host-session-route-delete
//
// WHY A FILE OF ITS OWN. dispatch-params.ts is shared by many branches at once. These validators sit here so a
// parallel branch that appends to dispatch-params.ts does not conflict with this one (the planning/58 pattern).
//
// ── TWIN of app's agency-dispatch-params-self-hosted-session.ts and the orchestrator's agency-dispatch-host-session.ts
// The block between the two markers below is the pinned twin of planning/62 §9.8: app (which refuses to sign what
// this side would reject) and the orchestrator carry it byte for byte, and each repo's suite pins its sha256
// (test/host-session-ops.test.ts here). A rule changed on one side only fails that side's suite. The header above
// the block may differ between the repos.
//
// THE ONE NAME FROM OUTSIDE THE BLOCK. derivedSlotNameFor is this repo's one slot-name helper (dispatch-params.ts,
// hub#495 rule C11), so the block builds no slot name by hand (planning/62 §9.1).

import { derivedSlotNameFor } from "./dispatch-params.js";

// ── self-hosted session ops (hub#622): twin block start
/** The six op names of planning/62 §7. They match the other two twins exactly. */
export const HOST_SESSION_OPS = [
  "host-container-upsert",
  "host-container-get",
  "host-container-delete",
  "host-session-gate-deploy",
  "host-session-route-upsert",
  "host-session-route-delete",
] as const;
export type HostSessionOp = (typeof HOST_SESSION_OPS)[number];

/** The session purposes a self-hosted cell builds: the host label prefix, and the image name of each. */
export const HOST_SESSION_PREFIXES = ["term", "pma", "staging", "pwt", "dev1", "dev2", "dev3"] as const;
export type HostSessionPrefix = (typeof HOST_SESSION_PREFIXES)[number];
export const HOST_SESSION_IMAGE_NAMES: Readonly<Record<HostSessionPrefix, string>> = {
  term: "dy-run-terminal",
  pma: "dy-run-pma",
  staging: "dy-run-wp",
  pwt: "dy-run-playwright",
  dev1: "dy-run-wp",
  dev2: "dy-run-wp",
  dev3: "dy-run-wp",
};
/** The platform's public session image repo (planning/49 §4.5). Equal to SESSION_IMAGE_REPO. */
export const HOST_SESSION_IMAGE_REPO = "australia-southeast1-docker.pkg.dev/doubleyoup/dy-run-public";
/** The NFS export root on the file node. Equal to SITE_STORAGE_ROOT. */
export const HOST_SESSION_STORAGE_ROOT = "/srv/dy-storage";

export const HOST_SESSION_CELL_ID_RE = /^[a-z0-9]{16,40}$/;
export const HOST_SESSION_DNS_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const HOST_SESSION_DNS_NAME_MAX_LENGTH = 253;
export const HOST_SESSION_LABEL_RE = /^[a-z][a-z0-9-]{0,30}[a-z0-9]$/;
/** The cell subnet of a cell that may have sessions: 10.40.N.0/24 with N 0-63 (planning/62 §4). */
export const HOST_SESSION_CELL_SUBNET_RE = /^10\.40\.([0-9]|[1-5][0-9]|6[0-3])\.0\/24$/;
/** A site slug: [a-z0-9-], 1-46 chars, alphanumeric at both ends. */
export const HOST_SESSION_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,44}[a-z0-9])?$/;
/** A whole session name or host label, `<prefix>-<slug>`: the Cloud Run service name cap the gate also applies. */
export const HOST_SESSION_NAME_MAX_LENGTH = 49;
export const HOST_SESSION_SLOT_MIN = 0;
export const HOST_SESSION_SLOT_MAX = 127;
export const HOST_SESSION_IMAGE_DIGEST_RE = /^[a-f0-9]{64}$/;
/** The Cloud Run grammars, reused (planning/62 §7.1). */
export const HOST_SESSION_CPU_RE = /^(?:[1248]|[1-9][0-9]{2,3}m)$/;
export const HOST_SESSION_MEMORY_RE = /^[1-9][0-9]{0,4}(?:Mi|Gi)$/;
export const HOST_SESSION_ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** PORT is set by the host (8080); EPHEMERAL_SESSION_HOST_KEY travels only as sessionHostKey. */
export const HOST_SESSION_RESERVED_ENV_NAMES = ["PORT", "EPHEMERAL_SESSION_HOST_KEY"];
export const HOST_SESSION_ENV_MAX = 64;
export const HOST_SESSION_ENV_VALUE_MAX_LENGTH = 32 * 1024;
/**
 * A control character in an env value (C0, which holds NUL, CR and LF, and DEL). The host writes the env as Docker's
 * line-based --env-file, so a newline in a value would add an entry, e.g. a second RUN_AS_UID=0 after the bound one.
 */
export const HOST_SESSION_ENV_VALUE_FORBIDDEN_RE = /[\x00-\x1f\x7f]/;
export const HOST_SESSION_VOLUME_NAME_RE = /^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
export const HOST_SESSION_VOLUMES_MAX = 2;
export const HOST_SESSION_PATH_RE = /^(?:\/[A-Za-z0-9._-]+)+$/;
export const HOST_SESSION_PATH_MAX_LENGTH = 512;
/** The session host key (planning/49 key chain step 3): its 32 bytes as 64 lowercase hex. A LIVE KEY. */
export const HOST_SESSION_HOST_KEY_RE = /^[0-9a-f]{64}$/;
/** The orchestrator's dy-spec value, in the GCP label grammar the Cloud Run twin uses for specLabel. */
export const HOST_SESSION_SPEC_LABEL_RE = /^[a-z0-9_-]{1,63}$/;
/** The two env names of pma's second server entry, the staging DB (hub#223 D3). */
export const HOST_SESSION_PMA_STAGING_ENV_NAMES = ["DY_STAGING_WPCONFIG_REAL", "DY_STAGING_DB_NAME"] as const;
export const HOST_SESSION_SECRET_RE = /^[0-9a-f]{64}$/;
/** A Cloudflare Workers route id (hub#268): 32 lowercase hex characters. */
export const HOST_SESSION_ROUTE_ID_RE = /^[0-9a-f]{32}$/;
export const HOST_SESSION_KEY_VERSION_MAX = 9999;

export interface HostSessionNfsVolume {
  name: string;
  server: string;
  path: string;
  mountPath: string;
  readOnly?: boolean;
}
export interface HostSessionEnvVar {
  name: string;
  value: string;
}
export interface HostContainerTargetParams {
  cellId: string;
  hostAgentUrl: string;
}
export interface HostContainerUpsertParams extends HostContainerTargetParams {
  subnet: string;
  slot: number;
  name: string;
  image: string;
  cpu: string;
  memory: string;
  env: HostSessionEnvVar[];
  nfsVolumes: HostSessionNfsVolume[];
  sessionHostKey: string;
  specLabel: string;
}
export interface HostContainerNameParams extends HostContainerTargetParams {
  name: string;
}
export type HostContainerGetParams = HostContainerNameParams;
export type HostContainerDeleteParams = HostContainerNameParams;
export interface HostSessionGateDeployParams {
  cellId: string;
  zone: string;
  label: string;
  sessionSecret: string;
  keyVersion: number;
}
export interface HostSessionRouteParams {
  cellId: string;
  zone: string;
  host: string;
  /**
   * OPTIONAL (hub#268): the route id an earlier host-session-route-upsert returned. With it, the Worker reads that
   * ONE route by id instead of listing every route of the zone. A hint, never an authority: the Worker refuses a
   * route whose pattern is not `<host>/*`, never touches one on another script, and lists the zone when the id is
   * stale (404).
   */
  routeId?: string;
}
export type HostSessionRouteUpsertParams = HostSessionRouteParams;
export type HostSessionRouteDeleteParams = HostSessionRouteParams;

export type HostSessionParamsVerdict<P> = { ok: true; params: P } | { ok: false; reason: string };

/** The Worker script every session route of a self-hosted cell points at: `dy-gate-h-<cellId>`. */
export function hostSessionGateScriptNameFor(cellId: string): string {
  return `dy-gate-h-${cellId}`;
}

/** The session origin host of a cell: `cell-<label>-sess.<zone>`. */
export function hostSessionOriginHostFor(label: string, zone: string): string {
  return `cell-${label}-sess.${zone}`;
}

/** A site's session CIDR on a self-hosted cell (planning/62 §4.1): second octet 64-127, slot 0-127. */
export const SESSION_CIDR_RE = /^10\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.([0-9]|[1-9][0-9]|1[01][0-9]|12[0-7])\.0\/24$/;
/** The MariaDB grant host of that CIDR: the same with ".%" in place of ".0/24". */
export const SESSION_GRANT_HOST_RE = /^10\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.([0-9]|[1-9][0-9]|1[01][0-9]|12[0-7])\.%$/;

/** planning/62 §4.1: the site's session CIDR, 10.(64+N).<slot>.0/24, or null when N > 63 or the slot is out of range. */
export function sessionCidr(cellSubnet: string, slot: number): string | null {
  const match = HOST_SESSION_CELL_SUBNET_RE.exec(cellSubnet);
  if (match === null) {
    return null;
  }
  if (!isIntegerInRange(slot, HOST_SESSION_SLOT_MIN, HOST_SESSION_SLOT_MAX)) {
    return null;
  }
  const secondOctet = 64 + Number(match[1]);
  return `10.${secondOctet}.${slot}.0/24`;
}

/** planning/62 §4.1: the MariaDB grant host of the site's session CIDR, 10.(64+N).<slot>.%, or null. */
export function sessionGrantHost(cellSubnet: string, slot: number): string | null {
  const cidr = sessionCidr(cellSubnet, slot);
  if (cidr === null) {
    return null;
  }
  return cidr.slice(0, cidr.length - "0/24".length) + "%";
}

/** The fixed anchors: term .2, pma .3, staging .4, pwt .5, dev1 .6, dev2 .7, dev3 .8. */
export function hostSessionAnchorIpFor(sessionCidr: string, prefix: HostSessionPrefix): string {
  const networkBase = sessionCidr.slice(0, sessionCidr.length - "0/24".length);
  if (prefix === "term") {
    return `${networkBase}2`;
  }
  if (prefix === "pma") {
    return `${networkBase}3`;
  }
  if (prefix === "pwt") {
    return `${networkBase}5`;
  }
  if (prefix === "dev1") {
    return `${networkBase}6`;
  }
  if (prefix === "dev2") {
    return `${networkBase}7`;
  }
  if (prefix === "dev3") {
    return `${networkBase}8`;
  }
  return `${networkBase}4`;
}

function isIntegerInRange(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= minimum && value <= maximum;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checkSessionKeys(
  raw: unknown,
  required: readonly string[],
  optional: readonly string[],
): { ok: true; object: Record<string, unknown> } | { ok: false; reason: string } {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  for (const key of Object.keys(raw)) {
    if (!required.includes(key) && !optional.includes(key)) {
      return { ok: false, reason: `unknown param "${key}"` };
    }
  }
  for (const key of required) {
    if (!(key in raw)) {
      return { ok: false, reason: `missing param "${key}"` };
    }
  }
  return { ok: true, object: raw };
}

function isSessionDnsName(value: unknown): value is string {
  if (typeof value !== "string" || value.length > HOST_SESSION_DNS_NAME_MAX_LENGTH || !HOST_SESSION_DNS_NAME_RE.test(value)) {
    return false;
  }
  const allNumeric = value.split(".").every((label) => /^[0-9]+$/.test(label));
  return !allNumeric;
}

function isSessionHostAgentUrl(value: unknown): value is string {
  const scheme = "https://";
  if (typeof value !== "string" || !value.startsWith(scheme)) {
    return false;
  }
  return isSessionDnsName(value.slice(scheme.length));
}

/** Split `<prefix>-<slug>` into its prefix and slug, or null. No prefix is a prefix of another once "-" is added. */
export function splitHostSessionName(name: unknown): { prefix: HostSessionPrefix; slug: string } | null {
  if (typeof name !== "string") {
    return null;
  }
  // The gate and the route accept at most 49 characters, so a longer name could never be reached.
  if (name.length > HOST_SESSION_NAME_MAX_LENGTH) {
    return null;
  }
  for (const prefix of HOST_SESSION_PREFIXES) {
    const head = `${prefix}-`;
    if (!name.startsWith(head)) {
      continue;
    }
    const slug = name.slice(head.length);
    if (!HOST_SESSION_SLUG_RE.test(slug)) {
      return null;
    }
    if (isReservedHostSessionSlug(slug)) {
      return null;
    }
    return { prefix, slug };
  }
  return null;
}

/** True when `slug` is in the derived slot name space (starts with sg-, or ends in -staging or -dev1..3). */
function isReservedHostSessionSlug(slug: string): boolean {
  return slug.startsWith("sg-") || /-(staging|dev[123])$/.test(slug);
}

/**
 * The exact NFS export paths of each purpose (siteSessionNfsPathsFor), whether each must be read-only, and
 * whether it is required. The mount path in the container is always the path without HOST_SESSION_STORAGE_ROOT,
 * which is where Cloud Run mounts it.
 */
export function hostSessionNfsPathsFor(prefix: HostSessionPrefix, slug: string): { path: string; readOnly: boolean; required: boolean }[] {
  const sitesPath = `${HOST_SESSION_STORAGE_ROOT}/sites/${slug}`;
  const platformPath = `${HOST_SESSION_STORAGE_ROOT}/platform/${slug}`;
  const stagingPlatformPath = `${HOST_SESSION_STORAGE_ROOT}/platform/${derivedSlotNameFor(slug, "staging")}`;
  if (prefix === "term") {
    return [
      { path: sitesPath, readOnly: false, required: true },
      { path: platformPath, readOnly: false, required: true },
    ];
  }
  if (prefix === "pma") {
    return [
      { path: platformPath, readOnly: true, required: true },
      { path: stagingPlatformPath, readOnly: true, required: false },
    ];
  }
  // The Playwright runner (planning/65) reads the specs and writes the report under the site's own _private.
  // It gets no platform/<slug> mount, so it never sees the site's DB credentials.
  if (prefix === "pwt") {
    return [{ path: sitesPath, readOnly: false, required: true }];
  }
  // Each WordPress preview gets only its own slot's files and config, never another preview's DB credentials.
  return [
    { path: `${sitesPath}/${prefix}`, readOnly: false, required: true },
    { path: `${HOST_SESSION_STORAGE_ROOT}/platform/${derivedSlotNameFor(slug, prefix)}`, readOnly: true, required: true },
  ];
}

function targetVerdict(object: Record<string, unknown>): HostSessionParamsVerdict<HostContainerTargetParams> {
  const { cellId, hostAgentUrl } = object;
  if (typeof cellId !== "string" || !HOST_SESSION_CELL_ID_RE.test(cellId)) {
    return { ok: false, reason: "cellId must match ^[a-z0-9]{16,40}$" };
  }
  if (!isSessionHostAgentUrl(hostAgentUrl)) {
    return { ok: false, reason: "hostAgentUrl must be exactly https://<lowercase DNS host> (no path, port, query or user part)" };
  }
  return { ok: true, params: { cellId, hostAgentUrl } };
}

function cleanSessionEnv(value: unknown): { ok: true; env: HostSessionEnvVar[] } | { ok: false; reason: string } {
  if (!Array.isArray(value) || value.length > HOST_SESSION_ENV_MAX) {
    return { ok: false, reason: `env must be an array of 0-${HOST_SESSION_ENV_MAX} { name, value } entries` };
  }
  const clean: HostSessionEnvVar[] = [];
  const seenNames: string[] = [];
  for (const entry of value) {
    const keys = checkSessionKeys(entry, ["name", "value"], []);
    if (!keys.ok) {
      return { ok: false, reason: `each env entry must be exactly { name, value }: ${keys.reason}` };
    }
    const { name, value: entryValue } = keys.object;
    if (typeof name !== "string" || !HOST_SESSION_ENV_NAME_RE.test(name)) {
      return { ok: false, reason: "each env entry's name must be an environment-variable name" };
    }
    if (HOST_SESSION_RESERVED_ENV_NAMES.includes(name)) {
      return { ok: false, reason: `env must not set "${name}" (the host sets PORT; the host key travels only as sessionHostKey)` };
    }
    if (seenNames.includes(name)) {
      return { ok: false, reason: `env names "${name}" more than once` };
    }
    if (typeof entryValue !== "string" || entryValue.length > HOST_SESSION_ENV_VALUE_MAX_LENGTH) {
      return { ok: false, reason: `each env entry's value must be a string of at most ${HOST_SESSION_ENV_VALUE_MAX_LENGTH} characters` };
    }
    if (HOST_SESSION_ENV_VALUE_FORBIDDEN_RE.test(entryValue)) {
      return { ok: false, reason: `env "${name}" has a control character (NUL, CR, LF or another one) in its value` };
    }
    seenNames.push(name);
    clean.push({ name, value: entryValue });
  }
  return { ok: true, env: clean };
}

function cleanSessionVolumes(
  value: unknown,
  prefix: HostSessionPrefix,
  slug: string,
  fileServer: string,
): { ok: true; nfsVolumes: HostSessionNfsVolume[] } | { ok: false; reason: string } {
  const allowed = hostSessionNfsPathsFor(prefix, slug);
  const shapeRule =
    `a ${prefix}- session for "${slug}" mounts ${allowed.map((entry) => entry.path).join(" and ")} ` +
    `(each once, the optional one at most once) from ${fileServer}, each at its path without ${HOST_SESSION_STORAGE_ROOT}`;
  if (!Array.isArray(value) || value.length < 1 || value.length > HOST_SESSION_VOLUMES_MAX) {
    return { ok: false, reason: shapeRule };
  }
  const clean: HostSessionNfsVolume[] = [];
  const seenNames: string[] = [];
  const seenPaths: string[] = [];
  for (const entry of value) {
    const keys = checkSessionKeys(entry, ["name", "server", "path", "mountPath"], ["readOnly"]);
    if (!keys.ok) {
      return { ok: false, reason: `each nfsVolumes entry must be { name, server, path, mountPath, readOnly? }: ${keys.reason}` };
    }
    const { name, server, path, mountPath, readOnly } = keys.object;
    if (typeof name !== "string" || !HOST_SESSION_VOLUME_NAME_RE.test(name) || seenNames.includes(name)) {
      return { ok: false, reason: "each nfsVolumes entry's name must be a resource name, used once" };
    }
    if (server !== fileServer) {
      return { ok: false, reason: `each nfsVolumes entry's server must be ${fileServer}, the file node of the cell subnet` };
    }
    const rule = allowed.find((candidate) => candidate.path === path);
    if (typeof path !== "string" || rule === undefined || seenPaths.includes(path)) {
      return { ok: false, reason: shapeRule };
    }
    if (mountPath !== path.slice(HOST_SESSION_STORAGE_ROOT.length)) {
      return { ok: false, reason: shapeRule };
    }
    if (readOnly !== undefined && typeof readOnly !== "boolean") {
      return { ok: false, reason: "each nfsVolumes entry's readOnly, when present, must be a boolean" };
    }
    if (rule.readOnly && readOnly !== true) {
      return { ok: false, reason: `a ${prefix}- session must mount "${path}" read-only (readOnly: true)` };
    }
    seenNames.push(name);
    seenPaths.push(path);
    const volume: HostSessionNfsVolume = { name, server: fileServer, path, mountPath };
    if (readOnly !== undefined) {
      volume.readOnly = readOnly;
    }
    clean.push(volume);
  }
  for (const rule of allowed) {
    if (rule.required && !seenPaths.includes(rule.path)) {
      return { ok: false, reason: shapeRule };
    }
  }
  return { ok: true, nfsVolumes: clean };
}

/**
 * pma's staging server entry (hub#223 D3): the staging config volume is mounted exactly when the env carries both
 * staging names, with the exact values.
 */
function pmaStagingEntryReason(slug: string, env: HostSessionEnvVar[], nfsVolumes: HostSessionNfsVolume[]): string | null {
  const stagingSlotName = derivedSlotNameFor(slug, "staging");
  const stagingPlatformPath = `${HOST_SESSION_STORAGE_ROOT}/platform/${stagingSlotName}`;
  const mountsStaging = nfsVolumes.some((volume) => volume.path === stagingPlatformPath);
  const wpConfigEntry = env.find((entry) => entry.name === "DY_STAGING_WPCONFIG_REAL");
  const databaseEntry = env.find((entry) => entry.name === "DY_STAGING_DB_NAME");
  if (wpConfigEntry === undefined && databaseEntry === undefined && !mountsStaging) {
    return null;
  }
  const expectedWpConfig = `/platform/${stagingSlotName}/wp-config-real.php`;
  const expectedDatabase = `${slug.replace(/-/g, "_")}_staging`;
  const entryIsExact =
    wpConfigEntry !== undefined &&
    databaseEntry !== undefined &&
    wpConfigEntry.value === expectedWpConfig &&
    databaseEntry.value === expectedDatabase;
  if (!entryIsExact || !mountsStaging) {
    return (
      `a pma- session lists the staging DB only with all three: ${stagingPlatformPath} mounted read-only, ` +
      `DY_STAGING_WPCONFIG_REAL=${expectedWpConfig} and DY_STAGING_DB_NAME=${expectedDatabase}`
    );
  }
  return null;
}

export function validateHostContainerUpsertParams(raw: unknown): HostSessionParamsVerdict<HostContainerUpsertParams> {
  const required = ["cellId", "hostAgentUrl", "subnet", "slot", "name", "image", "cpu", "memory", "env", "nfsVolumes", "sessionHostKey", "specLabel"];
  const keys = checkSessionKeys(raw, required, []);
  if (!keys.ok) {
    return keys;
  }
  const target = targetVerdict(keys.object);
  if (!target.ok) {
    return target;
  }
  const { subnet, slot, name, image, cpu, memory, env, nfsVolumes, sessionHostKey, specLabel } = keys.object;
  if (typeof subnet !== "string" || !HOST_SESSION_CELL_SUBNET_RE.test(subnet)) {
    return { ok: false, reason: "subnet must be the cell subnet 10.40.N.0/24 with N 0-63 (a cell with N > 63 has no sessions)" };
  }
  if (!isIntegerInRange(slot, HOST_SESSION_SLOT_MIN, HOST_SESSION_SLOT_MAX)) {
    return { ok: false, reason: `slot must be the site's Run slot, an integer ${HOST_SESSION_SLOT_MIN}-${HOST_SESSION_SLOT_MAX}` };
  }
  const session = splitHostSessionName(name);
  if (session === null) {
    return { ok: false, reason: "name must be term-<slug>, pma-<slug>, staging-<slug>, pwt-<slug>, dev1-<slug>, dev2-<slug> or dev3-<slug> with a site slug" };
  }
  const imagePrefix = `${HOST_SESSION_IMAGE_REPO}/${HOST_SESSION_IMAGE_NAMES[session.prefix]}@sha256:`;
  if (typeof image !== "string" || !image.startsWith(imagePrefix) || !HOST_SESSION_IMAGE_DIGEST_RE.test(image.slice(imagePrefix.length))) {
    return { ok: false, reason: `a ${session.prefix}- session must run ${imagePrefix}<64 hex>` };
  }
  if (typeof cpu !== "string" || !HOST_SESSION_CPU_RE.test(cpu)) {
    return { ok: false, reason: 'cpu must be "1", "2", "4", "8" or a millicore value like "1000m"' };
  }
  if (typeof memory !== "string" || !HOST_SESSION_MEMORY_RE.test(memory)) {
    return { ok: false, reason: 'memory must be a whole number of Mi or Gi, e.g. "512Mi" or "2Gi"' };
  }
  const cleanEnv = cleanSessionEnv(env);
  if (!cleanEnv.ok) {
    return cleanEnv;
  }
  // The file node is .3 of the cell subnet (planning/58 §4.4); app also binds it to the file CellNode.privateIp.
  const fileServer = subnet.slice(0, subnet.length - "0/24".length) + "3";
  const cleanVolumes = cleanSessionVolumes(nfsVolumes, session.prefix, session.slug, fileServer);
  if (!cleanVolumes.ok) {
    return cleanVolumes;
  }
  if (session.prefix === "pma") {
    const stagingReason = pmaStagingEntryReason(session.slug, cleanEnv.env, cleanVolumes.nfsVolumes);
    if (stagingReason !== null) {
      return { ok: false, reason: stagingReason };
    }
  }
  // The rule only, never the value: this reason reaches the caller.
  if (typeof sessionHostKey !== "string" || !HOST_SESSION_HOST_KEY_RE.test(sessionHostKey)) {
    return { ok: false, reason: "sessionHostKey must be the session host key, 64 lowercase hex characters" };
  }
  if (typeof specLabel !== "string" || !HOST_SESSION_SPEC_LABEL_RE.test(specLabel)) {
    return { ok: false, reason: "specLabel must be 1-63 of lowercase letters, digits, underscores and hyphens" };
  }
  const params: HostContainerUpsertParams = {
    ...target.params,
    subnet,
    slot,
    name: name as string,
    image,
    cpu,
    memory,
    env: cleanEnv.env,
    nfsVolumes: cleanVolumes.nfsVolumes,
    sessionHostKey,
    specLabel,
  };
  return { ok: true, params };
}

function validateHostContainerNameOnly(raw: unknown): HostSessionParamsVerdict<HostContainerNameParams> {
  const keys = checkSessionKeys(raw, ["cellId", "hostAgentUrl", "name"], []);
  if (!keys.ok) {
    return keys;
  }
  const target = targetVerdict(keys.object);
  if (!target.ok) {
    return target;
  }
  if (splitHostSessionName(keys.object.name) === null) {
    return { ok: false, reason: "name must be term-<slug>, pma-<slug>, staging-<slug>, pwt-<slug>, dev1-<slug>, dev2-<slug> or dev3-<slug> with a site slug" };
  }
  return { ok: true, params: { ...target.params, name: keys.object.name as string } };
}

export function validateHostContainerGetParams(raw: unknown): HostSessionParamsVerdict<HostContainerGetParams> {
  return validateHostContainerNameOnly(raw);
}

export function validateHostContainerDeleteParams(raw: unknown): HostSessionParamsVerdict<HostContainerDeleteParams> {
  return validateHostContainerNameOnly(raw);
}

export function validateHostSessionGateDeployParams(raw: unknown): HostSessionParamsVerdict<HostSessionGateDeployParams> {
  const keys = checkSessionKeys(raw, ["cellId", "zone", "label", "sessionSecret", "keyVersion"], []);
  if (!keys.ok) {
    return keys;
  }
  const { cellId, zone, label, sessionSecret, keyVersion } = keys.object;
  if (typeof cellId !== "string" || !HOST_SESSION_CELL_ID_RE.test(cellId)) {
    return { ok: false, reason: "cellId must match ^[a-z0-9]{16,40}$" };
  }
  if (!isSessionDnsName(zone)) {
    return { ok: false, reason: "zone must be a lowercase DNS zone name" };
  }
  if (typeof label !== "string" || !HOST_SESSION_LABEL_RE.test(label)) {
    return { ok: false, reason: "label must match ^[a-z][a-z0-9-]{0,30}[a-z0-9]$" };
  }
  // The rule only, never the value: this reason reaches the caller.
  if (typeof sessionSecret !== "string" || !HOST_SESSION_SECRET_RE.test(sessionSecret)) {
    return { ok: false, reason: "sessionSecret must be exactly 64 lowercase hex characters (the cell's session secret)" };
  }
  if (!isIntegerInRange(keyVersion, 1, HOST_SESSION_KEY_VERSION_MAX)) {
    return { ok: false, reason: `keyVersion must be an integer from 1 to ${HOST_SESSION_KEY_VERSION_MAX}` };
  }
  if (!isSessionDnsName(hostSessionOriginHostFor(label, zone))) {
    return { ok: false, reason: "cell-<label>-sess.<zone> must be a DNS name of at most 253 characters" };
  }
  return { ok: true, params: { cellId, zone, label, sessionSecret, keyVersion } };
}

function validateHostSessionRouteParams(raw: unknown): HostSessionParamsVerdict<HostSessionRouteParams> {
  const keys = checkSessionKeys(raw, ["cellId", "zone", "host"], ["routeId"]);
  if (!keys.ok) {
    return keys;
  }
  const { cellId, zone, host, routeId } = keys.object;
  if (typeof cellId !== "string" || !HOST_SESSION_CELL_ID_RE.test(cellId)) {
    return { ok: false, reason: "cellId must match ^[a-z0-9]{16,40}$" };
  }
  if (!isSessionDnsName(zone)) {
    return { ok: false, reason: "zone must be a lowercase DNS zone name" };
  }
  const hostRule = `host must be exactly term-<slug>.${zone}, pma-<slug>.${zone}, staging-<slug>.${zone}, dev1-<slug>.${zone}, dev2-<slug>.${zone} or dev3-<slug>.${zone}`;
  if (!isSessionDnsName(host) || !host.endsWith(`.${zone}`)) {
    return { ok: false, reason: hostRule };
  }
  const label = host.slice(0, host.length - zone.length - 1);
  if (label.includes(".")) {
    return { ok: false, reason: hostRule };
  }
  const session = splitHostSessionName(label);
  // The Playwright runner (pwt) runs once and is never served: it has no host and no route (planning/65).
  if (session === null || session.prefix === "pwt") {
    return { ok: false, reason: hostRule };
  }
  if (routeId === undefined) {
    return { ok: true, params: { cellId, zone, host } };
  }
  if (typeof routeId !== "string" || !HOST_SESSION_ROUTE_ID_RE.test(routeId)) {
    return { ok: false, reason: "routeId must be a Workers route id (32 lowercase hex characters)" };
  }
  return { ok: true, params: { cellId, zone, host, routeId } };
}

export function validateHostSessionRouteUpsertParams(raw: unknown): HostSessionParamsVerdict<HostSessionRouteUpsertParams> {
  return validateHostSessionRouteParams(raw);
}

export function validateHostSessionRouteDeleteParams(raw: unknown): HostSessionParamsVerdict<HostSessionRouteDeleteParams> {
  return validateHostSessionRouteParams(raw);
}
// ── self-hosted session ops (hub#622): twin block end
