// hub#817 / planning/65 §12 — the PARAMS of the three Cloud Run Playwright-run ops (agency Worker side):
//   cloudrun-pwt-upsert, cloudrun-pwt-get, cloudrun-pwt-delete
// They create, read and delete ONE `pwt-<slug>` Cloud Run service in the agency's own project: one always-on
// instance that runs the site's Playwright specs once at start (planning/65 §12.2). The actuators are in actuate.ts.
//
// WHY A FILE OF ITS OWN. The live `cloudrun-service-*` twin block in dispatch-params.ts stays unchanged, because
// running cells use it (planning/65 §12.1). CLOUD_RUN_SESSION_SERVICE_PREFIXES does not gain `pwt`.
//
// ── TWIN of app's agency-dispatch-params-cloudrun-pwt.ts and the orchestrator's agency-dispatch-cloudrun-pwt.ts
// The block between the two markers below is the pinned twin of planning/65 §12.5. This repo is the source of the
// block and its hash: app (which refuses to sign what this side would reject) and the orchestrator copy it byte for
// byte, and each repo's suite pins its sha256 (test/cloudrun-pwt-ops.test.ts here). The header above the block may
// differ between the repos.
//
// THE NAMES FROM OUTSIDE THE BLOCK. SESSION_IMAGE_REPO (the platform's public session image repo) and
// isSiteRunSubnetNameForSlot (the Run subnet name of a slot) are this repo's own helpers in dispatch-params.ts, so
// the block repeats neither (planning/65 §12.5, as planning/62 §9.1 does for the slot name).

import { SESSION_IMAGE_REPO, isSiteRunSubnetNameForSlot } from "./dispatch-params.js";

// ── Cloud Run Playwright-run ops (hub#817): twin block start
/** The three op names of planning/65 §12.3. They match the other two twins exactly. */
export const CLOUDRUN_PWT_OPS = ["cloudrun-pwt-upsert", "cloudrun-pwt-get", "cloudrun-pwt-delete"] as const;
export type CloudRunPwtOp = (typeof CLOUDRUN_PWT_OPS)[number];

export type CloudRunPwtParamsVerdict<P> = { ok: true; params: P } | { ok: false; reason: string };

/** The service name prefix: `pwt-<slug>`, the same name as the self-hosted container (planning/65 §12.3). */
export const CLOUDRUN_PWT_SERVICE_PREFIX = "pwt";
/** The image name of the runner in the session image repo (planning/65 §2). */
export const CLOUDRUN_PWT_IMAGE_NAME = "dy-run-playwright";
/** The NFS export root on the file node. Equal to SITE_STORAGE_ROOT. */
export const CLOUDRUN_PWT_STORAGE_ROOT = "/srv/dy-storage";
/** The one NFS volume's name (planning/65 §12.5). */
export const CLOUDRUN_PWT_VOLUME_NAME = "sites";

/** Fixed policy, not params (planning/65 §12.5): 2 vCPU, 2 GiB and one instance. */
export const CLOUDRUN_PWT_CPU = "2";
export const CLOUDRUN_PWT_MEMORY = "2Gi";
export const CLOUDRUN_PWT_MAX_INSTANCES = 1;

export const CLOUDRUN_PWT_PROJECT_ID_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
export const CLOUDRUN_PWT_REGION_RE = /^[a-z]+-[a-z0-9]+$/;
export const CLOUDRUN_PWT_RESOURCE_NAME_RE = /^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
export const CLOUDRUN_PWT_RESOURCE_NAME_MAX_LENGTH = 63;
/** A site slug: [a-z0-9-], 1-46 chars, alphanumeric at both ends. */
export const CLOUDRUN_PWT_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,44}[a-z0-9])?$/;
/** The Cloud Run service name cap: `pwt-<slug>` is at most 49 characters. */
export const CLOUDRUN_PWT_SERVICE_NAME_MAX_LENGTH = 49;
export const CLOUDRUN_PWT_SLOT_MIN = 0;
export const CLOUDRUN_PWT_SLOT_MAX = 127;
export const CLOUDRUN_PWT_IMAGE_DIGEST_RE = /^[a-f0-9]{64}$/;
/** The orchestrator's dy-spec value: a GCP label value, the shared spec label grammar. */
export const CLOUDRUN_PWT_SPEC_LABEL_RE = /^[a-z0-9_-]{1,63}$/;
/** A private (RFC 1918) IPv4 literal. A public address would reach across the internet. */
export const CLOUDRUN_PWT_PRIVATE_IPV4_RE =
  /^(?:10(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2}|192\.168(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){2})$/;
/** A DNS host name of two or more labels, for BASE_URL. */
export const CLOUDRUN_PWT_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const CLOUDRUN_PWT_HOST_MAX_LENGTH = 253;
export const CLOUDRUN_PWT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The site uid range: the storage-tier tenant uids. RUN_AS_UID/RUN_AS_GID are never root or a system id. */
export const CLOUDRUN_PWT_UID_MIN = 100000;
export const CLOUDRUN_PWT_UID_MAX = 9999999;
export const CLOUDRUN_PWT_TIMEOUT_SECONDS_RE = /^[0-9]{1,5}$/;
export const CLOUDRUN_PWT_TIMEOUT_MIN_SECONDS = 60;
export const CLOUDRUN_PWT_TIMEOUT_MAX_SECONDS = 3600;
export const CLOUDRUN_PWT_ENV_VALUE_MAX_LENGTH = 32 * 1024;
/** A control character in an env value (C0, which holds NUL, CR and LF, and DEL): refused in every value. */
export const CLOUDRUN_PWT_ENV_VALUE_FORBIDDEN_RE = /[\x00-\x1f\x7f]/;
/** The env of planning/65 §4: these six are required, DY_SPECS is optional, and no other name is allowed. */
export const CLOUDRUN_PWT_REQUIRED_ENV_NAMES = ["RUN_AS_UID", "RUN_AS_GID", "DY_SLUG", "DY_RUN_ID", "BASE_URL", "DY_RUN_TIMEOUT_SECONDS"] as const;
export const CLOUDRUN_PWT_OPTIONAL_ENV_NAMES = ["DY_SPECS"] as const;

export interface CloudRunPwtEnvVar {
  name: string;
  value: string;
}
export interface CloudRunPwtNfsVolume {
  name: string;
  server: string;
  path: string;
  mountPath: string;
  readOnly: false;
}
export interface CloudRunPwtUpsertParams {
  project: string;
  region: string;
  serviceName: string;
  image: string;
  runServiceAccount: string;
  network: string;
  subnet: string;
  slot: number;
  env: CloudRunPwtEnvVar[];
  nfsVolumes: CloudRunPwtNfsVolume[];
  specLabel: string;
}
export interface CloudRunPwtRefParams {
  project: string;
  region: string;
  serviceName: string;
}
export type CloudRunPwtGetParams = CloudRunPwtRefParams;
export type CloudRunPwtDeleteParams = CloudRunPwtRefParams;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isIntegerInRange(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= minimum && value <= maximum;
}

function checkPwtKeys(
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

/** A slug in the name space of a derived slot (ends in -staging or -dev1..3, or starts with sg-) is no site's. */
function isReservedPwtSlug(slug: string): boolean {
  return slug.startsWith("sg-") || /-(staging|dev[123])$/.test(slug);
}

/** The site slug of a `pwt-<slug>` service name, or null when the name is not one. */
export function cloudRunPwtSlugOf(serviceName: unknown): string | null {
  if (typeof serviceName !== "string" || serviceName.length > CLOUDRUN_PWT_SERVICE_NAME_MAX_LENGTH) {
    return null;
  }
  const head = `${CLOUDRUN_PWT_SERVICE_PREFIX}-`;
  if (!serviceName.startsWith(head)) {
    return null;
  }
  const slug = serviceName.slice(head.length);
  if (!CLOUDRUN_PWT_SLUG_RE.test(slug) || isReservedPwtSlug(slug)) {
    return null;
  }
  return slug;
}

/** The project, region and serviceName rules that every op shares. Null when all three pass. */
function pwtRefReason(project: unknown, region: unknown, serviceName: unknown): string | null {
  if (typeof project !== "string" || !CLOUDRUN_PWT_PROJECT_ID_RE.test(project)) {
    return "project must be a GCP project id (6-30 of [a-z0-9-], a letter first, no hyphen last)";
  }
  if (typeof region !== "string" || region.length > CLOUDRUN_PWT_RESOURCE_NAME_MAX_LENGTH || !CLOUDRUN_PWT_REGION_RE.test(region)) {
    return "region must be a GCP region name (e.g. australia-southeast2)";
  }
  if (cloudRunPwtSlugOf(serviceName) === null) {
    return "serviceName must be pwt-<slug> with a site slug ([a-z0-9-], alphanumeric at both ends, at most 49 characters in all; not -staging, -dev1..3 or sg-)";
  }
  return null;
}

/** DY_SPECS: a comma list of relative spec paths: no empty entry, no leading /, no .. segment. */
function pwtSpecsReason(specs: string): string | null {
  for (const specPath of specs.split(",")) {
    if (specPath === "") {
      return "DY_SPECS has an empty entry";
    }
    if (specPath.startsWith("/")) {
      return "DY_SPECS paths must be relative, not start with /";
    }
    // A backslash is split as a separator too, so "..\\x" cannot slip past the segment check.
    const segments = specPath.split(/[\\/]/);
    if (segments.includes("..")) {
      return "DY_SPECS paths must not have a .. segment";
    }
  }
  return null;
}

/** BASE_URL: exactly https://<host>, no user part, port, path, query or fragment. app binds the host to the site. */
function pwtBaseUrlReason(baseUrl: string): string | null {
  const scheme = "https://";
  if (!baseUrl.startsWith(scheme)) {
    return "BASE_URL must be exactly https://<host> (http:// is refused)";
  }
  const host = baseUrl.slice(scheme.length);
  if (host.length > CLOUDRUN_PWT_HOST_MAX_LENGTH || !CLOUDRUN_PWT_HOST_RE.test(host)) {
    return "BASE_URL must be exactly https://<host>, with a DNS host and no user part, port, path, query or fragment";
  }
  return null;
}

/** The env of planning/65 §4: exactly the allowed names, each once, each by its rule. */
function pwtEnvVerdict(raw: unknown, slug: string): CloudRunPwtParamsVerdict<CloudRunPwtEnvVar[]> {
  if (!Array.isArray(raw)) {
    return { ok: false, reason: "env must be an array of { name, value }" };
  }
  const allowedNames: string[] = [...CLOUDRUN_PWT_REQUIRED_ENV_NAMES, ...CLOUDRUN_PWT_OPTIONAL_ENV_NAMES];
  const values = new Map<string, string>();
  const cleanEnv: CloudRunPwtEnvVar[] = [];
  for (const entry of raw) {
    const keys = checkPwtKeys(entry, ["name", "value"], []);
    if (!keys.ok) {
      return { ok: false, reason: `env entry: ${keys.reason}` };
    }
    const { name, value } = keys.object;
    if (typeof name !== "string" || !allowedNames.includes(name)) {
      return { ok: false, reason: `env name must be one of ${allowedNames.join(", ")}` };
    }
    if (values.has(name)) {
      return { ok: false, reason: `env name ${name} appears twice` };
    }
    if (typeof value !== "string" || value.length > CLOUDRUN_PWT_ENV_VALUE_MAX_LENGTH) {
      return { ok: false, reason: `env ${name} must be a string of at most ${CLOUDRUN_PWT_ENV_VALUE_MAX_LENGTH} characters` };
    }
    if (CLOUDRUN_PWT_ENV_VALUE_FORBIDDEN_RE.test(value)) {
      return { ok: false, reason: `env ${name} has a control character` };
    }
    values.set(name, value);
    cleanEnv.push({ name, value });
  }
  for (const name of CLOUDRUN_PWT_REQUIRED_ENV_NAMES) {
    if (!values.has(name)) {
      return { ok: false, reason: `env must set ${name} (required: ${CLOUDRUN_PWT_REQUIRED_ENV_NAMES.join(", ")})` };
    }
  }

  // RUN_AS_UID and RUN_AS_GID are both the site's uid (planning/65 §4); app binds the value to the site.
  const uidText = values.get("RUN_AS_UID") as string;
  const uidIsInteger = /^[1-9][0-9]{0,6}$/.test(uidText);
  if (!uidIsInteger || !isIntegerInRange(Number(uidText), CLOUDRUN_PWT_UID_MIN, CLOUDRUN_PWT_UID_MAX)) {
    return { ok: false, reason: `RUN_AS_UID must be a site uid: an integer from ${CLOUDRUN_PWT_UID_MIN} to ${CLOUDRUN_PWT_UID_MAX}` };
  }
  if (values.get("RUN_AS_GID") !== uidText) {
    return { ok: false, reason: "RUN_AS_GID must equal RUN_AS_UID (both are the site's uid)" };
  }
  if (values.get("DY_SLUG") !== slug) {
    return { ok: false, reason: `DY_SLUG must be "${slug}", the slug of serviceName` };
  }
  if (!CLOUDRUN_PWT_UUID_RE.test(values.get("DY_RUN_ID") as string)) {
    return { ok: false, reason: "DY_RUN_ID must be a UUID" };
  }
  const baseUrlReason = pwtBaseUrlReason(values.get("BASE_URL") as string);
  if (baseUrlReason !== null) {
    return { ok: false, reason: baseUrlReason };
  }
  const timeoutText = values.get("DY_RUN_TIMEOUT_SECONDS") as string;
  const timeoutIsWholeNumber = CLOUDRUN_PWT_TIMEOUT_SECONDS_RE.test(timeoutText);
  const timeoutInRange = isIntegerInRange(Number(timeoutText), CLOUDRUN_PWT_TIMEOUT_MIN_SECONDS, CLOUDRUN_PWT_TIMEOUT_MAX_SECONDS);
  if (!timeoutIsWholeNumber || !timeoutInRange) {
    return {
      ok: false,
      reason: `DY_RUN_TIMEOUT_SECONDS must be an integer from ${CLOUDRUN_PWT_TIMEOUT_MIN_SECONDS} to ${CLOUDRUN_PWT_TIMEOUT_MAX_SECONDS}`,
    };
  }
  const specs = values.get("DY_SPECS");
  if (specs !== undefined) {
    const specsReason = pwtSpecsReason(specs);
    if (specsReason !== null) {
      return { ok: false, reason: specsReason };
    }
  }
  return { ok: true, params: cleanEnv };
}

/** Exactly one NFS volume: the site's tree, read-write, at /sites/<slug> (planning/65 §4, §12.5). */
function pwtVolumesVerdict(raw: unknown, slug: string): CloudRunPwtParamsVerdict<CloudRunPwtNfsVolume[]> {
  if (!Array.isArray(raw) || raw.length !== 1) {
    return { ok: false, reason: "nfsVolumes must hold exactly one volume (the site's tree)" };
  }
  const keys = checkPwtKeys(raw[0], ["name", "server", "path", "mountPath"], ["readOnly"]);
  if (!keys.ok) {
    return { ok: false, reason: `nfsVolumes entry: ${keys.reason}` };
  }
  const { name, server, path, mountPath, readOnly } = keys.object;
  if (name !== CLOUDRUN_PWT_VOLUME_NAME) {
    return { ok: false, reason: `nfsVolumes name must be "${CLOUDRUN_PWT_VOLUME_NAME}"` };
  }
  if (typeof server !== "string" || !CLOUDRUN_PWT_PRIVATE_IPV4_RE.test(server)) {
    return { ok: false, reason: "nfsVolumes server must be a private (RFC 1918) IPv4 address" };
  }
  const expectedPath = `${CLOUDRUN_PWT_STORAGE_ROOT}/sites/${slug}`;
  if (path !== expectedPath) {
    return { ok: false, reason: `nfsVolumes path must be "${expectedPath}" (the slug of serviceName)` };
  }
  const expectedMountPath = `/sites/${slug}`;
  if (mountPath !== expectedMountPath) {
    return { ok: false, reason: `nfsVolumes mountPath must be "${expectedMountPath}" (the slug of serviceName)` };
  }
  if (readOnly !== undefined && readOnly !== false) {
    return { ok: false, reason: "nfsVolumes must be read-write: readOnly, when present, must be false" };
  }
  return { ok: true, params: [{ name: CLOUDRUN_PWT_VOLUME_NAME, server, path: expectedPath, mountPath: expectedMountPath, readOnly: false }] };
}

export function validateCloudRunPwtUpsertParams(raw: unknown): CloudRunPwtParamsVerdict<CloudRunPwtUpsertParams> {
  const keys = checkPwtKeys(
    raw,
    ["project", "region", "serviceName", "image", "runServiceAccount", "network", "subnet", "slot", "env", "nfsVolumes", "specLabel"],
    [],
  );
  if (!keys.ok) {
    return keys;
  }
  const { project, region, serviceName, image, runServiceAccount, network, subnet, slot, env, nfsVolumes, specLabel } = keys.object;
  const refReason = pwtRefReason(project, region, serviceName);
  if (refReason !== null) {
    return { ok: false, reason: refReason };
  }
  const cleanProject = project as string;
  const cleanRegion = region as string;
  const cleanServiceName = serviceName as string;
  const slug = cloudRunPwtSlugOf(cleanServiceName) as string;

  // The image is pinned to the platform's repo and the runner's image name; only the digest is the caller's.
  const expectedImagePrefix = `${SESSION_IMAGE_REPO}/${CLOUDRUN_PWT_IMAGE_NAME}@sha256:`;
  const imageHasPrefix = typeof image === "string" && image.startsWith(expectedImagePrefix);
  if (!imageHasPrefix || !CLOUDRUN_PWT_IMAGE_DIGEST_RE.test((image as string).slice(expectedImagePrefix.length))) {
    return { ok: false, reason: `image must be ${SESSION_IMAGE_REPO}/${CLOUDRUN_PWT_IMAGE_NAME}@sha256:<64 hex>` };
  }
  const expectedServiceAccount = `dy-run@${cleanProject}.iam.gserviceaccount.com`;
  if (runServiceAccount !== expectedServiceAccount) {
    return { ok: false, reason: `runServiceAccount must be exactly "${expectedServiceAccount}" (the cell's runtime identity)` };
  }
  if (typeof network !== "string" || !CLOUDRUN_PWT_RESOURCE_NAME_RE.test(network)) {
    return { ok: false, reason: "network must be a GCP resource name (the cell's own VPC)" };
  }
  if (!isIntegerInRange(slot, CLOUDRUN_PWT_SLOT_MIN, CLOUDRUN_PWT_SLOT_MAX)) {
    return { ok: false, reason: `slot must be the site's Run slot: an integer from ${CLOUDRUN_PWT_SLOT_MIN} to ${CLOUDRUN_PWT_SLOT_MAX}` };
  }
  if (!isSiteRunSubnetNameForSlot(subnet, slot)) {
    return { ok: false, reason: `subnet must be the site's own Run subnet for slot ${slot}` };
  }
  const envVerdict = pwtEnvVerdict(env, slug);
  if (!envVerdict.ok) {
    return envVerdict;
  }
  const volumesVerdict = pwtVolumesVerdict(nfsVolumes, slug);
  if (!volumesVerdict.ok) {
    return volumesVerdict;
  }
  if (typeof specLabel !== "string" || !CLOUDRUN_PWT_SPEC_LABEL_RE.test(specLabel)) {
    return { ok: false, reason: "specLabel must be a GCP label value: 1-63 of lowercase letters, digits, underscores and hyphens" };
  }

  // A FRESH object of only the known keys — never the caller's object.
  return {
    ok: true,
    params: {
      project: cleanProject,
      region: cleanRegion,
      serviceName: cleanServiceName,
      image: image as string,
      runServiceAccount: expectedServiceAccount,
      network,
      subnet,
      slot,
      env: envVerdict.params,
      nfsVolumes: volumesVerdict.params,
      specLabel,
    },
  };
}

function validateCloudRunPwtRefParams(raw: unknown): CloudRunPwtParamsVerdict<CloudRunPwtRefParams> {
  const keys = checkPwtKeys(raw, ["project", "region", "serviceName"], []);
  if (!keys.ok) {
    return keys;
  }
  const { project, region, serviceName } = keys.object;
  const refReason = pwtRefReason(project, region, serviceName);
  if (refReason !== null) {
    return { ok: false, reason: refReason };
  }
  return { ok: true, params: { project: project as string, region: region as string, serviceName: serviceName as string } };
}

export function validateCloudRunPwtGetParams(raw: unknown): CloudRunPwtParamsVerdict<CloudRunPwtGetParams> {
  return validateCloudRunPwtRefParams(raw);
}

export function validateCloudRunPwtDeleteParams(raw: unknown): CloudRunPwtParamsVerdict<CloudRunPwtDeleteParams> {
  return validateCloudRunPwtRefParams(raw);
}
// ── Cloud Run Playwright-run ops (hub#817): twin block end
