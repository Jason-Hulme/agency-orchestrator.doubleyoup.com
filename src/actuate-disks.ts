// agency-orchestrator#208 (hub#785) — see a cell node's disks, read the regional disk quota, and grow one
// disk in place. Three ops, all with the agency's own GCP_SERVICE_ACCOUNT_KEY (mintPinnedGcpAccessToken):
//
//   gcp-instance-disks-get  READ-ONLY. instances.get, then disks.get for each attached disk: name, boot flag,
//                           device name, type, size in GB and the names of the instances that use it.
//   gcp-disk-quota-get      READ-ONLY. regions.get and its quotas[]: the disk-type's regional GB quota
//                           (SSD_TOTAL_GB for pd-balanced and pd-ssd, DISKS_TOTAL_GB for pd-standard).
//   gcp-disk-resize         disks.get; refuse a disk that is not attached to the named instance in that zone;
//                           equal size => `unchanged` with no further call; smaller => refuse `not-larger`;
//                           recheck the regional quota and refuse before any write when the growth does not
//                           fit; else disks.resize and a bounded wait on the zone operation.
//
// FAIL CLOSED. A quota read that is missing, repeated or not a number is ok:false, never "zero in use" or
// "room to spare": the platform plans a grow from this answer. A disk type this Worker cannot map to a quota
// metric is refused for the same reason. Only GROW: Compute cannot shrink a persistent disk, and the op
// refuses a smaller size before it calls Google.
//
// IDEMPOTENT. A repeat of a finished resize reads the disk at the new size and answers `unchanged`.

import type { Env } from "./env.js";
import type {
  GcpDiskQuotaDiskType,
  GcpDiskQuotaGetParams,
  GcpDiskResizeParams,
  GcpInstanceDisksGetParams,
} from "./dispatch-params.js";
import {
  GCP_COMPUTE_API,
  gcpHeaders,
  googleErrorMessage,
  mintPinnedGcpAccessToken,
  waitForComputeOperation,
  type ComputeInsertResponse,
} from "./actuate.js";
import { parseZonalDiskUrl, regionOfZone } from "./actuate-hub58.js";
import { errorMessage } from "./util.js";

// ── Shared shapes ─────────────────────────────────────────────────────────────────────────────

/** The disk type as the result reports it: one of the three mapped types, or "other". */
export type ReportedDiskType = GcpDiskQuotaDiskType | "other";

/** The regional quota metric each disk type draws on. Fixed here, never a param. */
export const DISK_TYPE_QUOTA_METRIC: Record<GcpDiskQuotaDiskType, string> = {
  "pd-balanced": "SSD_TOTAL_GB",
  "pd-ssd": "SSD_TOTAL_GB",
  "pd-standard": "DISKS_TOTAL_GB",
};

/** One attached disk of an instance, as gcp-instance-disks-get reports it. */
export interface InstanceDiskEntry {
  name: string;
  boot: boolean;
  deviceName: string | null;
  /** The mapped type, or "other" for a type this Worker has no quota mapping for. */
  type: ReportedDiskType;
  /** The raw disk-type name Google reports (e.g. "pd-balanced", "hyperdisk-balanced"). */
  typeName: string;
  sizeGb: number;
  /** The names of the instances that use the disk. */
  users: string[];
}

/** The regional quota facts both gcp-disk-quota-get and a gcp-disk-resize refusal report. */
export interface DiskQuotaFacts {
  metric: string;
  region: string;
  limit: number;
  usage: number;
  /** limit - usage in whole GB, never below 0. */
  freeGb: number;
}

export type GcpInstanceDisksGetResult =
  | { ok: true; op: "gcp-instance-disks-get"; instanceName: string; disks: InstanceDiskEntry[] }
  | { ok: false; op: "gcp-instance-disks-get"; instanceName: string; detail: string };

export type GcpDiskQuotaGetResult =
  | ({ ok: true; op: "gcp-disk-quota-get"; diskType: GcpDiskQuotaDiskType } & DiskQuotaFacts)
  | { ok: false; op: "gcp-disk-quota-get"; region: string; diskType: string; detail: string };

/** Why gcp-disk-resize refused before it wrote anything. */
export type DiskResizeRefusal = "not-attached" | "not-larger" | "quota" | "unknown-disk-type";

export type GcpDiskResizeResult =
  | {
      ok: true;
      op: "gcp-disk-resize";
      instanceName: string;
      diskName: string;
      outcome: "resized" | "unchanged";
      oldSizeGb: number;
      newSizeGb: number;
    }
  | {
      ok: false;
      op: "gcp-disk-resize";
      instanceName: string;
      diskName: string;
      detail: string;
      /** Set when the op refused on purpose, before any write. */
      refusal?: DiskResizeRefusal;
      /** The disk's size as read, when the read got that far. */
      currentSizeGb?: number;
      /** Set with refusal "quota": the quota as read, and the largest size the free quota allows. */
      quota?: DiskQuotaFacts & { largestFittingSizeGb: number };
      /** True when Google accepted the resize but the bounded wait could not confirm it finished. */
      unconfirmed?: true;
    };

/** The disk fields these ops read. */
interface ComputeDiskResponse {
  name?: unknown;
  type?: unknown;
  sizeGb?: unknown;
  users?: unknown;
  error?: ComputeInsertResponse["error"];
}

/** The instance fields gcp-instance-disks-get reads. */
interface ComputeInstanceAttachedDisksResponse {
  disks?: unknown;
  error?: ComputeInsertResponse["error"];
}

/** One quotas[] entry of regions.get (the fields this file reads). */
interface ComputeRegionQuotaEntry {
  metric?: unknown;
  limit?: unknown;
  usage?: unknown;
}

interface ComputeRegionResponse {
  quotas?: unknown;
  error?: ComputeInsertResponse["error"];
}

/** An instance URL in a disk's `users[]`. Its grammar matches the validators', so no other shape is parsed. */
const ZONAL_INSTANCE_URL_RE =
  /^https:\/\/(?:www\.googleapis\.com|compute\.googleapis\.com)\/compute\/(?:v1|beta)\/projects\/([a-z][a-z0-9-]{4,28}[a-z0-9])\/zones\/([a-z]+-[a-z0-9]+-[a-z])\/instances\/([a-z]([-a-z0-9]{0,61}[a-z0-9])?)$/;

interface ComputeInstanceIdentity {
  project: string;
  zone: string;
  instance: string;
}

/** Parse an instance URL, or null when it is not one. PURE and exported for the unit tests. */
export function parseZonalInstanceUrl(value: unknown): ComputeInstanceIdentity | null {
  if (typeof value !== "string") {
    return null;
  }
  const match = ZONAL_INSTANCE_URL_RE.exec(value);
  if (match === null) {
    return null;
  }
  return { project: match[1] as string, zone: match[2] as string, instance: match[3] as string };
}

/** The last segment of a resource URL (".../diskTypes/pd-balanced" -> "pd-balanced"), or null. */
function lastUrlSegment(value: unknown): string | null {
  if (typeof value !== "string" || value.length === 0) {
    return null;
  }
  const last = value.slice(value.lastIndexOf("/") + 1);
  if (last.length === 0) {
    return null;
  }
  return last;
}

/** The mapped disk type of a raw type name: one of the three known types, or "other". */
export function reportedDiskTypeOf(typeName: string): ReportedDiskType {
  if (typeName === "pd-balanced" || typeName === "pd-ssd" || typeName === "pd-standard") {
    return typeName;
  }
  return "other";
}

/**
 * A disk's size in GB. Compute sends `sizeGb` as an int64 STRING ("10"); a plain integer is accepted too.
 * Anything else is null, so the caller fails closed instead of guessing a size.
 */
export function parseDiskSizeGb(value: unknown): number | null {
  if (typeof value === "number") {
    if (Number.isSafeInteger(value) && value > 0) {
      return value;
    }
    return null;
  }
  if (typeof value !== "string" || !/^[1-9][0-9]{0,15}$/.test(value)) {
    return null;
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    return null;
  }
  return parsed;
}

/** True when `value` is a finite number of at least 0: the only shape a GB quota limit or usage can have. */
function isQuotaFigure(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

// ── Shared reads ──────────────────────────────────────────────────────────────────────────────

type DiskReadOutcome =
  | { ok: true; disk: ComputeDiskResponse }
  | { ok: false; detail: string; notFound: boolean };

/** disks.get of one zonal disk. Every failure carries a detail; a 404 is flagged. */
async function readComputeDisk(input: {
  project: string;
  zone: string;
  disk: string;
  accessToken: string;
}): Promise<DiskReadOutcome> {
  const { project, zone, disk, accessToken } = input;
  const url =
    `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}` +
    `/zones/${encodeURIComponent(zone)}/disks/${encodeURIComponent(disk)}`;

  let response: Response;
  try {
    response = await fetch(url, { headers: gcpHeaders(accessToken) });
  } catch (err) {
    return { ok: false, notFound: false, detail: `could not reach Google Compute Engine to read disk "${disk}": ${errorMessage(err)}` };
  }
  const body = (await response.json().catch(() => null)) as ComputeDiskResponse | null;
  // The disk fields are typed loosely, so hand googleErrorMessage only the error part.
  const googleError = googleErrorMessage(body === null ? null : { error: body.error });

  if (response.status === 404) {
    return { ok: false, notFound: true, detail: `disk "${disk}" was not found in zone ${zone} of project "${project}".` };
  }
  if (response.status === 401 || response.status === 403) {
    return {
      ok: false,
      notFound: false,
      detail:
        `Google Cloud denied reading disk "${disk}" (HTTP ${response.status})${googleError} — the service ` +
        "account needs compute.disks.get on it.",
    };
  }
  if (!response.ok || body === null) {
    return { ok: false, notFound: false, detail: `reading disk "${disk}" failed with HTTP ${response.status}${googleError}.` };
  }
  if (body.error) {
    return { ok: false, notFound: false, detail: `reading disk "${disk}" returned a body-level error${googleError}.` };
  }
  return { ok: true, disk: body };
}

type DiskQuotaReadOutcome = ({ ok: true } & DiskQuotaFacts) | { ok: false; detail: string };

/**
 * The regional GB quota a disk type draws on, from regions.get quotas[]. Fails closed when the list is
 * missing, when the metric is listed zero times or more than once, or when its limit or usage is not a
 * number of at least 0.
 */
async function readRegionDiskQuota(input: {
  project: string;
  region: string;
  diskType: GcpDiskQuotaDiskType;
  accessToken: string;
}): Promise<DiskQuotaReadOutcome> {
  const { project, region, diskType, accessToken } = input;
  const metric = DISK_TYPE_QUOTA_METRIC[diskType];
  const url = `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}/regions/${encodeURIComponent(region)}`;

  let response: Response;
  try {
    response = await fetch(url, { headers: gcpHeaders(accessToken) });
  } catch (err) {
    return { ok: false, detail: `could not reach Google Compute Engine to read region ${region}: ${errorMessage(err)}` };
  }
  const body = (await response.json().catch(() => null)) as ComputeRegionResponse | null;

  if (response.status === 401 || response.status === 403) {
    return {
      ok: false,
      detail:
        `Google Cloud denied reading region ${region} of project "${project}" (HTTP ${response.status})${googleErrorMessage(body)} — ` +
        "the service account needs compute.regions.get (e.g. roles/compute.viewer).",
    };
  }
  if (!response.ok || body === null) {
    return { ok: false, detail: `reading region ${region} failed with HTTP ${response.status}${googleErrorMessage(body)}.` };
  }
  if (body.error) {
    return { ok: false, detail: `reading region ${region} returned a body-level error${googleErrorMessage(body)}.` };
  }
  if (!Array.isArray(body.quotas)) {
    return { ok: false, detail: `region ${region} answered without a quotas list, so its ${metric} usage is unknown.` };
  }

  const matching: ComputeRegionQuotaEntry[] = [];
  for (const entry of body.quotas as unknown[]) {
    if (typeof entry !== "object" || entry === null) {
      continue;
    }
    const quota = entry as ComputeRegionQuotaEntry;
    if (quota.metric === metric) {
      matching.push(quota);
    }
  }
  if (matching.length !== 1) {
    return {
      ok: false,
      detail: `region ${region} lists ${matching.length} ${metric} quota entries, not exactly one, so its disk quota cannot be read safely.`,
    };
  }
  const { limit, usage } = matching[0] as ComputeRegionQuotaEntry;
  if (!isQuotaFigure(limit) || !isQuotaFigure(usage)) {
    return {
      ok: false,
      detail: `region ${region}'s ${metric} quota entry does not carry a numeric limit and usage, so its disk quota cannot be read safely.`,
    };
  }

  // Whole GB, rounded down, and never negative (usage can sit above a lowered limit).
  let freeGb = Math.floor(limit - usage);
  if (freeGb < 0) {
    freeGb = 0;
  }
  return { ok: true, metric, region, limit, usage, freeGb };
}

// ── gcp-instance-disks-get ────────────────────────────────────────────────────────────────────

export async function readGcpInstanceDisks(params: GcpInstanceDisksGetParams, env: Env): Promise<GcpInstanceDisksGetResult> {
  const { project, zone, instance } = params;
  const failure = (detail: string): GcpInstanceDisksGetResult => ({
    ok: false,
    op: "gcp-instance-disks-get",
    instanceName: instance,
    detail,
  });

  const token = await mintPinnedGcpAccessToken(env, project);
  if (!token.ok) {
    return failure(token.detail);
  }
  const instanceUrl =
    `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}` +
    `/zones/${encodeURIComponent(zone)}/instances/${encodeURIComponent(instance)}`;

  let response: Response;
  try {
    response = await fetch(instanceUrl, { headers: gcpHeaders(token.accessToken) });
  } catch (err) {
    return failure(`could not reach Google Compute Engine to read instance "${instance}": ${errorMessage(err)}`);
  }
  const body = (await response.json().catch(() => null)) as ComputeInstanceAttachedDisksResponse | null;
  if (response.status === 404) {
    return failure(`instance "${instance}" was not found in zone ${zone} of project "${project}".`);
  }
  if (response.status === 401 || response.status === 403) {
    return failure(
      `Google Cloud denied reading instance "${instance}" (HTTP ${response.status})${googleErrorMessage(body)} — ` +
        "the service account needs compute.instances.get on it.",
    );
  }
  if (!response.ok || body === null) {
    return failure(`reading instance "${instance}" failed with HTTP ${response.status}${googleErrorMessage(body)}.`);
  }
  if (!Array.isArray(body.disks)) {
    return failure(`instance "${instance}" answered without a disks list.`);
  }

  const disks: InstanceDiskEntry[] = [];
  for (const attached of body.disks as unknown[]) {
    if (typeof attached !== "object" || attached === null) {
      return failure(`instance "${instance}" lists a disk entry that is not an object.`);
    }
    const attachedDisk = attached as { boot?: unknown; source?: unknown; deviceName?: unknown };
    // A regional disk or a disk in another project or zone is a shape cell nodes do not use. Refuse the
    // whole read rather than report a partial list the platform would plan from.
    const identity = parseZonalDiskUrl(attachedDisk.source);
    if (identity === null || identity.project !== project || identity.zone !== zone) {
      return failure(`instance "${instance}" has an attached disk that is not a zonal disk in its own project and zone.`);
    }

    const diskRead = await readComputeDisk({ project, zone, disk: identity.disk, accessToken: token.accessToken });
    if (!diskRead.ok) {
      return failure(diskRead.detail);
    }
    const typeName = lastUrlSegment(diskRead.disk.type);
    if (typeName === null) {
      return failure(`disk "${identity.disk}" answered without a disk type.`);
    }
    const sizeGb = parseDiskSizeGb(diskRead.disk.sizeGb);
    if (sizeGb === null) {
      return failure(`disk "${identity.disk}" answered without a whole-number sizeGb.`);
    }
    const users: string[] = [];
    if (Array.isArray(diskRead.disk.users)) {
      for (const userUrl of diskRead.disk.users as unknown[]) {
        const userName = lastUrlSegment(userUrl);
        if (userName !== null) {
          users.push(userName);
        }
      }
    }

    let deviceName: string | null = null;
    if (typeof attachedDisk.deviceName === "string" && attachedDisk.deviceName.length > 0) {
      deviceName = attachedDisk.deviceName;
    }
    disks.push({
      name: identity.disk,
      boot: attachedDisk.boot === true,
      deviceName,
      type: reportedDiskTypeOf(typeName),
      typeName,
      sizeGb,
      users,
    });
  }

  return { ok: true, op: "gcp-instance-disks-get", instanceName: instance, disks };
}

// ── gcp-disk-quota-get ────────────────────────────────────────────────────────────────────────

export async function readGcpDiskQuota(params: GcpDiskQuotaGetParams, env: Env): Promise<GcpDiskQuotaGetResult> {
  const { project, region, diskType } = params;
  const failure = (detail: string): GcpDiskQuotaGetResult => ({ ok: false, op: "gcp-disk-quota-get", region, diskType, detail });

  // The validator already refused any other type; map again here so the guard does not rest on it alone.
  if (!Object.prototype.hasOwnProperty.call(DISK_TYPE_QUOTA_METRIC, diskType)) {
    return failure(`disk type "${diskType}" has no known regional quota metric.`);
  }

  const token = await mintPinnedGcpAccessToken(env, project);
  if (!token.ok) {
    return failure(token.detail);
  }
  const quota = await readRegionDiskQuota({ project, region, diskType, accessToken: token.accessToken });
  if (!quota.ok) {
    return failure(quota.detail);
  }
  return {
    ok: true,
    op: "gcp-disk-quota-get",
    diskType,
    metric: quota.metric,
    region: quota.region,
    limit: quota.limit,
    usage: quota.usage,
    freeGb: quota.freeGb,
  };
}

// ── gcp-disk-resize ───────────────────────────────────────────────────────────────────────────

/** True when one of the disk's `users[]` is `instance` in the op's own project and zone. */
function diskIsAttachedTo(disk: ComputeDiskResponse, project: string, zone: string, instance: string): boolean {
  if (!Array.isArray(disk.users)) {
    return false;
  }
  for (const userUrl of disk.users as unknown[]) {
    const identity = parseZonalInstanceUrl(userUrl);
    if (identity === null) {
      continue;
    }
    if (identity.project === project && identity.zone === zone && identity.instance === instance) {
      return true;
    }
  }
  return false;
}

export async function actuateGcpDiskResize(params: GcpDiskResizeParams, env: Env): Promise<GcpDiskResizeResult> {
  const { project, zone, instance, disk, newSizeGb } = params;
  const base = { ok: false as const, op: "gcp-disk-resize" as const, instanceName: instance, diskName: disk };
  const failure = (detail: string): GcpDiskResizeResult => ({ ...base, detail });

  const token = await mintPinnedGcpAccessToken(env, project);
  if (!token.ok) {
    return failure(token.detail);
  }

  // 1. The disk as it is now. The attachment check uses Google's own users[], not the job's word.
  const diskRead = await readComputeDisk({ project, zone, disk, accessToken: token.accessToken });
  if (!diskRead.ok) {
    return failure(`${diskRead.detail} Nothing was resized.`);
  }
  if (!diskIsAttachedTo(diskRead.disk, project, zone, instance)) {
    return {
      ...base,
      refusal: "not-attached",
      detail: `refusing to resize: disk "${disk}" is not attached to instance "${instance}" in zone ${zone}.`,
    };
  }
  const currentSizeGb = parseDiskSizeGb(diskRead.disk.sizeGb);
  if (currentSizeGb === null) {
    return failure(`disk "${disk}" answered without a whole-number sizeGb, so its size is unknown. Nothing was resized.`);
  }

  // 2. Converge: the disk already has the asked size (a repeat after a lost answer lands here).
  if (newSizeGb === currentSizeGb) {
    return {
      ok: true,
      op: "gcp-disk-resize",
      instanceName: instance,
      diskName: disk,
      outcome: "unchanged",
      oldSizeGb: currentSizeGb,
      newSizeGb,
    };
  }
  if (newSizeGb < currentSizeGb) {
    return {
      ...base,
      refusal: "not-larger",
      currentSizeGb,
      detail: `refusing to resize: disk "${disk}" has ${currentSizeGb} GB and a persistent disk can only grow, not shrink to ${newSizeGb} GB.`,
    };
  }

  // 3. The regional quota, read again now: another grow or a new disk may have used it since the plan.
  const typeName = lastUrlSegment(diskRead.disk.type) ?? "";
  const reportedType = reportedDiskTypeOf(typeName);
  if (reportedType === "other") {
    return {
      ...base,
      refusal: "unknown-disk-type",
      currentSizeGb,
      detail: `refusing to resize: disk "${disk}" has type "${typeName}", which has no known regional quota metric.`,
    };
  }
  const region = regionOfZone(zone);
  const quota = await readRegionDiskQuota({ project, region, diskType: reportedType, accessToken: token.accessToken });
  if (!quota.ok) {
    return { ...base, currentSizeGb, detail: `${quota.detail} Nothing was resized.` };
  }
  const growthGb = newSizeGb - currentSizeGb;
  if (growthGb > quota.freeGb) {
    const largestFittingSizeGb = currentSizeGb + quota.freeGb;
    return {
      ...base,
      refusal: "quota",
      currentSizeGb,
      quota: {
        metric: quota.metric,
        region: quota.region,
        limit: quota.limit,
        usage: quota.usage,
        freeGb: quota.freeGb,
        largestFittingSizeGb,
      },
      detail:
        `refusing to resize: growing disk "${disk}" by ${growthGb} GB needs more than the ${quota.freeGb} GB free of ` +
        `${quota.metric} in ${region}. The largest size that fits is ${largestFittingSizeGb} GB.`,
    };
  }

  // 4. The resize, ONCE, then a bounded wait on its zone operation.
  const diskUrl =
    `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}` +
    `/zones/${encodeURIComponent(zone)}/disks/${encodeURIComponent(disk)}`;
  let response: Response;
  try {
    response = await fetch(`${diskUrl}/resize`, {
      method: "POST",
      headers: gcpHeaders(token.accessToken),
      // Compute's DisksResizeRequest takes sizeGb as an int64 string.
      body: JSON.stringify({ sizeGb: String(newSizeGb) }),
    });
  } catch (err) {
    return { ...base, currentSizeGb, detail: `could not reach Google Compute Engine to resize disk "${disk}": ${errorMessage(err)}` };
  }
  const body = (await response.json().catch(() => null)) as ComputeInsertResponse | null;
  if (response.status === 401 || response.status === 403) {
    return {
      ...base,
      currentSizeGb,
      detail:
        `Google Cloud denied resizing disk "${disk}" (HTTP ${response.status})${googleErrorMessage(body)} — the service ` +
        "account needs compute.disks.resize on it.",
    };
  }
  if (!response.ok) {
    return { ...base, currentSizeGb, detail: `resizing disk "${disk}" failed with HTTP ${response.status}${googleErrorMessage(body)}.` };
  }
  const operationName = body?.name;
  if (typeof operationName !== "string" || operationName.length === 0) {
    return {
      ...base,
      currentSizeGb,
      unconfirmed: true,
      detail: `Google accepted the resize of disk "${disk}" but returned no operation name — read the disk to confirm its size.`,
    };
  }

  const waitUrl =
    `${GCP_COMPUTE_API}/projects/${encodeURIComponent(project)}` +
    `/zones/${encodeURIComponent(zone)}/operations/${encodeURIComponent(operationName)}/wait`;
  const waited = await waitForComputeOperation({
    waitUrl,
    accessToken: token.accessToken,
    what: `disk "${disk}"`,
    verb: "resize",
    // A disk grow finishes in seconds. One zoneOperations.wait (held up to about two minutes) keeps this
    // sync op bounded; a caller that gets `unconfirmed` sends the same params again and converges.
    maxAttempts: 1,
  });
  if (!waited.ok) {
    if (waited.completed) {
      return { ...base, currentSizeGb, detail: waited.detail };
    }
    return { ...base, currentSizeGb, unconfirmed: true, detail: waited.detail };
  }

  return {
    ok: true,
    op: "gcp-disk-resize",
    instanceName: instance,
    diskName: disk,
    outcome: "resized",
    oldSizeGb: currentSizeGb,
    newSizeGb,
  };
}
