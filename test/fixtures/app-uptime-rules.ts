// COPY of app src/server/services/uptime-rules.ts at app commit 9edbe2e (app#1029). Test fixture only: the
// agency Worker's uptime reports are checked against app's own validator. Do not edit; copy again when app changes.
// app#1029 (doubleyoup#22) — the PURE rules of uptime monitoring: which host of a site is probed, why a site is
// not monitored, when a target change starts a new observation generation, how one observation moves the site's
// state, and what the portal shows. No DB, no network, so every rule is unit-tested on its own.
//
// The protocol these rules implement is docs/uptime-monitoring.md. The agency Worker runs the probes and keeps
// every sample; app keeps only the latest state and the outage incidents. The state rules:
//   - a successful first check of a generation establishes `up`;
//   - one failed check is `unconfirmed`;
//   - two consecutive failed SCHEDULED checks open one outage (`down`);
//   - one successful check closes it;
//   - a missing check breaks a failure streak (the next failure counts as the first again);
//   - after 15 minutes with no fresh check the portal shows `unknown`, and an open outage stays open.
//     Unknown is neither a recovery nor evidence of uptime.
//
// Run:  node --import tsx --test src/server/services/uptime-monitoring.test.ts

/** The Worker probes each monitored site once per 5-minute slot (slots start at a whole 5 minutes of UTC). */
export const UPTIME_SLOT_MS = 5 * 60 * 1000;

/** After this long with no fresh check the portal shows `unknown` (the issue's 15 minutes). */
export const UPTIME_STALE_AFTER_MS = 15 * 60 * 1000;

/** The Worker keeps individual checks for 24 hours, so a report older than that cannot be a real retry. */
export const UPTIME_REPORT_MAX_AGE_MS = 24 * 60 * 60 * 1000;

/** The most reports one POST may carry. */
export const UPTIME_REPORT_BATCH_MAX = 200;

/** The most redirect hosts a manifest entry lists (a site has few domains; this keeps one entry bounded). */
export const UPTIME_REDIRECT_HOSTS_MAX = 20;

/** Why a site is not monitored. Each one is shown to the user as written in UPTIME_REASON_TEXT. */
export type UptimeNotMonitoredReason =
  | "unsupported-no-cell"
  | "unsupported-no-agency"
  | "unsupported-host"
  | "no-host"
  | "provisioning"
  | "deleting"
  | "stopped"
  | "suspended"
  | "moved"
  | "deleted";

export const UPTIME_REASON_TEXT: Record<UptimeNotMonitoredReason, string> = {
  "unsupported-no-cell": "Unsupported: the site runs on the local platform, not on a cell, so no agency Worker can probe it.",
  "unsupported-no-agency": "Unsupported: the site's cell has no owning agency, so no agency Worker probes it.",
  "unsupported-host": "Unsupported: the site's production host is not a public HTTPS host name.",
  "no-host": "Not monitored: the site has no recorded production host yet.",
  provisioning: "Not monitored: the site is still being set up.",
  deleting: "Not monitored: the site is being deleted.",
  stopped: "Not monitored: the site's production environment is stopped.",
  suspended: "Not monitored: the site is suspended.",
  moved: "Not monitored on this cell: the site moved to another cell.",
  deleted: "Not monitored: the site was deleted.",
};

/** The facts of a site that decide its target. Read from the Site, Cell, Environment and Domain rows. */
export interface UptimeTargetInput {
  site: { id: string; cellId: string | null; billingSuspendActual: "live" | "suspended" };
  cell: { id: string; accountId: string | null; status: string } | null;
  production: { status: string; host: string } | null;
  /**
   * True when the production environment carries the delete marker (Environment.destroyingAt): the site delete tears
   * production down. A dev branch teardown marks only its own environment and leaves the site monitored.
   */
  productionDeleting: boolean;
  domains: Array<{ host: string; isPrimary: boolean; status: string }>;
  /** The site was monitored before (a later rebuild keeps it monitored instead of hiding it). */
  everMonitored: boolean;
}

export interface ComputedUptimeTarget {
  cellId: string | null;
  agencyAccountId: string | null;
  monitored: boolean;
  reason: UptimeNotMonitoredReason | null;
  host: string | null;
  redirectHosts: string[];
}

// A DNS name: 1-63-character labels of letters, digits and hyphens, an alphabetic top label, at most 253
// characters. An IP literal never matches (its top label is digits) and neither does a host with a port.
const PUBLIC_HOST_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Top labels that never resolve on the public internet (RFC 2606, RFC 6761, RFC 6762 and common private use).
const PRIVATE_TOP_LABELS = new Set([
  "localhost",
  "local",
  "internal",
  "test",
  "example",
  "invalid",
  "lan",
  "home",
  "corp",
  "intranet",
  "private",
  "arpa",
  "localdomain",
]);

/**
 * True when `host` is a public DNS name the Worker may probe over HTTPS on the default port. A literal IP, a
 * host with a port, a single label and a private-use top label are refused: such a target is `unsupported`,
 * never shown as healthy.
 */
export function isPublicMonitorableHost(host: string): boolean {
  const lowered = host.trim().toLowerCase();
  if (!PUBLIC_HOST_PATTERN.test(lowered)) {
    return false;
  }
  const labels = lowered.split(".");
  const topLabel = labels[labels.length - 1];
  if (PRIVATE_TOP_LABELS.has(topLabel)) {
    return false;
  }
  return true;
}

function notMonitored(
  input: UptimeTargetInput,
  reason: UptimeNotMonitoredReason,
): ComputedUptimeTarget {
  return {
    cellId: input.cell?.id ?? null,
    agencyAccountId: input.cell?.accountId ?? null,
    monitored: false,
    reason,
    host: null,
    redirectHosts: [],
  };
}

/**
 * The registered production host of a site: its active primary domain, else the recorded production
 * Environment.host. Never a host built from platform config: a site with neither has no host.
 */
export function registeredProductionHost(input: Pick<UptimeTargetInput, "domains" | "production">): string | null {
  for (const domain of input.domains) {
    if (domain.isPrimary && domain.status === "active") {
      return domain.host.trim().toLowerCase();
    }
  }
  if (input.production !== null && input.production.host.trim() !== "") {
    return input.production.host.trim().toLowerCase();
  }
  return null;
}

/** The same site's other HTTPS hosts a redirect may reach: its other active domains and its production host. */
export function sameSiteRedirectHosts(input: Pick<UptimeTargetInput, "domains" | "production">, mainHost: string): string[] {
  const hosts = new Set<string>();
  for (const domain of input.domains) {
    if (domain.status !== "active") continue;
    hosts.add(domain.host.trim().toLowerCase());
  }
  if (input.production !== null) {
    hosts.add(input.production.host.trim().toLowerCase());
  }
  hosts.delete(mainHost);
  const publicHosts: string[] = [];
  for (const host of [...hosts].sort()) {
    if (!isPublicMonitorableHost(host)) continue;
    publicHosts.push(host);
    if (publicHosts.length >= UPTIME_REDIRECT_HOSTS_MAX) break;
  }
  return publicHosts;
}

/**
 * The target of one site. A site that is being set up, deleted, stopped or suspended is not monitored, with
 * its reason. A running site is never dropped because of a failed check: health plays no part here. A rebuild
 * of a site that was monitored before (status provisioning or error again) keeps it monitored, so an outage
 * during a failed rebuild is still seen.
 */
export function computeUptimeTarget(input: UptimeTargetInput): ComputedUptimeTarget {
  if (input.site.cellId === null || input.cell === null) {
    return notMonitored(input, "unsupported-no-cell");
  }
  if (input.cell.accountId === null) {
    return notMonitored(input, "unsupported-no-agency");
  }
  if (input.productionDeleting || input.cell.status === "destroying") {
    return notMonitored(input, "deleting");
  }
  if (input.cell.status === "provisioning" || input.cell.status === "bare") {
    return notMonitored(input, "provisioning");
  }
  if (input.production === null) {
    return notMonitored(input, "provisioning");
  }
  if (input.production.status === "stopped") {
    return notMonitored(input, "stopped");
  }
  const settingUp = input.production.status === "provisioning" || input.production.status === "error";
  if (settingUp && !input.everMonitored) {
    return notMonitored(input, "provisioning");
  }
  if (input.site.billingSuspendActual === "suspended") {
    return notMonitored(input, "suspended");
  }

  const host = registeredProductionHost(input);
  if (host === null) {
    return notMonitored(input, "no-host");
  }
  if (!isPublicMonitorableHost(host)) {
    return notMonitored(input, "unsupported-host");
  }
  return {
    cellId: input.cell.id,
    agencyAccountId: input.cell.accountId,
    monitored: true,
    reason: null,
    host,
    redirectHosts: sameSiteRedirectHosts(input, host),
  };
}

/** The stored version facts of a target (an UptimeTarget row's subset). */
export interface StoredTargetVersion {
  cellId: string | null;
  agencyAccountId: string | null;
  monitored: boolean;
  reason: string | null;
  host: string | null;
  redirectHosts: string[];
  targetRevision: number;
  generation: number;
  generationRevision: number;
}

export interface TargetVersionChange {
  changed: boolean;
  targetRevision: number;
  generation: number;
  generationRevision: number;
  /** A new observation generation began: the observed state starts again from `pending`. */
  newGeneration: boolean;
  /** The open outage (if any) ends with this reason. Never `recovered`: a target change is not a recovery. */
  closeOpenIncidentAs: "target-changed" | "not-monitored" | null;
}

function sameHostList(first: string[], second: string[]): boolean {
  if (first.length !== second.length) return false;
  for (let index = 0; index < first.length; index += 1) {
    if (first[index] !== second[index]) return false;
  }
  return true;
}

/**
 * Decide the next revision and generation of a target. Any change raises the revision. A new host, a new cell
 * or a restart of monitoring starts a new generation: reports of the old generation are obsolete, and the new
 * one starts from `pending`, so a success on the new host is never read as a recovery of the old one. A change
 * of the redirect hosts alone keeps the generation.
 */
export function nextTargetVersion(previous: StoredTargetVersion | null, computed: ComputedUptimeTarget): TargetVersionChange {
  if (previous === null) {
    let generation = 0;
    if (computed.monitored) generation = 1;
    return {
      changed: true,
      targetRevision: 1,
      generation,
      generationRevision: 1,
      newGeneration: computed.monitored,
      closeOpenIncidentAs: null,
    };
  }

  const sameTarget =
    previous.cellId === computed.cellId &&
    previous.agencyAccountId === computed.agencyAccountId &&
    previous.monitored === computed.monitored &&
    previous.reason === computed.reason &&
    previous.host === computed.host &&
    sameHostList(previous.redirectHosts, computed.redirectHosts);
  if (sameTarget) {
    return {
      changed: false,
      targetRevision: previous.targetRevision,
      generation: previous.generation,
      generationRevision: previous.generationRevision,
      newGeneration: false,
      closeOpenIncidentAs: null,
    };
  }

  const targetRevision = previous.targetRevision + 1;
  const startsMonitoring = computed.monitored && !previous.monitored;
  const hostOrCellChanged = previous.host !== computed.host || previous.cellId !== computed.cellId;
  const newGeneration = computed.monitored && (startsMonitoring || hostOrCellChanged);

  let closeOpenIncidentAs: TargetVersionChange["closeOpenIncidentAs"] = null;
  if (!computed.monitored) {
    closeOpenIncidentAs = "not-monitored";
  } else if (newGeneration) {
    closeOpenIncidentAs = "target-changed";
  }

  let generation = previous.generation;
  let generationRevision = previous.generationRevision;
  if (newGeneration) {
    generation = previous.generation + 1;
    generationRevision = targetRevision;
  }
  return { changed: true, targetRevision, generation, generationRevision, newGeneration, closeOpenIncidentAs };
}

// ── Reports ──────────────────────────────────────────────────────────────────────────────────────────────

export type UptimeFailureCategory =
  | "http-status"
  | "dns"
  | "tls"
  | "connect"
  | "timeout"
  | "redirect"
  | "challenge"
  | "other";

export const UPTIME_FAILURE_CATEGORIES: readonly UptimeFailureCategory[] = [
  "http-status",
  "dns",
  "tls",
  "connect",
  "timeout",
  "redirect",
  "challenge",
  "other",
];

export const UPTIME_FAILURE_TEXT: Record<UptimeFailureCategory, string> = {
  "http-status": "the final response was not a 2xx status",
  dns: "the host name did not resolve",
  tls: "the TLS handshake failed",
  connect: "the connection failed",
  timeout: "no response headers within 10 seconds",
  redirect: "a redirect left the site's registered HTTPS hosts or went over 3 hops",
  challenge: "Cloudflare answered with a challenge page",
  other: "the check failed for another reason",
};

/** One validated check report of the Worker. */
export interface UptimeReport {
  siteId: string;
  targetRevision: number;
  generation: number;
  scheduledAt: Date;
  checkedAt: Date;
  outcome: "up" | "down";
  latencyMs: number | null;
  httpStatus: number | null;
  failureCategory: UptimeFailureCategory | null;
}

export type ReportVerdict = { ok: true; report: UptimeReport } | { ok: false; reason: string };

const ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const ISO_INSTANT_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const CLOCK_SKEW_MS = 2 * 60 * 1000;

/** True for a string id of the shape the platform uses (cuid, or a test fixture id). */
export function isUptimeId(value: unknown): value is string {
  return typeof value === "string" && ID_PATTERN.test(value);
}

function parseInstant(value: unknown): Date | null {
  if (typeof value !== "string" || !ISO_INSTANT_PATTERN.test(value)) return null;
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) return null;
  return new Date(milliseconds);
}

function isWholeNumberInRange(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= minimum && value <= maximum;
}

/**
 * Validate one report of the Worker. The identity of a report is (siteId, generation, scheduledAt): the
 * scheduled slot must sit on a whole 5 minutes of UTC, the check must start inside its slot, and the slot must
 * not be in the future or older than the Worker's 24-hour sample retention.
 */
export function validateUptimeReport(raw: unknown, now: Date): ReportVerdict {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "a report must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  if (!isUptimeId(record.siteId)) return { ok: false, reason: "siteId must be an id" };
  if (!isWholeNumberInRange(record.targetRevision, 1, 2_000_000_000)) {
    return { ok: false, reason: "targetRevision must be a whole number of at least 1" };
  }
  if (!isWholeNumberInRange(record.generation, 1, 2_000_000_000)) {
    return { ok: false, reason: "generation must be a whole number of at least 1" };
  }
  const scheduledAt = parseInstant(record.scheduledAt);
  if (scheduledAt === null || scheduledAt.getTime() % UPTIME_SLOT_MS !== 0) {
    return { ok: false, reason: "scheduledAt must be a UTC instant on a whole 5 minutes" };
  }
  const checkedAt = parseInstant(record.checkedAt);
  if (checkedAt === null) return { ok: false, reason: "checkedAt must be a UTC ISO instant" };
  const checkOffset = checkedAt.getTime() - scheduledAt.getTime();
  if (checkOffset < 0 || checkOffset >= UPTIME_SLOT_MS) {
    return { ok: false, reason: "checkedAt must fall inside the 5-minute slot of scheduledAt" };
  }
  if (checkedAt.getTime() > now.getTime() + CLOCK_SKEW_MS) {
    return { ok: false, reason: "checkedAt must not be in the future" };
  }
  if (scheduledAt.getTime() < now.getTime() - UPTIME_REPORT_MAX_AGE_MS) {
    return { ok: false, reason: "scheduledAt must not be older than 24 hours" };
  }
  const outcome = record.outcome;
  if (outcome !== "up" && outcome !== "down") return { ok: false, reason: "outcome must be up or down" };

  let latencyMs: number | null = null;
  if (record.latencyMs !== undefined && record.latencyMs !== null) {
    if (!isWholeNumberInRange(record.latencyMs, 0, 60_000)) {
      return { ok: false, reason: "latencyMs must be a whole number from 0 to 60000" };
    }
    latencyMs = record.latencyMs;
  }
  let httpStatus: number | null = null;
  if (record.httpStatus !== undefined && record.httpStatus !== null) {
    if (!isWholeNumberInRange(record.httpStatus, 100, 599)) {
      return { ok: false, reason: "httpStatus must be a whole number from 100 to 599" };
    }
    httpStatus = record.httpStatus;
  }

  let failureCategory: UptimeFailureCategory | null = null;
  if (outcome === "up") {
    if (record.failureCategory !== undefined && record.failureCategory !== null) {
      return { ok: false, reason: "a successful check carries no failureCategory" };
    }
    if (latencyMs === null) return { ok: false, reason: "a successful check needs latencyMs" };
    if (httpStatus === null || httpStatus < 200 || httpStatus > 299) {
      return { ok: false, reason: "a successful check needs a 2xx httpStatus" };
    }
  } else {
    const category = record.failureCategory;
    if (typeof category !== "string" || !(UPTIME_FAILURE_CATEGORIES as readonly string[]).includes(category)) {
      return { ok: false, reason: `a failed check needs failureCategory, one of ${UPTIME_FAILURE_CATEGORIES.join(", ")}` };
    }
    failureCategory = category as UptimeFailureCategory;
  }

  return {
    ok: true,
    report: {
      siteId: record.siteId,
      targetRevision: record.targetRevision,
      generation: record.generation,
      scheduledAt,
      checkedAt,
      outcome,
      latencyMs,
      httpStatus,
      failureCategory,
    },
  };
}

/** Why a well-formed report is not applied to the target. */
export type ReportFenceRefusal =
  | "unknown-site"
  | "wrong-cell"
  | "not-monitored"
  | "obsolete-generation"
  | "obsolete-revision"
  | "future-revision";

/**
 * Fence a report against the stored target: the site must be monitored on this cell for this agency, the
 * report must name the current generation, and its revision must lie inside that generation. Null = it passes.
 */
export function fenceUptimeReport(
  target: {
    cellId: string | null;
    agencyAccountId: string | null;
    monitored: boolean;
    targetRevision: number;
    generation: number;
    generationRevision: number;
  } | null,
  report: Pick<UptimeReport, "generation" | "targetRevision">,
  caller: { cellId: string; agencyAccountId: string; liveSiteCellId: string | null },
): ReportFenceRefusal | null {
  if (target === null) return "unknown-site";
  if (target.cellId !== caller.cellId) return "wrong-cell";
  if (target.agencyAccountId !== caller.agencyAccountId) return "wrong-cell";
  if (caller.liveSiteCellId !== caller.cellId) return "wrong-cell";
  if (!target.monitored) return "not-monitored";
  if (report.generation !== target.generation) return "obsolete-generation";
  if (report.targetRevision < target.generationRevision) return "obsolete-revision";
  if (report.targetRevision > target.targetRevision) return "future-revision";
  return null;
}

// ── Observation state ────────────────────────────────────────────────────────────────────────────────────

export type UptimeObservedState = "pending" | "up" | "unconfirmed" | "down";

/** The stored observation facts of one target (an UptimeTarget row's subset). */
export interface ObservationState {
  state: UptimeObservedState;
  lastScheduledAt: Date | null;
  consecutiveFailures: number;
  failureStreakSince: Date | null;
  upSince: Date | null;
  hasOpenIncident: boolean;
}

export type ObservationResult =
  | { kind: "duplicate" }
  | {
      kind: "applied";
      next: ObservationState;
      /** open: two consecutive failures confirmed an outage. close: a success ended it. extend: still down. */
      incident: "open" | "close" | "extend" | "none";
    };

/** The empty observation state a new generation starts from. */
export function initialObservationState(): ObservationState {
  return {
    state: "pending",
    lastScheduledAt: null,
    consecutiveFailures: 0,
    failureStreakSince: null,
    upSince: null,
    hasOpenIncident: false,
  };
}

/**
 * Apply one check to the state. A check whose slot is not newer than the last applied one is a duplicate or
 * an older report: it changes nothing (no failure count, no reopened incident, no second notice). Two failed
 * checks count as consecutive only when their slots are exactly one slot apart; a missing slot in between
 * starts the streak again.
 */
export function applyUptimeObservation(
  previous: ObservationState,
  check: { scheduledAt: Date; checkedAt: Date; outcome: "up" | "down" },
): ObservationResult {
  if (previous.lastScheduledAt !== null && check.scheduledAt.getTime() <= previous.lastScheduledAt.getTime()) {
    return { kind: "duplicate" };
  }

  if (check.outcome === "up") {
    let upSince = check.checkedAt;
    if (previous.state === "up" && previous.upSince !== null) {
      upSince = previous.upSince;
    }
    let incident: "close" | "none" = "none";
    if (previous.hasOpenIncident) incident = "close";
    return {
      kind: "applied",
      next: {
        state: "up",
        lastScheduledAt: check.scheduledAt,
        consecutiveFailures: 0,
        failureStreakSince: null,
        upSince,
        hasOpenIncident: false,
      },
      incident,
    };
  }

  let followsPreviousSlot = false;
  if (previous.lastScheduledAt !== null) {
    followsPreviousSlot = check.scheduledAt.getTime() - previous.lastScheduledAt.getTime() === UPTIME_SLOT_MS;
  }
  let consecutiveFailures = 1;
  let failureStreakSince = check.checkedAt;
  if (followsPreviousSlot && previous.consecutiveFailures > 0) {
    consecutiveFailures = previous.consecutiveFailures + 1;
    failureStreakSince = previous.failureStreakSince ?? check.checkedAt;
  }

  if (previous.hasOpenIncident) {
    return {
      kind: "applied",
      next: {
        state: "down",
        lastScheduledAt: check.scheduledAt,
        consecutiveFailures,
        failureStreakSince,
        upSince: null,
        hasOpenIncident: true,
      },
      incident: "extend",
    };
  }

  if (consecutiveFailures >= 2) {
    return {
      kind: "applied",
      next: {
        state: "down",
        lastScheduledAt: check.scheduledAt,
        consecutiveFailures,
        failureStreakSince,
        upSince: null,
        hasOpenIncident: true,
      },
      incident: "open",
    };
  }

  return {
    kind: "applied",
    next: {
      state: "unconfirmed",
      lastScheduledAt: check.scheduledAt,
      consecutiveFailures,
      failureStreakSince,
      upSince: null,
      hasOpenIncident: false,
    },
    incident: "none",
  };
}

// ── What the portal shows ────────────────────────────────────────────────────────────────────────────────

export type UptimeDisplayState =
  | "up"
  | "unconfirmed"
  | "down"
  | "unknown"
  | "pending"
  | "not-monitored"
  | "unsupported"
  | "awaiting-discovery";

export interface UptimeDisplay {
  state: UptimeDisplayState;
  label: string;
  detail: string;
  /** An outage is open. True also while the state is `unknown`: unknown never closes an outage. */
  outageOpen: boolean;
}

/**
 * The state the portal shows for one site. `unknown` wins over the stored state when the last check is more
 * than 15 minutes old; the open outage stays open and is still counted.
 */
export function uptimeDisplay(
  target: {
    monitored: boolean;
    reason: string | null;
    state: string;
    lastCheckedAt: Date | null;
    openIncidentId: string | null;
  } | null,
  siteCellId: string | null,
  now: Date,
): UptimeDisplay {
  if (target === null) {
    if (siteCellId === null) {
      return {
        state: "unsupported",
        label: "Unsupported",
        detail: UPTIME_REASON_TEXT["unsupported-no-cell"],
        outageOpen: false,
      };
    }
    return {
      state: "awaiting-discovery",
      label: "Waiting for discovery",
      detail: "The agency Worker has not picked this site up yet. No check has run, so nothing is known.",
      outageOpen: false,
    };
  }

  const outageOpen = target.openIncidentId !== null;
  if (!target.monitored) {
    const reason = (target.reason ?? "provisioning") as UptimeNotMonitoredReason;
    const detail = UPTIME_REASON_TEXT[reason] ?? "Not monitored.";
    if (reason.startsWith("unsupported")) {
      return { state: "unsupported", label: "Unsupported", detail, outageOpen: false };
    }
    return { state: "not-monitored", label: "Not monitored", detail, outageOpen: false };
  }

  if (target.lastCheckedAt === null) {
    return {
      state: "pending",
      label: "Not reporting yet",
      detail: "No check has been reported for the current host yet. This is not evidence of uptime.",
      outageOpen,
    };
  }

  const ageMs = now.getTime() - target.lastCheckedAt.getTime();
  if (ageMs > UPTIME_STALE_AFTER_MS) {
    const minutes = Math.floor(ageMs / 60_000);
    let detail = `No fresh check for ${minutes} minutes: a monitoring gap. Unknown is not uptime.`;
    if (outageOpen) {
      detail = `No fresh check for ${minutes} minutes: a monitoring gap. The outage stays open until a successful check.`;
    }
    return { state: "unknown", label: "Unknown", detail, outageOpen };
  }

  if (target.state === "down") {
    return { state: "down", label: "Down", detail: "Two or more consecutive scheduled checks failed.", outageOpen };
  }
  if (target.state === "unconfirmed") {
    return {
      state: "unconfirmed",
      label: "Failing (unconfirmed)",
      detail: "One check failed. A second consecutive failure opens an outage.",
      outageOpen,
    };
  }
  if (target.state === "up") {
    return { state: "up", label: "Up", detail: "The last scheduled check succeeded.", outageOpen };
  }
  return {
    state: "pending",
    label: "Not reporting yet",
    detail: "No check has been reported for the current host yet. This is not evidence of uptime.",
    outageOpen,
  };
}

/** A duration as the portal writes it: "42 min", "3 h 5 min", "2 d 4 h". */
export function formatUptimeDuration(milliseconds: number): string {
  const totalMinutes = Math.max(0, Math.floor(milliseconds / 60_000));
  if (totalMinutes < 60) return `${totalMinutes} min`;
  const totalHours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (totalHours < 24) return `${totalHours} h ${minutes} min`;
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  return `${days} d ${hours} h`;
}
