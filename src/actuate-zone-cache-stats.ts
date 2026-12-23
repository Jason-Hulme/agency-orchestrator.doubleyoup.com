import type { Env } from "./env.js";
import { readBodyCapped } from "./actuate.js";
import { configuredCustomHostnameZone } from "./actuate-custom-hostname.js";
import { isCustomHostnameFqdn } from "./dispatch-params-custom-hostname.js";
import {
  CACHE_STATS_HOUR_MS,
  CACHE_STATS_WINDOW_MS,
  type ZoneCacheStatsParams,
} from "./dispatch-params-zone-cache-stats.js";

const CLOUDFLARE_API = "https://api.cloudflare.com/client/v4";
const HOST_PAGE_SIZE = 10_000;
const ZONE_PAGE_SIZE = 50;
// Bound the in-memory aggregation as well as the number and size of API responses.
const MAX_HOSTS = 50_000;
// Leave room below the Worker's subrequest limit. Limits fail closed, never truncate a measurement.
const MAX_REQUESTS = 40;
const CACHE_STATS_HOURS = CACHE_STATS_WINDOW_MS / CACHE_STATS_HOUR_MS;
const REQUEST_TIMEOUT_MS = 10_000;
const COLLECTION_TIMEOUT_MS = 60_000;
const RESPONSE_MAX_BYTES = 8 * 1024 * 1024;
const ANALYTICS_SCOPE_HINT = "CF_DNS_API_TOKEN needs Zone → Analytics → Read on every selected zone.";

type FailureReason = "analytics-read-missing" | "collection-failed";
interface CollectionFailure {
  ok: false;
  reason: FailureReason;
  detail: string;
}

// Cloudflare cacheStatus values the breakdown reports on their own. Any other status goes into `other`.
export const CACHE_STATUS_KEYS = ["hit", "stale", "updating", "miss", "expired", "revalidated", "dynamic", "bypass", "other"] as const;
export type CacheStatusKey = (typeof CACHE_STATUS_KEYS)[number];
// The cached statuses: their sum is cached200.
const CACHED_STATUS_KEYS: readonly CacheStatusKey[] = ["hit", "stale", "updating"];
// Cloudflare adaptive counts are estimates, so a sum of several rows can differ from the count of one row that
// covers the same requests. Each summed key may be off by half a request.
const ROUNDING_TOLERANCE_PER_KEY = 0.5;

// Provisional schema (hub#53). Every key is a finite, non-negative adaptive count.
export type CacheStatusCounts = Record<CacheStatusKey, number>;

export interface HostCacheStats {
  host: string;
  pages200: number;
  cached200: number;
  // Optional: a consumer must accept a Worker that does not send it. Same population as pages200, split by
  // Cloudflare cacheStatus. The sum of all keys equals pages200 and hit + stale + updating equals cached200,
  // each within the rounding of the adaptive counts. A status that is not listed is counted under `other`.
  cacheStatusCounts?: CacheStatusCounts;
  // Origin (web node) work of every request to the host, not only counted pages.
  originRequests: number;
  // Exactly CACHE_STATS_HOURS values, hour 0 is the first hour of the window.
  originSecondsByHour: number[];
}

export type ZoneCacheStatsResult =
  | { ok: true; op: "zone-cache-stats"; windowStart: string; windowEnd: string; hosts: HostCacheStats[] }
  | (CollectionFailure & { op: "zone-cache-stats" });

export interface AnalyticsScopeReport {
  canReadAnalytics: boolean;
  reason?: FailureReason;
  detail: string;
}

interface RequestBudget {
  remaining: number;
  deadline: number;
}

function requestBudget(): RequestBudget {
  return { remaining: MAX_REQUESTS, deadline: Date.now() + COLLECTION_TIMEOUT_MS };
}

function failure(detail: string, reason: FailureReason = "collection-failed"): CollectionFailure {
  // Only locally authored messages reach this function; never echo Cloudflare bodies or exceptions.
  console.warn(`zone-cache-stats: ${reason}: ${detail}`);
  return { ok: false, reason, detail };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function cloudflareRead(
  path: string,
  token: string,
  budget: RequestBudget,
  query?: unknown,
): Promise<{ ok: true; body: unknown } | CollectionFailure> {
  if (budget.remaining <= 0 || Date.now() >= budget.deadline) {
    return failure("Cloudflare request or runtime budget exhausted; collection is incomplete.");
  }
  budget.remaining -= 1;
  let response: Response;
  try {
    response = await fetch(`${CLOUDFLARE_API}${path}`, {
      method: query === undefined ? "GET" : "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: query === undefined ? undefined : JSON.stringify(query),
      redirect: "manual",
      signal: AbortSignal.timeout(Math.min(REQUEST_TIMEOUT_MS, budget.deadline - Date.now())),
    });
  } catch {
    return failure("Cloudflare read could not be sent.");
  }
  if (response.status === 401 || response.status === 403) {
    await response.body?.cancel();
    if (path === "/graphql") {
      return failure(ANALYTICS_SCOPE_HINT, "analytics-read-missing");
    }
    return failure("Cloudflare denied zone discovery; check CF_DNS_API_TOKEN Zone → Zone → Read scope.");
  }
  if (!response.ok) {
    await response.body?.cancel();
    return failure(`Cloudflare read failed (HTTP ${response.status}).`);
  }
  const read = await readBodyCapped(response, RESPONSE_MAX_BYTES);
  if (!read.ok) {
    return failure("Cloudflare response could not be read within the response limit.");
  }
  let body: unknown;
  try {
    body = JSON.parse(read.text);
  } catch {
    return failure("Cloudflare returned invalid JSON.");
  }
  if (!isRecord(body)) {
    return failure("Cloudflare returned a malformed response.");
  }
  return { ok: true, body };
}

async function selectedZones(env: Env, token: string, budget: RequestBudget): Promise<{ ok: true; ids: string[] } | CollectionFailure> {
  let configuredZone: string | undefined;
  if (env.CF_CUSTOM_HOSTNAME_ZONE?.trim()) {
    const configured = configuredCustomHostnameZone(env);
    if ("error" in configured) {
      return failure("CF_CUSTOM_HOSTNAME_ZONE is invalid; zone discovery was not attempted.");
    }
    configuredZone = configured.zone;
  }
  const ids: string[] = [];
  const seen = new Set<string>();
  for (let page = 1; ; page += 1) {
    const parameters = new URLSearchParams({ per_page: String(ZONE_PAGE_SIZE), page: String(page) });
    if (configuredZone !== undefined) {
      parameters.set("name", configuredZone);
    }
    const response = await cloudflareRead(`/zones?${parameters}`, token, budget);
    if (!response.ok) {
      return response;
    }
    const body = response.body;
    if (!isRecord(body) || body.success !== true || !Array.isArray(body.result) || body.result.length > ZONE_PAGE_SIZE ||
        (body.errors !== undefined && (!Array.isArray(body.errors) || body.errors.length > 0))) {
      return failure("Cloudflare returned an invalid zone list.");
    }
    for (const zone of body.result) {
      if (!isRecord(zone) || typeof zone.id !== "string" || !/^[a-f0-9]{32}$/.test(zone.id) ||
          typeof zone.name !== "string" || !isCustomHostnameFqdn(zone.name) || seen.has(zone.id)) {
        return failure("Cloudflare zone discovery did not progress or returned a malformed zone.");
      }
      if (configuredZone !== undefined && zone.name !== configuredZone) {
        return failure("Cloudflare zone discovery returned a zone outside the configured scope.");
      }
      seen.add(zone.id);
      ids.push(zone.id);
    }
    if (body.result_info !== undefined) {
      const info = body.result_info;
      if (!isRecord(info) || info.page !== page || !Number.isInteger(info.total_pages) ||
          (info.total_pages as number) < page ||
          ((info.total_pages as number) > page && body.result.length !== ZONE_PAGE_SIZE)) {
        return failure("Cloudflare returned inconsistent zone pagination.");
      }
      if (info.total_pages === page) {
        break;
      }
    } else if (body.result.length < ZONE_PAGE_SIZE) {
      break;
    }
  }
  if (ids.length === 0 || (configuredZone !== undefined && ids.length !== 1)) {
    return failure("No unambiguous selected zone is visible to CF_DNS_API_TOKEN.");
  }
  return { ok: true, ids };
}

// The cached alias pages by host only.
interface HostPage {
  counts: Map<string, number>;
  nextCursor: string | null;
}

// The all alias has one row for each (host, cacheStatus), so it pages by that pair. Like OriginCursor, the
// raw values are kept as Cloudflare returned them, because Cloudflare orders on the raw value.
interface AllCursor {
  host: string;
  cacheStatus: string;
}

interface AllPage {
  totals: Map<string, CacheStatusCounts>;
  nextCursor: AllCursor | null;
}

interface OriginTotals {
  requests: number;
  secondsByHour: number[];
}

// The origin alias pages by (host, hour). The raw host is kept as Cloudflare returned it, because
// Cloudflare orders and filters on the raw value, not on the lower-cased one.
interface OriginCursor {
  host: string;
  hourMs: number;
}

interface OriginPage {
  totals: Map<string, OriginTotals>;
  nextCursor: OriginCursor | null;
}

// An alias that is absent has finished. "first" asks for the first page of the origin alias.
interface PageCursors {
  all?: "first" | AllCursor;
  cached?: string;
  origin?: "first" | OriginCursor;
}

interface AnalyticsPages {
  all?: AllPage;
  cached?: HostPage;
  origin?: OriginPage;
}

function emptyOriginTotals(): OriginTotals {
  return { requests: 0, secondsByHour: new Array<number>(CACHE_STATS_HOURS).fill(0) };
}

function emptyCacheStatusCounts(): CacheStatusCounts {
  return { hit: 0, stale: 0, updating: 0, miss: 0, expired: 0, revalidated: 0, dynamic: 0, bypass: 0, other: 0 };
}

function isListedCacheStatus(status: string): status is CacheStatusKey {
  return status !== "other" && (CACHE_STATUS_KEYS as readonly string[]).includes(status);
}

// A status that Cloudflare returns but the breakdown does not list is counted under `other`.
function cacheStatusKeyFor(status: string): CacheStatusKey {
  if (isListedCacheStatus(status)) {
    return status;
  }
  return "other";
}

function sumCacheStatusCounts(counts: CacheStatusCounts, keys: readonly CacheStatusKey[] = CACHE_STATUS_KEYS): number {
  let total = 0;
  for (const key of keys) {
    total += counts[key];
  }
  return total;
}

// Adds one breakdown to another. Returns false when a key or the sum is not a usable count.
function addCacheStatusCounts(target: CacheStatusCounts, addition: CacheStatusCounts): boolean {
  for (const key of CACHE_STATUS_KEYS) {
    target[key] += addition[key];
    if (!Number.isFinite(target[key]) || target[key] > Number.MAX_SAFE_INTEGER) {
      return false;
    }
  }
  const total = sumCacheStatusCounts(target);
  return Number.isFinite(total) && total <= Number.MAX_SAFE_INTEGER;
}

// Checks the documented shape of a host row. A host without the field is valid (a Worker that predates it).
function hasConsistentCacheStatusCounts(host: HostCacheStats): boolean {
  const counts = host.cacheStatusCounts;
  if (counts === undefined) {
    return true;
  }
  for (const key of CACHE_STATUS_KEYS) {
    const value = counts[key];
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
      return false;
    }
  }
  const totalDifference = Math.abs(sumCacheStatusCounts(counts) - host.pages200);
  if (totalDifference > ROUNDING_TOLERANCE_PER_KEY * CACHE_STATUS_KEYS.length) {
    return false;
  }
  const cachedDifference = Math.abs(sumCacheStatusCounts(counts, CACHED_STATUS_KEYS) - host.cached200);
  return cachedDifference <= ROUNDING_TOLERANCE_PER_KEY * CACHED_STATUS_KEYS.length;
}

// Adds one origin total to another. Returns false when the sum is not a usable measurement.
function addOriginTotals(target: OriginTotals, addition: OriginTotals): boolean {
  target.requests += addition.requests;
  if (!Number.isFinite(target.requests) || target.requests > Number.MAX_SAFE_INTEGER) {
    return false;
  }
  for (let hour = 0; hour < CACHE_STATS_HOURS; hour += 1) {
    target.secondsByHour[hour] += addition.secondsByHour[hour];
    if (!Number.isFinite(target.secondsByHour[hour])) {
      return false;
    }
  }
  return true;
}

function analyticsQuery(
  zoneId: string,
  windowStart: string,
  windowEnd: string,
  cursors: PageCursors,
  limit: number,
): { query: string; variables: Record<string, unknown> } {
  const declarations = ["$zoneTag: String!"];
  const fields: string[] = [];
  const variables: Record<string, unknown> = { zoneTag: zoneId };
  for (const alias of ["all", "cached"] as const) {
    const cursor = cursors[alias];
    if (cursor === undefined) {
      continue;
    }
    declarations.push(`$${alias}Filter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject!`);
    const filter: Record<string, unknown> = {
      datetime_geq: windowStart,
      datetime_lt: windowEnd,
      requestSource: "eyeball",
      edgeResponseContentTypeName: "html",
      edgeResponseStatus: 200,
      // Editor requests under /wp-admin/ are never cached, so counting them would lower the figure without saying anything about the cache.
      clientRequestPath_notlike: "/wp-admin/%",
      // The Uptime Kuma monitor uses a cache buster, so its requests never come from the cache.
      userAgent_notlike: "%Uptime-Kuma%",
    };
    if (alias === "cached") {
      filter.cacheStatus_in = ["hit", "stale", "updating"];
    }
    variables[`${alias}Filter`] = filter;
    if (alias === "all") {
      // The cache status is a dimension of the same query, so the breakdown costs no extra request.
      // A page can end in the middle of a host, so the next page starts at that host again
      // and readAllPage skips the rows it has already counted.
      if (typeof cursor === "object") {
        filter.clientRequestHTTPHost_geq = cursor.host;
      }
      fields.push(`all: httpRequestsAdaptiveGroups(limit: ${limit}, orderBy: [clientRequestHTTPHost_ASC, cacheStatus_ASC], filter: $allFilter) {
      count
      dimensions { clientRequestHTTPHost cacheStatus }
    }`);
      continue;
    }
    if (cursor !== "") {
      filter.clientRequestHTTPHost_gt = cursor;
    }
    fields.push(`cached: httpRequestsAdaptiveGroups(limit: ${limit}, orderBy: [clientRequestHTTPHost_ASC], filter: $cachedFilter) {
      count
      dimensions { clientRequestHTTPHost }
    }`);
  }
  const originCursor = cursors.origin;
  if (originCursor !== undefined) {
    declarations.push("$originFilter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject!");
    // Deliberately no requestSource, content type, status, path, user agent or cache status filter:
    // all origin work is load, from editors, admin-ajax, wp-json, monitors and bots alike.
    const originFilter: Record<string, unknown> = {
      datetime_geq: windowStart,
      datetime_lt: windowEnd,
      originResponseDurationMs_gt: 0,
    };
    if (originCursor !== "first") {
      // A page can end in the middle of a host, so the next page starts at that host again
      // and readOriginPage skips the rows it has already counted.
      originFilter.clientRequestHTTPHost_geq = originCursor.host;
    }
    variables.originFilter = originFilter;
    fields.push(`origin: httpRequestsAdaptiveGroups(limit: ${limit}, orderBy: [clientRequestHTTPHost_ASC, datetimeHour_ASC], filter: $originFilter) {
      count
      avg { originResponseDurationMs }
      dimensions { clientRequestHTTPHost datetimeHour }
    }`);
  }
  return {
    query: `query ZoneCacheStats(${declarations.join(", ")}) {
      viewer { zones(filter: {zoneTag: $zoneTag}) { ${fields.join("\n")} } }
    }`,
    variables,
  };
}

function readHostPage(raw: unknown, cursor: string, limit: number): HostPage | CollectionFailure {
  if (!Array.isArray(raw) || raw.length > limit) {
    return failure("Cloudflare returned an invalid analytics host page.");
  }
  const counts = new Map<string, number>();
  let previousHost = cursor;
  for (const row of raw) {
    if (!isRecord(row) || !isRecord(row.dimensions) || typeof row.dimensions.clientRequestHTTPHost !== "string" ||
        typeof row.count !== "number" || !Number.isFinite(row.count) || row.count < 0 || row.count > Number.MAX_SAFE_INTEGER) {
      return failure("Cloudflare returned a malformed host or request count.");
    }
    const host = row.dimensions.clientRequestHTTPHost;
    if (host.length === 0 || host.length > 320 || host <= previousHost) {
      return failure("Cloudflare analytics host pagination did not progress.");
    }
    previousHost = host;
    // Bot probes can carry ports or IP literals. They are not site hosts and must not leave the Worker.
    if (host.includes(":") || /^\d+(?:\.\d+){3}$/.test(host)) {
      continue;
    }
    if (!isCustomHostnameFqdn(host.toLowerCase())) {
      return failure("Cloudflare returned an invalid analytics hostname.");
    }
    const normalizedHost = host.toLowerCase();
    const total = (counts.get(normalizedHost) ?? 0) + row.count;
    if (!Number.isFinite(total) || total > Number.MAX_SAFE_INTEGER) {
      return failure("Normalized request counts are unusable.");
    }
    counts.set(normalizedHost, total);
  }
  let nextCursor: string | null = null;
  if (raw.length === limit) {
    nextCursor = previousHost;
  }
  return { counts, nextCursor };
}

// Orders two (host, cacheStatus) positions: negative when left is first, 0 when equal, positive when left is later.
function compareAllPosition(left: AllCursor, right: AllCursor): number {
  if (left.host < right.host) {
    return -1;
  }
  if (left.host > right.host) {
    return 1;
  }
  if (left.cacheStatus < right.cacheStatus) {
    return -1;
  }
  if (left.cacheStatus > right.cacheStatus) {
    return 1;
  }
  return 0;
}

function readAllPage(raw: unknown, cursor: "first" | AllCursor, limit: number): AllPage | CollectionFailure {
  if (!Array.isArray(raw) || raw.length > limit) {
    return failure("Cloudflare returned an invalid analytics host page.");
  }
  const totals = new Map<string, CacheStatusCounts>();
  let previousPosition: AllCursor | null = null;
  for (const row of raw) {
    if (!isRecord(row) || !isRecord(row.dimensions) || typeof row.dimensions.clientRequestHTTPHost !== "string" ||
        typeof row.dimensions.cacheStatus !== "string" ||
        typeof row.count !== "number" || !Number.isFinite(row.count) || row.count < 0 || row.count > Number.MAX_SAFE_INTEGER) {
      return failure("Cloudflare returned a malformed host or request count.");
    }
    const host = row.dimensions.clientRequestHTTPHost;
    const cacheStatus = row.dimensions.cacheStatus;
    if (host.length === 0 || host.length > 320 || cacheStatus.length > 64) {
      return failure("Cloudflare analytics host pagination did not progress.");
    }
    const position: AllCursor = { host, cacheStatus };
    if (previousPosition !== null && compareAllPosition(position, previousPosition) <= 0) {
      return failure("Cloudflare analytics host pagination did not progress.");
    }
    previousPosition = position;
    if (cursor !== "first") {
      if (host < cursor.host) {
        return failure("Cloudflare analytics host pagination did not progress.");
      }
      // The page starts at the cursor host again. Rows at or before the cursor are already counted.
      if (compareAllPosition(position, cursor) <= 0) {
        continue;
      }
    }
    // Bot probes can carry ports or IP literals. They are not site hosts and must not leave the Worker.
    if (host.includes(":") || /^\d+(?:\.\d+){3}$/.test(host)) {
      continue;
    }
    if (!isCustomHostnameFqdn(host.toLowerCase())) {
      return failure("Cloudflare returned an invalid analytics hostname.");
    }
    const normalizedHost = host.toLowerCase();
    let hostTotals = totals.get(normalizedHost);
    if (hostTotals === undefined) {
      hostTotals = emptyCacheStatusCounts();
      totals.set(normalizedHost, hostTotals);
    }
    const key = cacheStatusKeyFor(cacheStatus);
    hostTotals[key] += row.count;
    if (!Number.isFinite(hostTotals[key]) || hostTotals[key] > Number.MAX_SAFE_INTEGER) {
      return failure("Normalized request counts are unusable.");
    }
  }
  let nextCursor: AllCursor | null = null;
  if (raw.length === limit && previousPosition !== null) {
    // A full page that ends at or before the cursor would ask for the same page again.
    if (cursor !== "first" && compareAllPosition(previousPosition, cursor) <= 0) {
      return failure("Cloudflare analytics host pagination did not progress.");
    }
    nextCursor = previousPosition;
  }
  return { totals, nextCursor };
}

// Orders two (host, hour) positions: negative when left is first, 0 when equal, positive when left is later.
function compareOriginPosition(left: OriginCursor, right: OriginCursor): number {
  if (left.host < right.host) {
    return -1;
  }
  if (left.host > right.host) {
    return 1;
  }
  return left.hourMs - right.hourMs;
}

function readOriginPage(
  raw: unknown,
  cursor: "first" | OriginCursor,
  limit: number,
  windowStartMs: number,
): OriginPage | CollectionFailure {
  if (!Array.isArray(raw) || raw.length > limit) {
    return failure("Cloudflare returned an invalid analytics origin page.");
  }
  const totals = new Map<string, OriginTotals>();
  let previousPosition: OriginCursor | null = null;
  for (const row of raw) {
    if (!isRecord(row) || !isRecord(row.dimensions) || typeof row.dimensions.clientRequestHTTPHost !== "string" ||
        typeof row.dimensions.datetimeHour !== "string" || !isRecord(row.avg) ||
        typeof row.count !== "number" || !Number.isFinite(row.count) || row.count < 0 || row.count > Number.MAX_SAFE_INTEGER ||
        typeof row.avg.originResponseDurationMs !== "number" || !Number.isFinite(row.avg.originResponseDurationMs) ||
        row.avg.originResponseDurationMs < 0) {
      return failure("Cloudflare returned a malformed origin row.");
    }
    const host = row.dimensions.clientRequestHTTPHost;
    if (host.length === 0 || host.length > 320) {
      return failure("Cloudflare returned an invalid analytics hostname.");
    }
    const hourMs = Date.parse(row.dimensions.datetimeHour);
    const hourIndex = (hourMs - windowStartMs) / CACHE_STATS_HOUR_MS;
    if (!Number.isInteger(hourIndex) || hourIndex < 0 || hourIndex >= CACHE_STATS_HOURS) {
      return failure("Cloudflare returned an origin hour outside the window.");
    }
    const position: OriginCursor = { host, hourMs };
    if (previousPosition !== null && compareOriginPosition(position, previousPosition) <= 0) {
      return failure("Cloudflare analytics origin pagination did not progress.");
    }
    previousPosition = position;
    if (cursor !== "first") {
      const againstCursor = compareOriginPosition(position, cursor);
      if (host < cursor.host) {
        return failure("Cloudflare analytics origin pagination did not progress.");
      }
      // The page starts at the cursor host again. Rows at or before the cursor are already counted.
      if (againstCursor <= 0) {
        continue;
      }
    }
    // Bot probes can carry ports or IP literals. They are not site hosts and must not leave the Worker.
    if (host.includes(":") || /^\d+(?:\.\d+){3}$/.test(host)) {
      continue;
    }
    if (!isCustomHostnameFqdn(host.toLowerCase())) {
      return failure("Cloudflare returned an invalid analytics hostname.");
    }
    const normalizedHost = host.toLowerCase();
    const rowTotals = emptyOriginTotals();
    rowTotals.requests = row.count;
    rowTotals.secondsByHour[hourIndex] = row.count * row.avg.originResponseDurationMs / 1000;
    let hostTotals = totals.get(normalizedHost);
    if (hostTotals === undefined) {
      hostTotals = emptyOriginTotals();
      totals.set(normalizedHost, hostTotals);
    }
    if (!addOriginTotals(hostTotals, rowTotals)) {
      return failure("Normalized origin totals are unusable.");
    }
  }
  let nextCursor: OriginCursor | null = null;
  if (raw.length === limit && previousPosition !== null) {
    // A full page that ends at or before the cursor would ask for the same page again.
    if (cursor !== "first" && compareOriginPosition(previousPosition, cursor) <= 0) {
      return failure("Cloudflare analytics origin pagination did not progress.");
    }
    nextCursor = previousPosition;
  }
  return { totals, nextCursor };
}

async function analyticsPage(
  token: string,
  zoneId: string,
  windowStart: string,
  windowEnd: string,
  cursors: PageCursors,
  limit: number,
  budget: RequestBudget,
): Promise<{ ok: true; pages: AnalyticsPages } | CollectionFailure> {
  const response = await cloudflareRead("/graphql", token, budget, analyticsQuery(zoneId, windowStart, windowEnd, cursors, limit));
  if (!response.ok) {
    return response;
  }
  const body = response.body;
  if (!isRecord(body)) {
    return failure("Cloudflare returned a malformed analytics response.");
  }
  if (body.errors !== undefined && body.errors !== null) {
    if (!Array.isArray(body.errors)) {
      return failure("Cloudflare returned malformed GraphQL errors.");
    }
    if (body.errors.length > 0) {
      const denied = body.errors.some((error: unknown) => isRecord(error) && typeof error.message === "string" &&
        /not authorized|unauthorized|forbidden|permission|access denied|does not have access/i.test(error.message));
      if (denied) {
        return failure(ANALYTICS_SCOPE_HINT, "analytics-read-missing");
      }
      return failure("Cloudflare GraphQL reported errors; collection is incomplete.");
    }
  }
  const data = body.data;
  if (!isRecord(data) || !isRecord(data.viewer) || !Array.isArray(data.viewer.zones) || data.viewer.zones.length !== 1) {
    return failure("The selected analytics zone is unavailable.");
  }
  const zone = data.viewer.zones[0];
  if (!isRecord(zone)) {
    return failure("Cloudflare returned an invalid analytics zone.");
  }
  const pages: AnalyticsPages = {};
  const allCursor = cursors.all;
  if (allCursor !== undefined) {
    const allPage = readAllPage(zone.all, allCursor, limit);
    if ("ok" in allPage) {
      return allPage;
    }
    pages.all = allPage;
  }
  const cachedCursor = cursors.cached;
  if (cachedCursor !== undefined) {
    const cachedPage = readHostPage(zone.cached, cachedCursor, limit);
    if ("ok" in cachedPage) {
      return cachedPage;
    }
    pages.cached = cachedPage;
  }
  const originCursor = cursors.origin;
  if (originCursor !== undefined) {
    const windowStartMs = Date.parse(windowStart);
    const originPage = readOriginPage(zone.origin, originCursor, limit, windowStartMs);
    if ("ok" in originPage) {
      return originPage;
    }
    pages.origin = originPage;
  }
  return { ok: true, pages };
}

async function zoneCounts(
  token: string,
  zoneId: string,
  windowStart: string,
  windowEnd: string,
  budget: RequestBudget,
): Promise<{ ok: true; hosts: HostCacheStats[] } | CollectionFailure> {
  const cursors: PageCursors = { all: "first", cached: "", origin: "first" };
  const statusCounts = new Map<string, CacheStatusCounts>();
  const cachedCounts = new Map<string, number>();
  const originTotals = new Map<string, OriginTotals>();
  // MAX_HOSTS applies to the union of the hosts of all three aliases.
  const knownHosts = new Set<string>();
  while (Object.keys(cursors).length > 0) {
    const response = await analyticsPage(token, zoneId, windowStart, windowEnd, cursors, HOST_PAGE_SIZE, budget);
    if (!response.ok) {
      return response;
    }
    const allPage = response.pages.all;
    if (allPage !== undefined) {
      for (const [host, pageCounts] of allPage.totals) {
        let hostCounts = statusCounts.get(host);
        if (hostCounts === undefined) {
          hostCounts = emptyCacheStatusCounts();
          statusCounts.set(host, hostCounts);
        }
        if (!addCacheStatusCounts(hostCounts, pageCounts)) {
          return failure("Accumulated request counts are unusable.");
        }
        knownHosts.add(host);
        if (knownHosts.size > MAX_HOSTS) {
          return failure("Analytics host limit exceeded; collection is incomplete.");
        }
      }
      if (allPage.nextCursor === null) {
        delete cursors.all;
      } else {
        cursors.all = allPage.nextCursor;
      }
    }
    const cachedPage = response.pages.cached;
    if (cachedPage !== undefined) {
      for (const [host, count] of cachedPage.counts) {
        const total = (cachedCounts.get(host) ?? 0) + count;
        if (!Number.isFinite(total) || total > Number.MAX_SAFE_INTEGER) {
          return failure("Accumulated request counts are unusable.");
        }
        cachedCounts.set(host, total);
        knownHosts.add(host);
        if (knownHosts.size > MAX_HOSTS) {
          return failure("Analytics host limit exceeded; collection is incomplete.");
        }
      }
      if (cachedPage.nextCursor === null) {
        delete cursors.cached;
      } else {
        cursors.cached = cachedPage.nextCursor;
      }
    }
    const originPage = response.pages.origin;
    if (originPage !== undefined) {
      for (const [host, pageTotals] of originPage.totals) {
        let hostTotals = originTotals.get(host);
        if (hostTotals === undefined) {
          hostTotals = emptyOriginTotals();
          originTotals.set(host, hostTotals);
        }
        if (!addOriginTotals(hostTotals, pageTotals)) {
          return failure("Accumulated origin totals are unusable.");
        }
        knownHosts.add(host);
        if (knownHosts.size > MAX_HOSTS) {
          return failure("Analytics host limit exceeded; collection is incomplete.");
        }
      }
      if (originPage.nextCursor === null) {
        delete cursors.origin;
      } else {
        cursors.origin = originPage.nextCursor;
      }
    }
  }
  for (const [host, cachedCount] of cachedCounts) {
    const hostCounts = statusCounts.get(host);
    if (hostCounts === undefined || cachedCount > sumCacheStatusCounts(hostCounts)) {
      return failure("Cloudflare returned inconsistent cached and total request counts.");
    }
  }
  const hosts: HostCacheStats[] = [];
  for (const host of knownHosts) {
    const origin = originTotals.get(host) ?? emptyOriginTotals();
    // A host with only origin rows has no page rows: it reports zero pages and an all-zero breakdown.
    const hostCounts = statusCounts.get(host) ?? emptyCacheStatusCounts();
    const hostStats: HostCacheStats = {
      host,
      pages200: sumCacheStatusCounts(hostCounts),
      cached200: cachedCounts.get(host) ?? 0,
      cacheStatusCounts: hostCounts,
      originRequests: origin.requests,
      originSecondsByHour: origin.secondsByHour,
    };
    // The cached alias is a separate query. Its total must match hit + stale + updating of the breakdown,
    // else the measurement is not trustworthy and is never returned in part.
    if (!hasConsistentCacheStatusCounts(hostStats)) {
      return failure("Cloudflare returned a cache status breakdown that does not match the cached total.");
    }
    hosts.push(hostStats);
  }
  return { ok: true, hosts };
}

export async function actuateZoneCacheStats(params: ZoneCacheStatsParams, env: Env): Promise<ZoneCacheStatsResult> {
  const op = "zone-cache-stats";
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return { ...failure("CF_DNS_API_TOKEN is not configured."), op };
  }
  const budget = requestBudget();
  const zones = await selectedZones(env, token, budget);
  if (!zones.ok) {
    return { ...zones, op };
  }
  const windowEnd = params.windowEnd;
  const windowStart = new Date(Date.parse(windowEnd) - CACHE_STATS_WINDOW_MS).toISOString();
  const hosts = new Map<string, HostCacheStats>();
  for (const zoneId of zones.ids) {
    const result = await zoneCounts(token, zoneId, windowStart, windowEnd, budget);
    if (!result.ok) {
      return { ...result, op };
    }
    for (const contribution of result.hosts) {
      const existing = hosts.get(contribution.host);
      if (existing === undefined) {
        // Copy the breakdown too: the zone result must not share its object with the aggregate.
        const copy: HostCacheStats = { ...contribution };
        if (contribution.cacheStatusCounts !== undefined) {
          copy.cacheStatusCounts = { ...contribution.cacheStatusCounts };
        }
        hosts.set(contribution.host, copy);
        if (hosts.size > MAX_HOSTS) {
          return { ...failure("Analytics host limit exceeded; collection is incomplete."), op };
        }
        continue;
      }
      existing.pages200 += contribution.pages200;
      existing.cached200 += contribution.cached200;
      if (existing.cacheStatusCounts !== undefined && contribution.cacheStatusCounts !== undefined &&
          !addCacheStatusCounts(existing.cacheStatusCounts, contribution.cacheStatusCounts)) {
        return { ...failure("Aggregated request counts are unusable."), op };
      }
      if (!Number.isFinite(existing.pages200) || existing.pages200 > Number.MAX_SAFE_INTEGER ||
          !Number.isFinite(existing.cached200) || existing.cached200 > existing.pages200) {
        return { ...failure("Aggregated request counts are unusable."), op };
      }
      // The hourly array is summed in place; the request count is a plain number, so write it back.
      const existingOrigin: OriginTotals = { requests: existing.originRequests, secondsByHour: existing.originSecondsByHour };
      const contributionOrigin: OriginTotals = { requests: contribution.originRequests, secondsByHour: contribution.originSecondsByHour };
      if (!addOriginTotals(existingOrigin, contributionOrigin)) {
        return { ...failure("Aggregated origin totals are unusable."), op };
      }
      existing.originRequests = existingOrigin.requests;
    }
  }
  return { ok: true, op, windowStart, windowEnd, hosts: [...hosts.values()].sort((left, right) => left.host.localeCompare(right.host)) };
}

export async function probeAnalyticsScope(env: Env): Promise<AnalyticsScopeReport> {
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return { canReadAnalytics: false, reason: "collection-failed", detail: `Analytics Read (advisory): ${ANALYTICS_SCOPE_HINT}` };
  }
  const budget = requestBudget();
  const zones = await selectedZones(env, token, budget);
  let failed: CollectionFailure | undefined;
  if (!zones.ok) {
    failed = zones;
  } else {
    const windowEnd = new Date(Math.floor(Date.now() / CACHE_STATS_HOUR_MS) * CACHE_STATS_HOUR_MS).toISOString();
    const windowStart = new Date(Date.parse(windowEnd) - CACHE_STATS_WINDOW_MS).toISOString();
    for (const zoneId of zones.ids) {
      // A single row per alias, origin included, proves read access without collecting every host during onboarding.
      const result = await analyticsPage(token, zoneId, windowStart, windowEnd, { all: "first", cached: "", origin: "first" }, 1, budget);
      if (!result.ok) {
        failed = result;
        break;
      }
    }
  }
  if (failed !== undefined) {
    // A denial's detail is already the scope hint. Other failures (budget, zone discovery, a malformed
    // answer) are not a missing permission, so they must not tell the agency to add one.
    const detail = `Analytics Read (advisory, does not affect this check): ${failed.detail}`;
    return { canReadAnalytics: false, reason: failed.reason, detail };
  }
  return { canReadAnalytics: true, detail: "Analytics Read (advisory, does not affect this check): read access OK on every selected zone." };
}
