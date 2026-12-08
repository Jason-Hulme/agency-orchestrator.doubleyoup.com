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

export interface HostCacheStats {
  host: string;
  pages200: number;
  cached200: number;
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

type Alias = "all" | "cached";
interface HostPage {
  counts: Map<string, number>;
  nextCursor: string | null;
}

function analyticsQuery(
  zoneId: string,
  windowStart: string,
  windowEnd: string,
  cursors: Partial<Record<Alias, string>>,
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
    if (cursor !== "") {
      filter.clientRequestHTTPHost_gt = cursor;
    }
    variables[`${alias}Filter`] = filter;
    fields.push(`${alias}: httpRequestsAdaptiveGroups(limit: ${limit}, orderBy: [clientRequestHTTPHost_ASC], filter: $${alias}Filter) {
      count
      dimensions { clientRequestHTTPHost }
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

async function analyticsPage(
  token: string,
  zoneId: string,
  windowStart: string,
  windowEnd: string,
  cursors: Partial<Record<Alias, string>>,
  limit: number,
  budget: RequestBudget,
): Promise<{ ok: true; pages: Partial<Record<Alias, HostPage>> } | CollectionFailure> {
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
  const pages: Partial<Record<Alias, HostPage>> = {};
  for (const alias of ["all", "cached"] as const) {
    const cursor = cursors[alias];
    if (cursor === undefined) {
      continue;
    }
    const page = readHostPage(zone[alias], cursor, limit);
    if ("ok" in page) {
      return page;
    }
    pages[alias] = page;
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
  const cursors: Partial<Record<Alias, string>> = { all: "", cached: "" };
  const counts = { all: new Map<string, number>(), cached: new Map<string, number>() };
  while (Object.keys(cursors).length > 0) {
    const response = await analyticsPage(token, zoneId, windowStart, windowEnd, cursors, HOST_PAGE_SIZE, budget);
    if (!response.ok) {
      return response;
    }
    for (const alias of ["all", "cached"] as const) {
      const page = response.pages[alias];
      if (page === undefined) {
        continue;
      }
      for (const [host, count] of page.counts) {
        const total = (counts[alias].get(host) ?? 0) + count;
        if (!Number.isFinite(total) || total > Number.MAX_SAFE_INTEGER) {
          return failure("Accumulated request counts are unusable.");
        }
        counts[alias].set(host, total);
        if (counts[alias].size > MAX_HOSTS) {
          return failure("Analytics host limit exceeded; collection is incomplete.");
        }
      }
      if (page.nextCursor === null) {
        delete cursors[alias];
      } else {
        cursors[alias] = page.nextCursor;
      }
    }
  }
  for (const [host, cachedCount] of counts.cached) {
    const pageCount = counts.all.get(host);
    if (pageCount === undefined || cachedCount > pageCount) {
      return failure("Cloudflare returned inconsistent cached and total request counts.");
    }
  }
  const hosts: HostCacheStats[] = [];
  for (const [host, pages200] of counts.all) {
    hosts.push({ host, pages200, cached200: counts.cached.get(host) ?? 0 });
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
        hosts.set(contribution.host, { ...contribution });
        if (hosts.size > MAX_HOSTS) {
          return { ...failure("Analytics host limit exceeded; collection is incomplete."), op };
        }
        continue;
      }
      existing.pages200 += contribution.pages200;
      existing.cached200 += contribution.cached200;
      if (!Number.isFinite(existing.pages200) || existing.pages200 > Number.MAX_SAFE_INTEGER ||
          !Number.isFinite(existing.cached200) || existing.cached200 > existing.pages200) {
        return { ...failure("Aggregated request counts are unusable."), op };
      }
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
      // A single row per alias proves read access without collecting every host during onboarding.
      const result = await analyticsPage(token, zoneId, windowStart, windowEnd, { all: "", cached: "" }, 1, budget);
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
