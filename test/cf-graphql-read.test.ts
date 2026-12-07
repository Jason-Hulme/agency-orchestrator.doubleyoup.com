import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env.js";
import { actuateCfGraphqlRead } from "../src/actuate-cf-graphql-read.js";
import {
  CF_GRAPHQL_PROFILE_CEILINGS,
  validateCfGraphqlReadParams,
  type CfGraphqlReadParams,
} from "../src/dispatch-params-cf-graphql-read.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";

// Example values only: example zones and hosts, documentation IPs (192.0.2.0/24, 2001:db8::/32).
const TOKEN = "example-cloudflare-token";
const ZONE_TAG = "a".repeat(32);
const OTHER_ZONE_TAG = "b".repeat(32);
const ACCOUNT_TAG = "c".repeat(32);
const HOST = "www.site.example";
const OTHER_HOST = "www.other.example";
const START = "2026-12-03T10:00:00Z";
const END = "2026-12-04T10:00:00Z";

function environment(): Env {
  return { CF_DNS_API_TOKEN: TOKEN } as Env;
}

function baseParams(query: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    query,
    zoneTags: [ZONE_TAG],
    maxWindowSeconds: 86_400,
    maxRowsPerDataset: 100,
    maxRequests: 1,
    maxResponseBytes: 1_000_000,
    timeoutMs: 10_000,
    ...overrides,
  };
}

function siteParams(query: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return baseParams(query, { hosts: [HOST], ...overrides });
}

const FIREWALL_QUERY = `query {
  viewer {
    zones(filter: { zoneTag: "${ZONE_TAG}" }) {
      firewallEventsAdaptive(
        limit: 50
        filter: { datetime_geq: "${START}", datetime_lt: "${END}", clientRequestHTTPHost: "${HOST}" }
        orderBy: [datetime_DESC]
      ) {
        action
        clientIP
        clientRequestPath
        datetime
        ruleId
      }
    }
  }
}`;

const REQUESTS_QUERY = `query {
  viewer {
    zones(filter: { zoneTag_in: ["${ZONE_TAG}"] }) {
      topIps: httpRequestsAdaptiveGroups(
        limit: 10
        filter: { AND: [{ datetime_geq: "${START}" }, { datetime_lt: "${END}" }], clientRequestHTTPHost_in: ["${HOST}"], clientIP: "192.0.2.10" }
        orderBy: [count_DESC]
      ) {
        count
        dimensions { clientIP clientRequestHTTPHost }
      }
    }
  }
}`;

function datasetQuery(filter: string, dataset = "httpRequestsAdaptiveGroups", zoneFilter = `zoneTag: "${ZONE_TAG}"`, limit = 10): string {
  // A groups dataset selects `count`; a rows dataset selects columns.
  let selection = "datetime";
  if (dataset.endsWith("Groups")) {
    selection = "count";
  }
  return `{ viewer { zones(filter: { ${zoneFilter} }) { ${dataset}(limit: ${limit}, filter: { ${filter} }) { ${selection} } } } }`;
}

const WINDOW = `datetime_geq: "${START}", datetime_lt: "${END}"`;

function expectRefused(raw: Record<string, unknown>, reasonPart: string): void {
  const verdict = validateCfGraphqlReadParams(raw);
  expect(verdict.ok).toBe(false);
  if (verdict.ok) {
    return;
  }
  expect(verdict.reason).toContain("cf-graphql-read:");
  expect(verdict.reason).toContain(reasonPart);
}

function acceptedParams(raw: Record<string, unknown>): CfGraphqlReadParams {
  const verdict = validateCfGraphqlReadParams(raw);
  if (!verdict.ok) {
    throw new Error(`expected the params to pass: ${verdict.reason}`);
  }
  return verdict.params;
}

describe("cf-graphql-read registration", () => {
  it("is an allowlisted dispatch op with a validator and an actuator", () => {
    expect(DISPATCH_OPS).toContain("cf-graphql-read");
    const entry = DISPATCH_OP_REGISTRY["cf-graphql-read"];
    expect(typeof entry.validateParams).toBe("function");
    expect(typeof entry.actuate).toBe("function");
  });
});

describe("cf-graphql-read params: allowed queries", () => {
  it("accepts a site-scoped firewallEventsAdaptive read", () => {
    const params = acceptedParams(siteParams(FIREWALL_QUERY));
    expect(params.hosts).toEqual([HOST]);
    expect(params.query).toContain("firewallEventsAdaptive");
  });

  it("accepts a site-scoped httpRequestsAdaptiveGroups read with an alias and an AND window", () => {
    const params = acceptedParams(siteParams(REQUESTS_QUERY));
    expect(params.query).toContain("topIps: httpRequestsAdaptiveGroups");
  });

  it("accepts a zone-wide read without a host test", () => {
    acceptedParams(baseParams(datasetQuery(WINDOW)));
  });

  it("sends the printed syntax tree, so comments in the job text never reach Cloudflare", () => {
    const params = acceptedParams(baseParams(`# a comment\n${datasetQuery(WINDOW)}`));
    expect(params.query).not.toContain("a comment");
  });

  it("accepts an accounts read when the job allows that account", () => {
    const query = `{ viewer { accounts(filter: { accountTag: "${ACCOUNT_TAG}" }) { httpRequestsAdaptiveGroups(limit: 5, filter: { ${WINDOW} }) { count } } } }`;
    acceptedParams(baseParams(query, { accountTags: [ACCOUNT_TAG] }));
  });

  it("keeps _neq / _notin on a non-host field and OR terms that only narrow", () => {
    const filter = `${WINDOW}, clientRequestHTTPHost: "${HOST}", clientIP_neq: "2001:db8::1", OR: [{ action: "block" }, { action: "challenge" }]`;
    acceptedParams(siteParams(datasetQuery(filter, "firewallEventsAdaptive")));
  });
});

describe("cf-graphql-read params: refusals", () => {
  it("refuses a zone outside the job", () => {
    expectRefused(baseParams(datasetQuery(WINDOW, undefined, `zoneTag: "${OTHER_ZONE_TAG}"`)), "zone outside this job");
    expectRefused(baseParams(datasetQuery(WINDOW, undefined, `zoneTag_in: ["${ZONE_TAG}", "${OTHER_ZONE_TAG}"]`)), "zone outside this job");
  });

  it("refuses a zones node without a zone filter, or with any other zone test", () => {
    expectRefused(baseParams(`{ viewer { zones { httpRequestsAdaptiveGroups(limit: 1, filter: { ${WINDOW} }) { count } } } }`), "needs a filter");
    expectRefused(baseParams(datasetQuery(WINDOW, undefined, `zoneTag_neq: "${OTHER_ZONE_TAG}"`)), "must test only zoneTag");
    expectRefused(baseParams(datasetQuery(WINDOW, undefined, `zoneTag: "${ZONE_TAG}", zoneTag_neq: "${OTHER_ZONE_TAG}"`)), "must test only zoneTag");
  });

  it("refuses a mutation and a subscription", () => {
    expectRefused(baseParams(`mutation { viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { zoneTag } } }`), "only a query");
    expectRefused(baseParams(`subscription { viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { zoneTag } } }`), "only a query");
  });

  it("refuses introspection anywhere", () => {
    expectRefused(baseParams("{ __schema { types { name } } }"), "introspection");
    expectRefused(baseParams(`{ viewer { __typename } }`), "introspection");
    expectRefused(baseParams(`{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { __type(name: "X") { name } } } }`), "introspection");
  });

  it("refuses accounts when the job does not allow it, and an account outside the job", () => {
    const query = `{ viewer { accounts(filter: { accountTag: "${ACCOUNT_TAG}" }) { httpRequestsAdaptiveGroups(limit: 5, filter: { ${WINDOW} }) { count } } } }`;
    expectRefused(baseParams(query), "does not allow an accounts read");
    expectRefused(baseParams(query, { accountTags: ["d".repeat(32)] }), "account outside this job");
  });

  it("refuses a dataset without a time window, or with half a window", () => {
    expectRefused(baseParams(datasetQuery(`clientIP: "192.0.2.10"`)), "needs a time window");
    expectRefused(baseParams(datasetQuery(`datetime_geq: "${START}"`)), "needs a time window");
    expectRefused(baseParams(`{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { httpRequestsAdaptiveGroups(limit: 10) { count } } } }`), "needs a filter");
  });

  it("refuses a window that is only inside an OR", () => {
    const filter = `OR: [{ ${WINDOW} }, { clientIP: "192.0.2.10" }]`;
    expectRefused(baseParams(datasetQuery(filter)), "needs a time window");
  });

  it("refuses a window wider than the job allows", () => {
    const filter = `datetime_geq: "2026-12-01T00:00:00Z", datetime_lt: "${END}"`;
    expectRefused(baseParams(datasetQuery(filter)), "wider than this job allows");
    expectRefused(baseParams(datasetQuery(WINDOW), { maxWindowSeconds: 3_600 }), "wider than this job allows");
  });

  it("refuses a time that is not a plain UTC time", () => {
    expectRefused(baseParams(datasetQuery(`datetime_geq: "yesterday", datetime_lt: "${END}"`)), "must be a UTC time");
  });

  it("refuses a site-scoped read without a host test", () => {
    expectRefused(siteParams(datasetQuery(WINDOW)), "needs a host test");
    const hostOnlyInOr = `${WINDOW}, OR: [{ clientRequestHTTPHost: "${HOST}" }, { clientIP: "192.0.2.10" }]`;
    expectRefused(siteParams(datasetQuery(hostOnlyInOr)), "needs a host test");
  });

  it("refuses a host outside the job", () => {
    expectRefused(siteParams(datasetQuery(`${WINDOW}, clientRequestHTTPHost: "${OTHER_HOST}"`)), "host outside this job");
    expectRefused(siteParams(datasetQuery(`${WINDOW}, clientRequestHTTPHost_in: ["${HOST}", "${OTHER_HOST}"]`)), "host outside this job");
    const otherHostInOr = `${WINDOW}, clientRequestHTTPHost: "${HOST}", OR: [{ clientRequestHTTPHost: "${OTHER_HOST}" }]`;
    expectRefused(siteParams(datasetQuery(otherHostInOr)), "host outside this job");
  });

  it("refuses _like, _neq and _notin on the host field of a site-scoped read", () => {
    for (const term of [
      `clientRequestHTTPHost_like: "%.example"`,
      `clientRequestHTTPHost_neq: "${OTHER_HOST}"`,
      `clientRequestHTTPHost_notin: ["${OTHER_HOST}"]`,
    ]) {
      expectRefused(siteParams(datasetQuery(`${WINDOW}, clientRequestHTTPHost: "${HOST}", ${term}`)), "test clientRequestHTTPHost or clientRequestHTTPHost_in");
    }
  });

  it("refuses host operators other than equality and _in on a zone-wide read too", () => {
    for (const profile of ["fixed", "open"]) {
      expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestHTTPHost_like: "%.example"`), { profile }), "test clientRequestHTTPHost");
      expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestHTTPHost_notin: ["${OTHER_HOST}"]`), { profile }), "test clientRequestHTTPHost");
    }
  });

  it("refuses an unknown profile", () => {
    expectRefused(baseParams(datasetQuery(WINDOW), { profile: "admin" }), "profile must be");
  });

  it("refuses more than one operation", () => {
    const one = datasetQuery(WINDOW);
    expectRefused(baseParams(`query A ${one} query B ${one}`), "exactly one operation");
  });

  it("refuses fragments, named or inline", () => {
    const named = `query { viewer { ...Rows } } fragment Rows on Viewer { zones(filter: { zoneTag: "${OTHER_ZONE_TAG}" }) { zoneTag } }`;
    expectRefused(baseParams(named), "fragments are not allowed");
    const inline = `{ viewer { ... on Viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { zoneTag } } } }`;
    expectRefused(baseParams(inline), "fragments are not allowed");
  });

  it("refuses variables, so the checked value is the value Cloudflare uses", () => {
    const query = `query ($zone: string) { viewer { zones(filter: { zoneTag: $zone }) { zoneTag } } }`;
    expectRefused(baseParams(query), "variables are not allowed");
  });

  it("refuses a filter key given twice", () => {
    const filter = `${WINDOW}, clientRequestHTTPHost: "${HOST}", clientRequestHTTPHost: "${OTHER_HOST}"`;
    expectRefused(siteParams(datasetQuery(filter)), "given twice");
  });

  it("refuses a __proto__ key that would hide a term from the checks", () => {
    const zoneFilter = `zoneTag: "${ZONE_TAG}", __proto__: { zoneTag: "${OTHER_ZONE_TAG}" }`;
    expectRefused(baseParams(datasetQuery(WINDOW, "httpRequestsAdaptiveGroups", zoneFilter)), "__proto__ is not allowed");
    const datasetFilter = `${WINDOW}, clientRequestHTTPHost: "${HOST}", __proto__: { clientRequestHTTPHost_neq: "${HOST}" }`;
    expectRefused(siteParams(datasetQuery(datasetFilter)), "__proto__ is not allowed");
  });

  it("refuses an unknown dataset, a missing limit and a limit above the job's row limit", () => {
    expectRefused(baseParams(datasetQuery(WINDOW, "httpRequests1dGroups")), "not allowed");
    expectRefused(baseParams(`{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { httpRequestsAdaptiveGroups(filter: { ${WINDOW} }) { count } } } }`), "literal limit");
    expectRefused(baseParams(datasetQuery(WINDOW), { maxRowsPerDataset: 5 }), "limit must be 1-5");
  });

  it("refuses limits above the Worker ceilings and unknown params", () => {
    const query = datasetQuery(WINDOW);
    for (const profile of ["fixed", "open"] as const) {
      const ceilings = CF_GRAPHQL_PROFILE_CEILINGS[profile];
      expectRefused(baseParams(query, { profile, maxRequests: ceilings.maxRequests + 1 }), "maxRequests must be at most");
      expectRefused(baseParams(query, { profile, maxRowsPerDataset: ceilings.maxRows + 1 }), "maxRowsPerDataset must be at most");
      expectRefused(baseParams(query, { profile, maxResponseBytes: ceilings.maxResponseBytes + 1 }), "maxResponseBytes must be at most");
    }
    expectRefused(baseParams(query, { maxWindowSeconds: 86_401 }), "maxWindowSeconds must be at most");
    expectRefused(baseParams(query, { token: "x" }), "unknown param");
  });

  it("refuses text that is not GraphQL", () => {
    expectRefused(baseParams("this is not graphql {"), "not valid GraphQL");
  });
});

describe("cf-graphql-read params: column allowlist", () => {
  it("refuses a query-string column in the selection, a filter key, a nested OR and orderBy", () => {
    const inSelection = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { firewallEventsAdaptive(limit: 10, filter: { ${WINDOW} }) { clientRequestQuery } } } }`;
    expectRefused(baseParams(inSelection), "clientRequestQuery is never allowed");
    const inDimensions = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { httpRequestsAdaptiveGroups(limit: 10, filter: { ${WINDOW} }) { count dimensions { clientRequestQuery } } } } }`;
    expectRefused(baseParams(inDimensions), "clientRequestQuery is never allowed");
    expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestQuery_like: "%token=%"`)), "clientRequestQuery is never allowed");
    const nestedOr = `${WINDOW}, AND: [{ OR: [{ clientIP: "192.0.2.10" }, { clientRequestQuery: "a=1" }] }]`;
    expectRefused(baseParams(datasetQuery(nestedOr)), "clientRequestQuery is never allowed");
    const inOrderBy = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { httpRequestsAdaptiveGroups(limit: 10, filter: { ${WINDOW} }, orderBy: [clientRequestQuery_ASC]) { count } } } }`;
    expectRefused(baseParams(inOrderBy), "clientRequestQuery is never allowed");
  });

  it("refuses referer, cookie, header and metadata columns in both profiles", () => {
    for (const profile of ["fixed", "open"]) {
      expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRefererHost: "a.example"`), { profile }), "never allowed");
      expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestReferer_like: "%"`), { profile }), "never allowed");
      const metadata = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { firewallEventsAdaptive(limit: 10, filter: { ${WINDOW} }) { matches } } } }`;
      expectRefused(baseParams(metadata, { profile }), "never allowed");
    }
  });

  it("refuses a column that is on no list (deny by default)", () => {
    expectRefused(baseParams(datasetQuery(`${WINDOW}, someNewColumn: "x"`)), "column someNewColumn is not allowed");
  });

  it("accepts all four time bound forms", () => {
    acceptedParams(baseParams(datasetQuery(`datetime_geq: "${START}", datetime_lt: "${END}"`)));
    acceptedParams(baseParams(datasetQuery(`datetime_gt: "${START}", datetime_leq: "${END}"`)));
    acceptedParams(baseParams(datasetQuery(`datetime_geq: "${START}", datetime_leq: "${END}"`)));
    acceptedParams(baseParams(datasetQuery(`datetime_gt: "${START}", datetime_lt: "${END}"`)));
  });

  it("accepts a wp-admin exclusion with an OR exception for admin-ajax", () => {
    const filter = `${WINDOW}, OR: [{ clientRequestPath_notlike: "/wp-admin/%" }, { clientRequestPath: "/wp-admin/admin-ajax.php" }]`;
    acceptedParams(baseParams(datasetQuery(filter)));
    acceptedParams(baseParams(datasetQuery(filter), { profile: "fixed" }));
  });

  it("accepts the httpRequestsAdaptiveGroups columns that the app tools read", () => {
    const query = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) {
      httpRequestsAdaptiveGroups(limit: 10, filter: { ${WINDOW}, clientCountryName: "XX", edgeResponseStatus_geq: 400 }, orderBy: [count_DESC, sum_edgeResponseBytes_DESC, datetimeMinute_ASC]) {
        count
        sum { edgeResponseBytes visits }
        avg { sampleInterval }
        dimensions {
          clientRequestPath userAgent clientRequestHTTPHost clientAsn clientASNDescription clientCountryName
          edgeResponseStatus cacheStatus datetimeMinute datetimeHour clientIP clientRequestHTTPMethodName verifiedBotCategory
        }
      }
    } } }`;
    acceptedParams(baseParams(query));
  });

  it("accepts a fixed query that selects verifiedBotCategory, clientRequestHTTPMethodName and datetimeHour", () => {
    const query = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) {
      httpRequestsAdaptiveGroups(limit: 10, filter: { ${WINDOW}, clientRequestHTTPHost: "${HOST}" }, orderBy: [datetimeHour_ASC]) {
        count dimensions { verifiedBotCategory clientRequestHTTPMethodName datetimeHour }
      }
    } } }`;
    const params = acceptedParams(siteParams(query, { profile: "fixed" }));
    expect(params.profile).toBe("fixed");
  });

  it("refuses an alias on a column, so the path cut cannot be dodged", () => {
    const query = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { firewallEventsAdaptive(limit: 10, filter: { ${WINDOW} }) { p: clientRequestPath } } } }`;
    expectRefused(baseParams(query), "may not have an alias");
  });
});

describe("cf-graphql-read params: profiles", () => {
  it("treats a job without profile as open", () => {
    const params = acceptedParams(baseParams(datasetQuery(WINDOW)));
    expect(params.profile).toBe("open");
    expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestPath_like: "/reset/a%"`)), "path-pattern-too-specific");
    expectRefused(baseParams(datasetQuery(WINDOW), { maxRequests: 2 }), "maxRequests must be at most 1");
  });

  it("accepts each fixed path and user-agent filter", () => {
    for (const term of [
      `clientRequestPath: "/reset/abc"`,
      `clientRequestPath_in: ["/a", "/b/c"]`,
      `clientRequestPath_like: "/reset/a%"`,
      `clientRequestPath_notlike: "%/feed/%"`,
      `userAgent: "Example-Bot/1.0"`,
      `userAgent_like: "%curl%"`,
    ]) {
      acceptedParams(baseParams(datasetQuery(`${WINDOW}, ${term}`), { profile: "fixed" }));
    }
  });

  it("refuses /reset/a% in open and accepts it in fixed", () => {
    const filter = `${WINDOW}, clientRequestPath_like: "/reset/a%"`;
    expectRefused(baseParams(datasetQuery(filter), { profile: "open" }), "path-pattern-too-specific");
    expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestPath_notlike: "/reset/a%"`), { profile: "open" }), "path-pattern-too-specific");
    acceptedParams(baseParams(datasetQuery(filter), { profile: "fixed" }));
  });

  it("accepts /wp-admin/% and %.php in open", () => {
    acceptedParams(baseParams(datasetQuery(`${WINDOW}, clientRequestPath_like: "/wp-admin/%"`), { profile: "open" }));
    acceptedParams(baseParams(datasetQuery(`${WINDOW}, clientRequestPath_like: "%.php"`), { profile: "open" }));
    acceptedParams(baseParams(datasetQuery(`${WINDOW}, clientRequestPath: "/reset/abc", userAgent_like: "%bot%"`), { profile: "open" }));
  });

  it("refuses other path and user-agent operators in both profiles", () => {
    for (const profile of ["fixed", "open"]) {
      expectRefused(baseParams(datasetQuery(`${WINDOW}, clientRequestPath_neq: "/a"`), { profile }), "clientRequestPath_neq is not allowed");
      expectRefused(baseParams(datasetQuery(`${WINDOW}, userAgent_notlike: "%bot%"`), { profile }), "userAgent_notlike is not allowed");
    }
  });
});

describe("cf-graphql-read actuation", () => {
  beforeEach(() => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }

  it("never calls Cloudflare for a refused query (the validator runs first)", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const verdict = validateCfGraphqlReadParams(baseParams(`mutation { viewer { zoneTag } }`));
    expect(verdict.ok).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("sends the checked query with the agency token and returns Cloudflare's data", async () => {
    const data = {
      viewer: {
        zones: [{ firewallEventsAdaptive: [{ action: "block", clientIP: "192.0.2.10", clientRequestPath: "/xmlrpc.php", datetime: START, ruleId: "r1" }] }],
      },
    };
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      expect(String(input)).toBe("https://api.cloudflare.com/client/v4/graphql");
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("manual");
      expect(init?.signal).toBeDefined();
      expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
      const body = JSON.parse(String(init?.body)) as { query: string };
      expect(body.query).toContain("firewallEventsAdaptive");
      return json({ data, errors: null });
    });
    const result = await actuateCfGraphqlRead(acceptedParams(siteParams(FIREWALL_QUERY)), environment());
    expect(result).toEqual({ ok: true, op: "cf-graphql-read", data });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("returns httpRequestsAdaptiveGroups rows unchanged when they hold no path", async () => {
    const data = { viewer: { zones: [{ topIps: [{ count: 7, dimensions: { clientIP: "2001:db8::5", clientRequestHTTPHost: HOST } }] }] } };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data }));
    const result = await actuateCfGraphqlRead(acceptedParams(siteParams(REQUESTS_QUERY)), environment());
    expect(result).toEqual({ ok: true, op: "cf-graphql-read", data });
  });

  it("retries a 5xx up to maxRequests and then fails", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    try {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json({}, 503));
      const pending = actuateCfGraphqlRead(acceptedParams(baseParams(datasetQuery(WINDOW), { profile: "fixed", maxRequests: 2 })), environment());
      await vi.runAllTimersAsync();
      const result = await pending;
      expect(result).toMatchObject({ ok: false, reason: "read-failed" });
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("maps an authorization error to analytics-read-missing", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data: null, errors: [{ message: "not authorized for that account" }] }));
    const result = await actuateCfGraphqlRead(acceptedParams(baseParams(datasetQuery(WINDOW))), environment());
    expect(result).toMatchObject({ ok: false, reason: "analytics-read-missing" });
  });

  it("fails the whole read on a GraphQL error, with no partial data", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data: { viewer: { zones: [] } }, errors: [{ message: "unknown field" }] }));
    const result = await actuateCfGraphqlRead(acceptedParams(baseParams(datasetQuery(WINDOW))), environment());
    expect(result).toEqual({ ok: false, op: "cf-graphql-read", reason: "graphql-error", detail: expect.any(String), errors: ["unknown field"] });
  });

  it("fails when the response is larger than maxResponseBytes", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data: { viewer: { zones: [{ padding: "x".repeat(2_000) }] } } }));
    const result = await actuateCfGraphqlRead(acceptedParams(baseParams(datasetQuery(WINDOW), { maxResponseBytes: 1_000 })), environment());
    expect(result).toMatchObject({ ok: false, reason: "limit-exceeded" });
  });

  it("cuts every returned path to its first segment in both profiles, without merging rows", async () => {
    for (const profile of ["fixed", "open"]) {
      const data = {
        viewer: {
          zones: [{
            firewallEventsAdaptive: [
              { action: "block", clientIP: "192.0.2.10", clientRequestPath: "/reset/abc123/confirm", datetime: START, ruleId: "r1" },
              { action: "block", clientIP: "192.0.2.11", clientRequestPath: "/reset/def456", datetime: START, ruleId: "r1" },
              { action: "block", clientIP: "192.0.2.12", clientRequestPath: "/", datetime: START, ruleId: "r1" },
            ],
          }],
        },
      };
      vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data }));
      const result = await actuateCfGraphqlRead(acceptedParams(siteParams(FIREWALL_QUERY, { profile })), environment());
      expect(result.ok).toBe(true);
      if (!result.ok) {
        return;
      }
      const rows = (result.data.viewer as { zones: Array<{ firewallEventsAdaptive: Array<{ clientRequestPath: string }> }> }).zones[0]!.firewallEventsAdaptive;
      expect(rows.map((row) => row.clientRequestPath)).toEqual(["/reset", "/reset", "/"]);
      vi.restoreAllMocks();
      vi.spyOn(console, "warn").mockImplementation(() => {});
    }
  });

  it("cuts paths inside group dimensions too", async () => {
    const query = `{ viewer { zones(filter: { zoneTag: "${ZONE_TAG}" }) { httpRequestsAdaptiveGroups(limit: 10, filter: { ${WINDOW} }) { count dimensions { clientRequestPath } } } } }`;
    const data = { viewer: { zones: [{ httpRequestsAdaptiveGroups: [{ count: 3, dimensions: { clientRequestPath: "/wp-admin/admin-ajax.php" } }] }] } };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data }));
    const result = await actuateCfGraphqlRead(acceptedParams(baseParams(query)), environment());
    expect(result).toEqual({
      ok: true,
      op: "cf-graphql-read",
      data: { viewer: { zones: [{ httpRequestsAdaptiveGroups: [{ count: 3, dimensions: { clientRequestPath: "/wp-admin" } }] }] } },
    });
  });

  it("returns zone-not-readable when Cloudflare returns fewer zones than the query named", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const zoneFilter = `zoneTag_in: ["${ZONE_TAG}", "${OTHER_ZONE_TAG}"]`;
    const params = acceptedParams(baseParams(datasetQuery(WINDOW, undefined, zoneFilter), { zoneTags: [ZONE_TAG, OTHER_ZONE_TAG] }));
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data: { viewer: { zones: [{ httpRequestsAdaptiveGroups: [] }] } } }));
    const result = await actuateCfGraphqlRead(params, environment());
    expect(result).toMatchObject({ ok: false, reason: "zone-not-readable" });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining("zone-not-readable"));
  });

  it("does not count the zones list against the row limit", async () => {
    const zoneTags = Array.from({ length: 3 }, (_, index) => String(index).repeat(32));
    const zoneFilter = `zoneTag_in: [${zoneTags.map((tag) => `"${tag}"`).join(", ")}]`;
    const params = acceptedParams(baseParams(datasetQuery(WINDOW, undefined, zoneFilter, 2), { zoneTags, maxRowsPerDataset: 2 }));
    const zones = zoneTags.map(() => ({ httpRequestsAdaptiveGroups: [{ count: 1 }] }));
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data: { viewer: { zones } } }));
    const result = await actuateCfGraphqlRead(params, environment());
    expect(result).toMatchObject({ ok: true });
  });

  it("fails when a dataset returns more rows than the job allows", async () => {
    const rows = Array.from({ length: 11 }, () => ({ count: 1 }));
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ data: { viewer: { zones: [{ httpRequestsAdaptiveGroups: rows }] } } }));
    const result = await actuateCfGraphqlRead(acceptedParams(baseParams(datasetQuery(WINDOW), { maxRowsPerDataset: 10 })), environment());
    expect(result).toMatchObject({ ok: false, reason: "limit-exceeded" });
  });
});
