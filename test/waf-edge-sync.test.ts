// hub#44 phase 2 — the `waf-edge-sync` op (specs/edge-security-via-worker.md, Amendments A1-A6).
//
// What these tests pin:
//   - the GOLDEN rule text: every clause form, the chunk join, the xmlrpc rule;
//   - the params validator (the twin of app's), refusal by refusal, including canonical IPs and UAs;
//   - the actuator against a STATEFUL fake of Cloudflare's rulesets API (it applies every POST /
//     PATCH / DELETE, honours `position`, and snapshots the phase after each write), so the tests can
//     check the zone's state BETWEEN writes, not only the final one:
//       * Free / unknown plan => planTooSmall, zero writes; capExceeded (end state and peak), zero writes;
//       * foreign rules never written, moved or deleted, and reported; pre-empting skips reported;
//       * a baseline written by waf-rule-upsert is patched in place (no delete, no create);
//       * write order: create -> gain patch -> lose patch -> delete empty;
//       * a seeded random walk: no still-wanted clause ever leaves its chunk, every addition lands
//         before any removal, and a clause once present is never absent again in that run;
//       * retireLegacy runs last, and only after every write of ours succeeded;
//       * the documented order of our rules, with foreign rules keeping their relative order;
//       * deterministic splitting of an oversized entry.
// Fixtures use example values only (this repo is public).

import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS, canonicalizeDispatchJob, type DispatchJob } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import {
  canonicalEdgeIpReason,
  edgeUserAgentReason,
  rfc5952Ipv6Text,
  validateWafEdgeSyncParams,
  validateWafRuleUpsertParams,
  type WafEdgeSyncParams,
} from "../src/dispatch-params.js";
import {
  EDGE_SYNC_DISPATCH_TIMEOUT_MS,
  EDGE_SYNC_LEASE_TTL_MS,
  actuateWafEdgeSync,
  actuateWafRuleUpsert,
  agentEdgeLockRefusalDetail,
  type WafEdgeSyncResult,
} from "../src/actuate.js";
import {
  EDGE_SYNC_BUDGET_REACHED,
  EDGE_SYNC_DEADLINE_REACHED,
  EDGE_SYNC_RATE_LIMIT_RESERVE,
  EDGE_SYNC_REQUEST_TIMEOUT_MS,
  EDGE_SYNC_RESERVE_SLACK_MS,
  EDGE_SYNC_RUN_DEADLINE_MS,
  EDGE_SYNC_RUN_LIMITS,
  EDGE_SYNC_SUBREQUEST_BUDGET,
  EDGE_SYNC_SUBREQUESTS_BEFORE_ACTUATION,
  EDGE_SYNC_WRITE_UNKNOWN,
  EDGE_SYNC_AMBIGUOUS_WRITE_STATUSES,
  EDGE_SYNC_UNKNOWN_MARKER,
  edgeSyncWriteUnknown,
  type EdgeSyncRunLimits,
} from "../src/edge-sync-budget.js";
import {
  RATE_LIMIT_EXPENSIVE_DESCRIPTION,
  RATE_LIMIT_ORIGIN_DESCRIPTION,
  RATE_LIMIT_STATIC_EXTENSIONS,
  buildRateLimitRules,
  rateLimitRuleCapForPlan,
} from "../src/edge-rate-limit.js";
import {
  EDGE_CHUNK_CLAUSE_BUDGET,
  EDGE_CHUNK_MAX_LENGTH,
  EDGE_STATIC_EXTENSIONS,
  WAF_SYNC_BASELINE_DESCRIPTIONS,
  WAF_PROBE_PATHS_DESCRIPTION,
  WAF_XMLRPC_DESCRIPTION,
  buildEdgeChunkRule,
  buildEdgeClauses,
  buildProbePathsRule,
  buildCheckedXmlrpcRule,
  buildXmlrpcRule,
  chunkClausesForPlanning,
  classifyWafRuleDescription,
  isCanonicalEdgeClause,
  joinChunkClauses,
  planStickyChunks,
  splitChunkExpression,
  withBotGuard,
  wafXmlrpcExpression,
  EDGE_BLOCK_LIST_NAME,
  EDGE_BLOCK_LIST_RULE_DESCRIPTION,
  EDGE_CHALLENGE_LIST_NAME,
  EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
  buildEdgeListRule,
  EDGE_LIST_KINDS,
  edgeListDescription,
  EDGE_ASN_CHALLENGE_RULE_DESCRIPTION,
  buildEdgeAsnChallengeRule,
  edgeChunkClauseBudget,
  withIpListExemption,
  WAF_AGENT_LOCK_DESCRIPTION,
  agentLockExpression,
  buildAgentLockRule,
  workerZoneFromOrigin,
  type EdgeClauseEntry,
} from "../src/edge-waf-sync.js";
import { actuateAgentCliRemove } from "../src/actuate-agent-cli.js";
import { PROBE_PATH_PATTERNS } from "../src/edge-probe-paths-patterns.js";
import {
  CLOUDFLARE_MANAGED_RULESET_ID,
  MANAGED_RULESET_RULE_DESCRIPTION,
  WAF_COUNTRY_BLOCK_DESCRIPTION,
  WAF_EXEC_SKIP_DESCRIPTION,
  WAF_EXPRESSION_MAX_LENGTH,
  WAF_FRONTEND_GEO_DESCRIPTION,
  WAF_LOGIN_GATE_DESCRIPTION,
  WAF_WPADMIN_GEO_DESCRIPTION,
  buildEdgeWafRules,
  buildManagedRulesetExecuteRule,
  edgeWafRulesInOrder,
  managedRulesetExecuteExpression,
} from "../src/edge-waf-rule.js";

// ── fixtures ──────────────────────────────────────────────────────────────────────────

const ZONE = "example.com";
const EXCLUDED_HOSTS = ["cell-x.example.com", "host.example.com"];
const AGENT_HOSTS = ["cell-x.example.com"];
const TOKEN = "cf-dns-token-abc";

/** A valid job, as app would send it. Every actuation test runs its params through the validator first. */
function rawParams(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    zone: ZONE,
    baseline: {
      enabled: true,
      excludedHosts: [...EXCLUDED_HOSTS],
      agentHosts: [...AGENT_HOSTS],
      includeManagedRuleset: false,
      xmlrpc: "block",
    },
    block: [],
    challenge: [],
    reservedSlots: 3,
    retireLegacy: false,
    ...overrides,
  };
}

function validParams(overrides: Record<string, unknown> = {}): WafEdgeSyncParams {
  const verdict = validateWafEdgeSyncParams(rawParams(overrides));
  if (!verdict.ok) {
    throw new Error(`fixture is invalid: ${verdict.reason}`);
  }
  return verdict.params;
}

/**
 * An in-memory stand-in for the NonceStore lease methods, with the Durable Object's semantics (an
 * unexpired lease held by another holder => "busy"; only the holder releases). One "instance" per
 * name, as idFromName gives. The real Durable Object is tested in test/nonce-store.worker.test.ts.
 */
class FakeLeaseNamespace {
  /** Leases by "<instance name>|<lease key>". */
  leases = new Map<string, { holder: string; expiresAt: number }>();
  /** Every acquire, in order, with its outcome. */
  acquires: Array<{ instance: string; leaseKey: string; outcome: "acquired" | "busy" }> = [];
  /** How many releases were called. */
  releases = 0;
  /** When true, every acquire succeeds: the world before the lease, for the overlap tests. */
  disabled = false;

  idFromName(name: string): string {
    return name;
  }

  get(instance: string) {
    return {
      acquireLease: async (leaseKey: string, holder: string, ttlMs: number): Promise<"acquired" | "busy"> => {
        const slot = `${instance}|${leaseKey}`;
        const held = this.leases.get(slot);
        let outcome: "acquired" | "busy" = "acquired";
        if (!this.disabled && held !== undefined && held.expiresAt > Date.now()) {
          outcome = "busy";
        } else {
          this.leases.set(slot, { holder, expiresAt: Date.now() + ttlMs });
        }
        this.acquires.push({ instance, leaseKey, outcome });
        return outcome;
      },
      releaseLease: async (leaseKey: string, holder: string): Promise<void> => {
        this.releases += 1;
        const slot = `${instance}|${leaseKey}`;
        if (this.leases.get(slot)?.holder === holder) {
          this.leases.delete(slot);
        }
      },
    };
  }
}

function envWithToken(leases: FakeLeaseNamespace = new FakeLeaseNamespace()): Env {
  return { CF_DNS_API_TOKEN: TOKEN, NONCE_STORE: leases } as unknown as Env;
}

/** The baseline rule bodies the Worker builds for the fixture hosts (5 + xmlrpc), in apply order. */
function baselineBodies(enabled = true, xmlrpcEnabled = enabled): Record<string, ReturnType<typeof buildXmlrpcRule>> {
  const built = buildEdgeWafRules({ zone: ZONE, enabled, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS });
  if (!built.ok) throw new Error(built.reason);
  return {
    country: built.rules.countryBlock,
    wpadmin: built.rules.wpAdminGeo,
    xmlrpc: buildXmlrpcRule(xmlrpcEnabled),
    login: built.rules.loginGate,
    frontend: built.rules.frontendGeo,
    skip: built.rules.execSkip,
  };
}

/** Lets every lease the fake namespace holds expire now (as its TTL would). */
function expireEveryLease(leases: FakeLeaseNamespace): void {
  for (const lease of leases.leases.values()) lease.expiresAt = 0;
}

/** A zone whose custom phase holds one agency rule and none of ours (so its entrypoint exists). */
function agencyRulesOnly(): FakeRule[] {
  return [{ id: "f-agency", description: "agency-log-office", expression: "ip.src in {203.0.113.0/24}", action: "log", enabled: true }];
}

/** The six baseline rules as a zone holds them, with fixed ids, in the documented order. */
function baselineRulesInOrder(): FakeRule[] {
  const bodies = baselineBodies();
  return [
    { id: "b-country", ...bodies.country },
    { id: "b-wpadmin", ...bodies.wpadmin },
    { id: "b-xmlrpc", ...bodies.xmlrpc },
    { id: "b-login", ...bodies.login },
    { id: "b-frontend", ...bodies.frontend },
    { id: "b-skip", ...bodies.skip },
  ] as FakeRule[];
}

/** One site-ip clause, built by the Worker's own builder (so the fixtures cannot drift from it). */
function siteIpClause(ip: string, hosts: string[]): string {
  const built = buildEdgeClauses([{ hosts, ips: [ip], uas: [], all: false }], EXCLUDED_HOSTS);
  if (!built.ok || built.clauses.length !== 1) throw new Error("fixture clause did not build as one clause");
  return built.clauses[0] as string;
}

/** `count` distinct long host names (each about `length` characters) under a site domain. */
function longHosts(prefix: string, count: number, length = 200): string[] {
  const hosts: string[] = [];
  for (let index = 0; index < count; index += 1) {
    const label = `${prefix}${index}`.padEnd(Math.min(length - 12, 60), "x");
    const filler = "y".repeat(Math.max(0, length - label.length - 12));
    // Labels max 63 characters: split the filler into 60-character labels.
    const fillerLabels: string[] = [];
    for (let start = 0; start < filler.length; start += 60) {
      fillerLabels.push(filler.slice(start, start + 60));
    }
    hosts.push([label, ...fillerLabels, "example.net"].join("."));
  }
  return hosts;
}

// ── a stateful fake of Cloudflare's zone + rulesets API ───────────────────────────────

interface FakeRule {
  id: string;
  description?: string;
  expression?: string;
  action?: string;
  enabled?: boolean;
  action_parameters?: unknown;
  ratelimit?: unknown;
}

type FakePhase = "custom" | "managed" | "ratelimit";

interface FakeWrite {
  method: string;
  phase: FakePhase;
  /** The description of the rule written (for a DELETE: of the rule deleted). */
  description: string;
  ruleId: string | null;
  body?: Record<string, unknown>;
}

/** One account IP list in the fake (agency-orchestrator#132). */
interface FakeList {
  id: string;
  name: string;
  kind: string;
  description: string;
  items: Array<{ id: string; ip: string }>;
}

const FAKE_ACCOUNT_ID = "acct-1";
/** A dummy Cloudflare zone id: 32 lowercase hex characters, as Cloudflare returns it. */
const FAKE_ZONE_ID = "0123456789abcdef0123456789abcdef";

const PHASE_NAMES: Record<FakePhase, string> = {
  custom: "http_request_firewall_custom",
  managed: "http_request_firewall_managed",
  ratelimit: "http_ratelimit",
};
const RULESET_IDS: Record<FakePhase, string> = { custom: "rs-custom", managed: "rs-managed", ratelimit: "rs-ratelimit" };
const FAKE_PHASES: readonly FakePhase[] = ["custom", "managed", "ratelimit"];

/**
 * What Cloudflare enforces on a rate-limit rule, restated here from its docs (independently of the
 * Worker's own table): the plan's rule budget, the Cookie field only on Enterprise, Pro's 60 s period
 * and 1 h mitigation maximums, and no cache exclusion below Business.
 */
const FAKE_RATE_LIMIT_PLANS: Record<string, { rules: number; maxPeriod: number; maxMitigation: number; cookie: boolean; cacheExclusion: boolean }> = {
  free: { rules: 1, maxPeriod: 10, maxMitigation: 10, cookie: false, cacheExclusion: false },
  pro: { rules: 2, maxPeriod: 60, maxMitigation: 3600, cookie: false, cacheExclusion: false },
  business: { rules: 5, maxPeriod: 600, maxMitigation: 86400, cookie: false, cacheExclusion: true },
  enterprise: { rules: 100, maxPeriod: 65535, maxMitigation: 86400, cookie: true, cacheExclusion: true },
};

function cloneRules(rules: FakeRule[]): FakeRule[] {
  return rules.map((rule) => JSON.parse(JSON.stringify(rule)) as FakeRule);
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

class FakeCloudflare {
  plan: string | null = "pro";
  customRules: FakeRule[] | null;
  managedRules: FakeRule[] | null = null;
  rateLimitRules: FakeRule[] | null = null;
  /** Every write, in order. */
  writes: FakeWrite[] = [];
  /** The custom phase after each custom-phase write. */
  snapshots: FakeRule[][] = [];
  /** Every request, in order (method + path). */
  requests: string[] = [];
  /** A write for which this returns true answers HTTP 500 and changes nothing. */
  failWrite: ((write: FakeWrite) => boolean) | null = null;
  /** A phase whose entrypoint read answers HTTP 403. */
  failRead: FakePhase | null = null;
  /** For each request, in order: did it carry an AbortSignal? */
  signals: boolean[] = [];
  /** A request for which this returns true never answers: it fails only when its signal aborts. */
  hang: ((method: string, path: string) => boolean) | null = null;
  /** Another writer acting just before each request reaches the fake (it may change the rules). */
  beforeEachRequest: ((method: string, path: string, body: Record<string, unknown> | undefined) => void) | null = null;
  /** An answer to send instead of handling the request (nothing is applied), or null to handle it. May throw. */
  respondInstead: ((method: string, path: string) => Response | null) | null = null;
  /** A fake clock (ms) that every request moves on by `msPerRequest`; tests hand `() => clockMs` to the run. */
  clockMs = 0;
  msPerRequest = 0;
  /** The account's IP lists (agency-orchestrator#132). */
  lists: FakeList[] = [];
  /** Every list write, in order, as "<METHOD> <list name>[ items]". */
  listWrites: string[] = [];
  /** When true, every list call answers HTTP 403 (the token lacks Account Filter Lists Edit). */
  denyListCalls = false;
  /** When true, only list WRITES answer HTTP 403 (reads work). */
  denyListWrites = false;
  /** The page size of the list-items endpoint. */
  listItemsPageSize = 500;
  private nextId = 1;

  constructor(customRules: FakeRule[] | null) {
    this.customRules = customRules === null ? null : cloneRules(customRules);
  }

  install(): this {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      this.signals.push(init?.signal instanceof AbortSignal);
      this.clockMs += this.msPerRequest;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (this.beforeEachRequest !== null) {
        const requestBody = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : undefined;
        this.beforeEachRequest(init?.method ?? "GET", new URL(url).pathname, requestBody);
      }
      if (this.respondInstead !== null) {
        const answer = this.respondInstead(init?.method ?? "GET", new URL(url).pathname);
        if (answer !== null) {
          this.requests.push(`${init?.method ?? "GET"} ${new URL(url).pathname} (answered ${answer.status})`);
          return answer;
        }
      }
      if (this.hang !== null && this.hang(init?.method ?? "GET", new URL(url).pathname)) {
        const signal = init?.signal;
        this.requests.push(`${init?.method ?? "GET"} ${new URL(url).pathname} (hung)`);
        return new Promise<Response>((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(signal.reason));
        });
      }
      return this.handle(input, init);
    });
    return this;
  }

  /** The description of every custom rule, in order. */
  customDescriptions(): string[] {
    return (this.customRules ?? []).map((rule) => rule.description ?? "");
  }

  private rulesOf(phase: FakePhase): FakeRule[] | null {
    if (phase === "custom") return this.customRules;
    if (phase === "managed") return this.managedRules;
    return this.rateLimitRules;
  }

  private setRulesOf(phase: FakePhase, rules: FakeRule[]): void {
    if (phase === "custom") this.customRules = rules;
    else if (phase === "managed") this.managedRules = rules;
    else this.rateLimitRules = rules;
  }

  /** Cloudflare's refusal of a rate-limit rule the zone's plan does not allow, or null. */
  private rateLimitRefusal(rule: Record<string, unknown>): string | null {
    const limits = FAKE_RATE_LIMIT_PLANS[this.plan ?? ""];
    if (limits === undefined) return "rate limiting rules are not available on this plan";
    const config = rule.ratelimit as Record<string, unknown> | undefined;
    if (config === undefined) return "a rate limiting rule needs a ratelimit object";
    if (!limits.cookie && String(rule.expression ?? "").includes("http.cookie")) return "the field http.cookie is not allowed on this plan";
    if (Number(config.period) > limits.maxPeriod) return "period is not allowed on this plan";
    if (Number(config.mitigation_timeout) > limits.maxMitigation) return "mitigation_timeout is not allowed on this plan";
    if (config.requests_to_origin === true && !limits.cacheExclusion) return "requests_to_origin is not allowed on this plan";
    if (!Array.isArray(config.characteristics) || !config.characteristics.includes("cf.colo.id")) return "characteristics must include cf.colo.id";
    return null;
  }

  private newId(): string {
    const id = `new-${this.nextId}`;
    this.nextId += 1;
    return id;
  }

  private insertAt(rules: FakeRule[], rule: FakeRule, position: unknown): void {
    const place = position as { before?: string; after?: string; index?: number } | undefined;
    if (place === undefined) {
      rules.push(rule);
      return;
    }
    if (typeof place.before === "string") {
      const anchor = rules.findIndex((candidate) => candidate.id === place.before);
      if (anchor === -1) throw new Error(`position.before names an unknown rule ${place.before}`);
      rules.splice(anchor, 0, rule);
      return;
    }
    if (typeof place.after === "string") {
      const anchor = rules.findIndex((candidate) => candidate.id === place.after);
      if (anchor === -1) throw new Error(`position.after names an unknown rule ${place.after}`);
      rules.splice(anchor + 1, 0, rule);
      return;
    }
    throw new Error("unsupported position");
  }

  private definitionOf(body: Record<string, unknown>, id: string): FakeRule {
    const definition: Record<string, unknown> = { ...body, id };
    delete definition.position;
    return definition as unknown as FakeRule;
  }

  private handle(input: RequestInfo | URL, init: RequestInit | undefined): Response {
    let url: string;
    if (typeof input === "string") url = input;
    else if (input instanceof URL) url = input.toString();
    else url = input.url;
    const method = init?.method ?? "GET";
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    const parsed = new URL(url);
    const path = parsed.pathname;
    this.requests.push(`${method} ${path}`);
    let body: Record<string, unknown> | undefined;
    if (typeof init?.body === "string") body = JSON.parse(init.body) as Record<string, unknown>;

    if (path === "/client/v4/zones" && method === "GET") {
      const zone: Record<string, unknown> = { id: FAKE_ZONE_ID, name: parsed.searchParams.get("name"), account: { id: FAKE_ACCOUNT_ID } };
      if (this.plan !== null) zone.plan = { legacy_id: this.plan };
      return jsonResponse({ success: true, result: [zone] });
    }
    if (path.startsWith(`/client/v4/accounts/${FAKE_ACCOUNT_ID}/rules/lists`)) {
      return this.handleList(method, path, parsed.searchParams, init?.body);
    }
    for (const candidate of FAKE_PHASES) {
      if (path !== `/client/v4/zones/${FAKE_ZONE_ID}/rulesets/phases/${PHASE_NAMES[candidate]}/entrypoint` || method !== "GET") continue;
      if (this.failRead === candidate) return jsonResponse({ success: false, errors: [{ message: "Authentication error" }] }, 403);
      const rules = this.rulesOf(candidate);
      if (rules === null) return jsonResponse({ success: false, errors: [{ message: "not found" }] }, 404);
      return jsonResponse({ success: true, result: { id: RULESET_IDS[candidate], rules: cloneRules(rules) } });
    }

    // Writes.
    const ruleMatch = new RegExp(`^/client/v4/zones/${FAKE_ZONE_ID}/rulesets/(rs-custom|rs-managed|rs-ratelimit)/rules(?:/([^/]+))?$`).exec(path);
    let phase: FakePhase = "custom";
    let ruleId: string | null = null;
    if (path === `/client/v4/zones/${FAKE_ZONE_ID}/rulesets` && method === "POST") {
      const named = FAKE_PHASES.find((candidate) => PHASE_NAMES[candidate] === body?.phase);
      if (named === undefined) throw new Error(`entrypoint create for an unknown phase ${String(body?.phase)}`);
      phase = named;
    } else if (ruleMatch !== null) {
      phase = FAKE_PHASES.find((candidate) => RULESET_IDS[candidate] === ruleMatch[1]) as FakePhase;
      ruleId = ruleMatch[2] === undefined ? null : decodeURIComponent(ruleMatch[2]);
    } else {
      throw new Error(`unexpected fetch ${method} ${url}`);
    }
    const target = this.rulesOf(phase);
    let description = String(body?.description ?? "");
    if (method === "POST" && ruleMatch === null) description = "entrypoint";
    if (method === "DELETE") {
      description = target?.find((rule) => rule.id === ruleId)?.description ?? "";
    }
    const write: FakeWrite = { method, phase, description, ruleId, body };
    if ((method === "PATCH" || method === "DELETE") && ruleId !== null && !(target ?? []).some((rule) => rule.id === ruleId)) {
      return jsonResponse({ success: false, errors: [{ message: "rule not found" }] }, 404);
    }
    const anchor = (body?.position as { before?: string; after?: string } | undefined) ?? {};
    const anchorId = anchor.before ?? anchor.after;
    if (anchorId !== undefined && !(target ?? []).some((rule) => rule.id === anchorId)) {
      return jsonResponse({ success: false, errors: [{ message: `position names an unknown rule ${anchorId}` }] }, 400);
    }
    if (this.failWrite !== null && this.failWrite(write)) {
      return jsonResponse({ success: false, errors: [{ code: 20200, message: "simulated failure" }] }, 500);
    }
    // Cloudflare refuses an expression over 4,096 characters, so the fake does too.
    const writtenRules = (body?.rules as Array<Record<string, unknown>> | undefined) ?? (body === undefined ? [] : [body]);
    for (const rule of writtenRules) {
      if (typeof rule.expression === "string" && rule.expression.length > WAF_EXPRESSION_MAX_LENGTH) {
        return jsonResponse({ success: false, errors: [{ code: 20120, message: "expression is too long" }] }, 400);
      }
      if (phase === "ratelimit" && method !== "DELETE") {
        const refusal = this.rateLimitRefusal(rule);
        if (refusal !== null) return jsonResponse({ success: false, errors: [{ code: 20217, message: refusal }] }, 400);
      }
    }
    if (phase === "ratelimit" && method === "POST") {
      const limits = FAKE_RATE_LIMIT_PLANS[this.plan ?? ""];
      const after = (target?.length ?? 0) + writtenRules.length;
      if (limits === undefined || after > limits.rules) {
        return jsonResponse({ success: false, errors: [{ code: 20210, message: "exceeded the maximum number of rate limiting rules" }] }, 400);
      }
    }
    this.writes.push(write);

    const rulesetId = RULESET_IDS[phase];
    if (method === "POST" && ruleMatch === null) {
      const created = ((body?.rules ?? []) as Array<Record<string, unknown>>).map((rule) => this.definitionOf(rule, this.newId()));
      this.setRulesOf(phase, created);
    } else {
      if (target === null) throw new Error(`write to a missing ${phase} entrypoint`);
      if (method === "POST") {
        this.insertAt(target, this.definitionOf(body ?? {}, this.newId()), body?.position);
      } else if (method === "PATCH") {
        const index = target.findIndex((rule) => rule.id === ruleId);
        if (index === -1) return jsonResponse({ success: false, errors: [{ message: "rule not found" }] }, 404);
        target.splice(index, 1);
        const replacement = this.definitionOf(body ?? {}, ruleId as string);
        if (body?.position === undefined) target.splice(index, 0, replacement);
        else this.insertAt(target, replacement, body.position);
      } else if (method === "DELETE") {
        const index = target.findIndex((rule) => rule.id === ruleId);
        if (index === -1) return jsonResponse({ success: false, errors: [{ message: "rule not found" }] }, 404);
        target.splice(index, 1);
      } else {
        throw new Error(`unexpected write method ${method}`);
      }
    }
    if (phase === "custom") this.snapshots.push(cloneRules(this.customRules ?? []));
    return jsonResponse({ success: true, result: { id: rulesetId, rules: cloneRules(this.rulesOf(phase) ?? []) } });
  }

  /** The account lists API, as Cloudflare documents it (list, create, items read with cursors, items add/delete). */
  private handleList(method: string, path: string, query: URLSearchParams, rawBody: BodyInit | null | undefined): Response {
    if (this.denyListCalls || (this.denyListWrites && method !== "GET")) {
      return jsonResponse({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, 403);
    }
    const body: unknown = typeof rawBody === "string" ? JSON.parse(rawBody) : undefined;
    const base = `/client/v4/accounts/${FAKE_ACCOUNT_ID}/rules/lists`;
    if (path === base && method === "GET") {
      const result = this.lists.map((list) => ({
        id: list.id,
        name: list.name,
        kind: list.kind,
        description: list.description,
        num_items: list.items.length,
      }));
      return jsonResponse({ success: true, result });
    }
    if (path === base && method === "POST") {
      const request = body as { name: string; kind: string; description: string };
      if (this.lists.some((list) => list.name === request.name)) {
        return jsonResponse({ success: false, errors: [{ code: 10001, message: "duplicate list name" }] }, 400);
      }
      const list: FakeList = { id: `list-${this.nextId}`, name: request.name, kind: request.kind, description: request.description, items: [] };
      this.nextId += 1;
      this.lists.push(list);
      this.listWrites.push(`POST ${list.name}`);
      return jsonResponse({ success: true, result: { id: list.id, name: list.name, kind: list.kind, description: list.description } });
    }
    const itemsMatch = new RegExp(`^${base}/([^/]+)/items$`).exec(path);
    if (itemsMatch === null) throw new Error(`unexpected list call ${method} ${path}`);
    const list = this.lists.find((candidate) => candidate.id === decodeURIComponent(itemsMatch[1] as string));
    if (list === undefined) return jsonResponse({ success: false, errors: [{ message: "list not found" }] }, 404);
    if (method === "GET") {
      const start = Number(query.get("cursor") ?? "0");
      const page = list.items.slice(start, start + this.listItemsPageSize);
      const nextStart = start + this.listItemsPageSize;
      const resultInfo = nextStart < list.items.length ? { cursors: { after: String(nextStart) } } : { cursors: {} };
      return jsonResponse({ success: true, result: page, result_info: resultInfo });
    }
    if (method === "DELETE") {
      const removeIds = new Set(((body as { items: Array<{ id: string }> }).items ?? []).map((item) => item.id));
      list.items = list.items.filter((item) => !removeIds.has(item.id));
      this.listWrites.push(`DELETE ${list.name} items`);
      return jsonResponse({ success: true, result: { operation_id: `op-${this.nextId++}` } });
    }
    if (method === "POST") {
      for (const item of body as Array<{ ip: string }>) {
        list.items.push({ id: `item-${this.nextId}`, ip: item.ip });
        this.nextId += 1;
      }
      this.listWrites.push(`POST ${list.name} items`);
      return jsonResponse({ success: true, result: { operation_id: `op-${this.nextId++}` } });
    }
    throw new Error(`unexpected list call ${method} ${path}`);
  }
}

/** A request, as the clause evaluator below reads it. */
interface ExampleRequest {
  host: string;
  path: string;
  ip: string;
  userAgent: string;
  /** hub#737: the raw query string, without `?`. Absent = none. */
  query?: string;
  /** hub#737: ip.src.country. Absent = unknown. */
  country?: string;
}

/** Cloudflare's http.request.uri.path.extension: after the last dot of the last segment, lowercased. */
function pathExtension(path: string): string {
  const lastSegment = path.split("/").pop() ?? "";
  const lastDot = lastSegment.lastIndexOf(".");
  if (lastDot <= 0) return "";
  return lastSegment.slice(lastDot + 1).toLowerCase();
}

function quotedValues(setBody: string): string[] {
  return [...setBody.matchAll(/"([^"]*)"/g)].map((match) => match[1] as string);
}

function hostTestMatches(hostTest: string, host: string): boolean {
  // Cloudflare does not lowercase http.host: the site test lowercases it, the global test does not.
  const included = /^lower\(http\.host\) in \{(.*)\}$/.exec(hostTest);
  if (included !== null) return quotedValues(included[1] as string).includes(host.toLowerCase());
  const excluded = /^not http\.host in \{(.*)\}$/.exec(hostTest);
  if (excluded !== null) return !quotedValues(excluded[1] as string).includes(host);
  throw new Error(`not a host test the evaluator knows: ${hostTest}`);
}

/** Cloudflare's url_decode() without options: one pass, `%XX` and `+` decode, a bad escape stays. */
function urlDecodeOnce(text: string): string {
  return text.replace(/\+/g, " ").replace(/%([0-9a-fA-F]{2})/g, (_escape, hex: string) => String.fromCharCode(parseInt(hex, 16)));
}

/**
 * True when one of OUR canonical clause forms matches the request. A tiny evaluator for exactly the
 * forms buildEdgeClauses renders (single IPs only); any other text throws, so a test cannot pass by
 * a form it does not understand.
 */
function clauseMatches(clause: string, request: ExampleRequest): boolean {
  // hub#737: a country exemption ends an ip, User-Agent or query clause inside its parentheses.
  const countryClause = /^(\(.*) and not ip\.src\.country in \{([^}]*)\}\)$/.exec(clause);
  if (countryClause !== null) {
    if (quotedValues(countryClause[2] as string).includes(request.country ?? "")) return false;
    return clauseMatches(`${countryClause[1] as string})`, request);
  }
  // hub#737: a query alone, or a query AND-ed after an ip set or a User-Agent. doubleyoup#759: the
  // query is tested decoded, so the evaluator decodes it once as Cloudflare's url_decode() does.
  const decodedQuery = urlDecodeOnce(request.query ?? "");
  const queryOnlyClause = /^\(url_decode\(http\.request\.uri\.query\) contains "([^"]*)" and (.*)\)$/.exec(clause);
  if (queryOnlyClause !== null) {
    return decodedQuery.includes(queryOnlyClause[1] as string) && hostTestMatches(queryOnlyClause[2] as string, request.host);
  }
  const andQueryClause = /^\((.*?) and url_decode\(http\.request\.uri\.query\) contains "([^"]*)" and (.*)\)$/.exec(clause);
  if (andQueryClause !== null) {
    if (!decodedQuery.includes(andQueryClause[2] as string)) return false;
    return clauseMatches(`(${andQueryClause[1] as string} and ${andQueryClause[3] as string})`, request);
  }
  const ipClause = /^\(ip\.src in \{([^}]*)\} and (.*)\)$/.exec(clause);
  if (ipClause !== null) {
    return (ipClause[1] as string).split(" ").includes(request.ip) && hostTestMatches(ipClause[2] as string, request.host);
  }
  const userAgentClause = /^\(http\.user_agent contains "([^"]*)" and (.*)\)$/.exec(clause);
  if (userAgentClause !== null) {
    return request.userAgent.includes(userAgentClause[1] as string) && hostTestMatches(userAgentClause[2] as string, request.host);
  }
  const allClause = /^\((.*) and not http\.request\.uri\.path\.extension in \{([^}]*)\}(?: and not ip\.src in \{([^}]*)\})?\)$/.exec(clause);
  if (allClause !== null) {
    const exempt = quotedValues(allClause[2] as string).includes(pathExtension(request.path));
    // hub#709: the optional platform check exemption.
    const platformCheckIps = allClause[3] === undefined ? [] : allClause[3].split(" ");
    const fromPlatformCheck = platformCheckIps.includes(request.ip);
    return hostTestMatches(allClause[1] as string, request.host) && !exempt && !fromPlatformCheck;
  }
  // A bare host test: the pre-A9 `all` form.
  return hostTestMatches(clause, request.host);
}

function anyClauseMatches(clauses: readonly string[], request: ExampleRequest): boolean {
  return clauses.some((clause) => clauseMatches(clause, request));
}

/** The clauses of every chunk rule in a phase snapshot, keyed by chunk description. */
function chunkClauses(rules: readonly FakeRule[]): Map<string, Set<string>> {
  const chunks = new Map<string, Set<string>>();
  for (const rule of rules) {
    if (classifyWafRuleDescription(rule.description).owner !== "chunk") continue;
    chunks.set(rule.description as string, new Set(splitChunkExpression(rule.expression ?? "")));
  }
  return chunks;
}

/** Every (chunk kind, clause) pair present in a snapshot, as "block|<clause>" strings. */
function presentClauses(rules: readonly FakeRule[]): Set<string> {
  const present = new Set<string>();
  for (const [description, clauses] of chunkClauses(rules)) {
    const kind = description.startsWith("doubleyoup-edge-block:") ? "block" : "challenge";
    for (const clause of clauses) present.add(`${kind}|${clause}`);
  }
  return present;
}

/** The writes as "METHOD description" strings, for order assertions. */
function writeLog(fake: FakeCloudflare): string[] {
  return fake.writes.map((write) => `${write.method} ${write.description}`);
}

afterEach(() => {
  vi.restoreAllMocks();
});

// ── golden text ───────────────────────────────────────────────────────────────────────

/** The static-file exemption every `all` clause carries (Amendment A9), as golden text. */
const STATIC_EXEMPTION =
  'not http.request.uri.path.extension in {"css" "js" "jpg" "jpeg" "gif" "png" "webp" "svg" "woff" "woff2"}';

describe("waf-edge-sync: golden rule text", () => {
  it("renders each clause form canonically: sorted, de-duplicated, fixed spacing", () => {
    const entries: EdgeClauseEntry[] = [
      // Site ip: the IPs and the hosts are sorted, whatever order they arrive in.
      { hosts: ["b.example.com", "a.example.org"], ips: ["198.51.100.7", "192.0.2.0/24"], uas: [], all: false },
      // Site ua: one clause per User-Agent.
      { hosts: ["a.example.com"], ips: [], uas: ["ZetaBot/2.0", "BadBot/1.0 (+https://bad.example)"], all: false },
      // Site all.
      { hosts: ["www.a.example.com", "a.example.com"], ips: [], uas: [], all: true },
      // Global entries: the host test becomes "every host but the zone's infrastructure".
      { hosts: [], ips: ["2001:db8::/32"], uas: ["EvilCrawler/9"], all: true },
      // A second entry rendering an identical clause is one clause, not two.
      { hosts: ["a.example.org", "b.example.com"], ips: ["192.0.2.0/24", "198.51.100.7"], uas: [], all: false },
    ];
    const built = buildEdgeClauses(entries, ["host.example.com", "cell-x.example.com"]);
    expect(built).toEqual({
      ok: true,
      clauses: [
        '(http.user_agent contains "BadBot/1.0 (+https://bad.example)" and lower(http.host) in {"a.example.com"})',
        '(http.user_agent contains "EvilCrawler/9" and not http.host in {"cell-x.example.com" "host.example.com"})',
        '(http.user_agent contains "ZetaBot/2.0" and lower(http.host) in {"a.example.com"})',
        '(ip.src in {192.0.2.0/24 198.51.100.7} and lower(http.host) in {"a.example.org" "b.example.com"})',
        '(ip.src in {2001:db8::/32} and not http.host in {"cell-x.example.com" "host.example.com"})',
        `(lower(http.host) in {"a.example.com" "www.a.example.com"} and ${STATIC_EXEMPTION})`,
        `(not http.host in {"cell-x.example.com" "host.example.com"} and ${STATIC_EXEMPTION})`,
      ],
    });
    // A10: both static lists are exactly the cell nginx static set.
    const nginxStaticSet = ["css", "gif", "jpeg", "jpg", "js", "png", "svg", "webp", "woff", "woff2"];
    expect([...EDGE_STATIC_EXTENSIONS].sort()).toEqual(nginxStaticSet);
    expect([...RATE_LIMIT_STATIC_EXTENSIONS].sort()).toEqual(nginxStaticSet);
    // Every form the builder renders is one the chunk parser accepts as ours.
    if (built.ok) {
      for (const clause of built.clauses) expect(isCanonicalEdgeClause(clause), clause).toBe(true);
    }
  });

  it("A9: an `all` clause leaves static files alone, while an ip ban on the same site still covers them", () => {
    const siteHosts = ["www.a.example.com", "a.example.com"];
    const challenge = buildEdgeClauses([{ hosts: siteHosts, ips: [], uas: [], all: true }], EXCLUDED_HOSTS);
    const block = buildEdgeClauses([{ hosts: siteHosts, ips: ["192.0.2.7"], uas: [], all: false }], EXCLUDED_HOSTS);
    const globalChallenge = buildEdgeClauses([{ hosts: [], ips: [], uas: [], all: true }], EXCLUDED_HOSTS);
    if (!challenge.ok || !block.ok || !globalChallenge.ok) throw new Error("fixture clauses refused");
    const visitor = { ip: "203.0.113.5", userAgent: "Mozilla/5.0 (example)" };
    const banned = { ip: "192.0.2.7", userAgent: "Mozilla/5.0 (example)" };
    const page = { ...visitor, host: "www.a.example.com", path: "/" };

    // Site Under Attack: pages are challenged; images, styles, scripts and fonts are not.
    expect(anyClauseMatches(challenge.clauses, page)).toBe(true);
    expect(anyClauseMatches(challenge.clauses, { ...page, path: "/index.php" })).toBe(true);
    expect(anyClauseMatches(challenge.clauses, { ...page, path: "/logo.png.php" })).toBe(true);
    for (const path of ["/wp-content/uploads/logo.png", "/LOGO.PNG", "/wp-content/themes/t/style.css", "/app.js", "/fonts/a.woff2"]) {
      expect(anyClauseMatches(challenge.clauses, { ...page, path }), path).toBe(false);
    }
    // A10: extensions the cell nginx sends to PHP are challenged like pages.
    for (const path of ["/favicon.ico", "/img/hero.avif", "/fonts/a.ttf", "/app.js.map"]) {
      expect(anyClauseMatches(challenge.clauses, { ...page, path }), path).toBe(true);
    }
    // A10: the Host header's case does not matter to a site clause.
    expect(anyClauseMatches(challenge.clauses, { ...page, host: "WWW.A.Example.COM" })).toBe(true);
    expect(anyClauseMatches(block.clauses, { ...banned, host: "A.EXAMPLE.com", path: "/" })).toBe(true);
    // An ip ban on the SAME site still covers its static files: a banned IP stays banned.
    expect(anyClauseMatches(block.clauses, { ...banned, host: "a.example.com", path: "/wp-content/uploads/logo.png" })).toBe(true);
    expect(anyClauseMatches(block.clauses, { ...banned, host: "a.example.com", path: "/" })).toBe(true);
    expect(anyClauseMatches(block.clauses, { ...visitor, host: "a.example.com", path: "/" })).toBe(false);
    for (const clause of block.clauses) expect(clause).not.toContain("http.request.uri.path.extension");

    // Global under_attack: the same exemption, every host but the zone's infrastructure.
    expect(anyClauseMatches(globalChallenge.clauses, { ...visitor, host: "shop.example.org", path: "/cart" })).toBe(true);
    expect(anyClauseMatches(globalChallenge.clauses, { ...visitor, host: "shop.example.org", path: "/img/hero.webp" })).toBe(false);
    expect(anyClauseMatches(globalChallenge.clauses, { ...visitor, host: "host.example.com", path: "/" })).toBe(false);
  });

  it("joins a chunk's clauses sorted with ' or ', and builds the chunk and xmlrpc rule bodies", () => {
    const clauses = ['http.host in {"b.example.com"}', '(ip.src in {192.0.2.1} and http.host in {"a.example.com"})'];
    expect(joinChunkClauses(clauses)).toBe(
      '(ip.src in {192.0.2.1} and http.host in {"a.example.com"}) or http.host in {"b.example.com"}',
    );
    expect(buildEdgeChunkRule("block", 3, clauses)).toEqual({
      description: "doubleyoup-edge-block:3",
      expression: '((ip.src in {192.0.2.1} and http.host in {"a.example.com"}) or http.host in {"b.example.com"}) and not cf.client.bot',
      action: "block",
      enabled: true,
    });
    expect(buildEdgeChunkRule("challenge", 1, clauses).action).toBe("managed_challenge");
    expect(buildEdgeChunkRule("challenge", 1, clauses).description).toBe("doubleyoup-edge-challenge:1");

    expect(wafXmlrpcExpression()).toBe('http.request.uri.path eq "/xmlrpc.php"');
    expect(buildXmlrpcRule(true)).toEqual({
      description: "doubleyoup-xmlrpc",
      expression: 'http.request.uri.path eq "/xmlrpc.php"',
      action: "block",
      enabled: true,
    });
    expect(buildXmlrpcRule(false).enabled).toBe(false);
    expect(EDGE_CHUNK_MAX_LENGTH).toBeLessThan(WAF_EXPRESSION_MAX_LENGTH);
  });

  it("splits a chunk expression back into its exact clauses, even with ' or ' inside a quoted User-Agent", () => {
    const clauses = [
      '(http.user_agent contains "this or that) {x}" and http.host in {"a.example.com"})',
      '(ip.src in {192.0.2.1} and not http.host in {"cell-x.example.com"})',
      'http.host in {"a.example.com" "b.example.com"}',
    ];
    expect(splitChunkExpression(joinChunkClauses(clauses))).toEqual(clauses);
    expect(splitChunkExpression("")).toEqual([]);
    // A hand-edited chunk comes back as its top-level disjuncts.
    expect(splitChunkExpression('(a or b) or c and d or "x or y"')).toEqual(["(a or b)", "c and d", '"x or y"']);
  });

  it("classifies rules by EXACT description: baseline, chunk, legacy, foreign", () => {
    for (const description of WAF_SYNC_BASELINE_DESCRIPTIONS) {
      expect(classifyWafRuleDescription(description)).toEqual({ owner: "baseline" });
    }
    expect(WAF_SYNC_BASELINE_DESCRIPTIONS).toEqual([
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      WAF_EXEC_SKIP_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_PROBE_PATHS_DESCRIPTION,
      "doubleyoup-edge-list-block",
      "doubleyoup-edge-list-challenge",
      "doubleyoup-edge-asn-challenge",
      "doubleyoup-agent-lock",
    ]);
    expect(classifyWafRuleDescription("doubleyoup-edge-block:12")).toEqual({ owner: "chunk", kind: "block", chunkNumber: 12 });
    expect(classifyWafRuleDescription("doubleyoup-edge-challenge:1")).toEqual({ owner: "chunk", kind: "challenge", chunkNumber: 1 });
    expect(classifyWafRuleDescription("doubleyoup-ban:abc123")).toEqual({ owner: "legacy" });
    expect(classifyWafRuleDescription("doubleyoup-geo:site:allow-ips")).toEqual({ owner: "legacy" });
    for (const foreign of [
      undefined,
      "",
      "doubleyoup-edge-block:0",
      "doubleyoup-edge-block:01",
      "doubleyoup-edge-block:x",
      "doubleyoup-edge-block:",
      "doubleyoup-xmlrpc ",
      "tmp-block-xmlrpc",
      "doubleyoup-managed-ruleset",
    ]) {
      expect(classifyWafRuleDescription(foreign)).toEqual({ owner: "foreign" });
    }
  });
});

// ── the params validator (twin of app's) ──────────────────────────────────────────────

describe("waf-edge-sync: params validation", () => {
  const FULL = {
    block: [
      { key: "ban1", hosts: ["a.example.com", "shop.example.org"], ips: ["192.0.2.7"], uas: [] },
      { key: "ban2", hosts: [], ips: [], uas: ["BadBot/1.0 (+https://bad.example)"] },
    ],
    challenge: [
      { key: "ban3", hosts: ["a.example.com"], all: true, ips: [], uas: [] },
      { key: "ban4", hosts: [], ips: ["2001:db8::/32"], uas: [] },
    ],
  };

  it("accepts a full job and returns a FRESH object with only the known keys (reservedSlots defaults to 3)", () => {
    const raw = rawParams(FULL);
    delete raw.reservedSlots;
    const verdict = validateWafEdgeSyncParams(raw);
    expect(verdict).toEqual({
      ok: true,
      params: {
        zone: ZONE,
        baseline: {
          enabled: true,
          excludedHosts: EXCLUDED_HOSTS,
          agentHosts: AGENT_HOSTS,
          includeManagedRuleset: false,
          xmlrpc: "block",
        },
        block: FULL.block,
        challenge: FULL.challenge,
        reservedSlots: 3,
        retireLegacy: false,
        rateLimit: { enabled: false },
      },
    });
    if (!verdict.ok) throw new Error("unreachable");
    expect(verdict.params.block[0]?.hosts).not.toBe(FULL.block[0]?.hosts);
    expect(validParams({ reservedSlots: 0 }).reservedSlots).toBe(0);
    expect(validParams({ reservedSlots: 10 }).reservedSlots).toBe(10);
  });

  it("refuses an unknown key at EVERY level — a rule text or a country list never rides along", () => {
    const refusals: Array<Record<string, unknown>> = [
      rawParams({ expression: "true" }),
      rawParams({ baseline: { ...(rawParams().baseline as object), countries: ["AU"] } }),
      rawParams({ block: [{ key: "a1", hosts: [], ips: ["192.0.2.1"], uas: [], action: "skip" }] }),
      rawParams({ challenge: [{ key: "a1", hosts: [], ips: ["192.0.2.1"], uas: [], expression: "true" }] }),
      // `all` exists only in the challenge list.
      rawParams({ block: [{ key: "a1", hosts: ["a.example.com"], all: true, ips: [], uas: [] }] }),
    ];
    for (const raw of refusals) {
      const verdict = validateWafEdgeSyncParams(raw);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(/unknown key/);
    }
  });

  it("refuses bad input field by field (fails closed)", () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const entry = (overrides: Record<string, unknown>) => ({ key: "a1", hosts: ["a.example.com"], ips: ["192.0.2.1"], uas: [], ...overrides });
    const bad: Array<Record<string, unknown>> = [
      rawParams({ zone: "Example.com" }),
      rawParams({ zone: "localhost" }),
      rawParams({ baseline: "on" }),
      rawParams({ baseline: { ...baseline, enabled: undefined } }),
      rawParams({ baseline: { ...baseline, enabled: "true" } }),
      rawParams({ baseline: { ...baseline, excludedHosts: [] } }),
      rawParams({ baseline: { ...baseline, excludedHosts: ["host.example.org"] } }),
      rawParams({ baseline: { ...baseline, agentHosts: ["other.example.com"] } }),
      rawParams({ baseline: { ...baseline, agentHosts: [] } }),
      rawParams({ baseline: { ...baseline, includeManagedRuleset: undefined } }),
      rawParams({ baseline: { ...baseline, xmlrpc: "allow" } }),
      rawParams({ baseline: { ...baseline, xmlrpc: undefined } }),
      rawParams({ block: undefined }),
      rawParams({ block: {} }),
      rawParams({ challenge: "none" }),
      rawParams({ block: ["a1"] }),
      rawParams({ block: [entry({ key: "A1" })] }),
      rawParams({ block: [entry({ key: "a".repeat(33) })] }),
      rawParams({ block: [entry({ key: "a-1" })] }),
      rawParams({ block: [entry({ key: "" })] }),
      rawParams({ block: [entry({}), entry({ ips: ["192.0.2.2"] })] }),
      rawParams({ block: [entry({ hosts: ["A.example.com"] })] }),
      rawParams({ block: [entry({ hosts: ["*.example.com"] })] }),
      rawParams({ block: [entry({ hosts: ["192.0.2.1"] })] }),
      rawParams({ block: [entry({ hosts: ["a.example.com."] })] }),
      rawParams({ block: [entry({ hosts: ["host.example.com"] })] }),
      rawParams({ block: [entry({ hosts: ["cell-x.example.com"] })] }),
      rawParams({ block: [entry({ hosts: "a.example.com" })] }),
      rawParams({ block: [entry({ hosts: undefined })] }),
      rawParams({ block: [entry({ ips: undefined })] }),
      rawParams({ block: [entry({ uas: undefined })] }),
      rawParams({ block: [entry({ ips: [], uas: [] })] }),
      rawParams({ challenge: [entry({ ips: [], uas: [], all: false })] }),
      rawParams({ challenge: [entry({ all: "true" })] }),
      rawParams({ block: [entry({ hosts: longHosts("h", 501, 20) })] }),
      rawParams({ block: [entry({ ips: Array.from({ length: 101 }, (_, index) => `10.0.${Math.floor(index / 250)}.${index % 250}`) })] }),
      rawParams({ block: [entry({ ips: [], uas: Array.from({ length: 11 }, (_, index) => `ExampleBot/${index}.0`) })] }),
      rawParams({ reservedSlots: 11 }),
      rawParams({ reservedSlots: -1 }),
      rawParams({ reservedSlots: 1.5 }),
      rawParams({ reservedSlots: "3" }),
      rawParams({ retireLegacy: undefined }),
      rawParams({ retireLegacy: "false" }),
    ];
    expect(validateWafEdgeSyncParams(null).ok).toBe(false);
    expect(validateWafEdgeSyncParams([]).ok).toBe(false);
    for (const raw of bad) {
      const verdict = validateWafEdgeSyncParams(raw);
      if (verdict.ok) throw new Error(`accepted: ${JSON.stringify(raw)}`);
    }
    // Custom domains may lie outside the zone; the zone apex is a host like any other.
    expect(validateWafEdgeSyncParams(rawParams({ block: [entry({ hosts: ["shop.example.org", "example.com"] })] })).ok).toBe(true);
  });

  it("baseline.frontendGeoExemptions: absent and [] mean none; a sorted list comes back as fresh entries (hub#598)", () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const withoutKey = validParams();
    expect(withoutKey.baseline).not.toHaveProperty("frontendGeoExemptions");
    expect(validParams({ baseline: { ...baseline, frontendGeoExemptions: [] } })).toEqual(withoutKey);

    const exemptions = [
      { host: "dash.example.com", cookie: "__Secure-app.session" },
      { host: "portal.example.com", cookie: "sid" },
    ];
    const params = validParams({ baseline: { ...baseline, frontendGeoExemptions: exemptions } });
    expect(params.baseline.frontendGeoExemptions).toEqual(exemptions);
    expect(params.baseline.frontendGeoExemptions).not.toBe(exemptions);
  });

  it("baseline.frontendGeoExemptions: refuses every bad list (hub#598)", () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const refusals: Array<{ value: unknown; reason: RegExp }> = [
      { value: "dash.example.com", reason: /array of 0-5/ },
      { value: [{ host: "Dash.example.com", cookie: "sid" }], reason: /host must be a lowercase hostname/ },
      { value: [{ host: "dash.other.com", cookie: "sid" }], reason: /not the zone apex or inside the zone/ },
      { value: [{ host: "host.example.com", cookie: "sid" }], reason: /is in excludedHosts/ },
      { value: [{ host: "dash.example.com", cookie: "si d" }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: "sid", all: true }], reason: /unknown key "all"/ },
      { value: [{ host: "dash.example.com" }], reason: /cookie must match/ },
      {
        value: Array.from({ length: 6 }, (_, index) => ({ host: `h${index}.example.com`, cookie: "sid" })),
        reason: /array of 0-5/,
      },
      {
        value: [
          { host: "portal.example.com", cookie: "sid" },
          { host: "dash.example.com", cookie: "sid" },
        ],
        reason: /strictly ascending/,
      },
      {
        value: [
          { host: "dash.example.com", cookie: "sid" },
          { host: "dash.example.com", cookie: "sid" },
        ],
        reason: /strictly ascending/,
      },
    ];
    for (const refusal of refusals) {
      const verdict = validateWafEdgeSyncParams(rawParams({ baseline: { ...baseline, frontendGeoExemptions: refusal.value } }));
      if (verdict.ok) throw new Error(`accepted: ${JSON.stringify(refusal.value)}`);
      expect(verdict.reason).toMatch(refusal.reason);
      expect(verdict.reason).toMatch(/baseline\.frontendGeoExemptions/);
    }
    // The key belongs inside baseline only: at the top level it is an unknown key.
    const topLevel = validateWafEdgeSyncParams(rawParams({ frontendGeoExemptions: [] }));
    expect(topLevel.ok).toBe(false);
  });

  it("refuses DUPLICATE list values (app sends de-duplicated params, Amendment A1)", () => {
    const entry = (overrides: Record<string, unknown>) => ({ key: "a1", hosts: ["a.example.com"], ips: ["192.0.2.1"], uas: [], ...overrides });
    for (const duplicate of [
      { hosts: ["a.example.com", "a.example.com"] },
      { ips: ["192.0.2.1", "192.0.2.1"] },
      { uas: ["ExampleBot/1.0", "ExampleBot/1.0"] },
    ]) {
      const verdict = validateWafEdgeSyncParams(rawParams({ block: [entry(duplicate)] }));
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(/twice/);
    }
  });

  it("accepts only CANONICAL IP values (Amendment A3)", () => {
    const canonical = [
      "192.0.2.1",
      "0.0.0.0",
      "255.255.255.255",
      "10.0.0.0/8",
      "192.0.2.0/24",
      "192.0.2.4/31",
      "2001:db8::1",
      "2001:db8::/32",
      "2001:db8:1::/48",
      "2001:d00::/24",
      "1:0:0:1::1",
      "2001:db8:0:1:1:1:1:1",
      "1::1:0:0:1",
      "2001:db8:aaaa:bbbb:cccc:dddd:eeee:fffe/127",
      // A10 boundaries: next to ::/96 and ::ffff:0:0/96, but outside both.
      "64:ff9b::/96",
      "::fffe:0:0/96",
      "::1:0:0:0/80",
      "fe80::/24",
    ];
    for (const value of canonical) {
      expect(canonicalEdgeIpReason(value), value).toBeNull();
    }
    const refused = [
      "192.0.2.1/32", // a host is written bare
      "192.000.2.1", // leading zeros
      "01.2.3.4",
      "256.0.0.1",
      "192.0.2",
      "192.0.2.1.5",
      "192.0.2.0/24 ", // padding
      "192.0.2.1/24", // host bits set
      "10.0.0.0/7", // wider than /8
      "0.0.0.0/0",
      "10.0.0.0/08", // a prefix with a leading zero
      "10.0.0.0/",
      "::/0",
      "2001:db8::/23", // wider than /24
      "2001:db8::1/128", // a host is written bare
      "2001:db8::1/64", // host bits set
      "2001:DB8::1", // upper case
      "2001:0db8::1", // a leading zero
      "2001:db8:0:0:0:0:0:1", // the zero run is not compressed
      "2001:db8::0:1", // not the longest compression
      "1::1:0:0:0:1", // compresses the shorter run
      "2001:db8:0:1:1:1:1:1".replace("0:1:1:1:1:1", ":1:1:1:1:1"), // "::" for ONE zero group
      "::ffff:192.0.2.1", // embedded dotted IPv4
      // A10 (review probe): nothing that overlaps ::/96 or ::ffff:0:0/96, the ranges that carry IPv4.
      "::", // unspecified
      "::1", // loopback, inside ::/96
      "::/96",
      "::ffff:0:0/96",
      "::ffff:102:304", // ::ffff:1.2.3.4, IPv4-mapped
      "::ffff:c000:200/120", // a network inside the mapped range
      "::102:304", // IPv4-compatible
      "::/24", // contains both ranges
      "::/95",
      "2001:db8:::1",
      "1:2:3:4:5:6:7:8:9",
      "gggg::1",
      "",
      42,
    ];
    for (const value of refused) {
      expect(canonicalEdgeIpReason(value), String(value)).not.toBeNull();
    }
    expect(rfc5952Ipv6Text([0x2001, 0xdb8, 0, 0, 1, 0, 0, 1])).toBe("2001:db8::1:0:0:1");
    expect(rfc5952Ipv6Text([1, 0, 1, 1, 1, 1, 1, 1])).toBe("1:0:1:1:1:1:1:1");
  });

  it("accepts a User-Agent only as printable ASCII, 8-256 characters, without \" or \\", () => {
    expect(edgeUserAgentReason("ExampleBot/1.0")).toBeNull();
    expect(edgeUserAgentReason("a".repeat(8))).toBeNull();
    expect(edgeUserAgentReason("a".repeat(256))).toBeNull();
    for (const value of ["a".repeat(7), "a".repeat(257), 'Bad"Bot/1.0', "Bad\\Bot/1.0", "BadBot/1.0\n", "BadBöt/1.0x", 7]) {
      expect(edgeUserAgentReason(value), String(value)).not.toBeNull();
    }
  });
});

// ── splitting ─────────────────────────────────────────────────────────────────────────

describe("waf-edge-sync: deterministic splitting of an oversized entry", () => {
  it("cuts the SORTED hosts into groups of the largest size that fits, whatever order they arrive in", () => {
    const hosts = longHosts("split", 60, 100);
    const entry: EdgeClauseEntry = { hosts, ips: ["192.0.2.9"], uas: [], all: false };
    const whole = `(ip.src in {192.0.2.9} and lower(http.host) in {${[...hosts].sort().map((host) => `"${host}"`).join(" ")}})`;
    expect(whole.length).toBeGreaterThan(EDGE_CHUNK_MAX_LENGTH);

    const first = buildEdgeClauses([entry], EXCLUDED_HOSTS);
    const shuffled = buildEdgeClauses([{ ...entry, hosts: [...hosts].reverse() }], EXCLUDED_HOSTS);
    if (!first.ok || !shuffled.ok) throw new Error("split refused");
    expect(shuffled.clauses).toEqual(first.clauses);
    expect(first.clauses.length).toBeGreaterThan(1);

    // Every clause fits; together they cover every host exactly once, in sorted groups of one size G.
    const sortedHosts = [...hosts].sort();
    const groups = first.clauses.map((clause) => {
      expect(clause.length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
      return [...clause.matchAll(/"([^"]+)"/g)].map((match) => match[1] as string);
    });
    groups.sort((left, right) => sortedHosts.indexOf(left[0] as string) - sortedHosts.indexOf(right[0] as string));
    expect(groups.flat()).toEqual(sortedHosts);
    const groupSize = (groups[0] as string[]).length;
    for (const group of groups.slice(0, -1)) expect(group.length).toBe(groupSize);
    // G is the LARGEST size that fits: groups of G + 1 would overflow somewhere.
    let largerOverflows = false;
    for (let start = 0; start < sortedHosts.length; start += groupSize + 1) {
      const group = sortedHosts.slice(start, start + groupSize + 1);
      const clause = `(ip.src in {192.0.2.9} and lower(http.host) in {${group.map((host) => `"${host}"`).join(" ")}})`;
      if (clause.length > EDGE_CHUNK_MAX_LENGTH) largerOverflows = true;
    }
    expect(largerOverflows).toBe(true);
  });

  it("counts the A9 exemption when it splits: hosts that fit bare but not with the exemption are split", () => {
    const hosts: string[] = [];
    const bareHostTest = () => `lower(http.host) in {${[...hosts].sort().map((host) => `"${host}"`).join(" ")}}`;
    for (let index = 0; bareHostTest().length < 3900; index += 1) {
      hosts.push(`u${index}.${"x".repeat(50)}.example.net`);
    }
    expect(bareHostTest().length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
    expect(`(${bareHostTest()} and ${STATIC_EXEMPTION})`.length).toBeGreaterThan(EDGE_CHUNK_MAX_LENGTH);

    const built = buildEdgeClauses([{ hosts, ips: [], uas: [], all: true }], EXCLUDED_HOSTS);
    if (!built.ok) throw new Error(built.reason);
    expect(built.clauses).toHaveLength(2);
    const covered: string[] = [];
    for (const clause of built.clauses) {
      expect(clause.length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
      expect(clause.endsWith(` and ${STATIC_EXEMPTION})`)).toBe(true);
      covered.push(...quotedValues(clause.slice(0, clause.indexOf(" and not http.request"))));
    }
    expect(covered.sort()).toEqual([...hosts].sort());
  });

  it("refuses (invalid) a global clause or an IP list that cannot fit even with one host — before any custom write", async () => {
    const manyIpv6 = Array.from({ length: 100 }, (_, index) => `2001:db8:a${index}:bbbb:cccc:dddd:eeee:fffe/127`);
    const ipHeavy = buildEdgeClauses([{ hosts: ["a.example.com"], ips: manyIpv6, uas: [], all: false }], EXCLUDED_HOSTS);
    expect(ipHeavy.ok).toBe(false);

    const manyIpv4 = Array.from({ length: 100 }, (_, index) => `198.51.100.${index}`);
    const longExcluded = longHosts("infra", 14, 200).map((host) => host.replace("example.net", "example.com"));
    const globalClause = buildEdgeClauses([{ hosts: [], ips: manyIpv4, uas: [], all: false }], longExcluded);
    expect(globalClause.ok).toBe(false);

    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(
      validParams({ block: [{ key: "heavy", hosts: ["a.example.com"], ips: manyIpv6, uas: [] }] }),
      envWithToken(),
    );
    expect(result).toMatchObject({ ok: false, op: "waf-edge-sync", zone: ZONE, code: "invalid" });
    // The custom phase is not even read; the rate-limit part (off in this job) ran and wrote nothing.
    expect(fake.writes).toEqual([]);
    expect(fake.requests.some((request) => request.includes("http_request_firewall_custom"))).toBe(false);
    expect(result).toMatchObject({ rateLimit: { ok: true, created: [], patched: [], deleted: [] } });
  });
});

// ── the platform check exemption (hub#709) ─────────────────────────────────────────────

describe("waf-edge-sync: platformCheckIps (hub#709)", () => {
  const PLATFORM_IPS = ["2600:1900:4000::1", "34.87.10.20"];
  const PLATFORM_EXEMPTION = " and not ip.src in {2600:1900:4000::1 34.87.10.20}";
  const ENTRIES: EdgeClauseEntry[] = [
    { hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: ["BadBot/1.0"], all: true },
    { hosts: [], ips: [], uas: [], all: true },
  ];

  it("absent or [] in the builder: the clause text is byte-identical to the text without the key", () => {
    const withoutKey = buildEdgeClauses(ENTRIES, EXCLUDED_HOSTS);
    const withEmpty = buildEdgeClauses(ENTRIES, EXCLUDED_HOSTS, []);
    expect(withEmpty).toEqual(withoutKey);
    expect(withoutKey).toEqual({
      ok: true,
      clauses: [
        '(http.user_agent contains "BadBot/1.0" and lower(http.host) in {"a.example.com"})',
        '(ip.src in {192.0.2.7} and lower(http.host) in {"a.example.com"})',
        `(lower(http.host) in {"a.example.com"} and ${STATIC_EXEMPTION})`,
        `(not http.host in {"cell-x.example.com" "host.example.com"} and ${STATIC_EXEMPTION})`,
      ],
    });
  });

  it("present: every `all` clause (site and global) ends with the exemption; ip and ua clauses do not", () => {
    const built = buildEdgeClauses(ENTRIES, EXCLUDED_HOSTS, PLATFORM_IPS);
    expect(built).toEqual({
      ok: true,
      clauses: [
        '(http.user_agent contains "BadBot/1.0" and lower(http.host) in {"a.example.com"})',
        '(ip.src in {192.0.2.7} and lower(http.host) in {"a.example.com"})',
        `(lower(http.host) in {"a.example.com"} and ${STATIC_EXEMPTION}${PLATFORM_EXEMPTION})`,
        `(not http.host in {"cell-x.example.com" "host.example.com"} and ${STATIC_EXEMPTION}${PLATFORM_EXEMPTION})`,
      ],
    });
    // Deterministic: the order the IPs arrive in does not change the text.
    expect(buildEdgeClauses(ENTRIES, EXCLUDED_HOSTS, [...PLATFORM_IPS].reverse())).toEqual(built);
    if (!built.ok) throw new Error(built.reason);
    // The splitter and the planner still read a chunk with the exemption as ours.
    for (const clause of built.clauses) expect(isCanonicalEdgeClause(clause), clause).toBe(true);
    const expression = joinChunkClauses(built.clauses);
    expect(splitChunkExpression(expression)).toEqual(built.clauses);
    expect(chunkClausesForPlanning(expression, built.clauses)).toEqual({ clauses: built.clauses, canonical: true });
    // A chunk written without the key is ours too, so a run that adds the key rewrites it.
    const before = buildEdgeClauses(ENTRIES, EXCLUDED_HOSTS);
    if (!before.ok) throw new Error(before.reason);
    expect(chunkClausesForPlanning(joinChunkClauses(before.clauses), built.clauses).canonical).toBe(true);
  });

  it("present: the platform's check passes Under Attack; every other visitor is still challenged, and an ip ban still blocks", () => {
    const built = buildEdgeClauses(ENTRIES.slice(0, 1), EXCLUDED_HOSTS, PLATFORM_IPS);
    if (!built.ok) throw new Error(built.reason);
    const page = { host: "a.example.com", path: "/", userAgent: "Mozilla/5.0 (example)" };
    expect(anyClauseMatches(built.clauses, { ...page, ip: "203.0.113.5" })).toBe(true);
    expect(anyClauseMatches(built.clauses, { ...page, ip: "34.87.10.20" })).toBe(false);
    expect(anyClauseMatches(built.clauses, { ...page, ip: "2600:1900:4000::1" })).toBe(false);
    // The ua clause has no exemption: the same check IP with a banned User-Agent still matches.
    expect(anyClauseMatches(built.clauses, { ...page, ip: "34.87.10.20", userAgent: "BadBot/1.0" })).toBe(true);
  });

  it("the size check measures the longer `all` clause: hosts that fit without the exemption are split with it", () => {
    const hosts: string[] = [];
    const withoutKey = () => `(lower(http.host) in {${[...hosts].sort().map((host) => `"${host}"`).join(" ")}} and ${STATIC_EXEMPTION})`;
    for (let index = 0; withoutKey().length < EDGE_CHUNK_CLAUSE_BUDGET - 30; index += 1) {
      hosts.push(`u${index}.${"x".repeat(50)}.example.net`);
    }
    // The last host may overshoot; drop hosts until the clause without the key just fits.
    while (withoutKey().length > EDGE_CHUNK_CLAUSE_BUDGET) hosts.pop();
    // Pad with one filler host so the clause ends ~5 characters short of the budget (a host adds its length + 3).
    const gap = EDGE_CHUNK_CLAUSE_BUDGET - withoutKey().length;
    if (gap >= 22) hosts.push(`f${"x".repeat(gap - 8 - 13)}.example.net`);
    expect(withoutKey().length).toBeLessThanOrEqual(EDGE_CHUNK_CLAUSE_BUDGET);
    expect(`${withoutKey().slice(0, -1)}${PLATFORM_EXEMPTION})`.length).toBeGreaterThan(EDGE_CHUNK_CLAUSE_BUDGET);

    const bare = buildEdgeClauses([{ hosts, ips: [], uas: [], all: true }], EXCLUDED_HOSTS);
    if (!bare.ok) throw new Error(bare.reason);
    expect(bare.clauses).toHaveLength(1);

    const exempted = buildEdgeClauses([{ hosts, ips: [], uas: [], all: true }], EXCLUDED_HOSTS, PLATFORM_IPS);
    if (!exempted.ok) throw new Error(exempted.reason);
    expect(exempted.clauses).toHaveLength(2);
    for (const clause of exempted.clauses) {
      expect(clause.length).toBeLessThanOrEqual(EDGE_CHUNK_CLAUSE_BUDGET);
      expect(clause.endsWith(`${PLATFORM_EXEMPTION})`)).toBe(true);
    }
    // The packer counts the full text: the two clauses cannot share one chunk.
    const plans = planStickyChunks([], exempted.clauses);
    expect(plans).toHaveLength(2);
  });

  it("params: absent keeps the params as before; a valid list comes back as a fresh array", () => {
    const withoutKey = validParams();
    expect(withoutKey).not.toHaveProperty("platformCheckIps");
    const ips = ["2600:1900:4000::1", "34.87.10.20", "8.8.8.8"];
    const params = validParams({ platformCheckIps: ips });
    expect(params.platformCheckIps).toEqual(ips);
    expect(params.platformCheckIps).not.toBe(ips);
    expect(validParams({ platformCheckIps: ["1.1.1.1"] }).platformCheckIps).toEqual(["1.1.1.1"]);
  });

  it("params: refuses every bad list with a clear reason", () => {
    const refusals: Array<{ value: unknown; reason: RegExp }> = [
      { value: [], reason: /array of 1-8 IPs/ },
      { value: "34.87.10.20", reason: /array of 1-8 IPs/ },
      { value: null, reason: /array of 1-8 IPs/ },
      { value: Array.from({ length: 9 }, (_, index) => `34.87.10.${index + 10}`), reason: /array of 1-8 IPs/ },
      { value: [3487], reason: /must be a string/ },
      { value: [["34.87.10.20"]], reason: /must be a string/ },
      // Not one canonical single address.
      { value: ["34.87.10.020"], reason: /not one canonical IPv4/ },
      { value: ["34.87.10.0/24"], reason: /not one canonical IPv4/ },
      { value: ["34.87.10.20:443"], reason: /not one canonical IPv6/ },
      { value: [" 34.87.10.20"], reason: /not one canonical IPv4/ },
      { value: ["2600:1900:4000:0:0:0:0:1"], reason: /not one canonical IPv6/ },
      { value: ["2600:1900:4000::A"], reason: /not one canonical IPv6/ },
      { value: ["2600:1900:4000::1/128"], reason: /not one canonical IPv6/ },
      { value: ["fe80::1%eth0"], reason: /not one canonical IPv6/ },
      { value: ["example.com"], reason: /not one canonical IPv4/ },
      // Not public.
      { value: ["10.1.2.3"], reason: /not a public IPv4 address \(it is in 10\.0\.0\.0\/8\)/ },
      { value: ["172.16.0.1"], reason: /not a public IPv4/ },
      { value: ["192.168.1.1"], reason: /not a public IPv4/ },
      { value: ["127.0.0.1"], reason: /not a public IPv4/ },
      { value: ["169.254.169.254"], reason: /not a public IPv4/ },
      { value: ["100.64.0.1"], reason: /100\.64\.0\.0\/10/ },
      { value: ["100.127.255.254"], reason: /100\.64\.0\.0\/10/ },
      { value: ["0.0.0.0"], reason: /not a public IPv4/ },
      { value: ["192.0.2.7"], reason: /not a public IPv4/ },
      { value: ["198.51.100.7"], reason: /not a public IPv4/ },
      { value: ["203.0.113.7"], reason: /not a public IPv4/ },
      { value: ["198.18.0.1"], reason: /not a public IPv4/ },
      { value: ["224.0.0.1"], reason: /not a public IPv4/ },
      { value: ["255.255.255.255"], reason: /not a public IPv4/ },
      { value: ["::"], reason: /outside global unicast/ },
      { value: ["::1"], reason: /outside global unicast/ },
      { value: ["::ffff:34.87.10.20"], reason: /not one canonical IPv6|outside global unicast/ },
      { value: ["fc00::1"], reason: /outside global unicast/ },
      { value: ["fe80::1"], reason: /outside global unicast/ },
      { value: ["ff02::1"], reason: /outside global unicast/ },
      { value: ["2001:db8::1"], reason: /not a public IPv6 address \(it is in 2001:db8::\/32\)/ },
      { value: ["2001::1"], reason: /not a public IPv6/ },
      { value: ["2002:c000:204::1"], reason: /not a public IPv6/ },
      { value: ["3fff::1"], reason: /not a public IPv6/ },
      // Order: strictly ascending in code-unit order, no duplicate.
      { value: ["34.87.10.20", "2600:1900:4000::1"], reason: /strictly ascending.*platformCheckIps\[1\]/ },
      { value: ["8.8.8.8", "34.87.10.20"], reason: /strictly ascending/ },
      { value: ["34.87.10.20", "34.87.10.20"], reason: /strictly ascending/ },
    ];
    for (const refusal of refusals) {
      const verdict = validateWafEdgeSyncParams(rawParams({ platformCheckIps: refusal.value }));
      if (verdict.ok) throw new Error(`accepted: ${JSON.stringify(refusal.value)}`);
      expect(verdict.reason, JSON.stringify(refusal.value)).toMatch(refusal.reason);
      expect(verdict.reason).toMatch(/platformCheckIps/);
    }
    // The key is top-level only: inside baseline it is an unknown key.
    const baseline = rawParams().baseline as Record<string, unknown>;
    expect(validateWafEdgeSyncParams(rawParams({ baseline: { ...baseline, platformCheckIps: ["34.87.10.20"] } })).ok).toBe(false);
  });

  it("actuation: adding the key rewrites our Under Attack chunk in place (one patch, nothing foreign)", async () => {
    const challenge = [{ key: "ua1", hosts: ["a.example.com"], all: true, ips: [], uas: [] }];
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const first = await actuateWafEdgeSync(validParams({ challenge }), envWithToken());
    if (!first.ok) throw new Error(`${first.code}: ${first.detail}`);
    const chunkBefore = fake.customRules?.find((rule) => rule.description === "doubleyoup-edge-challenge:1");
    expect(chunkBefore?.expression).toBe(withBotGuard(`(lower(http.host) in {"a.example.com"} and ${STATIC_EXEMPTION})`));

    const second = await actuateWafEdgeSync(validParams({ challenge, platformCheckIps: PLATFORM_IPS }), envWithToken());
    if (!second.ok) throw new Error(`${second.code}: ${second.detail}`);
    expect(second.foreign).toEqual([]);
    expect(second.created).toEqual([]);
    expect(second.deleted).toEqual([]);
    expect(second.patched).toEqual(["doubleyoup-edge-challenge:1"]);
    const chunkAfter = fake.customRules?.find((rule) => rule.description === "doubleyoup-edge-challenge:1");
    expect(chunkAfter?.expression).toBe(withBotGuard(`(lower(http.host) in {"a.example.com"} and ${STATIC_EXEMPTION}${PLATFORM_EXEMPTION})`));
    expect(chunkAfter?.id).toBe(chunkBefore?.id);
  });
});

describe("waf-edge-sync: baseline.customHostnames (hub#842)", () => {
  const PLATFORM_ZONE = "doubleyoup.com";
  const CUSTOM_HOST = "hosting.aireply.ai";
  const DOCS_HOST = "docs.hosting.aireply.ai";

  /** A platform-zone job: baseline overrides go on top of an in-zone excludedHosts list. */
  function platformJob(baselineOverrides: Record<string, unknown>): Record<string, unknown> {
    return {
      zone: PLATFORM_ZONE,
      baseline: {
        enabled: true,
        excludedHosts: ["agent.doubleyoup.com", CUSTOM_HOST],
        agentHosts: ["agent.doubleyoup.com"],
        includeManagedRuleset: false,
        xmlrpc: "block",
        ...baselineOverrides,
      },
      block: [],
      challenge: [],
      reservedSlots: 3,
      retireLegacy: false,
    };
  }

  function refusalOf(raw: Record<string, unknown>): string {
    const verdict = validateWafEdgeSyncParams(raw);
    if (verdict.ok) throw new Error(`accepted: ${JSON.stringify(raw)}`);
    return verdict.reason;
  }

  it("accepts an out-of-zone excludedHosts entry that customHostnames lists, and returns a fresh array", () => {
    const customHostnames = [CUSTOM_HOST];
    const verdict = validateWafEdgeSyncParams(platformJob({ customHostnames }));
    if (!verdict.ok) throw new Error(verdict.reason);
    expect(verdict.params.baseline.customHostnames).toEqual([CUSTOM_HOST]);
    expect(verdict.params.baseline.customHostnames).not.toBe(customHostnames);
    expect(verdict.params.baseline.excludedHosts).toEqual(["agent.doubleyoup.com", CUSTOM_HOST]);
  });

  it("accepts two custom hostnames and exactly ten", () => {
    const two = [CUSTOM_HOST, DOCS_HOST].sort();
    const verdict = validateWafEdgeSyncParams(platformJob({ excludedHosts: ["agent.doubleyoup.com", ...two], customHostnames: two }));
    expect(verdict.ok).toBe(true);

    const ten = Array.from({ length: 10 }, (_unused, index) => `h${index}.example.org`);
    const tenVerdict = validateWafEdgeSyncParams(platformJob({ excludedHosts: ["agent.doubleyoup.com", ...ten], customHostnames: ten }));
    expect(tenVerdict.ok).toBe(true);
  });

  it("the same job without customHostnames is refused with today's reason, and a job without the key has no key", () => {
    expect(refusalOf(platformJob({}))).toMatch(/baseline\.excludedHosts entry "hosting\.aireply\.ai" is not the zone apex or inside the zone doubleyoup\.com/);
    const inZone = validateWafEdgeSyncParams(platformJob({ excludedHosts: ["agent.doubleyoup.com"] }));
    if (!inZone.ok) throw new Error(inZone.reason);
    expect(inZone.params.baseline).not.toHaveProperty("customHostnames");
  });

  it("refuses an out-of-zone excludedHosts entry that customHostnames does not list", () => {
    const reason = refusalOf(
      platformJob({ excludedHosts: ["agent.doubleyoup.com", CUSTOM_HOST, "evil.example.net"], customHostnames: [CUSTOM_HOST] }),
    );
    expect(reason).toMatch(/entry "evil\.example\.net" is not the zone apex or inside the zone/);
  });

  it("refuses a bad customHostnames list with a clear reason", () => {
    const refusals: Array<{ baseline: Record<string, unknown>; reason: RegExp }> = [
      { baseline: { excludedHosts: ["agent.doubleyoup.com"], customHostnames: ["host.doubleyoup.com"] }, reason: /inside the zone/ },
      { baseline: { excludedHosts: ["agent.doubleyoup.com"], customHostnames: ["doubleyoup.com"] }, reason: /apex or inside the zone/ },
      { baseline: { customHostnames: [CUSTOM_HOST, "other.example.org"].sort() }, reason: /customHostnames entry "other\.example\.org" must also be in baseline\.excludedHosts/ },
      {
        baseline: { excludedHosts: ["agent.doubleyoup.com", CUSTOM_HOST, DOCS_HOST], customHostnames: [CUSTOM_HOST, DOCS_HOST] },
        reason: /strictly ascending/,
      },
      { baseline: { customHostnames: [CUSTOM_HOST, CUSTOM_HOST] }, reason: /strictly ascending/ },
      { baseline: { customHostnames: [] }, reason: /array of 1-10/ },
      { baseline: { customHostnames: "hosting.aireply.ai" }, reason: /array of 1-10/ },
      { baseline: { customHostnames: [CUSTOM_HOST.toUpperCase()] }, reason: /lowercase hostname/ },
      { baseline: { customHostnames: [5] }, reason: /lowercase hostname/ },
    ];
    for (const refusal of refusals) {
      const reason = refusalOf(platformJob(refusal.baseline));
      expect(reason, JSON.stringify(refusal.baseline)).toMatch(refusal.reason);
      expect(reason).toMatch(/customHostnames/);
    }
  });

  it("refuses more than ten entries", () => {
    const eleven = Array.from({ length: 11 }, (_unused, index) => `h${String(index).padStart(2, "0")}.example.org`);
    const reason = refusalOf(platformJob({ excludedHosts: ["agent.doubleyoup.com", ...eleven], customHostnames: eleven }));
    expect(reason).toMatch(/array of 1-10/);
  });

  it("an out-of-zone agentHosts entry stays refused, even when customHostnames lists it", () => {
    const reason = refusalOf(platformJob({ agentHosts: [CUSTOM_HOST], customHostnames: [CUSTOM_HOST] }));
    expect(reason).toMatch(/baseline\.agentHosts entry "hosting\.aireply\.ai" is not the zone apex or inside the zone/);
  });

  it("frontendGeoExemptions stay in-zone only, even when customHostnames lists the host", () => {
    const reason = refusalOf(
      platformJob({
        customHostnames: [CUSTOM_HOST],
        frontendGeoExemptions: [{ host: DOCS_HOST, cookie: "sid" }],
      }),
    );
    expect(reason).toMatch(/frontendGeoExemptions\[0\]\.host "docs\.hosting\.aireply\.ai" is not the zone apex or inside the zone/);
  });

  it("the key is not accepted by waf-rule-upsert, whose host lists stay in-zone only", () => {
    const upsert = {
      zone: PLATFORM_ZONE,
      excludedHosts: ["agent.doubleyoup.com", CUSTOM_HOST],
      agentHosts: ["agent.doubleyoup.com"],
      includeManagedRuleset: false,
    };
    const withoutKey = validateWafRuleUpsertParams(upsert);
    expect(withoutKey.ok).toBe(false);
    const withKey = validateWafRuleUpsertParams({ ...upsert, customHostnames: [CUSTOM_HOST] });
    expect(withKey.ok).toBe(false);
    if (withKey.ok) return;
    expect(withKey.reason).toMatch(/unknown param "customHostnames"/);
  });

  it("the custom hostname lands in the global host exemption of the built rules", () => {
    const built = buildEdgeClauses([{ hosts: [], ips: [], uas: [], all: true }], ["agent.doubleyoup.com", CUSTOM_HOST]);
    expect(built).toEqual({
      ok: true,
      clauses: [`(not http.host in {"agent.doubleyoup.com" "${CUSTOM_HOST}"} and ${STATIC_EXEMPTION})`],
    });
  });
});

describe("waf-edge-sync: baseline.rateLimitExemptHosts (doubleyoup#849)", () => {
  const PLATFORM_ZONE = "doubleyoup.com";
  const PORTAL_HOST = "app.doubleyoup.com";
  const CUSTOM_HOST = "hosting.aireply.ai";
  const PLATFORM_EXCLUDED = ["agent.doubleyoup.com"];
  const RATE_LIMIT_ON = {
    enabled: true,
    origin: { requests: 600, periodSeconds: 60, mitigationSeconds: 600 },
    expensive: { requests: 60, periodSeconds: 10, mitigationSeconds: 3600 },
  };

  /** The acceptance job: both portal hosts skip rate limits, and hosting.aireply.ai is NOT in excludedHosts. */
  function portalJob(baselineOverrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      zone: PLATFORM_ZONE,
      baseline: {
        enabled: true,
        excludedHosts: [...PLATFORM_EXCLUDED],
        agentHosts: [...PLATFORM_EXCLUDED],
        includeManagedRuleset: false,
        xmlrpc: "block",
        probePaths: true,
        customHostnames: [CUSTOM_HOST],
        rateLimitExemptHosts: [PORTAL_HOST, CUSTOM_HOST],
        ...baselineOverrides,
      },
      block: [],
      challenge: [{ key: "ua1", hosts: [], all: true, ips: [], uas: [] }],
      reservedSlots: 3,
      retireLegacy: false,
      rateLimit: RATE_LIMIT_ON,
    };
  }

  function validPortalParams(baselineOverrides: Record<string, unknown> = {}): WafEdgeSyncParams {
    const verdict = validateWafEdgeSyncParams(portalJob(baselineOverrides));
    if (!verdict.ok) throw new Error(verdict.reason);
    return verdict.params;
  }

  function refusalOf(baselineOverrides: Record<string, unknown>): string {
    const verdict = validateWafEdgeSyncParams(portalJob(baselineOverrides));
    if (verdict.ok) throw new Error(`accepted: ${JSON.stringify(baselineOverrides)}`);
    return verdict.reason;
  }

  /** Runs the job on a fresh fake zone; returns every written rule expression by description. */
  async function expressionsAfterSync(params: WafEdgeSyncParams): Promise<Map<string, string>> {
    const fake = new FakeCloudflare(null).install();
    const result = await actuateWafEdgeSync(params, envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(result.rateLimit).toMatchObject({ ok: true });
    const expressions = new Map<string, string>();
    for (const rule of [...(fake.customRules ?? []), ...(fake.rateLimitRules ?? [])]) {
      expressions.set(rule.description ?? "", rule.expression ?? "");
    }
    vi.restoreAllMocks();
    return expressions;
  }

  it("accepts the acceptance job and returns a fresh array", () => {
    const rateLimitExemptHosts = [PORTAL_HOST, CUSTOM_HOST];
    const verdict = validateWafEdgeSyncParams(portalJob({ rateLimitExemptHosts }));
    if (!verdict.ok) throw new Error(verdict.reason);
    expect(verdict.params.baseline.rateLimitExemptHosts).toEqual([PORTAL_HOST, CUSTOM_HOST]);
    expect(verdict.params.baseline.rateLimitExemptHosts).not.toBe(rateLimitExemptHosts);
    expect(verdict.params.baseline.excludedHosts).toEqual(PLATFORM_EXCLUDED);
  });

  it("a job without the key has no key and the same params as before", () => {
    const verdict = validateWafEdgeSyncParams(rawParams());
    if (!verdict.ok) throw new Error(verdict.reason);
    expect(verdict.params.baseline).not.toHaveProperty("rateLimitExemptHosts");
  });

  it("refuses every bad list with a clear reason", () => {
    const refusals: Array<{ baseline: Record<string, unknown>; reason: RegExp }> = [
      { baseline: { rateLimitExemptHosts: [] }, reason: /rateLimitExemptHosts, when present, must be an array of 1-10/ },
      { baseline: { rateLimitExemptHosts: PORTAL_HOST }, reason: /rateLimitExemptHosts, when present, must be an array of 1-10/ },
      { baseline: { rateLimitExemptHosts: [CUSTOM_HOST, PORTAL_HOST] }, reason: /rateLimitExemptHosts must be strictly ascending/ },
      { baseline: { rateLimitExemptHosts: [PORTAL_HOST, PORTAL_HOST, CUSTOM_HOST] }, reason: /rateLimitExemptHosts must be strictly ascending/ },
      { baseline: { rateLimitExemptHosts: [PORTAL_HOST.toUpperCase(), CUSTOM_HOST] }, reason: /rateLimitExemptHosts\[0\] must be a lowercase hostname/ },
      { baseline: { rateLimitExemptHosts: [5, CUSTOM_HOST] }, reason: /rateLimitExemptHosts\[0\] must be a lowercase hostname/ },
      {
        baseline: { rateLimitExemptHosts: [PORTAL_HOST, CUSTOM_HOST, "other.example.org"] },
        reason: /rateLimitExemptHosts\[2\] "other\.example\.org" is not the zone apex or inside the zone doubleyoup\.com, and baseline\.customHostnames does not list it/,
      },
      {
        baseline: { rateLimitExemptHosts: ["agent.doubleyoup.com", CUSTOM_HOST] },
        reason: /rateLimitExemptHosts\[0\] "agent\.doubleyoup\.com" is in baseline\.excludedHosts/,
      },
      {
        baseline: { rateLimitExemptHosts: [PORTAL_HOST] },
        reason: /customHostnames entry "hosting\.aireply\.ai" must also be in baseline\.excludedHosts or baseline\.rateLimitExemptHosts/,
      },
    ];
    for (const refusal of refusals) {
      expect(refusalOf(refusal.baseline), JSON.stringify(refusal.baseline)).toMatch(refusal.reason);
    }

    const eleven = Array.from({ length: 11 }, (_unused, index) => `h${String(index).padStart(2, "0")}.doubleyoup.com`);
    expect(refusalOf({ customHostnames: undefined, rateLimitExemptHosts: eleven })).toMatch(/array of 1-10/);
    const ten = eleven.slice(0, 10);
    expect(validateWafEdgeSyncParams(portalJob({ customHostnames: undefined, rateLimitExemptHosts: ten })).ok).toBe(true);
  });

  it("the zone apex is accepted, and waf-rule-upsert does not accept the key", () => {
    expect(validateWafEdgeSyncParams(portalJob({ customHostnames: undefined, rateLimitExemptHosts: [PLATFORM_ZONE] })).ok).toBe(true);
    const upsert = validateWafRuleUpsertParams({
      zone: PLATFORM_ZONE,
      excludedHosts: PLATFORM_EXCLUDED,
      agentHosts: PLATFORM_EXCLUDED,
      includeManagedRuleset: false,
      rateLimitExemptHosts: [PORTAL_HOST],
    });
    expect(upsert.ok).toBe(false);
    if (upsert.ok) return;
    expect(upsert.reason).toMatch(/unknown param "rateLimitExemptHosts"/);
  });

  it("actuation: the rate-limit and probe-path rules skip both hosts; geo and challenge rules still cover them", async () => {
    const withKey = await expressionsAfterSync(validPortalParams());
    const withoutKey = await expressionsAfterSync(
      validPortalParams({ customHostnames: undefined, rateLimitExemptHosts: undefined }),
    );
    const exemptHostSet = `{"agent.doubleyoup.com" "${PORTAL_HOST}" "${CUSTOM_HOST}"}`;
    const excludedHostSet = '{"agent.doubleyoup.com"}';

    const exemptRuleDescriptions = [RATE_LIMIT_ORIGIN_DESCRIPTION, RATE_LIMIT_EXPENSIVE_DESCRIPTION, WAF_PROBE_PATHS_DESCRIPTION];
    for (const description of exemptRuleDescriptions) {
      expect(withKey.get(description), description).toContain(`http.host in ${exemptHostSet}`);
      expect(withoutKey.get(description), description).toContain(`http.host in ${excludedHostSet}`);
      expect(withoutKey.get(description), description).not.toContain(PORTAL_HOST);
    }

    // Every other rule (geo, block, challenge) is byte-identical with and without the key.
    expect([...withKey.keys()].sort()).toEqual([...withoutKey.keys()].sort());
    for (const [description, expression] of withKey) {
      if (exemptRuleDescriptions.includes(description)) continue;
      expect(expression, description).toBe(withoutKey.get(description));
      expect(expression, description).not.toContain(PORTAL_HOST);
      expect(expression, description).not.toContain(CUSTOM_HOST);
    }
    expect(withKey.get(WAF_FRONTEND_GEO_DESCRIPTION)).toContain(`not (http.host in ${excludedHostSet})`);
    expect(withKey.get("doubleyoup-edge-challenge:1")).toBe(withBotGuard(`(not http.host in ${excludedHostSet} and ${STATIC_EXEMPTION})`));
  });

  it("actuation: a job without the key renders today's rate-limit and probe-path text", async () => {
    const expressions = await expressionsAfterSync(validParams({ baseline: { ...(rawParams().baseline as object), probePaths: true }, rateLimit: RATE_LIMIT_ON }));
    const probe = buildProbePathsRule(EXCLUDED_HOSTS, true);
    if (!probe.ok) throw new Error(probe.reason);
    expect(expressions.get(WAF_PROBE_PATHS_DESCRIPTION)).toBe(probe.rule.expression);
    const rateLimit = buildRateLimitRules({ zone: ZONE, planLegacyId: "pro", excludedHosts: EXCLUDED_HOSTS, ...RATE_LIMIT_ON });
    if (!rateLimit.ok) throw new Error(rateLimit.reason);
    expect(expressions.get(RATE_LIMIT_ORIGIN_DESCRIPTION)).toBe(rateLimit.origin.expression);
    expect(expressions.get(RATE_LIMIT_EXPENSIVE_DESCRIPTION)).toBe(rateLimit.expensive.expression);
  });
});

// ── query and country matchers (hub#737) ──────────────────────────────────────────────

describe("waf-edge-sync: queries and countriesNotIn (hub#737)", () => {
  const SITE_TEST = 'lower(http.host) in {"a.example.com"}';
  const GLOBAL_TEST = 'not http.host in {"cell-x.example.com" "host.example.com"}';
  const COUNTRY_EXEMPTION = ' and not ip.src.country in {"AU" "NZ"}';

  it("renders each new clause form and combination canonically", () => {
    const entries: EdgeClauseEntry[] = [
      // A query alone, on one site.
      { hosts: ["a.example.com"], ips: [], uas: [], queries: ["product-page=", "add-to-cart="], all: false },
      // A User-Agent AND a query, on one site, sparing AU and NZ.
      { hosts: ["a.example.com"], ips: [], uas: ["BadBot/1.0"], queries: ["add-to-cart="], countriesNotIn: ["AU", "NZ"], all: false },
      // An ip set AND a query, global.
      { hosts: [], ips: ["192.0.2.7"], uas: [], queries: ["s="], all: false },
      // A User-Agent with a country exemption only, global.
      { hosts: [], ips: [], uas: ["EvilCrawler/9"], countriesNotIn: ["NZ", "AU"], all: false },
    ];
    const built = buildEdgeClauses(entries, EXCLUDED_HOSTS);
    expect(built).toEqual({
      ok: true,
      clauses: [
        `(http.user_agent contains "BadBot/1.0" and url_decode(http.request.uri.query) contains "add-to-cart=" and ${SITE_TEST}${COUNTRY_EXEMPTION})`,
        `(http.user_agent contains "EvilCrawler/9" and ${GLOBAL_TEST}${COUNTRY_EXEMPTION})`,
        `(ip.src in {192.0.2.7} and url_decode(http.request.uri.query) contains "s=" and ${GLOBAL_TEST})`,
        `(url_decode(http.request.uri.query) contains "add-to-cart=" and ${SITE_TEST})`,
        `(url_decode(http.request.uri.query) contains "product-page=" and ${SITE_TEST})`,
      ],
    });
    if (!built.ok) throw new Error(built.reason);
    for (const clause of built.clauses) expect(isCanonicalEdgeClause(clause), clause).toBe(true);
    // doubleyoup#759: the old raw-query text is no longer canonical, so a chunk holding it is rewritten.
    const rawQueryText = ["http.request.uri.query", "contains"].join(" ");
    expect(isCanonicalEdgeClause(`(${rawQueryText} "add-to-cart=" and ${SITE_TEST})`)).toBe(false);
    const expression = joinChunkClauses(built.clauses);
    expect(splitChunkExpression(expression)).toEqual(built.clauses);
    expect(chunkClausesForPlanning(expression, built.clauses)).toEqual({ clauses: built.clauses, canonical: true });
  });

  it("a query with parentheses, braces and ` or ` stays inside its quoted string when a chunk is split", () => {
    const built = buildEdgeClauses(
      [{ hosts: ["a.example.com"], ips: [], uas: [], queries: ["a=(1) or {x}", "b=)"], all: false }],
      EXCLUDED_HOSTS,
    );
    if (!built.ok) throw new Error(built.reason);
    expect(built.clauses).toHaveLength(2);
    expect(splitChunkExpression(joinChunkClauses(built.clauses))).toEqual(built.clauses);
    for (const clause of built.clauses) expect(isCanonicalEdgeClause(clause), clause).toBe(true);
  });

  it("matches the right requests: host scope, global exclusion, UA AND query, and the country exemption", () => {
    const built = buildEdgeClauses(
      [
        { hosts: ["a.example.com"], ips: [], uas: ["BadBot/1.0"], queries: ["add-to-cart="], countriesNotIn: ["AU"], all: false },
        { hosts: [], ips: [], uas: [], queries: ["xdebug="], all: false },
      ],
      EXCLUDED_HOSTS,
    );
    if (!built.ok) throw new Error(built.reason);
    const bot = { host: "a.example.com", path: "/shop/", ip: "203.0.113.5", userAgent: "BadBot/1.0", query: "add-to-cart=12", country: "BR" };
    expect(anyClauseMatches(built.clauses, bot)).toBe(true);
    expect(anyClauseMatches(built.clauses, { ...bot, host: "A.Example.COM" })).toBe(true);
    // Host scope: another site of the zone is not touched.
    expect(anyClauseMatches(built.clauses, { ...bot, host: "b.example.com" })).toBe(false);
    // AND: a normal browser with the same query, or the bot without it, is not matched.
    expect(anyClauseMatches(built.clauses, { ...bot, userAgent: "Mozilla/5.0 (example)" })).toBe(false);
    expect(anyClauseMatches(built.clauses, { ...bot, query: "p=1" })).toBe(false);
    // doubleyoup#759: a percent-encoded query (PHP decodes it to add-to-cart=12) is still matched.
    expect(anyClauseMatches(built.clauses, { ...bot, query: "add%2Dto%2dcart%3D12" })).toBe(true);
    // The country exemption spares AU only.
    expect(anyClauseMatches(built.clauses, { ...bot, country: "AU" })).toBe(false);
    // Global query ban: every host but the zone's infrastructure.
    const debug = { ...bot, userAgent: "Mozilla/5.0 (example)", query: "xdebug=1" };
    expect(anyClauseMatches(built.clauses, { ...debug, host: "shop.example.org" })).toBe(true);
    expect(anyClauseMatches(built.clauses, { ...debug, host: "host.example.com" })).toBe(false);
    expect(anyClauseMatches(built.clauses, { ...debug, host: "cell-x.example.com" })).toBe(false);
  });

  it("validates and keeps the new keys only when present; the old payload validates to the same bytes", () => {
    const oldBlock = [{ key: "ban1", hosts: ["a.example.com"], ips: [], uas: ["BadBot/1.0"] }];
    // In the validator's (unchanged) output key order, so the byte comparison is exact.
    const oldChallenge = [{ key: "ban2", hosts: ["a.example.com"], ips: [], uas: [], all: true }];
    const oldParams = validParams({ block: oldBlock, challenge: oldChallenge });
    expect(JSON.stringify(oldParams.block)).toBe(JSON.stringify(oldBlock));
    expect(JSON.stringify(oldParams.challenge)).toBe(JSON.stringify(oldChallenge));
    expect(Object.keys(oldParams.block[0] as object)).toEqual(["key", "hosts", "ips", "uas"]);

    const newParams = validParams({
      block: [{ ...oldBlock[0], queries: ["add-to-cart="], countriesNotIn: ["AU", "NZ"] }],
      challenge: [{ key: "ban3", hosts: [], ips: [], uas: [], queries: ["product-page="] }],
    });
    expect(newParams.block[0]).toEqual({ ...oldBlock[0], queries: ["add-to-cart="], countriesNotIn: ["AU", "NZ"] });
    expect(newParams.challenge[0]).toEqual({ key: "ban3", hosts: [], ips: [], uas: [], queries: ["product-page="] });
    // The longest allowed values pass.
    const longest = validParams({
      block: [
        {
          key: "ban1",
          hosts: ["a.example.com"],
          ips: [],
          uas: [],
          queries: Array.from({ length: 20 }, (_, index) => `${String(index).padStart(2, "0")}${"q".repeat(254)}`),
        },
      ],
    });
    expect(longest.block[0]?.queries).toHaveLength(20);
  });

  it("refuses a bad query or country value, refusing the whole job", () => {
    const entry = (overrides: Record<string, unknown>) => ({ key: "a1", hosts: ["a.example.com"], ips: [], uas: ["BadBot/1.0"], ...overrides });
    const bad: Array<[Record<string, unknown>, RegExp]> = [
      [entry({ queries: ['a="b'] }), /must not contain/],
      [entry({ queries: ["a=\\b"] }), /must not contain/],
      [entry({ queries: ["a=\nb"] }), /printable ASCII/],
      [entry({ queries: ["a=\tb"] }), /printable ASCII/],
      [entry({ queries: ["a=\u00e9"] }), /printable ASCII/],
      [entry({ queries: ["q".repeat(257)] }), /1-256/],
      [entry({ queries: [""] }), /1-256/],
      [entry({ queries: [5] }), /string/],
      [entry({ queries: [] }), /when present/],
      [entry({ queries: "add-to-cart=" }), /when present/],
      [entry({ queries: ["a=", "a="] }), /.*/],
      [entry({ queries: Array.from({ length: 21 }, (_, index) => `q${index}=`) }), /.*/],
      [entry({ countriesNotIn: ["au"] }), /2 upper-case/],
      [entry({ countriesNotIn: ["AUS"] }), /2 upper-case/],
      [entry({ countriesNotIn: ["A1"] }), /2 upper-case/],
      [entry({ countriesNotIn: ["NZ", "AU"] }), /strictly ascending/],
      [entry({ countriesNotIn: ["AU", "AU"] }), /.*/],
      [entry({ countriesNotIn: [] }), /when present/],
      [entry({ countriesNotIn: Array.from({ length: 51 }, (_, index) => String.fromCharCode(65 + Math.floor(index / 26), 65 + (index % 26))) }), /.*/],
      // countriesNotIn only narrows a ban: alone it is no ban.
      [entry({ uas: [], countriesNotIn: ["AU"] }), /needs at least one/],
    ];
    for (const [badEntry, reason] of bad) {
      for (const list of ["block", "challenge"]) {
        const verdict = validateWafEdgeSyncParams(rawParams({ [list]: [entry({ key: "ok1" }), badEntry] }));
        expect(verdict.ok, JSON.stringify(badEntry)).toBe(false);
        if (!verdict.ok) expect(verdict.reason, JSON.stringify(badEntry)).toMatch(reason);
      }
    }
    // Under Attack (`all`) takes no query and no country.
    for (const extra of [{ queries: ["a="] }, { countriesNotIn: ["AU"] }]) {
      const verdict = validateWafEdgeSyncParams(
        rawParams({ challenge: [{ key: "a1", hosts: ["a.example.com"], all: true, ips: [], uas: [], ...extra }] }),
      );
      expect(verdict.ok).toBe(false);
    }
  });

  it("counts the new clauses in the Pro cap: a payload that needs more than 20 rules is refused before any write", async () => {
    // 10 User-Agents x 20 queries of ~250 characters = 200 clauses per entry, about 18 chunks each.
    const userAgents = Array.from({ length: 10 }, (_, index) => `BadBot/${index}.0 (+https://bad.example)`);
    const queries = Array.from({ length: 20 }, (_, index) => `${String(index).padStart(2, "0")}=${"q".repeat(240)}`);
    const block = [
      { key: "ban1", hosts: ["a.example.com"], ips: [], uas: userAgents, queries, countriesNotIn: ["AU"] },
      { key: "ban2", hosts: ["b.example.com"], ips: [], uas: userAgents, queries },
    ];
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const refused = await actuateWafEdgeSync(validParams({ block }), envWithToken());
    expect(refused).toMatchObject({ ok: false, op: "waf-edge-sync", zone: ZONE, code: "capExceeded" });
    expect(fake.writes).toEqual([]);

    // The same entries without the query list fit: one User-Agent clause each, one chunk.
    vi.restoreAllMocks();
    const fits = new FakeCloudflare(baselineRulesInOrder()).install();
    const withoutQueries = block.map((entry) => ({ key: entry.key, hosts: entry.hosts, ips: entry.ips, uas: entry.uas }));
    const applied = await actuateWafEdgeSync(validParams({ block: withoutQueries }), envWithToken());
    expect(applied.ok).toBe(true);
    expect(writeLog(fits)).toEqual(["POST doubleyoup-edge-block:1"]);
  });

  it("writes a query and country chunk on a Pro zone, and a second identical run writes nothing", async () => {
    const block = [{ key: "ban1", hosts: ["a.example.com"], ips: [], uas: ["BadBot/1.0"], queries: ["add-to-cart="], countriesNotIn: ["AU"] }];
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const first = await actuateWafEdgeSync(validParams({ block }), envWithToken());
    expect(first.ok).toBe(true);
    expect(writeLog(fake)).toEqual(["POST doubleyoup-edge-block:1"]);
    expect(presentClauses(fake.customRules ?? [])).toEqual(
      new Set([
        `block|(http.user_agent contains "BadBot/1.0" and url_decode(http.request.uri.query) contains "add-to-cart=" and ${SITE_TEST} and not ip.src.country in {"AU"})`,
      ]),
    );
    const writesAfterFirst = fake.writes.length;
    const second = await actuateWafEdgeSync(validParams({ block }), envWithToken());
    expect(second.ok).toBe(true);
    expect(fake.writes.length).toBe(writesAfterFirst);
  });
});

// ── the packer (pure) ─────────────────────────────────────────────────────────────────

describe("waf-edge-sync: sticky first-fit packing (pure)", () => {
  it("keeps still-wanted clauses in place, fills the first chunk with room, and numbers new chunks from the smallest unused", () => {
    const plans = planStickyChunks(
      [
        { chunkNumber: 2, clauses: ["keep-b", "drop-c"] },
        // Too long to take new-f next to it, even though it is about to leave: the room check counts it.
        { chunkNumber: 3, clauses: ["drop-d-long-clause-text-xx"] },
      ],
      ["keep-b", "new-e", "new-f"],
      30,
    );
    expect(plans.map((plan) => [plan.chunkNumber, plan.isNew, plan.keptClauses, plan.gainedClauses, plan.lostClauses, plan.finalClauses])).toEqual([
      // A new chunk takes number 1 (unused), and the lowest-numbered chunk with room gets the next clause.
      [1, true, [], ["new-f"], [], ["new-f"]],
      // keep-b + drop-c + new-e = 6 + 6 + 5 + 8 = 25 characters: fits the 30-character budget.
      [2, false, ["keep-b"], ["new-e"], ["drop-c"], ["keep-b", "new-e"]],
      [3, false, [], [], ["drop-d-long-clause-text-xx"], []],
    ]);
    // The gain write still holds the clause the chunk will lose.
    expect(plans[1]?.gainClauses).toEqual(["drop-c", "keep-b", "new-e"]);
    expect(plans[0]?.gainClauses).toBeNull();
  });

  it("keeps a clause found in TWO chunks only in the lowest-numbered one", () => {
    const plans = planStickyChunks(
      [
        { chunkNumber: 1, clauses: ["dup"] },
        { chunkNumber: 2, clauses: ["dup", "other"] },
      ],
      ["dup", "other"],
    );
    expect(plans[0]?.finalClauses).toEqual(["dup"]);
    expect(plans[1]?.finalClauses).toEqual(["other"]);
    expect(plans[1]?.lostClauses).toEqual(["dup"]);
  });
});

// ── actuation ─────────────────────────────────────────────────────────────────────────

describe("waf-edge-sync: actuation", () => {
  it("a fresh zone: ONE create of the entrypoint holding every rule in the documented order", async () => {
    const fake = new FakeCloudflare(null).install();
    const params = validParams({
      block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }],
      challenge: [{ key: "ban2", hosts: ["a.example.com"], all: true, ips: [], uas: [] }],
    });
    const result = await actuateWafEdgeSync(params, envWithToken());
    const expectedOrder = [
      "doubleyoup-edge-block:1",
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      "doubleyoup-edge-challenge:1",
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      WAF_EXEC_SKIP_DESCRIPTION,
    ];
    expect(result).toEqual({
      ok: true,
      op: "waf-edge-sync",
      zone: ZONE,
      plan: "pro",
      cap: 20,
      reservedSlots: 3,
      rulesUsed: 8,
      foreign: [],
      preempting: [],
      created: expectedOrder,
      patched: [],
      deleted: [],
      legacyDeleted: [],
      chunks: { block: 1, challenge: 1 },
      managedRuleset: "not-requested",
      botGuard: true,
      ownInfraSkipRule: "unset",
      ownSourcesExempt: 0,
      rateLimit: { ok: true, created: [], patched: [], deleted: [], omittedClauses: [] },
      wpAdminIpList: { name: "doubleyoup_wpadmin_allow_ips", state: "missing" },
      zoneId: FAKE_ZONE_ID,
    } satisfies WafEdgeSyncResult);
    expect(writeLog(fake)).toEqual(["POST entrypoint"]);
    expect(fake.customDescriptions()).toEqual(expectedOrder);
    const bodies = baselineBodies();
    expect(fake.customRules?.[1]).toMatchObject(bodies.country);
    expect(fake.customRules?.[0]).toMatchObject({
      expression: withBotGuard('(ip.src in {192.0.2.7} and lower(http.host) in {"a.example.com"})'),
      action: "block",
      enabled: true,
    });
    expect(fake.customRules?.[4]).toMatchObject({
      expression: withBotGuard(`(lower(http.host) in {"a.example.com"} and ${STATIC_EXEMPTION})`),
      action: "managed_challenge",
    });

    // Idempotent: the same state again writes nothing.
    fake.writes = [];
    const again = await actuateWafEdgeSync(params, envWithToken());
    expect(again.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("refuses a run that ADDS protection on a Free or unknown plan with planTooSmall, writing NOTHING", async () => {
    for (const plan of ["free", null, "some-new-plan"]) {
      const fake = new FakeCloudflare(baselineRulesInOrder());
      fake.plan = plan;
      fake.install();
      const result = await actuateWafEdgeSync(
        validParams({ block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }] }),
        envWithToken(),
      );
      expect(result).toMatchObject({ ok: false, op: "waf-edge-sync", zone: ZONE, code: "planTooSmall", zoneId: FAKE_ZONE_ID });
      expect(fake.writes).toEqual([]);
      vi.restoreAllMocks();
    }
  });

  it("refuses capExceeded, writing NOTHING, when the end state would not fit cap − reservedSlots", async () => {
    // Pro: 20 rules, 3 reserved => 17 usable. 11 foreign + 6 baseline + 1 chunk = 18.
    const foreign: FakeRule[] = Array.from({ length: 11 }, (_, index) => ({
      id: `f-${index}`,
      description: `agency-rule-${index}`,
      expression: `http.host eq "f${index}.example.com"`,
      action: "block",
      enabled: true,
    }));
    const block = [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }];
    const fake = new FakeCloudflare([...foreign, ...baselineRulesInOrder()]).install();
    const refused = await actuateWafEdgeSync(validParams({ block }), envWithToken());
    expect(refused).toMatchObject({ ok: false, code: "capExceeded" });
    expect(fake.writes).toEqual([]);

    // With two reserved slots the same state fits (18 <= 18).
    const fits = await actuateWafEdgeSync(validParams({ block, reservedSlots: 2 }), envWithToken());
    expect(fits.ok).toBe(true);
    expect(writeLog(fake)).toEqual(["POST doubleyoup-edge-block:1"]);
  });

  it("refuses capExceeded, writing NOTHING, when the PEAK (creates before deletes) would not fit the cap", async () => {
    // 10 legacy + 4 foreign today; the run creates 6 baseline + 1 chunk before it may delete anything.
    const legacy: FakeRule[] = Array.from({ length: 10 }, (_, index) => ({
      id: `l-${index}`,
      description: `doubleyoup-ban:ban${index}`,
      expression: `ip.src in {198.51.100.${index}}`,
      action: "block",
      enabled: true,
    }));
    const foreign: FakeRule[] = Array.from({ length: 4 }, (_, index) => ({
      id: `f-${index}`,
      description: `agency-rule-${index}`,
      expression: "true",
      action: "log",
      enabled: true,
    }));
    const fake = new FakeCloudflare([...foreign, ...legacy]).install();
    const block = [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }];
    // retireLegacy: the END state fits (4 + 7 = 11 <= 17), but the peak is 14 + 7 = 21 > 20.
    const peak = await actuateWafEdgeSync(validParams({ block, retireLegacy: true }), envWithToken());
    expect(peak).toMatchObject({ ok: false, code: "capExceeded" });
    if (!peak.ok && peak.code === "capExceeded") expect(peak.detail).toMatch(/peak/);
    // Without retireLegacy the end state itself does not fit (4 + 7 + 10 = 21 > 17).
    const steady = await actuateWafEdgeSync(validParams({ block, retireLegacy: false }), envWithToken());
    expect(steady).toMatchObject({ ok: false, code: "capExceeded" });
    expect(fake.writes).toEqual([]);
  });

  it("never writes, moves or deletes a FOREIGN rule; reports each one and the skips that can pre-empt ours", async () => {
    const bodies = baselineBodies();
    const initial: FakeRule[] = [
      { id: "f-skip-top", description: "agency-allow-office", expression: "ip.src in {203.0.113.0/24}", action: "skip", action_parameters: { ruleset: "current" }, enabled: true },
      { id: "f-skip-off", description: "agency-old-skip", expression: "true", action: "skip", action_parameters: { ruleset: "current" }, enabled: false },
      { id: "l-geo-skip", description: "doubleyoup-geo:site1:allow-ips", expression: "ip.src in {203.0.113.9}", action: "skip", action_parameters: { ruleset: "current" }, enabled: true },
      { id: "b-country", ...bodies.country },
      { id: "f-block-mid", description: "agency-block-path", expression: 'http.request.uri.path eq "/secret"', action: "block", enabled: true },
      { id: "b-wpadmin", ...bodies.wpadmin },
      { id: "b-login", ...bodies.login },
      { id: "b-frontend", ...bodies.frontend },
      { id: "b-skip", ...bodies.skip },
      { id: "f-skip-bottom", description: "", expression: "true", action: "skip", action_parameters: { ruleset: "current" }, enabled: true },
    ] as FakeRule[];
    const fake = new FakeCloudflare(initial).install();
    const result = await actuateWafEdgeSync(
      validParams({
        block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }],
        challenge: [{ key: "ban2", hosts: [], ips: ["198.51.100.0/24"], uas: [] }],
      }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);

    // Every foreign rule is byte-identical, and they keep their order relative to each other.
    const foreignIds = ["f-skip-top", "f-skip-off", "f-block-mid", "f-skip-bottom"];
    const after = fake.customRules ?? [];
    for (const id of foreignIds) {
      expect(after.find((rule) => rule.id === id)).toEqual(initial.find((rule) => rule.id === id));
    }
    expect(after.filter((rule) => foreignIds.includes(rule.id)).map((rule) => rule.id)).toEqual(foreignIds);
    // No write named a foreign (or legacy) rule — not even as a position anchor.
    for (const write of fake.writes) {
      expect(foreignIds).not.toContain(write.ruleId);
      const position = JSON.stringify(write.body?.position ?? {});
      for (const id of [...foreignIds, "l-geo-skip"]) expect(position).not.toContain(id);
    }
    // The legacy rule is untouched too (retireLegacy is false), and is not reported as foreign.
    expect(after.find((rule) => rule.id === "l-geo-skip")).toEqual(initial[2]);

    const positionOf = (id: string) => after.findIndex((rule) => rule.id === id) + 1;
    expect(result.foreign).toEqual([
      { description: "agency-allow-office", action: "skip", position: positionOf("f-skip-top") },
      { description: "agency-old-skip", action: "skip", position: positionOf("f-skip-off") },
      { description: "agency-block-path", action: "block", position: positionOf("f-block-mid") },
      { description: "", action: "skip", position: positionOf("f-skip-bottom") },
    ]);
    // Enabled skips ABOVE one of ours: the foreign one and the legacy geo allow-ips rule. Not the
    // disabled skip, and not the skip below all of ours.
    expect(result.preempting).toEqual([
      { description: "agency-allow-office", action: "skip", position: positionOf("f-skip-top") },
      { description: "doubleyoup-geo:site1:allow-ips", action: "skip", position: positionOf("l-geo-skip") },
    ]);
    expect(result.rulesUsed).toBe(after.length);

    // retireLegacy removes the legacy geo skip and nothing foreign: every foreign rule is still byte-identical.
    fake.writes = [];
    const retired = await actuateWafEdgeSync(
      validParams({
        block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }],
        challenge: [{ key: "ban2", hosts: [], ips: ["198.51.100.0/24"], uas: [] }],
        retireLegacy: true,
      }),
      envWithToken(),
    );
    if (!retired.ok) throw new Error(retired.detail);
    expect(writeLog(fake)).toEqual(["DELETE doubleyoup-geo:site1:allow-ips"]);
    const afterRetire = fake.customRules ?? [];
    for (const id of foreignIds) {
      expect(afterRetire.find((rule) => rule.id === id)).toEqual(initial.find((rule) => rule.id === id));
    }
    expect(retired.foreign.map((rule) => rule.description)).toEqual(["agency-allow-office", "agency-old-skip", "agency-block-path", ""]);
    expect(retired.preempting.map((rule) => rule.description)).toEqual(["agency-allow-office"]);
    expect(retired.legacyDeleted).toEqual(["doubleyoup-geo:site1:allow-ips"]);
  });

  it("waf-rule-upsert with cellEgressList: the wp-admin geo, login gate and front-end geo rules carry the exemption, and a run without it takes it off (doubleyoup#1231)", async () => {
    const exemption = " and not ip.src in $doubleyoup_cell_egress";
    const exemptedDescriptions = [WAF_WPADMIN_GEO_DESCRIPTION, WAF_LOGIN_GATE_DESCRIPTION, WAF_FRONTEND_GEO_DESCRIPTION];
    const upsertParams = { zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS, includeManagedRuleset: false };
    const fake = new FakeCloudflare(null).install();

    const withList = await actuateWafRuleUpsert({ ...upsertParams, cellEgressList: true }, envWithToken());
    expect(withList.ok).toBe(true);
    for (const rule of fake.customRules ?? []) {
      expect((rule.expression ?? "").includes(exemption)).toBe(exemptedDescriptions.includes(rule.description ?? ""));
    }

    // A second run with the key is a no-op: the rules already match.
    fake.writes = [];
    expect((await actuateWafRuleUpsert({ ...upsertParams, cellEgressList: true }, envWithToken())).ok).toBe(true);
    expect(fake.writes).toEqual([]);

    // Without the key the exemption is gone again: the three rules are patched back.
    const withoutList = await actuateWafRuleUpsert(upsertParams, envWithToken());
    expect(withoutList.ok).toBe(true);
    for (const rule of fake.customRules ?? []) {
      expect((rule.expression ?? "").includes(exemption)).toBe(false);
    }
  });

  it("patches a baseline that waf-rule-upsert wrote IN PLACE: no delete, no create of the five", async () => {
    const fake = new FakeCloudflare(null).install();
    const upsert = await actuateWafRuleUpsert(
      { zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS, includeManagedRuleset: false },
      envWithToken(),
    );
    expect(upsert.ok).toBe(true);
    const fiveIds = new Map((fake.customRules ?? []).map((rule) => [rule.description, rule.id]));
    expect(fiveIds.size).toBe(5);
    fake.writes = [];

    const result = await actuateWafEdgeSync(
      validParams({ block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }] }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    // Only the two NEW rules are created; the five keep their ids and are not even patched (no drift).
    expect(writeLog(fake)).toEqual(["POST doubleyoup-edge-block:1", "POST doubleyoup-xmlrpc"]);
    expect(result.created).toEqual(["doubleyoup-edge-block:1", "doubleyoup-xmlrpc"]);
    expect(result.patched).toEqual([]);
    for (const [description, id] of fiveIds) {
      expect((fake.customRules ?? []).find((rule) => rule.description === description)?.id).toBe(id);
    }

    // A rollback (enabled:false) switches the four protections and xmlrpc off IN PLACE; the agent skip stays on.
    fake.writes = [];
    const rollback = await actuateWafEdgeSync(
      validParams({
        baseline: { ...(rawParams().baseline as object), enabled: false },
        block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }],
      }),
      envWithToken(),
    );
    if (!rollback.ok) throw new Error(rollback.detail);
    expect(fake.writes.every((write) => write.method === "PATCH")).toBe(true);
    expect(rollback.patched).toEqual([
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
    ]);
    const state = new Map((fake.customRules ?? []).map((rule) => [rule.description, rule]));
    for (const description of [WAF_COUNTRY_BLOCK_DESCRIPTION, WAF_WPADMIN_GEO_DESCRIPTION, WAF_LOGIN_GATE_DESCRIPTION, WAF_FRONTEND_GEO_DESCRIPTION]) {
      expect(state.get(description)?.enabled).toBe(false);
      expect(state.get(description)?.id).toBe(fiveIds.get(description));
    }
    expect(state.get(WAF_XMLRPC_DESCRIPTION)?.enabled).toBe(false);
    expect(state.get(WAF_EXEC_SKIP_DESCRIPTION)?.enabled).toBe(true);
    // The ban chunk is not a baseline rule: it stays on.
    expect(state.get("doubleyoup-edge-block:1")?.enabled).toBe(true);
    expect(rollback.rulesUsed).toBe(7);
  });

  it('xmlrpc "off" keeps the rule, DISABLED, in its place (stable positions and cap maths)', async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(
      validParams({ baseline: { ...(rawParams().baseline as object), xmlrpc: "off" } }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-xmlrpc"]);
    expect(fake.customRules?.find((rule) => rule.id === "b-xmlrpc")).toMatchObject({ enabled: false, expression: wafXmlrpcExpression() });
    expect(fake.customDescriptions()).toEqual(baselineRulesInOrder().map((rule) => rule.description));
  });

  it("writes in the order create -> gain patch -> lose patch -> delete empty, so no wanted clause is ever absent", async () => {
    // Long hosts make each clause 1,000-3,500 characters, so room in a 4,000-character chunk is easy to steer.
    const clauseA = siteIpClause("192.0.2.1", longHosts("a", 9)); // kept in chunk 1
    const clauseB = siteIpClause("192.0.2.2", longHosts("b", 5)); // kept in chunk 2
    const clauseC = siteIpClause("192.0.2.3", longHosts("c", 5)); // leaves chunk 2
    const clauseD = siteIpClause("192.0.2.4", longHosts("d", 14)); // leaves chunk 3, which empties
    const clauseE = siteIpClause("192.0.2.5", longHosts("e", 7)); // new: fits chunk 1
    const clauseF = siteIpClause("192.0.2.6", longHosts("f", 17)); // new: fits nowhere => new chunk 4
    expect(clauseA.length + 4 + clauseE.length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
    expect(clauseA.length + 4 + clauseE.length + 4 + clauseF.length).toBeGreaterThan(EDGE_CHUNK_MAX_LENGTH);
    expect(clauseA.length + 4 + clauseF.length).toBeGreaterThan(EDGE_CHUNK_MAX_LENGTH);
    expect(clauseB.length + clauseC.length + 8 + clauseF.length).toBeGreaterThan(EDGE_CHUNK_MAX_LENGTH);
    expect(clauseD.length + 4 + clauseF.length).toBeGreaterThan(EDGE_CHUNK_MAX_LENGTH);

    const baseline = baselineRulesInOrder();
    const initial: FakeRule[] = [
      { id: "c1", ...buildEdgeChunkRule("block", 1, [clauseA]) },
      { id: "c2", ...buildEdgeChunkRule("block", 2, [clauseB, clauseC]) },
      { id: "c3", ...buildEdgeChunkRule("block", 3, [clauseD]) },
      ...baseline,
    ] as FakeRule[];
    const fake = new FakeCloudflare(initial).install();
    const result = await actuateWafEdgeSync(
      validParams({
        block: [
          { key: "a", hosts: longHosts("a", 9), ips: ["192.0.2.1"], uas: [] },
          { key: "b", hosts: longHosts("b", 5), ips: ["192.0.2.2"], uas: [] },
          { key: "e", hosts: longHosts("e", 7), ips: ["192.0.2.5"], uas: [] },
          { key: "f", hosts: longHosts("f", 17), ips: ["192.0.2.6"], uas: [] },
        ],
      }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    expect(writeLog(fake)).toEqual([
      "POST doubleyoup-edge-block:4",
      "PATCH doubleyoup-edge-block:1",
      "PATCH doubleyoup-edge-block:2",
      "DELETE doubleyoup-edge-block:3",
    ]);
    // Between the writes: A and B never left their chunks; C and D stayed until every addition landed.
    const [afterCreate, afterGain, afterLose, afterDelete] = fake.snapshots.map(chunkClauses);
    expect(afterCreate?.get("doubleyoup-edge-block:4")).toEqual(new Set([clauseF]));
    expect(afterGain?.get("doubleyoup-edge-block:1")).toEqual(new Set([clauseA, clauseE]));
    expect(afterGain?.get("doubleyoup-edge-block:2")).toEqual(new Set([clauseB, clauseC]));
    expect(afterGain?.get("doubleyoup-edge-block:3")).toEqual(new Set([clauseD]));
    expect(afterLose?.get("doubleyoup-edge-block:2")).toEqual(new Set([clauseB]));
    expect(afterDelete?.has("doubleyoup-edge-block:3")).toBe(false);
    expect(result.created).toEqual(["doubleyoup-edge-block:4"]);
    expect(result.patched).toEqual(["doubleyoup-edge-block:1", "doubleyoup-edge-block:2"]);
    expect(result.deleted).toEqual(["doubleyoup-edge-block:3"]);
    expect(result.chunks).toEqual({ block: 3, challenge: 0 });
    // The new chunk sits with the other block chunks, above the baseline.
    expect(fake.customDescriptions().slice(0, 4)).toEqual([
      "doubleyoup-edge-block:1",
      "doubleyoup-edge-block:2",
      "doubleyoup-edge-block:4",
      WAF_COUNTRY_BLOCK_DESCRIPTION,
    ]);
  });

  it("a chunk that both gains and loses gets TWO writes: gain (still holding the old clause), then lose", async () => {
    const kept = siteIpClause("192.0.2.1", ["a.example.com"]);
    const leaving = siteIpClause("192.0.2.2", ["a.example.com"]);
    const arriving = siteIpClause("192.0.2.3", ["a.example.com"]);
    const fake = new FakeCloudflare([{ id: "c1", ...buildEdgeChunkRule("block", 1, [kept, leaving]) }, ...baselineRulesInOrder()] as FakeRule[]).install();
    const result = await actuateWafEdgeSync(
      validParams({
        block: [
          { key: "k", hosts: ["a.example.com"], ips: ["192.0.2.1"], uas: [] },
          { key: "n", hosts: ["a.example.com"], ips: ["192.0.2.3"], uas: [] },
        ],
      }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-edge-block:1", "PATCH doubleyoup-edge-block:1"]);
    expect(fake.writes[0]?.body?.expression).toBe(withBotGuard(joinChunkClauses([kept, leaving, arriving])));
    expect(fake.writes[1]?.body?.expression).toBe(withBotGuard(joinChunkClauses([kept, arriving])));
    expect(result.patched).toEqual(["doubleyoup-edge-block:1"]);
  });

  it("puts our rules in the documented order; foreign rules keep their order relative to each other", async () => {
    const bodies = baselineBodies();
    // The baseline in a scrambled order (login gate first, as an older zone had it), foreign rules between.
    const initial: FakeRule[] = [
      { id: "b-login", ...bodies.login },
      { id: "f-one", description: "agency-one", expression: "true", action: "log", enabled: true },
      { id: "b-skip", ...bodies.skip },
      { id: "b-country", ...bodies.country },
      { id: "f-two", description: "agency-two", expression: "true", action: "log", enabled: true },
      { id: "b-wpadmin", ...bodies.wpadmin },
      { id: "b-frontend", ...bodies.frontend },
      { id: "l-ban", description: "doubleyoup-ban:old1", expression: "ip.src in {198.51.100.1}", action: "block", enabled: true },
    ] as FakeRule[];
    const fake = new FakeCloudflare(initial).install();
    const result = await actuateWafEdgeSync(
      validParams({
        block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }],
        challenge: [{ key: "ban2", hosts: ["a.example.com"], ips: [], uas: ["ExampleBot/1.0"] }],
      }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    const ours = fake.customDescriptions().filter((description) => {
      const owner = classifyWafRuleDescription(description).owner;
      return owner === "baseline" || owner === "chunk";
    });
    expect(ours).toEqual([
      "doubleyoup-edge-block:1",
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      "doubleyoup-edge-challenge:1",
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      WAF_EXEC_SKIP_DESCRIPTION,
    ]);
    const after = fake.customRules ?? [];
    const indexOf = (id: string) => after.findIndex((rule) => rule.id === id);
    expect(indexOf("f-one")).toBeLessThan(indexOf("f-two"));
    expect(indexOf("f-two")).toBeLessThan(indexOf("l-ban"));
    // New rules were PLACED on create, relative to ours: the block chunk before the country block.
    const blockCreate = fake.writes.find((write) => write.description === "doubleyoup-edge-block:1");
    expect(blockCreate?.body?.position).toEqual({ before: "b-country" });
    const xmlrpcCreate = fake.writes.find((write) => write.description === WAF_XMLRPC_DESCRIPTION);
    expect(xmlrpcCreate?.body?.position).toEqual({ after: "b-wpadmin" });
    // Only OUR rules moved, each with its full definition.
    for (const write of fake.writes.filter((candidate) => candidate.method === "PATCH")) {
      expect(write.body?.position).toBeDefined();
      expect(typeof write.body?.expression).toBe("string");
    }
    expect(result.foreign.map((rule) => [rule.description, rule.position])).toEqual([
      ["agency-one", indexOf("f-one") + 1],
      ["agency-two", indexOf("f-two") + 1],
    ]);
    // A second run finds everything in place.
    fake.writes = [];
    await actuateWafEdgeSync(
      validParams({
        block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }],
        challenge: [{ key: "ban2", hosts: ["a.example.com"], ips: [], uas: ["ExampleBot/1.0"] }],
      }),
      envWithToken(),
    );
    expect(fake.writes).toEqual([]);
  });

  it("retireLegacy deletes the legacy rules LAST — after every write of ours, the Managed Ruleset included", async () => {
    const initial: FakeRule[] = [
      { id: "l-ban", description: "doubleyoup-ban:old1", expression: "ip.src in {198.51.100.1}", action: "block", enabled: true },
      { id: "l-geo", description: "doubleyoup-geo:site1:frontend", expression: "true", action: "managed_challenge", enabled: true },
      { id: "f-keep", description: "agency-keep", expression: "true", action: "log", enabled: true },
    ];
    const fake = new FakeCloudflare(initial).install();
    const result = await actuateWafEdgeSync(
      validParams({
        baseline: { ...(rawParams().baseline as object), includeManagedRuleset: true },
        block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["198.51.100.1"], uas: [] }],
        retireLegacy: true,
      }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    const log = writeLog(fake);
    expect(log.slice(-2)).toEqual(["DELETE doubleyoup-ban:old1", "DELETE doubleyoup-geo:site1:frontend"]);
    const firstLegacyDelete = log.indexOf("DELETE doubleyoup-ban:old1");
    const lastOtherWrite = Math.max(...log.map((entry, index) => (entry.includes("doubleyoup-ban:") || entry.includes("doubleyoup-geo:") ? -1 : index)));
    expect(lastOtherWrite).toBeLessThan(firstLegacyDelete);
    // The managed-phase write is among the writes BEFORE the legacy deletes.
    expect(fake.writes.findIndex((write) => write.phase === "managed")).toBeLessThan(firstLegacyDelete);
    expect(fake.managedRules?.[0]).toMatchObject({ description: MANAGED_RULESET_RULE_DESCRIPTION, action: "execute", action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID } });
    expect(result.created).toContain(MANAGED_RULESET_RULE_DESCRIPTION);
    expect(result.managedRuleset).toBe("deployed");
    expect(result.legacyDeleted).toEqual(["doubleyoup-ban:old1", "doubleyoup-geo:site1:frontend"]);
    expect(fake.customDescriptions()).not.toContain("doubleyoup-ban:old1");
    expect(fake.customDescriptions()).toContain("agency-keep");
  });

  it("retireLegacy deletes NOTHING when one of our writes fails: writeFailed, with what landed", async () => {
    const legacy: FakeRule = { id: "l-ban", description: "doubleyoup-ban:old1", expression: "ip.src in {198.51.100.1}", action: "block", enabled: true };
    const kept = siteIpClause("192.0.2.1", ["a.example.com"]);
    const leaving = siteIpClause("192.0.2.2", ["a.example.com"]);
    const fake = new FakeCloudflare([legacy, { id: "c1", ...buildEdgeChunkRule("block", 1, [kept, leaving]) }, ...baselineRulesInOrder()] as FakeRule[]);
    // The LOSE patch of chunk 1 fails (its body no longer carries the leaving clause).
    fake.failWrite = (write) => write.method === "PATCH" && typeof write.body?.expression === "string" && !String(write.body.expression).includes("192.0.2.2");
    fake.install();
    const result = await actuateWafEdgeSync(
      validParams({
        block: [
          { key: "k", hosts: ["a.example.com"], ips: ["192.0.2.1"], uas: [] },
          { key: "n", hosts: ["a.example.com"], ips: ["192.0.2.3"], uas: [] },
        ],
        retireLegacy: true,
      }),
      envWithToken(),
    );
    expect(result).toMatchObject({
      ok: false,
      op: "waf-edge-sync",
      zone: ZONE,
      code: "writeFailed",
      landed: { created: [], patched: ["doubleyoup-edge-block:1"], deleted: [] },
      zoneId: FAKE_ZONE_ID,
    });
    expect(fake.writes.some((write) => write.method === "DELETE")).toBe(false);
    expect(fake.customDescriptions()).toContain("doubleyoup-ban:old1");
  });

  it("retireLegacy false leaves the legacy rules alone and counts them", async () => {
    const legacy: FakeRule = { id: "l-geo", description: "doubleyoup-geo:site1:block", expression: "true", action: "block", enabled: true };
    const fake = new FakeCloudflare([legacy, ...baselineRulesInOrder()]).install();
    const result = await actuateWafEdgeSync(validParams({ retireLegacy: false }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(fake.writes).toEqual([]);
    expect(result.rulesUsed).toBe(7);
    expect(result.foreign).toEqual([]);
    expect(result.legacyDeleted).toEqual([]);
  });

  it("A10: resolves a duplicated BASELINE description — keeps the lowest copy, patches it, deletes the others last", async () => {
    // The lower copy of the login gate is switched off (a hand edit); the documented one sits after it.
    const baseline = baselineRulesInOrder();
    const loginGate = baseline[3] as FakeRule;
    const lowerTwin: FakeRule = { ...loginGate, id: "b-login-lower-twin", enabled: false };
    const startRules = [lowerTwin, ...baseline];
    const fake = new FakeCloudflare(cloneRules(startRules)).install();
    const result = await actuateWafEdgeSync(
      validParams({ block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }] }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    // The kept copy is the LOWEST one (the twin): switched back on, then moved into place. The later
    // copy (the old documented one) is deleted once the kept copy is in force; only moves follow it.
    const deleteIndex = fake.writes.findIndex((write) => write.method === "DELETE");
    expect(fake.writes[deleteIndex]).toMatchObject({ description: WAF_LOGIN_GATE_DESCRIPTION, ruleId: loginGate.id });
    const twinSwitchOn = fake.writes.findIndex(
      (write) => write.method === "PATCH" && write.ruleId === "b-login-lower-twin" && write.body?.enabled === true && write.body?.position === undefined,
    );
    expect(twinSwitchOn).toBeGreaterThanOrEqual(0);
    expect(twinSwitchOn).toBeLessThan(deleteIndex);
    for (const write of fake.writes.slice(deleteIndex + 1)) expect(write).toMatchObject({ method: "PATCH", body: { position: {} } });
    expect(result.deleted).toEqual([WAF_LOGIN_GATE_DESCRIPTION]);
    expect(result.patched).toContain(WAF_LOGIN_GATE_DESCRIPTION);
    const loginCopies = (fake.customRules ?? []).filter((rule) => rule.description === WAF_LOGIN_GATE_DESCRIPTION);
    expect(loginCopies.map((rule) => rule.id)).toEqual(["b-login-lower-twin"]);
    expect(loginCopies[0]).toMatchObject(baselineBodies().login);
    // At every step at least one ENABLED login gate is in force.
    for (const state of [startRules, ...fake.snapshots]) {
      const enabledGates = state.filter((rule) => rule.description === WAF_LOGIN_GATE_DESCRIPTION && rule.enabled !== false);
      expect(enabledGates.length).toBeGreaterThanOrEqual(1);
    }
    expect(fake.customDescriptions()).toEqual([
      "doubleyoup-edge-block:1",
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      WAF_EXEC_SKIP_DESCRIPTION,
    ]);
    // Converged: the next run writes nothing.
    fake.writes = [];
    const again = await actuateWafEdgeSync(
      validParams({ block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }] }),
      envWithToken(),
    );
    expect(again.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("refuses a missing token, touching nothing", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const noToken = await actuateWafEdgeSync(validParams(), {} as Env);
    expect(noToken).toEqual({
      ok: false,
      op: "waf-edge-sync",
      zone: ZONE,
      code: "notConfigured",
      detail: "CF_DNS_API_TOKEN is not configured on this Worker.",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("reports cloudflare when the rules cannot be read, writing nothing", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (new URL(url).pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: FAKE_ZONE_ID, name: ZONE, plan: { legacy_id: "pro" } }] });
      }
      return jsonResponse({ success: false, errors: [{ message: "Authentication error" }] }, 403);
    });
    const result = await actuateWafEdgeSync(validParams(), envWithToken());
    expect(result).toMatchObject({ ok: false, code: "cloudflare", zoneId: FAKE_ZONE_ID });
  });

  it("carries no zoneId when the zone lookup fails", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({ success: false, errors: [{ message: "Authentication error" }] }, 403));
    const result = await actuateWafEdgeSync(validParams(), envWithToken());
    expect(result).toMatchObject({ ok: false, code: "cloudflare" });
    expect("zoneId" in result).toBe(false);
  });
});

// ── overlapping runs: the per-zone lease, and duplicates resolved, never refused ──────

describe("waf-edge-sync: overlapping runs", () => {
  const LEASE_INSTANCE = `edge-sync-lease:${ZONE}`;
  const LEASE_SLOT = `${LEASE_INSTANCE}|${ZONE}`;
  const ban1 = { key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] };
  const ban2 = { key: "ban2", hosts: ["a.example.com"], ips: ["192.0.2.8"], uas: [] };

  it("refuses busy, touching nothing, while another run holds the zone's lease", async () => {
    const leases = new FakeLeaseNamespace();
    expect(await leases.get(LEASE_INSTANCE).acquireLease(ZONE, "another-run", EDGE_SYNC_LEASE_TTL_MS)).toBe("acquired");
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const result = await actuateWafEdgeSync(validParams({ block: [ban1] }), envWithToken(leases));
    expect(result).toMatchObject({ ok: false, op: "waf-edge-sync", zone: ZONE, code: "busy" });
    expect(fetchSpy).not.toHaveBeenCalled();
    // The refused run did not release the holder's lease.
    expect(leases.leases.get(LEASE_SLOT)?.holder).toBe("another-run");
    expect(EDGE_SYNC_LEASE_TTL_MS).toBe(5 * 60 * 1000);
  });

  it("releases the lease at the end of every run: success, refusal and failed write alike", async () => {
    const leases = new FakeLeaseNamespace();
    new FakeCloudflare(baselineRulesInOrder()).install();
    expect((await actuateWafEdgeSync(validParams(), envWithToken(leases))).ok).toBe(true);
    expect(leases.leases.has(LEASE_SLOT)).toBe(false);
    vi.restoreAllMocks();

    const freeZone = new FakeCloudflare(baselineRulesInOrder());
    freeZone.plan = "free";
    freeZone.install();
    expect(await actuateWafEdgeSync(validParams({ block: [ban1] }), envWithToken(leases))).toMatchObject({ ok: false, code: "planTooSmall" });
    expect(leases.leases.has(LEASE_SLOT)).toBe(false);
    vi.restoreAllMocks();

    const failingZone = new FakeCloudflare(baselineRulesInOrder());
    failingZone.failWrite = () => true;
    failingZone.install();
    expect(await actuateWafEdgeSync(validParams({ block: [ban1] }), envWithToken(leases))).toMatchObject({ ok: false, code: "writeFailed" });
    expect(leases.leases.has(LEASE_SLOT)).toBe(false);

    // One lease instance per zone, keyed by the zone.
    expect(leases.acquires).toEqual([
      { instance: LEASE_INSTANCE, leaseKey: ZONE, outcome: "acquired" },
      { instance: LEASE_INSTANCE, leaseKey: ZONE, outcome: "acquired" },
      { instance: LEASE_INSTANCE, leaseKey: ZONE, outcome: "acquired" },
    ]);
  });

  it("with the lease, two runs started together: one applies, the other is busy, and no rule is duplicated", async () => {
    const leases = new FakeLeaseNamespace();
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const params = validParams({ block: [ban1] });
    const results = await Promise.all([actuateWafEdgeSync(params, envWithToken(leases)), actuateWafEdgeSync(params, envWithToken(leases))]);
    const codes = results.map((result) => (result.ok ? "ok" : result.code)).sort();
    expect(codes).toEqual(["busy", "ok"]);
    expect(fake.customDescriptions().filter((description) => description === "doubleyoup-edge-block:1")).toHaveLength(1);
  });

  it("WITHOUT the lease (a run that outlived it), the chunk an overlap duplicated is resolved by the next run, never refused", async () => {
    const leases = new FakeLeaseNamespace();
    leases.disabled = true;
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const wantedParams = validParams({ block: [ban1, ban2] });
    await Promise.all([
      actuateWafEdgeSync(validParams({ block: [ban1] }), envWithToken(leases)),
      actuateWafEdgeSync(wantedParams, envWithToken(leases)),
    ]);
    // Both runs created chunk 1: the state an overlap leaves.
    const copies = (fake.customRules ?? []).filter((rule) => rule.description === "doubleyoup-edge-block:1");
    expect(copies).toHaveLength(2);
    const keptId = (copies[0] as FakeRule).id;
    const laterId = (copies[1] as FakeRule).id;

    leases.disabled = false;
    const startState = cloneRules(fake.customRules ?? []);
    fake.writes = [];
    fake.snapshots = [];
    const resolved = await actuateWafEdgeSync(wantedParams, envWithToken(leases));
    if (!resolved.ok) throw new Error(resolved.detail);
    // The later copy goes LAST, and only once the kept copy (the lowest position) holds every wanted clause.
    expect(fake.writes.at(-1)).toMatchObject({ method: "DELETE", description: "doubleyoup-edge-block:1", ruleId: laterId });
    const states = [startState, ...fake.snapshots];
    const beforeDelete = states[states.length - 2] as FakeRule[];
    const wanted = [siteIpClause("192.0.2.7", ["a.example.com"]), siteIpClause("192.0.2.8", ["a.example.com"])];
    const keptBeforeDelete = beforeDelete.find((rule) => rule.id === keptId) as FakeRule;
    expect(new Set(splitChunkExpression(keptBeforeDelete.expression ?? ""))).toEqual(new Set(wanted));
    expect(resolved.deleted).toEqual(["doubleyoup-edge-block:1"]);
    const finalCopies = (fake.customRules ?? []).filter((rule) => rule.description === "doubleyoup-edge-block:1");
    expect(finalCopies.map((rule) => rule.id)).toEqual([keptId]);

    // Converged: the next run writes nothing.
    fake.writes = [];
    expect((await actuateWafEdgeSync(wantedParams, envWithToken(leases))).ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("keeps the copy with the LOWEST position, whatever its contents, and moves the other copy's wanted clause into it first", async () => {
    const clauseA = siteIpClause("192.0.2.7", ["a.example.com"]);
    const clauseB = siteIpClause("192.0.2.8", ["a.example.com"]);
    const baseline = baselineRulesInOrder();
    const fake = new FakeCloudflare([
      { id: "first-copy", ...buildEdgeChunkRule("block", 1, [clauseA]) },
      ...baseline.slice(0, 2),
      { id: "second-copy", ...buildEdgeChunkRule("block", 1, [clauseA, clauseB]) },
      ...baseline.slice(2),
    ] as FakeRule[]).install();
    const result = await actuateWafEdgeSync(validParams({ block: [ban1, ban2] }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(fake.writes.map((write) => [write.method, write.ruleId])).toEqual([
      ["PATCH", "first-copy"],
      ["DELETE", "second-copy"],
    ]);
    expect(fake.customRules?.find((rule) => rule.id === "first-copy")?.expression).toBe(withBotGuard(joinChunkClauses([clauseA, clauseB])));
    expect(result.patched).toEqual(["doubleyoup-edge-block:1"]);
    expect(result.deleted).toEqual(["doubleyoup-edge-block:1"]);
    expect(result.chunks).toEqual({ block: 1, challenge: 0 });
  });
});

// ── rate limiting (Amendment A7) ──────────────────────────────────────────────────────

describe("waf-edge-sync: rate limiting (Amendment A7)", () => {
  const ORIGIN_THRESHOLD = { requests: 600, periodSeconds: 60, mitigationSeconds: 600 };
  const EXPENSIVE_THRESHOLD = { requests: 60, periodSeconds: 10, mitigationSeconds: 3600 };
  const RATE_LIMIT_ON = { enabled: true, origin: ORIGIN_THRESHOLD, expensive: EXPENSIVE_THRESHOLD };
  const STATIC_TEXT = ["css", "js", "jpg", "jpeg", "gif", "png", "webp", "svg", "woff", "woff2"]
    .map((extension) => `ends_with(http.request.uri.path, ".${extension}")`)
    .join(" or ");
  const HOSTS_TEXT = 'not (http.host in {"cell-x.example.com" "host.example.com"}) and not (ends_with(http.host, "-media.example.com"))';
  const PRO_EXCLUSIONS = `${HOSTS_TEXT} and not (cf.client.bot) and not (${STATIC_TEXT})`;
  const EXPENSIVE_INCLUSIONS =
    '(starts_with(http.request.uri.path, "/wp-json/") or http.request.uri.path eq "/wp-admin/admin-ajax.php" or ' +
    '(starts_with(url_decode(http.request.uri.query), "s=") or url_decode(http.request.uri.query) contains "&s=") or ' +
    '(starts_with(url_decode(http.request.uri.query), "rest_route=") or url_decode(http.request.uri.query) contains "&rest_route=") or ' +
    '(starts_with(url_decode(http.request.uri.query), "wc-ajax=") or url_decode(http.request.uri.query) contains "&wc-ajax="))';
  const ban1 = { key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] };

  function expectedRule(description: string, expression: string, threshold: typeof ORIGIN_THRESHOLD, enabled = true) {
    return {
      description,
      expression,
      action: "block",
      ratelimit: {
        characteristics: ["cf.colo.id", "ip.src"],
        period: threshold.periodSeconds,
        requests_per_period: threshold.requests,
        mitigation_timeout: threshold.mitigationSeconds,
        requests_to_origin: false,
      },
      enabled,
    };
  }
  const PRO_ORIGIN = expectedRule(RATE_LIMIT_ORIGIN_DESCRIPTION, PRO_EXCLUSIONS, ORIGIN_THRESHOLD);
  const PRO_EXPENSIVE = expectedRule(RATE_LIMIT_EXPENSIVE_DESCRIPTION, `${EXPENSIVE_INCLUSIONS} and ${PRO_EXCLUSIONS}`, EXPENSIVE_THRESHOLD);

  function foreignRateLimitRule(id: string): FakeRule {
    return {
      id,
      description: `agency-${id}`,
      expression: 'starts_with(http.request.uri.path, "/api/")',
      action: "managed_challenge",
      ratelimit: { characteristics: ["cf.colo.id", "ip.src"], period: 10, requests_per_period: 50, mitigation_timeout: 0 },
      enabled: true,
    };
  }

  it("builds both rules for the plan (golden text); Pro, Business and Enterprise render the same text and leave nothing out", () => {
    const input = {
      zone: ZONE,
      excludedHosts: [...EXCLUDED_HOSTS].reverse(),
      enabled: true,
      origin: ORIGIN_THRESHOLD,
      expensive: EXPENSIVE_THRESHOLD,
    };
    expect(buildRateLimitRules({ ...input, planLegacyId: "pro" })).toEqual({
      ok: true,
      origin: PRO_ORIGIN,
      expensive: PRO_EXPENSIVE,
      omittedClauses: [],
    });
    expect(buildRateLimitRules({ ...input, planLegacyId: "business" })).toMatchObject({ ok: true, omittedClauses: [] });
    // doubleyoup#759: no `wordpress_logged_in_` exemption on Enterprise either; anyone can send that cookie.
    expect(buildRateLimitRules({ ...input, planLegacyId: "enterprise", enabled: false })).toEqual({
      ok: true,
      origin: expectedRule(RATE_LIMIT_ORIGIN_DESCRIPTION, PRO_EXCLUSIONS, ORIGIN_THRESHOLD, false),
      expensive: expectedRule(RATE_LIMIT_EXPENSIVE_DESCRIPTION, `${EXPENSIVE_INCLUSIONS} and ${PRO_EXCLUSIONS}`, EXPENSIVE_THRESHOLD, false),
      omittedClauses: [],
    });
    // A block over Pro's 1 h maximum is refused; Business allows a day.
    const dayLong = { ...input, expensive: { ...EXPENSIVE_THRESHOLD, mitigationSeconds: 86400 } };
    expect(buildRateLimitRules({ ...dayLong, planLegacyId: "pro" }).ok).toBe(false);
    expect(buildRateLimitRules({ ...dayLong, planLegacyId: "business" }).ok).toBe(true);
    expect(buildRateLimitRules({ ...input, planLegacyId: "some-new-plan" }).ok).toBe(false);
    expect(buildRateLimitRules({ ...input, planLegacyId: null }).ok).toBe(false);
    // Budgets: Free 1, Pro 2, Business 5, Enterprise 100; an unknown plan gets Free's.
    expect([null, "free", "pro", "business", "enterprise", "some-new-plan"].map(rateLimitRuleCapForPlan)).toEqual([1, 1, 2, 5, 100, 1]);
  });

  it("validates rateLimit strictly: absent = disabled, unknown keys refused at both levels, thresholds both or neither", () => {
    expect(validParams().rateLimit).toEqual({ enabled: false });
    expect(validParams({ rateLimit: { enabled: false } }).rateLimit).toEqual({ enabled: false });
    expect(validParams({ rateLimit: RATE_LIMIT_ON }).rateLimit).toEqual(RATE_LIMIT_ON);
    expect(validParams({ rateLimit: { ...RATE_LIMIT_ON, enabled: false } }).rateLimit).toEqual({ ...RATE_LIMIT_ON, enabled: false });
    const widest = { requests: 1_000_000, periodSeconds: 10, mitigationSeconds: 86400 };
    expect(validParams({ rateLimit: { ...RATE_LIMIT_ON, origin: widest } }).rateLimit).toEqual({ ...RATE_LIMIT_ON, origin: widest });
    const threshold = (overrides: Record<string, unknown>) => ({ ...ORIGIN_THRESHOLD, ...overrides });
    const bad: unknown[] = [
      "on",
      null,
      {},
      { enabled: "true" },
      { enabled: true },
      { enabled: true, origin: ORIGIN_THRESHOLD },
      { enabled: false, expensive: EXPENSIVE_THRESHOLD },
      { ...RATE_LIMIT_ON, characteristics: ["ip.src"] },
      { ...RATE_LIMIT_ON, origin: threshold({ expression: "true" }) },
      { ...RATE_LIMIT_ON, origin: threshold({ requests: 0 }) },
      { ...RATE_LIMIT_ON, origin: threshold({ requests: 1.5 }) },
      { ...RATE_LIMIT_ON, origin: threshold({ requests: 1_000_001 }) },
      { ...RATE_LIMIT_ON, origin: threshold({ requests: "600" }) },
      { ...RATE_LIMIT_ON, origin: threshold({ periodSeconds: 30 }) },
      { ...RATE_LIMIT_ON, origin: threshold({ periodSeconds: undefined }) },
      { ...RATE_LIMIT_ON, origin: threshold({ mitigationSeconds: 0 }) },
      { ...RATE_LIMIT_ON, origin: threshold({ mitigationSeconds: 7200 }) },
      { ...RATE_LIMIT_ON, expensive: threshold({ mitigationSeconds: 15 }) },
      { ...RATE_LIMIT_ON, expensive: [] },
    ];
    for (const rateLimit of bad) {
      const verdict = validateWafEdgeSyncParams(rawParams({ rateLimit }));
      if (verdict.ok) throw new Error(`accepted rateLimit ${JSON.stringify(rateLimit)}`);
    }
  });

  it("creates both rules AFTER every custom write (legacy retirement included), and a re-run writes nothing", async () => {
    const legacy: FakeRule = { id: "l-ban", description: "doubleyoup-ban:old1", expression: "ip.src in {198.51.100.1}", action: "block", enabled: true };
    const fake = new FakeCloudflare([legacy, ...baselineRulesInOrder()]).install();
    const params = validParams({ block: [ban1], retireLegacy: true, rateLimit: RATE_LIMIT_ON });
    const result = await actuateWafEdgeSync(params, envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(fake.writes.map((write) => `${write.phase} ${write.method} ${write.description}`)).toEqual([
      "custom POST doubleyoup-edge-block:1",
      "custom DELETE doubleyoup-ban:old1",
      "ratelimit POST entrypoint",
    ]);
    expect(fake.writes.at(-1)?.body).toEqual({ name: "default", kind: "zone", phase: "http_ratelimit", rules: [PRO_ORIGIN, PRO_EXPENSIVE] });
    expect(result.rateLimit).toEqual({
      ok: true,
      created: [RATE_LIMIT_ORIGIN_DESCRIPTION, RATE_LIMIT_EXPENSIVE_DESCRIPTION],
      patched: [],
      deleted: [],
      omittedClauses: [],
    });
    expect((fake.rateLimitRules ?? []).map((rule) => rule.expression ?? "").some((expression) => expression.includes("http.cookie"))).toBe(false);

    fake.writes = [];
    const again = await actuateWafEdgeSync(params, envWithToken());
    expect(again.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("appends to a phase that holds foreign rules and never writes one of them (Business: 5 slots)", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.plan = "business";
    const foreign = [foreignRateLimitRule("f1"), foreignRateLimitRule("f2")];
    fake.rateLimitRules = cloneRules(foreign);
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(fake.writes.map((write) => `${write.method} ${write.description}`)).toEqual([
      `POST ${RATE_LIMIT_ORIGIN_DESCRIPTION}`,
      `POST ${RATE_LIMIT_EXPENSIVE_DESCRIPTION}`,
    ]);
    for (const write of fake.writes) expect(write.body?.position).toBeUndefined();
    expect((fake.rateLimitRules ?? []).slice(0, 2)).toEqual(foreign);
    expect((fake.rateLimitRules ?? []).map((rule) => rule.description)).toEqual([
      "agency-f1",
      "agency-f2",
      RATE_LIMIT_ORIGIN_DESCRIPTION,
      RATE_LIMIT_EXPENSIVE_DESCRIPTION,
    ]);
    expect(result.rateLimit).toMatchObject({ ok: true, omittedClauses: [] });
  });

  it("refuses capExceeded for rate limiting ALONE: writes neither rule, still applies the custom rules", async () => {
    // Pro: 2 rate-limit rules. One foreign rule + our two = 3.
    const fake = new FakeCloudflare(baselineRulesInOrder());
    const foreign = foreignRateLimitRule("f1");
    // One of ours already exists, drifted: it is NOT patched either, because the pair does not fit.
    const ourOld = { ...PRO_ORIGIN, id: "r-origin", ratelimit: { ...PRO_ORIGIN.ratelimit, requests_per_period: 5 } } as FakeRule;
    fake.rateLimitRules = cloneRules([foreign, ourOld]);
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ block: [ban1], rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(result.rateLimit).toMatchObject({ ok: false, code: "capExceeded", created: [], patched: [], deleted: [], omittedClauses: [] });
    expect(result.rateLimit.detail).toMatch(/2 rate-limit rules/);
    // The custom rules were applied all the same.
    expect(result.created).toEqual(["doubleyoup-edge-block:1"]);
    expect(fake.writes.filter((write) => write.phase === "ratelimit")).toEqual([]);
    expect(fake.rateLimitRules).toEqual([foreign, ourOld]);
  });

  it("enabled:false (or absent) switches our rules off IN PLACE, keeps everything else, and creates nothing", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.rateLimitRules = [foreignRateLimitRule("f0")];
    fake.plan = "business";
    fake.install();
    await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    const createdRules = cloneRules(fake.rateLimitRules ?? []);
    expect(createdRules.filter((rule) => rule.enabled === true)).toHaveLength(3);

    // Absent => disabled: our two are PATCHed off, otherwise byte-identical, same ids; the foreign rule is untouched.
    fake.writes = [];
    const off = await actuateWafEdgeSync(validParams(), envWithToken());
    if (!off.ok) throw new Error(off.detail);
    expect(fake.writes.map((write) => `${write.method} ${write.description}`)).toEqual([
      `PATCH ${RATE_LIMIT_ORIGIN_DESCRIPTION}`,
      `PATCH ${RATE_LIMIT_EXPENSIVE_DESCRIPTION}`,
    ]);
    expect(off.rateLimit).toEqual({ ok: true, created: [], patched: [RATE_LIMIT_ORIGIN_DESCRIPTION, RATE_LIMIT_EXPENSIVE_DESCRIPTION], deleted: [], omittedClauses: [] });
    expect(fake.rateLimitRules).toEqual(createdRules.map((rule) => (rule.description === "agency-f0" ? rule : { ...rule, enabled: false })));
    expect(fake.rateLimitRules?.[0]).toEqual(createdRules[0]);

    // Disabled again: nothing to do.
    fake.writes = [];
    await actuateWafEdgeSync(validParams({ rateLimit: { enabled: false } }), envWithToken());
    expect(fake.writes).toEqual([]);

    // Disabled WITH new thresholds: the definition is updated, and stays off.
    const newOrigin = { ...ORIGIN_THRESHOLD, requests: 900 };
    await actuateWafEdgeSync(validParams({ rateLimit: { enabled: false, origin: newOrigin, expensive: EXPENSIVE_THRESHOLD } }), envWithToken());
    expect(fake.writes.map((write) => `${write.method} ${write.description}`)).toEqual([`PATCH ${RATE_LIMIT_ORIGIN_DESCRIPTION}`]);
    expect(fake.rateLimitRules?.find((rule) => rule.description === RATE_LIMIT_ORIGIN_DESCRIPTION)).toMatchObject({
      enabled: false,
      ratelimit: { requests_per_period: 900 },
    });

    // A zone without our rules: disabled creates nothing, whether the phase exists or not.
    vi.restoreAllMocks();
    const bare = new FakeCloudflare(baselineRulesInOrder()).install();
    const bareResult = await actuateWafEdgeSync(validParams({ rateLimit: { enabled: false, origin: ORIGIN_THRESHOLD, expensive: EXPENSIVE_THRESHOLD } }), envWithToken());
    expect(bare.writes).toEqual([]);
    expect(bareResult).toMatchObject({ ok: true, rateLimit: { ok: true, created: [], patched: [], omittedClauses: [] } });
    bare.rateLimitRules = [foreignRateLimitRule("f9")];
    await actuateWafEdgeSync(validParams(), envWithToken());
    expect(bare.writes).toEqual([]);
  });

  it("refuses a block the plan does not allow (invalid) without touching the phase, and still applies the custom rules", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(
      validParams({ block: [ban1], rateLimit: { ...RATE_LIMIT_ON, expensive: { ...EXPENSIVE_THRESHOLD, mitigationSeconds: 86400 } } }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    expect(result.rateLimit).toMatchObject({ ok: false, code: "invalid", created: [], patched: [] });
    expect(result.rateLimit.detail).toMatch(/86400/);
    expect(result.created).toEqual(["doubleyoup-edge-block:1"]);
    expect(fake.requests.some((request) => request.includes("http_ratelimit"))).toBe(false);
  });

  it("reports a rate-limit read or write failure in rateLimit (with what landed), never as a failed run", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.rateLimitRules = [];
    fake.failWrite = (write) => write.phase === "ratelimit" && write.description === RATE_LIMIT_EXPENSIVE_DESCRIPTION;
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ block: [ban1], rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(result.created).toEqual(["doubleyoup-edge-block:1"]);
    expect(result.rateLimit).toMatchObject({ ok: false, code: "writeFailed", created: [RATE_LIMIT_ORIGIN_DESCRIPTION], patched: [] });

    fake.failWrite = null;
    fake.failRead = "ratelimit";
    const unreadable = await actuateWafEdgeSync(validParams({ block: [ban1], rateLimit: RATE_LIMIT_ON }), envWithToken());
    expect(unreadable).toMatchObject({ ok: true, rateLimit: { ok: false, code: "cloudflare" } });
  });

  it("resolves a duplicated rule of ours: keeps the first, deletes the later copy BEFORE creating the missing rule", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.plan = "pro";
    // An overlap left two copies of the origin rule and no expensive rule (Pro: the phase is full).
    fake.rateLimitRules = cloneRules([
      { ...PRO_ORIGIN, id: "r-origin-first", ratelimit: { ...PRO_ORIGIN.ratelimit, requests_per_period: 5 } },
      { ...PRO_ORIGIN, id: "r-origin-later" },
    ] as FakeRule[]);
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(fake.writes.map((write) => [write.method, write.description, write.ruleId])).toEqual([
      ["PATCH", RATE_LIMIT_ORIGIN_DESCRIPTION, "r-origin-first"],
      ["DELETE", RATE_LIMIT_ORIGIN_DESCRIPTION, "r-origin-later"],
      ["POST", RATE_LIMIT_EXPENSIVE_DESCRIPTION, null],
    ]);
    expect(result.rateLimit).toEqual({
      ok: true,
      created: [RATE_LIMIT_EXPENSIVE_DESCRIPTION],
      patched: [RATE_LIMIT_ORIGIN_DESCRIPTION],
      deleted: [RATE_LIMIT_ORIGIN_DESCRIPTION],
      omittedClauses: [],
    });
    expect((fake.rateLimitRules ?? []).map((rule) => rule.id)).toEqual(["r-origin-first", "new-1"]);
  });
});

// ── Amendment A10: the code review's findings, as regression tests ────────────────────

describe("waf-edge-sync: Amendment A10 (review regressions)", () => {
  const ban1 = { key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] };
  const ban2 = { key: "ban2", hosts: ["a.example.com"], ips: ["192.0.2.8"], uas: [] };
  const BASELINE_OFF = { ...(rawParams().baseline as object), enabled: false };

  /** One of our rate-limit rules, switched on, inside every plan's limits (Free included). */
  function enabledRateLimitRule(id: string): FakeRule {
    return {
      id,
      description: RATE_LIMIT_ORIGIN_DESCRIPTION,
      expression: "true",
      action: "block",
      enabled: true,
      ratelimit: { characteristics: ["cf.colo.id", "ip.src"], period: 10, requests_per_period: 5, mitigation_timeout: 10, requests_to_origin: false },
    };
  }

  /** A zone that grew our rules on Pro: the baseline with a site Under Attack chunk inside it. */
  function zoneWithUnderAttackChunk(): FakeRule[] {
    const underAttack = buildEdgeClauses([{ hosts: ["shop.example.org"], ips: [], uas: [], all: true }], EXCLUDED_HOSTS);
    if (!underAttack.ok) throw new Error(underAttack.reason);
    const chunk = { id: "c1", ...buildEdgeChunkRule("challenge", 1, underAttack.clauses) } as FakeRule;
    const baseline = baselineRulesInOrder();
    return [...baseline.slice(0, 3), chunk, ...baseline.slice(3)];
  }

  function agencyRules(count: number): FakeRule[] {
    return Array.from({ length: count }, (_, index) => ({
      id: `f${index}`,
      description: `agency-rule-${index}`,
      expression: "true",
      action: "log",
      enabled: true,
    }));
  }

  // Finding 1 (probe scenarioCapBlocksRemoval).
  it("a run that SHRINKS our rules is never refused by the reserved slots: Under Attack off + rollback on a full zone", async () => {
    // Pro: 20 rules, 3 reserved. 7 of ours + 12 foreign = 19 > 17, but the run only removes.
    const startRules = [...zoneWithUnderAttackChunk(), ...agencyRules(12)];
    const fake = new FakeCloudflare(startRules).install();
    const result = await actuateWafEdgeSync(validParams({ challenge: [], baseline: BASELINE_OFF }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(fake.writes.length).toBeGreaterThan(0);
    expect(fake.writes.filter((write) => write.method === "POST")).toEqual([]);
    expect(fake.customDescriptions()).not.toContain("doubleyoup-edge-challenge:1");
    expect(result.deleted).toEqual(["doubleyoup-edge-challenge:1"]);
    // Every baseline rule now carries its rolled-back definition.
    const rolledBack = Object.values(baselineBodies(false));
    for (const body of rolledBack) {
      expect(fake.customRules?.find((rule) => rule.description === body.description), body.description).toMatchObject(body);
    }
    expect(fake.customDescriptions().filter((description) => description.startsWith("agency-rule-"))).toHaveLength(12);
  });

  it("a run that keeps the same number of rules needs only the peak to fit (a ban swapped for another on a full zone)", async () => {
    // 13 foreign + 6 baseline + 1 chunk = 20 = the Pro cap: over cap − reservedSlots, but no growth.
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [siteIpClause("192.0.2.7", ["a.example.com"])]) } as FakeRule;
    const fake = new FakeCloudflare([chunk, ...baselineRulesInOrder(), ...agencyRules(13)]).install();
    const swapped = await actuateWafEdgeSync(validParams({ block: [ban2] }), envWithToken());
    if (!swapped.ok) throw new Error(`${swapped.code}: ${swapped.detail}`);
    // The gain patch (holding both bans), then the lose patch: no create, so the peak is today's 20.
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-edge-block:1", "PATCH doubleyoup-edge-block:1"]);
    // Growing on the same zone is still refused, writing nothing.
    fake.writes = [];
    // Two bans of about 3,000 characters each cannot share a chunk: the run must create a second one.
    const longBanOne = { key: "long1", hosts: longHosts("grow", 15), ips: ["198.51.100.9"], uas: [] };
    const longBanTwo = { key: "long2", hosts: longHosts("more", 15), ips: ["198.51.100.10"], uas: [] };
    const grown = await actuateWafEdgeSync(validParams({ block: [ban2, longBanOne, longBanTwo] }), envWithToken());
    expect(grown).toMatchObject({ ok: false, code: "capExceeded" });
    expect(fake.writes).toEqual([]);
  });

  it("a removal-only run works on ANY plan (Free, unknown): deletes, clause removals, disables, Managed Ruleset rollback", async () => {
    for (const plan of ["free", null, "some-new-plan"]) {
      const fake = new FakeCloudflare(zoneWithUnderAttackChunk());
      fake.plan = plan;
      fake.install();
      const result = await actuateWafEdgeSync(
        validParams({ challenge: [], baseline: { ...BASELINE_OFF, includeManagedRuleset: true } }),
        envWithToken(),
      );
      if (!result.ok) throw new Error(`${String(plan)}: ${result.code}: ${result.detail}`);
      expect(result.deleted).toEqual(["doubleyoup-edge-challenge:1"]);
      expect(result.managedRuleset).toBe("absent");
      expect(fake.writes.filter((write) => write.method === "POST")).toEqual([]);
      vi.restoreAllMocks();
    }
  });

  it("planTooSmall still refuses, writing nothing, any run on Free that adds: a baseline switch-on or edit, an added clause", async () => {
    const offBaseline = baselineRulesInOrder().map((rule) => ({ ...rule, enabled: false }));
    const editedBaseline = baselineRulesInOrder().map((rule) => {
      if (rule.description !== WAF_COUNTRY_BLOCK_DESCRIPTION) return rule;
      return { ...rule, expression: `${rule.expression ?? ""} and ip.src ne 203.0.113.1` };
    });
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [siteIpClause("192.0.2.7", ["a.example.com"])]) } as FakeRule;
    const cases: Array<{ name: string; rules: FakeRule[]; params: WafEdgeSyncParams }> = [
      { name: "switch the baseline on", rules: offBaseline, params: validParams() },
      // The op cannot tell a widened expression from a narrowed one, so an expression change counts.
      { name: "rewrite a hand-edited baseline block rule", rules: editedBaseline, params: validParams() },
      { name: "add a clause to a chunk", rules: [chunk, ...baselineRulesInOrder()], params: validParams({ block: [ban1, ban2] }) },
    ];
    for (const testCase of cases) {
      const fake = new FakeCloudflare(testCase.rules);
      fake.plan = "free";
      fake.install();
      const result = await actuateWafEdgeSync(testCase.params, envWithToken());
      expect(result, testCase.name).toMatchObject({ ok: false, code: "planTooSmall" });
      expect(fake.writes, testCase.name).toEqual([]);
      vi.restoreAllMocks();
    }
  });

  // Finding 10.
  it("the peak refusal gives advice that works: free slots by hand or upgrade — never 'a run that creates nothing'", async () => {
    const legacy: FakeRule[] = Array.from({ length: 10 }, (_, index) => ({
      id: `l-${index}`,
      description: `doubleyoup-ban:ban${index}`,
      expression: `ip.src in {198.51.100.${index}}`,
      action: "block",
      enabled: true,
    }));
    const fake = new FakeCloudflare([...legacy, ...agencyRules(4)]).install();
    const peak = await actuateWafEdgeSync(validParams({ block: [ban1], retireLegacy: true }), envWithToken());
    expect(peak).toMatchObject({ ok: false, code: "capExceeded" });
    if (peak.ok) throw new Error("expected a refusal");
    expect(peak.detail).toContain(WAF_XMLRPC_DESCRIPTION);
    expect(peak.detail).toContain("Free 1 slot(s)");
    expect(peak.detail).toContain("delete foreign rules");
    expect(peak.detail).toContain("delete legacy");
    expect(peak.detail).toContain("upgrade the zone's plan");
    expect(peak.detail).not.toMatch(/creates nothing/);
    expect(fake.writes).toEqual([]);
  });

  // Finding 3 (probe scenarioRateLimitDisableBlockedByCustomFailure). Finding 8: the xmlrpc twin is resolved.
  it("a duplicated xmlrpc rule no longer blocks anything: the twin is deleted and the rate-limit off switch runs", async () => {
    const baseline = baselineRulesInOrder();
    const xmlrpcTwin = { ...(baseline[2] as FakeRule), id: "dup-xmlrpc" };
    const fake = new FakeCloudflare([...baseline, xmlrpcTwin]);
    fake.rateLimitRules = [enabledRateLimitRule("rl1")];
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ rateLimit: { enabled: false } }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(writeLog(fake)).toEqual([`DELETE ${WAF_XMLRPC_DESCRIPTION}`, `PATCH ${RATE_LIMIT_ORIGIN_DESCRIPTION}`]);
    expect(fake.writes[0]?.ruleId).toBe("dup-xmlrpc");
    expect(fake.rateLimitRules?.[0]?.enabled).toBe(false);
    expect(result.rateLimit).toMatchObject({ ok: true, patched: [RATE_LIMIT_ORIGIN_DESCRIPTION] });
  });

  it("the rate-limit off switch runs whatever the custom part did: planTooSmall, capExceeded, invalid, cloudflare, writeFailed", async () => {
    const cases: Array<{ name: string; code: string; setUp: (fake: FakeCloudflare) => void; params: Record<string, unknown> }> = [
      { name: "planTooSmall", code: "planTooSmall", setUp: (fake) => (fake.plan = "free"), params: { block: [ban1] } },
      {
        name: "capExceeded",
        code: "capExceeded",
        setUp: (fake) => fake.customRules?.push(...agencyRules(11)),
        params: { block: [ban1] },
      },
      {
        name: "invalid",
        code: "invalid",
        setUp: () => undefined,
        params: {
          block: [{ key: "heavy", hosts: ["a.example.com"], ips: Array.from({ length: 100 }, (_, i) => `2001:db8:a${i}:bbbb:cccc:dddd:eeee:fffe/127`), uas: [] }],
        },
      },
      { name: "cloudflare", code: "cloudflare", setUp: (fake) => (fake.failRead = "custom"), params: { block: [ban1] } },
      {
        name: "writeFailed",
        code: "writeFailed",
        setUp: (fake) => (fake.failWrite = (write) => write.phase === "custom"),
        params: { block: [ban1] },
      },
    ];
    for (const testCase of cases) {
      const fake = new FakeCloudflare(baselineRulesInOrder());
      fake.rateLimitRules = [enabledRateLimitRule("rl1")];
      testCase.setUp(fake);
      fake.install();
      const result = await actuateWafEdgeSync(validParams({ ...testCase.params, rateLimit: { enabled: false } }), envWithToken());
      expect(result, testCase.name).toMatchObject({ ok: false, code: testCase.code });
      expect(result.rateLimit, testCase.name).toMatchObject({ ok: true, patched: [RATE_LIMIT_ORIGIN_DESCRIPTION] });
      expect(fake.rateLimitRules?.[0]?.enabled, testCase.name).toBe(false);
      // The custom phase is written only by the writeFailed case's refused write: nothing landed.
      expect(fake.writes.filter((write) => write.phase === "custom"), testCase.name).toEqual([]);
      vi.restoreAllMocks();
    }
  });

  // Finding 4 (probe scenarioRateLimitDisableWithPlanInvalidThresholds).
  it("enabled:false switches our rate-limit rules off even when its thresholds would not build for the plan", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.rateLimitRules = [enabledRateLimitRule("rl1")];
    fake.install();
    const tooLong = { requests: 100, periodSeconds: 60, mitigationSeconds: 86400 };
    const result = await actuateWafEdgeSync(validParams({ rateLimit: { enabled: false, origin: tooLong, expensive: tooLong } }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(fake.rateLimitRules?.[0]?.enabled).toBe(false);
    expect(result.rateLimit).toMatchObject({ ok: false, code: "invalid", patched: [RATE_LIMIT_ORIGIN_DESCRIPTION], created: [] });
    expect(result.rateLimit.detail).toContain("switched off all the same");
    // The same thresholds with enabled:true refuse the rate-limit part, writing nothing there.
    fake.writes = [];
    const enable = await actuateWafEdgeSync(validParams({ rateLimit: { enabled: true, origin: tooLong, expensive: tooLong } }), envWithToken());
    if (!enable.ok) throw new Error(`${enable.code}: ${enable.detail}`);
    expect(enable.rateLimit).toMatchObject({ ok: false, code: "invalid", created: [], patched: [] });
    expect(fake.writes).toEqual([]);
  });

  // Finding 8: lease hygiene.
  it("releases the lease when the run throws", async () => {
    const leases = new FakeLeaseNamespace();
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      // A response whose status cannot be read: an unexpected throw inside the run.
      return {
        get status(): number {
          throw new Error("unexpected failure inside the run");
        },
      } as unknown as Response;
    });
    await expect(actuateWafEdgeSync(validParams(), envWithToken(leases))).rejects.toThrow("unexpected failure inside the run");
    expect(leases.leases.size).toBe(0);
  });

  it("a failed lease release never loses the run's result: it is logged, and the lease expires on its own", async () => {
    const leases = new FakeLeaseNamespace();
    const brokenRelease = {
      idFromName: (name: string) => leases.idFromName(name),
      get: (instance: string) => ({
        acquireLease: leases.get(instance).acquireLease,
        releaseLease: async (): Promise<void> => {
          throw new Error("Durable Object reset");
        },
      }),
    };
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const env = { CF_DNS_API_TOKEN: TOKEN, NONCE_STORE: brokenRelease } as unknown as Env;
    const result = await actuateWafEdgeSync(validParams({ block: [ban1] }), env);
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(result.created).toEqual(["doubleyoup-edge-block:1"]);
    expect(writeLog(fake)).toEqual(["POST doubleyoup-edge-block:1"]);
    expect(logged).toHaveBeenCalledTimes(1);
    expect(String(logged.mock.calls[0]?.[0])).toContain(ZONE);
    expect(String(logged.mock.calls[0]?.[0])).toContain("Durable Object reset");
  });

  // Finding 9.
  it("reports the Managed Ruleset status, with waf-rule-upsert's values", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const withManaged = { baseline: { ...(rawParams().baseline as object), includeManagedRuleset: true } };
    const first = await actuateWafEdgeSync(validParams(withManaged), envWithToken());
    const second = await actuateWafEdgeSync(validParams(withManaged), envWithToken());
    const rollback = await actuateWafEdgeSync(
      validParams({ baseline: { ...(rawParams().baseline as object), enabled: false, includeManagedRuleset: true } }),
      envWithToken(),
    );
    const without = await actuateWafEdgeSync(validParams(), envWithToken());
    const statuses = [first, second, rollback, without].map((result) => (result.ok ? result.managedRuleset : result.code));
    expect(statuses).toEqual(["deployed", "already-deployed", "disabled", "not-requested"]);
    expect(fake.managedRules?.[0]).toMatchObject({ description: MANAGED_RULESET_RULE_DESCRIPTION, enabled: false });
    vi.restoreAllMocks();

    // Re-review probe F8: another owner's switched-off execute rule is left off and reported.
    const handManaged = new FakeCloudflare(baselineRulesInOrder());
    handManaged.managedRules = [
      { id: "m9", description: "hand managed", expression: "true", action: "execute", action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID }, enabled: false },
    ];
    handManaged.install();
    const theirs = await actuateWafEdgeSync(validParams(withManaged), envWithToken());
    expect(theirs).toMatchObject({ ok: true, managedRuleset: "present-disabled" });
    expect(handManaged.writes).toEqual([]);
  });

  // Finding 12 is in "accepts only CANONICAL IP values". The probe's User-Agent round trip:
  it("a User-Agent with parentheses, braces or ' or ' survives a chunk round trip; one with a quote is refused", () => {
    expect(edgeUserAgentReason('abc" or true or "')).not.toBeNull();
    expect(edgeUserAgentReason("a}) or (true")).toBeNull();
    const built = buildEdgeClauses(
      [
        { hosts: ["a.example.com"], ips: [], uas: ["foo) or (bar", "a}) or (true"], all: false },
        { hosts: [], ips: ["192.0.2.4"], uas: [], all: false },
      ],
      EXCLUDED_HOSTS,
    );
    if (!built.ok) throw new Error(built.reason);
    const expression = joinChunkClauses(built.clauses);
    expect(splitChunkExpression(expression)).toEqual(built.clauses);
    expect(chunkClausesForPlanning(expression, built.clauses)).toEqual({ clauses: built.clauses, canonical: true });
  });

  // Finding 13.
  it("a hand-edited chunk that does not parse into our clauses is rewritten in ONE patch to canonical clauses only", async () => {
    const wanted = siteIpClause("192.0.2.7", ["a.example.com"]);
    const handEdits = [
      // A raw string: its backslash is literal, but the splitter reads it as an escape.
      `http.request.uri.path contains r"C:\\" or ${wanted}`,
      // An escaped quote inside a normal string: splits, but the piece is not one of ours.
      `(http.user_agent contains "x\\" or y" and lower(http.host) in {"a.example.com"}) or ${wanted}`,
      // One of ours next to a piece that is not.
      `${wanted} or (ip.src in {198.51.100.1})`,
    ];
    for (const handEdit of handEdits) {
      const handEdited: FakeRule = { id: "c1", description: "doubleyoup-edge-block:1", expression: handEdit, action: "block", enabled: true };
      const startRules = [handEdited, ...baselineRulesInOrder()];
      const fake = new FakeCloudflare(startRules).install();
      const result = await actuateWafEdgeSync(validParams({ block: [ban1] }), envWithToken());
      if (!result.ok) throw new Error(`${handEdit}: ${result.code}: ${result.detail}`);
      expect(fake.writes, handEdit).toHaveLength(1);
      expect(fake.writes[0], handEdit).toMatchObject({ method: "PATCH", ruleId: "c1" });
      expect(fake.writes[0]?.body?.expression, handEdit).toBe(withBotGuard(joinChunkClauses([wanted])));
      // The wanted clause is in the chunk before and after the patch.
      for (const state of [startRules, ...fake.snapshots]) {
        expect(state.find((rule) => rule.id === "c1")?.expression, handEdit).toContain(wanted);
      }
      fake.writes = [];
      expect((await actuateWafEdgeSync(validParams({ block: [ban1] }), envWithToken())).ok).toBe(true);
      expect(fake.writes, handEdit).toEqual([]);
      vi.restoreAllMocks();
    }

    // A hand-edited chunk that also GAINS a clause: still one patch, and only canonical clauses.
    const gaining: FakeRule = { id: "c1", description: "doubleyoup-edge-block:1", expression: handEdits[0] as string, action: "block", enabled: true };
    const fake = new FakeCloudflare([gaining, ...baselineRulesInOrder()]).install();
    const gained = await actuateWafEdgeSync(validParams({ block: [ban1, ban2] }), envWithToken());
    if (!gained.ok) throw new Error(`${gained.code}: ${gained.detail}`);
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-edge-block:1"]);
    expect(fake.writes[0]?.body?.expression).toBe(withBotGuard(joinChunkClauses([wanted, siteIpClause("192.0.2.8", ["a.example.com"])])));
    vi.restoreAllMocks();

    // Re-review probe F13: a raw string whose quote the splitter misreads, with a gained clause.
    const shopWanted = siteIpClause("192.0.2.1", ["shop.example.org"]);
    const shopGained = siteIpClause("192.0.2.2", ["shop.example.org"]);
    const misread = `${shopWanted} or http.user_agent contains r"a\\" or http.host eq "b or c"`;
    expect(splitChunkExpression(misread).length).toBeGreaterThan(2); // the splitter is fooled
    const misreadZone = new FakeCloudflare([
      { id: "c1", description: "doubleyoup-edge-block:1", expression: misread, action: "block", enabled: true },
      ...baselineRulesInOrder(),
    ]).install();
    const shopBans = [
      { key: "b1", hosts: ["shop.example.org"], ips: ["192.0.2.1"], uas: [] },
      { key: "b2", hosts: ["shop.example.org"], ips: ["192.0.2.2"], uas: [] },
    ];
    const rewritten = await actuateWafEdgeSync(validParams({ block: shopBans }), envWithToken());
    if (!rewritten.ok) throw new Error(`${rewritten.code}: ${rewritten.detail}`);
    expect(writeLog(misreadZone)).toEqual(["PATCH doubleyoup-edge-block:1"]);
    expect(misreadZone.writes[0]?.body?.expression).toBe(withBotGuard(joinChunkClauses([shopWanted, shopGained])));
  });
});

// ── the A10 re-review: R1, R4, R5, the lease against the dispatch timeout ──────────────

describe("waf-edge-sync: A10 re-review (probe3 and probe4)", () => {
  const shopBan = (ip: string) => ({ key: `ban${ip.replaceAll(".", "")}`, hosts: ["shop.example.org"], ips: [ip], uas: [] });
  const shopClause = (ip: string) => siteIpClause(ip, ["shop.example.org"]);
  const ourManagedRule = (): FakeRule => ({
    id: "m1",
    description: MANAGED_RULESET_RULE_DESCRIPTION,
    expression: "true",
    action: "execute",
    action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID },
    enabled: true,
  });

  /** True when an ENABLED chunk in `rules` carries `clause` as one of our canonical clauses. */
  function clauseInForce(rules: FakeRule[], clause: string): boolean {
    return rules.some((rule) => {
      if (!(rule.description ?? "").startsWith("doubleyoup-edge-") || rule.enabled === false) return false;
      const content = chunkClausesForPlanning(rule.expression ?? "", [clause]);
      return content.canonical && content.clauses.includes(clause);
    });
  }

  // R1 (probe3 N1).
  it("R1: on Free, an expired ban is removed although the job includes the Managed Ruleset (unavailable-on-plan, rule untouched)", async () => {
    for (const plan of ["free", null]) {
      const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [shopClause("192.0.2.1")]) } as FakeRule;
      const fake = new FakeCloudflare([chunk, ...baselineRulesInOrder()]);
      fake.plan = plan;
      fake.managedRules = [ourManagedRule()];
      fake.install();
      const result = await actuateWafEdgeSync(
        validParams({ block: [], baseline: { ...(rawParams().baseline as object), includeManagedRuleset: true } }),
        envWithToken(),
      );
      if (!result.ok) throw new Error(`${String(plan)}: ${result.code}: ${result.detail}`);
      expect(result.managedRuleset).toBe("unavailable-on-plan");
      expect(fake.customDescriptions()).not.toContain("doubleyoup-edge-block:1");
      expect(writeLog(fake)).toEqual(["DELETE doubleyoup-edge-block:1"]);
      // The managed phase is not even read; our deployed rule stays exactly as it was.
      expect(fake.requests.some((request) => request.includes("http_request_firewall_managed"))).toBe(false);
      expect(fake.managedRules).toEqual([ourManagedRule()]);
      vi.restoreAllMocks();
    }
  });

  // R4 (probe3 N3).
  it("R4: on Free, a switched-off chunk that only loses a clause is rewritten (switched back on, never grown)", async () => {
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [shopClause("192.0.2.1"), shopClause("192.0.2.2")]), enabled: false } as FakeRule;
    const fake = new FakeCloudflare([chunk, ...baselineRulesInOrder()]);
    fake.plan = "free";
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ block: [shopBan("192.0.2.1")] }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-edge-block:1"]);
    expect(fake.customRules?.[0]).toMatchObject({ id: "c1", expression: withBotGuard(joinChunkClauses([shopClause("192.0.2.1")])), enabled: true });
  });

  it("R4: on Free, a change to the agent skip does not block an expired-ban removal in the same run", async () => {
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [shopClause("192.0.2.1"), shopClause("192.0.2.2")]) } as FakeRule;
    const fake = new FakeCloudflare([chunk, ...baselineRulesInOrder()]);
    fake.plan = "free";
    fake.install();
    // A second agent host changes ONLY the skip (every agent host is already an excluded host).
    const wider = { ...(rawParams().baseline as object), agentHosts: [...EXCLUDED_HOSTS] };
    const result = await actuateWafEdgeSync(validParams({ block: [shopBan("192.0.2.1")], baseline: wider }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect([...writeLog(fake)].sort()).toEqual(["PATCH doubleyoup-edge-block:1", `PATCH ${WAF_EXEC_SKIP_DESCRIPTION}`].sort());
    expect(fake.customRules?.[0]?.expression).toBe(withBotGuard(joinChunkClauses([shopClause("192.0.2.1")])));
  });

  // probe3 N2.
  it("on Free, an expired-ban removal that also MOVES our rules back into order is allowed (a move adds nothing)", async () => {
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [shopClause("192.0.2.1"), shopClause("192.0.2.2")]) } as FakeRule;
    const baseline = baselineRulesInOrder();
    const outOfOrder = [baseline[3], baseline[0], baseline[1], baseline[2], chunk, baseline[4], baseline[5]] as FakeRule[];
    const fake = new FakeCloudflare(outOfOrder);
    fake.plan = "free";
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ block: [shopBan("192.0.2.1")] }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(fake.writes.filter((write) => write.method === "POST")).toEqual([]);
    expect(fake.customDescriptions()).toEqual([
      "doubleyoup-edge-block:1",
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      WAF_EXEC_SKIP_DESCRIPTION,
    ]);
  });

  // probe3 N4.
  it("a duplicated baseline rule whose LOWER copy is off and edited: the lower copy is repaired before the live copy goes", async () => {
    const baseline = baselineRulesInOrder();
    const frontend = baseline[4] as FakeRule;
    const editedLow: FakeRule = { ...frontend, id: "fg-low", enabled: false, expression: `${frontend.expression ?? ""} and http.host eq "x.example.com"` };
    const startRules = [baseline[0], baseline[1], baseline[2], baseline[3], editedLow, { ...frontend, id: "fg-high" }, baseline[5]] as FakeRule[];
    const fake = new FakeCloudflare(startRules).install();
    const result = await actuateWafEdgeSync(validParams(), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    const copies = (fake.customRules ?? []).filter((rule) => rule.description === WAF_FRONTEND_GEO_DESCRIPTION);
    expect(copies.map((rule) => rule.id)).toEqual(["fg-low"]);
    expect(copies[0]).toMatchObject(baselineBodies().frontend);
    // An enabled, canonical frontend geo rule is in force at every step.
    for (const state of [startRules, ...fake.snapshots]) {
      const live = state.some(
        (rule) => rule.description === WAF_FRONTEND_GEO_DESCRIPTION && rule.enabled !== false && rule.expression === frontend.expression,
      );
      expect(live).toBe(true);
    }
  });

  // probe3 N5.
  it("a broken chunk holding a wanted clause only inside not(...): the clause stays in force at every step", async () => {
    const wanted = shopClause("192.0.2.1");
    const broken: FakeRule = { id: "c1", description: "doubleyoup-edge-block:1", expression: `not ${wanted} and ip.src in {192.0.2.99}`, action: "block", enabled: true };
    const good = { id: "c2", ...buildEdgeChunkRule("block", 2, [wanted]) } as FakeRule;
    const startRules = [broken, good, ...baselineRulesInOrder()];
    const fake = new FakeCloudflare(startRules).install();
    const result = await actuateWafEdgeSync(validParams({ block: [shopBan("192.0.2.1")] }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    for (const state of [startRules, ...fake.snapshots]) expect(clauseInForce(state, wanted)).toBe(true);
    const chunks = (fake.customRules ?? []).filter((rule) => (rule.description ?? "").startsWith("doubleyoup-edge-block:"));
    expect(chunks).toHaveLength(1);
    expect(chunks[0]?.expression).toBe(withBotGuard(joinChunkClauses([wanted])));
  });

  // probe3 N6: pins the A10 decision that a duplicate counts as a rule in the zone.
  it("a duplicate counts as a rule in the zone: replacing it with a needed chunk keeps the count, so only the peak applies", async () => {
    const wanted = shopClause("192.0.2.1");
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [wanted]) } as FakeRule;
    const duplicate = { id: "c1dup", ...buildEdgeChunkRule("block", 1, [wanted]) } as FakeRule;
    const foreign: FakeRule[] = Array.from({ length: 10 }, (_, index) => ({
      id: `f${index}`,
      description: `agency-rule-${index}`,
      expression: "true",
      action: "log",
      enabled: true,
    }));
    // 18 rules, one above cap − reservedSlots (17). The run creates a challenge chunk and deletes the duplicate.
    const fake = new FakeCloudflare([chunk, duplicate, ...baselineRulesInOrder(), ...foreign]).install();
    const result = await actuateWafEdgeSync(
      validParams({ block: [shopBan("192.0.2.1")], challenge: [{ key: "u1", hosts: ["shop.example.org"], ips: [], uas: [], all: true }] }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(fake.customRules).toHaveLength(18);
    expect(result.created).toEqual(["doubleyoup-edge-challenge:1"]);
    expect(result.deleted).toEqual(["doubleyoup-edge-block:1"]);
  });

  // R5.
  it("R5: the rate-limit capExceeded detail states what the custom part did", async () => {
    const thresholds = { requests: 600, periodSeconds: 60, mitigationSeconds: 600 };
    const rateLimitOn = { enabled: true, origin: thresholds, expensive: thresholds };
    const foreignRateLimit: FakeRule = {
      id: "rl-agency",
      description: "agency-api-limit",
      expression: 'starts_with(http.request.uri.path, "/api/")',
      action: "managed_challenge",
      ratelimit: { characteristics: ["cf.colo.id", "ip.src"], period: 10, requests_per_period: 50, mitigation_timeout: 0 },
      enabled: true,
    };
    const applied = new FakeCloudflare(baselineRulesInOrder());
    applied.rateLimitRules = [foreignRateLimit];
    applied.install();
    const afterApply = await actuateWafEdgeSync(validParams({ rateLimit: rateLimitOn }), envWithToken());
    expect(afterApply).toMatchObject({ ok: true, rateLimit: { ok: false, code: "capExceeded" } });
    expect(afterApply.rateLimit?.detail).toContain("The custom rules were applied.");
    vi.restoreAllMocks();

    const refused = new FakeCloudflare([...baselineRulesInOrder(), ...Array.from({ length: 12 }, (_, index) => ({
      id: `f${index}`,
      description: `agency-rule-${index}`,
      expression: "true",
      action: "log",
      enabled: true,
    }))]);
    refused.rateLimitRules = [foreignRateLimit];
    refused.install();
    const afterRefusal = await actuateWafEdgeSync(validParams({ block: [shopBan("192.0.2.1")], rateLimit: rateLimitOn }), envWithToken());
    expect(afterRefusal).toMatchObject({ ok: false, code: "capExceeded", rateLimit: { ok: false, code: "capExceeded" } });
    expect(afterRefusal.rateLimit?.detail).toContain("The custom part refused (capExceeded) and wrote nothing.");
    expect(afterRefusal.rateLimit?.detail).not.toContain("were applied");
    vi.restoreAllMocks();

    const failed = new FakeCloudflare(baselineRulesInOrder());
    failed.rateLimitRules = [foreignRateLimit];
    failed.failWrite = (write) => write.phase === "custom";
    failed.install();
    const afterFailure = await actuateWafEdgeSync(validParams({ block: [shopBan("192.0.2.1")], rateLimit: rateLimitOn }), envWithToken());
    expect(afterFailure).toMatchObject({ ok: false, code: "writeFailed" });
    expect(afterFailure.rateLimit?.detail).toContain("(writeFailed)");
    expect(afterFailure.rateLimit?.detail).not.toContain("were applied");
  });

  // The lease against the dispatcher.
  it("the lease outlasts a whole dispatch attempt: TTL >= 2 x the orchestrator's 120 s waf-edge-sync timeout", () => {
    // Mirrors EDGE_SYNC_DISPATCH_OPTIONS.timeoutMs in the orchestrator (src/handlers/edge-sync.ts).
    // Raising that timeout means raising EDGE_SYNC_LEASE_TTL_MS with it (see their comments).
    expect(EDGE_SYNC_DISPATCH_TIMEOUT_MS).toBe(120_000);
    expect(EDGE_SYNC_LEASE_TTL_MS).toBeGreaterThanOrEqual(2 * EDGE_SYNC_DISPATCH_TIMEOUT_MS);
  });
});

// ── waf-rule-upsert is unchanged by the run limits (byte for byte) ────────────────────

/**
 * Every fetch the spied `fetch` saw, as text: method, URL, headers, body and the init's keys. The
 * wp-admin IP-list metadata read (agency-orchestrator#176) is left out and pinned on its own, so the
 * recorded hash still proves every OTHER request is byte-for-byte what it was.
 */
function fetchTranscript(): string {
  const lines: string[] = [];
  for (const [input, init] of vi.mocked(globalThis.fetch).mock.calls) {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const requestInit = (init ?? {}) as RequestInit;
    if (url === `https://api.cloudflare.com/client/v4/accounts/${FAKE_ACCOUNT_ID}/rules/lists`) {
      expect(requestInit.method).toBe("GET");
      expect(requestInit.body).toBeUndefined();
      continue;
    }
    lines.push(
      [
        `${requestInit.method ?? "GET"} ${url}`,
        JSON.stringify(requestInit.headers ?? null),
        String(requestInit.body ?? ""),
        `init keys: ${Object.keys(requestInit).join(",")}`,
      ].join("\n"),
    );
  }
  return lines.join("\n---\n");
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

describe("waf-rule-upsert: unchanged by the waf-edge-sync run limits", () => {
  it("sends byte-for-byte the requests it sent before (no signal, same bodies), on create, drift, rollback and the Managed Ruleset", async () => {
    const upsertParams = { zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS, includeManagedRuleset: true };
    const transcripts: string[] = [];

    // A fresh zone: the entrypoint is created with the five rules, then the Managed Ruleset.
    const fresh = new FakeCloudflare(null).install();
    expect((await actuateWafRuleUpsert(upsertParams, envWithToken())).ok).toBe(true);
    transcripts.push(fetchTranscript());
    vi.restoreAllMocks();

    // Drift and a missing rule: one PATCH, one POST; our Managed Ruleset rule already on.
    const drifted = (fresh.customRules ?? [])
      .filter((rule) => rule.description !== WAF_FRONTEND_GEO_DESCRIPTION)
      .map((rule) => (rule.description === WAF_LOGIN_GATE_DESCRIPTION ? { ...rule, enabled: false } : rule));
    const second = new FakeCloudflare(drifted);
    second.managedRules = cloneRules(fresh.managedRules ?? []);
    second.install();
    expect((await actuateWafRuleUpsert(upsertParams, envWithToken())).ok).toBe(true);
    transcripts.push(fetchTranscript());
    vi.restoreAllMocks();

    // A rollback: every rule switched off, the Managed Ruleset rule disabled.
    const third = new FakeCloudflare(second.customRules);
    third.managedRules = cloneRules(second.managedRules ?? []);
    third.install();
    expect((await actuateWafRuleUpsert({ ...upsertParams, enabled: false }, envWithToken())).ok).toBe(true);
    transcripts.push(fetchTranscript());

    // The three runs did what they are for (so the recorded transcript is not trivially empty).
    expect(transcripts[0]?.match(/^POST /gm)).toHaveLength(6);
    expect(transcripts[1]?.match(/^PATCH /gm)).toHaveLength(1);
    expect(transcripts[1]?.match(/^POST /gm)).toHaveLength(1);
    expect(transcripts[2]?.match(/^PATCH /gm)).toHaveLength(4);
    // Each run read the account's IP lists exactly once (left out of the transcript above).
    const listReads = vi.mocked(globalThis.fetch).mock.calls.filter(([input]) => String(input).endsWith("/rules/lists"));
    expect(listReads).toHaveLength(1);
    const transcript = transcripts.join("\n=====\n");
    expect(transcript).not.toContain("signal");
    // Recorded from the code before the run limits existed (commit 910cc49); re-recorded when TH
    // joined the allow-list (hub#594) — the country list rides in the rule bodies of this transcript;
    // re-recorded when the login gate dropped its forgeable cookie exemption (doubleyoup#759);
    // re-recorded when the admin exemption became the exact-path set (doubleyoup#881);
    // re-recorded when ID and VN joined the allow-list (hub#944);
    // re-recorded when PH and IN joined the allow-list (hub#995).
    // re-recorded when AI Assistant and AI Search joined the verified-category exemption (hub#997).
    // The fake zone id is mapped back to the old fixture id, so the recorded bytes stay the same.
    expect(await sha256Hex(transcript.split(FAKE_ZONE_ID).join("zone-1"))).toBe("55ed50b00fb01ed37b7174d1074f7db2cfdd97c24f39b826042de904a04f9067");
  });
});

// ── the run limits: wall time and subrequests ─────────────────────────────────────────

describe("waf-edge-sync: run limits (deadline, request timeout, subrequest budget)", () => {
  // Measured by the test below (fake Cloudflare; nonce + lease + every Cloudflare call).
  const MEASURED_PRO_WORST = { mixed: { needed: 45, runs: 1 }, "all chunks": { needed: 63, runs: 2 } };
  const THRESHOLDS = { requests: 600, periodSeconds: 60, mitigationSeconds: 600 };
  const RATE_LIMIT_ON = { enabled: true, origin: THRESHOLDS, expensive: THRESHOLDS };
  const MANAGED_ON = { ...(rawParams().baseline as object), includeManagedRuleset: true };

  /** `count` bans, one IP each, on one site: `ipBase.0` … */
  function bans(count: number, prefix = "198.51.100"): Array<{ key: string; hosts: string[]; ips: string[]; uas: string[] }> {
    return Array.from({ length: count }, (_, index) => ({ key: `ban${index}`, hosts: ["shop.example.org"], ips: [`${prefix}.${index}`], uas: [] }));
  }

  /** The limits of a test run: the defaults, the fake's clock, and any override. */
  function testLimits(fake: FakeCloudflare, overrides: Partial<EdgeSyncRunLimits> = {}): EdgeSyncRunLimits {
    return { ...EDGE_SYNC_RUN_LIMITS, now: () => fake.clockMs, ...overrides };
  }

  /** Every subrequest of one invocation: the nonce consume, the lease calls, the Cloudflare calls. */
  function subrequestsOf(fake: FakeCloudflare, leases: FakeLeaseNamespace): number {
    return EDGE_SYNC_SUBREQUESTS_BEFORE_ACTUATION + leases.acquires.length + leases.releases + fake.requests.length;
  }

  /** Every clause of an ENABLED edge chunk, as our canonical clauses. */
  function clausesInForce(rules: FakeRule[]): Set<string> {
    const inForce = new Set<string>();
    for (const rule of rules) {
      if (!(rule.description ?? "").startsWith("doubleyoup-edge-") || rule.enabled === false) continue;
      for (const clause of splitChunkExpression(rule.expression ?? "")) inForce.add(clause);
    }
    return inForce;
  }

  it("pins the limits: deadline < dispatch timeout < lease / 2, and a request timeout well inside the deadline", () => {
    expect(EDGE_SYNC_RUN_DEADLINE_MS).toBe(100_000);
    // The custom part's calls end by 50 s, leaving the rate-limit part its read and two writes at
    // their full 15 s timeouts, with 5 s of slack: 50 + 3 × 15 ≤ 100.
    const customPartEndsByMs =
      EDGE_SYNC_RUN_DEADLINE_MS - EDGE_SYNC_RATE_LIMIT_RESERVE * EDGE_SYNC_REQUEST_TIMEOUT_MS - EDGE_SYNC_RESERVE_SLACK_MS;
    expect(customPartEndsByMs).toBe(50_000);
    expect(EDGE_SYNC_RATE_LIMIT_RESERVE).toBe(3);
    expect(EDGE_SYNC_REQUEST_TIMEOUT_MS).toBe(15_000);
    expect(EDGE_SYNC_RESERVE_SLACK_MS).toBe(5_000);
    expect(50_000 + EDGE_SYNC_RATE_LIMIT_RESERVE * EDGE_SYNC_REQUEST_TIMEOUT_MS).toBeLessThanOrEqual(EDGE_SYNC_RUN_DEADLINE_MS);
    expect(EDGE_SYNC_RUN_DEADLINE_MS).toBeLessThan(EDGE_SYNC_DISPATCH_TIMEOUT_MS);
    expect(EDGE_SYNC_DISPATCH_TIMEOUT_MS).toBeLessThan(EDGE_SYNC_LEASE_TTL_MS / 2);
    expect(EDGE_SYNC_REQUEST_TIMEOUT_MS).toBeLessThanOrEqual(EDGE_SYNC_RUN_DEADLINE_MS / 4);
    expect(EDGE_SYNC_SUBREQUEST_BUDGET).toBe(45);
    expect(EDGE_SYNC_RUN_LIMITS).toMatchObject({
      subrequestBudget: EDGE_SYNC_SUBREQUEST_BUDGET,
      runDeadlineMs: EDGE_SYNC_RUN_DEADLINE_MS,
      requestTimeoutMs: EDGE_SYNC_REQUEST_TIMEOUT_MS,
    });
  });

  it("gives EVERY Cloudflare call of a run a timeout signal (custom, managed and rate-limit phases)", async () => {
    const fake = new FakeCloudflare(agencyRulesOnly());
    fake.rateLimitRules = [];
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ block: bans(2), baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(fake.requests.some((request) => request.includes("http_request_firewall_managed"))).toBe(true);
    expect(fake.requests.some((request) => request.includes("rs-ratelimit"))).toBe(true);
    expect(fake.signals.length).toBe(fake.requests.length);
    expect(fake.signals.every((carried) => carried)).toBe(true);
  });

  it("measures the subrequests of typical runs (all within the budget in ONE invocation)", async () => {
    const measured: Record<string, number> = {};
    const scenarios: Array<{ name: string; rules: FakeRule[] | null; rateLimitRules: FakeRule[] | null; params: WafEdgeSyncParams }> = [
      {
        name: "fresh zone: 6 baseline + 2 chunks + Managed Ruleset + rate limit",
        rules: null,
        rateLimitRules: null,
        params: validParams({ block: bans(2), challenge: [{ key: "ua1", hosts: ["shop.example.org"], ips: [], uas: [], all: true }], baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON }),
      },
      {
        name: "agency rules only: 6 baseline + 2 chunks created one by one + Managed Ruleset + rate limit",
        rules: agencyRulesOnly(),
        rateLimitRules: [],
        params: validParams({ block: bans(2), challenge: [{ key: "ua1", hosts: ["shop.example.org"], ips: [], uas: [], all: true }], baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON }),
      },
      {
        name: "steady state (nothing to write), Managed Ruleset + rate limit",
        rules: null,
        rateLimitRules: null,
        params: validParams({ block: bans(2), baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON }),
      },
    ];
    for (const scenario of scenarios) {
      const fake = new FakeCloudflare(scenario.rules);
      fake.rateLimitRules = scenario.rateLimitRules;
      fake.install();
      if (scenario.name.startsWith("steady")) {
        // Bring the zone to the state first, then measure the run that finds nothing to do.
        await actuateWafEdgeSync(scenario.params, envWithToken());
        fake.requests = [];
      }
      const leases = new FakeLeaseNamespace();
      const result = await actuateWafEdgeSync(scenario.params, envWithToken(leases));
      if (!result.ok) throw new Error(`${scenario.name}: ${result.code}: ${result.detail}`);
      expect(result.rateLimit.ok, scenario.name).toBe(true);
      measured[scenario.name] = subrequestsOf(fake, leases);
      vi.restoreAllMocks();
    }
    expect(measured).toEqual({
      // Each includes the one read of the account's IP lists (agency-orchestrator#176).
      "fresh zone: 6 baseline + 2 chunks + Managed Ruleset + rate limit": 11,
      "agency rules only: 6 baseline + 2 chunks created one by one + Managed Ruleset + rate limit": 19,
      "steady state (nothing to write), Managed Ruleset + rate limit": 8,
    });
  });

  it("measures Pro zones at their cap with every kind of write: what one run would need, and the runs it takes at 45", async () => {
    // Clauses sized so each chunk has room for exactly one newcomer: every chunk gains one ban and
    // loses one (two writes), then moves (a third).
    const keptHosts = (number: number) => longHosts(`k${number}`, 4);
    const lostHosts = (number: number) => longHosts(`l${number}`, 4);
    const newHosts = (number: number) => longHosts(`n${number}`, 9);
    function reversedChunks(count: number): FakeRule[] {
      const chunks: FakeRule[] = [];
      for (let number = count; number >= 1; number -= 1) {
        const clauses = [siteIpClause(`192.0.2.${number}`, keptHosts(number)), siteIpClause(`192.0.2.${number + 100}`, lostHosts(number))];
        chunks.push({ id: `c${number}`, ...buildEdgeChunkRule("block", number, clauses) } as FakeRule);
      }
      return chunks;
    }
    function churnParams(count: number): WafEdgeSyncParams {
      const kept = Array.from({ length: count }, (_, index) => ({ key: `kept${index}`, hosts: keptHosts(index + 1), ips: [`192.0.2.${index + 1}`], uas: [] }));
      const arriving = Array.from({ length: count }, (_, index) => ({ key: `new${index}`, hosts: newHosts(index + 1), ips: [`192.0.2.${index + 201}`], uas: [] }));
      return validParams({ block: [...kept, ...arriving], baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON, retireLegacy: true });
    }
    const reversedOffBaseline = () => baselineRulesInOrder().map((rule) => ({ ...rule, enabled: false })).reverse();
    const legacy: FakeRule[] = Array.from({ length: 4 }, (_, index) => ({
      id: `l-${index}`,
      description: `doubleyoup-ban:old${index}`,
      expression: `ip.src in {198.51.100.${index}}`,
      action: "block",
      enabled: true,
    }));
    const scenarios: Array<{ name: string; zone: () => FakeRule[]; chunkCount: number }> = [
      {
        // The baseline off and reversed, 6 reversed chunks, 2 duplicate chunks, 4 legacy, 2 agency rules.
        name: "mixed",
        chunkCount: 6,
        zone: () => {
          const chunks = reversedChunks(6);
          const copies = [chunks[0], chunks[1]].map((chunk) => ({ ...(chunk as FakeRule), id: `${(chunk as FakeRule).id}-copy` }));
          const agency = [...agencyRulesOnly(), { ...(agencyRulesOnly()[0] as FakeRule), id: "f-two", description: "agency-two" }];
          return [...chunks, ...reversedOffBaseline(), ...copies, ...legacy, ...agency];
        },
      },
      // The most writes 20 rules can need: every slot but the baseline is a chunk that gains, loses and moves.
      { name: "all chunks", chunkCount: 14, zone: () => [...reversedChunks(14), ...reversedOffBaseline()] },
    ];
    const measured: Record<string, { needed: number; runs: number }> = {};
    for (const scenario of scenarios) {
      expect(scenario.zone(), scenario.name).toHaveLength(20);
      const params = churnParams(scenario.chunkCount);

      // With no budget to speak of: everything in one run.
      const unlimited = new FakeCloudflare(scenario.zone());
      unlimited.rateLimitRules = [];
      unlimited.install();
      const leases = new FakeLeaseNamespace();
      const oneRun = await actuateWafEdgeSync(params, envWithToken(leases), testLimits(unlimited, { subrequestBudget: 1000 }));
      if (!oneRun.ok) throw new Error(`${scenario.name}: ${oneRun.code}: ${oneRun.detail}`);
      const chunkContentPatches = unlimited.writes.filter(
        (write) => write.method === "PATCH" && write.description.startsWith("doubleyoup-edge-block:") && write.body?.position === undefined,
      );
      expect(chunkContentPatches, scenario.name).toHaveLength(2 * scenario.chunkCount);
      const needed = subrequestsOf(unlimited, leases);
      vi.restoreAllMocks();

      // At the default budget: as many runs as it takes, nothing lost on the way.
      const limited = new FakeCloudflare(scenario.zone());
      limited.rateLimitRules = [];
      limited.install();
      const wanted = new Set(params.block.map((entry) => siteIpClause(entry.ips[0] as string, entry.hosts)));
      const outcomes = await convergeWithInvariants(limited, params, wanted, EDGE_SYNC_SUBREQUEST_BUDGET);
      measured[scenario.name] = { needed, runs: outcomes.length };
      vi.restoreAllMocks();
    }
    expect(measured).toEqual(MEASURED_PRO_WORST);
  });

  it("stops before the next write when the subrequest budget is reached; landed is exact and the next run continues", async () => {
    const fake = new FakeCloudflare(agencyRulesOnly()).install();
    const params = validParams({ block: bans(2) });
    // 3 (nonce + lease) + zone + IP-lists read + read = 6; 3 held for the rate-limit part: 4 creates fit in 13.
    const leases = new FakeLeaseNamespace();
    const first = await actuateWafEdgeSync(params, envWithToken(leases), testLimits(fake, { subrequestBudget: 13 }));
    expect(first).toMatchObject({ ok: false, code: "writeFailed" });
    if (first.ok || first.code !== "writeFailed") throw new Error("expected writeFailed");
    expect(first.detail.startsWith(`${EDGE_SYNC_BUDGET_REACHED}. Stopped before: create rule`)).toBe(true);
    const createsThatLanded = fake.writes.filter((write) => write.method === "POST").map((write) => write.description);
    expect(createsThatLanded).toHaveLength(4);
    expect(first.landed).toEqual({ created: createsThatLanded, patched: [], deleted: [] });
    // The rate-limit part still ran on its reserve (one read: the job leaves rate limiting off).
    expect(first.rateLimit).toMatchObject({ ok: true });
    expect(subrequestsOf(fake, leases)).toBeLessThanOrEqual(13);

    // The next run continues from the zone's real state and finishes.
    const second = await actuateWafEdgeSync(params, envWithToken(), testLimits(fake, { subrequestBudget: 13 }));
    if (!second.ok) throw new Error(`${second.code}: ${second.detail}`);
    expect(fake.customDescriptions().filter((description) => description.startsWith("doubleyoup-"))).toEqual([
      "doubleyoup-edge-block:1",
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
    ]);
  });

  it("stops the custom part's calls by 50 s, with what landed; the rate-limit part still runs; the next run continues", async () => {
    const fake = new FakeCloudflare(agencyRulesOnly());
    fake.msPerRequest = 10_000;
    fake.install();
    const params = validParams({ block: bans(2) });
    // Custom calls start at 0 s (zone), 10 s (IP lists), 20 s (read) and 30 s (a create, ending by
    // 45 s). A create at 40 s could end at 55 s, inside the 50 s held for the rate-limit part: refused.
    const first = await actuateWafEdgeSync(params, envWithToken(), testLimits(fake));
    expect(first).toMatchObject({ ok: false, code: "writeFailed" });
    if (first.ok || first.code !== "writeFailed") throw new Error("expected writeFailed");
    expect(first.detail.startsWith(`${EDGE_SYNC_DEADLINE_REACHED}. Stopped before: create rule`)).toBe(true);
    const createsThatLanded = fake.writes.map((write) => write.description);
    expect(createsThatLanded).toHaveLength(1);
    expect(first.landed).toEqual({ created: createsThatLanded, patched: [], deleted: [] });
    // The rate-limit part runs on its own time, at 40 s: its read, and nothing to write.
    expect(first.rateLimit).toMatchObject({ ok: true });
    expect(fake.requests).toHaveLength(5);
    expect(fake.requests.at(-1)).toContain("http_ratelimit");

    fake.msPerRequest = 0;
    const second = await actuateWafEdgeSync(params, envWithToken(), testLimits(fake));
    expect(second.ok).toBe(true);
  });

  it("every call at its full 15 s timeout: the rate-limit switch-off still lands, and the 100 s deadline stops only the extra work", async () => {
    // Rate limiting on, with a later copy of our origin rule (left by overlapping runs).
    const fake = new FakeCloudflare(agencyRulesOnly());
    fake.rateLimitRules = [];
    fake.install();
    const enabled = await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!enabled.ok) throw new Error(`${enabled.code}: ${enabled.detail}`);
    const origin = fake.rateLimitRules.find((rule) => rule.description === RATE_LIMIT_ORIGIN_DESCRIPTION) as FakeRule;
    fake.rateLimitRules.push({ ...origin, id: "rl-later-copy" });
    fake.customRules = agencyRulesOnly();
    fake.writes = [];
    fake.requests = [];
    fake.msPerRequest = EDGE_SYNC_REQUEST_TIMEOUT_MS;

    // Rate limiting off, and a custom part with more work than its 55 s allow.
    const result = await actuateWafEdgeSync(validParams({ block: bans(2) }), envWithToken(), testLimits(fake));
    expect(result).toMatchObject({ ok: false, code: "writeFailed" });
    if (result.ok || result.code !== "writeFailed") throw new Error("expected writeFailed");
    // Custom: zone (0 s), IP lists (15 s), read (30 s); a create at 45 s could end at 60 s, after 50 s.
    expect(result.detail.startsWith(`${EDGE_SYNC_DEADLINE_REACHED}. Stopped before: create rule`)).toBe(true);
    expect(result.landed.created).toHaveLength(0);
    // Rate limit: read (45 s), both rules switched off (60 s, 75 s). The later copy's delete would
    // start at 90 s and could end after 100 s: stopped, for the next run.
    expect(fake.rateLimitRules.filter((rule) => rule.id !== "rl-later-copy").every((rule) => rule.enabled === false)).toBe(true);
    expect(result.rateLimit).toMatchObject({
      ok: false,
      code: "writeFailed",
      patched: [RATE_LIMIT_ORIGIN_DESCRIPTION, RATE_LIMIT_EXPENSIVE_DESCRIPTION],
      deleted: [],
    });
    expect(result.rateLimit?.detail).toBe(
      `${EDGE_SYNC_DEADLINE_REACHED}. Stopped before: delete a duplicate of rate-limit rule "${RATE_LIMIT_ORIGIN_DESCRIPTION}".`,
    );
    expect(fake.clockMs).toBe(6 * EDGE_SYNC_REQUEST_TIMEOUT_MS);

    fake.msPerRequest = 0;
    const second = await actuateWafEdgeSync(validParams({ block: bans(2) }), envWithToken(), testLimits(fake));
    expect(second.ok).toBe(true);
    expect(fake.rateLimitRules.map((rule) => rule.id)).not.toContain("rl-later-copy");
  });

  it("a write that hangs is cut by its timeout and reported UNKNOWN, kept out of landed; the lease is kept; then the next run continues", async () => {
    const UNKNOWN_TEXT =
      "UNKNOWN: Cloudflare did not answer in time; the write may or may not have landed. The zone's lease is kept until " +
      "it expires (5 minutes after the run began), so a late landing cannot undo a newer run; the next run then re-reads the zone.";
    expect(EDGE_SYNC_WRITE_UNKNOWN).toBe(UNKNOWN_TEXT);
    expect(EDGE_SYNC_LEASE_TTL_MS).toBe(5 * 60 * 1000);
    const params = validParams({ block: bans(2), baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON });
    const scenarios: Array<{ name: string; hangs: (method: string, path: string) => boolean }> = [
      { name: "custom create", hangs: (method, path) => method === "POST" && path.endsWith("/rs-custom/rules") },
      { name: "Managed Ruleset create", hangs: (method, path) => method === "POST" && path.endsWith("/rs-managed/rules") },
      { name: "rate-limit create", hangs: (method, path) => method === "POST" && path.endsWith("/rs-ratelimit/rules") },
    ];
    for (const scenario of scenarios) {
      const fake = new FakeCloudflare(agencyRulesOnly());
      fake.managedRules = [];
      fake.rateLimitRules = [];
      let hungAlready = false;
      fake.hang = (method, path) => {
        if (hungAlready || !scenario.hangs(method, path)) return false;
        hungAlready = true;
        return true;
      };
      fake.install();
      const leases = new FakeLeaseNamespace();
      const result = await actuateWafEdgeSync(params, envWithToken(leases), testLimits(fake, { requestTimeoutMs: 20 }));
      expect(hungAlready, scenario.name).toBe(true);
      // The lease is NOT released: a run right after is refused until it expires.
      expect(leases.releases, scenario.name).toBe(0);
      const tooSoon = await actuateWafEdgeSync(params, envWithToken(leases), testLimits(fake, { requestTimeoutMs: 20 }));
      expect(tooSoon, scenario.name).toMatchObject({ ok: false, code: "busy" });
      const answeredWrites = fake.writes.filter((write) => write.phase !== "ratelimit").map((write) => write.description);
      if (scenario.name === "rate-limit create") {
        // The custom part finished; the rate-limit part reports the UNKNOWN write and lists none.
        if (!result.ok) throw new Error(`${scenario.name}: ${result.code}: ${result.detail}`);
        expect(result.rateLimit).toMatchObject({ ok: false, code: "writeFailed", created: [] });
        expect(result.rateLimit?.detail, scenario.name).toContain(UNKNOWN_TEXT);
      } else {
        expect(result, scenario.name).toMatchObject({ ok: false, code: "writeFailed" });
        if (result.ok || result.code !== "writeFailed") throw new Error("expected writeFailed");
        expect(result.detail, scenario.name).toContain(UNKNOWN_TEXT);
        // landed lists exactly the writes Cloudflare answered: the hung one is not among them.
        expect([...result.landed.created, ...result.landed.patched], scenario.name).toEqual(answeredWrites);
        expect(result.landed.created, scenario.name).not.toContain(MANAGED_RULESET_RULE_DESCRIPTION);
      }

      fake.hang = null;
      expireEveryLease(leases);
      const second = await actuateWafEdgeSync(params, envWithToken(leases), testLimits(fake, { requestTimeoutMs: 20 }));
      if (!second.ok) throw new Error(`${scenario.name}, next run: ${second.code}: ${second.detail}`);
      expect(second.rateLimit.ok, scenario.name).toBe(true);
      expect(leases.releases, scenario.name).toBe(1);
      vi.restoreAllMocks();
    }
  });

  it("F1 (review round 3): an UNKNOWN lose patch keeps the lease, so its late landing cannot undo a newer run's gain", async () => {
    const hosts = ["shop.example.org"];
    const kept = siteIpClause("192.0.2.1", hosts);
    const expiring = siteIpClause("192.0.2.9", hosts);
    const arriving = siteIpClause("192.0.2.3", hosts);
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [kept, expiring]) } as FakeRule;
    const fake = new FakeCloudflare([chunk, ...baselineRulesInOrder()]);
    let hungAlready = false;
    fake.hang = (method, path) => {
      if (hungAlready || method !== "PATCH" || !path.endsWith("/rules/c1")) return false;
      hungAlready = true;
      return true;
    };
    fake.install();
    const leases = new FakeLeaseNamespace();
    const limits = testLimits(fake, { requestTimeoutMs: 20 });
    const keptBan = { key: "kept", hosts, ips: ["192.0.2.1"], uas: [] };
    const arrivingBan = { key: "arriving", hosts, ips: ["192.0.2.3"], uas: [] };

    // Run 1: the expiring ban leaves chunk 1 (a lose patch to {kept}); Cloudflare does not answer.
    const run1 = await actuateWafEdgeSync(validParams({ block: [keptBan] }), envWithToken(leases), limits);
    expect(run1).toMatchObject({ ok: false, code: "writeFailed", landed: { created: [], patched: [], deleted: [] } });
    if (run1.ok) throw new Error("expected writeFailed");
    expect(run1.detail).toContain(EDGE_SYNC_WRITE_UNKNOWN);
    expect(leases.releases).toBe(0);

    // Run 2 right after, with a new ban: refused while run 1's write may still land. Nothing written.
    fake.hang = null;
    const writesBefore = fake.writes.length;
    const run2 = await actuateWafEdgeSync(validParams({ block: [keptBan, arrivingBan] }), envWithToken(leases), limits);
    expect(run2).toMatchObject({ ok: false, code: "busy" });
    expect(fake.writes).toHaveLength(writesBefore);

    // Cloudflare now applies run 1's abandoned PATCH (chunk 1 with {kept}).
    const late = buildEdgeChunkRule("block", 1, [kept]);
    fake.customRules = (fake.customRules ?? []).map((rule) => (rule.id === "c1" ? ({ ...rule, ...late } as FakeRule) : rule));

    // After the lease expires, the next run reads the real state and gains the new ban for good.
    expireEveryLease(leases);
    const run3 = await actuateWafEdgeSync(validParams({ block: [keptBan, arrivingBan] }), envWithToken(leases), limits);
    if (!run3.ok) throw new Error(`${run3.code}: ${run3.detail}`);
    const inForce = clausesInForce(fake.customRules ?? []);
    expect(inForce.has(kept)).toBe(true);
    expect(inForce.has(arriving)).toBe(true);
    expect(inForce.has(expiring)).toBe(false);
    expect(leases.releases).toBe(1);

    // A write that FAILED with an answer is not UNKNOWN: the lease is released as usual.
    fake.failWrite = (write) => write.method === "PATCH";
    const failed = await actuateWafEdgeSync(validParams({ block: [keptBan] }), envWithToken(leases), limits);
    expect(failed).toMatchObject({ ok: false, code: "writeFailed" });
    if (failed.ok) throw new Error("expected writeFailed");
    expect(failed.detail).not.toContain("UNKNOWN");
    expect(leases.releases).toBe(2);
  });

  it("a delete that finds its rule already gone (404) is done: not landed, no writeFailed (legacy, duplicate, rate-limit copy)", async () => {
    // Rate limiting on first, then a later copy of our origin rule.
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.rateLimitRules = [];
    fake.install();
    const params = validParams({ block: bans(3), rateLimit: RATE_LIMIT_ON, retireLegacy: true });
    const setUp = await actuateWafEdgeSync(params, envWithToken());
    if (!setUp.ok) throw new Error(`${setUp.code}: ${setUp.detail}`);
    const origin = fake.rateLimitRules.find((rule) => rule.description === RATE_LIMIT_ORIGIN_DESCRIPTION) as FakeRule;
    fake.rateLimitRules.push({ ...origin, id: "rl-later-copy" });
    // A duplicate of chunk 1, and three legacy rules for bans the chunk already carries.
    const chunkOne = (fake.customRules ?? []).find((rule) => rule.description === "doubleyoup-edge-block:1") as FakeRule;
    const legacy: FakeRule[] = [0, 1, 2].map((index) => ({
      id: `l-${index}`,
      description: `doubleyoup-ban:old${index}`,
      expression: `ip.src in {198.51.100.${index}}`,
      action: "block",
      enabled: true,
    }));
    fake.customRules = [...(fake.customRules ?? []), { ...chunkOne, id: "c1-later-copy" }, ...legacy];
    // Another writer (the orchestrator's legacy remover, a hand edit) deletes these just before we do.
    const deletedByAnother = new Set(["l-1", "c1-later-copy", "rl-later-copy"]);
    fake.beforeEachRequest = (method, path) => {
      const ruleId = path.split("/").pop() as string;
      if (method !== "DELETE" || !deletedByAnother.has(ruleId)) return;
      fake.customRules = (fake.customRules ?? []).filter((rule) => rule.id !== ruleId);
      fake.rateLimitRules = (fake.rateLimitRules ?? []).filter((rule) => rule.id !== ruleId);
    };
    fake.writes = [];
    fake.requests = [];

    const result = await actuateWafEdgeSync(params, envWithToken());
    if (!result.ok) throw new Error(`${result.code}: ${result.detail}`);
    expect(result.legacyDeleted).toEqual(["doubleyoup-ban:old0", "doubleyoup-ban:old2"]);
    expect(result.deleted).toEqual([]);
    expect(result.rateLimit).toMatchObject({ ok: true, deleted: [] });
    // Our three deletes of the vanished rules reached Cloudflare and found nothing.
    expect(fake.requests.filter((request) => /DELETE .*\/(l-1|c1-later-copy|rl-later-copy)$/.test(request))).toHaveLength(3);
    expect(fake.customDescriptions().filter((description) => description.startsWith("doubleyoup-ban:"))).toEqual([]);

    fake.beforeEachRequest = null;
    fake.writes = [];
    const again = await actuateWafEdgeSync(params, envWithToken());
    expect(again.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("a move whose rule or anchor vanished re-reads and defers to the next run; a move that just fails still fails", async () => {
    const scenarios = ["anchor deleted", "moving rule deleted", "real failure"] as const;
    for (const scenario of scenarios) {
      // The login gate sits on top: it must move after the xmlrpc rule.
      const baseline = baselineRulesInOrder();
      const fake = new FakeCloudflare([baseline[3], baseline[0], baseline[1], baseline[2], baseline[4], baseline[5]] as FakeRule[]);
      let actedAlready = false;
      fake.beforeEachRequest = (method, path, body) => {
        const position = body?.position as { after?: string } | undefined;
        if (actedAlready || method !== "PATCH" || position?.after === undefined) return;
        actedAlready = true;
        let vanishing: string | null = null;
        if (scenario === "anchor deleted") vanishing = position.after;
        if (scenario === "moving rule deleted") vanishing = path.split("/").pop() as string;
        if (vanishing === null) return;
        fake.customRules = (fake.customRules ?? []).filter((rule) => rule.id !== vanishing);
      };
      if (scenario === "real failure") fake.failWrite = (write) => write.method === "PATCH" && write.body?.position !== undefined;
      fake.install();
      const leases = new FakeLeaseNamespace();
      const result = await actuateWafEdgeSync(validParams(), envWithToken(leases));
      expect(result, scenario).toMatchObject({ ok: false, code: "writeFailed", landed: { created: [], patched: [], deleted: [] } });
      if (result.ok) throw new Error("expected writeFailed");
      const moving = (baseline[3] as FakeRule).description;
      const anchor = (baseline[2] as FakeRule).description;
      // The failed move is followed by a re-read of the custom rules, then the rate-limit part's read.
      expect(fake.requests.at(-3), scenario).toMatch(/^PATCH /);
      expect(fake.requests.at(-2), scenario).toMatch(/^GET .*http_request_firewall_custom/);
      expect(fake.requests.at(-1), scenario).toMatch(/^GET .*http_ratelimit/);
      if (scenario === "real failure") {
        expect(result.detail).toContain(`could not move rule "${moving}" into place`);
        continue;
      }
      const vanished = scenario === "anchor deleted" ? anchor : moving;
      expect(result.detail).toBe(
        `rule "${vanished}" vanished during the run (another writer deleted it); the next run restores it and continues. ` +
          `Stopped before: move rule "${moving}" into place.`,
      );
      expect(leases.releases, scenario).toBe(1);

      // The next run restores the vanished rule and puts everything in order.
      fake.beforeEachRequest = null;
      const next = await actuateWafEdgeSync(validParams(), envWithToken(leases));
      if (!next.ok) throw new Error(`${scenario}: ${next.code}: ${next.detail}`);
      expect(fake.customDescriptions(), scenario).toEqual(baselineRulesInOrder().map((rule) => rule.description));
      vi.restoreAllMocks();
    }
  });

  it("wanted-ban gains and removals land before cosmetic moves: a tight budget defers only the moves", async () => {
    // Our rules out of order (login gate on top), one ban leaving chunk 1, one ban arriving.
    const leaving = siteIpClause("192.0.2.1", ["shop.example.org"]);
    const staying = siteIpClause("192.0.2.2", ["shop.example.org"]);
    const baseline = baselineRulesInOrder();
    const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [leaving, staying]) } as FakeRule;
    const startRules = [baseline[3], baseline[0], baseline[1], baseline[2], chunk, baseline[4], baseline[5]] as FakeRule[];
    const fake = new FakeCloudflare(startRules).install();
    const params = validParams({
      block: [
        { key: "staying", hosts: ["shop.example.org"], ips: ["192.0.2.2"], uas: [] },
        { key: "arriving", hosts: ["shop.example.org"], ips: ["192.0.2.3"], uas: [] },
      ],
    });
    // 6 (nonce, lease, zone, IP lists, read) + gain + lose = 8; 3 held for the rate-limit part => budget 11.
    const first = await actuateWafEdgeSync(params, envWithToken(), testLimits(fake, { subrequestBudget: 11 }));
    expect(first).toMatchObject({ ok: false, code: "writeFailed" });
    if (first.ok || first.code !== "writeFailed") throw new Error("expected writeFailed");
    expect(first.detail).toContain("Stopped before: move rule");
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-edge-block:1", "PATCH doubleyoup-edge-block:1"]);
    expect(fake.customRules?.find((rule) => rule.id === "c1")?.expression).toBe(
      withBotGuard(joinChunkClauses([staying, siteIpClause("192.0.2.3", ["shop.example.org"])])),
    );

    fake.writes = [];
    const second = await actuateWafEdgeSync(params, envWithToken(), testLimits(fake));
    expect(second.ok).toBe(true);
    expect(fake.writes.every((write) => write.method === "PATCH" && write.body?.position !== undefined)).toBe(true);
    expect(fake.customDescriptions()[0]).toBe("doubleyoup-edge-block:1");
  });

  it("a full zone converges over several runs at the DEFAULT budget, never losing a wanted clause", async () => {
    // Business zone migrating from legacy: 30 legacy ban rules to retire, 30 bans to carry in chunks,
    // the baseline, the Managed Ruleset and rate limiting — more than one invocation can write.
    const legacy: FakeRule[] = Array.from({ length: 30 }, (_, index) => ({
      id: `l-${index}`,
      description: `doubleyoup-ban:old${index}`,
      expression: `ip.src in {198.51.100.${index}}`,
      action: "block",
      enabled: true,
    }));
    const fake = new FakeCloudflare([...legacy, ...agencyRulesOnly()]);
    fake.plan = "business";
    fake.rateLimitRules = [];
    fake.install();
    const params = validParams({ block: bans(30), baseline: MANAGED_ON, rateLimit: RATE_LIMIT_ON, retireLegacy: true });
    const wanted = new Set(params.block.map((entry) => siteIpClause(entry.ips[0] as string, entry.hosts)));
    const outcomes = await convergeWithInvariants(fake, params, wanted, EDGE_SYNC_SUBREQUEST_BUDGET);
    expect(outcomes.length).toBeGreaterThan(1);
    expect(fake.customDescriptions().filter((description) => description.startsWith("doubleyoup-ban:"))).toEqual([]);
    expect(fake.rateLimitRules?.map((rule) => rule.description)).toEqual([RATE_LIMIT_ORIGIN_DESCRIPTION, RATE_LIMIT_EXPENSIVE_DESCRIPTION]);
    expect(fake.managedRules?.[0]?.description).toBe(MANAGED_RULESET_RULE_DESCRIPTION);
  });

  it("churn converges at small budgets too: gains, removals, duplicates and moves, never losing a wanted clause", async () => {
    for (const budget of [10, 11, 13, 17]) {
      const baseline = baselineRulesInOrder();
      const old = [siteIpClause("192.0.2.1", ["shop.example.org"]), siteIpClause("192.0.2.2", ["shop.example.org"])];
      const chunkOne = { id: "c1", ...buildEdgeChunkRule("block", 1, old) } as FakeRule;
      const chunkOneCopy = { id: "c1-copy", ...buildEdgeChunkRule("block", 1, old) } as FakeRule;
      const startRules = [baseline[5], chunkOne, baseline[0], baseline[1], chunkOneCopy, baseline[2], baseline[3], baseline[4]] as FakeRule[];
      const fake = new FakeCloudflare(startRules).install();
      const params = validParams({
        block: [{ key: "kept", hosts: ["shop.example.org"], ips: ["192.0.2.2"], uas: [] }, ...bans(6, "203.0.113")],
        challenge: [{ key: "ua1", hosts: ["shop.example.org"], ips: [], uas: [], all: true }],
      });
      const underAttack = buildEdgeClauses([{ hosts: ["shop.example.org"], ips: [], uas: [], all: true }], EXCLUDED_HOSTS);
      if (!underAttack.ok) throw new Error(underAttack.reason);
      const wanted = new Set([...params.block.map((entry) => siteIpClause(entry.ips[0] as string, entry.hosts)), ...underAttack.clauses]);
      const outcomes = await convergeWithInvariants(fake, params, wanted, budget);
      if (budget === 10) expect(outcomes.length).toBeGreaterThan(2);
      vi.restoreAllMocks();
    }
  });

  /**
   * Re-run until the run succeeds (at most 20 runs). Checks, across every write of every run: a wanted
   * clause once in force is never absent again; within a run no content write follows a move; every
   * invocation stays within `budget` subrequests; a stopped run says so and lands something. Ends
   * with a run that writes nothing. Returns each run's outcome code.
   */
  async function convergeWithInvariants(fake: FakeCloudflare, params: WafEdgeSyncParams, wanted: Set<string>, budget: number): Promise<string[]> {
    const outcomes: string[] = [];
    const seenInForce = new Set<string>();
    for (const clause of clausesInForce(fake.customRules ?? [])) if (wanted.has(clause)) seenInForce.add(clause);
    for (let run = 0; run < 20; run += 1) {
      const leases = new FakeLeaseNamespace();
      fake.writes = [];
      fake.snapshots = [];
      fake.requests = [];
      const result = await actuateWafEdgeSync(params, envWithToken(leases), testLimits(fake, { subrequestBudget: budget }));
      outcomes.push(result.ok ? "ok" : result.code);
      expect(subrequestsOf(fake, leases), `run ${run}`).toBeLessThanOrEqual(budget);
      for (const state of fake.snapshots) {
        const inForce = clausesInForce(state);
        for (const clause of seenInForce) expect(inForce.has(clause), `run ${run}: ${clause}`).toBe(true);
        for (const clause of inForce) if (wanted.has(clause)) seenInForce.add(clause);
      }
      const firstMove = fake.writes.findIndex((write) => write.method === "PATCH" && write.body?.position !== undefined);
      if (firstMove !== -1) {
        for (const write of fake.writes.slice(firstMove)) {
          if (write.phase === "custom") expect(write, `run ${run}: a content write after a move`).toMatchObject({ method: "PATCH", body: { position: {} } });
        }
      }
      if (result.ok) {
        expect([...wanted].every((clause) => clausesInForce(fake.customRules ?? []).has(clause))).toBe(true);
        fake.writes = [];
        const again = await actuateWafEdgeSync(params, envWithToken(), testLimits(fake, { subrequestBudget: budget }));
        expect(again.ok).toBe(true);
        expect(fake.writes).toEqual([]);
        return outcomes;
      }
      if (result.code !== "writeFailed") throw new Error(`run ${run}: ${result.code}: ${result.detail}`);
      expect(result.detail.startsWith(EDGE_SYNC_BUDGET_REACHED), `run ${run}: ${result.detail}`).toBe(true);
      expect(fake.writes.length, `run ${run} made no progress`).toBeGreaterThan(0);
    }
    throw new Error(`did not converge in 20 runs: ${outcomes.join(", ")}`);
  }
});

// ── a seeded random walk over the sticky invariants ───────────────────────────────────

/** mulberry32: a tiny deterministic PRNG, so a failure always reproduces. */
function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

describe("waf-edge-sync: every write kind, every answer that is not definite (review round 4)", () => {
  const THRESHOLDS = { requests: 600, periodSeconds: 60, mitigationSeconds: 600 };
  const OTHER_THRESHOLDS = { requests: 900, periodSeconds: 60, mitigationSeconds: 600 };
  const RATE_LIMIT_ON = { enabled: true, origin: THRESHOLDS, expensive: THRESHOLDS };
  const RATE_LIMIT_CHANGED = { enabled: true, origin: OTHER_THRESHOLDS, expensive: OTHER_THRESHOLDS };
  const RATE_LIMIT_OFF = { enabled: false };
  const MANAGED_ON = { ...(rawParams().baseline as object), includeManagedRuleset: true };
  const MANAGED_OFF = { ...(rawParams().baseline as object), includeManagedRuleset: true, enabled: false };
  const hosts = ["shop.example.org"];
  const ban = (ip: string) => ({ key: `b${ip.replace(/[^0-9]/g, "")}`, hosts, ips: [ip], uas: [] });
  const kept = siteIpClause("192.0.2.1", hosts);
  const other = siteIpClause("192.0.2.9", hosts);
  const limitsFor = (fake: FakeCloudflare) => ({ ...EDGE_SYNC_RUN_LIMITS, requestTimeoutMs: 20, now: () => fake.clockMs });
  const converge = async (fake: FakeCloudflare, params: WafEdgeSyncParams) => {
    const result = await actuateWafEdgeSync(params, envWithToken());
    if (!result.ok || !result.rateLimit.ok) throw new Error(`set-up did not converge: ${JSON.stringify(result).slice(0, 300)}`);
  };
  const legacyRule = { id: "l-0", description: "doubleyoup-ban:old0", expression: "ip.src in {192.0.2.1}", action: "block", enabled: true } as FakeRule;

  /** One write of each kind the op makes: its set-up, its job, and how to recognise the write. */
  interface WriteKind {
    name: string;
    setUp: (fake: FakeCloudflare) => Promise<void> | void;
    params: WafEdgeSyncParams;
    isTheWrite: (method: string, path: string) => boolean;
  }
  const writeKinds: WriteKind[] = [
    { name: "custom entrypoint create", setUp: (fake) => { fake.customRules = null; }, params: validParams({ block: [ban("192.0.2.1")] }), isTheWrite: (method, path) => method === "POST" && path.endsWith(`/${FAKE_ZONE_ID}/rulesets`) },
    { name: "custom rule create", setUp: (fake) => { fake.customRules = agencyRulesOnly(); }, params: validParams({ block: [ban("192.0.2.1")] }), isTheWrite: (method, path) => method === "POST" && path.endsWith("/rs-custom/rules") },
    { name: "custom gain patch", setUp: (fake) => { fake.customRules = [{ id: "c1", ...buildEdgeChunkRule("block", 1, [kept]) } as FakeRule, ...baselineRulesInOrder()]; }, params: validParams({ block: [ban("192.0.2.1"), ban("192.0.2.3")] }), isTheWrite: (method, path) => method === "PATCH" && path.endsWith("/rules/c1") },
    { name: "custom move patch", setUp: (fake) => { const baseline = baselineRulesInOrder(); fake.customRules = [baseline[3], baseline[0], baseline[1], baseline[2], baseline[4], baseline[5]] as FakeRule[]; }, params: validParams(), isTheWrite: (method, path) => method === "PATCH" && path.endsWith("/rules/b-login") },
    { name: "empty chunk delete", setUp: (fake) => { fake.customRules = [{ id: "c1", ...buildEdgeChunkRule("block", 1, [kept]) } as FakeRule, { id: "c2", ...buildEdgeChunkRule("block", 2, [other]) } as FakeRule, ...baselineRulesInOrder()]; }, params: validParams({ block: [ban("192.0.2.1")] }), isTheWrite: (method, path) => method === "DELETE" && path.endsWith("/rules/c2") },
    { name: "duplicate delete", setUp: (fake) => { const chunk = { id: "c1", ...buildEdgeChunkRule("block", 1, [kept]) } as FakeRule; fake.customRules = [chunk, ...baselineRulesInOrder(), { ...chunk, id: "c1-copy" }]; }, params: validParams({ block: [ban("192.0.2.1")] }), isTheWrite: (method, path) => method === "DELETE" && path.endsWith("/rules/c1-copy") },
    { name: "legacy delete", setUp: (fake) => { fake.customRules = [{ id: "c1", ...buildEdgeChunkRule("block", 1, [kept]) } as FakeRule, ...baselineRulesInOrder(), { ...legacyRule }]; }, params: validParams({ block: [ban("192.0.2.1")], retireLegacy: true }), isTheWrite: (method, path) => method === "DELETE" && path.endsWith("/rules/l-0") },
    { name: "Managed Ruleset entrypoint create", setUp: async (fake) => { await converge(fake, validParams({ block: [ban("192.0.2.1")] })); fake.managedRules = null; }, params: validParams({ block: [ban("192.0.2.1")], baseline: MANAGED_ON }), isTheWrite: (method, path) => method === "POST" && path.endsWith(`/${FAKE_ZONE_ID}/rulesets`) },
    { name: "Managed Ruleset rule create", setUp: async (fake) => { await converge(fake, validParams({ block: [ban("192.0.2.1")] })); fake.managedRules = []; }, params: validParams({ block: [ban("192.0.2.1")], baseline: MANAGED_ON }), isTheWrite: (method, path) => method === "POST" && path.endsWith("/rs-managed/rules") },
    { name: "Managed Ruleset rollback patch", setUp: async (fake) => { fake.managedRules = []; await converge(fake, validParams({ block: [ban("192.0.2.1")], baseline: MANAGED_ON })); }, params: validParams({ block: [ban("192.0.2.1")], baseline: MANAGED_OFF }), isTheWrite: (method, path) => method === "PATCH" && path.includes("/rs-managed/rules/") },
    { name: "rate-limit entrypoint create", setUp: async (fake) => { await converge(fake, validParams({ block: [ban("192.0.2.1")] })); fake.rateLimitRules = null; }, params: validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_ON }), isTheWrite: (method, path) => method === "POST" && path.endsWith(`/${FAKE_ZONE_ID}/rulesets`) },
    { name: "rate-limit rule create", setUp: async (fake) => { await converge(fake, validParams({ block: [ban("192.0.2.1")] })); fake.rateLimitRules = []; }, params: validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_ON }), isTheWrite: (method, path) => method === "POST" && path.endsWith("/rs-ratelimit/rules") },
    { name: "rate-limit update patch", setUp: async (fake) => { fake.rateLimitRules = []; await converge(fake, validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_ON })); }, params: validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_CHANGED }), isTheWrite: (method, path) => method === "PATCH" && path.includes("/rs-ratelimit/rules/") },
    { name: "rate-limit switch-off patch", setUp: async (fake) => { fake.rateLimitRules = []; await converge(fake, validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_ON })); }, params: validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_OFF }), isTheWrite: (method, path) => method === "PATCH" && path.includes("/rs-ratelimit/rules/") },
    { name: "rate-limit duplicate delete", setUp: async (fake) => { fake.rateLimitRules = []; await converge(fake, validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_ON })); const origin = (fake.rateLimitRules ?? [])[0] as FakeRule; fake.rateLimitRules = [...(fake.rateLimitRules ?? []), { ...origin, id: "rl-copy" }]; }, params: validParams({ block: [ban("192.0.2.1")], rateLimit: RATE_LIMIT_ON }), isTheWrite: (method, path) => method === "DELETE" && path.endsWith("/rules/rl-copy") },
  ];

  const envelopeAnswer = (status: number) => jsonResponse({ success: false, errors: [{ code: 10000, message: `simulated ${status}` }] }, status);
  const htmlAnswer = (status: number) => new Response(`<html><body>${status}</body></html>`, { status, headers: { "content-type": "text/html" } });

  /** How the write goes wrong: it hangs (its timeout fires), fetch throws, or a given answer comes back. */
  interface Failure {
    name: string;
    apply: (fake: FakeCloudflare, kind: WriteKind) => () => boolean;
  }
  const onceFor = (kind: WriteKind, act: () => Response | null) => {
    let actedAlready = false;
    return {
      matches: (method: string, path: string) => {
        if (actedAlready || !kind.isTheWrite(method, path)) return false;
        actedAlready = true;
        return true;
      },
      acted: () => actedAlready,
      act,
    };
  };
  const answering = (name: string, answer: () => Response): Failure => ({
    name,
    apply: (fake, kind) => {
      const once = onceFor(kind, answer);
      fake.respondInstead = (method, path) => (once.matches(method, path) ? answer() : null);
      return once.acted;
    },
  });
  const unknownFailures: Failure[] = [
    {
      name: "timeout",
      apply: (fake, kind) => {
        const once = onceFor(kind, () => null);
        fake.hang = (method, path) => once.matches(method, path);
        return once.acted;
      },
    },
    {
      name: "connection lost",
      apply: (fake, kind) => {
        const once = onceFor(kind, () => null);
        fake.respondInstead = (method, path) => {
          if (once.matches(method, path)) throw new TypeError("Network connection lost.");
          return null;
        };
        return once.acted;
      },
    },
    ...EDGE_SYNC_AMBIGUOUS_WRITE_STATUSES.map((status) => answering(`HTTP ${status} with an API envelope`, () => envelopeAnswer(status))),
    answering("HTTP 522 as an HTML page", () => htmlAnswer(522)),
  ];
  const definiteFailures: Failure[] = [
    answering("HTTP 500 with an API envelope", () => envelopeAnswer(500)),
    answering("HTTP 400 with an API envelope", () => envelopeAnswer(400)),
    answering("HTTP 409 with an API envelope", () => envelopeAnswer(409)),
  ];

  it("pins the ambiguous statuses", () => {
    expect([...EDGE_SYNC_AMBIGUOUS_WRITE_STATUSES]).toEqual([502, 503, 504, 520, 521, 522, 523, 524]);
  });

  for (const kind of writeKinds) {
    it(`${kind.name}: no definite answer = UNKNOWN, the lease is kept, the next run is refused busy`, async () => {
      for (const failure of unknownFailures) {
        const fake = new FakeCloudflare(baselineRulesInOrder()).install();
        await kind.setUp(fake);
        const acted = failure.apply(fake, kind);
        const leases = new FakeLeaseNamespace();
        const result = await actuateWafEdgeSync(kind.params, envWithToken(leases), limitsFor(fake));
        const label = `${kind.name} / ${failure.name}`;
        expect(acted(), label).toBe(true);
        expect(JSON.stringify(result), label).toContain(EDGE_SYNC_UNKNOWN_MARKER);
        expect(leases.releases, label).toBe(0);
        const next = await actuateWafEdgeSync(kind.params, envWithToken(leases), limitsFor(fake));
        expect(next, label).toMatchObject({ ok: false, code: "busy" });
        vi.restoreAllMocks();
      }
    });

    it(`${kind.name}: a 500 or a 4xx from the API is a definite failure: not UNKNOWN, the lease is released, the next run finishes`, async () => {
      for (const failure of definiteFailures) {
        const fake = new FakeCloudflare(baselineRulesInOrder()).install();
        await kind.setUp(fake);
        const acted = failure.apply(fake, kind);
        const leases = new FakeLeaseNamespace();
        const result = await actuateWafEdgeSync(kind.params, envWithToken(leases), limitsFor(fake));
        const label = `${kind.name} / ${failure.name}`;
        expect(acted(), label).toBe(true);
        expect(JSON.stringify(result), label).not.toContain(EDGE_SYNC_UNKNOWN_MARKER);
        const failedSomewhere = !result.ok || !result.rateLimit.ok;
        expect(failedSomewhere, label).toBe(true);
        expect(leases.releases, label).toBe(1);
        const next = await actuateWafEdgeSync(kind.params, envWithToken(leases), limitsFor(fake));
        if (!next.ok) throw new Error(`${label}, next run: ${next.code}: ${next.detail}`);
        expect(next.rateLimit.ok, label).toBe(true);
        vi.restoreAllMocks();
      }
    });
  }

  it("the UNKNOWN details say why, and all begin with the marker after the step", async () => {
    const kind = writeKinds.find((candidate) => candidate.name === "custom rule create") as WriteKind;
    const expectedReasons: Record<string, string> = {
      timeout: "Cloudflare did not answer in time",
      "connection lost": "the connection failed before Cloudflare answered (could not reach Cloudflare to write the WAF rule: Network connection lost)",
      "HTTP 502 with an API envelope": "Cloudflare answered HTTP 502, which does not say whether the write was applied",
    };
    for (const failure of unknownFailures.filter((candidate) => candidate.name in expectedReasons)) {
      const fake = new FakeCloudflare(baselineRulesInOrder()).install();
      await kind.setUp(fake);
      failure.apply(fake, kind);
      const result = await actuateWafEdgeSync(kind.params, envWithToken(), limitsFor(fake));
      if (result.ok || result.code !== "writeFailed") throw new Error(`${failure.name}: expected writeFailed`);
      expect(result.detail).toContain(`: ${edgeSyncWriteUnknown(expectedReasons[failure.name] as string)}`);
      expect(result.landed.created).toEqual([]);
      vi.restoreAllMocks();
    }
  });

  it("reads keep today's behaviour: a lost connection or a 502 on a read is not UNKNOWN, and the lease is released", async () => {
    for (const failure of ["connection lost", "HTTP 502"] as const) {
      const fake = new FakeCloudflare(baselineRulesInOrder()).install();
      let actedAlready = false;
      fake.respondInstead = (method, path) => {
        if (actedAlready || method !== "GET" || !path.includes("http_request_firewall_custom")) return null;
        actedAlready = true;
        if (failure === "connection lost") throw new TypeError("Network connection lost.");
        return envelopeAnswer(502);
      };
      const leases = new FakeLeaseNamespace();
      const result = await actuateWafEdgeSync(validParams({ block: [ban("192.0.2.1")] }), envWithToken(leases));
      expect(actedAlready, failure).toBe(true);
      expect(result.ok, failure).toBe(false);
      expect(JSON.stringify(result), failure).not.toContain(EDGE_SYNC_UNKNOWN_MARKER);
      expect(leases.releases, failure).toBe(1);
      vi.restoreAllMocks();
    }
  });

  it("L2: only the API's own 404 (a JSON envelope, success: false) means already gone; a bare or HTML 404 stays a failure", async () => {
    const kind = writeKinds.find((candidate) => candidate.name === "legacy delete") as WriteKind;
    const answers: Record<string, () => Response> = {
      "bare 404": () => new Response(null, { status: 404 }),
      "HTML 404": () => htmlAnswer(404),
      "API 404": () => envelopeAnswer(404),
    };
    for (const [name, answer] of Object.entries(answers)) {
      const fake = new FakeCloudflare(baselineRulesInOrder()).install();
      await kind.setUp(fake);
      const acted = answering(name, answer).apply(fake, kind);
      const leases = new FakeLeaseNamespace();
      const result = await actuateWafEdgeSync(kind.params, envWithToken(leases), limitsFor(fake));
      expect(acted(), name).toBe(true);
      expect(leases.releases, name).toBe(1);
      expect(JSON.stringify(result), name).not.toContain(EDGE_SYNC_UNKNOWN_MARKER);
      if (name === "API 404") {
        // Already gone: done, not landed.
        if (!result.ok) throw new Error(`${name}: ${result.code}: ${result.detail}`);
        expect(result.legacyDeleted, name).toEqual([]);
        continue;
      }
      expect(result, name).toMatchObject({ ok: false, code: "writeFailed", landed: { created: [], patched: [], deleted: [] } });
      if (result.ok) throw new Error("expected writeFailed");
      expect(result.detail, name).toContain('could not delete the legacy rule "doubleyoup-ban:old0": WAF rule delete failed with HTTP 404');
      expect(fake.customRules?.some((rule) => rule.id === "l-0"), name).toBe(true);
      vi.restoreAllMocks();
    }
  });
});

describe("waf-edge-sync: random walk under small budgets, failed writes, duplicates and hand moves (review round 3)", () => {
  /** Every clause of an enabled edge chunk, keyed by kind. */
  function clausesInForceByKind(rules: readonly FakeRule[]): Set<string> {
    const inForce = new Set<string>();
    for (const rule of rules) {
      if (rule.enabled === false) continue;
      const description = rule.description ?? "";
      let kind: string | null = null;
      if (description.startsWith("doubleyoup-edge-block:")) kind = "block";
      if (description.startsWith("doubleyoup-edge-challenge:")) kind = "challenge";
      if (kind === null) continue;
      for (const clause of splitChunkExpression(rule.expression ?? "")) inForce.add(`${kind}|${clause}`);
    }
    return inForce;
  }

  for (const seed of [1, 2, 3, 4, 5, 6, 7, 8]) {
    it(`seed ${seed}: every round converges, and no wanted clause once in force is ever absent again`, async () => {
      const random = seededRandom(seed * 7919);
      const pick = <T>(values: readonly T[]): T => values[Math.floor(random() * values.length)] as T;
      const sites: string[][] = [
        ["a.example.com"],
        ["b.example.com", "www.b.example.com"],
        longHosts("c", 6, 150),
        longHosts("d", 12, 180),
        ["shop.example.org", "www.shop.example.org"],
      ];
      const ips = ["192.0.2.1", "192.0.2.2", "198.51.100.0/24", "203.0.113.7", "2001:db8::/32", "10.0.0.0/8"];
      const userAgents = ["ExampleBot/1.0", "ScraperKit/0.9"];
      interface PoolEntry {
        kind: "block" | "challenge";
        key: string;
        siteIndex: number | null;
        ips: string[];
        uas: string[];
        all: boolean;
      }
      const pool: PoolEntry[] = [];
      for (let index = 0; index < 24; index += 1) {
        const kind = random() < 0.55 ? "block" : "challenge";
        const global = random() < 0.15;
        const shape = random();
        let entryIps: string[] = [];
        let entryUas: string[] = [];
        let all = false;
        if (kind === "challenge" && !global && shape < 0.2) all = true;
        else if (shape < 0.6) entryIps = [pick(ips)];
        else entryUas = [pick(userAgents)];
        const siteIndex = global ? null : Math.floor(random() * sites.length);
        pool.push({ kind, key: `k${index}`, siteIndex, ips: entryIps, uas: entryUas, all });
      }
      const fake = new FakeCloudflare(null);
      fake.plan = "business";
      fake.install();
      for (let round = 0; round < 25; round += 1) {
        // The agency's sites change now and then.
        if (random() < 0.3) {
          const siteIndex = Math.floor(random() * sites.length);
          const site = sites[siteIndex] as string[];
          if (random() < 0.5 && site.length > 1) site.pop();
          else site.push(`x${round}.s${siteIndex}.example.net`);
        }
        const chosen = pool.filter(() => random() < 0.45);
        const toEntry = (entry: PoolEntry): Record<string, unknown> => {
          const hosts = entry.siteIndex === null ? [] : [...(sites[entry.siteIndex] as string[])];
          const value: Record<string, unknown> = { key: entry.key, hosts, ips: entry.ips, uas: entry.uas };
          if (entry.all) value.all = true;
          return value;
        };
        const params = validParams({
          block: chosen.filter((entry) => entry.kind === "block").map(toEntry),
          challenge: chosen.filter((entry) => entry.kind === "challenge").map(toEntry),
        });
        const wantedBlock = buildEdgeClauses(params.block.map((entry) => ({ ...entry, all: false })), EXCLUDED_HOSTS);
        const wantedChallenge = buildEdgeClauses(params.challenge.map((entry) => ({ ...entry, all: entry.all === true })), EXCLUDED_HOSTS);
        if (!wantedBlock.ok || !wantedChallenge.ok) throw new Error("the generated entries are invalid");
        const wanted = new Set([...wantedBlock.clauses.map((clause) => `block|${clause}`), ...wantedChallenge.clauses.map((clause) => `challenge|${clause}`)]);

        // Hand edits between rounds: a duplicate of a random chunk, or a shuffle of the zone.
        const rules = fake.customRules ?? [];
        const chunks = rules.filter((rule) => (rule.description ?? "").startsWith("doubleyoup-edge-"));
        if (chunks.length > 0 && random() < 0.3) {
          const copy = { ...pick(chunks), id: `dup-${round}` } as FakeRule;
          const at = Math.floor(random() * (rules.length + 1));
          fake.customRules = [...rules.slice(0, at), copy, ...rules.slice(at)];
        }
        if ((fake.customRules ?? []).length > 2 && random() < 0.3) {
          const shuffled = [...(fake.customRules ?? [])];
          for (let index = shuffled.length - 1; index > 0; index -= 1) {
            const other = Math.floor(random() * (index + 1));
            [shuffled[index], shuffled[other]] = [shuffled[other] as FakeRule, shuffled[index] as FakeRule];
          }
          fake.customRules = shuffled;
        }

        const seen = new Set<string>();
        for (const clause of clausesInForceByKind(fake.customRules ?? [])) if (wanted.has(clause)) seen.add(clause);
        let converged = false;
        for (let run = 0; run < 300 && !converged; run += 1) {
          fake.snapshots = [];
          fake.writes = [];
          let writesUntilFailure = random() < 0.15 ? Math.floor(random() * 6) : -1;
          fake.failWrite = (write) => {
            if (write.phase !== "custom") return false;
            if (writesUntilFailure === 0) {
              writesUntilFailure = -1;
              return true;
            }
            writesUntilFailure -= 1;
            return false;
          };
          const subrequestBudget = 9 + Math.floor(random() * 10);
          const result = await actuateWafEdgeSync(params, envWithToken(), { ...EDGE_SYNC_RUN_LIMITS, subrequestBudget, now: () => fake.clockMs });
          for (const state of fake.snapshots) {
            const inForce = clausesInForceByKind(state);
            for (const clause of seen) expect(inForce.has(clause), `seed ${seed} round ${round} run ${run}: lost ${clause.slice(0, 80)}`).toBe(true);
            for (const clause of inForce) if (wanted.has(clause)) seen.add(clause);
          }
          if (result.ok) {
            converged = true;
            const atEnd = clausesInForceByKind(fake.customRules ?? []);
            for (const clause of wanted) expect(atEnd.has(clause), `seed ${seed} round ${round}: missing at the end`).toBe(true);
            for (const clause of atEnd) expect(wanted.has(clause), `seed ${seed} round ${round}: extra at the end`).toBe(true);
            break;
          }
          if (result.code !== "writeFailed") throw new Error(`seed ${seed} round ${round}: ${result.code}: ${result.detail}`);
        }
        expect(converged, `seed ${seed} round ${round} did not converge`).toBe(true);
      }
      fake.failWrite = null;
    });
  }
});

// This seeded property test runs many sync rounds. It takes about 1.2 s alone, but it passed the 5 s default
// under full `npm test` load on the harness box. The answers do not change; only the time limit is raised.
const PROPERTY_TEST_TIMEOUT_MS = 30_000;

describe("waf-edge-sync: random add/remove sequences (property)", { timeout: PROPERTY_TEST_TIMEOUT_MS }, () => {
  it("no still-wanted clause leaves its chunk, additions land before removals, and a present clause is never absent again", async () => {
    const random = seededRandom(20261029);
    const pick = <T>(values: readonly T[]): T => values[Math.floor(random() * values.length)] as T;
    // Sites with host sets of very different sizes (long names fill chunks fast and force splits).
    const sites: string[][] = [
      ["a.example.com"],
      ["b.example.com", "www.b.example.com"],
      longHosts("c", 6, 150),
      longHosts("d", 12, 180),
      longHosts("e", 30, 200), // over the budget for one clause: split into host groups
      ["shop.example.org", "www.shop.example.org"],
    ];
    const ips = ["192.0.2.1", "192.0.2.2", "198.51.100.0/24", "203.0.113.7", "2001:db8::/32", "2001:db8::5", "10.0.0.0/8"];
    const userAgents = ["ExampleBot/1.0", "BadCrawler/2.1 (+https://bad.example)", "ScraperKit/0.9"];

    interface PoolEntry {
      kind: "block" | "challenge";
      key: string;
      siteIndex: number | null;
      ips: string[];
      uas: string[];
      all: boolean;
    }
    const pool: PoolEntry[] = [];
    for (let index = 0; index < 28; index += 1) {
      const kind = random() < 0.55 ? "block" : "challenge";
      const isGlobal = random() < 0.15;
      const shape = random();
      let entryIps: string[] = [];
      let entryUas: string[] = [];
      let all = false;
      if (kind === "challenge" && !isGlobal && shape < 0.2) {
        all = true;
      } else if (shape < 0.6) {
        entryIps = [pick(ips)];
      } else {
        entryUas = [pick(userAgents)];
      }
      pool.push({ kind, key: `k${index}`, siteIndex: isGlobal ? null : Math.floor(random() * sites.length), ips: entryIps, uas: entryUas, all });
    }

    const fake = new FakeCloudflare(null);
    fake.plan = "business";
    fake.install();
    // What the walk exercised, so it can never silently become trivial.
    const coverage = { chunkCreates: 0, chunkDeletes: 0, twoWriteChunks: 0, maxChunksOfOneKind: 0 };

    for (let round = 0; round < 40; round += 1) {
      // A site sometimes gains or loses a domain: every clause on it changes text (a re-split for site e).
      if (random() < 0.3) {
        const siteIndex = Math.floor(random() * sites.length);
        const site = sites[siteIndex] as string[];
        if (random() < 0.5 && site.length > 1) site.pop();
        else site.push(`extra${round}.site${siteIndex}.example.net`);
      }
      const chosen = pool.filter(() => random() < 0.45);
      const toEntry = (entry: PoolEntry) => {
        const hosts = entry.siteIndex === null ? [] : [...(sites[entry.siteIndex] as string[])];
        const value: Record<string, unknown> = { key: entry.key, hosts, ips: entry.ips, uas: entry.uas };
        if (entry.all) value.all = true;
        return value;
      };
      const params = validParams({
        block: chosen.filter((entry) => entry.kind === "block").map(toEntry),
        challenge: chosen.filter((entry) => entry.kind === "challenge").map(toEntry),
      });

      const wantedBlock = buildEdgeClauses(params.block.map((entry) => ({ ...entry, all: false })), EXCLUDED_HOSTS);
      const wantedChallenge = buildEdgeClauses(params.challenge.map((entry) => ({ ...entry, all: entry.all === true })), EXCLUDED_HOSTS);
      if (!wantedBlock.ok || !wantedChallenge.ok) throw new Error("the walk built an invalid state");
      const wanted = new Set([
        ...wantedBlock.clauses.map((clause) => `block|${clause}`),
        ...wantedChallenge.clauses.map((clause) => `challenge|${clause}`),
      ]);

      const before = chunkClauses(fake.customRules ?? []);
      fake.snapshots = [];
      fake.writes = [];
      const result = await actuateWafEdgeSync(params, envWithToken());
      if (!result.ok) throw new Error(`round ${round}: ${result.detail}`);

      // 1. Sticky: a clause that was in chunk X and is still wanted is in chunk X after EVERY write.
      //    And no write — the gain writes included — ever holds a chunk over the 4,000-character budget.
      for (const snapshot of fake.snapshots) {
        for (const rule of snapshot) {
          if (classifyWafRuleDescription(rule.description).owner === "chunk") {
            expect((rule.expression ?? "").length, `round ${round}: ${rule.description} over budget mid-run`).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
          }
        }
        const during = chunkClauses(snapshot);
        for (const [description, clauses] of before) {
          const kind = description.startsWith("doubleyoup-edge-block:") ? "block" : "challenge";
          for (const clause of clauses) {
            if (!wanted.has(`${kind}|${clause}`)) continue;
            expect(during.get(description)?.has(clause), `round ${round}: ${description} lost a wanted clause`).toBe(true);
          }
        }
      }
      // 2. Additions before removals: up to the last write that adds a clause, nothing is removed.
      const startState = new Set<string>();
      for (const [description, clauses] of before) {
        const kind = description.startsWith("doubleyoup-edge-block:") ? "block" : "challenge";
        for (const clause of clauses) startState.add(`${kind}|${clause}`);
      }
      const states: Array<Set<string>> = [startState, ...fake.snapshots.map(presentClauses)];
      let lastAddition = 0;
      for (let index = 1; index < states.length; index += 1) {
        for (const clause of states[index] as Set<string>) {
          if (!(states[index - 1] as Set<string>).has(clause)) lastAddition = index;
        }
      }
      for (let index = 1; index <= lastAddition; index += 1) {
        for (const clause of states[index - 1] as Set<string>) {
          expect((states[index] as Set<string>).has(clause), `round ${round}: a clause left before every addition landed`).toBe(true);
        }
      }
      // 3. A wanted clause, once present, is never absent again in this run.
      for (const clause of wanted) {
        let seen = false;
        for (const state of states) {
          if (state.has(clause)) seen = true;
          else expect(seen, `round ${round}: ${clause.slice(0, 60)} vanished`).toBe(false);
        }
      }
      // 4. The end state is exactly the wanted set: each clause in exactly one chunk, every chunk
      //    canonical and inside the budget, our rules in the documented order.
      const finalRules = fake.customRules ?? [];
      const finalChunks = chunkClauses(finalRules);
      const finalPresent: string[] = [];
      for (const [description, clauses] of finalChunks) {
        const kind = description.startsWith("doubleyoup-edge-block:") ? "block" : "challenge";
        expect(clauses.size).toBeGreaterThan(0);
        const rule = finalRules.find((candidate) => candidate.description === description) as FakeRule;
        expect(rule.expression).toBe(withBotGuard(joinChunkClauses([...clauses])));
        expect((rule.expression ?? "").length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
        for (const clause of clauses) finalPresent.push(`${kind}|${clause}`);
      }
      expect(finalPresent.length).toBe(new Set(finalPresent).size);
      expect(new Set(finalPresent)).toEqual(wanted);
      const ourOrder = finalRules
        .map((rule) => rule.description ?? "")
        .map((description) => {
          const ownership = classifyWafRuleDescription(description);
          if (ownership.owner === "chunk") return ownership.kind === "block" ? `0-block-${String(ownership.chunkNumber).padStart(6, "0")}` : `4-challenge-${String(ownership.chunkNumber).padStart(6, "0")}`;
          const rank: Record<string, string> = {
            [WAF_COUNTRY_BLOCK_DESCRIPTION]: "1",
            [WAF_WPADMIN_GEO_DESCRIPTION]: "2",
            [WAF_XMLRPC_DESCRIPTION]: "3",
            [WAF_LOGIN_GATE_DESCRIPTION]: "5",
            [WAF_FRONTEND_GEO_DESCRIPTION]: "6",
            [WAF_EXEC_SKIP_DESCRIPTION]: "7",
          };
          return rank[description] ?? "";
        });
      expect(ourOrder).toEqual([...ourOrder].sort());
      expect(result.chunks.block + result.chunks.challenge).toBe(finalChunks.size);
      coverage.chunkCreates += fake.writes.filter((write) => write.method === "POST" && write.description.startsWith("doubleyoup-edge-")).length;
      coverage.chunkDeletes += fake.writes.filter((write) => write.method === "DELETE").length;
      const patchedChunks = fake.writes.filter((write) => write.method === "PATCH").map((write) => write.description);
      coverage.twoWriteChunks += patchedChunks.length - new Set(patchedChunks).size;
      coverage.maxChunksOfOneKind = Math.max(coverage.maxChunksOfOneKind, result.chunks.block, result.chunks.challenge);

      // 5. Idempotent: the same state again writes nothing.
      fake.writes = [];
      const again = await actuateWafEdgeSync(params, envWithToken());
      expect(again.ok).toBe(true);
      expect(fake.writes, `round ${round}: a re-run wrote`).toEqual([]);
    }
    expect(coverage.chunkCreates).toBeGreaterThan(5);
    expect(coverage.chunkDeletes).toBeGreaterThan(2);
    expect(coverage.twoWriteChunks).toBeGreaterThan(2);
    expect(coverage.maxChunksOfOneKind).toBeGreaterThanOrEqual(3);
  });
});

// ── through the signed /actuate route ─────────────────────────────────────────────────

describe("waf-edge-sync: the signed dispatch path", () => {
  let publicKeyPem: string;
  let privateKey: CryptoKey;
  beforeAll(async () => {
    const keypair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const spki = new Uint8Array((await crypto.subtle.exportKey("spki", keypair.publicKey)) as ArrayBuffer);
    let binary = "";
    for (const byte of spki) binary += String.fromCharCode(byte);
    publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${btoa(binary)}\n-----END PUBLIC KEY-----\n`;
    privateKey = keypair.privateKey;
  });

  async function signedRequest(params: unknown): Promise<Request> {
    const job: DispatchJob = {
      op: "waf-edge-sync",
      params: JSON.stringify(params),
      accountId: "acct_test_1",
      timestamp: new Date().toISOString(),
      nonce: "ef56ef56ef56ef56ef56ef56ef56ef56",
    };
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(canonicalizeDispatchJob(job))),
    );
    let binary = "";
    for (const byte of signature) binary += String.fromCharCode(byte);
    return new Request("http://localhost/actuate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ job, signature: btoa(binary) }),
    });
  }

  function routeEnv(): Env {
    return {
      DY_SIGNING_PUBLIC_KEY: publicKeyPem,
      CF_DNS_API_TOKEN: TOKEN,
      NONCE_STORE: {
        idFromName: () => ({}),
        get: () => ({
          consume: async () => "fresh" as const,
          acquireLease: async () => "acquired" as const,
          releaseLease: async () => undefined,
        }),
      },
    } as unknown as Env;
  }

  it("counts every subrequest of a signed invocation: the nonce consume before the actuator, then the run's own", async () => {
    const calls = { consume: 0, acquire: 0, release: 0 };
    const env = {
      DY_SIGNING_PUBLIC_KEY: publicKeyPem,
      CF_DNS_API_TOKEN: TOKEN,
      NONCE_STORE: {
        idFromName: () => ({}),
        get: () => ({
          consume: async () => {
            calls.consume += 1;
            return "fresh" as const;
          },
          acquireLease: async () => {
            calls.acquire += 1;
            return "acquired" as const;
          },
          releaseLease: async () => {
            calls.release += 1;
          },
        }),
      },
    } as unknown as Env;
    const fake = new FakeCloudflare(null).install();
    const response = await worker.fetch(await signedRequest(rawParams()), env);
    expect(response.status).toBe(200);
    // The budget assumes exactly these: one subrequest before the actuator, two for the lease.
    expect(calls.consume).toBe(EDGE_SYNC_SUBREQUESTS_BEFORE_ACTUATION);
    expect(calls.acquire + calls.release).toBe(2);
    // zone + IP-lists read + custom read + entrypoint create + rate-limit read, plus the three above.
    expect(calls.consume + calls.acquire + calls.release + fake.requests.length).toBe(8);
  });

  it("is allowlisted and routed to its own validator and actuator", async () => {
    expect(DISPATCH_OPS).toContain("waf-edge-sync");
    expect(typeof DISPATCH_OP_REGISTRY["waf-edge-sync"].validateParams).toBe("function");
    const fake = new FakeCloudflare(null).install();
    const response = await worker.fetch(await signedRequest(rawParams()), routeEnv());
    expect(response.status).toBe(200);
    const body = (await response.json()) as WafEdgeSyncResult;
    expect(body).toMatchObject({ ok: true, op: "waf-edge-sync", zone: ZONE, rulesUsed: 6, chunks: { block: 0, challenge: 0 } });
    expect(fake.customDescriptions()).toEqual(edgeWafRulesOrderWithXmlrpc());
  });

  it("wp-admin additions and the agency IP list survive signed dispatch, including a disabled rule", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    fake.lists = [{ id: "office-list", name: "doubleyoup_wpadmin_allow_ips", kind: "ip", description: "agency-owned", items: [] }];
    const baseline = rawParams().baseline as Record<string, unknown>;
    const response = await worker.fetch(
      await signedRequest(rawParams({ baseline: { ...baseline, enabled: false, wpAdminCountryAdditions: ["DE", "IN", "JP"] } })),
      routeEnv(),
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      ok: true,
      wpAdminIpList: { name: "doubleyoup_wpadmin_allow_ips", state: "referenced" },
    });
    const wpadmin = fake.customRules?.find((rule) => rule.description === WAF_WPADMIN_GEO_DESCRIPTION);
    expect(wpadmin).toMatchObject({ action: "block", enabled: false });
    expect(wpadmin?.expression).toBe(
      '(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ' +
        'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}) ' +
        'and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN" "DE" "JP"})' +
        ' and not (ip.src in $doubleyoup_wpadmin_allow_ips)',
    );
    expect(fake.requests.some((request) => request.includes("/items"))).toBe(false);
    expect(fake.listWrites).toEqual([]);
  });

  it("invalid signed wp-admin additions are 400s before any Cloudflare request", async () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const invalidValues = [["ZZ"], ["de"], ["DE", "DE"], ["JP", "DE"], ["RU"], ["CN"], ["KP"], Array(21).fill("DE")];
    for (const wpAdminCountryAdditions of invalidValues) {
      const response = await worker.fetch(
        await signedRequest(rawParams({ baseline: { ...baseline, wpAdminCountryAdditions } })),
        routeEnv(),
      );
      expect(response.status, JSON.stringify(wpAdminCountryAdditions)).toBe(400);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("malformed discovery pagination cannot prove absence through signed dispatch", async () => {
    const malformedMetadata = [null, [], "complete", { total_count: "0" }, { total_count: -1 }, { cursors: [] }, { cursors: { after: 1 } }];
    for (const result_info of malformedMetadata) {
      vi.restoreAllMocks();
      const fake = new FakeCloudflare(baselineRulesInOrder()).install();
      fake.respondInstead = (_method, path) => {
        if (path.endsWith("/rules/lists")) {
          return jsonResponse({ success: true, result: [], result_info });
        }
        return null;
      };
      const response = await worker.fetch(await signedRequest(rawParams()), routeEnv());
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ ok: false, code: "cloudflare", detail: expect.stringContaining("malformed") });
      expect(fake.writes).toEqual([]);
      expect(fake.listWrites).toEqual([]);
    }
  });

  it("A8 over the wire: {enabled:false} alone and a plan-disallowed block are 200s; a value outside the API set is a 400", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const off = await worker.fetch(await signedRequest(rawParams({ rateLimit: { enabled: false } })), routeEnv());
    expect(off.status).toBe(200);
    expect(await off.json()).toMatchObject({ ok: true, rateLimit: { ok: true, created: [], patched: [], deleted: [], omittedClauses: [] } });

    // 86400 s is in Cloudflare's API set but over Pro's 1 h: only the rate-limit part is refused.
    const thresholds = { requests: 60, periodSeconds: 60, mitigationSeconds: 86400 };
    const overPlan = await worker.fetch(
      await signedRequest(rawParams({ rateLimit: { enabled: true, origin: thresholds, expensive: thresholds } })),
      routeEnv(),
    );
    expect(overPlan.status).toBe(200);
    expect(await overPlan.json()).toMatchObject({ ok: true, rateLimit: { ok: false, code: "invalid" } });
    expect(fake.writes.filter((write) => write.phase === "ratelimit")).toEqual([]);

    // 7200 s is not in the API set at all: a schema refusal of the whole op.
    const outsideSet = { ...thresholds, mitigationSeconds: 7200 };
    const refused = await worker.fetch(
      await signedRequest(rawParams({ rateLimit: { enabled: true, origin: outsideSet, expensive: thresholds } })),
      routeEnv(),
    );
    expect(refused.status).toBe(400);
  });

  it("every bad baseline.frontendGeoExemptions list is a 400 that touches no Cloudflare API (hub#598)", async () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const badLists: unknown[] = [
      [{ host: "Dash.example.com", cookie: "sid" }], // a bad host
      [{ host: "dash.other.com", cookie: "sid" }], // outside the zone
      [{ host: "host.example.com", cookie: "sid" }], // in excludedHosts
      [{ host: "dash.example.com", cookie: "sid=" }], // a bad cookie name
      [{ host: "dash.example.com", cookie: "sid", expression: "true" }], // an extra entry key
      Array.from({ length: 6 }, (_, index) => ({ host: `h${index}.example.com`, cookie: "sid" })), // 6 entries
      [
        { host: "portal.example.com", cookie: "sid" },
        { host: "dash.example.com", cookie: "sid" },
      ], // unsorted
      [
        { host: "dash.example.com", cookie: "sid" },
        { host: "dash.example.com", cookie: "sid" },
      ], // a duplicate
    ];
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    for (const frontendGeoExemptions of badLists) {
      const raw = rawParams({ baseline: { ...baseline, frontendGeoExemptions } });
      const response = await worker.fetch(await signedRequest(raw), routeEnv());
      expect(response.status, JSON.stringify(frontendGeoExemptions)).toBe(400);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("a valid baseline.frontendGeoExemptions list lands in the front-end rule; the other baseline rules do not change (hub#598)", async () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const frontendGeoExemptions = [
      { host: "dash.example.com", cookie: "__Secure-app.session" },
      { host: "portal.example.com", cookie: "sid" },
    ];
    const fake = new FakeCloudflare(null).install();
    const response = await worker.fetch(await signedRequest(rawParams({ baseline: { ...baseline, frontendGeoExemptions } })), routeEnv());
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true, op: "waf-edge-sync", rulesUsed: 6 });
    expect(fake.customDescriptions()).toEqual(edgeWafRulesOrderWithXmlrpc());

    const today = baselineBodies();
    const ruleFor = (description: string) => fake.customRules?.find((rule) => rule.description === description);
    expect(today.frontend.expression).toContain('and not (cf.verified_bot_category in {"Search Engine Crawler" "AI Assistant" "AI Search"})');
    expect(ruleFor(WAF_FRONTEND_GEO_DESCRIPTION)?.expression).toBe(
      today.frontend.expression +
        ' and not (http.host eq "dash.example.com" and http.cookie contains "__Secure-app.session=")' +
        ' and not (http.host eq "portal.example.com" and http.cookie contains "sid=")',
    );
    expect(ruleFor(WAF_COUNTRY_BLOCK_DESCRIPTION)).toMatchObject(today.country);
    expect(ruleFor(WAF_WPADMIN_GEO_DESCRIPTION)).toMatchObject(today.wpadmin);
    expect(ruleFor(WAF_LOGIN_GATE_DESCRIPTION)).toMatchObject(today.login);
    expect(ruleFor(WAF_EXEC_SKIP_DESCRIPTION)).toMatchObject(today.skip);
  });

  it("refuses invalid params with 400 and touches no Cloudflare API", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(await signedRequest(rawParams({ expression: "true" })), routeEnv());
    expect(response.status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

/** The six baseline descriptions in the documented order (no chunks). */
function edgeWafRulesOrderWithXmlrpc(): string[] {
  const built = buildEdgeWafRules({ zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS });
  if (!built.ok) throw new Error(built.reason);
  const five = edgeWafRulesInOrder(built.rules).map((rule) => rule.description);
  return [five[0] as string, five[1] as string, WAF_XMLRPC_DESCRIPTION, five[2] as string, five[3] as string, five[4] as string];
}

// ── the probe-path rule (hub#835 Part B) ───────────────────────────────────────────────

/** The probe-path rule's golden text for the fixture hosts and the repo's pattern data. */
const PROBE_PATHS_GOLDEN =
  'not http.host in {"cell-x.example.com" "host.example.com"} and (' +
  '(lower(http.request.uri.path) contains "/." and not lower(http.request.uri.path) contains "/../"' +
  ' and not lower(http.request.uri.path) contains "/./"' +
  ' and not lower(http.request.uri.path) contains "/.well-known/")' +
  ' or lower(raw.http.request.uri.path) contains "/%2e"' +
  ' or lower(http.request.uri.path) contains "wp-config"' +
  ' or http.request.uri.path.extension in {"7z" "backup" "bak" "gz" "old" "orig" "phar" "php5" "php7" "phtml" "rar" "save" "sql" "swp" "tar" "tgz" "zip"}' +
  ' or (starts_with(lower(http.request.uri.path), "/wp-content/uploads/") and http.request.uri.path.extension eq "php")' +
  ' or (starts_with(lower(http.request.uri.path), "/wp-includes/") and http.request.uri.path.extension eq "php"' +
  ' and not lower(http.request.uri.path) in {"/wp-includes/js/tinymce/wp-tinymce.php" "/wp-includes/ms-files.php"})' +
  ' or lower(http.request.uri.path) in {"/-wpe-cdncheck-" "/appsettings.json" "/composer.json" "/composer.lock"' +
  ' "/config.json" "/config.yml" "/docker-compose.yml" "/dockerfile" "/meta.json" "/package.json" "/procfile"' +
  ' "/server-status" "/swagger.json" "/trace.axd" "/web.config"})';

/**
 * Evaluates one probe-path expression for a request, as Cloudflare would (URL normalization on, so the
 * decoded path is also the raw path here). It knows only the forms the builder writes, so a new form
 * fails the test instead of passing unchecked.
 */
function probeExpressionMatches(expression: string, host: string, rawPath: string): boolean {
  const outer = /^(not http\.host in \{[^}]*\}) and \((.*)\)$/.exec(expression);
  if (outer === null) throw new Error(`not a probe expression: ${expression}`);
  if (!hostTestMatches(outer[1] as string, host)) return false;
  const path = decodeURIComponent(rawPath);
  const lowerPath = path.toLowerCase();
  const extension = pathExtension(path);
  const field = "lower\\(http\\.request\\.uri\\.path\\)";
  const atoms: Array<[RegExp, (match: RegExpExecArray) => boolean]> = [
    [new RegExp(`^${field} contains "([^"]*)"$`), (match) => lowerPath.includes(match[1] as string)],
    [new RegExp(`^not ${field} contains "([^"]*)"$`), (match) => !lowerPath.includes(match[1] as string)],
    [/^lower\(raw\.http\.request\.uri\.path\) contains "([^"]*)"$/, (match) => rawPath.toLowerCase().includes(match[1] as string)],
    [/^http\.request\.uri\.path\.extension in \{([^}]*)\}$/, (match) => quotedValues(match[1] as string).includes(extension)],
    [/^http\.request\.uri\.path\.extension eq "([^"]*)"$/, (match) => extension === match[1]],
    [new RegExp(`^starts_with\\(${field}, "([^"]*)"\\)$`), (match) => lowerPath.startsWith(match[1] as string)],
    [new RegExp(`^${field} in \\{([^}]*)\\}$`), (match) => quotedValues(match[1] as string).includes(lowerPath)],
    [new RegExp(`^not ${field} in \\{([^}]*)\\}$`), (match) => !quotedValues(match[1] as string).includes(lowerPath)],
  ];
  const atomMatches = (atom: string): boolean => {
    for (const [pattern, test] of atoms) {
      const match = pattern.exec(atom);
      if (match !== null) return test(match);
    }
    throw new Error(`not a probe atom the evaluator knows: ${atom}`);
  };
  // The clauses are split on " or " at the top level; no pattern value contains " or ".
  for (const clause of (outer[2] as string).split(" or ")) {
    const andParts = clause.startsWith("(") ? clause.slice(1, -1).split(" and ") : [clause];
    if (andParts.every(atomMatches)) return true;
  }
  return false;
}

describe("waf-edge-sync: probe-path rule (hub#835 Part B)", () => {
  const baselineWithProbePaths = (): Record<string, unknown> => ({ ...(rawParams().baseline as object), probePaths: true });

  it("golden text: canonical, and the same input gives the same bytes in any order", () => {
    const built = buildProbePathsRule(EXCLUDED_HOSTS, true);
    if (!built.ok) throw new Error(built.reason);
    expect(built.rule).toEqual({
      description: WAF_PROBE_PATHS_DESCRIPTION,
      expression: PROBE_PATHS_GOLDEN,
      action: "block",
      action_parameters: { response: { status_code: 404, content: "Not Found", content_type: "text/plain" } },
      enabled: true,
    });
    expect(built.rule.expression.length).toBeLessThan(WAF_EXPRESSION_MAX_LENGTH);

    const shuffled = {
      ...PROBE_PATH_PATTERNS,
      extensions: [...PROBE_PATH_PATTERNS.extensions].reverse(),
      rootFiles: [...PROBE_PATH_PATTERNS.rootFiles, "/config.json"].reverse(),
      phpFolders: [...PROBE_PATH_PATTERNS.phpFolders].reverse(),
    };
    const again = buildProbePathsRule([...EXCLUDED_HOSTS].reverse(), true, shuffled);
    expect(again).toEqual(built);
  });

  it("blocks every Tier 1 acceptance path and leaves every real path open", () => {
    const built = buildProbePathsRule(EXCLUDED_HOSTS, true);
    if (!built.ok) throw new Error(built.reason);
    const mustBlock = [
      "/.env",
      "/.git/config",
      "/x/.vscode/sftp.json",
      "/backup.sql",
      "/wp-includes/load.php",
      "/config.json",
      "/Config.JSON",
      "/wp-config.php.bak",
      "/wp-config.php",
      "/site.tar.gz",
      "/shell.phtml",
      "/wp-content/uploads/2024/01/x.php",
      "/%2eenv",
      "/-wpe-cdncheck-",
    ];
    const mustNotBlock = [
      "/wp-content/themes/t/./x.js",
      "/wp-content/themes/t/../x.js",
      "/wp-includes/js/tinymce/wp-tinymce.php",
      "/wp-includes/ms-files.php",
      "/wp-includes/js/jquery/jquery.min.js",
      "/sitemap_index.xml",
      "/manifest.json",
      "/robots.txt",
      "/.well-known/acme-challenge/x",
      "/.well-known/cf-custom-hostname-challenge/x",
      "/",
      "/wp-login.php",
      "/index.php",
      "/wp-content/uploads/2024/01/photo.jpg",
      "/api/v1/x",
      "/ads.txt",
      "/llms.txt",
      "/apple-touch-icon.png",
      "/wp-content/plugins/x/config.json",
    ];
    for (const path of mustBlock) {
      expect(probeExpressionMatches(built.rule.expression, "www.example.com", path), path).toBe(true);
    }
    for (const path of mustNotBlock) {
      expect(probeExpressionMatches(built.rule.expression, "www.example.com", path), path).toBe(false);
    }
    // An excluded host is never matched, even on a probe path.
    for (const host of EXCLUDED_HOSTS) {
      for (const path of mustBlock) {
        expect(probeExpressionMatches(built.rule.expression, host, path), `${host}${path}`).toBe(false);
      }
    }
  });

  it("the pattern data holds no quote or backslash, uses only Pro operators, and no Tier 2 pattern", () => {
    const values = [
      PROBE_PATH_PATTERNS.dotSegment.contains,
      PROBE_PATH_PATTERNS.dotSegment.encodedContains,
      ...PROBE_PATH_PATTERNS.dotSegment.exceptContains,
      ...PROBE_PATH_PATTERNS.containsAnywhere,
      ...PROBE_PATH_PATTERNS.extensions,
      ...PROBE_PATH_PATTERNS.phpFolders.flatMap((folder) => [folder.prefix, ...folder.exceptPaths]),
      ...PROBE_PATH_PATTERNS.rootFiles,
    ];
    for (const value of values) {
      expect(value, value).not.toMatch(/["\\]/);
      expect(value, value).toBe(value.toLowerCase());
    }
    expect(PROBE_PATHS_GOLDEN).not.toMatch(/ matches | wildcard | ~ /);
    for (const tierTwo of ["/api/", "/graphql", "/_next/", "/wordpress", "/wp", "/old", "/backup", "/admin", "/ads.txt", "/llms.txt"]) {
      expect(PROBE_PATHS_GOLDEN).not.toContain(`"${tierTwo}"`);
    }
  });

  it("refuses an expression over the limit, naming the size, and never drops a pattern to fit", () => {
    const manyHosts = longHosts("infra", 20, 200).map((host) => host.replace("example.net", "example.com"));
    const refused = buildProbePathsRule(manyHosts, true);
    expect(refused.ok).toBe(false);
    if (refused.ok) return;
    expect(refused.reason).toContain(WAF_PROBE_PATHS_DESCRIPTION);
    expect(refused.reason).toContain(`${WAF_EXPRESSION_MAX_LENGTH}-character`);

    // Switched off, the same rule is refused too: a disable patch would also send the expression.
    expect(buildProbePathsRule(manyHosts, false).ok).toBe(false);
  });

  it("params: only the literal true is kept; absent keeps the params as before", () => {
    const withSwitch = validateWafEdgeSyncParams(rawParams({ baseline: baselineWithProbePaths() }));
    if (!withSwitch.ok) throw new Error(withSwitch.reason);
    expect(withSwitch.params.baseline.probePaths).toBe(true);

    const without = validateWafEdgeSyncParams(rawParams());
    if (!without.ok) throw new Error(without.reason);
    expect("probePaths" in without.params.baseline).toBe(false);

    for (const bad of [false, "true", 1, null, {}, []]) {
      const verdict = validateWafEdgeSyncParams(rawParams({ baseline: { ...(rawParams().baseline as object), probePaths: bad } }));
      expect(verdict.ok, JSON.stringify(bad)).toBe(false);
      if (verdict.ok) continue;
      expect(verdict.reason).toContain("baseline.probePaths");
    }
  });

  it("switch on: creates the rule after xmlrpc, with the 404 response; a re-run writes nothing", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const params = validParams({ baseline: baselineWithProbePaths() });
    const result = await actuateWafEdgeSync(params, envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(writeLog(fake)).toEqual([`POST ${WAF_PROBE_PATHS_DESCRIPTION}`]);
    expect(result.created).toEqual([WAF_PROBE_PATHS_DESCRIPTION]);
    expect(result.foreign).toEqual([]);
    expect(fake.customDescriptions()).toEqual([
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_PROBE_PATHS_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      WAF_EXEC_SKIP_DESCRIPTION,
    ]);
    expect(fake.customRules?.[3]).toMatchObject({
      expression: PROBE_PATHS_GOLDEN,
      action: "block",
      action_parameters: { response: { status_code: 404, content: "Not Found", content_type: "text/plain" } },
      enabled: true,
    });

    fake.writes = [];
    const again = await actuateWafEdgeSync(params, envWithToken());
    expect(again.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("switch off: an existing rule is disabled IN PLACE, never deleted; with no rule, nothing is created", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    await actuateWafEdgeSync(validParams({ baseline: baselineWithProbePaths() }), envWithToken());
    const orderWithRule = fake.customDescriptions();
    fake.writes = [];

    const off = await actuateWafEdgeSync(validParams(), envWithToken());
    if (!off.ok) throw new Error(off.detail);
    expect(writeLog(fake)).toEqual([`PATCH ${WAF_PROBE_PATHS_DESCRIPTION}`]);
    expect(off.deleted).toEqual([]);
    expect(fake.customDescriptions()).toEqual(orderWithRule);
    expect(fake.customRules?.find((rule) => rule.description === WAF_PROBE_PATHS_DESCRIPTION)).toMatchObject({
      enabled: false,
      expression: PROBE_PATHS_GOLDEN,
    });

    // baseline.enabled false switches it off too, even with the key present.
    fake.writes = [];
    const baselineOff = await actuateWafEdgeSync(
      validParams({ baseline: { ...baselineWithProbePaths(), enabled: false } }),
      envWithToken(),
    );
    expect(baselineOff.ok).toBe(true);
    expect(fake.customRules?.find((rule) => rule.description === WAF_PROBE_PATHS_DESCRIPTION)?.enabled).toBe(false);

    vi.restoreAllMocks();
    const fresh = new FakeCloudflare(baselineRulesInOrder()).install();
    const nothing = await actuateWafEdgeSync(validParams(), envWithToken());
    expect(nothing.ok).toBe(true);
    expect(fresh.writes).toEqual([]);
    expect(fresh.customDescriptions()).not.toContain(WAF_PROBE_PATHS_DESCRIPTION);
  });
});

// ── the app-owned IP lists (agency-orchestrator#132) ─────────────────────────────────────

describe("waf-edge-sync: app-owned IP lists (agency-orchestrator#132)", () => {
  const OWN_LIST_DESCRIPTION = edgeListDescription(FAKE_ZONE_ID);
  const SKIP_RULE: FakeRule = {
    id: "own-infra-skip",
    description: "agency own infra",
    expression: "ip.src in {192.0.2.200}",
    action: "skip",
    enabled: true,
    action_parameters: { ruleset: "current" },
  };
  const blockSiteEntry = [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }];
  const challengeSiteEntry = [{ key: "ch1", hosts: ["a.example.com"], ips: ["192.0.2.8"], uas: [] }];

  /** An app list as a previous run left it. */
  function appList(name: string, ips: string[], description = OWN_LIST_DESCRIPTION): FakeList {
    return {
      id: `existing-${name}`,
      name,
      kind: "ip",
      description,
      items: ips.map((ip, index) => ({ id: `existing-${name}-${index}`, ip })),
    };
  }

  /** The zone after a first sync with both lists, so a test can start from a settled state. */
  async function settledZone(extraRules: FakeRule[] = [], extraParams: Record<string, unknown> = {}): Promise<FakeCloudflare> {
    const fake = new FakeCloudflare([...extraRules, ...baselineRulesInOrder()]).install();
    const first = await actuateWafEdgeSync(
      validParams({ lists: { block: ["192.0.2.1"], challenge: ["2001:db8::1"] }, ...extraParams }),
      envWithToken(),
    );
    expect(first.ok).toBe(true);
    fake.writes = [];
    fake.listWrites = [];
    fake.requests = [];
    return fake;
  }

  it("params: accepts block/challenge lists and ownInfraSkipRuleId; refuses a third list and unsorted items", () => {
    const accepted = validateWafEdgeSyncParams(
      rawParams({ lists: { block: ["192.0.2.1", "192.0.2.2"], challenge: [] }, ownInfraSkipRuleId: "abc123" }),
    );
    expect(accepted.ok).toBe(true);
    if (accepted.ok) {
      expect(accepted.params.lists).toEqual({ block: ["192.0.2.1", "192.0.2.2"], challenge: [] });
      expect(accepted.params.ownInfraSkipRuleId).toBe("abc123");
    }
    const withoutLists = validateWafEdgeSyncParams(rawParams());
    expect(withoutLists.ok && "lists" in withoutLists.params).toBe(false);

    const thirdList = validateWafEdgeSyncParams(rawParams({ lists: { block: [], challenge: [], allow: [] } }));
    expect(thirdList.ok).toBe(false);
    const unsorted = validateWafEdgeSyncParams(rawParams({ lists: { block: ["192.0.2.2", "192.0.2.1"] } }));
    expect(unsorted).toMatchObject({ ok: false });
    const duplicate = validateWafEdgeSyncParams(rawParams({ lists: { block: ["192.0.2.1", "192.0.2.1"] } }));
    expect(duplicate).toMatchObject({ ok: false });
    const notAnIp = validateWafEdgeSyncParams(rawParams({ lists: { block: ["not-an-ip"] } }));
    expect(notAnIp).toMatchObject({ ok: false });
    const badRuleId = validateWafEdgeSyncParams(rawParams({ ownInfraSkipRuleId: "has space" }));
    expect(badRuleId).toMatchObject({ ok: false });
  });

  it("first sync creates both lists bound to the zone, fills them, and adds one rule per list before the chunks", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(
      validParams({ block: blockSiteEntry, lists: { block: ["192.0.2.1", "2001:db8::1"], challenge: ["192.0.2.9"] } }),
      envWithToken(),
    );
    expect(result).toMatchObject({ ok: true, botGuard: true, ownInfraSkipRule: "unset" });
    expect(fake.lists.map((list) => [list.name, list.kind, list.description, list.items.map((item) => item.ip)])).toEqual([
      [EDGE_BLOCK_LIST_NAME, "ip", OWN_LIST_DESCRIPTION, ["192.0.2.1", "2001:db8::1"]],
      [EDGE_CHALLENGE_LIST_NAME, "ip", OWN_LIST_DESCRIPTION, ["192.0.2.9"]],
    ]);
    expect(fake.customDescriptions().slice(0, 3)).toEqual([
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
      "doubleyoup-edge-block:1",
    ]);
    const blockListRule = fake.customRules?.find((rule) => rule.description === EDGE_BLOCK_LIST_RULE_DESCRIPTION);
    expect(blockListRule).toMatchObject({
      expression: `(ip.src in $${EDGE_BLOCK_LIST_NAME}) and not cf.client.bot`,
      action: "block",
      enabled: true,
    });
    const challengeListRule = fake.customRules?.find((rule) => rule.description === EDGE_CHALLENGE_LIST_RULE_DESCRIPTION);
    expect(challengeListRule).toMatchObject({
      expression: `(ip.src in $${EDGE_CHALLENGE_LIST_NAME}) and not cf.client.bot`,
      action: "managed_challenge",
    });
    // The lists are written before the rules that read them.
    expect(fake.requests.findIndex((request) => request.includes("/rules/lists"))).toBeLessThan(
      fake.requests.findIndex((request) => request.startsWith("POST /client/v4/zones/")),
    );
    if (result.ok) {
      expect(result.lists).toMatchObject({
        block: { name: EDGE_BLOCK_LIST_NAME, created: true, added: 2, removed: 0 },
        challenge: { name: EDGE_CHALLENGE_LIST_NAME, created: true, added: 1, removed: 0 },
      });
      expect(result.created).toContain(EDGE_BLOCK_LIST_NAME);
    }
  });

  it("a no-change sync makes no writes at all", async () => {
    const fake = await settledZone();
    const again = await actuateWafEdgeSync(
      validParams({ lists: { block: ["192.0.2.1"], challenge: ["2001:db8::1"] } }),
      envWithToken(),
    );
    expect(again).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect(fake.writes).toEqual([]);
    expect(fake.listWrites).toEqual([]);
  });

  it("one IP change makes a single list patch and no rule write", async () => {
    const fake = await settledZone();
    const changed = await actuateWafEdgeSync(
      validParams({ lists: { block: ["192.0.2.1", "192.0.2.2"], challenge: ["2001:db8::1"] } }),
      envWithToken(),
    );
    expect(changed).toMatchObject({ ok: true, patched: [EDGE_BLOCK_LIST_NAME] });
    expect(fake.listWrites).toEqual([`POST ${EDGE_BLOCK_LIST_NAME} items`]);
    expect(fake.writes).toEqual([]);
    expect(fake.lists[0]?.items.map((item) => item.ip)).toEqual(["192.0.2.1", "192.0.2.2"]);

    // A removal is one items DELETE; an empty array empties the list.
    const emptied = await actuateWafEdgeSync(validParams({ lists: { block: [] } }), envWithToken());
    expect(emptied.ok).toBe(true);
    expect(fake.listWrites.slice(1)).toEqual([`DELETE ${EDGE_BLOCK_LIST_NAME} items`]);
    expect(fake.lists[0]?.items).toEqual([]);
  });

  it("reads list items across pages", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    fake.listItemsPageSize = 2;
    const ips = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"];
    fake.lists = [appList(EDGE_BLOCK_LIST_NAME, ips)];
    const result = await actuateWafEdgeSync(validParams({ lists: { block: ips } }), envWithToken());
    expect(result.ok).toBe(true);
    expect(fake.listWrites).toEqual([]);
  });

  it("a job without list fields leaves the lists and their rules alone", async () => {
    const fake = await settledZone();
    const listsBefore = JSON.stringify(fake.lists);
    const rulesBefore = fake.customDescriptions();
    const result = await actuateWafEdgeSync(validParams(), envWithToken());
    expect(result.ok).toBe(true);
    expect(result).not.toHaveProperty("lists");
    // Only the wp-admin IP-list metadata read (agency-orchestrator#176): no item read, no list write.
    expect(fake.requests.filter((request) => request.includes("/rules/lists"))).toEqual([
      `GET /client/v4/accounts/${FAKE_ACCOUNT_ID}/rules/lists`,
    ]);
    expect(JSON.stringify(fake.lists)).toBe(listsBefore);
    expect(fake.customDescriptions()).toEqual(rulesBefore);
    expect(fake.writes).toEqual([]);
  });

  it("refuses to write to a hand list with an app list name, writing nothing", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    fake.lists = [appList(EDGE_BLOCK_LIST_NAME, ["192.0.2.50"], "made by hand")];
    const result = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"] } }), envWithToken());
    expect(result).toMatchObject({ ok: false, code: "invalid" });
    expect(fake.listWrites).toEqual([]);
    expect(fake.writes).toEqual([]);
    expect(fake.lists[0]?.items.map((item) => item.ip)).toEqual(["192.0.2.50"]);
  });

  it("D7: refuses list-zone-conflict before any write when the lists are bound to another zone", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    fake.lists = [appList(EDGE_CHALLENGE_LIST_NAME, ["192.0.2.50"], edgeListDescription("zone-other"))];
    // The job names only the block list: the pair is one unit, so the challenge list's binding counts too.
    const result = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"] } }), envWithToken());
    expect(result).toMatchObject({ ok: false, code: "list-zone-conflict" });
    expect(fake.listWrites).toEqual([]);
    expect(fake.writes).toEqual([]);
    expect(fake.lists).toHaveLength(1);
  });

  it("refuses capExceeded, writing nothing, over the account's list cap or item cap", async () => {
    const handLists = Array.from({ length: 9 }, (_, index) => appList(`agency_list_${index}`, [], "agency list"));
    const listCapFake = new FakeCloudflare(baselineRulesInOrder()).install();
    listCapFake.lists = handLists;
    const overLists = await actuateWafEdgeSync(validParams({ lists: { block: [], challenge: [] } }), envWithToken());
    expect(overLists).toMatchObject({ ok: false, code: "capExceeded" });
    expect(listCapFake.listWrites).toEqual([]);
    expect(listCapFake.writes).toEqual([]);
    vi.restoreAllMocks();

    const handItems = Array.from({ length: 9999 }, (_, index) => `2001:db8::${index.toString(16)}`);
    const itemCapFake = new FakeCloudflare(baselineRulesInOrder()).install();
    itemCapFake.lists = [appList("agency_big_list", handItems, "agency list")];
    const overItems = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1", "192.0.2.2"] } }), envWithToken());
    expect(overItems).toMatchObject({ ok: false, code: "capExceeded" });
    expect(itemCapFake.listWrites).toEqual([]);
    expect(itemCapFake.writes).toEqual([]);
  });

  it("the list rules count toward the custom-rule cap: refused before any write, lists included", async () => {
    // Pro allows 20; reservedSlots 3 leaves 17. 10 foreign + 6 baseline = 16, and two list rules make 18.
    const foreign: FakeRule[] = Array.from({ length: 10 }, (_, index) => ({
      id: `f-${index}`,
      description: `agency-rule-${index}`,
      expression: `http.host eq "f${index}.example.com"`,
      action: "block",
      enabled: true,
    }));
    const fake = new FakeCloudflare([...foreign, ...baselineRulesInOrder()]).install();
    const result = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"], challenge: [] } }), envWithToken());
    expect(result).toMatchObject({ ok: false, code: "capExceeded" });
    expect(fake.writes).toEqual([]);
    expect(fake.listWrites).toEqual([]);
    expect(fake.lists).toEqual([]);
  });

  it("token-scope-missing when the token lacks the list permission (read or first write denied)", async () => {
    const readDenied = new FakeCloudflare(baselineRulesInOrder()).install();
    readDenied.denyListCalls = true;
    const onRead = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"] } }), envWithToken());
    expect(onRead).toMatchObject({ ok: false, code: "token-scope-missing" });
    expect((onRead as { detail: string }).detail).toContain("Account Filter Lists");
    expect(readDenied.writes).toEqual([]);
    vi.restoreAllMocks();

    const writeDenied = new FakeCloudflare(baselineRulesInOrder()).install();
    writeDenied.denyListWrites = true;
    const onWrite = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"] } }), envWithToken());
    expect(onWrite).toMatchObject({ ok: false, code: "token-scope-missing" });
    expect(writeDenied.writes).toEqual([]);
  });

  it("D10: reports unset, not-found and not-skip, and then keeps the list rules before the chunks", async () => {
    const lists = { block: ["192.0.2.1"] };
    const unset = new FakeCloudflare([SKIP_RULE, ...baselineRulesInOrder()]).install();
    const unsetResult = await actuateWafEdgeSync(validParams({ block: blockSiteEntry, lists }), envWithToken());
    expect(unsetResult).toMatchObject({ ok: true, ownInfraSkipRule: "unset" });
    expect(unset.customDescriptions().slice(0, 3)).toEqual([
      "agency own infra",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      "doubleyoup-edge-block:1",
    ]);
    vi.restoreAllMocks();

    const notFound = new FakeCloudflare([SKIP_RULE, ...baselineRulesInOrder()]).install();
    const notFoundResult = await actuateWafEdgeSync(
      validParams({ block: blockSiteEntry, lists, ownInfraSkipRuleId: "no-such-rule" }),
      envWithToken(),
    );
    expect(notFoundResult).toMatchObject({ ok: true, ownInfraSkipRule: "not-found" });
    expect(notFound.customDescriptions().indexOf(EDGE_BLOCK_LIST_RULE_DESCRIPTION)).toBeLessThan(
      notFound.customDescriptions().indexOf("doubleyoup-edge-block:1"),
    );
    vi.restoreAllMocks();

    const logRule: FakeRule = { ...SKIP_RULE, id: "own-infra-log", action: "log", action_parameters: undefined };
    const notSkip = new FakeCloudflare([logRule, ...baselineRulesInOrder()]).install();
    const notSkipResult = await actuateWafEdgeSync(
      validParams({ block: blockSiteEntry, lists, ownInfraSkipRuleId: "own-infra-log" }),
      envWithToken(),
    );
    expect(notSkipResult).toMatchObject({ ok: true, ownInfraSkipRule: "not-skip" });
    expect(notSkip.customRules?.find((rule) => rule.id === "own-infra-log")).toMatchObject({ action: "log" });

    // An id that names one of OUR rules is not the agency's skip rule.
    vi.restoreAllMocks();
    const ours = new FakeCloudflare(baselineRulesInOrder()).install();
    const oursResult = await actuateWafEdgeSync(validParams({ lists, ownInfraSkipRuleId: "b-skip" }), envWithToken());
    expect(oursResult).toMatchObject({ ok: true, ownInfraSkipRule: "not-found" });
    expect(ours.customDescriptions()[0]).toBe(EDGE_BLOCK_LIST_RULE_DESCRIPTION);
  });

  it("D10: with a valid skip rule id the order is skip rule -> list rules -> chunks, and the skip rule is never written", async () => {
    // The skip rule sits BELOW the chunks: the list rules follow it there.
    const challengeChunk = { id: "c-ch", ...buildEdgeChunkRule("challenge", 1, [siteIpClause("192.0.2.8", ["a.example.com"])]) } as FakeRule;
    const fake = new FakeCloudflare([...baselineRulesInOrder(), challengeChunk, SKIP_RULE]).install();
    const result = await actuateWafEdgeSync(
      validParams({
        challenge: challengeSiteEntry,
        lists: { block: ["192.0.2.1"], challenge: ["2001:db8::1"] },
        ownInfraSkipRuleId: SKIP_RULE.id,
      }),
      envWithToken(),
    );
    expect(result).toMatchObject({ ok: true, ownInfraSkipRule: "found" });
    const descriptions = fake.customDescriptions();
    const skipIndex = descriptions.indexOf("agency own infra");
    expect(descriptions.slice(skipIndex, skipIndex + 3)).toEqual([
      "agency own infra",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
    ]);
    expect(fake.writes.some((write) => write.description === "agency own infra")).toBe(false);
    expect(fake.customRules?.find((rule) => rule.id === SKIP_RULE.id)).toEqual(SKIP_RULE);

    // The skip rule above the chunks: skip -> list rules -> block chunk.
    vi.restoreAllMocks();
    const above = new FakeCloudflare([SKIP_RULE, ...baselineRulesInOrder()]).install();
    const aboveResult = await actuateWafEdgeSync(
      validParams({ block: blockSiteEntry, lists: { block: ["192.0.2.1"] }, ownInfraSkipRuleId: SKIP_RULE.id }),
      envWithToken(),
    );
    expect(aboveResult).toMatchObject({ ok: true, ownInfraSkipRule: "found" });
    expect(above.customDescriptions().slice(0, 3)).toEqual([
      "agency own infra",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      "doubleyoup-edge-block:1",
    ]);

    // A second sync with the same job writes nothing.
    above.writes = [];
    above.listWrites = [];
    const again = await actuateWafEdgeSync(
      validParams({ block: blockSiteEntry, lists: { block: ["192.0.2.1"] }, ownInfraSkipRuleId: SKIP_RULE.id }),
      envWithToken(),
    );
    expect(again).toMatchObject({ ok: true, ownInfraSkipRule: "found" });
    expect(above.writes).toEqual([]);
    expect(above.listWrites).toEqual([]);
  });

  it("D10: an existing list rule moves directly after the skip rule once the job names it", async () => {
    const fake = await settledZone([SKIP_RULE]);
    const result = await actuateWafEdgeSync(
      validParams({ lists: { block: ["192.0.2.1"], challenge: ["2001:db8::1"] }, ownInfraSkipRuleId: SKIP_RULE.id }),
      envWithToken(),
    );
    expect(result).toMatchObject({ ok: true, ownInfraSkipRule: "found" });
    const descriptions = fake.customDescriptions();
    const skipIndex = descriptions.indexOf("agency own infra");
    expect(descriptions.slice(skipIndex + 1, skipIndex + 3)).toEqual([
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
    ]);
    expect(fake.listWrites).toEqual([]);
  });

  it("D4: list rules, block chunks and challenge chunks all carry the bot guard; a second sync writes nothing", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const job = validParams({ block: blockSiteEntry, challenge: challengeSiteEntry, lists: { block: ["192.0.2.1"], challenge: [] } });
    const first = await actuateWafEdgeSync(job, envWithToken());
    expect(first).toMatchObject({ ok: true, botGuard: true });
    const banRules = (fake.customRules ?? []).filter(
      (rule) => rule.description?.startsWith("doubleyoup-edge-block:") ||
        rule.description?.startsWith("doubleyoup-edge-challenge:") ||
        rule.description?.startsWith("doubleyoup-edge-list-"),
    );
    expect(banRules.map((rule) => rule.description).sort()).toEqual([
      "doubleyoup-edge-block:1",
      "doubleyoup-edge-challenge:1",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
    ]);
    for (const rule of banRules) {
      expect(rule.expression?.endsWith(") and not cf.client.bot")).toBe(true);
    }
    expect(fake.customRules?.find((rule) => rule.description === EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression).toBe(
      buildEdgeListRule("block").expression,
    );
    fake.writes = [];
    fake.listWrites = [];
    const second = await actuateWafEdgeSync(job, envWithToken());
    expect(second).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect(fake.writes).toEqual([]);
    expect(fake.listWrites).toEqual([]);
  });

  it("D4: a chunk written before the guard is rewritten once at the first sync, then never again", async () => {
    const clause = siteIpClause("192.0.2.7", ["a.example.com"]);
    const unguarded = buildEdgeChunkRule("block", 1, [clause]);
    const fake = new FakeCloudflare([
      { id: "c1", ...unguarded, expression: withoutGuardForTest(unguarded.expression) } as FakeRule,
      ...baselineRulesInOrder(),
    ]).install();
    const first = await actuateWafEdgeSync(validParams({ block: blockSiteEntry }), envWithToken());
    expect(first).toMatchObject({ ok: true, patched: ["doubleyoup-edge-block:1"] });
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-edge-block:1"]);
    expect(fake.customRules?.find((rule) => rule.id === "c1")?.expression).toBe(unguarded.expression);
    fake.writes = [];
    const second = await actuateWafEdgeSync(validParams({ block: blockSiteEntry }), envWithToken());
    expect(second.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });
});

// ── the ASN challenge rule (doubleyoup#903, mode 3) ──────────────────────────────────────

describe("waf-edge-sync: ASN challenge rule (doubleyoup#903)", () => {
  const SKIP_RULE: FakeRule = {
    id: "own-infra-skip",
    description: "agency own infra",
    expression: "ip.src in {192.0.2.200}",
    action: "skip",
    enabled: true,
    action_parameters: { ruleset: "current" },
  };
  const blockSiteEntry = [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }];

  function asnRuleOf(fake: FakeCloudflare): FakeRule | undefined {
    return fake.customRules?.find((rule) => rule.description === EDGE_ASN_CHALLENGE_RULE_DESCRIPTION);
  }

  /** The zone after a first sync with the ASN rule, so a test can start from a settled state. */
  async function settledZone(asns: number[]): Promise<FakeCloudflare> {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const first = await actuateWafEdgeSync(validParams({ asnChallenge: asns }), envWithToken());
    expect(first.ok).toBe(true);
    fake.writes = [];
    fake.listWrites = [];
    fake.requests = [];
    return fake;
  }

  it("params: accepts an ascending list and an empty array; absent stays absent", () => {
    const accepted = validateWafEdgeSyncParams(rawParams({ asnChallenge: [64496, 64511, 4200000000] }));
    expect(accepted.ok).toBe(true);
    if (accepted.ok) {
      expect(accepted.params.asnChallenge).toEqual([64496, 64511, 4200000000]);
    }
    const empty = validateWafEdgeSyncParams(rawParams({ asnChallenge: [] }));
    expect(empty.ok && empty.params.asnChallenge).toEqual([]);
    const absent = validateWafEdgeSyncParams(rawParams());
    expect(absent.ok && "asnChallenge" in absent.params).toBe(false);
  });

  it("params: refuses unsorted, duplicate, over-100 and non-ASN values", () => {
    expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: [64511, 64496] }))).toMatchObject({ ok: false });
    expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: [64496, 64496] }))).toMatchObject({ ok: false });
    const hundredOne = Array.from({ length: 101 }, (_, index) => 64496 + index);
    expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: hundredOne }))).toMatchObject({ ok: false });
    const hundred = Array.from({ length: 100 }, (_, index) => 64496 + index);
    expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: hundred })).ok).toBe(true);
    for (const bad of [0, -1, 1.5, "64496", 4294967296]) {
      expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: [bad] }))).toMatchObject({ ok: false });
    }
    expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: "64496" }))).toMatchObject({ ok: false });
  });

  it("params: refuses each shared relay ASN with a clear reason", () => {
    for (const relayAsn of [13335, 36183, 54113]) {
      const verdict = validateWafEdgeSyncParams(rawParams({ asnChallenge: [64496, relayAsn] }));
      expect(verdict).toMatchObject({ ok: false });
      if (!verdict.ok) {
        expect(verdict.reason).toContain(`AS${relayAsn}`);
        expect(verdict.reason).toContain("shared relay");
      }
    }
  });

  it("a valid list renders ONE managed_challenge rule with the bot guard, before the chunks", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(validParams({ block: blockSiteEntry, asnChallenge: [64496, 64511] }), envWithToken());
    expect(result).toMatchObject({ ok: true, botGuard: true });
    const asnRules = (fake.customRules ?? []).filter((rule) => rule.description === EDGE_ASN_CHALLENGE_RULE_DESCRIPTION);
    expect(asnRules).toHaveLength(1);
    expect(asnRules[0]).toMatchObject({
      expression: "(ip.src.asnum in {64496 64511}) and not cf.client.bot",
      action: "managed_challenge",
      enabled: true,
    });
    expect(asnRules[0]?.expression).toBe(withBotGuard("ip.src.asnum in {64496 64511}"));
    expect(fake.customDescriptions().slice(0, 2)).toEqual([EDGE_ASN_CHALLENGE_RULE_DESCRIPTION, "doubleyoup-edge-block:1"]);
    expect(classifyWafRuleDescription(EDGE_ASN_CHALLENGE_RULE_DESCRIPTION)).toEqual({ owner: "baseline" });
  });

  it("order: skip rule -> list rules -> ASN rule -> chunks, and the skip rule is never written", async () => {
    const fake = new FakeCloudflare([SKIP_RULE, ...baselineRulesInOrder()]).install();
    const result = await actuateWafEdgeSync(
      validParams({
        block: blockSiteEntry,
        lists: { block: ["192.0.2.1"], challenge: ["2001:db8::1"] },
        asnChallenge: [64496],
        ownInfraSkipRuleId: SKIP_RULE.id,
      }),
      envWithToken(),
    );
    expect(result).toMatchObject({ ok: true, ownInfraSkipRule: "found" });
    expect(fake.customDescriptions().slice(0, 5)).toEqual([
      "agency own infra",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
      EDGE_ASN_CHALLENGE_RULE_DESCRIPTION,
      "doubleyoup-edge-block:1",
    ]);
    expect(fake.writes.some((write) => write.description === "agency own infra")).toBe(false);
  });

  it("a no-change sync makes no writes; a changed list is one patch of the same rule", async () => {
    const fake = await settledZone([64496]);
    const again = await actuateWafEdgeSync(validParams({ asnChallenge: [64496] }), envWithToken());
    expect(again).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect(fake.writes).toEqual([]);

    const changed = await actuateWafEdgeSync(validParams({ asnChallenge: [64496, 64500] }), envWithToken());
    expect(changed).toMatchObject({ ok: true, created: [], patched: [EDGE_ASN_CHALLENGE_RULE_DESCRIPTION], deleted: [] });
    expect(writeLog(fake)).toEqual([`PATCH ${EDGE_ASN_CHALLENGE_RULE_DESCRIPTION}`]);
    expect(asnRuleOf(fake)?.expression).toBe(buildEdgeAsnChallengeRule([64496, 64500]).expression);
  });

  it("an empty array removes the rule, and a second empty sync writes nothing", async () => {
    const fake = await settledZone([64496]);
    const emptied = await actuateWafEdgeSync(validParams({ asnChallenge: [] }), envWithToken());
    expect(emptied).toMatchObject({ ok: true, created: [], patched: [], deleted: [EDGE_ASN_CHALLENGE_RULE_DESCRIPTION] });
    expect(writeLog(fake)).toEqual([`DELETE ${EDGE_ASN_CHALLENGE_RULE_DESCRIPTION}`]);
    expect(asnRuleOf(fake)).toBeUndefined();

    fake.writes = [];
    const again = await actuateWafEdgeSync(validParams({ asnChallenge: [] }), envWithToken());
    expect(again).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect(fake.writes).toEqual([]);
  });

  it("a job without the field leaves the rule alone and writes nothing", async () => {
    const fake = await settledZone([64496, 64511]);
    const ruleBefore = JSON.stringify(asnRuleOf(fake));
    const rulesBefore = fake.customDescriptions();
    const result = await actuateWafEdgeSync(validParams(), envWithToken());
    expect(result).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect(fake.writes).toEqual([]);
    expect(JSON.stringify(asnRuleOf(fake))).toBe(ruleBefore);
    expect(fake.customDescriptions()).toEqual(rulesBefore);
  });

  it("the ASN rule counts toward the custom-rule cap: refused before any write", async () => {
    // Pro allows 20; reservedSlots 3 leaves 17. 11 foreign + 6 baseline = 17, and the ASN rule makes 18.
    const foreign: FakeRule[] = Array.from({ length: 11 }, (_, index) => ({
      id: `f-${index}`,
      description: `agency-rule-${index}`,
      expression: `http.host eq "f${index}.example.com"`,
      action: "block",
      enabled: true,
    }));
    const fake = new FakeCloudflare([...foreign, ...baselineRulesInOrder()]).install();
    const result = await actuateWafEdgeSync(validParams({ asnChallenge: [64496] }), envWithToken());
    expect(result).toMatchObject({ ok: false, code: "capExceeded" });
    expect(fake.writes).toEqual([]);
    expect(asnRuleOf(fake)).toBeUndefined();
  });
});

/** A chunk expression as it was before the bot guard (D4): the guard's wrapper removed. */
function withoutGuardForTest(guarded: string): string {
  const suffix = ") and not cf.client.bot";
  expect(guarded.startsWith("(") && guarded.endsWith(suffix)).toBe(true);
  return guarded.slice(1, guarded.length - suffix.length);
}

describe("waf-edge-sync: wp-admin exceptions (agency-orchestrator#176)", () => {
  const CLAUSE = " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";

  /** The agency's own list, as the agency created it in the dashboard (items it edits itself). */
  function agencyList(kind = "ip", ips: string[] = ["198.51.100.4"]): FakeList {
    return {
      id: "agency-wpadmin-list",
      name: "doubleyoup_wpadmin_allow_ips",
      kind,
      description: "agency office IPs",
      items: ips.map((ip, index) => ({ id: `agency-item-${index}`, ip })),
    };
  }

  function wpAdminExpressionOf(fake: FakeCloudflare): string | undefined {
    return fake.customRules?.find((rule) => rule.description === WAF_WPADMIN_GEO_DESCRIPTION)?.expression;
  }

  it("validates baseline.wpAdminCountryAdditions like waf-rule-upsert: absent and [] are none, bad input is refused", () => {
    const baseline = rawParams().baseline as Record<string, unknown>;
    const withAdditions = (wpAdminCountryAdditions: unknown) =>
      validateWafEdgeSyncParams(rawParams({ baseline: { ...baseline, wpAdminCountryAdditions } }));
    expect(withAdditions([])).toEqual(validateWafEdgeSyncParams(rawParams()));
    const valid = withAdditions(["DE", "JP"]);
    if (!valid.ok) throw new Error(valid.reason);
    expect(valid.params.baseline.wpAdminCountryAdditions).toEqual(["DE", "JP"]);
    for (const value of [["de"], ["ZZ"], ["JP", "DE"], ["DE", "DE"], ["RU"], ["CN"], ["KP"], "DE", [" DE"]]) {
      const verdict = withAdditions(value);
      expect(verdict.ok, JSON.stringify(value)).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(/baseline\.wpAdminCountryAdditions/);
    }
    const twentyOne = ["AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG"];
    expect(withAdditions(twentyOne.slice(0, 20)).ok).toBe(true);
    expect(withAdditions(twentyOne).ok).toBe(false);
  });

  it("no additions and no list: the wp-admin rule stays byte-identical and the result says missing", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(validParams(), envWithToken());
    expect(result).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect((result as { wpAdminIpList: unknown }).wpAdminIpList).toEqual({ name: "doubleyoup_wpadmin_allow_ips", state: "missing" });
    expect(fake.writes).toEqual([]);
    expect(wpAdminExpressionOf(fake)).toBe(baselineBodies().wpadmin.expression);
  });

  // agency-orchestrator#206: with the list, every rule of ours that tests a visitor exempts the listed
  // IPs, so the list's arrival patches each of them once. The exec skip rule (a skip) is unchanged.
  const WRITES_WHEN_THE_LIST_APPEARS = [
    `PATCH ${WAF_COUNTRY_BLOCK_DESCRIPTION}`,
    `PATCH ${WAF_WPADMIN_GEO_DESCRIPTION}`,
    `PATCH ${WAF_XMLRPC_DESCRIPTION}`,
    `PATCH ${WAF_LOGIN_GATE_DESCRIPTION}`,
    `PATCH ${WAF_FRONTEND_GEO_DESCRIPTION}`,
  ];

  it("a present list (also an empty one) is referenced by one patch of each visitor rule; its items are never read", async () => {
    for (const items of [["198.51.100.4"], []]) {
      vi.restoreAllMocks();
      const fake = new FakeCloudflare(baselineRulesInOrder()).install();
      fake.lists = [agencyList("ip", items)];
      const result = await actuateWafEdgeSync(validParams(), envWithToken());
      expect(result).toMatchObject({ ok: true, created: [], deleted: [] });
      expect((result as { wpAdminIpList: unknown }).wpAdminIpList).toEqual({ name: "doubleyoup_wpadmin_allow_ips", state: "referenced" });
      expect(JSON.stringify(result)).not.toContain("198.51.100.4");
      expect(fake.writes.map((write) => `${write.method} ${write.description}`)).toEqual(WRITES_WHEN_THE_LIST_APPEARS);
      expect(wpAdminExpressionOf(fake)).toBe(`${baselineBodies().wpadmin.expression}${CLAUSE}`);
      const skipRule = fake.customRules?.find((rule) => rule.description === WAF_EXEC_SKIP_DESCRIPTION);
      expect(skipRule?.expression).toBe(baselineBodies().skip.expression);
      // The agency's list is untouched and its items endpoint is never called.
      expect(fake.listWrites).toEqual([]);
      expect(fake.lists[0]?.items.map((item) => item.ip)).toEqual(items);
      expect(fake.requests.filter((request) => request.includes("/items"))).toEqual([]);
      expect(fake.requests.filter((request) => request.includes("/rules/lists"))).toEqual([
        `GET /client/v4/accounts/${FAKE_ACCOUNT_ID}/rules/lists`,
      ]);
    }
  });

  it("additions extend ONLY the wp-admin allow-list, after the baseline countries; the other rules only gain the exemption", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    fake.lists = [agencyList()];
    const baseline = rawParams().baseline as Record<string, unknown>;
    const result = await actuateWafEdgeSync(
      validParams({ baseline: { ...baseline, wpAdminCountryAdditions: ["DE", "IN", "SG"] } }),
      envWithToken(),
    );
    expect(result).toMatchObject({ ok: true, created: [], deleted: [] });
    expect(fake.writes.map((write) => `${write.method} ${write.description}`)).toEqual(WRITES_WHEN_THE_LIST_APPEARS);
    expect(wpAdminExpressionOf(fake)).toBe(
      '(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ' +
        'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}) ' +
        'and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN" "DE" "SG"}) ' +
        "and not (ip.src in $doubleyoup_wpadmin_allow_ips)",
    );
    // The other rules keep their text and only gain the exemption (the skip rule not even that).
    const others = baselineRulesInOrder().filter((rule) => rule.description !== WAF_WPADMIN_GEO_DESCRIPTION);
    for (const rule of others) {
      const live = fake.customRules?.find((candidate) => candidate.id === rule.id);
      if (rule.description === WAF_EXEC_SKIP_DESCRIPTION) {
        expect(live).toEqual(rule);
        continue;
      }
      // The login gate's surface is an `or`, so it is grouped before the exemption is added.
      let expectedExpression = `${rule.expression}${CLAUSE}`;
      if (rule.description === WAF_LOGIN_GATE_DESCRIPTION) {
        expectedExpression = `(${rule.expression})${CLAUSE}`;
      }
      expect(live).toEqual({ ...rule, expression: expectedExpression });
    }
  });

  it("the agency's list stays out of the ban-list reconcile: a lists sync creates and fills only the platform lists", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    fake.lists = [agencyList()];
    const result = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"], challenge: [] } }), envWithToken());
    expect(result.ok).toBe(true);
    expect(fake.listWrites.every((write) => !write.includes("doubleyoup_wpadmin_allow_ips"))).toBe(true);
    expect(fake.lists.find((list) => list.name === "doubleyoup_wpadmin_allow_ips")).toEqual(agencyList());
    expect(fake.requests.filter((request) => request.includes("agency-wpadmin-list"))).toEqual([]);
  });

  it("refuses before ANY rule or list write when the lists read is denied, failed, malformed, incomplete or ambiguous", async () => {
    const cases: Array<{ setUp: (fake: FakeCloudflare) => void; code: string; detail: RegExp }> = [
      { setUp: (fake) => (fake.denyListCalls = true), code: "token-scope-missing", detail: /Account Filter Lists Read/ },
      {
        setUp: (fake) => (fake.respondInstead = (method, path) => (path.endsWith("/rules/lists") ? jsonResponse({ success: false }, 500) : null)),
        code: "cloudflare",
        detail: /HTTP 500/,
      },
      {
        setUp: (fake) =>
          (fake.respondInstead = (method, path) => (path.endsWith("/rules/lists") ? jsonResponse({ success: true, result: null }) : null)),
        code: "cloudflare",
        detail: /unexpected shape/,
      },
      {
        setUp: (fake) =>
          (fake.respondInstead = (method, path) =>
            path.endsWith("/rules/lists") ? jsonResponse({ success: true, result: [], result_info: { cursors: { after: "c2" } } }) : null),
        code: "cloudflare",
        detail: /only part/,
      },
      {
        setUp: (fake) =>
          (fake.respondInstead = (method, path) =>
            path.endsWith("/rules/lists") ? jsonResponse({ success: true, result: [], result_info: { total_count: 1 } }) : null),
        code: "cloudflare",
        detail: /only part/,
      },
      { setUp: (fake) => (fake.lists = [agencyList("hostname")]), code: "invalid", detail: /is not an IP list/ },
      { setUp: (fake) => (fake.lists = [agencyList(), { ...agencyList(), id: "second" }]), code: "invalid", detail: /refusing to guess/ },
    ];
    for (const testCase of cases) {
      vi.restoreAllMocks();
      const fake = new FakeCloudflare(agencyRulesOnly()).install();
      testCase.setUp(fake);
      const result = await actuateWafEdgeSync(validParams({ lists: { block: ["192.0.2.1"] } }), envWithToken());
      expect(result).toMatchObject({ ok: false, code: testCase.code });
      expect((result as { detail: string }).detail).toMatch(/refusing to change anything/);
      expect((result as { detail: string }).detail).toMatch(testCase.detail);
      expect(fake.writes).toEqual([]);
      expect(fake.listWrites).toEqual([]);
      expect(fake.requests.filter((request) => request.includes("/items"))).toEqual([]);
    }
  });
});

describe("waf-edge-sync: Worker-built per-site exceptions (hub planning/57 §9.2, §9.3, §11.2)", () => {
  function baselineWith(extra: Record<string, unknown>): Record<string, unknown> {
    return { ...(rawParams().baseline as object), ...extra };
  }

  function refusalFor(overrides: Record<string, unknown>): string {
    const verdict = validateWafEdgeSyncParams(rawParams(overrides));
    if (verdict.ok) throw new Error("expected a refusal");
    return verdict.reason;
  }

  it("an old job (no new key) validates to the same params and builds byte-identical rules", () => {
    const params = validParams();
    expect("xmlrpcAllowHosts" in params.baseline).toBe(false);
    expect("siteCountryExceptions" in params.baseline).toBe(false);
    expect(buildXmlrpcRule(true).expression).toBe('http.request.uri.path eq "/xmlrpc.php"');
    expect(buildCheckedXmlrpcRule(true, [])).toEqual({ ok: true, rule: buildXmlrpcRule(true) });
    const withoutKey = buildEdgeWafRules({ zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS });
    const withEmpty = buildEdgeWafRules({
      zone: ZONE,
      enabled: true,
      excludedHosts: EXCLUDED_HOSTS,
      agentHosts: AGENT_HOSTS,
      siteCountryExceptions: [],
    });
    expect(withEmpty).toEqual(withoutKey);
  });

  it("xmlrpcAllowHosts: renders the per-host exception in the signed order", () => {
    const params = validParams({ baseline: baselineWith({ xmlrpcAllowHosts: ["a.example.com", "example.com"] }) });
    expect(params.baseline.xmlrpcAllowHosts).toEqual(["a.example.com", "example.com"]);
    expect(wafXmlrpcExpression(["a.example.com", "example.com"])).toBe(
      'http.request.uri.path eq "/xmlrpc.php" and not lower(http.host) in {"a.example.com" "example.com"}',
    );
  });

  it("xmlrpcAllowHosts: refuses a bad list (shape, size, order, case, foreign host)", () => {
    const cases: Array<{ value: unknown; reason: RegExp }> = [
      { value: [], reason: /1-50 lowercase hostnames/ },
      { value: "a.example.com", reason: /1-50 lowercase hostnames/ },
      { value: longHosts("x", 51, 20), reason: /1-50 lowercase hostnames/ },
      { value: ["A.example.com"], reason: /must be a lowercase hostname/ },
      { value: ['a.example.com" or true or "'], reason: /must be a lowercase hostname/ },
      { value: ["b.example.com", "a.example.com"], reason: /strictly ascending/ },
      { value: ["a.example.com", "a.example.com"], reason: /strictly ascending/ },
      { value: ["shop.other.org"], reason: /not the zone apex or inside the zone/ },
    ];
    for (const testCase of cases) {
      expect(refusalFor({ baseline: baselineWith({ xmlrpcAllowHosts: testCase.value }) })).toMatch(testCase.reason);
    }
    // A customHostnames entry outside the zone is one of the zone's own sites: allowed.
    const custom = validParams({
      baseline: baselineWith({
        excludedHosts: [...EXCLUDED_HOSTS, "shop.other.org"],
        customHostnames: ["shop.other.org"],
        xmlrpcAllowHosts: ["shop.other.org"],
      }),
    });
    expect(custom.baseline.xmlrpcAllowHosts).toEqual(["shop.other.org"]);
  });

  it("xmlrpcAllowHosts: an expression over 4096 characters is refused (code invalid) with nothing written", async () => {
    // Each host is a label chain under the zone (a DNS label is at most 63 characters).
    const label = "x".repeat(60);
    const hosts = Array.from({ length: 25 }, (_unused, index) => `h${index}.${label}.${label}.${label}.${ZONE}`).sort();
    const params = validParams({ baseline: baselineWith({ xmlrpcAllowHosts: hosts }) });
    expect(wafXmlrpcExpression(hosts).length).toBeGreaterThan(WAF_EXPRESSION_MAX_LENGTH);
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(params, envWithToken());
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.code).toBe("invalid");
    expect(result.detail).toMatch(/doubleyoup-xmlrpc" would be \d+ characters/);
    expect(writeLog(fake)).toEqual([]);
  });

  it("xmlrpcAllowHosts: a run patches only the xmlrpc rule with the Worker-built text", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(
      validParams({ baseline: baselineWith({ xmlrpcAllowHosts: ["a.example.com"] }) }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-xmlrpc"]);
    expect(fake.customRules?.find((rule) => rule.id === "b-xmlrpc")).toMatchObject({
      enabled: true,
      expression: wafXmlrpcExpression(["a.example.com"]),
    });
  });

  const EXCEPTIONS = [
    { host: "a.example.com", rule: "frontend", countries: ["DE", "ES"] },
    { host: "a.example.com", rule: "wpadmin", countries: ["DE"] },
    { host: "b.example.com", rule: "wpadmin", countries: ["BR"] },
  ];

  it("siteCountryExceptions: appends one clause per entry to the geo rule it names, after the existing exemptions", () => {
    const params = validParams({ baseline: baselineWith({ siteCountryExceptions: EXCEPTIONS }) });
    expect(params.baseline.siteCountryExceptions).toEqual(EXCEPTIONS);
    const plain = buildEdgeWafRules({ zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS });
    const withExceptions = buildEdgeWafRules({
      zone: ZONE,
      enabled: true,
      excludedHosts: EXCLUDED_HOSTS,
      agentHosts: AGENT_HOSTS,
      siteCountryExceptions: params.baseline.siteCountryExceptions,
    });
    if (!plain.ok || !withExceptions.ok) throw new Error("build failed");
    expect(withExceptions.rules.frontendGeo.expression).toBe(
      plain.rules.frontendGeo.expression +
        ' and not (lower(http.host) eq "a.example.com" and ip.geoip.country in {"DE" "ES"})',
    );
    expect(withExceptions.rules.wpAdminGeo.expression).toBe(
      plain.rules.wpAdminGeo.expression +
        ' and not (lower(http.host) eq "a.example.com" and ip.geoip.country in {"DE"})' +
        ' and not (lower(http.host) eq "b.example.com" and ip.geoip.country in {"BR"})',
    );
    // The other rules are untouched.
    expect(withExceptions.rules.countryBlock).toEqual(plain.rules.countryBlock);
    expect(withExceptions.rules.loginGate).toEqual(plain.rules.loginGate);
    expect(withExceptions.rules.execSkip).toEqual(plain.rules.execSkip);
  });

  it("siteCountryExceptions: refuses a bad entry", () => {
    const one = { host: "a.example.com", rule: "frontend", countries: ["DE"] };
    const cases: Array<{ value: unknown; reason: RegExp }> = [
      { value: [], reason: /1-40 entries/ },
      { value: Array.from({ length: 41 }, () => one), reason: /1-40 entries/ },
      { value: ["a.example.com"], reason: /must be a JSON object/ },
      { value: [{ ...one, expression: "true" }], reason: /unknown key "expression"/ },
      { value: [{ ...one, host: "A.example.com" }], reason: /\.host must be a lowercase hostname/ },
      { value: [{ ...one, host: "shop.other.org" }], reason: /not the zone apex or inside the zone/ },
      { value: [{ ...one, host: "host.example.com" }], reason: /is in baseline\.excludedHosts/ },
      { value: [{ ...one, rule: "login" }], reason: /\.rule must be "frontend" or "wpadmin"/ },
      { value: [{ ...one, countries: [] }], reason: /1-5 ISO 3166-1/ },
      { value: [{ ...one, countries: ["AT", "BE", "CH", "DE", "ES", "FR"] }], reason: /1-5 ISO 3166-1/ },
      { value: [{ ...one, countries: ["XX"] }], reason: /not a known upper-case ISO/ },
      { value: [{ ...one, countries: ["de"] }], reason: /not a known upper-case ISO/ },
      { value: [{ ...one, countries: ["RU"] }], reason: /blocked outright by the baseline/ },
      { value: [{ ...one, countries: ["ES", "DE"] }], reason: /strictly ascending/ },
      { value: [one, one], reason: /strictly ascending by host, then by rule/ },
      { value: [{ ...one, rule: "wpadmin" }, one], reason: /strictly ascending by host, then by rule/ },
      { value: [{ ...one, host: "b.example.com" }, one], reason: /strictly ascending by host, then by rule/ },
    ];
    for (const testCase of cases) {
      expect(refusalFor({ baseline: baselineWith({ siteCountryExceptions: testCase.value }) })).toMatch(testCase.reason);
    }
  });

  it("siteCountryExceptions: a geo rule over 4096 characters is refused (code invalid) with nothing written", async () => {
    const label = "y".repeat(60);
    const hosts = Array.from({ length: 14 }, (_unused, index) => `h${index}.${label}.${label}.${label}.${ZONE}`).sort();
    const exceptions = hosts.map((host) => ({ host, rule: "wpadmin", countries: ["AT", "BE", "DE", "ES", "FR"] }));
    const params = validParams({ baseline: baselineWith({ siteCountryExceptions: exceptions }) });
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(params, envWithToken());
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.code).toBe("invalid");
    expect(result.detail).toMatch(/doubleyoup-wpadmin-geo/);
    expect(result.detail).toMatch(/site country exceptions/);
    expect(writeLog(fake)).toEqual([]);
  });

  it("siteCountryExceptions: a run patches only the geo rules it touches", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(
      validParams({ baseline: baselineWith({ siteCountryExceptions: [EXCEPTIONS[0]] }) }),
      envWithToken(),
    );
    if (!result.ok) throw new Error(result.detail);
    expect(writeLog(fake)).toEqual(["PATCH doubleyoup-frontend-geo"]);
  });

  it("countries (block entry): renders one canonical site country deny clause that round-trips through a chunk", () => {
    const built = buildEdgeClauses(
      [{ hosts: ["b.example.com", "a.example.com"], ips: [], uas: [], countries: ["IN", "BR"], all: false }],
      EXCLUDED_HOSTS,
    );
    expect(built).toEqual({
      ok: true,
      clauses: ['(ip.geoip.country in {"BR" "IN"} and lower(http.host) in {"a.example.com" "b.example.com"})'],
    });
    if (!built.ok) throw new Error(built.reason);
    expect(isCanonicalEdgeClause(built.clauses[0] as string)).toBe(true);
    expect(splitChunkExpression(joinChunkClauses(built.clauses))).toEqual(built.clauses);
    // A free-form text in the country slot is not canonical, so a hand-edited chunk is rewritten.
    expect(isCanonicalEdgeClause('(ip.geoip.country in {"BR" or true} and lower(http.host) in {"a.example.com"})')).toBe(false);
  });

  it("countries (block entry): validates and reaches the block chunk; refused on challenge, globally or mixed", async () => {
    const entry = { key: "siteacountry", hosts: ["a.example.com"], ips: [], uas: [], countries: ["BR", "IN"] };
    const params = validParams({ block: [entry] });
    expect(params.block[0]?.countries).toEqual(["BR", "IN"]);
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(params, envWithToken());
    if (!result.ok) throw new Error(result.detail);
    const block = fake.customRules?.find((rule) => rule.description === "doubleyoup-edge-block:1");
    expect(block?.expression).toContain('(ip.geoip.country in {"BR" "IN"} and lower(http.host) in {"a.example.com"})');

    const cases: Array<{ overrides: Record<string, unknown>; reason: RegExp }> = [
      { overrides: { challenge: [entry] }, reason: /unknown key "countries"/ },
      { overrides: { block: [{ ...entry, hosts: [] }] }, reason: /countries needs at least one host/ },
      { overrides: { block: [{ ...entry, ips: ["192.0.2.1"] }] }, reason: /countries cannot be combined/ },
      { overrides: { block: [{ ...entry, countriesNotIn: ["AU"] }] }, reason: /countries cannot be combined/ },
      { overrides: { block: [{ ...entry, countries: [] }] }, reason: /countries/ },
      { overrides: { block: [{ ...entry, countries: ["IN", "BR"] }] }, reason: /strictly ascending/ },
      { overrides: { block: [{ ...entry, countries: ["XX"] }] }, reason: /countries/ },
    ];
    for (const testCase of cases) {
      const verdict = validateWafEdgeSyncParams(rawParams(testCase.overrides));
      expect(verdict.ok, JSON.stringify(testCase.overrides)).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(testCase.reason);
    }
  });

  it("GET /health advertises the exact key lists the validator accepts", async () => {
    const response = await worker.fetch(new Request("https://orchestrator.example.com/health"), envWithToken());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { baselineKeys: string[]; blockEntryKeys: string[] };
    expect(body.baselineKeys).toContain("xmlrpcAllowHosts");
    expect(body.baselineKeys).toContain("siteCountryExceptions");
    expect(body.baselineKeys).toContain("wpAdminCountryAdditions");
    expect(body.blockEntryKeys).toContain("countries");
    expect(body.blockEntryKeys).toContain("countriesNotIn");
  });
});

// ── the agency IP list exempts every rule (agency-orchestrator#206) ───────────────────

describe("waf-edge-sync: the agency IP list exempts every rule (agency-orchestrator#206)", () => {
  const EXEMPTION = " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";
  const THRESHOLDS = { requests: 600, periodSeconds: 60, mitigationSeconds: 600 };
  const RATE_LIMIT_ON = { enabled: true, origin: THRESHOLDS, expensive: THRESHOLDS };
  const MANAGED_ON = { ...(rawParams().baseline as object), includeManagedRuleset: true };
  const hosts = ["shop.example.org"];
  const ban = (ip: string) => ({ key: `b${ip.replace(/[^0-9]/g, "")}`, hosts, ips: [ip], uas: [] });

  function agencyIpList(): FakeList {
    return { id: "agency-wpadmin-list", name: "doubleyoup_wpadmin_allow_ips", kind: "ip", description: "agency office IPs", items: [] };
  }

  function ruleOf(rules: FakeRule[] | null, description: string): FakeRule | undefined {
    return (rules ?? []).find((rule) => rule.description === description);
  }

  it("every builder: the list missing gives the old text exactly; the list referenced adds the exemption once, at the end", () => {
    const pairs: Array<[string, string]> = [
      [buildEdgeListRule("block").expression, buildEdgeListRule("block", true).expression],
      [buildEdgeListRule("challenge").expression, buildEdgeListRule("challenge", true).expression],
      [buildEdgeAsnChallengeRule([64500, 64501]).expression, buildEdgeAsnChallengeRule([64500, 64501], false, true).expression],
      [buildXmlrpcRule(true).expression, buildXmlrpcRule(true, [], true).expression],
      [buildXmlrpcRule(true, ["shop.example.org"]).expression, buildXmlrpcRule(true, ["shop.example.org"], true).expression],
      [
        buildEdgeChunkRule("block", 1, [siteIpClause("192.0.2.1", hosts)]).expression,
        buildEdgeChunkRule("block", 1, [siteIpClause("192.0.2.1", hosts)], true).expression,
      ],
      [managedRulesetExecuteExpression(), managedRulesetExecuteExpression(true)],
      [buildManagedRulesetExecuteRule().expression as string, buildManagedRulesetExecuteRule(true).expression as string],
    ];
    for (const [missing, referenced] of pairs) {
      expect(missing).not.toContain("doubleyoup_wpadmin_allow_ips");
      expect(referenced).toBe(`${missing}${EXEMPTION}`);
    }
    // The pinned old texts are unchanged.
    expect(managedRulesetExecuteExpression()).toBe("true");
    expect(managedRulesetExecuteExpression(true)).toBe("true and not (ip.src in $doubleyoup_wpadmin_allow_ips)");
    expect(buildEdgeListRule("block").expression).toBe("(ip.src in $doubleyoup_ban_block) and not cf.client.bot");
    // The chunk carries the exemption AFTER the bot guard, and the parser reads its clauses either way.
    const clauses = [siteIpClause("192.0.2.1", hosts), siteIpClause("192.0.2.2", hosts)].sort();
    const exempted = buildEdgeChunkRule("block", 1, clauses, true).expression;
    expect(exempted).toBe(`${withBotGuard(joinChunkClauses(clauses))}${EXEMPTION}`);
    expect(splitChunkExpression(exempted)).toEqual(clauses);
    expect(splitChunkExpression(buildEdgeChunkRule("block", 1, clauses).expression)).toEqual(clauses);
    expect(withIpListExemption("x", false)).toBe("x");
    expect(withIpListExemption("x", true)).toBe(`x${EXEMPTION}`);
    // Probe paths: the same, and the rule is otherwise identical.
    const probeMissing = buildProbePathsRule(EXCLUDED_HOSTS, true);
    const probeReferenced = buildProbePathsRule(EXCLUDED_HOSTS, true, PROBE_PATH_PATTERNS, true);
    if (!probeMissing.ok || !probeReferenced.ok) throw new Error("probe-path rule did not build");
    expect(probeReferenced.rule).toEqual({ ...probeMissing.rule, expression: `${probeMissing.rule.expression}${EXEMPTION}` });
    // The baseline: four visitor rules gain the exemption (the login gate's `or` grouped first); the skip does not.
    const baseline = { zone: ZONE, enabled: true, excludedHosts: EXCLUDED_HOSTS, agentHosts: AGENT_HOSTS };
    const without = buildEdgeWafRules(baseline);
    const withList = buildEdgeWafRules({ ...baseline, wpAdminIpListReferenced: true });
    if (!without.ok || !withList.ok) throw new Error("baseline did not build");
    expect(withList.rules.countryBlock.expression).toBe(`${without.rules.countryBlock.expression}${EXEMPTION}`);
    expect(withList.rules.wpAdminGeo.expression).toBe(`${without.rules.wpAdminGeo.expression}${EXEMPTION}`);
    expect(withList.rules.loginGate.expression).toBe(`(${without.rules.loginGate.expression})${EXEMPTION}`);
    expect(withList.rules.frontendGeo.expression).toBe(`${without.rules.frontendGeo.expression}${EXEMPTION}`);
    expect(withList.rules.execSkip).toEqual(without.rules.execSkip);
  });

  it("the chunk budget counts the exemption: a clause that fits without the list is refused with it, before any write", async () => {
    expect(edgeChunkClauseBudget(false)).toBe(EDGE_CHUNK_CLAUSE_BUDGET);
    expect(edgeChunkClauseBudget(true)).toBe(EDGE_CHUNK_CLAUSE_BUDGET - EXEMPTION.length);
    // A full chunk at the list's budget, with the exemption, stays under Cloudflare's limit.
    expect(EDGE_CHUNK_MAX_LENGTH + EXEMPTION.length).toBeLessThan(WAF_EXPRESSION_MAX_LENGTH);

    // Find a global IP entry (full-length IPv6 addresses, about 40 characters each, so one step is
    // narrower than the 50-character gap) whose one clause lies between the two budgets.
    let entry: EdgeClauseEntry | null = null;
    for (let count = 1; count <= 100 && entry === null; count += 1) {
      const ips = Array.from({ length: count }, (_, index) => `2001:db8:aaaa:bbbb:cccc:dddd:eeee:${(0x1000 + index).toString(16)}`);
      const candidate: EdgeClauseEntry = { hosts: [], ips, uas: [], all: false };
      const built = buildEdgeClauses([candidate], EXCLUDED_HOSTS, [], 100_000);
      if (!built.ok || built.clauses.length !== 1) continue;
      const clauseLength = (built.clauses[0] as string).length;
      if (clauseLength > edgeChunkClauseBudget(true) && clauseLength <= edgeChunkClauseBudget(false)) entry = candidate;
    }
    if (entry === null) throw new Error("no fixture clause between the two budgets");
    expect(buildEdgeClauses([entry], EXCLUDED_HOSTS, [], edgeChunkClauseBudget(false)).ok).toBe(true);
    expect(buildEdgeClauses([entry], EXCLUDED_HOSTS, [], edgeChunkClauseBudget(true)).ok).toBe(false);

    const blockEntry = { key: "longips", hosts: [], ips: [...entry.ips], uas: [] };
    const missing = new FakeCloudflare(baselineRulesInOrder()).install();
    const accepted = await actuateWafEdgeSync(validParams({ block: [blockEntry] }), envWithToken());
    expect(accepted.ok).toBe(true);
    expect(writeLog(missing)).toEqual(["POST doubleyoup-edge-block:1"]);
    vi.restoreAllMocks();

    const referenced = new FakeCloudflare(baselineRulesInOrder()).install();
    referenced.lists = [agencyIpList()];
    const refused = await actuateWafEdgeSync(validParams({ block: [blockEntry] }), envWithToken());
    expect(refused).toMatchObject({ ok: false, code: "invalid" });
    expect(referenced.writes).toEqual([]);
  });

  it("packs chunks to the smaller budget when the list exists, and every packed chunk stays under the expression limit", () => {
    const clauses = Array.from({ length: 60 }, (_, index) => siteIpClause(`198.51.100.${index}`, longHosts("pack", 1, 200))).sort();
    const plansMissing = planStickyChunks([], clauses, edgeChunkClauseBudget(false));
    const plansReferenced = planStickyChunks([], clauses, edgeChunkClauseBudget(true));
    for (const plan of plansReferenced) {
      const expression = buildEdgeChunkRule("block", plan.chunkNumber, plan.finalClauses, true).expression;
      expect(expression.length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
    }
    for (const plan of plansMissing) {
      expect(buildEdgeChunkRule("block", plan.chunkNumber, plan.finalClauses).expression.length).toBeLessThanOrEqual(EDGE_CHUNK_MAX_LENGTH);
    }
    expect(plansReferenced.length).toBeGreaterThanOrEqual(plansMissing.length);
  });

  it("a list that appears rewrites every existing rule of ours once; the next run writes nothing; a list that goes rewrites them back", async () => {
    const params = validParams({ block: [ban("192.0.2.1")], lists: { block: ["192.0.2.5"], challenge: [] }, asnChallenge: [64500] });
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const before = await actuateWafEdgeSync(params, envWithToken());
    if (!before.ok) throw new Error(before.detail);
    const chunkBefore = ruleOf(fake.customRules, "doubleyoup-edge-block:1")?.expression ?? "";
    const listRuleBefore = ruleOf(fake.customRules, EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression ?? "";
    const asnBefore = ruleOf(fake.customRules, EDGE_ASN_CHALLENGE_RULE_DESCRIPTION)?.expression ?? "";
    expect(chunkBefore).not.toContain("doubleyoup_wpadmin_allow_ips");

    fake.lists.push(agencyIpList());
    fake.writes = [];
    const appeared = await actuateWafEdgeSync(params, envWithToken());
    if (!appeared.ok) throw new Error(appeared.detail);
    const patchedNow = fake.writes.filter((write) => write.phase === "custom" && write.method === "PATCH").map((write) => write.description);
    for (const description of [
      WAF_COUNTRY_BLOCK_DESCRIPTION,
      WAF_WPADMIN_GEO_DESCRIPTION,
      WAF_XMLRPC_DESCRIPTION,
      WAF_LOGIN_GATE_DESCRIPTION,
      WAF_FRONTEND_GEO_DESCRIPTION,
      "doubleyoup-edge-block:1",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_ASN_CHALLENGE_RULE_DESCRIPTION,
    ]) {
      expect(patchedNow).toContain(description);
    }
    expect(patchedNow).not.toContain(WAF_EXEC_SKIP_DESCRIPTION);
    expect(fake.writes.some((write) => write.method === "DELETE" || (write.phase === "custom" && write.method === "POST"))).toBe(false);
    expect(ruleOf(fake.customRules, "doubleyoup-edge-block:1")?.expression).toBe(`${chunkBefore}${EXEMPTION}`);
    expect(ruleOf(fake.customRules, EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression).toBe(`${listRuleBefore}${EXEMPTION}`);
    expect(ruleOf(fake.customRules, EDGE_ASN_CHALLENGE_RULE_DESCRIPTION)?.expression).toBe(`${asnBefore}${EXEMPTION}`);

    fake.writes = [];
    const steady = await actuateWafEdgeSync(params, envWithToken());
    expect(steady.ok).toBe(true);
    expect(fake.writes).toEqual([]);

    fake.lists = fake.lists.filter((list) => list.name !== "doubleyoup_wpadmin_allow_ips");
    const gone = await actuateWafEdgeSync(params, envWithToken());
    expect(gone.ok).toBe(true);
    expect(ruleOf(fake.customRules, "doubleyoup-edge-block:1")?.expression).toBe(chunkBefore);
    expect(ruleOf(fake.customRules, EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression).toBe(listRuleBefore);
    expect(fake.customRules?.some((rule) => (rule.expression ?? "").includes("doubleyoup_wpadmin_allow_ips"))).toBe(false);
  });

  it("our managed execute rule gains the exemption and keeps the agency's overrides; another owner's execute rule is never written", async () => {
    const overrides = { id: CLOUDFLARE_MANAGED_RULESET_ID, overrides: { rules: [{ id: "rule-x", action: "log" }] } };
    const fake = new FakeCloudflare(baselineRulesInOrder());
    fake.plan = "business";
    fake.lists = [agencyIpList()];
    fake.managedRules = [
      { id: "m1", description: MANAGED_RULESET_RULE_DESCRIPTION, expression: "true", action: "execute", action_parameters: overrides, enabled: true },
    ];
    fake.install();
    const result = await actuateWafEdgeSync(validParams({ baseline: MANAGED_ON }), envWithToken());
    if (!result.ok) throw new Error(result.detail);
    expect(result.managedRuleset).toBe("already-deployed");
    expect(fake.writes.filter((write) => write.phase === "managed").map((write) => `${write.method} ${write.description}`)).toEqual([
      `PATCH ${MANAGED_RULESET_RULE_DESCRIPTION}`,
    ]);
    expect(fake.managedRules?.[0]).toMatchObject({
      expression: "true and not (ip.src in $doubleyoup_wpadmin_allow_ips)",
      action: "execute",
      action_parameters: overrides,
      enabled: true,
    });
    fake.writes = [];
    await actuateWafEdgeSync(validParams({ baseline: MANAGED_ON }), envWithToken());
    expect(fake.writes).toEqual([]);
    // The list goes: back to `true`, overrides still kept.
    fake.lists = [];
    await actuateWafEdgeSync(validParams({ baseline: MANAGED_ON }), envWithToken());
    expect(fake.managedRules?.[0]).toMatchObject({ expression: "true", action_parameters: overrides, enabled: true });
    vi.restoreAllMocks();

    // A new rule is created with the exemption.
    const fresh = new FakeCloudflare(baselineRulesInOrder());
    fresh.plan = "business";
    fresh.lists = [agencyIpList()];
    fresh.managedRules = [];
    fresh.install();
    const created = await actuateWafEdgeSync(validParams({ baseline: MANAGED_ON }), envWithToken());
    expect(created).toMatchObject({ ok: true, managedRuleset: "deployed" });
    expect(fresh.managedRules?.[0]?.expression).toBe("true and not (ip.src in $doubleyoup_wpadmin_allow_ips)");
    vi.restoreAllMocks();

    // Another owner's execute rule (Jason-Hulme/doubleyoup#1119) stays exactly as it is.
    const foreign: FakeRule = {
      id: "m9",
      description: "hand managed",
      expression: "true",
      action: "execute",
      action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID },
      enabled: true,
    };
    const theirs = new FakeCloudflare(baselineRulesInOrder());
    theirs.plan = "business";
    theirs.lists = [agencyIpList()];
    theirs.managedRules = [{ ...foreign }];
    theirs.install();
    await actuateWafEdgeSync(validParams({ baseline: MANAGED_ON }), envWithToken());
    expect(theirs.writes.filter((write) => write.phase === "managed")).toEqual([]);
    expect(theirs.managedRules).toEqual([foreign]);
  });

  it("rate limiting: Business and up exclude the list as the last clause; Free and Pro omit it and name it agencyIpList", async () => {
    const input = { zone: ZONE, excludedHosts: EXCLUDED_HOSTS, ...RATE_LIMIT_ON };
    for (const plan of ["business", "enterprise"]) {
      const without = buildRateLimitRules({ ...input, planLegacyId: plan });
      const withList = buildRateLimitRules({ ...input, planLegacyId: plan, ipListReferenced: true });
      if (!without.ok || !withList.ok) throw new Error(`${plan} did not build`);
      expect(withList.omittedClauses).toEqual(without.omittedClauses);
      expect(withList.origin.expression).toBe(`${without.origin.expression} and not (ip.src in $doubleyoup_wpadmin_allow_ips)`);
      expect(withList.expensive.expression).toBe(`${without.expensive.expression} and not (ip.src in $doubleyoup_wpadmin_allow_ips)`);
    }
    const proWithout = buildRateLimitRules({ ...input, planLegacyId: "pro" });
    const proWithList = buildRateLimitRules({ ...input, planLegacyId: "pro", ipListReferenced: true });
    if (!proWithout.ok || !proWithList.ok) throw new Error("pro did not build");
    expect(proWithList).toEqual({ ...proWithout, omittedClauses: [...proWithout.omittedClauses, "agencyIpList"] });
    expect(proWithList.origin.expression).not.toContain("ip.src");

    // Through the op: Business writes the clause; Pro reports it left out.
    const business = new FakeCloudflare(baselineRulesInOrder());
    business.plan = "business";
    business.lists = [agencyIpList()];
    business.install();
    const businessResult = await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!businessResult.ok) throw new Error(businessResult.detail);
    expect(businessResult.rateLimit).toMatchObject({ ok: true, omittedClauses: [] });
    for (const rule of business.rateLimitRules ?? []) {
      expect(rule.expression?.endsWith(" and not (ip.src in $doubleyoup_wpadmin_allow_ips)")).toBe(true);
    }
    // The list goes: both rate-limit rules are rewritten without it.
    business.lists = [];
    business.writes = [];
    await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    expect(business.writes.filter((write) => write.phase === "ratelimit").map((write) => write.method)).toEqual(["PATCH", "PATCH"]);
    expect((business.rateLimitRules ?? []).some((rule) => (rule.expression ?? "").includes("doubleyoup_wpadmin_allow_ips"))).toBe(false);
    vi.restoreAllMocks();

    const pro = new FakeCloudflare(baselineRulesInOrder());
    pro.lists = [agencyIpList()];
    pro.install();
    const proResult = await actuateWafEdgeSync(validParams({ rateLimit: RATE_LIMIT_ON }), envWithToken());
    if (!proResult.ok) throw new Error(proResult.detail);
    expect(proResult.rateLimit).toMatchObject({ ok: true, omittedClauses: ["agencyIpList"] });
    expect((pro.rateLimitRules ?? []).some((rule) => (rule.expression ?? "").includes("doubleyoup_wpadmin_allow_ips"))).toBe(false);
  });

  it("the probe-path length check counts the exemption: a rule that fits without the list is refused with it", () => {
    // Grow the excluded hosts until the rule fits without the exemption but not with it.
    let excluded: string[] | null = null;
    for (let count = 1; count <= 400 && excluded === null; count += 1) {
      const candidate = [...EXCLUDED_HOSTS, ...longHosts("probe", count, 30)];
      const missing = buildProbePathsRule(candidate, true);
      const referenced = buildProbePathsRule(candidate, true, PROBE_PATH_PATTERNS, true);
      if (missing.ok && !referenced.ok) excluded = candidate;
      if (!missing.ok) break;
    }
    if (excluded === null) throw new Error("no fixture between the two lengths");
    const refused = buildProbePathsRule(excluded, true, PROBE_PATH_PATTERNS, true);
    expect(refused.ok).toBe(false);
  });
});

// ── the agent lock (doubleyoup#926) ────────────────────────────────────────────────────

describe("waf-edge-sync: the agent lock (doubleyoup#926)", () => {
  const LOCK_EXCLUDED = ["cell-x-file.example.com", "cell-x.example.com", "host.example.com"];
  const LOCK_AGENTS = ["cell-x-file.example.com", "cell-x.example.com"];
  const PLATFORM_IPS = ["1.1.1.1", "8.8.8.8"];
  const WORKERS_DEV_ORIGIN = "https://agencydoubleyoup.agency-sub.workers.dev";
  const LOCK_GOLDEN =
    'lower(http.host) in {"cell-x-file.example.com" "cell-x.example.com"} and not ip.src in {1.1.1.1 8.8.8.8} ' +
    'and not cf.worker.upstream_zone eq "agency-sub.workers.dev"';

  function lockBaseline(extra: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      ...(rawParams().baseline as object),
      excludedHosts: [...LOCK_EXCLUDED],
      agentHosts: [...LOCK_AGENTS],
      agentLockHosts: [...LOCK_AGENTS],
      ...extra,
    };
  }

  function lockParams(extra: Record<string, unknown> = {}): Record<string, unknown> {
    return rawParams({ baseline: lockBaseline(), platformCheckIps: [...PLATFORM_IPS], ...extra });
  }

  function validLockParams(extra: Record<string, unknown> = {}): WafEdgeSyncParams {
    const verdict = validateWafEdgeSyncParams(lockParams(extra));
    if (!verdict.ok) throw new Error(verdict.reason);
    return verdict.params;
  }

  /** The same baseline without the lock key, for the switch-off runs. */
  function unlockedParams(): WafEdgeSyncParams {
    const baseline = lockBaseline();
    delete baseline.agentLockHosts;
    const verdict = validateWafEdgeSyncParams(rawParams({ baseline, platformCheckIps: [...PLATFORM_IPS] }));
    if (!verdict.ok) throw new Error(verdict.reason);
    return verdict.params;
  }

  /** The zone after a run with the lock hosts' baseline (no lock), so each test starts settled. */
  async function settledZone(): Promise<FakeCloudflare> {
    const fake = new FakeCloudflare(agencyRulesOnly()).install();
    const first = await actuateWafEdgeSync(unlockedParams(), envWithToken());
    if (!first.ok) throw new Error(first.detail);
    fake.writes = [];
    return fake;
  }

  it("params: accepts 1-30 ascending agent hosts and keeps them; absent leaves the params as before", () => {
    const accepted = validateWafEdgeSyncParams(lockParams());
    if (!accepted.ok) throw new Error(accepted.reason);
    expect(accepted.params.baseline.agentLockHosts).toEqual(LOCK_AGENTS);
    expect(accepted.params.platformCheckIps).toEqual(PLATFORM_IPS);

    const without = validateWafEdgeSyncParams(rawParams());
    if (!without.ok) throw new Error(without.reason);
    expect("agentLockHosts" in without.params.baseline).toBe(false);
  });

  it("params: refuses a list that is not ascending, a host not in agentHosts, over 30, empty, and upper case", () => {
    const thirtyOne = Array.from({ length: 31 }, (_, index) => `cell-${String(index).padStart(2, "0")}.example.com`);
    const cases: Array<{ baseline: Record<string, unknown>; reason: RegExp }> = [
      { baseline: lockBaseline({ agentLockHosts: [...LOCK_AGENTS].reverse() }), reason: /strictly ascending/ },
      { baseline: lockBaseline({ agentLockHosts: ["cell-x.example.com", "cell-x.example.com"] }), reason: /strictly ascending/ },
      { baseline: lockBaseline({ agentLockHosts: ["host.example.com"] }), reason: /must also be in baseline.agentHosts/ },
      {
        baseline: lockBaseline({ excludedHosts: thirtyOne, agentHosts: thirtyOne.slice(0, 30), agentLockHosts: thirtyOne }),
        reason: /agentLockHosts, when present, must be an array of 1-30/,
      },
      { baseline: lockBaseline({ agentLockHosts: [] }), reason: /agentLockHosts, when present/ },
      { baseline: lockBaseline({ agentLockHosts: ["Cell-X.example.com"] }), reason: /lowercase hostname/ },
      { baseline: lockBaseline({ agentLockHosts: "cell-x.example.com" }), reason: /agentLockHosts, when present/ },
    ];
    for (const testCase of cases) {
      const verdict = validateWafEdgeSyncParams(rawParams({ baseline: testCase.baseline, platformCheckIps: [...PLATFORM_IPS] }));
      expect(verdict.ok, JSON.stringify(testCase.baseline.agentLockHosts)).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(testCase.reason);
    }
  });

  it("params: refuses the key without platformCheckIps, and with an empty platformCheckIps", () => {
    const withoutIps = validateWafEdgeSyncParams(rawParams({ baseline: lockBaseline() }));
    expect(withoutIps).toMatchObject({ ok: false });
    if (!withoutIps.ok) expect(withoutIps.reason).toMatch(/agentLockHosts needs platformCheckIps/);
    const emptyIps = validateWafEdgeSyncParams(rawParams({ baseline: lockBaseline(), platformCheckIps: [] }));
    expect(emptyIps.ok).toBe(false);
  });

  it("golden text: lower(http.host), the platform IPs and this Worker's zone, and no other exemption", () => {
    expect(agentLockExpression(LOCK_AGENTS, PLATFORM_IPS, "agency-sub.workers.dev")).toBe(LOCK_GOLDEN);
    const built = buildAgentLockRule(LOCK_AGENTS, PLATFORM_IPS, "agency-sub.workers.dev");
    if (!built.ok) throw new Error(built.reason);
    expect(built.rule).toEqual({ description: WAF_AGENT_LOCK_DESCRIPTION, expression: LOCK_GOLDEN, action: "block", enabled: true });
    expect(LOCK_GOLDEN).not.toContain("$doubleyoup_wpadmin_allow_ips");
    expect(LOCK_GOLDEN).not.toContain("$doubleyoup_cell_egress");
    expect(LOCK_GOLDEN).not.toContain('upstream_zone ne ""');
    expect(WAF_SYNC_BASELINE_DESCRIPTIONS).toContain(WAF_AGENT_LOCK_DESCRIPTION);
    expect(classifyWafRuleDescription(WAF_AGENT_LOCK_DESCRIPTION)).toEqual({ owner: "baseline" });
  });

  it("a mixed-case Host header still meets the lock: the rule compares lower(http.host) with lowercase hosts", () => {
    // The validator refuses an upper-case host in the job (above), so every host in the set is lowercase.
    // Cloudflare does not lowercase http.host, so the expression must, or "CELL-X.example.com" would pass.
    const hostSet = LOCK_GOLDEN.slice(LOCK_GOLDEN.indexOf("{") + 1, LOCK_GOLDEN.indexOf("}")).split(" ").map((quoted) => quoted.slice(1, -1));
    expect(LOCK_GOLDEN.startsWith("lower(http.host) in {")).toBe(true);
    for (const mixedCase of ["CELL-X.example.com", "Cell-X-File.Example.Com"]) {
      expect(hostSet).not.toContain(mixedCase);
      expect(hostSet).toContain(mixedCase.toLowerCase());
    }
  });

  it("workerZone: workers.dev gives its last three labels, the zone or a host in it gives the zone, else null", () => {
    expect(workerZoneFromOrigin(WORKERS_DEV_ORIGIN, ZONE)).toBe("agency-sub.workers.dev");
    expect(workerZoneFromOrigin("https://agency.example.com", ZONE)).toBe(ZONE);
    expect(workerZoneFromOrigin("https://example.com", ZONE)).toBe(ZONE);
    expect(workerZoneFromOrigin("https://agency.example.org", ZONE)).toBeNull();
    expect(workerZoneFromOrigin("https://notexample.com", ZONE)).toBeNull();
    expect(workerZoneFromOrigin(undefined, ZONE)).toBeNull();
    expect(workerZoneFromOrigin("not a url", ZONE)).toBeNull();
  });

  it("workers.dev origin: creates the lock after the block chunks and before the country block; a re-run writes nothing", async () => {
    const fake = await settledZone();
    const params = validLockParams({ block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }] });
    const result = await actuateWafEdgeSync(params, envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    if (!result.ok) throw new Error(result.detail);
    expect(result.agentLock).toEqual({ ok: true, workerZone: "agency-sub.workers.dev" });
    expect(result.created).toContain(WAF_AGENT_LOCK_DESCRIPTION);
    const order = fake.customDescriptions();
    const lockIndex = order.indexOf(WAF_AGENT_LOCK_DESCRIPTION);
    expect(lockIndex).toBeGreaterThan(order.indexOf("doubleyoup-edge-block:1"));
    expect(order[lockIndex + 1]).toBe(WAF_COUNTRY_BLOCK_DESCRIPTION);
    expect(fake.customRules?.[lockIndex]).toMatchObject({ expression: LOCK_GOLDEN, action: "block", enabled: true });

    fake.writes = [];
    const again = await actuateWafEdgeSync(params, envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    expect(again.ok).toBe(true);
    expect(fake.writes).toEqual([]);
  });

  it("in-zone origin: the lock lets the zone's own Worker through", async () => {
    const fake = await settledZone();
    const result = await actuateWafEdgeSync(validLockParams(), envWithToken(), undefined, { workerOrigin: "https://agency.example.com" });
    if (!result.ok) throw new Error(result.detail);
    expect(result.agentLock).toEqual({ ok: true, workerZone: ZONE });
    const lock = fake.customRules?.find((rule) => rule.description === WAF_AGENT_LOCK_DESCRIPTION);
    expect(lock?.expression).toBe(agentLockExpression(LOCK_AGENTS, PLATFORM_IPS, ZONE));
    expect(lock?.expression?.endsWith(`and not cf.worker.upstream_zone eq "${ZONE}"`)).toBe(true);
  });

  it("other origin: worker-identity-unknown, no lock written, and the rest of the sync still applies", async () => {
    const fake = await settledZone();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const params = validLockParams({ block: [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }] });
    const result = await actuateWafEdgeSync(params, envWithToken(), undefined, { workerOrigin: "https://agency.example.org" });
    if (!result.ok) throw new Error(result.detail);
    expect(result.agentLock).toMatchObject({ ok: false, code: "worker-identity-unknown" });
    expect(fake.customDescriptions()).not.toContain(WAF_AGENT_LOCK_DESCRIPTION);
    expect(writeLog(fake)).toEqual(["POST doubleyoup-edge-block:1"]);
    expect(warn.mock.calls.some((call) => String(call[0]).includes("worker-identity-unknown"))).toBe(true);
  });

  it("key absent: an existing lock is disabled IN PLACE, never deleted; with no lock, nothing is created", async () => {
    const fake = await settledZone();
    await actuateWafEdgeSync(validLockParams(), envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    const orderWithLock = fake.customDescriptions();
    fake.writes = [];

    const off = await actuateWafEdgeSync(unlockedParams(), envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    if (!off.ok) throw new Error(off.detail);
    expect("agentLock" in off).toBe(false);
    expect(writeLog(fake)).toEqual([`PATCH ${WAF_AGENT_LOCK_DESCRIPTION}`]);
    expect(off.deleted).toEqual([]);
    expect(fake.customDescriptions()).toEqual(orderWithLock);
    expect(fake.customRules?.find((rule) => rule.description === WAF_AGENT_LOCK_DESCRIPTION)).toMatchObject({
      enabled: false,
      expression: LOCK_GOLDEN,
    });

    vi.restoreAllMocks();
    const fresh = await settledZone();
    const nothing = await actuateWafEdgeSync(unlockedParams(), envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    expect(nothing.ok).toBe(true);
    expect(fresh.writes).toEqual([]);
    expect(fresh.customDescriptions()).not.toContain(WAF_AGENT_LOCK_DESCRIPTION);
  });

  it("the cap maths count the lock: a zone that fits without it refuses capExceeded with it, writing nothing", async () => {
    // Pro: 20 rules, 3 reserved => 17 usable. 1 settled foreign + 6 baseline = 7; 10 more foreign => 17.
    const fake = await settledZone();
    for (let index = 0; index < 10; index += 1) {
      fake.customRules?.unshift({ id: `f-cap-${index}`, description: `agency-rule-${index}`, expression: "true", action: "log", enabled: true });
    }
    const fitsWithoutLock = await actuateWafEdgeSync(unlockedParams(), envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    expect(fitsWithoutLock.ok).toBe(true);
    expect(fake.writes).toEqual([]);

    const refused = await actuateWafEdgeSync(validLockParams(), envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    expect(refused).toMatchObject({ ok: false, code: "capExceeded" });
    if (!refused.ok) expect(refused.detail).toContain("7 baseline");
    expect(fake.writes).toEqual([]);
  });

  it("a Free zone refuses the lock as an addition (planTooSmall), writing nothing", async () => {
    const fake = await settledZone();
    fake.plan = "free";
    const refused = await actuateWafEdgeSync(validLockParams(), envWithToken(), undefined, { workerOrigin: WORKERS_DEV_ORIGIN });
    expect(refused).toMatchObject({ ok: false, code: "planTooSmall" });
    if (!refused.ok) expect(refused.detail).toContain(`create ${WAF_AGENT_LOCK_DESCRIPTION}`);
    expect(fake.writes).toEqual([]);
  });

  it("the registry passes the request's origin to the op", async () => {
    const fake = await settledZone();
    const result = (await DISPATCH_OP_REGISTRY["waf-edge-sync"].actuate(validLockParams(), envWithToken(), {
      workerOrigin: WORKERS_DEV_ORIGIN,
    })) as WafEdgeSyncResult;
    expect(result).toMatchObject({ ok: true, agentLock: { ok: true, workerZone: "agency-sub.workers.dev" } });
    expect(fake.customDescriptions()).toContain(WAF_AGENT_LOCK_DESCRIPTION);
  });

  it("GET /health advertises agentLockHosts", async () => {
    const response = await worker.fetch(new Request("https://orchestrator.example.com/health"), envWithToken());
    const body = (await response.json()) as { baselineKeys: string[] };
    expect(body.baselineKeys).toContain("agentLockHosts");
  });

  it("agent callers: a 403 that is not the agent's JSON is reported as the edge lock, with one log line", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const htmlBlock = new Response("<!DOCTYPE html><title>Attention Required! | Cloudflare</title>", { status: 403 });
    const detail = await agentEdgeLockRefusalDetail(htmlBlock, "the cell-agent /exec");
    expect(detail).toMatch(/Cloudflare edge lock refused the call to the cell-agent \/exec/);
    expect(detail).toContain(WAF_AGENT_LOCK_DESCRIPTION);
    expect(warn).toHaveBeenCalledTimes(1);
    // The caller can still read or cancel the original body.
    expect(await htmlBlock.text()).toContain("Cloudflare");

    const structuredBlock = jsonResponse({ status: 403, error_code: 1020, cloudflare_error: true }, 403);
    expect(await agentEdgeLockRefusalDetail(structuredBlock, "x")).not.toBeNull();

    warn.mockClear();
    expect(await agentEdgeLockRefusalDetail(jsonResponse({ error: "forbidden" }, 403), "x")).toBeNull();
    expect(await agentEdgeLockRefusalDetail(new Response("<html>", { status: 401 }), "x")).toBeNull();
    expect(warn).not.toHaveBeenCalled();
  });

  it("agent callers: the gateway agent-cli call returns the edge-lock detail, not a bearer failure", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("<html>error code: 1020</html>", { status: 403 }));
    const env = { CELL_GATEWAY_AGENT_URL: "https://cell-x-gw.example.com", CELL_GATEWAY_AGENT_TOKEN: "gw-token" } as unknown as Env;
    const result = await actuateAgentCliRemove({ slug: "site", sessionId: "s1" }, env);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toMatch(/Cloudflare edge lock refused the call/);
      expect(result.detail).not.toMatch(/bearer auth failed/);
    }
  });
});

describe("waf-edge-sync: baseline.ownSources (doubleyoup#909)", () => {
  const OWN_SOURCES = ["192.0.2.10", "198.51.100.0/24", "2001:db8::/32"];
  const OWN_EXEMPTION = " and not ip.src in {192.0.2.10 198.51.100.0/24 2001:db8::/32}";
  const CELL_EGRESS = " and not ip.src in $doubleyoup_cell_egress";
  const AGENCY_LIST = " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";
  const blockEntry = [{ key: "ban1", hosts: ["a.example.com"], ips: ["192.0.2.7"], uas: [] }];
  const challengeEntry = [{ key: "chal1", hosts: ["a.example.com"], ips: ["203.0.113.9"], uas: [] }];

  function baselineWith(ownSources: unknown): Record<string, unknown> {
    return { ...(rawParams().baseline as object), ownSources };
  }

  function ruleOf(fake: FakeCloudflare, description: string): FakeRule | undefined {
    return (fake.customRules ?? []).find((rule) => rule.description === description);
  }

  /** A job with every rule kind of the segment and the chunks, with or without the own sources. */
  function fullJob(ownSources: string[] | undefined, extra: Record<string, unknown> = {}): WafEdgeSyncParams {
    const overrides: Record<string, unknown> = {
      block: blockEntry,
      challenge: challengeEntry,
      lists: { block: ["192.0.2.1"], challenge: ["2001:db8::1"] },
      asnChallenge: [64496, 64511],
      cellEgressList: true,
      ...extra,
    };
    if (ownSources !== undefined) {
      overrides.baseline = baselineWith(ownSources);
    }
    return validParams(overrides);
  }

  it("params: accepts a valid list and keeps it; absent leaves the params as before", () => {
    const accepted = validateWafEdgeSyncParams(rawParams({ baseline: baselineWith([...OWN_SOURCES]) }));
    if (!accepted.ok) throw new Error(accepted.reason);
    expect(accepted.params.baseline.ownSources).toEqual(OWN_SOURCES);
    const fifty = Array.from({ length: 50 }, (_, index) => `198.51.100.${100 + index}`);
    expect(validateWafEdgeSyncParams(rawParams({ baseline: baselineWith(fifty) })).ok).toBe(true);
    const absent = validateWafEdgeSyncParams(rawParams());
    if (!absent.ok) throw new Error(absent.reason);
    expect("ownSources" in absent.params.baseline).toBe(false);
  });

  it("params: refuses an empty array, 51 entries, unsorted, a duplicate, a non-canonical value and a /7", () => {
    const fiftyOne = Array.from({ length: 51 }, (_, index) => `198.51.100.${100 + index}`);
    const cases: Array<{ ownSources: unknown; reason: RegExp }> = [
      { ownSources: [], reason: /ownSources, when present, must be an array of 1-50/ },
      { ownSources: fiftyOne, reason: /ownSources, when present, must be an array of 1-50/ },
      { ownSources: "192.0.2.10", reason: /ownSources, when present/ },
      { ownSources: ["198.51.100.0/24", "192.0.2.10"], reason: /strictly ascending/ },
      { ownSources: ["192.0.2.10", "192.0.2.10"], reason: /strictly ascending/ },
      { ownSources: ["192.0.2.010"], reason: /ownSources\[0\]: .*not a canonical IPv4/ },
      { ownSources: ["2001:DB8::1"], reason: /ownSources\[0\]: .*not a canonical IPv6/ },
      { ownSources: ["192.0.2.10/32"], reason: /ownSources\[0\]/ },
      { ownSources: ["198.51.100.1/24"], reason: /host bits/ },
      { ownSources: ["192.0.0.0/7"], reason: /ownSources\[0\]: .*\/8 to \/31/ },
    ];
    for (const testCase of cases) {
      const verdict = validateWafEdgeSyncParams(rawParams({ baseline: baselineWith(testCase.ownSources) }));
      expect(verdict.ok, JSON.stringify(testCase.ownSources)).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(testCase.reason);
    }
  });

  it("GET /health advertises ownSources in baselineKeys", async () => {
    const response = await worker.fetch(new Request("https://orchestrator.example.com/health"), envWithToken());
    const body = (await response.json()) as { baselineKeys: string[] };
    expect(body.baselineKeys).toContain("ownSources");
  });

  it("golden text: each list rule and the ASN rule with all three exemptions, in the fixed order", () => {
    expect(buildEdgeListRule("block", true, true, OWN_SOURCES).expression).toBe(
      `(ip.src in $doubleyoup_ban_block) and not cf.client.bot${AGENCY_LIST}${CELL_EGRESS}${OWN_EXEMPTION}`,
    );
    expect(buildEdgeListRule("challenge", true, true, OWN_SOURCES).expression).toBe(
      `(ip.src in $doubleyoup_ban_challenge) and not cf.client.bot${AGENCY_LIST}${CELL_EGRESS}${OWN_EXEMPTION}`,
    );
    expect(buildEdgeAsnChallengeRule([64496, 64511], true, true, OWN_SOURCES).expression).toBe(
      `(ip.src.asnum in {64496 64511}) and not cf.client.bot${AGENCY_LIST}${CELL_EGRESS}${OWN_EXEMPTION}`,
    );
    // The set is rendered sorted, so the text depends only on the set.
    expect(buildEdgeListRule("block", false, false, [...OWN_SOURCES].reverse()).expression).toBe(
      `(ip.src in $doubleyoup_ban_block) and not cf.client.bot${OWN_EXEMPTION}`,
    );
  });

  it("neither input builds today's text, and a job without the key or cellEgressList syncs today's rules", async () => {
    expect(buildEdgeListRule("block").expression).toBe("(ip.src in $doubleyoup_ban_block) and not cf.client.bot");
    expect(buildEdgeListRule("challenge", false, false, []).expression).toBe("(ip.src in $doubleyoup_ban_challenge) and not cf.client.bot");
    expect(buildEdgeAsnChallengeRule([64496], false, false, []).expression).toBe("(ip.src.asnum in {64496}) and not cf.client.bot");

    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const job = validParams({ lists: { block: ["192.0.2.1"], challenge: [] }, asnChallenge: [64496] });
    const result = await actuateWafEdgeSync(job, envWithToken());
    expect(result).toMatchObject({ ok: true, ownSourcesExempt: 0 });
    expect(ruleOf(fake, EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression).toBe("(ip.src in $doubleyoup_ban_block) and not cf.client.bot");
    expect(ruleOf(fake, EDGE_ASN_CHALLENGE_RULE_DESCRIPTION)?.expression).toBe("(ip.src.asnum in {64496}) and not cf.client.bot");
  });

  it("chunk rules are byte-identical with and without ownSources; the segment rules gain the exemptions", async () => {
    const without = new FakeCloudflare(baselineRulesInOrder()).install();
    const resultWithout = await actuateWafEdgeSync(fullJob(undefined), envWithToken());
    if (!resultWithout.ok) throw new Error(resultWithout.detail);
    vi.restoreAllMocks();
    const withSources = new FakeCloudflare(baselineRulesInOrder()).install();
    const resultWith = await actuateWafEdgeSync(fullJob([...OWN_SOURCES]), envWithToken());
    if (!resultWith.ok) throw new Error(resultWith.detail);
    expect(resultWith).toMatchObject({ ownSourcesExempt: 3, ownInfraSkipRule: "unset" });
    expect(withSources.customDescriptions()).toEqual(without.customDescriptions());

    for (const description of without.customDescriptions()) {
      const before = ruleOf(without, description)?.expression ?? "";
      const after = ruleOf(withSources, description)?.expression ?? "";
      const inSegment =
        description === EDGE_BLOCK_LIST_RULE_DESCRIPTION ||
        description === EDGE_CHALLENGE_LIST_RULE_DESCRIPTION ||
        description === EDGE_ASN_CHALLENGE_RULE_DESCRIPTION;
      if (inSegment) {
        expect(before.endsWith(CELL_EGRESS), description).toBe(true);
        expect(after, description).toBe(`${before}${OWN_EXEMPTION}`);
        continue;
      }
      expect(after, description).toBe(before);
    }
    expect(ruleOf(withSources, "doubleyoup-edge-block:1")?.expression).not.toContain("192.0.2.10");
    expect(ruleOf(withSources, "doubleyoup-edge-challenge:1")?.expression).not.toContain("192.0.2.10");
  });

  it("the agent lock is byte-identical with and without ownSources", async () => {
    const lockExcluded = ["cell-x-file.example.com", "cell-x.example.com", "host.example.com"];
    const lockAgents = ["cell-x-file.example.com", "cell-x.example.com"];
    const lockJob = (ownSources: string[] | undefined): WafEdgeSyncParams => {
      const baseline: Record<string, unknown> = {
        ...(rawParams().baseline as object),
        excludedHosts: lockExcluded,
        agentHosts: lockAgents,
        agentLockHosts: lockAgents,
      };
      if (ownSources !== undefined) baseline.ownSources = ownSources;
      return validParams({ baseline, platformCheckIps: ["1.1.1.1", "8.8.8.8"], lists: { block: ["192.0.2.1"], challenge: [] } });
    };
    const origin = { workerOrigin: "https://agencydoubleyoup.agency-sub.workers.dev" };
    const without = new FakeCloudflare(agencyRulesOnly()).install();
    const first = await actuateWafEdgeSync(lockJob(undefined), envWithToken(), undefined, origin);
    if (!first.ok) throw new Error(first.detail);
    vi.restoreAllMocks();
    const withSources = new FakeCloudflare(agencyRulesOnly()).install();
    const second = await actuateWafEdgeSync(lockJob([...OWN_SOURCES]), envWithToken(), undefined, origin);
    if (!second.ok) throw new Error(second.detail);
    const lockWithout = ruleOf(without, WAF_AGENT_LOCK_DESCRIPTION);
    expect(lockWithout).toBeDefined();
    expect(JSON.stringify(ruleOf(withSources, WAF_AGENT_LOCK_DESCRIPTION))).toBe(JSON.stringify(lockWithout));
  });

  it("a second sync writes nothing; one changed own source is one PATCH of each segment rule and no chunk write", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const first = await actuateWafEdgeSync(fullJob([...OWN_SOURCES]), envWithToken());
    if (!first.ok) throw new Error(first.detail);
    fake.writes = [];
    fake.listWrites = [];
    const again = await actuateWafEdgeSync(fullJob([...OWN_SOURCES]), envWithToken());
    expect(again).toMatchObject({ ok: true, created: [], patched: [], deleted: [] });
    expect(fake.writes).toEqual([]);
    expect(fake.listWrites).toEqual([]);

    const changedSources = ["192.0.2.11", "198.51.100.0/24", "2001:db8::/32"];
    const changed = await actuateWafEdgeSync(fullJob(changedSources), envWithToken());
    expect(changed).toMatchObject({ ok: true, created: [], deleted: [], ownSourcesExempt: 3 });
    expect(writeLog(fake).sort()).toEqual(
      [
        `PATCH ${EDGE_ASN_CHALLENGE_RULE_DESCRIPTION}`,
        `PATCH ${EDGE_BLOCK_LIST_RULE_DESCRIPTION}`,
        `PATCH ${EDGE_CHALLENGE_LIST_RULE_DESCRIPTION}`,
      ].sort(),
    );
    expect(ruleOf(fake, EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression).toBe(
      buildEdgeListRule("block", false, true, changedSources).expression,
    );
  });

  it("an existing list rule the job does not name is rebuilt with the exemptions too", async () => {
    const fake = new FakeCloudflare(baselineRulesInOrder()).install();
    const withLists = validParams({ lists: { block: ["192.0.2.1"], challenge: [] }, cellEgressList: true });
    const first = await actuateWafEdgeSync(withLists, envWithToken());
    if (!first.ok) throw new Error(first.detail);
    fake.writes = [];
    const withoutLists = validParams({ baseline: baselineWith([...OWN_SOURCES]), cellEgressList: true });
    const result = await actuateWafEdgeSync(withoutLists, envWithToken());
    expect(result).toMatchObject({ ok: true, created: [], deleted: [] });
    expect(writeLog(fake)).toEqual([`PATCH ${EDGE_BLOCK_LIST_RULE_DESCRIPTION}`, `PATCH ${EDGE_CHALLENGE_LIST_RULE_DESCRIPTION}`]);
    expect(ruleOf(fake, EDGE_BLOCK_LIST_RULE_DESCRIPTION)?.expression).toBe(
      `(ip.src in $doubleyoup_ban_block) and not cf.client.bot${CELL_EGRESS}${OWN_EXEMPTION}`,
    );
  });

  it("the D10 skip-rule anchor and its report do not change", async () => {
    const skipRule: FakeRule = {
      id: "own-infra-skip",
      description: "agency own infra",
      expression: "ip.src in {192.0.2.200}",
      action: "skip",
      enabled: true,
      action_parameters: { ruleset: "current" },
    };
    const fake = new FakeCloudflare([skipRule, ...baselineRulesInOrder()]).install();
    const result = await actuateWafEdgeSync(fullJob([...OWN_SOURCES], { ownInfraSkipRuleId: skipRule.id }), envWithToken());
    expect(result).toMatchObject({ ok: true, ownInfraSkipRule: "found", ownSourcesExempt: 3 });
    expect(fake.customDescriptions().slice(0, 4)).toEqual([
      "agency own infra",
      EDGE_BLOCK_LIST_RULE_DESCRIPTION,
      EDGE_CHALLENGE_LIST_RULE_DESCRIPTION,
      EDGE_ASN_CHALLENGE_RULE_DESCRIPTION,
    ]);
    expect(fake.writes.some((write) => write.description === "agency own infra")).toBe(false);
  });

  it("worst case stays under the expression limit: 50 full-length IPv6 networks, 100 ten-digit ASNs, both list exemptions", () => {
    const widest = Array.from(
      { length: 50 },
      (_, index) => `2001:db8:ffff:ffff:ffff:ffff:ffff:${(0xff00 + index * 2).toString(16)}/127`,
    ).sort();
    for (const source of widest) {
      expect(canonicalEdgeIpReason(source), source).toBeNull();
    }
    expect(validateWafEdgeSyncParams(rawParams({ baseline: baselineWith(widest) })).ok).toBe(true);
    const asns = Array.from({ length: 100 }, (_, index) => 4294967195 + index);
    expect(validateWafEdgeSyncParams(rawParams({ asnChallenge: asns })).ok).toBe(true);
    const asnRule = buildEdgeAsnChallengeRule(asns, true, true, widest).expression;
    expect(asnRule).toContain(AGENCY_LIST);
    expect(asnRule).toContain(CELL_EGRESS);
    expect(asnRule.length).toBeLessThan(WAF_EXPRESSION_MAX_LENGTH);
    for (const kind of EDGE_LIST_KINDS) {
      expect(buildEdgeListRule(kind, true, true, widest).expression.length).toBeLessThan(WAF_EXPRESSION_MAX_LENGTH);
    }
  });

  it("never logs an own-source value", async () => {
    const logged: string[] = [];
    for (const method of ["log", "warn", "error", "info", "debug"] as const) {
      vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
        logged.push(args.map(String).join(" "));
      });
    }
    new FakeCloudflare(baselineRulesInOrder()).install();
    const result = await actuateWafEdgeSync(fullJob([...OWN_SOURCES]), envWithToken());
    expect(result.ok).toBe(true);
    for (const line of logged) {
      for (const source of OWN_SOURCES) {
        expect(line).not.toContain(source);
      }
    }
  });
});
