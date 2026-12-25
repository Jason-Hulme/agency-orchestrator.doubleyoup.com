// agency-orchestrator#220: the cell egress IP list and the stale cell IP audit.
//   - ip-lock-egress-list-set keeps the account list doubleyoup_cell_egress equal to the job's IPs;
//   - waf-edge-sync's cellEgressList exempts that list from the platform rules that match generic traffic,
//     and its absence leaves every expression byte for byte as before;
//   - waf-cell-ip-audit reads the zone's custom rules and reports the agency rules that name a retired cell IP.
// Every IP here is a documentation range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).

import { afterEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env.js";
import {
  CELL_EGRESS_LIST_KV_KEY,
  actuateIpLockEgressListSet,
  actuateWafCellIpAudit,
} from "../src/actuate-ip-lock.js";
import { validateIpLockEgressListSetParams, validateWafCellIpAuditParams } from "../src/dispatch-params-ip-lock.js";
import { validateWafEdgeSyncParams, validateWafRuleUpsertParams } from "../src/dispatch-params.js";
import {
  CELL_EGRESS_EXEMPTION,
  CELL_EGRESS_LIST_DESCRIPTION,
  CELL_EGRESS_LIST_NAME,
  buildEdgeWafRules,
  wafLoginGateExpression,
  type WafRuleInput,
} from "../src/edge-waf-rule.js";
import {
  auditWafRulesForCellIps,
  buildEdgeAsnChallengeRule,
  buildEdgeClauses,
  isCanonicalEdgeClause,
  type AuditedWafRule,
  type EdgeClauseEntry,
} from "../src/edge-waf-sync.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";

afterEach(() => {
  vi.restoreAllMocks();
});

const ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const ZONE_ID = "fedcba9876543210fedcba9876543210";
const LISTS_URL = `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/rules/lists`;

// ── helpers ─────────────────────────────────────────────────────────────────────────────────────

/** A stand-in KV namespace: a Map behind get(key, "json") and put(key, value). */
class MemoryKv {
  values = new Map<string, string>();

  async get(key: string, type?: string): Promise<unknown> {
    const value = this.values.get(key);
    if (value === undefined) {
      return null;
    }
    if (type === "json") {
      return JSON.parse(value) as unknown;
    }
    return value;
  }

  async put(key: string, value: string): Promise<void> {
    this.values.set(key, value);
  }

  asBinding(): KVNamespace {
    return this as unknown as KVNamespace;
  }
}

function envWith(kv: MemoryKv): Env {
  return { CF_DNS_API_TOKEN: "cf-token", MEDIA_ACCOUNT_ID: ACCOUNT_ID, IP_LOCK: kv.asBinding() } as unknown as Env;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

interface FakeList {
  id: string;
  name: string;
  description: string;
  kind: string;
  items: Array<{ id: string; ip: string }>;
}

/**
 * The account lists API, in memory: list, create, read items, bulk delete and bulk add. Each write is
 * logged, so a test can tell "nothing written" from "the same thing written again".
 */
class FakeListsApi {
  lists: FakeList[] = [];
  writes: string[] = [];
  denyStatus: number | null = null;
  private nextItemNumber = 1;

  install(): this {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => this.handle(String(input), init ?? {}));
    return this;
  }

  addList(name: string, description: string, ips: string[], kind = "ip"): FakeList {
    const list: FakeList = { id: `list-${this.lists.length + 1}`, name, description, kind, items: [] };
    for (const ip of ips) {
      list.items.push({ id: this.newItemId(), ip });
    }
    this.lists.push(list);
    return list;
  }

  listIps(name: string): string[] {
    const list = this.lists.find((candidate) => candidate.name === name);
    if (list === undefined) {
      return [];
    }
    return list.items.map((item) => item.ip).sort();
  }

  private newItemId(): string {
    const itemId = `item-${this.nextItemNumber}`;
    this.nextItemNumber += 1;
    return itemId;
  }

  private handle(url: string, init: RequestInit): Response {
    if (this.denyStatus !== null) {
      return jsonResponse({ success: false, errors: [{ message: "denied" }] }, this.denyStatus);
    }
    const method = init.method ?? "GET";
    const path = url.split("?")[0] as string;
    if (path === LISTS_URL && method === "GET") {
      const summaries = this.lists.map(({ id, name, description, kind, items }) => ({ id, name, description, kind, num_items: items.length }));
      return jsonResponse({ success: true, result: summaries });
    }
    if (path === LISTS_URL && method === "POST") {
      this.writes.push("create-list");
      const body = JSON.parse(String(init.body)) as { name: string; description: string; kind: string };
      const list = this.addList(body.name, body.description, [], body.kind);
      return jsonResponse({ success: true, result: { id: list.id, name: list.name } });
    }
    const itemsMatch = /\/rules\/lists\/([^/]+)\/items$/.exec(path);
    const list = this.lists.find((candidate) => candidate.id === itemsMatch?.[1]);
    if (itemsMatch === null || list === undefined) {
      return jsonResponse({ success: false, errors: [{ message: `unexpected ${method} ${url}` }] }, 404);
    }
    if (method === "GET") {
      return jsonResponse({ success: true, result: list.items, result_info: { cursors: {} } });
    }
    if (method === "DELETE") {
      const body = JSON.parse(String(init.body)) as { items: Array<{ id: string }> };
      const removedIds = body.items.map((item) => item.id);
      this.writes.push(`delete ${removedIds.join(",")}`);
      list.items = list.items.filter((item) => !removedIds.includes(item.id));
      return jsonResponse({ success: true, result: { operation_id: "op-delete" } });
    }
    if (method === "POST") {
      const body = JSON.parse(String(init.body)) as Array<{ ip: string }>;
      this.writes.push(`add ${body.map((item) => item.ip).join(",")}`);
      for (const item of body) {
        list.items.push({ id: this.newItemId(), ip: item.ip });
      }
      return jsonResponse({ success: true, result: { operation_id: "op-add" } });
    }
    return jsonResponse({ success: false, errors: [{ message: `unexpected ${method} ${url}` }] }, 405);
  }
}

// ── the op registry ─────────────────────────────────────────────────────────────────────────────

describe("agency-orchestrator#220 ops are registered", () => {
  it("both ops are in DISPATCH_OPS and the registry", () => {
    expect(DISPATCH_OPS).toContain("ip-lock-egress-list-set");
    expect(DISPATCH_OPS).toContain("waf-cell-ip-audit");
    expect(typeof DISPATCH_OP_REGISTRY["ip-lock-egress-list-set"].actuate).toBe("function");
    expect(typeof DISPATCH_OP_REGISTRY["waf-cell-ip-audit"].actuate).toBe("function");
  });
});

// ── the param validators ────────────────────────────────────────────────────────────────────────

describe("ip-lock-egress-list-set params", () => {
  it("takes the cell list's entries and version, canonical and without duplicates", () => {
    const verdict = validateIpLockEgressListSetParams({ ips: ["2001:DB8::1", "192.0.2.44", "192.0.2.44"], version: 3 });
    expect(verdict).toEqual({ ok: true, params: { ips: ["2001:db8::1", "192.0.2.44"], version: 3 } });
    expect(validateIpLockEgressListSetParams({ ips: [], version: 1 })).toEqual({ ok: true, params: { ips: [], version: 1 } });
  });

  it("refuses a private IP, a bad version and an unknown key", () => {
    expect(validateIpLockEgressListSetParams({ ips: ["10.0.0.1"], version: 1 }).ok).toBe(false);
    expect(validateIpLockEgressListSetParams({ ips: ["192.0.2.44"], version: 0 }).ok).toBe(false);
    const unknownKey = validateIpLockEgressListSetParams({ ips: [], version: 1, zone: "example.com" });
    expect(unknownKey).toEqual({ ok: false, reason: 'unknown key "zone" — ip-lock-egress-list-set takes only ips, version' });
  });
});

describe("waf-cell-ip-audit params", () => {
  it("takes a zone and two IP lists", () => {
    const verdict = validateWafCellIpAuditParams({ zone: "example.com", currentIps: ["198.51.100.20"], retiredIps: ["192.0.2.44"] });
    expect(verdict).toEqual({ ok: true, params: { zone: "example.com", currentIps: ["198.51.100.20"], retiredIps: ["192.0.2.44"] } });
  });

  it("refuses a bad zone, a bad entry and an unknown key", () => {
    expect(validateWafCellIpAuditParams({ zone: "Example.COM", currentIps: [], retiredIps: [] }).ok).toBe(false);
    expect(validateWafCellIpAuditParams({ zone: "example.com", currentIps: ["not-an-ip"], retiredIps: [] }).ok).toBe(false);
    expect(validateWafCellIpAuditParams({ zone: "example.com", currentIps: [], retiredIps: [], extra: 1 }).ok).toBe(false);
  });
});

describe("waf-edge-sync cellEgressList param", () => {
  const baseParams = {
    zone: "example.com",
    baseline: {
      enabled: true,
      excludedHosts: ["cell-x.example.com"],
      agentHosts: ["cell-x.example.com"],
      includeManagedRuleset: false,
      xmlrpc: "block",
    },
    block: [],
    challenge: [],
    reservedSlots: 3,
    retireLegacy: false,
  };

  it("is kept when true and left out when absent", () => {
    const withList = validateWafEdgeSyncParams({ ...baseParams, cellEgressList: true });
    expect(withList.ok && withList.params.cellEgressList).toBe(true);
    const without = validateWafEdgeSyncParams(baseParams);
    expect(without.ok).toBe(true);
    if (without.ok) {
      expect("cellEgressList" in without.params).toBe(false);
    }
  });

  it("refuses any value other than true", () => {
    for (const value of [false, "true", 1, null]) {
      const verdict = validateWafEdgeSyncParams({ ...baseParams, cellEgressList: value });
      expect(verdict).toEqual({
        ok: false,
        reason: "cellEgressList, when present, must be true (leave the key out for no cell egress exemption)",
      });
    }
  });
});

// ── the rule builders ───────────────────────────────────────────────────────────────────────────

const RULE_INPUT: WafRuleInput = {
  zone: "example.com",
  enabled: true,
  excludedHosts: ["cell-x.example.com"],
  agentHosts: ["cell-x.example.com"],
  frontendGeoExemptions: [{ host: "shop.example.com", cookie: "dy_pass" }],
  wpAdminCountryAdditions: ["DE"],
  wpAdminIpListReferenced: true,
  siteCountryExceptions: [
    { host: "shop.example.com", rule: "frontend", countries: ["FR"] },
    { host: "shop.example.com", rule: "wpadmin", countries: ["IT"] },
  ],
};

const CLAUSE_ENTRIES: EdgeClauseEntry[] = [
  { hosts: ["shop.example.com"], ips: [], uas: [], all: true },
  { hosts: [], ips: [], uas: [], all: true },
  { hosts: ["shop.example.com"], ips: [], uas: [], all: false, countries: ["BR"] },
  { hosts: ["shop.example.com"], ips: ["192.0.2.7"], uas: ["BadBot"], all: false },
];
const PLATFORM_CHECK_IPS = ["198.51.100.10"];
const ASNS = [64496, 64511];

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

describe("waf-rule-upsert cellEgressList param (doubleyoup#1231)", () => {
  const baseParams = {
    zone: "example.com",
    excludedHosts: ["cell-x.example.com"],
    agentHosts: ["cell-x.example.com"],
    includeManagedRuleset: false,
  };

  it("is kept when true and left out when absent", () => {
    const withList = validateWafRuleUpsertParams({ ...baseParams, cellEgressList: true });
    expect(withList.ok && withList.params.cellEgressList).toBe(true);
    const without = validateWafRuleUpsertParams(baseParams);
    expect(without.ok).toBe(true);
    if (without.ok) {
      expect("cellEgressList" in without.params).toBe(false);
    }
  });

  it("refuses any value but true", () => {
    for (const bad of [false, "true", 1, null]) {
      expect(validateWafRuleUpsertParams({ ...baseParams, cellEgressList: bad }).ok).toBe(false);
    }
  });
});

describe("waf-edge-sync rule texts with and without cellEgressList", () => {
  it("without the key, every expression is byte for byte what the code before #220 built", async () => {
    const rules = buildEdgeWafRules(RULE_INPUT);
    const clauses = buildEdgeClauses(CLAUSE_ENTRIES, ["cell-x.example.com"], PLATFORM_CHECK_IPS);
    const asn = buildEdgeAsnChallengeRule(ASNS);
    const snapshot = JSON.stringify({ rules, clauses, asn });
    expect(snapshot).not.toContain(CELL_EGRESS_LIST_NAME);
    // Recorded by running the same three builders on origin/dev 09a628e (before #220), then again after
    // agency-orchestrator#206: the fixture references the agency IP list, so the country block and the
    // front-end geo rule now end with the list exemption, and the login gate is `(A or B)` plus it.
    expect(await sha256Hex(snapshot)).toBe("293d097ebedfbf73a790c782aadcd5174ebe0d1694a35f939b125ad8dc093095");
  });

  it("with the key, the wp-admin geo, login gate, front-end geo and ASN rules end with the exemption", () => {
    const built = buildEdgeWafRules({ ...RULE_INPUT, cellEgressList: true });
    const plain = buildEdgeWafRules(RULE_INPUT);
    if (!built.ok || !plain.ok) {
      throw new Error("the fixture rules did not build");
    }
    expect(built.rules.wpAdminGeo.expression).toBe(`${plain.rules.wpAdminGeo.expression}${CELL_EGRESS_EXEMPTION}`);
    expect(built.rules.frontendGeo.expression).toBe(`${plain.rules.frontendGeo.expression}${CELL_EGRESS_EXEMPTION}`);
    // The login gate is `A or B`: wrapped first, so the exemption covers /wp-login.php too. The fixture
    // references the agency IP list, so the plain gate is already wrapped (agency-orchestrator#206); the
    // cell egress exemption follows the agency list exemption, inside no second pair of parentheses.
    expect(plain.rules.loginGate.expression.startsWith("((")).toBe(true);
    expect(built.rules.loginGate.expression).toBe(`${plain.rules.loginGate.expression}${CELL_EGRESS_EXEMPTION}`);
    expect(wafLoginGateExpression(false, true)).toBe(`(${wafLoginGateExpression()})${CELL_EGRESS_EXEMPTION}`);
    // The country block and the agent skip rule are left as they are.
    expect(built.rules.countryBlock).toEqual(plain.rules.countryBlock);
    expect(built.rules.execSkip).toEqual(plain.rules.execSkip);

    const asn = buildEdgeAsnChallengeRule(ASNS, true);
    expect(asn.expression).toBe(`${buildEdgeAsnChallengeRule(ASNS).expression}${CELL_EGRESS_EXEMPTION}`);
    expect(CELL_EGRESS_EXEMPTION).toBe(" and not ip.src in $doubleyoup_cell_egress");
  });

  it("with the key, every all clause and site country deny gets the exemption; ip and User-Agent bans do not", () => {
    const verdict = buildEdgeClauses(CLAUSE_ENTRIES, ["cell-x.example.com"], PLATFORM_CHECK_IPS, undefined, true);
    if (!verdict.ok) {
      throw new Error(verdict.reason);
    }
    const exempted = verdict.clauses.filter((clause) => clause.endsWith(`${CELL_EGRESS_EXEMPTION})`));
    const notExempted = verdict.clauses.filter((clause) => !clause.includes(CELL_EGRESS_LIST_NAME));
    expect(exempted).toHaveLength(3);
    expect(exempted.some((clause) => clause.startsWith('(ip.geoip.country in {"BR"}'))).toBe(true);
    expect(notExempted).toEqual([
      '(http.user_agent contains "BadBot" and lower(http.host) in {"shop.example.com"})',
      '(ip.src in {192.0.2.7} and lower(http.host) in {"shop.example.com"})',
    ]);
    // A chunk written with the exemption is still read back as ours.
    for (const clause of verdict.clauses) {
      expect(isCanonicalEdgeClause(clause)).toBe(true);
    }
  });
});

// ── the audit logic ─────────────────────────────────────────────────────────────────────────────

const RETIRED_IP = "192.0.2.44";
const CURRENT_IP = "198.51.100.20";
const RETIRED_IPV6 = "2001:db8:1::44";
const CURRENT_IPV6 = "2001:db8:2::20";

function agencyRule(id: string, expression: string, overrides: Partial<AuditedWafRule> = {}): AuditedWafRule {
  return { id, description: `agency rule ${id}`, expression, action: "skip", enabled: true, ...overrides };
}

describe("auditWafRulesForCellIps", () => {
  const currentIps = [CURRENT_IP, CURRENT_IPV6];
  const retiredIps = [RETIRED_IP, RETIRED_IPV6];

  it("reports an IPv4 literal compared with eq", () => {
    const findings = auditWafRulesForCellIps([agencyRule("r1", `ip.src eq ${RETIRED_IP}`)], currentIps, retiredIps);
    expect(findings).toEqual([
      {
        ruleId: "r1",
        description: "agency rule r1",
        action: "skip",
        enabled: true,
        kind: "stale-ips",
        retiredEntries: [RETIRED_IP],
        missingCurrentIps: [CURRENT_IP, CURRENT_IPV6],
      },
    ]);
  });

  it("reports an IPv6 literal compared with ne, and a not ip.src in set", () => {
    const rules = [
      agencyRule("r-v6", `ip.src ne ${RETIRED_IPV6} and http.host eq "shop.example.com"`, { action: "block", enabled: false }),
      agencyRule("r-not", `not ip.src in {${RETIRED_IP}} and http.request.uri.path eq "/wp-login.php"`, { action: "block" }),
    ];
    const findings = auditWafRulesForCellIps(rules, currentIps, retiredIps);
    expect(findings.map((finding) => finding.ruleId)).toEqual(["r-v6", "r-not"]);
    expect(findings[0]).toMatchObject({ kind: "stale-ips", retiredEntries: [RETIRED_IPV6], action: "block", enabled: false });
  });

  it("checks every entry of a multi-entry set together", () => {
    const rule = agencyRule("r-set", `ip.src in {203.0.113.9 ${RETIRED_IP} ${CURRENT_IP}}`);
    const findings = auditWafRulesForCellIps([rule], currentIps, retiredIps);
    expect(findings).toMatchObject([{ ruleId: "r-set", retiredEntries: [RETIRED_IP], missingCurrentIps: [CURRENT_IPV6] }]);
  });

  it("reports a CIDR that covers a retired IP", () => {
    const rule = agencyRule("r-cidr", "ip.src in {192.0.2.0/24}");
    const findings = auditWafRulesForCellIps([rule], [CURRENT_IP], [RETIRED_IP]);
    expect(findings).toMatchObject([{ ruleId: "r-cidr", retiredEntries: ["192.0.2.0/24"], missingCurrentIps: [CURRENT_IP] }]);
  });

  it("does not report a rule that already covers every current IP", () => {
    const literal = agencyRule("r-ok", `ip.src in {${RETIRED_IP} ${CURRENT_IP} ${CURRENT_IPV6}}`);
    const viaCidr = agencyRule("r-ok-cidr", `ip.src in {${RETIRED_IP} 198.51.100.0/24 2001:db8:2::/48}`);
    expect(auditWafRulesForCellIps([literal, viaCidr], currentIps, retiredIps)).toEqual([]);
  });

  it("does not report a rule that names no retired IP", () => {
    const rule = agencyRule("r-other", "ip.src in {203.0.113.0/24} or ip.src.asnum in {64496}");
    expect(auditWafRulesForCellIps([rule], currentIps, retiredIps)).toEqual([]);
  });

  it("reports a list reference by name, but not the platform's egress list or a Cloudflare managed list", () => {
    const rules = [
      agencyRule("r-list", "ip.src in $agency_office_ips"),
      agencyRule("r-egress", `not ip.src in $${CELL_EGRESS_LIST_NAME}`),
      agencyRule("r-managed", "ip.src in $cf.open_proxies"),
    ];
    const findings = auditWafRulesForCellIps(rules, currentIps, retiredIps);
    expect(findings).toEqual([
      {
        ruleId: "r-list",
        description: "agency rule r-list",
        action: "skip",
        enabled: true,
        kind: "list-reference",
        listReference: "agency_office_ips",
      },
    ]);
  });

  it("ignores the platform's own rules", () => {
    const rules = [
      agencyRule("p1", `ip.src in {${RETIRED_IP}}`, { description: "doubleyoup-wpadmin-geo" }),
      agencyRule("p2", `ip.src in {${RETIRED_IP}}`, { description: "doubleyoup-edge-block:1" }),
      agencyRule("p3", "ip.src in $doubleyoup_ban_block", { description: "doubleyoup-edge-list-block" }),
    ];
    expect(auditWafRulesForCellIps(rules, currentIps, retiredIps)).toEqual([]);
  });
});

// ── ip-lock-egress-list-set ─────────────────────────────────────────────────────────────────────

describe("ip-lock-egress-list-set", () => {
  it("creates the list with the marker and the IPs, then a second run writes nothing", async () => {
    const kv = new MemoryKv();
    const api = new FakeListsApi().install();

    const first = await actuateIpLockEgressListSet({ ips: [RETIRED_IP, CURRENT_IP], version: 1 }, envWith(kv));
    expect(first).toMatchObject({ ok: true, created: true, added: 2, removed: 0, count: 2, version: 1 });
    expect(api.lists[0]).toMatchObject({ name: CELL_EGRESS_LIST_NAME, description: CELL_EGRESS_LIST_DESCRIPTION, kind: "ip" });
    expect(api.listIps(CELL_EGRESS_LIST_NAME)).toEqual([RETIRED_IP, CURRENT_IP].sort());
    expect(api.writes).toEqual(["create-list", `add ${RETIRED_IP},${CURRENT_IP}`]);
    expect(JSON.parse(kv.values.get(CELL_EGRESS_LIST_KV_KEY)!)).toMatchObject({ version: 1, ips: [RETIRED_IP, CURRENT_IP] });

    api.writes = [];
    const second = await actuateIpLockEgressListSet({ ips: [RETIRED_IP, CURRENT_IP], version: 1 }, envWith(kv));
    expect(second).toMatchObject({ ok: true, created: false, added: 0, removed: 0, operationIds: [] });
    expect(api.writes).toEqual([]);
  });

  it("removes and adds exactly the difference", async () => {
    const kv = new MemoryKv();
    const api = new FakeListsApi().install();
    const list = api.addList(CELL_EGRESS_LIST_NAME, CELL_EGRESS_LIST_DESCRIPTION, [RETIRED_IP, "203.0.113.5"]);
    const retiredItemId = list.items[0]?.id;

    const result = await actuateIpLockEgressListSet({ ips: ["203.0.113.5", CURRENT_IP], version: 2 }, envWith(kv));
    expect(result).toMatchObject({ ok: true, created: false, added: 1, removed: 1, operationIds: ["op-delete", "op-add"] });
    expect(api.writes).toEqual([`delete ${retiredItemId}`, `add ${CURRENT_IP}`]);
    expect(api.listIps(CELL_EGRESS_LIST_NAME)).toEqual(["203.0.113.5", CURRENT_IP].sort());
  });

  it("empties the list for []", async () => {
    const kv = new MemoryKv();
    const api = new FakeListsApi().install();
    api.addList(CELL_EGRESS_LIST_NAME, CELL_EGRESS_LIST_DESCRIPTION, [RETIRED_IP]);

    const result = await actuateIpLockEgressListSet({ ips: [], version: 3 }, envWith(kv));
    expect(result).toMatchObject({ ok: true, added: 0, removed: 1, count: 0 });
    expect(api.listIps(CELL_EGRESS_LIST_NAME)).toEqual([]);
  });

  it("treats an IPv6 address stored by Cloudflare as its /64 as held", async () => {
    const kv = new MemoryKv();
    const api = new FakeListsApi().install();
    api.addList(CELL_EGRESS_LIST_NAME, CELL_EGRESS_LIST_DESCRIPTION, ["2001:db8:2::/64"]);

    const result = await actuateIpLockEgressListSet({ ips: [CURRENT_IPV6], version: 1 }, envWith(kv));
    expect(result).toMatchObject({ ok: true, added: 0, removed: 0 });
    expect(api.writes).toEqual([]);
  });

  it("never writes a hand-made list of the same name", async () => {
    const kv = new MemoryKv();
    const api = new FakeListsApi().install();
    api.addList(CELL_EGRESS_LIST_NAME, "office IPs", [RETIRED_IP]);

    const result = await actuateIpLockEgressListSet({ ips: [CURRENT_IP], version: 1 }, envWith(kv));
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.detail).toMatch(/did not create/);
    }
    expect(api.writes).toEqual([]);
    expect(kv.values.has(CELL_EGRESS_LIST_KV_KEY)).toBe(false);
  });

  it("refuses a version older than the stored one and calls no API", async () => {
    const kv = new MemoryKv();
    kv.values.set(CELL_EGRESS_LIST_KV_KEY, JSON.stringify({ ips: [CURRENT_IP], version: 7, updatedAt: "2026-12-01T00:00:00.000Z" }));
    const api = new FakeListsApi().install();

    const result = await actuateIpLockEgressListSet({ ips: [RETIRED_IP], version: 6 }, envWith(kv));
    expect(result).toMatchObject({ ok: false, storedVersion: 7 });
    expect(vi.mocked(globalThis.fetch)).not.toHaveBeenCalled();
    expect(api.writes).toEqual([]);
  });

  it("names Account Filter Lists Edit when Cloudflare answers 403", async () => {
    const kv = new MemoryKv();
    const api = new FakeListsApi().install();
    api.denyStatus = 403;

    const result = await actuateIpLockEgressListSet({ ips: [CURRENT_IP], version: 1 }, envWith(kv));
    expect(result).toMatchObject({ ok: false, denied: true });
    if (!result.ok) {
      expect(result.detail).toMatch(/Account Filter Lists Edit/);
    }
    expect(kv.values.has(CELL_EGRESS_LIST_KV_KEY)).toBe(false);
  });
});

// ── waf-cell-ip-audit ───────────────────────────────────────────────────────────────────────────

/** A zone lookup and one custom-rules entrypoint read; any other call fails the test. */
function installZoneRulesFake(entrypointStatus: number, rules: AuditedWafRule[]): string[] {
  const calls: string[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push(`${method} ${url}`);
    if (url.startsWith("https://api.cloudflare.com/client/v4/zones?")) {
      return jsonResponse({ success: true, result: [{ id: ZONE_ID, name: "example.com", account: { id: ACCOUNT_ID } }] });
    }
    if (url === `https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/rulesets/phases/http_request_firewall_custom/entrypoint`) {
      if (entrypointStatus !== 200) {
        return jsonResponse({ success: false, errors: [{ message: "no" }] }, entrypointStatus);
      }
      return jsonResponse({ success: true, result: { id: "rs-custom", rules } });
    }
    throw new Error(`unexpected ${method} ${url}`);
  });
  return calls;
}

describe("waf-cell-ip-audit", () => {
  const params = { zone: "example.com", currentIps: [CURRENT_IP], retiredIps: [RETIRED_IP] };

  it("reads the custom rules with GETs only and reports the stale agency rule", async () => {
    const calls = installZoneRulesFake(200, [
      agencyRule("r1", `ip.src in {${RETIRED_IP}}`),
      agencyRule("p1", `ip.src in {${RETIRED_IP}}`, { description: "doubleyoup-login-gate" }),
    ]);
    const result = await actuateWafCellIpAudit(params, { CF_DNS_API_TOKEN: "cf-token" } as unknown as Env);
    expect(result).toMatchObject({ ok: true, zone: "example.com", rulesRead: 2 });
    if (result.ok) {
      expect(result.findings.map((finding) => finding.ruleId)).toEqual(["r1"]);
    }
    expect(calls.every((call) => call.startsWith("GET "))).toBe(true);
  });

  it("a zone without custom rules has no findings", async () => {
    installZoneRulesFake(404, []);
    const result = await actuateWafCellIpAudit(params, { CF_DNS_API_TOKEN: "cf-token" } as unknown as Env);
    expect(result).toEqual({ ok: true, op: "waf-cell-ip-audit", zone: "example.com", rulesRead: 0, findings: [] });
  });

  it("names the zone WAF read permission when Cloudflare answers 403", async () => {
    installZoneRulesFake(403, []);
    const result = await actuateWafCellIpAudit(params, { CF_DNS_API_TOKEN: "cf-token" } as unknown as Env);
    expect(result).toMatchObject({ ok: false, denied: true });
    if (!result.ok) {
      expect(result.detail).toMatch(/Zone WAF Read/);
    }
  });
});
