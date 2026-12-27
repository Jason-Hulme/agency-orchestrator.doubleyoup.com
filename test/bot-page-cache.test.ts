// hub#284 (agency-orchestrator#16) — the bot page cache ops.
//
// What these tests pin:
//   - the exact rule text of the two x-dy-bot request-header Transform Rules (edge-bot-header-rule.ts);
//   - CLASSIFICATION, simulated locally: a small evaluator of the Rules-language subset the builder uses
//     runs the built expressions against request models (verified category, user agent, host, incoming
//     headers), in phase order. Real verified crawlers cannot be invoked on demand, so this is the
//     evidence for the positive path and the Google/Bing exclusion; the live proof is in the README;
//   - bot-header-rule-upsert through the real POST /actuate route against a stateful ruleset API mock:
//     missing/existing entrypoints, foreign rules untouched, idempotence, drift and order repair,
//     rollback, duplicates, permission and plan failures, a refused field, partial writes and retry;
//   - bot-cache-control through POST /actuate: routing to the site's own cell agent (two cells, a moved site),
//     forwarding, validation, failure propagation and the failure log.

import { describe, it, expect, vi, afterEach, beforeAll } from "vitest";
import type { Env } from "../src/env.js";
import worker from "../src/index.js";
import { canonicalizeDispatchJob, type DispatchJob } from "../src/dispatch-verify.js";
import { validateBotCacheControlParams, validateBotHeaderRuleUpsertParams } from "../src/dispatch-params.js";
import {
  BOT_HEADER_LEASE_TTL_MS,
  BOT_HEADER_REQUEST_TIMEOUT_MS,
  BOT_HEADER_RUN_DEADLINE_MS,
  actuateBotHeaderRuleUpsert,
  type BotHeaderRunLimits,
} from "../src/actuate-bot-cache.js";
import {
  BOT_HEADER_MARK_RULE_DESCRIPTION,
  BOT_HEADER_PHASE,
  BOT_HEADER_STRIP_RULE_DESCRIPTION,
  buildBotHeaderRules,
  type BotHeaderRule,
} from "../src/edge-bot-header-rule.js";

// ── a tiny evaluator for the Rules-language subset the builder emits ─────────────────────────────
//
// Supported: and / or / not, parentheses, `<value> eq|ne|contains "<s>"`, `<value> in {"a" "b"}`,
// ends_with(<value>, "<s>"), starts_with(<value>, "<s>"), lower(<value>), and the fields http.host,
// http.user_agent and cf.verified_bot_category. Anything else throws, so a builder change that leaves this
// subset fails loudly here instead of passing by accident.

interface RequestModel {
  host: string;
  userAgent: string;
  /** "" for an unverified client, as Cloudflare sets it. */
  verifiedBotCategory: string;
  /** Incoming headers in order, names as the client sent them. */
  headers: Array<[string, string]>;
}

type Token = { kind: "word"; text: string } | { kind: "string"; text: string } | { kind: "punct"; text: string };

function tokenize(expression: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  while (index < expression.length) {
    const character = expression[index] as string;
    if (character === " ") {
      index += 1;
      continue;
    }
    if (character === '"') {
      const end = expression.indexOf('"', index + 1);
      if (end === -1) throw new Error("unterminated string");
      tokens.push({ kind: "string", text: expression.slice(index + 1, end) });
      index = end + 1;
      continue;
    }
    if ("(){},".includes(character)) {
      tokens.push({ kind: "punct", text: character });
      index += 1;
      continue;
    }
    const match = /^[a-z_.]+/.exec(expression.slice(index));
    if (!match) throw new Error(`unexpected character ${character} at ${index}`);
    tokens.push({ kind: "word", text: match[0] });
    index += match[0].length;
  }
  return tokens;
}

function evaluateExpression(expression: string, request: RequestModel): boolean {
  const tokens = tokenize(expression);
  let position = 0;
  const peek = (): Token | undefined => tokens[position];
  const take = (): Token => {
    const token = tokens[position];
    if (!token) throw new Error("unexpected end");
    position += 1;
    return token;
  };
  const expectPunct = (text: string): void => {
    const token = take();
    if (token.kind !== "punct" || token.text !== text) throw new Error(`expected ${text}`);
  };
  const fieldValue = (name: string): string => {
    if (name === "http.host") return request.host;
    if (name === "http.user_agent") return request.userAgent;
    if (name === "cf.verified_bot_category") return request.verifiedBotCategory;
    throw new Error(`unsupported field ${name}`);
  };
  const parseValue = (): string => {
    const token = take();
    if (token.kind === "string") return token.text;
    if (token.kind === "word" && token.text === "lower") {
      expectPunct("(");
      const inner = parseValue();
      expectPunct(")");
      return inner.toLowerCase();
    }
    if (token.kind === "word") return fieldValue(token.text);
    throw new Error(`unexpected ${token.text}`);
  };
  const parsePrimary = (): boolean => {
    const token = peek();
    if (token?.kind === "punct" && token.text === "(") {
      take();
      const inner = parseOr();
      expectPunct(")");
      return inner;
    }
    if (token?.kind === "word" && (token.text === "ends_with" || token.text === "starts_with")) {
      take();
      expectPunct("(");
      const subject = parseValue();
      expectPunct(",");
      const affix = parseValue();
      expectPunct(")");
      return token.text === "ends_with" ? subject.endsWith(affix) : subject.startsWith(affix);
    }
    const left = parseValue();
    const operator = take();
    if (operator.kind !== "word") throw new Error("expected an operator");
    if (operator.text === "in") {
      expectPunct("{");
      const members: string[] = [];
      while (!(peek()?.kind === "punct" && peek()?.text === "}")) {
        members.push(parseValue());
      }
      expectPunct("}");
      return members.includes(left);
    }
    const right = parseValue();
    if (operator.text === "eq") return left === right;
    if (operator.text === "ne") return left !== right;
    if (operator.text === "contains") return left.includes(right);
    throw new Error(`unsupported operator ${operator.text}`);
  };
  const parseUnary = (): boolean => {
    const token = peek();
    if (token?.kind === "word" && token.text === "not") {
      take();
      return !parseUnary();
    }
    return parsePrimary();
  };
  const parseAnd = (): boolean => {
    let value = parseUnary();
    while (peek()?.kind === "word" && peek()?.text === "and") {
      take();
      const right = parseUnary();
      value = value && right;
    }
    return value;
  };
  const parseOr = (): boolean => {
    let value = parseAnd();
    while (peek()?.kind === "word" && peek()?.text === "or") {
      take();
      const right = parseAnd();
      value = value || right;
    }
    return value;
  };
  const result = parseOr();
  if (position !== tokens.length) throw new Error("trailing tokens");
  return result;
}

/**
 * Run the phase's rules in order, as Cloudflare does for request-header rewrites, and return the headers
 * the origin receives. Header names compare case-insensitively; `remove` drops every copy, `set` replaces
 * every copy with exactly one value.
 */
function runPhase(rules: BotHeaderRule[], request: RequestModel): Array<[string, string]> {
  let headers = [...request.headers];
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (!evaluateExpression(rule.expression, request)) continue;
    const rewrites = (rule.action_parameters as { headers: Record<string, { operation: string; value?: string }> }).headers;
    for (const [name, rewrite] of Object.entries(rewrites)) {
      headers = headers.filter(([headerName]) => headerName.toLowerCase() !== name);
      if (rewrite.operation === "set") {
        headers.push([name, rewrite.value as string]);
      }
    }
  }
  return headers;
}

function markerValues(headers: Array<[string, string]>): string[] {
  return headers.filter(([name]) => name.toLowerCase() === "x-dy-bot").map(([, value]) => value);
}

function builtRules(enabled = true): { strip: BotHeaderRule; mark: BotHeaderRule } {
  const built = buildBotHeaderRules({ hostSuffix: "-production.example.com", enabled });
  if (!built.ok) throw new Error(built.reason);
  return built.rules;
}

function botRequest(overrides: Partial<RequestModel>): RequestModel {
  return { host: "acme-production.example.com", userAgent: "Mozilla/5.0", verifiedBotCategory: "", headers: [], ...overrides };
}

const GPTBOT_UA = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)";
const GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const GOOGLEOTHER_UA = "Mozilla/5.0 (compatible; GoogleOther)";
const BINGBOT_UA = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";

describe("bot marker rules: exact rule text", () => {
  it("builds the strip rule (always on) and the mark rule with the exact category and exclusion clauses", () => {
    const rules = builtRules();
    const hostClause =
      '(ends_with(http.host, "-production.example.com") or (not http.host contains ".example.com" and http.host ne "example.com" and not starts_with(http.host, "media.")))';
    expect(rules.strip).toEqual({
      description: "doubleyoup: bot page cache (strip client x-dy-bot)",
      expression: hostClause,
      action: "rewrite",
      action_parameters: { headers: { "x-dy-bot": { operation: "remove" } } },
      enabled: true,
    });
    expect(rules.mark).toEqual({
      description: "doubleyoup: bot page cache (mark verified bots)",
      expression:
        `${hostClause} and cf.verified_bot_category in {"AI Crawler" "AI Search" "Search Engine Crawler"} and ` +
        'not (lower(http.user_agent) contains "google" or lower(http.user_agent) contains "bing" or ' +
        'lower(http.user_agent) contains "msnbot" or lower(http.user_agent) contains "adidxbot" or ' +
        'lower(http.user_agent) contains "microsoftpreview")',
      action: "rewrite",
      action_parameters: { headers: { "x-dy-bot": { operation: "set", value: "1" } } },
      enabled: true,
    });
  });

  it("a rollback switches only the mark rule off; the strip rule stays on", () => {
    const rules = builtRules(false);
    expect(rules.strip.enabled).toBe(true);
    expect(rules.mark.enabled).toBe(false);
  });

  it("refuses a suffix outside the grammar (nothing reaches a quoted string)", () => {
    for (const hostSuffix of ['-production.example.com" or true or "', "example.com", "-production.EXAMPLE.com", "-production."]) {
      expect(buildBotHeaderRules({ hostSuffix, enabled: true }).ok).toBe(false);
    }
  });
});

describe("bot marker rules: simulated classification (local evidence, no live crawler)", () => {
  const rules = builtRules();
  const phase = [rules.strip, rules.mark];

  it("marks eligible VERIFIED AI and search bots with exactly x-dy-bot: 1", () => {
    const eligible: Array<[string, string]> = [
      ["AI Crawler", GPTBOT_UA],
      ["AI Crawler", "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"],
      ["AI Search", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"],
      ["AI Search", "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"],
      ["Search Engine Crawler", "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)"],
      ["Search Engine Crawler", "Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)"],
    ];
    for (const [verifiedBotCategory, userAgent] of eligible) {
      const headers = runPhase(phase, botRequest({ verifiedBotCategory, userAgent }));
      expect(markerValues(headers), userAgent).toEqual(["1"]);
    }
  });

  it("never marks Googlebot, GoogleOther, bingbot or other Google/Bing family fetches, in any case, even in an eligible category", () => {
    const excluded = [
      GOOGLEBOT_UA,
      GOOGLEOTHER_UA,
      BINGBOT_UA,
      "Mozilla/5.0 (compatible; GOOGLEBOT/2.1)",
      "Mozilla/5.0 (compatible; GoOgLeOtHeR)",
      "Mozilla/5.0 (compatible; BingBot/2.0)",
      "Mozilla/5.0 (Windows NT 10.0) BingPreview/1.0b",
      "msnbot/2.0b (+http://search.msn.com/msnbot.htm)",
      "Mozilla/5.0 (compatible; adidxbot/2.0)",
      "Mozilla/5.0 (compatible; Google-InspectionTool/1.0)",
      "Mozilla/5.0 (compatible; Storebot-Google/1.0)",
    ];
    for (const category of ["Search Engine Crawler", "AI Crawler", "AI Search"]) {
      for (const userAgent of excluded) {
        const headers = runPhase(phase, botRequest({ verifiedBotCategory: category, userAgent, headers: [["x-dy-bot", "1"]] }));
        expect(markerValues(headers), `${category} ${userAgent}`).toEqual([]);
      }
    }
  });

  it("never marks an UNVERIFIED or spoofed crawler user agent, and strips its own marker", () => {
    for (const userAgent of [GPTBOT_UA, "ClaudeBot/1.0", "PerplexityBot/1.0", "DuckDuckBot/1.1"]) {
      const headers = runPhase(phase, botRequest({ verifiedBotCategory: "", userAgent, headers: [["x-dy-bot", "1"]] }));
      expect(markerValues(headers), userAgent).toEqual([]);
    }
  });

  it("never marks a verified bot outside the eligible categories (AI Assistant, monitoring, ...)", () => {
    for (const category of ["AI Assistant", "Monitoring & Analytics", "Search Engine Optimization", "Advertising & Marketing"]) {
      const headers = runPhase(phase, botRequest({ verifiedBotCategory: category, userAgent: "ChatGPT-User/1.0" }));
      expect(markerValues(headers), category).toEqual([]);
    }
  });

  it("strips every duplicate and mixed-case client copy; an eligible bot ends with exactly one 1", () => {
    const incoming: Array<[string, string]> = [
      ["X-DY-Bot", "1"],
      ["x-dy-bot", "0"],
      ["x-Dy-BOT", "1, 1"],
      ["accept", "text/html"],
    ];
    const human = runPhase(phase, botRequest({ headers: incoming }));
    expect(markerValues(human)).toEqual([]);
    expect(human).toContainEqual(["accept", "text/html"]);
    const bot = runPhase(phase, botRequest({ verifiedBotCategory: "AI Crawler", userAgent: GPTBOT_UA, headers: incoming }));
    expect(markerValues(bot)).toEqual(["1"]);
  });

  it("covers customer domains (custom hostnames) and leaves the zone apex, in-zone tooling and media hosts alone", () => {
    const customHost = runPhase(phase, botRequest({ host: "www.customer.example.org", verifiedBotCategory: "AI Crawler", userAgent: GPTBOT_UA }));
    expect(markerValues(customHost)).toEqual(["1"]);
    const spoofOnCustomHost = runPhase(phase, botRequest({ host: "www.customer.example.org", headers: [["x-dy-bot", "1"]] }));
    expect(markerValues(spoofOnCustomHost)).toEqual([]);
    for (const host of ["example.com", "app.example.com", "media.customer.example.org"]) {
      const headers = runPhase(phase, botRequest({ host, verifiedBotCategory: "AI Crawler", userAgent: GPTBOT_UA, headers: [["x-dy-bot", "agency-own"]] }));
      // Neither rule matches: the agency's unrelated application keeps its own header, and nothing is added.
      expect(markerValues(headers), host).toEqual(["agency-own"]);
    }
  });

  it("strip-before-set is load-bearing: the reverse order fails CLOSED (no marker), and a rollback still strips spoofs", () => {
    const reversed = runPhase([rules.mark, rules.strip], botRequest({ verifiedBotCategory: "AI Crawler", userAgent: GPTBOT_UA }));
    expect(markerValues(reversed)).toEqual([]);
    const rolledBack = builtRules(false);
    const spoof = runPhase([rolledBack.strip, rolledBack.mark], botRequest({ headers: [["x-dy-bot", "1"]] }));
    expect(markerValues(spoof)).toEqual([]);
    const bot = runPhase([rolledBack.strip, rolledBack.mark], botRequest({ verifiedBotCategory: "AI Crawler", userAgent: GPTBOT_UA }));
    expect(markerValues(bot)).toEqual([]);
  });
});

// ── signing and the /actuate route ───────────────────────────────────────────────────────────────

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

let publicKeyPem = "";
let privateKey: CryptoKey;
let nonceCounter = 0;
const FREEZE_MS = Date.parse("2026-12-27T00:00:00.000Z");
const CF_TOKEN = "cf-dns-token-bot";
const AGENT_URL = "https://cell-web.agency.example";
const AGENT_TOKEN = "web-agent-token-secret-value";

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", pair.publicKey)) as ArrayBuffer);
  publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
  privateKey = pair.privateKey;
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  heldLeases.clear();
  leaseCalls.length = 0;
  clockOffsetMs = 0;
});

// The tests' clock: Date.now() (frozen inside actuate()) plus an offset a test moves forward to let time pass.
let clockOffsetMs = 0;
function testNow(): number {
  return Date.now() + clockOffsetMs;
}

// An in-memory NonceStore: every nonce is fresh, and the leases behave like the Durable Object's
// (acquireLease drops expired leases on the test clock, then is "busy" while another holder has the key).
// One map for all instances: the tests use one zone.
const heldLeases = new Map<string, { holder: string; expiresAtMs: number }>();
const leaseCalls: Array<{ kind: "acquire" | "release"; instance: string; leaseKey: string }> = [];

function leaseStoreFor(instance: string) {
  return {
    consume: async () => "fresh" as const,
    acquireLease: async (leaseKey: string, holder: string, ttlMs: number): Promise<"acquired" | "busy"> => {
      leaseCalls.push({ kind: "acquire", instance, leaseKey });
      const held = heldLeases.get(leaseKey);
      if (held !== undefined && held.expiresAtMs <= testNow()) {
        heldLeases.delete(leaseKey);
      }
      if (heldLeases.has(leaseKey)) {
        return "busy";
      }
      heldLeases.set(leaseKey, { holder, expiresAtMs: testNow() + ttlMs });
      return "acquired";
    },
    releaseLease: async (leaseKey: string, holder: string): Promise<void> => {
      leaseCalls.push({ kind: "release", instance, leaseKey });
      if (heldLeases.get(leaseKey)?.holder === holder) {
        heldLeases.delete(leaseKey);
      }
    },
  };
}

const freshNonceStore = {
  idFromName: (name: string) => ({ name }),
  get: (id: { name: string }) => leaseStoreFor(id.name),
} as unknown as Env["NONCE_STORE"];

function agencyEnv(overrides: Partial<Env> = {}): Env {
  return {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: "secret-xyz",
    DY_SIGNING_PUBLIC_KEY: publicKeyPem,
    CF_DNS_API_TOKEN: CF_TOKEN,
    CELL_AGENT_URL: AGENT_URL,
    CELL_AGENT_TOKEN: AGENT_TOKEN,
    NONCE_STORE: freshNonceStore,
    ...overrides,
  };
}

async function actuate(op: string, params: unknown, env: Env = agencyEnv()): Promise<Response> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(FREEZE_MS));
  nonceCounter += 1;
  const job: DispatchJob = {
    op: op as DispatchJob["op"],
    params: JSON.stringify(params),
    accountId: "acct_agency_1",
    timestamp: new Date(FREEZE_MS).toISOString(),
    nonce: nonceCounter.toString(16).padStart(32, "0"),
  };
  const canonical = new TextEncoder().encode(canonicalizeDispatchJob(job));
  const signature = bytesToBase64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, canonical)));
  const request = new Request("http://localhost/actuate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ job, signature }),
  });
  return worker.fetch(request, env);
}

function jsonReply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

// ── a stateful ruleset API for the late-transform phase ──────────────────────────────────────────

interface StoredRule {
  id: string;
  description?: string;
  expression?: string;
  action?: string;
  action_parameters?: unknown;
  enabled?: boolean;
}

interface RulesetApiOptions {
  /** null = the phase has no entrypoint (404). */
  rules: StoredRule[] | null;
  plan?: string;
  denyRead?: number;
  denyWrite?: number;
  /** A Cloudflare 400 for a write whose rule has this description. */
  refuseDescription?: string;
  /** The zone lookup waits for this promise (holds a run inside its lease). */
  holdZoneLookup?: Promise<void>;
  /** An append of a rule with this description stores two copies (a writer outside the Worker's lease). */
  duplicateOnAppend?: string;
  /**
   * Runs at each phase read (1-based count) AFTER the answer was taken from the state, before it is returned:
   * a test parks a run here, so the run resumes with a snapshot that other runs may have made stale.
   */
  onEntrypointRead?: (readNumber: number) => void | Promise<void>;
  /** Runs at each zone lookup (1-based count), before the answer: a test moves the clock or parks a run here. */
  onZoneLookup?: (lookupNumber: number) => void | Promise<void>;
  /**
   * The write of a rule with this description gets no definite answer: the connection fails, Cloudflare's edge
   * answers a gateway status, the API accepts it with an unreadable body, or no answer comes before the call's
   * timeout. `lands` says whether the write is applied now, later (`deliverDelayed`), or never. Only the
   * first such write is ambiguous.
   */
  ambiguousWrite?: {
    description: string;
    kind: "connection-lost" | "gateway-502" | "unreadable-200" | "hang";
    lands: "now" | "later" | "never";
  };
}

interface Call {
  method: string;
  path: string;
  body?: Record<string, unknown>;
}

interface RulesetApi {
  calls: Call[];
  state: () => StoredRule[] | null;
  /** Apply the ambiguous write that Cloudflare is still processing (ambiguousWrite.lands "later"). */
  deliverDelayed: () => void;
}

function mockRulesetApi(options: RulesetApiOptions): RulesetApi {
  let stored: StoredRule[] | null = options.rules === null ? null : options.rules.map((rule) => ({ ...rule }));
  let nextId = 0;
  let zoneLookups = 0;
  let entrypointReads = 0;
  let ambiguousWriteDone = false;
  let delayed: (() => void) | null = null;
  const calls: Call[] = [];
  const appendRule = (rule: StoredRule): void => {
    nextId += 1;
    stored = [...(stored ?? []), { ...rule, id: `new-${nextId}` }];
  };
  const entrypointPath = `/client/v4/zones/zone-1/rulesets/phases/${BOT_HEADER_PHASE}/entrypoint`;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const parsed = new URL(urlOf(input));
    const method = init?.method ?? "GET";
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${CF_TOKEN}`);
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    calls.push({ method, path: parsed.pathname, body });
    // A whole-ruleset replacement would clobber the agency's rules: never allowed.
    expect(method).not.toBe("PUT");

    if (parsed.pathname === "/client/v4/zones" && method === "GET") {
      expect(parsed.searchParams.get("name")).toBe("example.com");
      zoneLookups += 1;
      if (options.onZoneLookup !== undefined) await options.onZoneLookup(zoneLookups);
      if (options.holdZoneLookup !== undefined) await options.holdZoneLookup;
      return jsonReply({ success: true, result: [{ id: "zone-1", name: "example.com", plan: { legacy_id: options.plan ?? "pro" } }] });
    }
    if (parsed.pathname === entrypointPath && method === "GET") {
      if (options.denyRead !== undefined) return jsonReply({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, options.denyRead);
      entrypointReads += 1;
      let reply: Response;
      if (stored === null) {
        reply = jsonReply({ success: false, errors: [{ code: 10003, message: "could not find entrypoint ruleset" }] }, 404);
      } else {
        reply = jsonReply({ success: true, result: { id: "rs-late", rules: stored } });
      }
      if (options.onEntrypointRead !== undefined) await options.onEntrypointRead(entrypointReads);
      return reply;
    }
    if (method !== "GET") {
      if (options.denyWrite !== undefined) return jsonReply({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, options.denyWrite);
      const ruleDescription = (body?.description ?? (body?.rules as StoredRule[] | undefined)?.[0]?.description) as string | undefined;
      if (options.refuseDescription !== undefined && ruleDescription === options.refuseDescription) {
        return jsonReply({ success: false, errors: [{ code: 20120, message: "unknown field cf.verified_bot_category in this phase" }] }, 400);
      }
      const ambiguous = options.ambiguousWrite;
      if (ambiguous !== undefined && !ambiguousWriteDone && ruleDescription === ambiguous.description) {
        // Only the first write of that rule is ambiguous; later runs get normal answers.
        ambiguousWriteDone = true;
        // Only appends are made ambiguous here: the tests start from a phase that already has its entrypoint.
        expect(parsed.pathname).toBe("/client/v4/zones/zone-1/rulesets/rs-late/rules");
        const land = (): void => appendRule(body as unknown as StoredRule);
        if (ambiguous.lands === "now") land();
        if (ambiguous.lands === "later") delayed = land;
        if (ambiguous.kind === "connection-lost") throw new TypeError("Network connection lost.");
        if (ambiguous.kind === "gateway-502") return new Response("<html>502 Bad Gateway</html>", { status: 502 });
        if (ambiguous.kind === "unreadable-200") return new Response("{\"success\":tr", { status: 200 });
        // "hang": no answer until the Worker's own timeout aborts the call.
        return await new Promise<Response>((_resolve, reject) => {
          const signal = init?.signal;
          if (!signal) throw new Error("a write without a timeout signal");
          signal.addEventListener("abort", () => reject(signal.reason));
        });
      }
    }
    if (parsed.pathname === "/client/v4/zones/zone-1/rulesets" && method === "POST") {
      expect(body?.phase).toBe(BOT_HEADER_PHASE);
      expect(stored).toBeNull();
      nextId += 1;
      stored = (body?.rules as StoredRule[]).map((rule) => ({ ...rule, id: `new-${nextId}` }));
      return jsonReply({ success: true, result: { id: "rs-late", rules: stored } });
    }
    if (parsed.pathname === "/client/v4/zones/zone-1/rulesets/rs-late/rules" && method === "POST") {
      appendRule(body as unknown as StoredRule);
      if (options.duplicateOnAppend !== undefined && body?.description === options.duplicateOnAppend) {
        nextId += 1;
        stored = [...(stored ?? []), { ...(body as unknown as StoredRule), id: `other-writer-${nextId}` }];
      }
      return jsonReply({ success: true, result: { id: "rs-late", rules: stored } });
    }
    const patch = /^\/client\/v4\/zones\/zone-1\/rulesets\/rs-late\/rules\/([^/]+)$/.exec(parsed.pathname);
    if (patch && method === "PATCH") {
      const ruleId = decodeURIComponent(patch[1] as string);
      const rules = [...(stored ?? [])];
      const from = rules.findIndex((rule) => rule.id === ruleId);
      expect(from).not.toBe(-1);
      const { position, ...definition } = body as Record<string, unknown> & { position?: { after: string } };
      const updated = { ...(definition as unknown as StoredRule), id: ruleId };
      rules.splice(from, 1);
      let insertAt = from;
      if (position !== undefined) insertAt = rules.findIndex((rule) => rule.id === position.after) + 1;
      rules.splice(insertAt, 0, updated);
      stored = rules;
      return jsonReply({ success: true, result: { id: "rs-late", rules: stored } });
    }
    throw new Error(`unexpected fetch ${method} ${parsed.pathname}`);
  });
  const deliverDelayed = (): void => {
    if (delayed === null) throw new Error("no delayed write");
    delayed();
    delayed = null;
  };
  return { calls, state: () => stored, deliverDelayed };
}

function writesOf(calls: Call[]): Call[] {
  return calls.filter((call) => call.method !== "GET");
}

const FOREIGN_RULE: StoredRule = {
  id: "agency-1",
  description: "agency: add x-app header",
  expression: 'http.host eq "app.example.com"',
  action: "rewrite",
  action_parameters: { headers: { "x-app": { operation: "set", value: "yes" } } },
  enabled: true,
};

function withIds(): { strip: StoredRule; mark: StoredRule } {
  const rules = builtRules();
  return { strip: { ...rules.strip, id: "strip-1" }, mark: { ...rules.mark, id: "mark-1" } };
}

async function resultOf(response: Response): Promise<Record<string, unknown>> {
  expect(response.status).toBe(200);
  return (await response.json()) as Record<string, unknown>;
}

describe("bot-header-rule-upsert through POST /actuate", () => {
  const params = { hostSuffix: "-production.example.com", enabled: true };

  it("no entrypoint: creates it with the STRIP rule, then appends the MARK rule after it", async () => {
    const api = mockRulesetApi({ rules: null });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result).toMatchObject({ ok: true, op: "bot-header-rule-upsert", zone: "example.com", enabled: true, plan: "pro" });
    expect((result.rules as Array<{ action: string; role: string }>).map((rule) => [rule.role, rule.action])).toEqual([
      ["strip", "created"],
      ["mark", "created"],
    ]);
    const writes = writesOf(api.calls);
    expect(writes.map((write) => [write.method, write.path])).toEqual([
      ["POST", "/client/v4/zones/zone-1/rulesets"],
      ["POST", "/client/v4/zones/zone-1/rulesets/rs-late/rules"],
    ]);
    expect(writes[0]?.body).toEqual({ name: "default", kind: "zone", phase: BOT_HEADER_PHASE, rules: [builtRules().strip] });
    expect(writes[1]?.body).toEqual(builtRules().mark);
    expect(api.state()?.map((rule) => rule.description)).toEqual([BOT_HEADER_STRIP_RULE_DESCRIPTION, BOT_HEADER_MARK_RULE_DESCRIPTION]);
  });

  it("existing ruleset: appends both rules and never touches the agency's own rule", async () => {
    const api = mockRulesetApi({ rules: [FOREIGN_RULE] });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(true);
    for (const write of writesOf(api.calls)) {
      expect(write.path).not.toContain(FOREIGN_RULE.id);
    }
    const state = api.state() ?? [];
    expect(state[0]).toEqual(FOREIGN_RULE);
    expect(state.map((rule) => rule.description)).toEqual([FOREIGN_RULE.description, BOT_HEADER_STRIP_RULE_DESCRIPTION, BOT_HEADER_MARK_RULE_DESCRIPTION]);
  });

  it("a re-run on a converged zone writes nothing (idempotent retry)", async () => {
    const { strip, mark } = withIds();
    const api = mockRulesetApi({ rules: [FOREIGN_RULE, strip, mark] });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(true);
    expect((result.rules as Array<{ action: string }>).map((rule) => rule.action)).toEqual(["unchanged", "unchanged"]);
    expect(writesOf(api.calls)).toEqual([]);
  });

  it("repairs drift in place: a weakened MARK expression and a disabled STRIP are PATCHed back", async () => {
    const { strip, mark } = withIds();
    const weakened = { ...mark, expression: 'http.user_agent contains "GPTBot"' };
    const api = mockRulesetApi({ rules: [{ ...strip, enabled: false }, weakened] });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect((result.rules as Array<{ action: string }>).map((rule) => rule.action)).toEqual(["updated", "updated"]);
    const writes = writesOf(api.calls);
    expect(writes.map((write) => [write.method, write.path])).toEqual([
      ["PATCH", "/client/v4/zones/zone-1/rulesets/rs-late/rules/strip-1"],
      ["PATCH", "/client/v4/zones/zone-1/rulesets/rs-late/rules/mark-1"],
    ]);
    expect(api.state()).toEqual([strip, mark]);
  });

  it("repairs order drift: a MARK rule before the STRIP rule is moved directly after it; foreign rules keep their place", async () => {
    const { strip, mark } = withIds();
    const api = mockRulesetApi({ rules: [mark, FOREIGN_RULE, strip] });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect((result.rules as Array<{ action: string }>).map((rule) => rule.action)).toEqual(["unchanged", "moved"]);
    const writes = writesOf(api.calls);
    expect(writes).toHaveLength(1);
    expect(writes[0]?.body).toEqual({ ...builtRules().mark, position: { after: "strip-1" } });
    expect(api.state()?.map((rule) => rule.id)).toEqual([FOREIGN_RULE.id, "strip-1", "mark-1"]);
  });

  it("rollback: the MARK rule is switched off in place and the STRIP rule stays on", async () => {
    const { strip, mark } = withIds();
    const api = mockRulesetApi({ rules: [strip, mark] });
    const result = await resultOf(await actuate("bot-header-rule-upsert", { ...params, enabled: false }));
    expect(result).toMatchObject({ ok: true, enabled: false });
    expect(writesOf(api.calls)).toHaveLength(1);
    const state = api.state() ?? [];
    expect(state.find((rule) => rule.id === "strip-1")?.enabled).toBe(true);
    expect(state.find((rule) => rule.id === "mark-1")?.enabled).toBe(false);
  });

  it("rollback on a fresh zone installs the spoof strip only and never creates a MARK rule to disable it", async () => {
    const api = mockRulesetApi({ rules: null });
    const result = await resultOf(await actuate("bot-header-rule-upsert", { ...params, enabled: false }));
    expect((result.rules as Array<{ action: string; role: string }>).map((rule) => [rule.role, rule.action])).toEqual([
      ["strip", "created"],
      ["mark", "absent"],
    ]);
    expect(api.state()?.map((rule) => rule.description)).toEqual([BOT_HEADER_STRIP_RULE_DESCRIPTION]);
  });

  it("two rules with one of our descriptions: refuses before any write", async () => {
    const { strip, mark } = withIds();
    const api = mockRulesetApi({ rules: [strip, { ...strip, id: "strip-2" }, mark] });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/ambiguous/);
    expect(writesOf(api.calls)).toEqual([]);
  });

  it("a token without Transform Rules: Edit gets an actionable denial and no write (read 403, write 401)", async () => {
    let api = mockRulesetApi({ rules: null, denyRead: 403 });
    let result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/CF_DNS_API_TOKEN needs Zone → Transform Rules: Edit/);
    expect(writesOf(api.calls)).toEqual([]);
    vi.restoreAllMocks();

    api = mockRulesetApi({ rules: [], denyWrite: 401 });
    result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/Transform Rules: Edit/);
    expect(result.rules).toEqual([]);
  });

  it("a full plan refuses before any write, naming the limit; a rollback on the same zone still runs", async () => {
    const foreign: StoredRule[] = [];
    for (let index = 0; index < 10; index += 1) foreign.push({ ...FOREIGN_RULE, id: `agency-${index}`, description: `agency rule ${index}` });
    let api = mockRulesetApi({ rules: foreign, plan: "free" });
    let result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/refused before any write: phase http_request_late_transform on plan free allows 10/);
    expect(writesOf(api.calls)).toEqual([]);
    vi.restoreAllMocks();

    const { strip, mark } = withIds();
    api = mockRulesetApi({ rules: [...foreign, strip, mark], plan: "free" });
    result = await resultOf(await actuate("bot-header-rule-upsert", { ...params, enabled: false }));
    expect(result.ok).toBe(true);
  });

  it("Cloudflare refusing the MARK rule (unsupported field) is a partial write with a clear error, never a weaker rule; a retry converges", async () => {
    const api = mockRulesetApi({ rules: [], refuseDescription: BOT_HEADER_MARK_RULE_DESCRIPTION });
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/STRIP rule is in place \(created\), but the MARK rule was not written/);
    expect(result.detail).toMatch(/unknown field cf\.verified_bot_category/);
    expect(result.detail).toMatch(/never falls back to a user-agent-only rule/);
    expect((result.rules as Array<{ role: string; action: string }>).map((rule) => [rule.role, rule.action])).toEqual([["strip", "created"]]);
    // Exactly one MARK attempt, with the full rule text: no second, weaker body.
    const markWrites = writesOf(api.calls).filter((write) => write.body?.description === BOT_HEADER_MARK_RULE_DESCRIPTION);
    expect(markWrites).toHaveLength(1);
    expect(markWrites[0]?.body).toEqual(builtRules().mark);
    const afterFirstRun = api.state() ?? [];
    vi.restoreAllMocks();

    // The retry starts from the partial state and adds only the MARK rule.
    const retryApi = mockRulesetApi({ rules: afterFirstRun });
    const retry = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(retry.ok).toBe(true);
    expect((retry.rules as Array<{ action: string }>).map((rule) => rule.action)).toEqual(["unchanged", "created"]);
    expect(writesOf(retryApi.calls)).toHaveLength(1);
  });

  it("overlapping upserts for one zone: the second is refused as busy with no write, so no duplicate is created; a later run converges", async () => {
    let releaseZoneLookup = (): void => {};
    const holdZoneLookup = new Promise<void>((resolve) => {
      releaseZoneLookup = resolve;
    });
    const api = mockRulesetApi({ rules: [FOREIGN_RULE], holdZoneLookup });
    const firstRun = actuate("bot-header-rule-upsert", params);
    // Let the first run take the lease and park on the zone lookup.
    for (let tick = 0; tick < 50 && leaseCalls.length === 0; tick += 1) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    expect(leaseCalls[0]).toEqual({ kind: "acquire", instance: "bot-header-lease:example.com", leaseKey: "example.com" });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const second = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(second).toMatchObject({ ok: false, op: "bot-header-rule-upsert", zone: "example.com", rules: [] });
    expect(String(second.detail)).toContain("busy");
    expect(warn.mock.calls.some((call) => String(call[0]).includes("bot-header-rule-upsert example.com: busy"))).toBe(true);

    releaseZoneLookup();
    const first = await resultOf(await firstRun);
    expect(first.ok).toBe(true);
    const descriptions = (api.state() ?? []).map((rule) => rule.description);
    expect(descriptions).toEqual([FOREIGN_RULE.description, BOT_HEADER_STRIP_RULE_DESCRIPTION, BOT_HEADER_MARK_RULE_DESCRIPTION]);
    expect(heldLeases.size).toBe(0);

    const third = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(third.ok).toBe(true);
    expect((third.rules as Array<{ action: string }>).map((rule) => rule.action)).toEqual(["unchanged", "unchanged"]);
  });

  it("a duplicate that appears during the run (a writer outside the lease) is reported after the write, not as success", async () => {
    mockRulesetApi({ rules: [FOREIGN_RULE], duplicateOnAppend: BOT_HEADER_MARK_RULE_DESCRIPTION });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result).toMatchObject({ ok: false, zone: "example.com" });
    expect(String(result.detail)).toContain("after the write");
    expect(String(result.detail)).toContain(BOT_HEADER_MARK_RULE_DESCRIPTION);
    expect((result.rules as unknown[]).length).toBe(2);
    expect(heldLeases.size).toBe(0);
  });

  // ── the lease is a real guarantee: the run ends inside it, and an UNKNOWN write keeps it ──

  // A run limit on the tests' clock, so a test can let time pass without waiting.
  const testLimits = (overrides: Partial<BotHeaderRunLimits> = {}): BotHeaderRunLimits => ({
    runDeadlineMs: BOT_HEADER_RUN_DEADLINE_MS,
    requestTimeoutMs: BOT_HEADER_REQUEST_TIMEOUT_MS,
    now: testNow,
    ...overrides,
  });

  it("the run's deadline and every call's timeout end well inside the lease", () => {
    // Five calls at most (zone, read, two writes, check read), each bounded, inside the deadline.
    expect(5 * BOT_HEADER_REQUEST_TIMEOUT_MS).toBeLessThanOrEqual(BOT_HEADER_RUN_DEADLINE_MS);
    expect(BOT_HEADER_RUN_DEADLINE_MS * 2).toBeLessThanOrEqual(BOT_HEADER_LEASE_TTL_MS);
  });

  it("every Cloudflare call of a run carries a timeout signal", async () => {
    mockRulesetApi({ rules: [FOREIGN_RULE] });
    const fetchSpy = vi.mocked(globalThis.fetch);
    const result = await resultOf(await actuate("bot-header-rule-upsert", params));
    expect(result.ok).toBe(true);
    expect(fetchSpy.mock.calls.length).toBe(5);
    for (const call of fetchSpy.mock.calls) {
      expect(call[1]?.signal).toBeInstanceOf(AbortSignal);
    }
  });

  it("lease expiry: a run that stalled past its lease never writes from its stale read, so a newer run's MARK is not duplicated", async () => {
    const { strip } = withIds();
    let resumeStalledRead = (): void => {};
    const stalledRead = new Promise<void>((resolve) => {
      resumeStalledRead = resolve;
    });
    let newerRun: Promise<unknown> | null = null;
    const api = mockRulesetApi({
      rules: [FOREIGN_RULE, strip],
      onEntrypointRead: async (readNumber) => {
        if (readNumber !== 1) return;
        // Run A has read the phase without MARK. Its reply stalls until its lease has expired.
        clockOffsetMs += BOT_HEADER_LEASE_TTL_MS + 1000;
        // Run B takes the expired lease, appends MARK and reports ok, while A is parked.
        newerRun = actuateBotHeaderRuleUpsert(params, agencyEnv(), testLimits());
        await newerRun;
        await stalledRead;
      },
    });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const runA = actuateBotHeaderRuleUpsert(params, agencyEnv(), testLimits());
    for (let tick = 0; tick < 100 && newerRun === null; tick += 1) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    const runB = (await (newerRun as unknown as Promise<unknown>)) as Record<string, unknown>;
    expect(runB).toMatchObject({ ok: true, enabled: true });
    resumeStalledRead();
    const resultA = await runA;
    expect(resultA.ok).toBe(false);
    if (resultA.ok) return;
    expect(resultA.detail).toMatch(/run time limit reached/);
    expect(resultA.detail).toMatch(/the MARK rule was not written/);
    expect(resultA.rules).toEqual([expect.objectContaining({ role: "strip", action: "unchanged" })]);
    // Exactly one MARK (B's): A started no write after its deadline.
    const marks = (api.state() ?? []).filter((rule) => rule.description === BOT_HEADER_MARK_RULE_DESCRIPTION);
    expect(marks).toHaveLength(1);
    const markAppends = writesOf(api.calls).filter((write) => write.body?.description === BOT_HEADER_MARK_RULE_DESCRIPTION);
    expect(markAppends).toHaveLength(1);
    expect(warn.mock.calls.some((call) => String(call[0]).includes("run time limit reached"))).toBe(true);
  });

  it("a slow zone lookup that uses up the run's time stops the run before its first phase call", async () => {
    const api = mockRulesetApi({
      rules: [FOREIGN_RULE],
      onZoneLookup: () => {
        clockOffsetMs += BOT_HEADER_RUN_DEADLINE_MS;
      },
    });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await actuateBotHeaderRuleUpsert(params, agencyEnv(), testLimits());
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.detail).toMatch(/run time limit reached/);
    expect(api.calls.map((call) => call.path)).toEqual(["/client/v4/zones"]);
    // A definite stop with no write in the air: the lease is released at once.
    expect(heldLeases.size).toBe(0);
  });

  for (const kind of ["connection-lost", "gateway-502", "unreadable-200", "hang"] as const) {
    it(`an UNKNOWN write (${kind}) is reported as UNKNOWN and keeps the zone's lease, so the next run is busy`, async () => {
      const { strip } = withIds();
      mockRulesetApi({
        rules: [FOREIGN_RULE, strip],
        ambiguousWrite: { description: BOT_HEADER_MARK_RULE_DESCRIPTION, kind, lands: "never" },
      });
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const result = await actuateBotHeaderRuleUpsert(params, agencyEnv(), testLimits({ requestTimeoutMs: 50 }));
      expect(result.ok).toBe(false);
      if (result.ok) return;
      expect(result.detail).toContain("the MARK rule may or may not have been written: UNKNOWN:");
      expect(result.detail).toContain("lease is kept");
      expect(result.rules).toEqual([expect.objectContaining({ role: "strip", action: "unchanged" })]);
      expect(heldLeases.size).toBe(1);
      expect(leaseCalls.filter((call) => call.kind === "release")).toEqual([]);
      expect(warn.mock.calls.some((call) => String(call[0]).includes("ended UNKNOWN; its lease is kept"))).toBe(true);

      const next = await actuateBotHeaderRuleUpsert({ ...params, enabled: false }, agencyEnv(), testLimits());
      expect(next.ok).toBe(false);
      if (next.ok) return;
      expect(next.detail).toContain("busy");
    });
  }

  it("a definite refusal (HTTP 400 or 500) is not UNKNOWN: the lease is released", async () => {
    mockRulesetApi({ rules: [], refuseDescription: BOT_HEADER_MARK_RULE_DESCRIPTION });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await actuateBotHeaderRuleUpsert(params, agencyEnv(), testLimits());
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.detail).not.toContain("UNKNOWN");
    expect(heldLeases.size).toBe(0);
  });

  it("a delayed MARK landing after a 502 cannot undo a rollback: the rollback waits for the lease, then switches the landed MARK off", async () => {
    const { strip } = withIds();
    const api = mockRulesetApi({
      rules: [FOREIGN_RULE, strip],
      ambiguousWrite: { description: BOT_HEADER_MARK_RULE_DESCRIPTION, kind: "gateway-502", lands: "later" },
    });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const enable = await actuateBotHeaderRuleUpsert(params, agencyEnv(), testLimits());
    expect(enable.ok).toBe(false);
    if (enable.ok) return;
    expect(enable.detail).toContain("UNKNOWN:");

    // The rollback right after the 502 is refused: it cannot read the phase without MARK and report ok.
    const earlyRollback = await actuateBotHeaderRuleUpsert({ ...params, enabled: false }, agencyEnv(), testLimits());
    expect(earlyRollback.ok).toBe(false);
    if (earlyRollback.ok) return;
    expect(earlyRollback.detail).toContain("busy");

    // Cloudflare applies the enabled MARK late, inside the lease.
    api.deliverDelayed();
    expect((api.state() ?? []).find((rule) => rule.description === BOT_HEADER_MARK_RULE_DESCRIPTION)?.enabled).toBe(true);

    // After the lease expires, the rollback reads the landed MARK and switches it off.
    clockOffsetMs += BOT_HEADER_LEASE_TTL_MS;
    const rollback = await actuateBotHeaderRuleUpsert({ ...params, enabled: false }, agencyEnv(), testLimits());
    expect(rollback).toMatchObject({ ok: true, enabled: false });
    const marks = (api.state() ?? []).filter((rule) => rule.description === BOT_HEADER_MARK_RULE_DESCRIPTION);
    expect(marks).toHaveLength(1);
    expect(marks[0]?.enabled).toBe(false);
    expect((api.state() ?? []).find((rule) => rule.description === BOT_HEADER_STRIP_RULE_DESCRIPTION)?.enabled).toBe(true);
  });

  it("refuses an expression, a phase, a header or a ruleset smuggled into the params, with no API call", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    for (const extra of [
      { expression: "true" },
      { phase: "http_request_firewall_custom" },
      { header: "x-other" },
      { rules: [] },
      { categories: ["Search Engine Crawler"] },
    ]) {
      const response = await actuate("bot-header-rule-upsert", { ...params, ...extra });
      expect(response.status).toBe(400);
    }
    for (const bad of [{ hostSuffix: "example.com", enabled: true }, { hostSuffix: "-production.example.com" }, { hostSuffix: "-production.example.com", enabled: "yes" }]) {
      expect(validateBotHeaderRuleUpsertParams(bad).ok).toBe(false);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("bot-cache-control through POST /actuate", () => {
  interface AgentCall {
    url: string;
    method: string;
    auth: string | null;
    redirect: string | undefined;
    hasSignal: boolean;
    body: Record<string, unknown>;
  }

  function mockAgent(reply: (call: AgentCall) => Response | Promise<Response>): AgentCall[] {
    const calls: AgentCall[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const call: AgentCall = {
        url: urlOf(input),
        method: init?.method ?? "GET",
        auth: new Headers(init?.headers).get("authorization"),
        redirect: init?.redirect,
        hasSignal: init?.signal instanceof AbortSignal,
        body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      };
      calls.push(call);
      return reply(call);
    });
    return calls;
  }

  function onAnswer(call: AgentCall): Response {
    return jsonReply({
      ok: true,
      slug: call.body.slug,
      action: call.body.action,
      state: "on",
      ttlSeconds: call.body.ttlSeconds ?? 86400,
      generation: "1767000000-0a1b2c3d",
      changed: true,
    });
  }

  it("forwards on/off/purge to the agency's own web-node agent with its own token, bounded, no redirect follow", async () => {
    const calls = mockAgent((call) => {
      if (call.body.action === "off") {
        return jsonReply({ ok: true, slug: call.body.slug, action: "off", state: "off", ttlSeconds: null, generation: null, changed: false });
      }
      return onAnswer(call);
    });
    const on = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on", ttlSeconds: 86400 }));
    expect(on).toEqual({
      ok: true,
      op: "bot-cache-control",
      slug: "acme",
      action: "on",
      state: "on",
      ttlSeconds: 86400,
      generation: "1767000000-0a1b2c3d",
      changed: true,
    });
    const off = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "off" }));
    expect(off).toMatchObject({ ok: true, state: "off", ttlSeconds: null, generation: null, changed: false });
    const purge = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "purge" }));
    expect(purge).toMatchObject({ ok: true, action: "purge", state: "on" });

    expect(calls).toHaveLength(3);
    for (const call of calls) {
      expect(call.url).toBe(`${AGENT_URL}/nginx-bot-cache`);
      expect(call.method).toBe("POST");
      expect(call.auth).toBe(`Bearer ${AGENT_TOKEN}`);
      expect(call.redirect).toBe("manual");
      expect(call.hasSignal).toBe(true);
    }
    expect(calls[0]?.body).toEqual({ slug: "acme", action: "on", ttlSeconds: 86400 });
    // The agent URL is the routing selector only: it never reaches the agent.
    expect(calls[1]?.body).toEqual({ slug: "acme", action: "off" });
    expect(JSON.stringify([on, off, purge])).not.toContain(AGENT_TOKEN);
  });

  it("relays each named agent refusal by name with its status", async () => {
    const cases: Array<[number, Record<string, unknown>, string]> = [
      [404, { ok: false, reason: "not-hosted-here" }, "not-hosted-here"],
      [409, { ok: false, reason: "edge-cache-off" }, "edge-cache-off"],
      [409, { ok: false, reason: "maps-outdated" }, "maps-outdated"],
      [409, { ok: false, reason: "disk-low", stderr: "free 90 MiB" }, "disk-low"],
      [500, { ok: false, reason: "nginx-config-refused", stderr: "nginx: [emerg]" }, "nginx-config-refused"],
      [500, { ok: false, reason: "script-failed", code: 1, stderr: "boom" }, "script-failed"],
      [400, { error: "bad slug" }, "agent-bad-request"],
    ];
    for (const [status, body, reason] of cases) {
      mockAgent(() => jsonReply(body, status));
      const result = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "purge" }));
      expect(result, reason).toMatchObject({ ok: false, op: "bot-cache-control", reason, agentStatus: status });
      vi.restoreAllMocks();
    }
  });

  it("an agent without the endpoint, a rejected token, a redirect or an unreachable agent each fail by name", async () => {
    mockAgent(() => new Response("Not Found", { status: 404 }));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "endpoint-missing" });
    vi.restoreAllMocks();

    mockAgent(() => jsonReply({ error: "unauthorized" }, 401));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "agent-auth" });
    vi.restoreAllMocks();

    mockAgent(() => new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "agent-redirect" });
    vi.restoreAllMocks();

    mockAgent(() => {
      throw new TypeError("network down");
    });
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "agent-unreachable" });
    vi.restoreAllMocks();

    mockAgent(() => {
      throw new DOMException("timed out", "TimeoutError");
    });
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "agent-timeout" });
  });

  it("a 200 that does not match the request, or an oversized reply, is never a success", async () => {
    mockAgent(() => jsonReply({ ok: true, slug: "other", action: "on", state: "on", ttlSeconds: 86400, generation: "1767000000-0a1b2c3d", changed: true }));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "result-unknown" });
    vi.restoreAllMocks();

    mockAgent((call) => jsonReply({ ok: true, slug: call.body.slug, action: "on", state: "on", ttlSeconds: 3600, generation: "1767000000-0a1b2c3d", changed: true }));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on", ttlSeconds: 86400 }))).toMatchObject({ ok: false, reason: "result-unknown" });
    vi.restoreAllMocks();

    mockAgent(() => jsonReply({ ok: true, slug: "acme", action: "off", state: "on", ttlSeconds: 86400, generation: "1767000000-0a1b2c3d", changed: true }));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "off" }))).toMatchObject({ ok: false, reason: "result-unknown" });
    vi.restoreAllMocks();

    mockAgent(() => new Response("x".repeat(70 * 1024), { status: 200 }));
    expect(await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }))).toMatchObject({ ok: false, reason: "agent-error" });
  });

  it("sends nothing when this Worker holds no bearer for the job's agent host", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const unpaired = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "on" }, agencyEnv({ CELL_AGENT_TOKEN: undefined })));
    expect(unpaired).toMatchObject({ ok: false, reason: "not-configured" });
    const unknownHost = await resultOf(await actuate("bot-cache-control", { agentUrl: "https://cell-other.evil.example", slug: "acme", action: "purge" }));
    expect(unknownHost).toMatchObject({ ok: false, reason: "not-configured" });
    expect(String(unknownHost.detail)).toContain("cell-other.evil.example");
    expect(fetchSpy).not.toHaveBeenCalled();
    const lines = warn.mock.calls.map((call) => String(call[0])).filter((line) => line.startsWith("bot-cache-control"));
    expect(lines).toHaveLength(2);
  });

  it("two cells: each job reaches the site's own cell agent with that cell's bearer, also after the site moved", async () => {
    const CELL_B_URL = "https://cell-b-web.agency.example";
    const CELL_B_TOKEN = "cell-b-web-agent-bearer-0123456789abcdef";
    const env = agencyEnv({
      SOFTWARE_INVENTORY_CREDENTIALS: JSON.stringify({ agents: { "cell-b-web.agency.example": CELL_B_TOKEN } }),
    });
    const calls = mockAgent((call) => onAnswer(call));
    // The site lives on cell A; then it moves to cell B and app's registry names B's agent.
    const onCellA = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "moved-site", action: "purge" }, env));
    const onCellB = await resultOf(await actuate("bot-cache-control", { agentUrl: CELL_B_URL, slug: "moved-site", action: "purge" }, env));
    expect(onCellA.ok).toBe(true);
    expect(onCellB.ok).toBe(true);
    expect(calls.map((call) => [call.url, call.auth])).toEqual([
      [`${AGENT_URL}/nginx-bot-cache`, `Bearer ${AGENT_TOKEN}`],
      [`${CELL_B_URL}/nginx-bot-cache`, `Bearer ${CELL_B_TOKEN}`],
    ]);
  });

  it("every failure writes one token-free log line (unreachable agent on a purge)", async () => {
    mockAgent(() => {
      throw new TypeError("network down");
    });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const result = await resultOf(await actuate("bot-cache-control", { agentUrl: AGENT_URL, slug: "acme", action: "purge" }));
    expect(result).toMatchObject({ ok: false, reason: "agent-unreachable" });
    const lines = warn.mock.calls.map((call) => call.map(String).join(" ")).filter((line) => line.startsWith("bot-cache-control"));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("bot-cache-control purge acme via cell-web.agency.example: agent-unreachable");
    expect(lines[0]).not.toContain(AGENT_TOKEN);
  });

  it("refuses a URL, a command, a bad slug, a bad action or a TTL out of bounds, with no call", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const refused: unknown[] = [
      { agentUrl: AGENT_URL, slug: "acme", action: "on", url: "https://evil.example/" },
      { slug: "acme", action: "on" },
      { agentUrl: `${AGENT_URL}/exec`, slug: "acme", action: "on" },
      { agentUrl: `${AGENT_URL}:8443`, slug: "acme", action: "on" },
      { agentUrl: `${AGENT_URL}/`, slug: "acme", action: "on" },
      { agentUrl: "http://cell-web.agency.example", slug: "acme", action: "on" },
      { agentUrl: "https://10.0.0.5", slug: "acme", action: "on" },
      { agentUrl: AGENT_URL, agentToken: "x".repeat(64), slug: "acme", action: "on" },
      { agentUrl: AGENT_URL, slug: "acme", action: "on", command: "rm -rf /" },
      { agentUrl: AGENT_URL, slug: "../etc", action: "on" },
      { agentUrl: AGENT_URL, slug: "Acme", action: "on" },
      { agentUrl: AGENT_URL, slug: "a".repeat(51), action: "on" },
      { agentUrl: AGENT_URL, slug: "acme", action: "flush" },
      { agentUrl: AGENT_URL, slug: "acme", action: "purge", ttlSeconds: 3600 },
      { agentUrl: AGENT_URL, slug: "acme", action: "on", ttlSeconds: 59 },
      { agentUrl: AGENT_URL, slug: "acme", action: "on", ttlSeconds: 604801 },
      { agentUrl: AGENT_URL, slug: "acme", action: "on", ttlSeconds: 3600.5 },
      { agentUrl: AGENT_URL, slug: "acme", action: "on", ttlSeconds: "3600" },
    ];
    for (const params of refused) {
      expect(validateBotCacheControlParams(params).ok, JSON.stringify(params)).toBe(false);
      const response = await actuate("bot-cache-control", params);
      expect(response.status).toBe(400);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(validateBotCacheControlParams({ agentUrl: AGENT_URL, slug: "acme-2", action: "on", ttlSeconds: 604800 })).toEqual({
      ok: true,
      params: { agentUrl: AGENT_URL, slug: "acme-2", action: "on", ttlSeconds: 604800 },
    });
  });
});
