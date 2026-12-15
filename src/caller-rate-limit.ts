// hub#840: the per-IP rate limit that runs BEFORE any auth, signature check or body read.
//
// It runs in `fetch()` right after the IP lock (src/ip-lock.ts) and before any handler, so a caller from
// outside cannot make the Worker do expensive work (a body read, an ed25519 verify, a nonce Durable
// Object call, an outbound call) by sending many requests. An IP-lock miss in `enforce` mode never gets
// here: it is already a bare 404 and does not count.
//
// The limit uses the Workers Rate Limiting binding (`[[ratelimits]]` in wrangler.toml), one binding per
// limit class. The binding takes any `limit` with a period of 10 or 60 seconds, so it supports all three
// values below. It counts per Cloudflare location and is eventually consistent, so the limit is
// approximate. That is enough here: the goal is to stop a flood, not to meter it exactly.
//
// The existing onboarding limit after the proof check (src/onboarding-auth.ts) stays as it is.
//
// The key is the caller's `CF-Connecting-IP`. A missing or unreadable header counts against one shared
// "missing" key, so it can not skip the limit.
//
// Logs hold the route, the class and a count. They never hold a caller IP.

import type { Env } from "./env.js";
import { formatIpNetwork, parseIpAddress, MEDIA_ROUTE_PREFIX, AGENT_CLI_ROUTE_PREFIX } from "./ip-lock.js";
import { ENROLL_HOST_PATH } from "./enroll-host.js";
import { readSessionMcpToken, sessionMcpTokenFingerprint, SESSION_MCP_PATH } from "./session-mcp-relay.js";

export type CallerRateLimitClass = "setup" | "actuate" | "site" | "sessionMcp" | "sessionMcpIp";

/** The window of every binding, in seconds. It is also the `Retry-After` of a refusal. */
export const CALLER_RATE_LIMIT_PERIOD_SECONDS = 60;

/**
 * The requests allowed in one window for each class. These numbers must match the `limit` of the
 * `[[ratelimits]]` entries in wrangler.toml: the binding enforces the value in wrangler.toml, this
 * table is only for the log line and the README.
 */
export const CALLER_RATE_LIMITS: Record<CallerRateLimitClass, number> = {
  setup: 10,
  actuate: 600,
  site: 1200,
  sessionMcp: 600,
  sessionMcpIp: 6000,
};

/** The key used for a request with no usable `CF-Connecting-IP`. An IP address never has this text. */
export const MISSING_CALLER_KEY = "missing";

/**
 * The limit class of a route, or null when the route is not limited. Only the routes that do work are
 * limited: GET / and GET /health stay open. The path is already normalised (no trailing slash).
 *
 *   setup:   POST /validate, GET /whoami, POST /complete, POST /enroll-host
 *   actuate: POST /actuate
 *   site:    POST /media/* (also /media/backup-actuate) and POST /agent-cli/*. One shared counter per IP:
 *            both are called from the same cell egress IPs.
 *   sessionMcp: POST /mcp, the relay of site-scoped session MCP calls (agency-orchestrator#203). Its own class:
 *            many sessions of a cell call it from the one gateway address, so it is counted per session token
 *            (see callerRateLimitKeyForClass) and does not share the "site" counter.
 *
 * "sessionMcpIp" is never returned here. It is the second, coarser counter of the /mcp route (IP only, 10x the
 * per-token limit), checked in checkCallerRateLimit before the per-token counter. Without it a caller could send
 * each request with a new random well-formed token: every token hash is a new key, so the per-token counter
 * would never fire, and every request would reach app with the Worker's own login. The IP-only limit sits above
 * the number of real sessions behind one cell gateway address.
 */
export function callerRateLimitClassForRoute(method: string, path: string): CallerRateLimitClass | null {
  if (method === "POST" && (path === "/validate" || path === "/complete" || path === ENROLL_HOST_PATH)) {
    return "setup";
  }
  if (method === "GET" && path === "/whoami") {
    return "setup";
  }
  if (method === "POST" && path === "/actuate") {
    return "actuate";
  }
  if (method === "POST" && path.startsWith(MEDIA_ROUTE_PREFIX)) {
    return "site";
  }
  if (method === "POST" && path.startsWith(AGENT_CLI_ROUTE_PREFIX)) {
    return "site";
  }
  if (method === "POST" && path === SESSION_MCP_PATH) {
    return "sessionMcp";
  }
  return null;
}

function bindingForClass(env: Env, limitClass: CallerRateLimitClass): RateLimit | undefined {
  if (limitClass === "setup") {
    return env.CALLER_LIMIT_SETUP;
  }
  if (limitClass === "actuate") {
    return env.CALLER_LIMIT_ACTUATE;
  }
  if (limitClass === "sessionMcp") {
    return env.CALLER_LIMIT_SESSION_MCP;
  }
  if (limitClass === "sessionMcpIp") {
    return env.CALLER_LIMIT_SESSION_MCP_IP;
  }
  return env.CALLER_LIMIT_SITE;
}

/**
 * The rate-limit key of a request: the canonical text of `CF-Connecting-IP` (so "::ffff:192.0.2.9" and
 * "192.0.2.9" share one counter), or the shared "missing" key when the header is absent or not an address.
 */
export function callerRateLimitKey(request: Request): string {
  const headerText = request.headers.get("CF-Connecting-IP");
  if (headerText === null) {
    return MISSING_CALLER_KEY;
  }
  const address = parseIpAddress(headerText);
  if (address === null) {
    return MISSING_CALLER_KEY;
  }
  return formatIpNetwork(address);
}

/** The key of the session MCP relay: the caller key and the hash of the session token. */
const SESSION_MCP_NO_TOKEN_SUFFIX = "no-token";

/**
 * The rate-limit key for a class. Every class but sessionMcp counts per caller IP. The session MCP relay counts per
 * IP AND token hash: the sessions of one cell all arrive from the cell's gateway address, so a per-IP counter
 * would let one busy session block the others. The key holds a hash of the token, never the token. A request with
 * no token of the right shape gets the 401 of the relay with no outbound call, so it shares one key per IP.
 */
export async function callerRateLimitKeyForClass(request: Request, limitClass: CallerRateLimitClass): Promise<string> {
  const callerKey = callerRateLimitKey(request);
  if (limitClass !== "sessionMcp") {
    return callerKey;
  }
  const token = readSessionMcpToken(request);
  if (token === null) {
    return `${callerKey}|${SESSION_MCP_NO_TOKEN_SUFFIX}`;
  }
  const tokenFingerprint = await sessionMcpTokenFingerprint(token);
  return `${callerKey}|${tokenFingerprint}`;
}

// How many requests this isolate has refused. It is a count for the log line: it says how busy the
// flood is without naming a caller. It restarts with the isolate.
let refusalCountInThisIsolate = 0;
const classesWarnedAboutMissingBinding = new Set<CallerRateLimitClass>();

/**
 * Count the request against the caller's IP. Returns the 429 to send in its place, or null to go on.
 * `Retry-After` is the window length: the binding does not say when the window ends, and the window is
 * never longer than this.
 *
 * A binding that is not configured (a fork that has not taken the new wrangler.toml yet) lets the
 * request through and writes one log line per isolate. The Worker keeps working as before.
 *
 * The /mcp route has two counters: the IP-only one first, then the per-token one.
 */
export async function checkCallerRateLimit(request: Request, env: Env, path: string): Promise<Response | null> {
  const limitClass = callerRateLimitClassForRoute(request.method, path);
  if (limitClass === null) {
    return null;
  }
  if (limitClass === "sessionMcp") {
    const ipOnlyRefusal = await checkOneRateLimitClass(request, env, path, "sessionMcpIp");
    if (ipOnlyRefusal !== null) {
      return ipOnlyRefusal;
    }
  }
  return checkOneRateLimitClass(request, env, path, limitClass);
}

async function checkOneRateLimitClass(
  request: Request,
  env: Env,
  path: string,
  limitClass: CallerRateLimitClass,
): Promise<Response | null> {
  const binding = bindingForClass(env, limitClass);
  if (binding === undefined) {
    if (!classesWarnedAboutMissingBinding.has(limitClass)) {
      classesWarnedAboutMissingBinding.add(limitClass);
      console.warn(`rate-limit: no binding for class=${limitClass}; the per-IP limit is off until wrangler.toml is deployed`);
    }
    return null;
  }

  const outcome = await binding.limit({ key: await callerRateLimitKeyForClass(request, limitClass) });
  if (outcome.success) {
    return null;
  }

  refusalCountInThisIsolate += 1;
  console.warn(
    `rate-limit: refused route=${request.method} ${path} class=${limitClass} ` +
      `limit=${CALLER_RATE_LIMITS[limitClass]}/${CALLER_RATE_LIMIT_PERIOD_SECONDS}s ` +
      `refusals=${refusalCountInThisIsolate}`,
  );
  return new Response(JSON.stringify({ ok: false, error: "too many requests" }), {
    status: 429,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "retry-after": String(CALLER_RATE_LIMIT_PERIOD_SECONDS),
    },
  });
}
