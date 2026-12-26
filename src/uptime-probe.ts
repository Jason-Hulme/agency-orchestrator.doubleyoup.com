// agency-orchestrator#255 (doubleyoup#22): ONE uptime check of one site's production homepage.
//
// What a check is (app docs/uptime-monitoring.md):
//   - an unauthenticated HTTPS GET of `https://<host>/`, where <host> is the registered production host from app's
//     manifest. No cookie, no token, no agency secret and no privileged header is ever attached: the request carries
//     only `accept` and an honest `user-agent`. Monitoring is never made green by a WAF bypass;
//   - at most three redirects, each only to `https://` on the default port and only to `host` or one of the site's
//     own registered redirect hosts. Any other redirect is a failed check (`redirect`), and the redirect target is
//     never fetched;
//   - ten seconds for the whole chain, measured from the start of the first request;
//   - latency is the time from the start of the first request to the final response headers;
//   - every response body is cancelled once its headers are read, so no page content is downloaded or kept;
//   - success is a final 2xx. A non-2xx final answer, a DNS, TLS or connect error, a timeout, a refused redirect
//     and a Cloudflare challenge (`cf-mitigated: challenge`) are failed checks with their category.
//
// Public-only egress: the host and each redirect host must pass isPublicProbeHost (a public DNS name; never an IP
// literal, a port, a single label or a private-use name), so a manifest or a redirect cannot point the probe at a
// private or local address by name. A public name that RESOLVES to a private address is refused by the Workers
// runtime itself: a Worker's outbound fetch leaves from Cloudflare's edge and cannot reach private, loopback or
// link-local networks. The check runs in the agency's Cloudflare Worker, never on a hosting node, and never uses the
// cell agent, a loopback or an origin-bypass address.
//
// The vantage point: Cloudflare's edge location that runs the Worker. A cached homepage answers from the edge, so a
// check measures public-edge reachability and latency, not origin health and not a multi-region browser SLA.

import { isPublicProbeHost, UPTIME_LATENCY_MAX_MS, type UptimeFailureCategory } from "./uptime-protocol.js";

export const PROBE_TIMEOUT_MS = 10_000;
export const PROBE_MAX_REDIRECTS = 3;
/** The worst-case number of fetches one check makes: the first request plus every redirect. */
export const PROBE_MAX_FETCHES = 1 + PROBE_MAX_REDIRECTS;

// An honest, fixed user agent. Nothing grants it access: it only lets a site owner recognise the check in a log.
export const PROBE_USER_AGENT = "doubleyoup-uptime/1 (agency Worker homepage check)";

export interface ProbeTarget {
  host: string;
  redirectHosts: string[];
}

export type ProbeResult =
  | { outcome: "up"; httpStatus: number; latencyMs: number }
  | { outcome: "down"; httpStatus: number | null; latencyMs: number | null; failureCategory: UptimeFailureCategory };

/** The network and the clock of a check. Tests pass fakes; the Worker passes the global fetch and Date.now. */
export interface ProbeDependencies {
  fetch: (request: Request) => Promise<Response>;
  now: () => number;
  timeoutMs?: number;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function clampLatency(milliseconds: number): number {
  const whole = Math.round(milliseconds);
  if (whole < 0) {
    return 0;
  }
  if (whole > UPTIME_LATENCY_MAX_MS) {
    return UPTIME_LATENCY_MAX_MS;
  }
  return whole;
}

/** Drop the body without reading it. A failed cancel is harmless: the content is never read either way. */
async function discardBody(response: Response): Promise<void> {
  if (response.body === null) {
    return;
  }
  try {
    await response.body.cancel();
  } catch {
    // The stream was already closed or errored; there is nothing left to drop.
  }
}

/**
 * The next URL of a redirect, or null when the redirect is refused: a missing or unparsable Location, a scheme
 * other than https, a port, user info, or a host that is not one of this site's registered hosts.
 */
export function allowedRedirectUrl(location: string | null, currentUrl: URL, allowedHosts: Set<string>): URL | null {
  if (location === null || location.length === 0 || location.length > 2048) {
    return null;
  }
  let next: URL;
  try {
    next = new URL(location, currentUrl);
  } catch {
    return null;
  }
  if (next.protocol !== "https:") {
    return null;
  }
  if (next.port !== "" || next.username !== "" || next.password !== "") {
    return null;
  }
  if (!isPublicProbeHost(next.hostname)) {
    return null;
  }
  if (!allowedHosts.has(next.hostname)) {
    return null;
  }
  return next;
}

/** True when Cloudflare answered with a challenge (a managed, JS or interactive challenge) instead of the page. */
export function isCloudflareChallenge(response: Response): boolean {
  const mitigated = response.headers.get("cf-mitigated");
  if (mitigated === null) {
    return false;
  }
  return mitigated.trim().toLowerCase() === "challenge";
}

/**
 * The failure category of a fetch that threw. The Workers runtime reports DNS, TLS and connect failures as
 * exceptions whose message names the cause; anything unrecognised is `other`, never a guess at a cause.
 */
export function classifyFetchError(error: unknown, timedOut: boolean): UptimeFailureCategory {
  if (timedOut) {
    return "timeout";
  }
  if (typeof error === "object" && error !== null) {
    const name = (error as { name?: unknown }).name;
    if (name === "TimeoutError" || name === "AbortError") {
      return "timeout";
    }
  }
  let message = "";
  if (error instanceof Error) {
    message = error.message.toLowerCase();
  } else if (typeof error === "string") {
    message = error.toLowerCase();
  }
  if (/\bdns\b|resolve|not known|nxdomain|no such host|enotfound|name or service/.test(message)) {
    return "dns";
  }
  if (/\btls\b|\bssl\b|certificate|handshake/.test(message)) {
    return "tls";
  }
  if (/connect|refused|reset|unreachable|network connection lost|socket|econn/.test(message)) {
    return "connect";
  }
  return "other";
}

function probeRequest(url: URL, signal: AbortSignal): Request {
  // Only these two headers. No authorization, cookie or forwarding header is ever set, and the runtime adds no
  // cookie jar. `redirect: manual` so every hop is checked here before it is followed.
  return new Request(url.toString(), {
    method: "GET",
    redirect: "manual",
    headers: { accept: "text/html,*/*;q=0.8", "user-agent": PROBE_USER_AGENT },
    signal,
  });
}

/**
 * Run one check. Never throws: every outcome is a ProbeResult. A target whose host fails the public-host rules is
 * a programming error upstream (the manifest parser refuses it), so it is reported as `other` without any fetch.
 */
export async function probeHomepage(target: ProbeTarget, dependencies: ProbeDependencies): Promise<ProbeResult> {
  if (!isPublicProbeHost(target.host)) {
    return { outcome: "down", httpStatus: null, latencyMs: null, failureCategory: "other" };
  }
  const allowedHosts = new Set<string>([target.host]);
  for (const redirectHost of target.redirectHosts) {
    if (isPublicProbeHost(redirectHost)) {
      allowedHosts.add(redirectHost);
    }
  }

  const timeoutMs = dependencies.timeoutMs ?? PROBE_TIMEOUT_MS;
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  // A fetch that ignores the signal still cannot hold the check past its deadline.
  const deadline = new Promise<"deadline">((resolve) => {
    controller.signal.addEventListener("abort", () => resolve("deadline"));
  });

  const startedAt = dependencies.now();
  let currentUrl = new URL(`https://${target.host}/`);
  try {
    for (let hop = 0; hop <= PROBE_MAX_REDIRECTS; hop += 1) {
      let response: Response;
      try {
        const raced = await Promise.race([dependencies.fetch(probeRequest(currentUrl, controller.signal)), deadline]);
        if (raced === "deadline") {
          return { outcome: "down", httpStatus: null, latencyMs: null, failureCategory: "timeout" };
        }
        response = raced;
      } catch (error) {
        return { outcome: "down", httpStatus: null, latencyMs: null, failureCategory: classifyFetchError(error, timedOut) };
      }
      const latencyMs = clampLatency(dependencies.now() - startedAt);
      await discardBody(response);

      if (isCloudflareChallenge(response)) {
        return { outcome: "down", httpStatus: response.status, latencyMs, failureCategory: "challenge" };
      }
      if (!REDIRECT_STATUSES.has(response.status)) {
        if (response.status >= 200 && response.status <= 299) {
          return { outcome: "up", httpStatus: response.status, latencyMs };
        }
        return { outcome: "down", httpStatus: response.status, latencyMs, failureCategory: "http-status" };
      }
      if (hop === PROBE_MAX_REDIRECTS) {
        return { outcome: "down", httpStatus: response.status, latencyMs, failureCategory: "redirect" };
      }
      const nextUrl = allowedRedirectUrl(response.headers.get("location"), currentUrl, allowedHosts);
      if (nextUrl === null) {
        return { outcome: "down", httpStatus: response.status, latencyMs, failureCategory: "redirect" };
      }
      currentUrl = nextUrl;
    }
    // Unreachable: the loop returns on its last hop.
    return { outcome: "down", httpStatus: null, latencyMs: null, failureCategory: "redirect" };
  } finally {
    clearTimeout(timer);
    // Ends any request still open (the deadline won the race) and releases the deadline listener.
    controller.abort();
  }
}
