// agency-orchestrator#255 (doubleyoup#22): the pure parts of uptime monitoring, on a fake network and a fake clock.
//   - the probe: success, HTTP / DNS / TLS / connect / timeout / challenge failures, the redirect rules, body
//     cancellation, the request headers (no credential ever), the public-only host boundary;
//   - app's protocol answers (discovery, manifest, report results) and the Worker's host rules;
//   - the local observation rules that keep the report queue bounded;
//   - parity with app's own code (test/fixtures/app-*.ts, copies of app#1029): the uptime-history-get params twin,
//     and every report the Worker builds passes app's validateUptimeReport.

import { describe, expect, it, vi } from "vitest";
import {
  allowedRedirectUrl,
  classifyFetchError,
  isCloudflareChallenge,
  probeHomepage,
  PROBE_MAX_REDIRECTS,
  PROBE_USER_AGENT,
  type ProbeTarget,
} from "../src/uptime-probe.js";
import {
  isPublicProbeHost,
  parseUptimeDiscoveryPage,
  parseUptimeManifestPage,
  parseUptimeReportResults,
} from "../src/uptime-protocol.js";
import { initialLocalObservation, observeCheck } from "../src/uptime-observation.js";
import { validateUptimeHistoryGetParams } from "../src/dispatch-params-uptime.js";
import * as appParams from "./fixtures/app-agency-dispatch-params-uptime.js";
import * as appRules from "./fixtures/app-uptime-rules.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import { isAppCellNotFound } from "../src/uptime-app.js";

const TARGET: ProbeTarget = { host: "www.customer-site.com", redirectHosts: ["customer-site.com"] };

/** A fake clock that the fake network moves forward, so latency is exact. */
function fakeClock(start = 1_000_000) {
  let now = start;
  return {
    now: () => now,
    advance: (milliseconds: number) => {
      now += milliseconds;
    },
  };
}

/** A response whose body records whether it was cancelled or read. */
function trackedResponse(status: number, headers: Record<string, string> = {}) {
  const state = { cancelled: false, pulled: 0 };
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      state.pulled += 1;
      controller.enqueue(new TextEncoder().encode("<html>page content</html>"));
    },
    cancel() {
      state.cancelled = true;
    },
  }, { highWaterMark: 0 });
  return { response: new Response(body, { status, headers }), state };
}

describe("uptime probe: outcomes", () => {
  it("a final 2xx is up, with latency from request start to the response headers, and the body is cancelled unread", async () => {
    const clock = fakeClock();
    const tracked = trackedResponse(200);
    const seen: Request[] = [];
    const result = await probeHomepage(TARGET, {
      now: clock.now,
      fetch: async (request) => {
        seen.push(request);
        clock.advance(183);
        return tracked.response;
      },
    });
    expect(result).toEqual({ outcome: "up", httpStatus: 200, latencyMs: 183 });
    expect(tracked.state.cancelled).toBe(true);
    expect(tracked.state.pulled).toBe(0);
    expect(seen).toHaveLength(1);
    expect(seen[0].url).toBe("https://www.customer-site.com/");
    expect(seen[0].method).toBe("GET");
    expect(seen[0].redirect).toBe("manual");
  });

  it("sends no credential: only accept and an honest user-agent, no cookie, authorization or forwarding header", async () => {
    let headerNames: string[] = [];
    let userAgent: string | null = null;
    await probeHomepage(TARGET, {
      now: Date.now,
      fetch: async (request) => {
        headerNames = [...request.headers.keys()].sort();
        userAgent = request.headers.get("user-agent");
        return new Response(null, { status: 204 });
      },
    });
    expect(headerNames).toEqual(["accept", "user-agent"]);
    expect(userAgent).toBe(PROBE_USER_AGENT);
  });

  it("a non-2xx final answer is a failed check of category http-status", async () => {
    for (const status of [404, 500, 503, 403]) {
      const result = await probeHomepage(TARGET, { now: Date.now, fetch: async () => new Response("x", { status }) });
      expect(result).toMatchObject({ outcome: "down", httpStatus: status, failureCategory: "http-status" });
    }
  });

  it("a Cloudflare challenge is a failed check (challenge), never success, even with status 200", async () => {
    for (const status of [403, 200, 503]) {
      const tracked = trackedResponse(status, { "cf-mitigated": "challenge" });
      const result = await probeHomepage(TARGET, { now: Date.now, fetch: async () => tracked.response });
      expect(result).toMatchObject({ outcome: "down", httpStatus: status, failureCategory: "challenge" });
      expect(tracked.state.cancelled).toBe(true);
    }
    expect(isCloudflareChallenge(new Response(null, { headers: { "cf-mitigated": "Challenge " } }))).toBe(true);
    expect(isCloudflareChallenge(new Response(null))).toBe(false);
  });

  it("DNS, TLS and connect errors are failed checks with their category; an unknown error is other", async () => {
    const cases: Array<[Error, string]> = [
      [new Error("DNS lookup failed"), "dns"],
      [new Error("getaddrinfo ENOTFOUND www.customer-site.com"), "dns"],
      [new Error("TLS handshake failed: certificate has expired"), "tls"],
      [new Error("Network connection lost."), "connect"],
      [new Error("connection refused"), "connect"],
      [new Error("something odd"), "other"],
    ];
    for (const [error, category] of cases) {
      const result = await probeHomepage(TARGET, { now: Date.now, fetch: async () => { throw error; } });
      expect(result).toEqual({ outcome: "down", httpStatus: null, latencyMs: null, failureCategory: category });
    }
    expect(classifyFetchError({ name: "TimeoutError" }, false)).toBe("timeout");
  });

  it("the whole check is bounded: a hung fetch that ignores the abort signal ends as timeout at the deadline", async () => {
    vi.useFakeTimers();
    try {
      let aborted = false;
      const pending = probeHomepage(TARGET, {
        now: Date.now,
        timeoutMs: 10_000,
        fetch: (request) => {
          request.signal.addEventListener("abort", () => {
            aborted = true;
          });
          return new Promise<Response>(() => {});
        },
      });
      await vi.advanceTimersByTimeAsync(9_999);
      let settled = false;
      void pending.then(() => {
        settled = true;
      });
      await Promise.resolve();
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(2);
      expect(await pending).toEqual({ outcome: "down", httpStatus: null, latencyMs: null, failureCategory: "timeout" });
      expect(aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("the deadline covers the whole redirect chain, not each hop", async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      const pending = probeHomepage(TARGET, {
        now: Date.now,
        timeoutMs: 10_000,
        fetch: async () => {
          calls += 1;
          if (calls === 1) {
            await new Promise((resolve) => setTimeout(resolve, 6_000));
            return new Response(null, { status: 301, headers: { location: "https://customer-site.com/" } });
          }
          return new Promise<Response>(() => {});
        },
      });
      await vi.advanceTimersByTimeAsync(10_001);
      expect(await pending).toMatchObject({ outcome: "down", failureCategory: "timeout" });
      expect(calls).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("uptime probe: redirects", () => {
  function redirectChain(locations: string[], final: Response) {
    const urls: string[] = [];
    const responses: Array<{ cancelled: boolean }> = [];
    const fetcher = async (request: Request) => {
      urls.push(request.url);
      const index = urls.length - 1;
      if (index < locations.length) {
        const tracked = trackedResponse(302, { location: locations[index] });
        responses.push(tracked.state);
        return tracked.response;
      }
      return final;
    };
    return { urls, responses, fetcher };
  }

  it("follows up to three redirects to the site's own registered HTTPS hosts", async () => {
    const chain = redirectChain(
      ["https://customer-site.com/", "/en/", "https://www.customer-site.com/en/home"],
      new Response(null, { status: 200 }),
    );
    const result = await probeHomepage(TARGET, { now: Date.now, fetch: chain.fetcher });
    expect(result).toMatchObject({ outcome: "up", httpStatus: 200 });
    expect(chain.urls).toEqual([
      "https://www.customer-site.com/",
      "https://customer-site.com/",
      "https://customer-site.com/en/",
      "https://www.customer-site.com/en/home",
    ]);
    expect(chain.responses.every((state) => state.cancelled)).toBe(true);
  });

  it("a fourth redirect is a failed check (redirect) and is not followed", async () => {
    const locations = new Array(PROBE_MAX_REDIRECTS + 1).fill("https://customer-site.com/");
    const chain = redirectChain(locations, new Response(null, { status: 200 }));
    const result = await probeHomepage(TARGET, { now: Date.now, fetch: chain.fetcher });
    expect(result).toMatchObject({ outcome: "down", httpStatus: 302, failureCategory: "redirect" });
    expect(chain.urls).toHaveLength(PROBE_MAX_REDIRECTS + 1);
  });

  it("refuses a redirect off the site's hosts, to http, to a port, to user info, or to a private or literal target, without fetching it", async () => {
    const refused = [
      "https://evil.example.net/",
      "http://customer-site.com/",
      "https://customer-site.com:8443/",
      "https://user:pass@customer-site.com/",
      "https://127.0.0.1/",
      "https://[::1]/",
      "https://10.0.0.5/",
      "https://169.254.169.254/latest/meta-data/",
      "https://metadata.google.internal/",
      "https://localhost/",
      "https://0x7f000001/",
      "https://2130706433/",
      "ftp://customer-site.com/",
      "javascript:alert(1)",
      "",
    ];
    for (const location of refused) {
      const chain = redirectChain([location], new Response(null, { status: 200 }));
      const result = await probeHomepage(TARGET, { now: Date.now, fetch: chain.fetcher });
      expect(result, location).toMatchObject({ outcome: "down", failureCategory: "redirect" });
      expect(chain.urls, location).toHaveLength(1);
    }
  });

  it("a redirect with no Location header is a failed check (redirect)", async () => {
    const result = await probeHomepage(TARGET, { now: Date.now, fetch: async () => new Response(null, { status: 301 }) });
    expect(result).toMatchObject({ outcome: "down", httpStatus: 301, failureCategory: "redirect" });
  });

  it("allowedRedirectUrl resolves a relative Location against the current URL", () => {
    const current = new URL("https://www.customer-site.com/a/b");
    const allowed = new Set(["www.customer-site.com"]);
    expect(allowedRedirectUrl("../c", current, allowed)?.toString()).toBe("https://www.customer-site.com/c");
    expect(allowedRedirectUrl("//other.example.org/", current, allowed)).toBeNull();
  });
});

describe("uptime probe: the public-only egress boundary", () => {
  it("never fetches a host that is not a public DNS name", async () => {
    const hosts = [
      "127.0.0.1",
      "10.1.2.3",
      "192.168.15.66",
      "[::1]",
      "::1",
      "localhost",
      "site.local",
      "db.internal",
      "metadata.google.internal",
      "box.lan",
      "customer-site.com:8080",
      "user@customer-site.com",
      "Customer-Site.com",
      "customer-site.com.",
      "single",
      "x.onion",
      "",
    ];
    for (const host of hosts) {
      const fetcher = vi.fn(async () => new Response(null, { status: 200 }));
      const result = await probeHomepage({ host, redirectHosts: [] }, { now: Date.now, fetch: fetcher });
      expect(result, host).toMatchObject({ outcome: "down", failureCategory: "other" });
      expect(fetcher, host).not.toHaveBeenCalled();
      expect(isPublicProbeHost(host), host).toBe(false);
    }
  });

  it("accepts the public names app monitors, and matches app's own host rule on the shared cases", () => {
    const publicHosts = ["www.customer-site.com", "customer-site.co.uk", "a-b.example-agency.io", "xn--bcher-kva.de"];
    for (const host of publicHosts) {
      expect(isPublicProbeHost(host), host).toBe(true);
      expect(appRules.isPublicMonitorableHost(host), host).toBe(true);
    }
    for (const host of ["127.0.0.1", "localhost", "site.local", "a.internal", "host:8080", "single"]) {
      expect(appRules.isPublicMonitorableHost(host), host).toBe(false);
      expect(isPublicProbeHost(host), host).toBe(false);
    }
  });
});

describe("uptime protocol: app's answers", () => {
  it("parses a discovery page and refuses a bad cell id or cursor", () => {
    expect(parseUptimeDiscoveryPage({ cells: [{ cellId: "c1", slug: "x", status: "active", manifestSeq: 3 }], nextCursor: "c1" }))
      .toEqual({ ok: true, value: { cellIds: ["c1"], nextCursor: "c1" } });
    expect(parseUptimeDiscoveryPage({ cells: [{ cellId: "../x" }], nextCursor: null }).ok).toBe(false);
    expect(parseUptimeDiscoveryPage({ cells: [], nextCursor: "a/b" }).ok).toBe(false);
    expect(parseUptimeDiscoveryPage({ cells: new Array(101).fill({ cellId: "c" }), nextCursor: null }).ok).toBe(false);
    expect(parseUptimeDiscoveryPage("nope").ok).toBe(false);
  });

  it("parses a manifest page for exactly the asked cell; a private or literal host is not monitored", () => {
    const page = {
      cellId: "c1", manifestSeq: 4, discoveryComplete: true, hasMore: false, nextSince: 4, reconcilePending: false,
      entries: [
        { siteId: "s1", cellSeq: 1, targetRevision: 3, generation: 2, monitored: true, reason: null, host: "www.customer-site.com", redirectHosts: ["customer-site.com", "www.customer-site.com"] },
        { siteId: "s2", cellSeq: 2, targetRevision: 1, generation: 1, monitored: false, reason: "moved", host: null, redirectHosts: [] },
        { siteId: "s3", cellSeq: 3, targetRevision: 1, generation: 1, monitored: true, reason: null, host: "10.0.0.4", redirectHosts: [] },
        { siteId: "s4", cellSeq: 4, targetRevision: 1, generation: 1, monitored: true, reason: null, host: "ok-site.com", redirectHosts: ["127.0.0.1"] },
      ],
    };
    const verdict = parseUptimeManifestPage(page, "c1");
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) return;
    expect(verdict.value.entries[0]).toMatchObject({ monitored: true, host: "www.customer-site.com", redirectHosts: ["customer-site.com"] });
    expect(verdict.value.entries[1]).toMatchObject({ monitored: false, refusedHost: false });
    expect(verdict.value.entries[2]).toMatchObject({ monitored: false, refusedHost: true, host: null });
    expect(verdict.value.entries[3]).toMatchObject({ monitored: false, refusedHost: true });
    expect(parseUptimeManifestPage(page, "c2").ok).toBe(false);
    expect(parseUptimeManifestPage({ ...page, entries: [page.entries[1], page.entries[0]] }, "c1").ok).toBe(false);

    // app's generation 0 (a site never monitored yet) is valid only on a not-monitored entry.
    const neverMonitored = { siteId: "s5", cellSeq: 5, targetRevision: 1, generation: 0, monitored: false, reason: "provisioning", host: null, redirectHosts: [] };
    expect(parseUptimeManifestPage({ ...page, entries: [neverMonitored] }, "c1").ok).toBe(true);
    const monitoredWithZero = { ...page.entries[0], cellSeq: 5, generation: 0 };
    expect(parseUptimeManifestPage({ ...page, entries: [monitoredWithZero] }, "c1").ok).toBe(false);
  });

  it("parses report results; applied, duplicate and rejected are final, an index outside the batch is refused", () => {
    const verdict = parseUptimeReportResults({ results: [
      { index: 0, siteId: "s1", result: "applied", state: "up" },
      { index: 1, siteId: "s1", result: "duplicate" },
      { index: 2, siteId: "s9", result: "rejected", reason: "wrong-cell: x" },
    ] }, 3);
    expect(verdict).toEqual({ ok: true, value: [
      { index: 0, disposition: "delivered", reason: null },
      { index: 1, disposition: "duplicate", reason: null },
      { index: 2, disposition: "rejected", reason: "wrong-cell: x" },
    ] });
    expect(parseUptimeReportResults({ results: [{ index: 3, result: "applied" }] }, 3).ok).toBe(false);
    expect(parseUptimeReportResults({ results: [{ index: 0, result: "queued" }] }, 1).ok).toBe(false);
  });

  it("only app's JSON not_found means the cell is gone; an HTML 404 (route not deployed) is a failed call", () => {
    expect(isAppCellNotFound({ kind: "answered", status: 404, body: { error: "not_found" } })).toBe(true);
    expect(isAppCellNotFound({ kind: "answered", status: 404, body: null })).toBe(false);
    expect(isAppCellNotFound({ kind: "answered", status: 500, body: { error: "not_found" } })).toBe(false);
    expect(isAppCellNotFound({ kind: "failed", detail: "x" })).toBe(false);
  });
});

describe("uptime local observation (mirror of app's state rules, for the bounded queue)", () => {
  const SLOT = 300_000;

  it("marks the first check, every state change and the confirming failure as significant; repeats are not", () => {
    let state = initialLocalObservation();
    const steps: Array<[number, "up" | "down", boolean, string]> = [
      [0, "up", true, "up"],
      [1, "up", false, "up"],
      [2, "down", true, "unconfirmed"],
      [3, "down", true, "down"],
      [4, "down", false, "down"],
      [5, "up", true, "up"],
      [6, "down", true, "unconfirmed"],
      [8, "down", true, "unconfirmed"],
    ];
    for (const [slotIndex, outcome, significant, nextState] of steps) {
      const step = observeCheck(state, slotIndex * SLOT, outcome);
      expect(step.significant, `slot ${slotIndex}`).toBe(significant);
      expect(step.next.state, `slot ${slotIndex}`).toBe(nextState);
      state = step.next;
    }
  });

  it("agrees with app's applyUptimeObservation on when an outage opens and closes", () => {
    const outcomes: Array<"up" | "down" | null> = ["up", "down", "down", "down", null, "down", "up", "down", null, "down", "down", "up"];
    let local = initialLocalObservation();
    let app = appRules.initialObservationState();
    outcomes.forEach((outcome, index) => {
      if (outcome === null) return;
      const slot = Date.UTC(2026, 11, 26, 6, 0, 0) + index * SLOT;
      local = observeCheck(local, slot, outcome).next;
      const applied = appRules.applyUptimeObservation(app, { scheduledAt: new Date(slot), checkedAt: new Date(slot + 1000), outcome });
      if (applied.kind !== "applied") throw new Error("unexpected duplicate");
      app = applied.next;
      expect(local.openOutage, `slot ${index}`).toBe(app.hasOpenIncident);
      expect(local.state, `slot ${index}`).toBe(app.state);
    });
  });
});

describe("uptime-history-get params: twin of app's validator", () => {
  it("is registered as a signed op", () => {
    expect(DISPATCH_OPS).toContain("uptime-history-get");
    expect(DISPATCH_OP_REGISTRY["uptime-history-get"].validateParams).toBe(validateUptimeHistoryGetParams);
  });

  it("accepts and refuses exactly what app's validator does, with the same normalized params", () => {
    const inputs: unknown[] = [
      { cellId: "c1", siteId: "s1", range: "24h" },
      { cellId: "cm0abc_DEF-1", siteId: "x".repeat(64), range: "30d" },
      { cellId: "c1", siteId: "s1", range: "7d" },
      { cellId: "c1", siteId: "s1" },
      { cellId: "c1", siteId: "s1", range: "24h", windowStart: "2026-01-01T00:00:00.000Z" },
      { cellId: "c1", siteId: "s1", range: "24h", limit: 10 },
      { cellId: "c1", siteId: "s1", range: "24h", host: "evil.com" },
      { cellId: "c/1", siteId: "s1", range: "24h" },
      { cellId: "", siteId: "s1", range: "24h" },
      { cellId: "c1", siteId: "x".repeat(65), range: "24h" },
      { cellId: 1, siteId: "s1", range: "24h" },
      null,
      [],
      "24h",
    ];
    for (const input of inputs) {
      const worker = validateUptimeHistoryGetParams(structuredClone(input));
      const app = appParams.validateUptimeHistoryGetParams(structuredClone(input));
      expect(worker, JSON.stringify(input)).toEqual(app);
    }
  });
});

describe("uptime reports pass app's own report validator", () => {
  it("an up, a down and a timeout report built like the cell builds them are valid for app", () => {
    const slot = Date.UTC(2026, 11, 26, 6, 5, 0);
    const now = new Date(slot + 60_000);
    const reports = [
      { siteId: "s1", targetRevision: 3, generation: 2, scheduledAt: new Date(slot).toISOString(), checkedAt: new Date(slot + 1234).toISOString(), outcome: "up", latencyMs: 182, httpStatus: 200, failureCategory: null },
      { siteId: "s1", targetRevision: 3, generation: 2, scheduledAt: new Date(slot).toISOString(), checkedAt: new Date(slot + 1).toISOString(), outcome: "down", latencyMs: 90, httpStatus: 503, failureCategory: "http-status" },
      { siteId: "s1", targetRevision: 3, generation: 2, scheduledAt: new Date(slot).toISOString(), checkedAt: new Date(slot).toISOString(), outcome: "down", latencyMs: null, httpStatus: null, failureCategory: "timeout" },
    ];
    for (const report of reports) {
      expect(appRules.validateUptimeReport(report, now)).toMatchObject({ ok: true });
    }
  });
});
