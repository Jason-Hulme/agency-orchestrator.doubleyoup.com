import { describe, it, expect } from "vitest";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";

// Only the always-required fields; the setup page and /validate work with no
// service credentials configured (validators report "not configured").
const baseEnv: Env = {
  APP_BASE_URL: "https://app.example.test",
  DY_CLIENT_ID: "client-abc",
  DY_CLIENT_SECRET: "secret-xyz",
  // These routing tests never reach /actuate; present only to satisfy the Env type.
  NONCE_STORE: undefined as unknown as Env["NONCE_STORE"],
};

function request(method: string, path: string): Request {
  return new Request(`http://localhost${path}`, { method });
}

describe("GET / setup page", () => {
  it("returns 200 text/html with the expected markers", async () => {
    const response = await worker.fetch(request("GET", "/"), baseEnv);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toMatch(/text\/html/);

    const html = await response.text();
    // The self-check button + the onboarding CTA are both present.
    expect(html).toContain("Check my setup");
    expect(html).toContain("/onboarding");
    expect(html).toContain("finish onboarding");
    // The inline script wires the button to POST /validate, with the typed setup secret (#79).
    expect(html).toContain('fetch("/validate", {');
    expect(html).toContain('authorization: "Bearer " + setupSecret');
    expect(html).toContain('id="setup-secret"');
    // No unresolved template-literal placeholders leaked into the output.
    expect(html).not.toContain("${");
    expect(html).not.toContain("undefined");
  });

  it("shows the current product name, not the old one, in the text an agency sees", async () => {
    const response = await worker.fetch(request("GET", "/"), baseEnv);
    const html = await response.text();
    expect(html).toContain("Your AiReply Hosting agency-orchestrator");
    expect(html).toContain("AiReply Hosting onboarding wizard");
    expect(html).not.toMatch(/doubleyoup/i);
  });

  it("says what IP_LOCK_MODE does with a caller outside the admin list", async () => {
    const response = await worker.fetch(request("GET", "/"), baseEnv);
    const html = await response.text();
    // The old sentence claimed a refusal in every mode. Only enforce refuses; log only logs.
    expect(html).not.toContain("answers only the");
    expect(html).toContain("IP_LOCK_MODE");
    expect(html).toContain("<code>log</code>");
    expect(html).toContain("<code>enforce</code>");
    expect(html).toContain("only logged");
    expect(html).toContain("is refused");
  });

  it("builds the onboarding link from APP_BASE_URL", async () => {
    const response = await worker.fetch(request("GET", "/"), baseEnv);
    const html = await response.text();
    expect(html).toContain("https://app.example.test/onboarding");
  });

  it("falls back to the public app host when APP_BASE_URL is empty", async () => {
    const response = await worker.fetch(request("GET", "/"), { ...baseEnv, APP_BASE_URL: "" });
    const html = await response.text();
    expect(html).toContain("https://hosting.aireply.ai/onboarding");
  });
});

describe("existing endpoints still work", () => {
  it("GET /health returns the liveness JSON", async () => {
    const response = await worker.fetch(request("GET", "/health"), baseEnv);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toMatch(/application\/json/);
    const body = await response.json();
    expect(body).toEqual({
      ok: true,
      service: "agency-orchestrator",
      baselineKeys: expect.arrayContaining(["xmlrpcAllowHosts", "siteCountryExceptions"]),
      blockEntryKeys: expect.arrayContaining(["countries"]),
    });
  });

  it("POST /validate with the setup secret returns each credential result (all not-configured here)", async () => {
    const setupSecret = "0123456789abcdef0123456789abcdef";
    // A NONCE_STORE stand-in whose onboarding rate window always has room.
    const rateStore = {
      idFromName: () => ({}),
      get: () => ({ countRequest: async () => ({ allowed: true as const }) }),
    } as unknown as Env["NONCE_STORE"];
    const provenRequest = new Request("http://localhost/validate", {
      method: "POST",
      headers: { authorization: `Bearer ${setupSecret}` },
    });
    const response = await worker.fetch(provenRequest, { ...baseEnv, DY_SETUP_SECRET: setupSecret, NONCE_STORE: rateStore });
    expect(response.status).toBe(200);

    const body = (await response.json()) as {
      ok: boolean;
      gcp: { ok: boolean };
      s3: { ok: boolean };
      stripe: { ok: boolean };
      ai: { ok: boolean };
      r2Provision: { ok: boolean };
      cfDns: { ok: boolean };
    };
    expect(body.ok).toBe(false);
    expect(body.gcp.ok).toBe(false);
    expect(body.s3.ok).toBe(false);
    expect(body.stripe.ok).toBe(false);
    expect(body.ai.ok).toBe(false);
    expect(body.r2Provision.ok).toBe(false);
    expect(body.cfDns.ok).toBe(false);
  });

  it("GET / setup page renders a row for the Cloudflare DNS credential", async () => {
    const response = await worker.fetch(request("GET", "/"), baseEnv);
    const html = await response.text();
    expect(html).toContain('"cfDns"');
    expect(html).toContain("Cloudflare DNS");
  });

  it("POST /actuate refuses a chunked body over the cap before it reads the whole stream", async () => {
    const chunk = new TextEncoder().encode("x".repeat(64 * 1024));
    let chunksSent = 0;
    // An endless chunked body with no content-length: the handler must stop reading at the cap.
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksSent += 1;
        controller.enqueue(chunk);
      },
    });
    const actuateRequest = new Request("http://localhost/actuate", { method: "POST", body: endless, duplex: "half" } as RequestInit);
    const response = await worker.fetch(actuateRequest, baseEnv);
    expect(response.status).toBe(400);
    const body = (await response.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toContain("at most");
    // 4 MiB cap / 64 KiB chunks = 64 chunks, plus the one that crosses the cap and a little read-ahead.
    expect(chunksSent).toBeLessThan(80);
  });

  it("POST /actuate refuses a request with no body", async () => {
    const response = await worker.fetch(request("POST", "/actuate"), baseEnv);
    expect(response.status).toBe(400);
  });

  it("returns 404 for an unknown path", async () => {
    const response = await worker.fetch(request("GET", "/nope"), baseEnv);
    expect(response.status).toBe(404);
  });
});
