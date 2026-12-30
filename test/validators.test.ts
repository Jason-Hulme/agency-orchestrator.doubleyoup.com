import { describe, it, expect, vi, afterEach } from "vitest";
import type { Env } from "../src/env.js";
import {
  validateS3,
  validateStripe,
  validateAnthropic,
  validateOpenRouter,
  validateOpenAI,
  validateAI,
  validateGCP,
  REQUIRED_GCP_PERMISSIONS,
  UPDATE_GCP_PERMISSIONS,
  SESSION_GCP_PERMISSIONS,
  validateR2Provision,
  validateCfDns,
  validateAll,
  mintGoogleAccessToken,
  GOOGLE_SCOPE_CLOUD_PLATFORM,
  GOOGLE_SCOPE_CLOUD_PLATFORM_READ_ONLY,
  GOOGLE_SCOPE_IAM,
} from "../src/validators.js";

// Minimal Env with only the Direction-A fields; each test spreads in the
// service credential(s) it exercises.
const baseEnv: Env = {
  APP_BASE_URL: "https://app.example.test",
  DY_CLIENT_ID: "client-abc",
  DY_CLIENT_SECRET: "secret-xyz",
  // Unused by the validators; present only to satisfy the Env type.
  NONCE_STORE: undefined as unknown as Env["NONCE_STORE"],
};

// A fetch mock that dispatches by URL substring. Any unrouted URL throws, so a
// test that accidentally hits the network fails loudly instead of hanging.
interface Route {
  match: (url: string) => boolean;
  respond: () => Response;
}
// The single-account token's account list: per_page=1 for the older probes, per_page=5 for the
// branded-media probe (hub#133), which must see a SECOND account to refuse to guess between them.
const ACCOUNT_LIST_URLS = [
  "https://api.cloudflare.com/client/v4/accounts?per_page=1",
  "https://api.cloudflare.com/client/v4/accounts?per_page=5",
];

function routedFetch(routes: Route[]) {
  return vi.fn(async (input: unknown) => {
    const url = String(input);
    for (const route of routes) {
      if (route.match(url)) return route.respond();
    }
    throw new Error(`unexpected fetch to ${url}`);
  });
}

function xmlResponse(inner: string, status: number): Response {
  return new Response(`<?xml version="1.0"?><Error>${inner}</Error>`, { status });
}
function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

// ── S3 ────────────────────────────────────────────────────────────────────────

describe("validateS3", () => {
  const s3Env: Env = {
    ...baseEnv,
    S3_ACCESS_KEY_ID: "AKIAEXAMPLE",
    S3_SECRET_ACCESS_KEY: "secret",
    S3_REGION: "us-east-1",
    S3_BUCKET: "my-bucket",
  };
  const r2Env: Env = {
    ...s3Env,
    S3_ENDPOINT: "https://acct.r2.cloudflarestorage.com",
    S3_REGION: "auto",
  };
  // A genuine S3 PutObject 2xx carries an ETag of the stored object; the write probe requires it.
  function putOk(): Response {
    return new Response("", { status: 200, headers: { etag: '"abc123"' } });
  }

  it("reports not-configured without hitting the network", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("AWS path: PUTs a probe object (never lists) and is ok on 2xx + ETag", async () => {
    const fetchMock = routedFetch([
      { match: (u) => u.includes("my-bucket.s3.us-east-1.amazonaws.com/"), respond: putOk },
    ]);
    vi.stubGlobal("fetch", fetchMock);

    const result = await validateS3(s3Env);
    expect(result.ok).toBe(true);
    expect(result.detail).toMatch(/writable/);

    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.method).toBe("PUT");
    expect(String(url)).toContain("/.doubleyoup-connectivity-probe-");
    expect(String(url)).not.toContain("list-type=2");
    const headers = new Headers(init.headers);
    expect(headers.get("authorization")).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE\//);
    expect(headers.get("x-amz-date")).toBeTruthy();
  });

  it("R2/custom endpoint: path-style PUT probe, ok on 2xx + ETag (no bucket list)", async () => {
    const fetchMock = routedFetch([
      {
        match: (u) => u.startsWith("https://acct.r2.cloudflarestorage.com/my-bucket/.doubleyoup-connectivity-probe-"),
        respond: putOk,
      },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(r2Env);
    expect(result.ok).toBe(true);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.method).toBe("PUT");
    expect(String(url)).not.toContain("list-type=2");
  });

  // #1 — a non-S3 endpoint (SPA/proxy/health page) answering 200 must NOT false-green.
  it("fails a 2xx WITHOUT an S3 ETag — the #1 false-green guard", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => new Response("hello", { status: 200 }) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3({ ...r2Env, S3_ENDPOINT: "https://not-s3.example.test" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/S3 ETag|S3-compatible/i);
    expect(result.detail).toMatch(/S3_ENDPOINT/);
  });

  // #1 — a redirecting host must be rejected, not silently followed to a 200 page.
  it("fails on a redirect (endpoint is not a direct S3 API)", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => new Response(null, { status: 302 }) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3({ ...r2Env, S3_ENDPOINT: "https://redirects.example.test" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/redirect/i);
  });

  // #1 — a 4xx with no S3 <Code> means the endpoint isn't S3-compatible.
  it("fails a 4xx with no S3 error code (non-S3 endpoint)", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => new Response("Not Found", { status: 404 }) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3({ ...r2Env, S3_ENDPOINT: "https://not-s3.example.test" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/no S3 error code|not be an S3/i);
  });

  // #3 — a read-only key (or a write-blocked bucket) 403s on the PUT and must fail.
  it("fails a 403 AccessDenied on write — #3 (proves write, not read)", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => xmlResponse("<Code>AccessDenied</Code>", 403) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(r2Env);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/WRITE|Read & Write|PutObject/i);
  });

  it("maps NoSuchBucket to a bucket-check message", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => xmlResponse("<Code>NoSuchBucket</Code>", 404) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(r2Env);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/NoSuchBucket/);
    expect(result.detail).toMatch(/S3_BUCKET/);
  });

  it("maps InvalidAccessKeyId to a key-specific message", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => xmlResponse("<Code>InvalidAccessKeyId</Code>", 403) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(r2Env);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/S3_ACCESS_KEY_ID/);
  });

  it("maps SignatureDoesNotMatch to a secret/region message", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: () => xmlResponse("<Code>SignatureDoesNotMatch</Code>", 403) }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(r2Env);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/SignatureDoesNotMatch/);
    expect(result.detail).toMatch(/S3_SECRET_ACCESS_KEY/);
  });

  it("best-effort deletes the probe object after a successful write", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: putOk }]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateS3(r2Env);
    expect(result.ok).toBe(true);
    // one PUT (the probe) + one DELETE (cleanup)
    expect(fetchMock.mock.calls.length).toBe(2);
    const methods = fetchMock.mock.calls.map((c) => ((c as unknown[])[1] as RequestInit).method);
    expect(methods).toEqual(["PUT", "DELETE"]);
  });

  // Guards the workerd write-probe fix: a PUT (a request WITH a body) signs — and sends —
  // the literal "UNSIGNED-PAYLOAD" as x-amz-content-sha256, NOT sha256(body). On Cloudflare's
  // edge the runtime re-frames the PUT body, so a fixed body-hash makes R2 answer 400
  // InvalidArgument (only on the deployed Worker; Node + local `wrangler dev` hit R2's lenient
  // public endpoint and pass). UNSIGNED-PAYLOAD drops the body-hash check; the request stays
  // authenticated by the SigV4 signature. The body must still be SENT — just no longer hash-bound.
  it("signs the PUT body as UNSIGNED-PAYLOAD (workerd write-probe fix), and still sends the body", async () => {
    const fetchMock = routedFetch([{ match: () => true, respond: putOk }]);
    vi.stubGlobal("fetch", fetchMock);
    await validateS3(r2Env);
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    // the body is still sent (a write probe with no body would prove nothing)
    expect(String(init.body)).toBe("doubleyoup object-store connectivity + write probe");
    // and it is signed UNSIGNED-PAYLOAD, not the body hash
    const signedHash = new Headers(init.headers).get("x-amz-content-sha256");
    expect(signedHash).toBe("UNSIGNED-PAYLOAD");
  });
});

// ── Stripe ──────────────────────────────────────────────────────────────────

describe("validateStripe", () => {
  it("reports not-configured", async () => {
    const result = await validateStripe(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not configured/);
  });

  it("is ok on 200 and reports the account + mode", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u === "https://api.stripe.com/v1/account", respond: () => jsonResponse({ id: "acct_123" }) },
      ]),
    );
    const result = await validateStripe({ ...baseEnv, STRIPE_SECRET_KEY: "sk_live_abc" });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("acct_123");
    expect(result.detail).toContain("live");
  });

  it("reports test mode for a test key", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => jsonResponse({ id: "acct_t" }) }]));
    const result = await validateStripe({ ...baseEnv, STRIPE_SECRET_KEY: "sk_test_abc" });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("test");
  });

  it("maps 401 to a key-check message", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => new Response("", { status: 401 }) }]));
    const result = await validateStripe({ ...baseEnv, STRIPE_SECRET_KEY: "sk_live_bad" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/STRIPE_SECRET_KEY/);
  });
});

// ── AI ──────────────────────────────────────────────────────────────────────

describe("validateAnthropic / validateOpenRouter", () => {
  it("Anthropic ok on 200", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([{ match: (u) => u.startsWith("https://api.anthropic.com/v1/models"), respond: () => jsonResponse({ data: [] }) }]),
    );
    const result = await validateAnthropic({ ...baseEnv, ANTHROPIC_API_KEY: "sk-ant-x" });
    expect(result.ok).toBe(true);
  });

  it("Anthropic 401 → key-check message", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => new Response("", { status: 401 }) }]));
    const result = await validateAnthropic({ ...baseEnv, ANTHROPIC_API_KEY: "bad" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/ANTHROPIC_API_KEY/);
  });

  it("Anthropic setup-token (sk-ant-oat) is accepted on FORMAT ONLY without hitting the network", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateAnthropic({ ...baseEnv, ANTHROPIC_API_KEY: "sk-ant-oat01-EXAMPLE" });
    expect(result.ok).toBe(true);
    // Deliberately format-only: the detail must say it was NOT verified (no false "authenticated").
    expect(result.detail).toMatch(/FORMAT ONLY/);
    expect(result.detail).toMatch(/NOT verified/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("OpenRouter ok on 200 with a label", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([{ match: (u) => u === "https://openrouter.ai/api/v1/key", respond: () => jsonResponse({ data: { label: "prod" } }) }]),
    );
    const result = await validateOpenRouter({ ...baseEnv, OPENROUTER_API_KEY: "or-x" });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("prod");
  });

  it("OpenAI ok on 200", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([{ match: (u) => u === "https://api.openai.com/v1/models", respond: () => jsonResponse({ data: [] }) }]),
    );
    const result = await validateOpenAI({ ...baseEnv, OPENAI_API_KEY: "sk-oai-x" });
    expect(result.ok).toBe(true);
  });

  it("OpenAI reports not-configured without hitting the network", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateOpenAI(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("OpenAI 401 → key-check message", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => new Response("", { status: 401 }) }]));
    const result = await validateOpenAI({ ...baseEnv, OPENAI_API_KEY: "bad" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/OPENAI_API_KEY/);
  });
});

describe("validateAI aggregate", () => {
  it("is not-ok when no AI key is configured", async () => {
    const result = await validateAI(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/No AI keys/);
    expect(result.detail).toContain("OPENAI_API_KEY");
  });

  it("is ok when the only configured provider passes", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([{ match: (u) => u.startsWith("https://api.anthropic.com"), respond: () => jsonResponse({ data: [] }) }]),
    );
    const result = await validateAI({ ...baseEnv, ANTHROPIC_API_KEY: "sk-ant-x" });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("Anthropic: ok");
  });

  it("is OK when one configured provider fails but another passes (any-of), and names both", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.startsWith("https://api.anthropic.com"), respond: () => jsonResponse({ data: [] }) },
        { match: (u) => u.startsWith("https://openrouter.ai"), respond: () => new Response("", { status: 401 }) },
      ]),
    );
    const result = await validateAI({ ...baseEnv, ANTHROPIC_API_KEY: "sk-ant-x", OPENROUTER_API_KEY: "bad" });
    // One working provider is enough; the broken one is still surfaced in the detail.
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("Anthropic: ok");
    expect(result.detail).toMatch(/OpenRouter: .*401/);
  });

  it("is not-ok only when EVERY configured provider fails", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.startsWith("https://api.anthropic.com"), respond: () => new Response("", { status: 401 }) },
        { match: (u) => u.startsWith("https://openrouter.ai"), respond: () => new Response("", { status: 401 }) },
      ]),
    );
    const result = await validateAI({ ...baseEnv, ANTHROPIC_API_KEY: "bad", OPENROUTER_API_KEY: "bad" });
    expect(result.ok).toBe(false);
    expect(result.detail).toContain("Anthropic:");
    expect(result.detail).toContain("OpenRouter:");
  });

  it("is ok with all three providers configured and passing, and names all three", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.startsWith("https://api.anthropic.com"), respond: () => jsonResponse({ data: [] }) },
        { match: (u) => u.startsWith("https://openrouter.ai"), respond: () => jsonResponse({ data: {} }) },
        { match: (u) => u.startsWith("https://api.openai.com"), respond: () => jsonResponse({ data: [] }) },
      ]),
    );
    const result = await validateAI({
      ...baseEnv,
      ANTHROPIC_API_KEY: "sk-ant-x",
      OPENROUTER_API_KEY: "or-x",
      OPENAI_API_KEY: "sk-oai-x",
    });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("Anthropic: ok");
    expect(result.detail).toContain("OpenRouter: ok");
    expect(result.detail).toContain("OpenAI: ok");
  });
});

// ── R2 provisioning ─────────────────────────────────────────────────────────

describe("validateR2Provision", () => {
  it("reports not-configured without hitting the network", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateR2Provision(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("is ok when the token authenticates a scoped account read", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([
        {
          match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1",
          respond: () => jsonResponse({ success: true, result: [{ name: "Acme Agency" }] }),
        },
      ]),
    );
    const result = await validateR2Provision({ ...baseEnv, R2_PROVISION_API_TOKEN: "cf-token" });
    expect(result.ok).toBe(true);
    expect(result.detail).toMatch(/valid/);
    expect(result.detail).toContain("Acme Agency");
  });

  it("maps 401 to a token-check message", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => new Response("", { status: 401 }) }]));
    const result = await validateR2Provision({ ...baseEnv, R2_PROVISION_API_TOKEN: "bad-token" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/R2_PROVISION_API_TOKEN/);
  });
});

// ── Cloudflare DNS (Direction-B dns-record-upsert credential) ────────────────

describe("validateCfDns", () => {
  it("reports not-configured without hitting the network", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not configured/);
    expect(result.detail).toContain("CF_DNS_API_TOKEN");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("is ok on a READ-ONLY zone list, names the zone, and says edit is exercised on first dispatch", async () => {
    const fetchMock = routedFetch([
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }),
      },
      // planning/40: after a green zone read, validateCfDns also probes the account-level Cloudflare
      // Tunnel scope (resolve account -> list one cfd_tunnel). Both are READ-ONLY GETs.
      {
        match: (u) => ACCOUNT_LIST_URLS.includes(u),
        respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }),
      },
      {
        match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"),
        respond: () => jsonResponse({ success: true, result: [] }),
      },
      // Edge page caching: a READ-ONLY probe of the first zone's cache-settings entrypoint. A zone
      // with no Cache Rules yet answers 404, which still proves the token may read them.
      {
        match: (u) =>
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_request_cache_settings/entrypoint",
        respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404),
      },
      // Edge defense: a READ-ONLY probe of the first zone's firewall-custom entrypoint. A zone with
      // no custom rules yet answers 404, which still proves the token may read them.
      {
        match: (u) =>
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint",
        respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404),
      },
      // agency-orchestrator#140: READ-ONLY probes of the two Transform Rules phase entrypoints the
      // tracking-parameter rules live in. 404 = no rules yet, which still proves read access.
      {
        match: (u) =>
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_request_transform/entrypoint" ||
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_response_headers_transform/entrypoint",
        respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404),
      },
      // planning/49 Phase 3: READ-ONLY probes of the session edge gate's Workers scopes.
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/accounts/acc1/workers/scripts",
        respond: () => jsonResponse({ success: true, result: [] }),
      },
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/zones/z1/workers/routes",
        respond: () => jsonResponse({ success: true, result: [] }),
      },
      // hub#133: a READ-ONLY probe of the account's Workers KV namespaces (the HOSTMAP lookup).
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/accounts/acc1/storage/kv/namespaces?per_page=100",
        respond: () => jsonResponse({ success: true, result: [{ id: "a".repeat(32), title: "HOSTMAP" }] }),
      },
      // agency-orchestrator#87: the advisory Analytics Read probe discovers the token's zones, then
      // reads one row per alias through the GraphQL Analytics API (a read-only POST query).
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=50&page=1",
        respond: () =>
          jsonResponse({
            success: true,
            result: [{ id: "c".repeat(32), name: "jasonhulme.com" }],
            result_info: { page: 1, total_pages: 1 },
          }),
      },
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/graphql",
        respond: () => jsonResponse({ data: { viewer: { zones: [{ all: [], cached: [], origin: [] }] } } }),
      },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token", DY_WORKER_NAME: "example-agency" });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("jasonhulme.com");
    expect(result.analytics).toMatchObject({ canReadAnalytics: true });
    expect(result.detail).toMatch(/edit permission is exercised on the first DNS dispatch/i);
    // The tunnel-scope probe folded its OK status into the detail.
    expect(result.detail).toMatch(/Tunnel management: OK/i);
    // ...and so did the Cache Rules probe.
    expect(result.detail).toMatch(/Cache Rules: read access OK/i);
    // ...and the WAF probe.
    expect(result.detail).toMatch(/WAF rules: read access OK/i);
    // ...and the Transform Rules probe (both tracking-parameter phases).
    expect(result.detail).toMatch(/Transform Rules: read access OK/i);
    // ...and the Workers probes, which say a read cannot prove Edit.
    expect(result.detail).toMatch(/Workers scripts on the account: read OK; Workers routes on jasonhulme\.com: read OK/);
    expect(result.detail).toMatch(/A read cannot prove Workers Scripts: Edit or Workers Routes: Edit/);
    expect(result.workersScope).toEqual({ scripts: "read-ok", routes: "read-ok", workerName: "set" });
    // planning/49 Phase 3 (I4): DY_WORKER_NAME is reported with its value (a script name, not a secret).
    expect(result.detail).toContain('DY_WORKER_NAME: set ("example-agency")');

    // hub#133: the branded-media row. No CF_CUSTOM_HOSTNAME_ZONE here, so the SSL scope is not checked.
    expect(result.detail).toMatch(/Branded media \(advisory, does not affect this check\)/);
    expect(result.detail).toContain("Workers KV namespaces: read OK");
    expect(result.detail).toContain("HOSTMAP namespace: found");
    expect(result.brandedMedia).toEqual({
      sslCertificates: "unknown",
      workersRoutes: "read-ok",
      workersKv: "read-ok",
      hostmapNamespace: "found",
    });

    // Strictly read-only: the zone read, the two tunnel-scope probes, the Cache Rules probe, the WAF
    // probe, the two Transform Rules probes, the Workers probes (the account read again, scripts,
    // routes) and the branded-media probes (the account read again, KV namespaces), all GETs with the
    // bearer, plus the Analytics probe (zone discovery GET, one GraphQL query POST, which reads and
    // never writes).
    expect(fetchMock.mock.calls.length).toBe(14);
    for (const call of fetchMock.mock.calls) {
      const [url, init] = call as unknown as [string, RequestInit | undefined];
      let expectedMethod = "GET";
      if (url === "https://api.cloudflare.com/client/v4/graphql") {
        expectedMethod = "POST";
      }
      expect(init?.method ?? "GET").toBe(expectedMethod);
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer cf-dns-token");
    }
  });

  it("stays green on DNS but flags a MISSING tunnel scope (401 on the cfd_tunnel probe)", async () => {
    const fetchMock = routedFetch([
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }),
      },
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }),
      },
      {
        match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"),
        respond: () => new Response("", { status: 403 }),
      },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    // DNS is still valid, so the row stays green; the missing tunnel scope is surfaced in the detail.
    expect(result.ok).toBe(true);
    expect(result.detail).toMatch(/Tunnel management: NOT available/i);
    expect(result.detail).toMatch(/Cloudflare Tunnel: Edit/i);
  });

  it("stays green on DNS but flags a MISSING Cache Rules scope (403 on the cache-settings probe)", async () => {
    const fetchMock = routedFetch([
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }),
      },
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }),
      },
      {
        match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"),
        respond: () => jsonResponse({ success: true, result: [] }),
      },
      {
        match: (u) =>
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_request_cache_settings/entrypoint",
        respond: () => new Response("", { status: 403 }),
      },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    // Non-fatal, like the tunnel probe: the row stays green and the missing scope is named.
    expect(result.ok).toBe(true);
    expect(result.detail).toMatch(/Cache Rules: NOT available/i);
    expect(result.detail).toMatch(/Cache Rules: Edit/);
  });

  it("stays green on DNS but flags a MISSING WAF scope (403 on the firewall-custom probe)", async () => {
    const fetchMock = routedFetch([
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }),
      },
      {
        match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1",
        respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }),
      },
      {
        match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"),
        respond: () => jsonResponse({ success: true, result: [] }),
      },
      {
        match: (u) =>
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_request_cache_settings/entrypoint",
        respond: () => jsonResponse({ success: true, result: { id: "rs-1", rules: [] } }),
      },
      {
        match: (u) =>
          u === "https://api.cloudflare.com/client/v4/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint",
        respond: () => new Response("", { status: 403 }),
      },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    // Non-fatal, like the other probes: the row stays green and the EXACT permission name is given,
    // so the agency owner fixes it before the first apply instead of reading a 403 later.
    expect(result.ok).toBe(true);
    expect(result.detail).toMatch(/WAF rules: NOT available/i);
    expect(result.detail).toMatch(/Zone WAF Write/);
    expect(result.detail).toMatch(/API-token editor/);
  });

  it("agency-orchestrator#176: probes the zone account's IP lists READ-ONLY; a 200 never claims Edit, a 403 names the Read permission", async () => {
    for (const [status, expected] of [
      [200, /Account IP lists: read access OK \(this does not prove "Account Filter Lists Edit"/],
      [403, /Account IP lists: NOT available — add "Account Filter Lists Read"/],
    ] as const) {
      const listCalls: string[] = [];
      const fetchMock = vi.fn(async (input: unknown, init?: RequestInit) => {
        const url = String(input);
        if (url === "https://api.cloudflare.com/client/v4/zones?per_page=1") {
          return jsonResponse({ success: true, result: [{ id: "z1", name: "example.com", account: { id: "acc-zone" } }] });
        }
        if (url.startsWith("https://api.cloudflare.com/client/v4/accounts/acc-zone/rules/lists")) {
          listCalls.push(`${init?.method ?? "GET"} ${url}`);
          if (status === 200) return jsonResponse({ success: true, result: [] });
          return new Response("", { status });
        }
        return new Response("", { status: 404 });
      });
      vi.stubGlobal("fetch", fetchMock);
      const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
      // doubleyoup#1440: a denied read is red (every WAF write is refused), a 200 stays green.
      expect(result.ok).toBe(status === 200);
      expect(result.accountLists).toBe(status === 200 ? "read-ok" : "denied");
      expect(result.detail).toMatch(expected);
      // One metadata read of the account the ZONE belongs to; never a list's items, never a write.
      expect(listCalls).toEqual(["GET https://api.cloudflare.com/client/v4/accounts/acc-zone/rules/lists"]);
      vi.unstubAllGlobals();
    }
  });

  it("doubleyoup#1440: an inconclusive account IP lists probe (HTTP 500) stays green and reports unknown", async () => {
    const fetchMock = vi.fn(async (input: unknown) => {
      const url = String(input);
      if (url === "https://api.cloudflare.com/client/v4/zones?per_page=1") {
        return jsonResponse({ success: true, result: [{ id: "z1", name: "example.com", account: { id: "acc-zone" } }] });
      }
      if (url.startsWith("https://api.cloudflare.com/client/v4/accounts/acc-zone/rules/lists")) {
        return new Response("", { status: 500 });
      }
      return new Response("", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(result.ok).toBe(true);
    expect(result.accountLists).toBe("unknown");
    expect(result.detail).toMatch(/Account IP lists: check inconclusive \(HTTP 500\)/);
    vi.unstubAllGlobals();
  });

  it("planning/49 Phase 3: stays green when the Workers scopes are NOT readable, and names the scopes to add", async () => {
    const fetchMock = routedFetch([
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }) },
      { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"), respond: () => jsonResponse({ success: true, result: [] }) },
      { match: (u) => u.includes("/rulesets/phases/"), respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/accounts/acc1/workers/scripts", respond: () => jsonResponse({ success: false, errors: [{ code: 10000 }] }, 403) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones/z1/workers/routes", respond: () => jsonResponse({ success: false, errors: [{ code: 10000 }] }, 401) },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(result.ok).toBe(true);
    expect(result.workersScope).toEqual({ scripts: "denied", routes: "denied", workerName: "unset" });
    // planning/49 Phase 3 (I4): an unset DY_WORKER_NAME is advisory too, and says how to set it.
    expect(result.detail).toMatch(/DY_WORKER_NAME: NOT set — set it to this Worker's own script name/);
    expect(result.detail).toContain("wrangler secret put DY_WORKER_NAME");
    expect(result.detail).toMatch(/Session edge gate \(advisory, does not affect this check\)/);
    expect(result.detail).toMatch(/Workers scripts on the account: NOT readable \(HTTP 403\) — add Account → Workers Scripts: Edit/);
    expect(result.detail).toMatch(/Workers routes on jasonhulme\.com: NOT readable \(HTTP 401\) — add Zone → Workers Routes: Edit/);
  });

  it("hub#133: stays green but names EACH missing branded-media scope (SSL, Workers Routes, Workers KV)", async () => {
    const fetchMock = routedFetch([
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?name=jasonhulme.com&per_page=2", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }) },
      { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/zones/z1/custom_hostnames"), respond: () => jsonResponse({ success: false, errors: [{ code: 10000 }] }, 403) },
      { match: (u) => ACCOUNT_LIST_URLS.includes(u), respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }) },
      { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"), respond: () => jsonResponse({ success: true, result: [] }) },
      { match: (u) => u.includes("/rulesets/phases/"), respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/accounts/acc1/workers/scripts", respond: () => jsonResponse({ success: true, result: [] }) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones/z1/workers/routes", respond: () => jsonResponse({ success: false, errors: [{ code: 10000 }] }, 403) },
      { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/storage/kv/namespaces"), respond: () => jsonResponse({ success: false, errors: [{ code: 10000 }] }, 403) },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token", CF_CUSTOM_HOSTNAME_ZONE: "jasonhulme.com" });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("Custom hostnames: NOT readable (see the custom-hostname row) — add Zone → SSL and Certificates: Edit");
    expect(result.detail).toContain("Workers routes: NOT readable (see the edge-gate row) — add Zone → Workers Routes: Edit");
    expect(result.detail).toContain("Workers KV namespaces: NOT readable (HTTP 403) — add Account → Workers KV Storage: Edit");
    expect(result.brandedMedia).toEqual({
      sslCertificates: "denied",
      workersRoutes: "denied",
      workersKv: "denied",
      hostmapNamespace: "unknown",
    });
  });

  it("hub#133: reports a missing HOSTMAP namespace, and a pinned MEDIA_HOSTMAP_KV_ID skips the title check", async () => {
    const routes = (namespaces: unknown[]) =>
      routedFetch([
        { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }) },
        { match: (u) => ACCOUNT_LIST_URLS.includes(u), respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }) },
        { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"), respond: () => jsonResponse({ success: true, result: [] }) },
        { match: (u) => u.includes("/rulesets/phases/"), respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404) },
        { match: (u) => u.endsWith("/workers/scripts") || u.endsWith("/workers/routes"), respond: () => jsonResponse({ success: true, result: [] }) },
        { match: (u) => u.includes("/storage/kv/namespaces"), respond: () => jsonResponse({ success: true, result: namespaces }) },
      ]);

    vi.stubGlobal("fetch", routes([{ id: "b".repeat(32), title: "OTHER" }]));
    const missing = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(missing.ok).toBe(true);
    expect(missing.brandedMedia?.hostmapNamespace).toBe("missing");
    expect(missing.detail).toMatch(/HOSTMAP namespace: NOT found .* set MEDIA_HOSTMAP_KV_ID/);

    vi.stubGlobal("fetch", routes([]));
    const pinned = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token", MEDIA_HOSTMAP_KV_ID: "c".repeat(32) });
    expect(pinned.brandedMedia?.hostmapNamespace).toBe("pinned");
    expect(pinned.detail).toContain("HOSTMAP namespace: pinned by MEDIA_HOSTMAP_KV_ID");
  });

  it("hub#133: a token that sees two accounts gets no KV probe unless MEDIA_ACCOUNT_ID names the account", async () => {
    const routes = () =>
      routedFetch([
        { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }) },
        { match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }) },
        {
          match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=5",
          respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }, { id: "acc2" }] }),
        },
        { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"), respond: () => jsonResponse({ success: true, result: [] }) },
        { match: (u) => u.includes("/rulesets/phases/"), respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404) },
        { match: (u) => u.endsWith("/workers/scripts") || u.endsWith("/workers/routes"), respond: () => jsonResponse({ success: true, result: [] }) },
        { match: (u) => u.includes("/storage/kv/namespaces"), respond: () => jsonResponse({ success: true, result: [{ id: "c".repeat(32), title: "HOSTMAP" }] }) },
      ]);

    const ambiguousFetch = routes();
    vi.stubGlobal("fetch", ambiguousFetch);
    const ambiguous = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(ambiguous.ok).toBe(true);
    expect(ambiguous.brandedMedia?.workersKv).toBe("unknown");
    expect(ambiguous.brandedMedia?.hostmapNamespace).toBe("unknown");
    expect(ambiguous.detail).toMatch(/Workers KV namespaces: check inconclusive \(.*MEDIA_ACCOUNT_ID/);
    const ambiguousUrls = ambiguousFetch.mock.calls.map((call) => String(call[0]));
    expect(ambiguousUrls.some((url) => url.includes("/storage/kv/namespaces"))).toBe(false);

    const pinnedAccount = "d".repeat(32);
    const pinnedFetch = routes();
    vi.stubGlobal("fetch", pinnedFetch);
    const pinned = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token", MEDIA_ACCOUNT_ID: pinnedAccount });
    expect(pinned.brandedMedia?.workersKv).toBe("read-ok");
    expect(pinned.brandedMedia?.hostmapNamespace).toBe("found");
    const kvUrls = pinnedFetch.mock.calls.map((call) => String(call[0])).filter((url) => url.includes("/storage/kv/namespaces"));
    expect(kvUrls).toEqual([`https://api.cloudflare.com/client/v4/accounts/${pinnedAccount}/storage/kv/namespaces?per_page=100`]);
  });

  it("planning/49 Phase 3: a Workers probe that cannot be made is inconclusive, never a failure", async () => {
    // The account list answers no account, and the routes probe answers a 500.
    const fetchMock = routedFetch([
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "jasonhulme.com" }] }) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1", respond: () => jsonResponse({ success: true, result: [] }) },
      { match: (u) => u.includes("/rulesets/phases/"), respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones/z1/workers/routes", respond: () => jsonResponse({ success: false }, 500) },
    ]);
    vi.stubGlobal("fetch", fetchMock);
    // planning/49 Phase 3 (I4 review): a DY_WORKER_NAME that is not a script name is reported, not echoed.
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token", DY_WORKER_NAME: "<b>Not A Name</b>" });
    expect(result.ok).toBe(true);
    expect(result.workersScope).toEqual({ scripts: "unknown", routes: "unknown", workerName: "set" });
    expect(result.detail).toMatch(/DY_WORKER_NAME: set, but NOT a Worker script name/);
    expect(result.detail).not.toContain("Not A Name");
    expect(result.detail).toMatch(/Workers scripts on the account: check inconclusive \(the token's account could not be resolved\)/);
    expect(result.detail).toMatch(/Workers routes on jasonhulme\.com: check inconclusive \(HTTP 500\)/);
    // No Workers write was attempted: every call is a GET.
    for (const call of fetchMock.mock.calls) {
      const [, init] = call as unknown as [string, RequestInit | undefined];
      expect(init?.method ?? "GET").toBe("GET");
    }
  });

  it("fails closed when the token authenticates but can list NO zones (wrong scope)", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => jsonResponse({ success: true, result: [] }) }]));
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/no zones/);
    expect(result.detail).toContain("CF_DNS_API_TOKEN");
  });

  it("maps 401/403 to a token-check message", async () => {
    vi.stubGlobal("fetch", routedFetch([{ match: () => true, respond: () => new Response("", { status: 403 }) }]));
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "bad-token" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/CF_DNS_API_TOKEN/);
  });

  it("reports a non-2xx/non-auth failure with the HTTP status and CF message", async () => {
    vi.stubGlobal(
      "fetch",
      routedFetch([{ match: () => true, respond: () => jsonResponse({ success: false, errors: [{ message: "boom" }] }, 500) }]),
    );
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/HTTP 500: boom/);
  });

  it("reports a network failure as not-ok (never throws)", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("ECONNRESET"); }));
    const result = await validateCfDns({ ...baseEnv, CF_DNS_API_TOKEN: "cf-dns-token" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/could not be sent/);
  });

  it("validateAll includes cfDns alongside the other five results", async () => {
    // No credentials configured: every validator short-circuits without network.
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const all = await validateAll(baseEnv);
    expect(Object.keys(all).sort()).toEqual(["ai", "cfDns", "gcp", "r2Provision", "s3", "stripe"]);
    expect(all.cfDns.ok).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

// ── GCP ───────────────────────────────────────────────────────────────────────

// Build a real service-account key JSON with a freshly generated RSA key so the
// validator's RS256 JWT signing runs for real; only the token + project HTTP
// calls are mocked.
async function makeServiceAccountKey(projectId = "demo-project"): Promise<string> {
  // generateKey returns CryptoKey | CryptoKeyPair; an RSA sign/verify algorithm
  // always yields a pair, and exportKey("pkcs8") yields an ArrayBuffer — cast
  // the union types the DOM/Workers lib can't narrow on its own.
  const keyPair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer,
  );
  let binary = "";
  for (const byte of pkcs8) binary += String.fromCharCode(byte);
  const base64 = btoa(binary);
  const pem = `-----BEGIN PRIVATE KEY-----\n${base64.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
  return JSON.stringify({
    type: "service_account",
    project_id: projectId,
    private_key: pem,
    client_email: `sa@${projectId}.iam.gserviceaccount.com`,
    token_uri: "https://oauth2.googleapis.com/token",
  });
}

describe("validateGCP", () => {
  it("reports not-configured", async () => {
    const result = await validateGCP(baseEnv);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not configured/);
  });

  it("reports malformed JSON", async () => {
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: "{not json" });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not valid JSON/);
  });

  it("mints a token, then is ok when testIamPermissions holds every required permission", async () => {
    const key = await makeServiceAccountKey();
    const fetchMock = routedFetch([
      { match: (u) => u === "https://oauth2.googleapis.com/token", respond: () => jsonResponse({ access_token: "ya29.test", expires_in: 3600 }) },
      // The SA holds every required permission (a full roles/compute.admin grant on the project).
      { match: (u) => u.includes("cloudresourcemanager.googleapis.com/v1/projects/demo-project:testIamPermissions"), respond: () => jsonResponse({ permissions: [...REQUIRED_GCP_PERMISSIONS] }) },
    ]);
    vi.stubGlobal("fetch", fetchMock);

    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.detail).toContain("demo-project");

    // The token request is a JWT-bearer assertion; the permission check is a POST that carries the
    // bearer and asks for EVERY required permission (the compute.*.create set the cell provisioner uses).
    const [, tokenInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(String(tokenInit.body)).toContain("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer");
    expect(String(tokenInit.body)).toContain("assertion=");
    const [, projectInit] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(new Headers(projectInit.headers).get("authorization")).toBe("Bearer ya29.test");
    expect(projectInit.method).toBe("POST");
    const requestedPermissions = JSON.parse(String(projectInit.body)).permissions as string[];
    // planning/51: the SAME call also asks for the advisory update-path permissions, after the required
    // set. planning/49 Phase 3: the session-path ones are NOT in it (they have their own call).
    expect(requestedPermissions).toEqual([...REQUIRED_GCP_PERMISSIONS, ...UPDATE_GCP_PERMISSIONS]);
    expect(requestedPermissions).toContain("compute.instances.create");
  });

  it("planning/51: the update-path permissions are ADVISORY — missing ones are named but never change ok", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ access_token: "ya29.test" }) },
        // Every REQUIRED create permission, and only two of the update ones (e.g. roles/compute.admin
        // granted long ago, then narrowed; or a grant scoped to named VMs by IAM Conditions).
        {
          match: (u) => u.includes("cloudresourcemanager.googleapis.com"),
          respond: () => jsonResponse({ permissions: [...REQUIRED_GCP_PERMISSIONS, "compute.instances.list", "compute.instances.get"] }),
        },
      ]),
    );
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.missingUpdatePermissions).toEqual([
      "compute.instances.setMetadata",
      "compute.instances.stop",
      "compute.instances.start",
      "compute.instances.setServiceAccount",
      "compute.disks.createSnapshot",
      "compute.snapshots.create",
      "compute.snapshots.get",
    ]);
    expect(result.detail).toMatch(/Update path \(advisory, does not affect this check\): 7 of 9/);
    expect(result.detail).toMatch(/IAM Conditions does not show at project level/);
  });

  it("planning/51: every update permission held => the advisory says so, and nothing is listed missing", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ access_token: "ya29.test" }) },
        {
          match: (u) => u.includes("cloudresourcemanager.googleapis.com"),
          respond: () => jsonResponse({ permissions: [...REQUIRED_GCP_PERMISSIONS, ...UPDATE_GCP_PERMISSIONS] }),
        },
      ]),
    );
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.missingUpdatePermissions).toEqual([]);
    expect(result.detail).toMatch(/all 9 update permission\(s\) held at project level/);
  });

  /**
   * A fetch mock for validateGCP: the token, the two project checks (told apart by the permissions they
   * ask for: the session call asks for run.*), and (optionally) the actAs check. Google answers a
   * project check with the SUBSET of the asked permissions that `projectPermissions` holds. An unrouted
   * URL throws, like routedFetch.
   */
  function gcpRoutes(input: { projectPermissions: string[]; sessionCall?: () => Response; actAs?: () => Response }) {
    return vi.fn(async (url: unknown, init?: RequestInit) => {
      const target = String(url);
      if (target.includes("oauth2.googleapis.com/token")) {
        return jsonResponse({ access_token: "ya29.test" });
      }
      if (target.includes("cloudresourcemanager.googleapis.com")) {
        const asked = JSON.parse(String(init?.body)).permissions as string[];
        const isSessionCall = asked.some((permission) => permission.startsWith("run."));
        if (isSessionCall && input.sessionCall !== undefined) {
          return input.sessionCall();
        }
        return jsonResponse({ permissions: asked.filter((permission) => input.projectPermissions.includes(permission)) });
      }
      const actAsUrl =
        "https://iam.googleapis.com/v1/projects/demo-project/serviceAccounts/dy-run%40demo-project.iam.gserviceaccount.com:testIamPermissions";
      if (target === actAsUrl && input.actAs !== undefined) {
        return input.actAs();
      }
      throw new Error(`unexpected fetch to ${target}`);
    });
  }

  it("planning/49 Phase 3: the session permissions are asked in their OWN call, after the main one", async () => {
    const key = await makeServiceAccountKey();
    const fetchMock = gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS, ...SESSION_GCP_PERMISSIONS] });
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const projectCalls = calls.filter(([url]) => url.includes("cloudresourcemanager.googleapis.com"));
    expect(projectCalls).toHaveLength(2);
    expect(JSON.parse(String(projectCalls[0][1].body)).permissions).toEqual([...REQUIRED_GCP_PERMISSIONS, ...UPDATE_GCP_PERMISSIONS]);
    expect(JSON.parse(String(projectCalls[1][1].body)).permissions).toEqual(SESSION_GCP_PERMISSIONS);
    // The same read-only token, a POST.
    expect(new Headers(projectCalls[1][1].headers).get("authorization")).toBe("Bearer ya29.test");
    expect(projectCalls[1][1].method).toBe("POST");
  });

  it("planning/49 Phase 3: a FAILED session call makes only the advisory unknown — the main row passes exactly as before", async () => {
    const key = await makeServiceAccountKey();
    // Google refusing a permission name for this resource answers 400 for the WHOLE call.
    const rejected = () => jsonResponse({ error: { code: 400, message: "Permission run.routes.invoke is not valid for this resource." } }, 400);
    vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS, ...UPDATE_GCP_PERMISSIONS], sessionCall: rejected }));
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.detail).toMatch(/^Google Cloud authenticated as .*; project "demo-project" accessible with all 6 required permission\(s\)\./);
    expect(result.detail).toMatch(/all 9 update permission\(s\) held at project level/);
    expect(result.missingUpdatePermissions).toEqual([]);
    expect(result.missingSessionPermissions).toBeUndefined();
    expect(result.detail).toMatch(
      /Session path \(advisory, does not affect this check\): the Cloud Run permissions could not be checked \(HTTP 400: Permission run\.routes\.invoke is not valid for this resource\.\)/,
    );

    // A session call that cannot be sent, or answers garbage: unknown too, and the row still passes.
    for (const sessionCall of [
      () => {
        throw new Error("network down");
      },
      () => new Response("not json", { status: 200 }),
      () => jsonResponse({ permissions: "run.services.get" }),
    ]) {
      vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS], sessionCall }));
      const unknown = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
      expect(unknown.ok).toBe(true);
      expect(unknown.missingSessionPermissions).toBeUndefined();
      expect(unknown.detail).toMatch(/the Cloud Run permissions could not be checked/);
      vi.unstubAllGlobals();
    }

    // A failing REQUIRED set still fails, whatever the session call does.
    vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [], sessionCall: rejected }));
    const failing = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(failing.ok).toBe(false);
    expect(failing.detail).toMatch(/missing 6 required permission/);
  });

  it("planning/49 Phase 3: the session Cloud Run permissions are ADVISORY — missing ones are named but never change ok", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS, "run.services.get"] }));
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.missingSessionPermissions).toEqual([
      "run.services.create",
      "run.services.update",
      "run.services.delete",
      "run.services.getIamPolicy",
      "run.operations.get",
      "run.routes.invoke",
    ]);
    expect(result.detail).toMatch(/Session path \(advisory, does not affect this check\): 6 of 7 Cloud Run permission\(s\) not held/);
    expect(result.detail).toMatch(/IAM Conditions on service names does not show at project level/);
  });

  it("planning/49 Phase 3: every session permission held => the advisory says so", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS, ...SESSION_GCP_PERMISSIONS] }));
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.missingSessionPermissions).toEqual([]);
    expect(result.detail).toMatch(/Session path \(advisory\): all 7 Cloud Run permission\(s\) held at project level/);
  });

  it("planning/49 Phase 3: actAs on dy-run@<project> is tested on THAT service account with an iam-scoped token", async () => {
    const key = await makeServiceAccountKey();
    const fetchMock = gcpRoutes({
      projectPermissions: [...REQUIRED_GCP_PERMISSIONS],
      actAs: () => jsonResponse({ permissions: ["iam.serviceAccounts.actAs"] }),
    });
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    expect(result.runServiceAccountActAs).toBe("held");
    expect(result.detail).toMatch(/may act as dy-run@demo-project\.iam\.gserviceaccount\.com/);

    // The calls: the read-only token, the main project check, the session project check, the
    // iam-scoped token, the actAs check.
    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    expect(calls.map(([url]) => url.split("?")[0].split(":testIamPermissions")[0])).toEqual([
      "https://oauth2.googleapis.com/token",
      "https://cloudresourcemanager.googleapis.com/v1/projects/demo-project",
      "https://cloudresourcemanager.googleapis.com/v1/projects/demo-project",
      "https://oauth2.googleapis.com/token",
      "https://iam.googleapis.com/v1/projects/demo-project/serviceAccounts/dy-run%40demo-project.iam.gserviceaccount.com",
    ]);
    const projectTokenClaims = jwtClaimsOf(new URLSearchParams(String(calls[0][1].body)).get("assertion") ?? "");
    expect(projectTokenClaims.scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM_READ_ONLY);
    const iamTokenClaims = jwtClaimsOf(new URLSearchParams(String(calls[3][1].body)).get("assertion") ?? "");
    expect(iamTokenClaims.scope).toBe(GOOGLE_SCOPE_IAM);
    expect(GOOGLE_SCOPE_IAM).toBe("https://www.googleapis.com/auth/iam");
    expect(calls[4][1].method).toBe("POST");
    expect(JSON.parse(String(calls[4][1].body))).toEqual({ permissions: ["iam.serviceAccounts.actAs"] });
  });

  it("planning/49 Phase 3: actAs denied, not-found and unknown are told apart, and none changes ok", async () => {
    const key = await makeServiceAccountKey();
    const cases: Array<[() => Response, string, RegExp]> = [
      [() => jsonResponse({}), "denied", /does NOT hold iam\.serviceAccounts\.actAs on dy-run@demo-project\.iam\.gserviceaccount\.com/],
      [() => jsonResponse({ error: { code: 404, message: "not found" } }, 404), "not-found", /dy-run@demo-project\.iam\.gserviceaccount\.com was not found/],
      [() => jsonResponse({ error: { code: 403, message: "denied" } }, 403), "unknown", /answered HTTP 403/],
    ];
    for (const [actAs, state, detail] of cases) {
      vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS], actAs }));
      const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
      expect(result.ok).toBe(true);
      expect(result.runServiceAccountActAs).toBe(state);
      expect(result.detail).toMatch(detail);
      vi.unstubAllGlobals();
    }

    // A check that cannot be sent is unknown too (the IAM URL is not routed here, so the fetch throws).
    vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [...REQUIRED_GCP_PERMISSIONS] }));
    const unsent = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(unsent.ok).toBe(true);
    expect(unsent.runServiceAccountActAs).toBe("unknown");
    expect(unsent.detail).toMatch(/could not be sent/);

    // A failing REQUIRED set still fails, with the session rows riding along.
    vi.stubGlobal("fetch", gcpRoutes({ projectPermissions: [], actAs: () => jsonResponse({ permissions: ["iam.serviceAccounts.actAs"] }) }));
    const failing = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(failing.ok).toBe(false);
    expect(failing.runServiceAccountActAs).toBe("held");
    expect(failing.missingSessionPermissions).toEqual(SESSION_GCP_PERMISSIONS);
  });

  it("planning/51: a missing REQUIRED permission still fails, and the update advisory rides along", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ access_token: "ya29.test" }) },
        { match: (u) => u.includes("cloudresourcemanager.googleapis.com"), respond: () => jsonResponse({ permissions: [...UPDATE_GCP_PERMISSIONS] }) },
      ]),
    );
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/missing 6 required permission/);
    expect(result.missingUpdatePermissions).toEqual([]);
  });

  it("reports missing permissions when testIamPermissions returns a smaller set", async () => {
    const key = await makeServiceAccountKey();
    // The SA holds the network perms but not the compute-instance / router / address ones — e.g. a
    // partial custom role, or roles/compute.networkAdmin without roles/compute.admin.
    const held = ["compute.networks.create", "compute.subnetworks.create", "compute.firewalls.create"];
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ access_token: "ya29.test" }) },
        { match: (u) => u.includes("cloudresourcemanager.googleapis.com"), respond: () => jsonResponse({ permissions: held }) },
      ]),
    );
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/missing/);
    // The three it lacks are named; the ones it holds are not reported as missing.
    expect(result.detail).toMatch(/compute\.instances\.create/);
    expect(result.detail).toMatch(/compute\.routers\.create/);
    expect(result.detail).toMatch(/compute\.addresses\.create/);
    expect(result.detail).not.toMatch(/compute\.networks\.create/);
  });

  it("reports a 403 (API disabled / no project access) after the token mints", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal(
      "fetch",
      routedFetch([
        { match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ access_token: "ya29.test" }) },
        { match: (u) => u.includes("cloudresourcemanager.googleapis.com"), respond: () => jsonResponse({ error: { message: "denied" } }, 403) },
      ]),
    );
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/403/);
    expect(result.detail).toMatch(/Cloud Resource Manager API/);
  });

  it("reports a token-mint failure clearly", async () => {
    const key = await makeServiceAccountKey();
    vi.stubGlobal(
      "fetch",
      routedFetch([{ match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ error: "invalid_grant" }, 400) }]),
    );
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/could not mint an access token/);
  });

  it("still requests the READ-ONLY scope (least-privilege probe — unchanged by the scope option)", async () => {
    const key = await makeServiceAccountKey();
    const fetchMock = routedFetch([
      { match: (u) => u.includes("oauth2.googleapis.com/token"), respond: () => jsonResponse({ access_token: "ya29.test" }) },
      { match: (u) => u.includes("cloudresourcemanager.googleapis.com"), respond: () => jsonResponse({ permissions: [...REQUIRED_GCP_PERMISSIONS] }) },
    ]);
    vi.stubGlobal("fetch", fetchMock);

    // Checking permissions is a READ — validateGCP mints the read-only scope even though the required
    // permissions are compute WRITES (testIamPermissions reports what a role grants without exercising it).
    const result = await validateGCP({ ...baseEnv, GCP_SERVICE_ACCOUNT_KEY: key });
    expect(result.ok).toBe(true);
    const [, tokenInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    const claims = jwtClaimsOf(new URLSearchParams(String(tokenInit.body)).get("assertion") ?? "");
    expect(claims.scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM_READ_ONLY);
    expect(claims.scope).toBe("https://www.googleapis.com/auth/cloud-platform.read-only");
  });
});

/** Decode the claims segment of a JWT assertion (base64url, no padding). */
function jwtClaimsOf(assertion: string): Record<string, unknown> {
  const claimsSegment = assertion.split(".")[1];
  const padded = claimsSegment
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(claimsSegment.length / 4) * 4, "=");
  return JSON.parse(atob(padded)) as Record<string, unknown>;
}

// The one place the Worker mints Google tokens. The scope is the knob that separates the read-only
// /validate probe from the gcp-instance-create WRITE — pin both behaviours.
describe("mintGoogleAccessToken", () => {
  async function saKeyFields(): Promise<{ clientEmail: string; privateKeyPem: string; tokenUri: string }> {
    const parsed = JSON.parse(await makeServiceAccountKey()) as { client_email: string; private_key: string; token_uri: string };
    return { clientEmail: parsed.client_email, privateKeyPem: parsed.private_key, tokenUri: parsed.token_uri };
  }

  it("defaults to the READ-ONLY scope and returns the access token", async () => {
    const fetchMock = routedFetch([
      { match: (u) => u === "https://oauth2.googleapis.com/token", respond: () => jsonResponse({ access_token: "ya29.default" }) },
    ]);
    vi.stubGlobal("fetch", fetchMock);

    const token = await mintGoogleAccessToken(await saKeyFields());
    expect(token).toBe("ya29.default");
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    const claims = jwtClaimsOf(new URLSearchParams(String(init.body)).get("assertion") ?? "");
    expect(claims.scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM_READ_ONLY);
  });

  it("honours an explicit scope (the FULL cloud-platform scope the gcp-instance-create actuator asks for)", async () => {
    const fetchMock = routedFetch([
      { match: (u) => u === "https://oauth2.googleapis.com/token", respond: () => jsonResponse({ access_token: "ya29.full" }) },
    ]);
    vi.stubGlobal("fetch", fetchMock);

    const token = await mintGoogleAccessToken({ ...(await saKeyFields()), scope: GOOGLE_SCOPE_CLOUD_PLATFORM });
    expect(token).toBe("ya29.full");
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    const claims = jwtClaimsOf(new URLSearchParams(String(init.body)).get("assertion") ?? "");
    expect(claims.scope).toBe("https://www.googleapis.com/auth/cloud-platform");
  });
});

// ── planning/49 Phase 4 (I3): the session gate's minter caller key, read back ───────────────────────

describe("validateCfDns: the session gates' minter caller keys (advisory)", () => {
  // DY_CLIENT_SECRET of the length app issues; the fingerprint is the independent vector for the gate
  // dy-gate-dy-agency-proof-australia-southeast2 (test/session-gate-minter.test.ts).
  const clientSecret = "unit-test-client-secret-not-a-real-one-0001";
  const matchingFingerprint = "725390655535460c";
  const gateEnv: Env = {
    ...baseEnv,
    CF_DNS_API_TOKEN: "cf-dns-token",
    DY_WORKER_NAME: "example-agency",
    DY_CLIENT_SECRET: clientSecret,
    // Only project_id is read for this row.
    GCP_SERVICE_ACCOUNT_KEY: JSON.stringify({ project_id: "dy-agency-proof" }),
  };
  const scriptsUrl = "https://api.cloudflare.com/client/v4/accounts/acc1/workers/scripts";

  function settingsWith(bindings: unknown[]): Response {
    return jsonResponse({ success: true, result: { bindings } });
  }

  function baseRoutes(scriptsList: unknown[]): Route[] {
    return [
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "z1", name: "example.com" }] }) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/accounts?per_page=1", respond: () => jsonResponse({ success: true, result: [{ id: "acc1" }] }) },
      { match: (u) => u.startsWith("https://api.cloudflare.com/client/v4/accounts/acc1/cfd_tunnel"), respond: () => jsonResponse({ success: true, result: [] }) },
      { match: (u) => u.includes("/rulesets/phases/"), respond: () => jsonResponse({ success: false, errors: [{ code: 10003 }] }, 404) },
      { match: (u) => u === scriptsUrl, respond: () => jsonResponse({ success: true, result: scriptsList }) },
      { match: (u) => u === "https://api.cloudflare.com/client/v4/zones/z1/workers/routes", respond: () => jsonResponse({ success: true, result: [] }) },
    ];
  }

  it("reports each of this project's gates: matches, differs, has no caller key (v1), or unknown; other scripts are skipped", async () => {
    const fetchMock = routedFetch([
      { match: (u) => u === `${scriptsUrl}/dy-gate-dy-agency-proof-australia-southeast2/settings`, respond: () => settingsWith([{ type: "secret_text", name: "DY_MINTER_CALLER_KEY" }, { type: "plain_text", name: "DY_MINTER_CALLER_FINGERPRINT", text: matchingFingerprint }]) },
      { match: (u) => u === `${scriptsUrl}/dy-gate-dy-agency-proof-australia-southeast1/settings`, respond: () => settingsWith([{ type: "plain_text", name: "DY_MINTER_CALLER_FINGERPRINT", text: matchingFingerprint }]) },
      { match: (u) => u === `${scriptsUrl}/dy-gate-dy-agency-proof-us-central1/settings`, respond: () => settingsWith([{ type: "plain_text", name: "DY_SESSION_KEY_FINGERPRINT", text: "0123456789abcdef" }]) },
      { match: (u) => u === `${scriptsUrl}/dy-gate-dy-agency-proof-asia-east1/settings`, respond: () => jsonResponse({ success: false }, 500) },
      ...baseRoutes([
        { id: "example-agency" },
        { id: "dy-edge-gate" },
        { id: "dy-gate-dy-agency-proof-australia-southeast2" },
        { id: "dy-gate-dy-agency-proof-australia-southeast1" },
        { id: "dy-gate-dy-agency-proof-us-central1" },
        { id: "dy-gate-dy-agency-proof-asia-east1" },
        // Another project whose id starts with this one's: never this project's gate.
        { id: "dy-gate-dy-agency-proof-x-europe-west1" },
      ]),
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const result = await validateCfDns(gateEnv);
    expect(result.ok).toBe(true);
    expect(result.workersScope?.gateCallerKeys).toEqual([
      { script: "dy-gate-dy-agency-proof-asia-east1", state: "unknown" },
      // The australia-southeast2 fingerprint on the australia-southeast1 gate: each gate has its own key.
      { script: "dy-gate-dy-agency-proof-australia-southeast1", state: "differs" },
      { script: "dy-gate-dy-agency-proof-australia-southeast2", state: "matches" },
      { script: "dy-gate-dy-agency-proof-us-central1", state: "not-bound" },
    ]);
    expect(result.detail).toContain("Session gate minter caller key: dy-gate-dy-agency-proof-asia-east1 unknown");
    expect(result.detail).toContain("dy-gate-dy-agency-proof-australia-southeast1 DIFFERS (the minter refuses this gate's calls until edge-gate-deploy runs again)");
    expect(result.detail).toContain("dy-gate-dy-agency-proof-australia-southeast2 matches");
    expect(result.detail).toContain("dy-gate-dy-agency-proof-us-central1 has no caller key (gate v1");
    expect(result.detail).not.toContain(clientSecret);
    expect(result.detail).not.toContain("dy-gate-dy-agency-proof-x-europe-west1");
    // Read-only: every call is a GET, and only this project's four gates had their settings read.
    for (const call of fetchMock.mock.calls) {
      const [, init] = call as unknown as [string, RequestInit | undefined];
      expect(init?.method ?? "GET").toBe("GET");
    }
    const settingsReads = fetchMock.mock.calls.map((call) => String(call[0])).filter((url) => url.endsWith("/settings"));
    expect(settingsReads).toHaveLength(4);
  });

  it("says when there is no gate yet, and does not check without a usable DY_CLIENT_SECRET or service-account key", async () => {
    vi.stubGlobal("fetch", routedFetch(baseRoutes([{ id: "example-agency" }])));
    const noGate = await validateCfDns(gateEnv);
    expect(noGate.workersScope?.gateCallerKeys).toEqual([]);
    expect(noGate.detail).toContain('Session gate minter caller key: no session gate of project "dy-agency-proof" in the account yet');
    vi.unstubAllGlobals();

    const gateList = [{ id: "dy-gate-dy-agency-proof-australia-southeast2" }];
    for (const overrides of [{ DY_CLIENT_SECRET: "too-short" }, { GCP_SERVICE_ACCOUNT_KEY: undefined }]) {
      const fetchMock = routedFetch(baseRoutes(gateList));
      vi.stubGlobal("fetch", fetchMock);
      const result = await validateCfDns({ ...gateEnv, ...overrides });
      expect(result.ok).toBe(true);
      expect(result.workersScope?.gateCallerKeys).toBeUndefined();
      expect(result.detail).toMatch(/Session gate minter caller key: not checked/);
      expect(result.detail).not.toContain("too-short");
      // No gate settings were read.
      expect(fetchMock.mock.calls.map((call) => String(call[0])).filter((url) => url.endsWith("/settings"))).toHaveLength(0);
      vi.unstubAllGlobals();
    }
  });
});
