import { afterEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env.js";
import { actuateAiUsageRead } from "../src/actuate-ai-usage.js";
import { validateAiUsageReadParams } from "../src/dispatch-params-ai-usage.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";

// Example values only.
const OPENROUTER_KEY = "sk-or-v1-example-openrouter-key";
const ANTHROPIC_KEY = "sk-ant-example-anthropic-key";
const OPENAI_KEY = "sk-example-openai-key";
const KEY_LABEL = "sk-or-v1-exa...key";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function environment(secrets: Partial<Env> = {}): Env {
  return { ...secrets } as Env;
}

function stubFetchJson(status: number, body: unknown): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function keyRecord(overrides: Record<string, unknown> = {}): unknown {
  return {
    data: {
      label: KEY_LABEL,
      limit: 100,
      usage: 25.5,
      usage_daily: 1,
      byok_usage: 3,
      is_free_tier: false,
      ...overrides,
    },
  };
}

describe("ai-usage-read params", () => {
  it("accepts {} only", () => {
    expect(validateAiUsageReadParams({}).ok).toBe(true);
    expect(validateAiUsageReadParams({ provider: "openrouter" }).ok).toBe(false);
    expect(validateAiUsageReadParams({ url: "https://example.test" }).ok).toBe(false);
    expect(validateAiUsageReadParams(null).ok).toBe(false);
    expect(validateAiUsageReadParams([]).ok).toBe(false);
    expect(validateAiUsageReadParams("x").ok).toBe(false);
  });

  it("is in the allowlist and the op registry", () => {
    expect(DISPATCH_OPS).toContain("ai-usage-read");
    expect(DISPATCH_OP_REGISTRY["ai-usage-read"]).toBeDefined();
    expect(DISPATCH_OP_REGISTRY["ai-usage-read"].validateParams({ extra: 1 }).ok).toBe(false);
  });
});

describe("ai-usage-read answer", () => {
  it("answers not-configured for all three providers and makes no request", async () => {
    const fetchMock = stubFetchJson(200, keyRecord());
    const result = await actuateAiUsageRead({}, environment());
    expect(result).toEqual({
      ok: true,
      op: "ai-usage-read",
      providers: [
        { provider: "openrouter", state: "not-configured" },
        { provider: "anthropic", state: "not-configured" },
        { provider: "openai", state: "not-configured" },
      ],
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("treats an empty secret as not configured", async () => {
    const fetchMock = stubFetchJson(200, keyRecord());
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: "", ANTHROPIC_API_KEY: "", OPENAI_API_KEY: "" }));
    expect(result.providers.map((entry) => entry.state)).toEqual(["not-configured", "not-configured", "not-configured"]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("reports usage and limit of the OpenRouter key, and calls the key endpoint with the key", async () => {
    const fetchMock = stubFetchJson(200, keyRecord());
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(result.providers[0]).toEqual({ provider: "openrouter", state: "ok", usageUsd: 25.5, limitUsd: 100 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://openrouter.ai/api/v1/key");
    expect((init.headers as Record<string, string>).authorization).toBe(`Bearer ${OPENROUTER_KEY}`);
  });

  it("reports a null limit and a usage of 0", async () => {
    stubFetchJson(200, keyRecord({ limit: null, usage: 0 }));
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(result.providers[0]).toEqual({ provider: "openrouter", state: "ok", usageUsd: 0, limitUsd: null });
  });

  it("answers read-failed with the HTTP status", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    stubFetchJson(401, { error: { message: "bad key" } });
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(result.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "HTTP 401" });
  });

  it("answers read-failed with timeout when the request times out", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new DOMException("The operation timed out.", "TimeoutError");
      }),
    );
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(result.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "timeout" });
  });

  it("answers read-failed when the request cannot be sent", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network down");
      }),
    );
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(result.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "request failed" });
  });

  const unexpectedUsageValues: Array<[string, unknown]> = [
    ["missing", undefined],
    ["a string", "25.5"],
    ["negative", -1],
    ["null", null],
    ["not finite", 1e999],
  ];
  for (const [name, value] of unexpectedUsageValues) {
    it(`answers "unexpected answer" when usage is ${name}`, async () => {
      vi.spyOn(console, "warn").mockImplementation(() => undefined);
      // JSON.stringify turns 1e999 (Infinity) into null: both are not a finite number.
      stubFetchJson(200, keyRecord({ usage: value }));
      const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
      expect(result.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "unexpected answer" });
    });
  }

  it("answers 'unexpected answer' when the limit is not a number or null", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    stubFetchJson(200, keyRecord({ limit: "100" }));
    const result = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(result.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "unexpected answer" });
  });

  it("answers 'unexpected answer' for a body that is not JSON or has no data", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubGlobal("fetch", vi.fn(async () => new Response("<html>", { status: 200 })));
    const notJson = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(notJson.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "unexpected answer" });

    stubFetchJson(200, { nothing: true });
    const noData = await actuateAiUsageRead({}, environment({ OPENROUTER_API_KEY: OPENROUTER_KEY }));
    expect(noData.providers[0]).toEqual({ provider: "openrouter", state: "read-failed", detail: "unexpected answer" });
  });

  it("answers usage-not-readable for a configured Anthropic or OpenAI key", async () => {
    const fetchMock = stubFetchJson(200, keyRecord());
    const result = await actuateAiUsageRead({}, environment({ ANTHROPIC_API_KEY: ANTHROPIC_KEY, OPENAI_API_KEY: OPENAI_KEY }));
    expect(result.providers).toEqual([
      { provider: "openrouter", state: "not-configured" },
      { provider: "anthropic", state: "usage-not-readable" },
      { provider: "openai", state: "usage-not-readable" },
    ]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("keeps the fixed provider order with one configured key each", async () => {
    stubFetchJson(200, keyRecord());
    const result = await actuateAiUsageRead(
      {},
      environment({ OPENROUTER_API_KEY: OPENROUTER_KEY, ANTHROPIC_API_KEY: ANTHROPIC_KEY }),
    );
    expect(result.providers.map((entry) => entry.provider)).toEqual(["openrouter", "anthropic", "openai"]);
    expect(result.providers.map((entry) => entry.state)).toEqual(["ok", "usage-not-readable", "not-configured"]);
  });

  it("never returns or logs a key, the key label or another upstream field", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const secrets = { OPENROUTER_API_KEY: OPENROUTER_KEY, ANTHROPIC_API_KEY: ANTHROPIC_KEY, OPENAI_API_KEY: OPENAI_KEY };
    const forbiddenTexts = [OPENROUTER_KEY, ANTHROPIC_KEY, OPENAI_KEY, KEY_LABEL, "byok_usage", "usage_daily", "is_free_tier"];

    const answers: string[] = [];
    stubFetchJson(200, keyRecord());
    answers.push(JSON.stringify(await actuateAiUsageRead({}, environment(secrets))));
    stubFetchJson(500, keyRecord());
    answers.push(JSON.stringify(await actuateAiUsageRead({}, environment(secrets))));
    stubFetchJson(200, keyRecord({ usage: "bad" }));
    answers.push(JSON.stringify(await actuateAiUsageRead({}, environment(secrets))));

    const logged = JSON.stringify(warn.mock.calls);
    for (const answer of answers) {
      for (const forbiddenText of forbiddenTexts) {
        expect(answer).not.toContain(forbiddenText);
      }
    }
    for (const forbiddenText of forbiddenTexts) {
      expect(logged).not.toContain(forbiddenText);
    }
  });
});
