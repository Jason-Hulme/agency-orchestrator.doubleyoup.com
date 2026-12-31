// doubleyoup#1550 — the read-only `ai-usage-read` op.
//
// Answers what OpenRouter counts for the Worker's own OPENROUTER_API_KEY. The key never leaves the Worker.
// The answer always has three providers in a fixed order: openrouter, anthropic, openai.
//
// OpenRouter: GET https://openrouter.ai/api/v1/key (checked against the OpenRouter API reference, 2026-12-31).
// `data.usage` is a number: the all-time credit usage of the key in USD. `data.limit` is the key's spending
// limit in USD, a number or null when the key has no limit. A standard key may read its own record.
//
// Anthropic and OpenAI report usage only to an organisation admin key, which the Worker does not hold. A
// configured key therefore answers "usage-not-readable".
//
// Only `usageUsd` and `limitUsd` leave this module. The key, the key label and every other upstream field are
// never returned or logged.

import type { Env } from "./env.js";
import { isTimeoutError, readBodyCapped } from "./actuate.js";
import type { AiUsageReadParams } from "./dispatch-params-ai-usage.js";

const OPENROUTER_KEY_URL = "https://openrouter.ai/api/v1/key";
const OPENROUTER_TIMEOUT_MS = 5_000;
// The key record is a few hundred bytes. A larger answer is not the record.
const OPENROUTER_MAX_RESPONSE_BYTES = 64 * 1024;

export type OpenRouterUsage =
  | { provider: "openrouter"; state: "not-configured" }
  | { provider: "openrouter"; state: "ok"; usageUsd: number; limitUsd: number | null }
  | { provider: "openrouter"; state: "read-failed"; detail: string };

export type UnreadableProviderUsage =
  | { provider: "anthropic" | "openai"; state: "not-configured" }
  | { provider: "anthropic" | "openai"; state: "usage-not-readable" };

export type AiUsageReadResult = {
  ok: true;
  op: "ai-usage-read";
  providers: [OpenRouterUsage, UnreadableProviderUsage, UnreadableProviderUsage];
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isConfigured(secret: string | undefined): boolean {
  return secret !== undefined && secret !== "";
}

function readFailed(detail: string): OpenRouterUsage {
  // Only a local text reaches the log, never the key or an upstream body.
  console.warn(`ai-usage-read: openrouter read failed: ${detail}`);
  return { provider: "openrouter", state: "read-failed", detail };
}

function unreadableProvider(provider: "anthropic" | "openai", secret: string | undefined): UnreadableProviderUsage {
  if (!isConfigured(secret)) {
    return { provider, state: "not-configured" };
  }
  return { provider, state: "usage-not-readable" };
}

/** Picks usage and limit out of the OpenRouter answer. Anything else in the answer is dropped. */
function parseOpenRouterKeyRecord(body: unknown): OpenRouterUsage {
  const unexpectedAnswer = "unexpected answer";
  if (!isRecord(body) || !isRecord(body.data)) {
    return readFailed(unexpectedAnswer);
  }
  const usage = body.data.usage;
  if (typeof usage !== "number" || !Number.isFinite(usage) || usage < 0) {
    return readFailed(unexpectedAnswer);
  }
  const limit = body.data.limit;
  if (limit === null) {
    return { provider: "openrouter", state: "ok", usageUsd: usage, limitUsd: null };
  }
  if (typeof limit !== "number" || !Number.isFinite(limit)) {
    return readFailed(unexpectedAnswer);
  }
  return { provider: "openrouter", state: "ok", usageUsd: usage, limitUsd: limit };
}

async function readOpenRouterUsage(apiKey: string | undefined): Promise<OpenRouterUsage> {
  if (!isConfigured(apiKey)) {
    return { provider: "openrouter", state: "not-configured" };
  }
  let response: Response;
  let bodyText: string;
  try {
    // One signal covers the request and the body read.
    const signal = AbortSignal.timeout(OPENROUTER_TIMEOUT_MS);
    response = await fetch(OPENROUTER_KEY_URL, {
      method: "GET",
      headers: { authorization: `Bearer ${apiKey}`, accept: "application/json" },
      redirect: "manual",
      signal,
    });
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      return readFailed(`HTTP ${response.status}`);
    }
    const body = await readBodyCapped(response, OPENROUTER_MAX_RESPONSE_BYTES);
    if (!body.ok) {
      if (body.reason === "timeout") {
        return readFailed("timeout");
      }
      return readFailed("unexpected answer");
    }
    bodyText = body.text;
  } catch (error) {
    if (isTimeoutError(error)) {
      return readFailed("timeout");
    }
    return readFailed("request failed");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return readFailed("unexpected answer");
  }
  return parseOpenRouterKeyRecord(parsed);
}

export async function actuateAiUsageRead(_params: AiUsageReadParams, env: Env): Promise<AiUsageReadResult> {
  const openRouter = await readOpenRouterUsage(env.OPENROUTER_API_KEY);
  return {
    ok: true,
    op: "ai-usage-read",
    providers: [
      openRouter,
      unreadableProvider("anthropic", env.ANTHROPIC_API_KEY),
      unreadableProvider("openai", env.OPENAI_API_KEY),
    ],
  };
}
