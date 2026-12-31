// doubleyoup#1550 — params of the read-only `ai-usage-read` op (src/actuate-ai-usage.ts).
//
//   ai-usage-read  {}  read the usage of the Worker's own AI provider keys
//
// The op takes no params: the Worker reads its own OPENROUTER_API_KEY, so the signed job cannot choose a key,
// a URL or a provider.
//
// TWIN: the app signs these params. Keep the rules in step with the app copy.

import type { ParamsVerdict } from "./dispatch-params.js";

/** ai-usage-read takes no params: the job's params are "{}". */
export type AiUsageReadParams = Record<string, never>;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function validateAiUsageReadParams(raw: unknown): ParamsVerdict<AiUsageReadParams> {
  if (!isPlainObject(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const keys = Object.keys(raw);
  if (keys.length > 0) {
    return { ok: false, reason: `unknown key "${keys[0]}" — ai-usage-read takes no params` };
  }
  return { ok: true, params: {} };
}
