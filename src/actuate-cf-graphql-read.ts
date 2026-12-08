// agency-orchestrator#131 (doubleyoup#903) — the read-only `cf-graphql-read` op.
//
// Runs ONE Cloudflare GraphQL Analytics query with the agency's own CF_DNS_API_TOKEN. The scope checks are all
// in the param validator (src/dispatch-params-cf-graphql-read.ts): when this runs, the query is already proved
// to read only the job's zones, accounts, hosts and time window, and `params.query` is the printed, checked
// syntax tree. This module adds the run limits: the most requests (the query plus retries after a 429, a 5xx
// or a network error), a timeout for the whole run, a response size cap and a row cap per dataset.
//
// An allowed query returns Cloudflare's `data` unchanged except the path cut: every returned clientRequestPath
// is cut to its first segment (`/a/b/c` -> `/a`), in both profiles, so a full path (a reset token, a private
// slug) never leaves the agency's account. Rows are not merged. A Cloudflare GraphQL error fails the whole
// read, and so does a zone or account that comes back missing: no partial data is returned, because a part can
// look like a complete answer.

import type { Env } from "./env.js";
import { readBodyCapped } from "./actuate.js";
import { isRetryableCloudflareStatus } from "./cloudflare-retry.js";
import type { CfGraphqlReadParams } from "./dispatch-params-cf-graphql-read.js";

const CLOUDFLARE_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql";
const RETRY_BACKOFF_MS = 500;
const ANALYTICS_SCOPE_HINT = "CF_DNS_API_TOKEN needs Zone → Analytics → Read on every zone of the job (and Account → Analytics → Read for an accounts read).";
// Cloudflare's GraphQL error messages say what is wrong with a query (an unknown field, a bad filter), which
// the caller needs to fix it. Only the `message` strings pass, and only this many, this long.
const MAX_ERROR_MESSAGES = 5;
const MAX_ERROR_MESSAGE_LENGTH = 300;

type FailureReason = "analytics-read-missing" | "graphql-error" | "limit-exceeded" | "read-failed" | "zone-not-readable";
const PATH_COLUMN = "clientRequestPath";

export type CfGraphqlReadResult =
  | { ok: true; op: "cf-graphql-read"; data: Record<string, unknown> }
  | { ok: false; op: "cf-graphql-read"; reason: FailureReason; detail: string; errors?: string[] };

function failure(reason: FailureReason, detail: string, errors?: string[]): CfGraphqlReadResult {
  // Only local texts reach the log, never the query, a token or a Cloudflare body.
  console.warn(`cf-graphql-read: ${reason}: ${detail}`);
  const result: CfGraphqlReadResult = { ok: false, op: "cf-graphql-read", reason, detail };
  if (errors !== undefined) {
    result.errors = errors;
  }
  return result;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

type SendOutcome = { kind: "response"; response: Response } | { kind: "failed"; result: CfGraphqlReadResult };

/** Sends the query, with retries after a 429, a 5xx or a network error, within the request and time limits. */
async function sendQuery(params: CfGraphqlReadParams, token: string): Promise<SendOutcome> {
  const deadline = Date.now() + params.timeoutMs;
  for (let attempt = 1; attempt <= params.maxRequests; attempt += 1) {
    const remainingMilliseconds = deadline - Date.now();
    if (remainingMilliseconds <= 0) {
      return { kind: "failed", result: failure("limit-exceeded", `The read ran past its ${params.timeoutMs} ms timeout.`) };
    }
    const isLastAttempt = attempt === params.maxRequests;
    let response: Response;
    try {
      response = await fetch(CLOUDFLARE_GRAPHQL_URL, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ query: params.query }),
        redirect: "manual",
        signal: AbortSignal.timeout(remainingMilliseconds),
      });
    } catch {
      if (isLastAttempt) {
        return { kind: "failed", result: failure("read-failed", `The Cloudflare read could not be sent (${attempt} attempts).`) };
      }
      await sleep(Math.min(RETRY_BACKOFF_MS, Math.max(0, deadline - Date.now())));
      continue;
    }
    if (!isRetryableCloudflareStatus(response.status) || isLastAttempt) {
      return { kind: "response", response };
    }
    await response.body?.cancel().catch(() => undefined);
    await sleep(Math.min(RETRY_BACKOFF_MS, Math.max(0, deadline - Date.now())));
  }
  // maxRequests is at least 1 (the validator checks it), so the loop always returns.
  return { kind: "failed", result: failure("read-failed", "No Cloudflare request was allowed.") };
}

function errorMessages(errors: unknown[]): string[] {
  const messages: string[] = [];
  for (const error of errors.slice(0, MAX_ERROR_MESSAGES)) {
    if (isRecord(error) && typeof error.message === "string") {
      messages.push(error.message.slice(0, MAX_ERROR_MESSAGE_LENGTH));
    }
  }
  return messages;
}

/**
 * True when some list in the answer holds more rows than the job allows. The validator already caps every
 * dataset's `limit`, so this only guards against an answer that ignores it.
 */
function exceedsRowLimit(value: unknown, maxRows: number): boolean {
  if (Array.isArray(value)) {
    if (value.length > maxRows) {
      return true;
    }
    return value.some((element) => exceedsRowLimit(element, maxRows));
  }
  if (isRecord(value)) {
    return Object.values(value).some((element) => exceedsRowLimit(element, maxRows));
  }
  return false;
}

/**
 * Checks each `viewer.zones` / `viewer.accounts` node against the tags its filter named, then the row limit
 * inside it. The node's own list holds one element per zone or account, not rows, so its length is compared
 * with the tag count and never with the row limit (a 50-zone job with `maxRowsPerDataset: 10` is valid).
 */
function checkScopeNodes(data: Record<string, unknown>, params: CfGraphqlReadParams): CfGraphqlReadResult | null {
  const viewer = data.viewer;
  if (!isRecord(viewer)) {
    return failure("read-failed", "Cloudflare returned no viewer.");
  }
  for (const scopeNode of params.scopeNodes) {
    const elements = viewer[scopeNode.responseKey];
    if (!Array.isArray(elements)) {
      return failure("read-failed", `Cloudflare returned no ${scopeNode.kind} list.`);
    }
    // Cloudflare leaves out a zone or account that the token cannot read instead of failing the query. An
    // answer without it would look like a zone with no traffic.
    if (elements.length < scopeNode.expectedCount) {
      return failure(
        "zone-not-readable",
        `Cloudflare returned ${elements.length} of ${scopeNode.expectedCount} ${scopeNode.kind}; ${ANALYTICS_SCOPE_HINT}`,
      );
    }
    for (const element of elements) {
      if (exceedsRowLimit(element, params.maxRowsPerDataset)) {
        return failure("limit-exceeded", `Cloudflare returned more than ${params.maxRowsPerDataset} rows for one dataset.`);
      }
    }
  }
  return null;
}

/** `/a/b/c` -> `/a`; `/` and `/a` stay as they are. */
function firstPathSegment(path: string): string {
  const secondSlash = path.indexOf("/", 1);
  if (secondSlash === -1) {
    return path;
  }
  return path.slice(0, secondSlash);
}

/** Cuts every clientRequestPath string in the answer to its first segment, in place. */
function cutPaths(value: unknown): void {
  if (Array.isArray(value)) {
    for (const element of value) {
      cutPaths(element);
    }
    return;
  }
  if (!isRecord(value)) {
    return;
  }
  for (const [key, element] of Object.entries(value)) {
    if (key === PATH_COLUMN && typeof element === "string") {
      value[key] = firstPathSegment(element);
      continue;
    }
    cutPaths(element);
  }
}

export async function actuateCfGraphqlRead(params: CfGraphqlReadParams, env: Env): Promise<CfGraphqlReadResult> {
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure("read-failed", "CF_DNS_API_TOKEN is not configured.");
  }
  const outcome = await sendQuery(params, token);
  if (outcome.kind === "failed") {
    return outcome.result;
  }
  const response = outcome.response;
  if (response.status === 401 || response.status === 403) {
    await response.body?.cancel().catch(() => undefined);
    return failure("analytics-read-missing", ANALYTICS_SCOPE_HINT);
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    return failure("read-failed", `The Cloudflare read failed (HTTP ${response.status}).`);
  }
  const read = await readBodyCapped(response, params.maxResponseBytes);
  if (!read.ok) {
    return failure("limit-exceeded", `The Cloudflare response is larger than ${params.maxResponseBytes} bytes or could not be read.`);
  }
  let body: unknown;
  try {
    body = JSON.parse(read.text);
  } catch {
    return failure("read-failed", "Cloudflare returned invalid JSON.");
  }
  if (!isRecord(body)) {
    return failure("read-failed", "Cloudflare returned a malformed response.");
  }
  if (body.errors !== undefined && body.errors !== null) {
    if (!Array.isArray(body.errors)) {
      return failure("read-failed", "Cloudflare returned malformed GraphQL errors.");
    }
    if (body.errors.length > 0) {
      const messages = errorMessages(body.errors);
      const denied = messages.some((message) =>
        /not authorized|unauthorized|forbidden|permission|access denied|does not have access/i.test(message));
      if (denied) {
        return failure("analytics-read-missing", ANALYTICS_SCOPE_HINT, messages);
      }
      return failure("graphql-error", "Cloudflare GraphQL refused the query.", messages);
    }
  }
  const data = body.data;
  if (!isRecord(data)) {
    return failure("read-failed", "Cloudflare returned no data.");
  }
  const scopeFailure = checkScopeNodes(data, params);
  if (scopeFailure !== null) {
    return scopeFailure;
  }
  cutPaths(data);
  return { ok: true, op: "cf-graphql-read", data };
}
