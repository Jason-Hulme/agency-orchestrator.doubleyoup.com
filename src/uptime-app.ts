// agency-orchestrator#255 (doubleyoup#22): the uptime calls to app (discovery, manifest, reports), each with a hard
// deadline that also covers the OAuth token exchange. A slow or failing app never holds a cell's probe loop: the
// call ends as `failed` and the caller keeps probing from its cached manifest and keeps its report queue.
//
// The bearer is the Worker's Direction-A access token (src/app-client.ts). After a 401 the cached token is
// dropped, so the next call mints a new one (app's protocol: "retry after a 401, get a new token first").

import type { Env } from "./env.js";
import { getAppAccessToken, invalidateAppAccessToken } from "./app-client.js";
import { readBodyCapped } from "./actuate.js";
import { errorMessage, stripTrailingSlash } from "./util.js";

/** One app call, token exchange included. */
export const UPTIME_APP_CALL_TIMEOUT_MS = 8_000;
const UPTIME_APP_ANSWER_MAX_BYTES = 1024 * 1024;

export type UptimeAppOutcome =
  | { kind: "answered"; status: number; body: unknown }
  | { kind: "failed"; detail: string };

export interface UptimeAppRequest {
  method: "GET" | "POST";
  body?: string;
}

/** The app side of the uptime work. The Worker passes uptimeAppTransport(env); tests pass a fake app. */
export type UptimeAppTransport = (path: string, request: UptimeAppRequest) => Promise<UptimeAppOutcome>;

/** True when app answered its own JSON "not found" (the cell is not, or no longer, this agency's). */
export function isAppCellNotFound(outcome: UptimeAppOutcome): boolean {
  if (outcome.kind !== "answered" || outcome.status !== 404) {
    return false;
  }
  // An app build without the uptime routes answers 404 too, with an HTML page. Only app's JSON answer means the
  // cell is gone; anything else is a failed call, so a missing route never stops a cell's work.
  const body = outcome.body;
  if (typeof body !== "object" || body === null) {
    return false;
  }
  return (body as { error?: unknown }).error === "not_found";
}

export function uptimeAppTransport(env: Env, timeoutMs: number = UPTIME_APP_CALL_TIMEOUT_MS): UptimeAppTransport {
  return async (path, request) => {
    if (!env.DY_CLIENT_ID || !env.DY_CLIENT_SECRET) {
      return { kind: "failed", detail: "the Worker has no Direction-A client credentials (DY_CLIENT_ID, DY_CLIENT_SECRET)" };
    }
    const signal = AbortSignal.timeout(timeoutMs);
    let token: string;
    try {
      token = await getAppAccessToken(env, signal);
    } catch (error) {
      return { kind: "failed", detail: `token exchange failed: ${errorMessage(error).slice(0, 200)}` };
    }

    const headers: Record<string, string> = { authorization: `Bearer ${token}`, accept: "application/json" };
    if (request.body !== undefined) {
      headers["content-type"] = "application/json";
    }
    let response: Response;
    try {
      response = await fetch(`${stripTrailingSlash(env.APP_BASE_URL)}${path}`, {
        method: request.method,
        headers,
        body: request.body,
        signal,
      });
    } catch (error) {
      return { kind: "failed", detail: `app call failed: ${errorMessage(error).slice(0, 200)}` };
    }
    if (response.status === 401) {
      invalidateAppAccessToken(token);
    }

    const read = await readBodyCapped(response, UPTIME_APP_ANSWER_MAX_BYTES);
    if (!read.ok) {
      if (read.reason === "no-body") {
        return { kind: "answered", status: response.status, body: null };
      }
      return { kind: "failed", detail: `app answer could not be read (${read.reason})` };
    }
    let body: unknown = null;
    try {
      body = JSON.parse(read.text);
    } catch {
      body = null;
    }
    return { kind: "answered", status: response.status, body };
  };
}
