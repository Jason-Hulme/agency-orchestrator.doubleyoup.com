// agency-orchestrator#203 (epic doubleyoup#1099, part 3): the relay of site-scoped session MCP calls.
//
//   POST /mcp   Authorization: Bearer dys_...   body: one JSON-RPC request or a batch
//
// A CLI in a terminal or SSH session of one of this agency's sites calls MCP here, not at app's /api/mcp, so no
// Cloudflare rule on app has to change. The token is the session token that app minted when the session opened
// (app#812). The Worker forwards it, with the JSON-RPC payload, to app's POST /api/agency/agent-cli-mcp using this
// Worker's own app login (app-client.ts). App's answer comes back with its status and body.
//
// WHAT THE WORKER CHECKS. Only the SHAPE of the token (prefix and characters) and the size of the body. App decides
// whether the token is valid, whether its session is live and whether the site belongs to this agency's account.
//
// WHAT THE WORKER DOES NOT DO. It has no IP lock on this route: a terminal session leaves Google on shared
// addresses, so there is no stable list to check. The token is the proof, and the rate limit in
// caller-rate-limit.ts stops a flood before any body read or outbound call. It has two counters: one keyed on the
// token hash and the IP, and a coarser one on the IP alone, so a flood of random tokens from one IP is stopped too.
//
// LOGS. The token and the body are never logged. A refusal logs the reason, and a relayed answer that is not 2xx
// logs the status only.

import type { Env } from "./env.js";
import { callApp } from "./app-client.js";
import { errorMessage } from "./util.js";

/** The route of the relay. */
export const SESSION_MCP_PATH = "/mcp";
/** The app route that the relay forwards to. */
export const APP_SESSION_MCP_PATH = "/api/agency/agent-cli-mcp";

/**
 * The shape of a session token: the `dys_` prefix and base64url characters. App mints the prefix plus 43
 * characters (32 random bytes) and refuses a token over 128 characters. The range here is looser on purpose: the
 * Worker rejects only what cannot be a token, and app decides the rest.
 */
export const SESSION_MCP_TOKEN_RE = /^dys_[A-Za-z0-9_-]{16,120}$/;

/**
 * The largest raw JSON-RPC body the relay takes. App caps the whole envelope {token, payload} at 1 MiB
 * (MAX_MCP_BODY_BYTES), and the envelope adds the token and a few keys, so the cap here leaves 1 KiB for them.
 * A body under this cap always fits app's cap, so the oversized answer comes from the Worker and app is not called.
 */
export const SESSION_MCP_BODY_MAX_BYTES = 1024 * 1024 - 1024;

// JSON-RPC error codes of app's MCP route (src/server/mcp/types.ts), so a CLI sees the same shape from both.
const RPC_PARSE_ERROR = -32700;
const RPC_INVALID_REQUEST = -32600;
const RPC_INTERNAL_ERROR = -32603;
const RPC_UNAUTHORIZED = -32001;
const RPC_PAYLOAD_TOO_LARGE = -32013;

const LOG_PREFIX = "session-mcp";

function rpcErrorResponse(code: number, message: string, status: number): Response {
  const body = { jsonrpc: "2.0", id: null, error: { code, message } };
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/**
 * The session token of a request, or null when the Authorization header is missing, is not a Bearer header or
 * holds a token of the wrong shape.
 */
export function readSessionMcpToken(request: Request): string | null {
  const headerText = request.headers.get("authorization");
  if (headerText === null) {
    return null;
  }
  const match = /^Bearer ([^\s]+)$/i.exec(headerText.trim());
  if (match === null) {
    return null;
  }
  const token = match[1];
  if (!SESSION_MCP_TOKEN_RE.test(token)) {
    return null;
  }
  return token;
}

/** The first 16 bytes of SHA-256(token) as hex. It names a token in a rate-limit key and never reveals it. */
export async function sessionMcpTokenFingerprint(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const bytes = new Uint8Array(digest).slice(0, 16);
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

type CappedBody = { ok: true; text: string } | { ok: false; reason: "over-cap" | "no-body" | "read-error" };

/** Read the request body as text and stop at the cap: a huge body never lands in Worker memory. */
async function readRequestBodyCapped(request: Request, capBytes: number): Promise<CappedBody> {
  if (request.body === null) {
    return { ok: false, reason: "no-body" };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > capBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, reason: "over-cap" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "read-error" };
  }
  const joined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(joined) };
}

/**
 * Relay one MCP call to app. Every refusal answers before any outbound call.
 *
 * The raw body goes into the envelope as the value of "payload", byte for byte. It is valid JSON (checked above),
 * so it cannot close the envelope or add a key: a body that carries its own "token" key stays inside "payload"
 * and never changes the token that app sees.
 */
export async function handleSessionMcpRelay(request: Request, env: Env): Promise<Response> {
  const token = readSessionMcpToken(request);
  if (token === null) {
    console.warn(`${LOG_PREFIX}: refused a request with a missing or malformed session token`);
    return rpcErrorResponse(RPC_UNAUTHORIZED, "Unauthorized: send Authorization: Bearer <session MCP token>", 401);
  }

  const tooLargeMessage = `Payload too large: the request body must be ${SESSION_MCP_BODY_MAX_BYTES} bytes or less`;
  const declaredLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > SESSION_MCP_BODY_MAX_BYTES) {
    console.warn(`${LOG_PREFIX}: refused a body over the size cap (declared length)`);
    return rpcErrorResponse(RPC_PAYLOAD_TOO_LARGE, tooLargeMessage, 413);
  }

  // A chunked body has no length header, so stream it with the cap.
  const read = await readRequestBodyCapped(request, SESSION_MCP_BODY_MAX_BYTES);
  if (!read.ok) {
    if (read.reason === "over-cap") {
      console.warn(`${LOG_PREFIX}: refused a body over the size cap`);
      return rpcErrorResponse(RPC_PAYLOAD_TOO_LARGE, tooLargeMessage, 413);
    }
    console.warn(`${LOG_PREFIX}: refused a body that is missing or unreadable (${read.reason})`);
    return rpcErrorResponse(RPC_INVALID_REQUEST, "Invalid Request: the body must be a JSON-RPC request", 400);
  }

  // The body must be valid JSON. It is parsed only to check this; the original text is what goes to app.
  try {
    JSON.parse(read.text);
  } catch {
    console.warn(`${LOG_PREFIX}: refused a body that is not JSON`);
    return rpcErrorResponse(RPC_PARSE_ERROR, "Parse error: invalid JSON", 400);
  }

  let appResponse: Response;
  try {
    appResponse = await callApp(env, APP_SESSION_MCP_PATH, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: `{"token":${JSON.stringify(token)},"payload":${read.text}}`,
    });
  } catch (err) {
    console.warn(`${LOG_PREFIX}: the app call failed: ${errorMessage(err)}`);
    return rpcErrorResponse(RPC_INTERNAL_ERROR, "The app call failed", 502);
  }

  if (!appResponse.ok) {
    // The status only: app's answer goes back to the CLI and is never logged.
    console.warn(`${LOG_PREFIX}: app answered HTTP ${appResponse.status}`);
  }
  // Status and body go back as app sent them. no-store: an MCP answer is private to the session.
  return new Response(appResponse.body, {
    status: appResponse.status,
    headers: {
      "content-type": appResponse.headers.get("content-type") ?? "application/json",
      "cache-control": "no-store",
    },
  });
}
