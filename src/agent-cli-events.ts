// agency-orchestrator#129 (hub planning/64 §6.2): the signed agent-cli event routes of a cell's gateway watcher.
//
//   POST /agent-cli/login  {cellId, slug, fingerprint, pid, bootId, time, nonce}
//   POST /agent-cli/save   {cellId, sessionId, tools:[{tool, baseVersion, files}], time, nonce}
//   POST /agent-cli/end    {cellId, sessionId, tools?, time, nonce}
//
// THE PROOF. Each event is signed with the PER-CELL EVENT KEY of the cell that the body names:
//
//   key       = HKDF-SHA256(ikm = the UTF-8 text of DY_CLIENT_SECRET, empty salt,
//                           info = "dy-agent-cli-event/v1:" + <cellId>, 32 bytes)
//   header    X-DY-Agent-Cli-Signature: base64url(HMAC-SHA256(key, "v1|" + <action> + "|" + <raw body>)), no padding
//
// <action> is login, save or end, so a signed login can never be replayed as a save. The `cellId` in the body is
// only a claim: the Worker derives the key for THAT cell and checks the MAC in constant time, so a body that names
// another cell fails unless its sender holds that cell's key (the pattern of the per-site media credential,
// media-site-api.ts). The key reaches the gateway only by the op agent-cli-event-key-install (actuate-agent-cli.ts).
//
// REPLAY. `time` (Unix seconds) must be within FRESHNESS_WINDOW_SECONDS (±120 s) of now, and `nonce` is spent in
// the nonce store. The store instance is PER CELL (idFromName(<cellId>)), so login traffic never funnels through
// one object. The nonce is spent only after the MAC and the window passed, so an unsigned caller cannot fill it.
//
// THE FORWARD. Only then is the raw body sent to app's POST /api/agency/agent-cli-<action> with this Worker's own
// bearer token (app-client.ts), and app's answer goes back to the watcher as it is. App re-checks that the cell is
// owned by the token's account and validates the full body shape; this module checks only the fields of the proof.
//
// LOGS. A refusal logs the route and, when it has the cell id grammar, the cell id. No log line, error or answer
// carries the body, a file, a MAC or a key.

import type { Env } from "./env.js";
import { readBodyCapped } from "./actuate.js";
import { callApp } from "./app-client.js";
import { AGENT_CLI_CELL_ID_RE } from "./dispatch-params-agent-cli.js";
import { FRESHNESS_WINDOW_SECONDS } from "./dispatch-verify.js";
import { AGENT_CLI_ROUTE_PREFIX } from "./ip-lock.js";
import { nonceExpiresAtMs } from "./nonce-store.js";
import { isUsableClientSecret } from "./session-gate/caller-key.js";
import { errorMessage } from "./util.js";

export { AGENT_CLI_ROUTE_PREFIX };

/** The header that carries the event MAC. */
export const AGENT_CLI_SIGNATURE_HEADER = "x-dy-agent-cli-signature";
/** The HKDF info prefix of the per-cell event key. The cell id follows it. */
export const AGENT_CLI_EVENT_KEY_INFO_PREFIX = "dy-agent-cli-event/v1:";
/** The version tag at the start of the MAC message. */
export const AGENT_CLI_EVENT_MAC_VERSION = "v1";
/** The Worker's replay nonce: 16 to 128 URL-safe characters (the app twin AGENT_CLI_NONCE_RE). */
export const AGENT_CLI_NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;

const AGENT_CLI_ACTIONS = ["login", "save", "end"] as const;
export type AgentCliAction = (typeof AGENT_CLI_ACTIONS)[number];

// A save carries at most two tools of a few small files (planning/64 §2.2: 256 KiB per tool after compression).
// The cap stays well above that, so an over-cap file reaches app's filter and its log line instead of failing
// here, and still keeps a public route from buffering an unbounded body.
const AGENT_CLI_EVENT_BODY_MAX_BYTES = 4 * 1024 * 1024;
const EVENT_KEY_BITS = 256;
const LOG_PREFIX = "agent-cli event";

export function isAgentCliAction(value: string): value is AgentCliAction {
  return (AGENT_CLI_ACTIONS as readonly string[]).includes(value);
}

function json(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/** The per-cell event key: 32 bytes. The caller must check isUsableClientSecret first. */
export async function deriveAgentCliEventKey(clientSecret: string, cellId: string): Promise<Uint8Array> {
  const ikm = await crypto.subtle.importKey("raw", new TextEncoder().encode(clientSecret), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(AGENT_CLI_EVENT_KEY_INFO_PREFIX + cellId),
    },
    ikm,
    EVENT_KEY_BITS,
  );
  return new Uint8Array(bits);
}

/** base64url(bytes) with NO padding. */
export function bytesToBase64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The MAC of one event, base64url with no padding (43 characters). */
export async function agentCliEventMac(key: Uint8Array, action: AgentCliAction, rawBody: string): Promise<string> {
  const hmacKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const message = new TextEncoder().encode(`${AGENT_CLI_EVENT_MAC_VERSION}|${action}|${rawBody}`);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, message));
  return bytesToBase64url(mac);
}

/**
 * Constant-time comparison of two strings, so timing does not leak how many MAC characters matched. Only the
 * length (public: every MAC is 43 characters) can end it early.
 */
function timingSafeEqualStrings(received: string, expected: string): boolean {
  if (received.length !== expected.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < expected.length; index++) {
    difference |= received.charCodeAt(index) ^ expected.charCodeAt(index);
  }
  return difference === 0;
}

/** The proof fields of an event body, or null when the body does not carry them in their grammar. */
interface EventProofFields {
  cellId: string;
  time: number;
  nonce: string;
}

function readProofFields(rawBody: string): EventProofFields | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const record = parsed as Record<string, unknown>;
  const cellId = record.cellId;
  if (typeof cellId !== "string" || !AGENT_CLI_CELL_ID_RE.test(cellId)) {
    return null;
  }
  const time = record.time;
  if (typeof time !== "number" || !Number.isSafeInteger(time) || time <= 0) {
    return null;
  }
  const nonce = record.nonce;
  if (typeof nonce !== "string" || !AGENT_CLI_NONCE_RE.test(nonce)) {
    return null;
  }
  return { cellId, time, nonce };
}

/**
 * Handle one signed event from a cell's gateway watcher. Every refusal answers before any outbound call, so an
 * unsigned caller makes the Worker spend nothing but the body read and one HMAC.
 */
export async function handleAgentCliEvent(request: Request, env: Env, action: AgentCliAction): Promise<Response> {
  const routeLabel = `${LOG_PREFIX} ${action}`;

  // The route is public and the body is read before the MAC is checked, so stream it with a cap.
  const read = await readBodyCapped(new Response(request.body), AGENT_CLI_EVENT_BODY_MAX_BYTES);
  if (!read.ok) {
    console.warn(`${routeLabel}: refused a body that is missing, unreadable or over the size cap`);
    return json({ ok: false, error: `body must be JSON of at most ${AGENT_CLI_EVENT_BODY_MAX_BYTES} bytes` }, 400);
  }
  const rawBody = read.text;

  const proof = readProofFields(rawBody);
  if (proof === null) {
    console.warn(`${routeLabel}: refused a body without a valid cellId, time and nonce`);
    return json({ ok: false, error: "body must be a JSON object with a cellId, time and nonce" }, 400);
  }
  const cellId = proof.cellId;

  const clientSecret = env.DY_CLIENT_SECRET;
  if (!isUsableClientSecret(clientSecret)) {
    console.warn(`${routeLabel}: refused cell=${cellId}: DY_CLIENT_SECRET is not set or too short to derive an event key`);
    return json({ ok: false, error: "this Worker cannot derive event keys (DY_CLIENT_SECRET is not set)" }, 503);
  }

  const presentedMac = request.headers.get(AGENT_CLI_SIGNATURE_HEADER);
  if (presentedMac === null) {
    console.warn(`${routeLabel}: refused cell=${cellId}: no ${AGENT_CLI_SIGNATURE_HEADER} header`);
    return json({ ok: false, error: "unverified event" }, 401);
  }
  const eventKey = await deriveAgentCliEventKey(clientSecret, cellId);
  const expectedMac = await agentCliEventMac(eventKey, action, rawBody);
  if (!timingSafeEqualStrings(presentedMac, expectedMac)) {
    // The usual cause is a DY_CLIENT_SECRET rotation: the gateway still holds the old key until the
    // agent-cli-event-key-install op that app re-queues for this cell reaches it (planning/64 §6.2).
    console.warn(`${routeLabel}: refused cell=${cellId}: event key mismatch`);
    return json({ ok: false, error: "unverified event" }, 401);
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSeconds - proof.time) > FRESHNESS_WINDOW_SECONDS) {
    console.warn(`${routeLabel}: refused cell=${cellId}: time is outside the ${FRESHNESS_WINDOW_SECONDS} s window`);
    return json({ ok: false, error: "unverified event", reason: "stale" }, 401);
  }

  // One nonce store instance per cell: login traffic of many cells never funnels through one object.
  const nonceStore = env.NONCE_STORE.get(env.NONCE_STORE.idFromName(cellId));
  const nonceOutcome = await nonceStore.consume(proof.nonce, nonceExpiresAtMs(proof.time * 1000));
  if (nonceOutcome === "replay") {
    console.warn(`${routeLabel}: refused cell=${cellId}: replayed nonce`);
    return json({ ok: false, error: "unverified event", reason: "replay" }, 401);
  }

  // Verified. The body goes to app byte for byte: its cellId is the cell whose key verified the MAC.
  let appResponse: Response;
  try {
    appResponse = await callApp(env, `/api/agency/agent-cli-${action}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: rawBody,
    });
  } catch (err) {
    console.warn(`${routeLabel}: cell=${cellId}: the app call failed: ${errorMessage(err)}`);
    return json({ ok: false, error: "the app call failed" }, 502);
  }

  if (!appResponse.ok) {
    // The status only: app's error answer is relayed to the watcher, never logged.
    console.warn(`${routeLabel}: cell=${cellId}: app answered HTTP ${appResponse.status}`);
  }
  // Streamed through, not buffered: a login answer carries the person's files for the watcher.
  return new Response(appResponse.body, {
    status: appResponse.status,
    headers: {
      "content-type": appResponse.headers.get("content-type") ?? "application/json",
      "cache-control": "no-store",
    },
  });
}
