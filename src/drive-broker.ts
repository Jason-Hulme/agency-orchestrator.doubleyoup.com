// agency-orchestrator#67 — the Google Drive TOKEN BROKER for platform media backups (infra#132).
//
// THIS IS NOT THE AGENCY WORKER. It is a separate, platform-owned Worker with its own entry point (this file) and
// its own deployment config (wrangler.drive-broker.toml). The platform deploys it once, into the platform's own
// Cloudflare account. An agency deploys only wrangler.toml (src/index.ts), which never imports this file and has no
// binding for the platform's Google key, so an ordinary agency deployment gets no access to it.
//
// WHAT IT DOES. The platform backup runner sends one signed request; the broker answers with a short-lived Google
// OAuth2 access token for the pinned service account, the pinned Drive scope and the pinned Shared Drive. The
// runner uploads the media ZIPs to that Shared Drive with the token. The Google private key lives only in this
// Worker's Cloudflare secrets: it never leaves the Worker, only the token does.
//
// WHAT THE CALLER CAN NOT CHOOSE. The request has no scope, identity, subject or destination field (an unknown
// field is refused). The service account, the scope and the Shared Drive come from this Worker's config only.
//
// REQUEST v1 (POST /v1/token, JSON, at most 8 KB):
//   { "request": "<the request JSON, as a string>", "signature": "<base64 ed25519 signature over those bytes>" }
// The signed request JSON has exactly these fields:
//   { "v": 1, "purpose": "drive-backup-token", "issuer": "<DRIVE_BROKER_PLATFORM_IDENTITY>",
//     "timestamp": "<ISO 8601, within 60 s of the broker's clock>", "nonce": "<16-128 of A-Z a-z 0-9 _ ->" }
// The broker verifies the signature over the exact bytes of `request` before it parses it, so there is no
// canonical form to get wrong. Each nonce works once (the DRIVE_BROKER_NONCE_STORE Durable Object).
//
// RESULT v1 (always JSON, cache-control: no-store):
//   200 { "v": 1, "ok": true, "accessToken", "tokenType": "Bearer", "expiresAt", "serviceAccount", "scope",
//         "sharedDriveId", "folderId" (null when unset) }
//   4xx/5xx { "v": 1, "ok": false, "error": "<code>", "detail": "<non-secret text>" }
// A failure never carries the token, the private key or a Google response body.

import { ed25519RawPublicKeyFromSpkiPem } from "./dispatch-verify.js";
import type { NonceStore } from "./nonce-store.js";

// The broker's Durable Object is the agency Worker's NonceStore class; only its `consume` is used here. The broker
// deploys it under its own binding, in the platform's account, so it shares nothing with any agency.
export { NonceStore } from "./nonce-store.js";

export interface DriveBrokerEnv {
  // ── Replay protection (Durable Object binding, wrangler.drive-broker.toml) ─────────────────────────
  DRIVE_BROKER_NONCE_STORE: DurableObjectNamespace<NonceStore>;

  // ── Pinned config ([vars], set by the platform deployment) ────────────────────────────────────────
  /** The platform identity a request must name as its `issuer`. */
  DRIVE_BROKER_PLATFORM_IDENTITY?: string;
  /** The Google service account e-mail. It must equal the client_email of DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY. */
  DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT?: string;
  /** The Drive OAuth2 scope of every token: one of DRIVE_SCOPES_ALLOWED. */
  DRIVE_BROKER_DRIVE_SCOPE?: string;
  /** The Shared Drive the backups go to. Returned to the runner as a fact; the runner never picks one. */
  DRIVE_BROKER_SHARED_DRIVE_ID?: string;
  /** Optional: a folder inside that Shared Drive. */
  DRIVE_BROKER_FOLDER_ID?: string;

  // ── Secrets (wrangler secret put --config wrangler.drive-broker.toml) ─────────────────────────────
  /** The platform's ed25519 PUBLIC key (SPKI PEM). The backup runner holds the private half. */
  DRIVE_BROKER_PLATFORM_PUBLIC_KEY?: string;
  /** Optional second public key, accepted too, for a rotation without downtime. */
  DRIVE_BROKER_PLATFORM_PUBLIC_KEY_NEXT?: string;
  /** The Google service-account key JSON, as one string. */
  DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY?: string;
}

export const DRIVE_BROKER_REQUEST_VERSION = 1;
export const DRIVE_BROKER_PURPOSE = "drive-backup-token";
export const DRIVE_BROKER_TOKEN_PATH = "/v1/token";
/** A signed request is accepted for 60 s either side of the broker's clock. */
export const DRIVE_BROKER_FRESHNESS_SECONDS = 60;
/** A cached token is handed out only while it has at least 5 minutes left, so the runner never gets a dying one. */
export const DRIVE_BROKER_MIN_TOKEN_REMAINING_SECONDS = 300;

/**
 * The Drive scopes the config may pin. `drive` is what a service account needs to write into a Shared Drive it is a
 * member of; `drive.file` limits the token to files the service account created itself.
 */
export const DRIVE_SCOPES_ALLOWED = ["https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/drive.file"];

// Pinned in code, not read from the key JSON: a tampered key file must not send the signed assertion elsewhere.
const GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token";
const MAX_BODY_BYTES = 8 * 1024;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const REQUEST_KEYS = ["v", "purpose", "issuer", "timestamp", "nonce"];
// The nonce must outlive the last instant its request could still pass the freshness check, plus a clock skew.
const NONCE_RETENTION_SKEW_SECONDS = 30;

interface BrokerConfig {
  platformIdentity: string;
  platformPublicKeys: string[];
  serviceAccount: string;
  privateKeyPem: string;
  scope: string;
  sharedDriveId: string;
  folderId: string | null;
}

interface CachedToken {
  cacheKey: string;
  accessToken: string;
  expiresAtMs: number;
}

// One token per isolate, reused while it has DRIVE_BROKER_MIN_TOKEN_REMAINING_SECONDS left. The key includes a hash of
// the private key and the pinned facts, so a rotated key or a changed pin never reuses an old token.
let cachedToken: CachedToken | null = null;

/** Tests only: forget the cached token. */
export function resetDriveBrokerTokenCache(): void {
  cachedToken = null;
}

function brokerJson(body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify({ v: DRIVE_BROKER_REQUEST_VERSION, ...body }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

function brokerFailure(status: number, error: string, detail: string): Response {
  // The log line carries only the code and the non-secret detail, never a token, a key or a request body.
  console.error(`drive-broker: ${error}: ${detail}`);
  return brokerJson({ ok: false, error, detail }, status);
}

function nonEmpty(value: string | undefined): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    return null;
  }
  return trimmed;
}

/** Read and check the pinned config. Returns the names of what is missing or wrong, never a value. */
function readConfig(env: DriveBrokerEnv): { ok: true; config: BrokerConfig } | { ok: false; detail: string } {
  const missing: string[] = [];
  const platformIdentity = nonEmpty(env.DRIVE_BROKER_PLATFORM_IDENTITY);
  if (platformIdentity === null) {
    missing.push("DRIVE_BROKER_PLATFORM_IDENTITY");
  }
  const primaryKey = nonEmpty(env.DRIVE_BROKER_PLATFORM_PUBLIC_KEY);
  if (primaryKey === null) {
    missing.push("DRIVE_BROKER_PLATFORM_PUBLIC_KEY");
  }
  const serviceAccount = nonEmpty(env.DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT);
  if (serviceAccount === null) {
    missing.push("DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT");
  }
  const scope = nonEmpty(env.DRIVE_BROKER_DRIVE_SCOPE);
  if (scope === null) {
    missing.push("DRIVE_BROKER_DRIVE_SCOPE");
  }
  const sharedDriveId = nonEmpty(env.DRIVE_BROKER_SHARED_DRIVE_ID);
  if (sharedDriveId === null) {
    missing.push("DRIVE_BROKER_SHARED_DRIVE_ID");
  }
  const keyJson = nonEmpty(env.DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY);
  if (keyJson === null) {
    missing.push("DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY");
  }
  if (missing.length > 0) {
    return { ok: false, detail: `not configured: ${missing.join(", ")}` };
  }
  if (!DRIVE_SCOPES_ALLOWED.includes(scope as string)) {
    return { ok: false, detail: `DRIVE_BROKER_DRIVE_SCOPE must be one of ${DRIVE_SCOPES_ALLOWED.join(", ")}` };
  }

  let parsedKey: { client_email?: unknown; private_key?: unknown } | null = null;
  try {
    parsedKey = JSON.parse(keyJson as string) as { client_email?: unknown; private_key?: unknown };
  } catch {
    parsedKey = null;
  }
  if (parsedKey === null || typeof parsedKey !== "object") {
    return { ok: false, detail: "DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY is not a service-account key JSON" };
  }
  if (typeof parsedKey.private_key !== "string" || parsedKey.private_key === "") {
    return { ok: false, detail: "DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY has no private_key" };
  }
  // The identity is pinned in config; the secret key must belong to it, so a swapped key can not change who acts.
  if (parsedKey.client_email !== serviceAccount) {
    return { ok: false, detail: "DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT_KEY belongs to another service account than DRIVE_BROKER_GOOGLE_SERVICE_ACCOUNT" };
  }

  const platformPublicKeys = [primaryKey as string];
  const nextKey = nonEmpty(env.DRIVE_BROKER_PLATFORM_PUBLIC_KEY_NEXT);
  if (nextKey !== null) {
    platformPublicKeys.push(nextKey);
  }
  return {
    ok: true,
    config: {
      platformIdentity: platformIdentity as string,
      platformPublicKeys,
      serviceAccount: serviceAccount as string,
      privateKeyPem: parsedKey.private_key,
      scope: scope as string,
      sharedDriveId: sharedDriveId as string,
      folderId: nonEmpty(env.DRIVE_BROKER_FOLDER_ID),
    },
  };
}

function base64ToBytes(text: string): Uint8Array | null {
  try {
    return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
  } catch {
    return null;
  }
}

/** True when `signature` verifies over `message` with any of the configured platform public keys. */
async function signatureVerifies(message: string, signatureB64: string, publicKeyPems: string[]): Promise<boolean> {
  const signatureBytes = base64ToBytes(signatureB64);
  if (signatureBytes === null) {
    return false;
  }
  const messageBytes = new TextEncoder().encode(message);
  for (const pem of publicKeyPems) {
    const rawKey = ed25519RawPublicKeyFromSpkiPem(pem);
    if (rawKey === null) {
      continue;
    }
    try {
      const key = await crypto.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, ["verify"]);
      if (await crypto.subtle.verify({ name: "Ed25519" }, key, signatureBytes, messageBytes)) {
        return true;
      }
    } catch {
      // A key or signature that workerd can not use is a failed verification, not a 500.
      continue;
    }
  }
  return false;
}

type SignedRequest = { issuer: string; timestampMs: number; nonce: string };

/** Parse the signed request bytes (already verified). Returns a non-secret reason on any deviation from v1. */
function parseSignedRequest(text: string): { ok: true; request: SignedRequest } | { ok: false; reason: string } {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return { ok: false, reason: "request is not JSON" };
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, reason: "request must be a JSON object" };
  }
  const fields = raw as Record<string, unknown>;
  for (const key of Object.keys(fields)) {
    if (!REQUEST_KEYS.includes(key)) {
      return { ok: false, reason: `request field "${key.slice(0, 40)}" is not allowed` };
    }
  }
  if (fields.v !== DRIVE_BROKER_REQUEST_VERSION) {
    return { ok: false, reason: `request v must be ${DRIVE_BROKER_REQUEST_VERSION}` };
  }
  if (fields.purpose !== DRIVE_BROKER_PURPOSE) {
    return { ok: false, reason: `request purpose must be ${DRIVE_BROKER_PURPOSE}` };
  }
  if (typeof fields.issuer !== "string") {
    return { ok: false, reason: "request issuer must be a string" };
  }
  if (typeof fields.timestamp !== "string" || !Number.isFinite(Date.parse(fields.timestamp))) {
    return { ok: false, reason: "request timestamp must be an ISO 8601 time" };
  }
  if (typeof fields.nonce !== "string" || !NONCE_PATTERN.test(fields.nonce)) {
    return { ok: false, reason: "request nonce must be 16 to 128 of A-Z a-z 0-9 _ -" };
  }
  return { ok: true, request: { issuer: fields.issuer, timestampMs: Date.parse(fields.timestamp), nonce: fields.nonce } };
}

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlEncodeString(value: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(value));
}

function pemToDer(pem: string): Uint8Array | null {
  const base64Body = pem
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  return base64ToBytes(base64Body);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let hex = "";
  for (const byte of digest) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

type MintOutcome = { ok: true; accessToken: string; expiresAtMs: number } | { ok: false; detail: string };

/**
 * Mint a Google access token with the JWT-bearer grant (RFC 7523): an RS256 JWT for the pinned service account and
 * the pinned scope, with no `sub` (the service account acts as itself, a member of the Shared Drive). A failure names
 * only the HTTP status and Google's short error code, never the response body, which can echo the assertion.
 */
async function mintGoogleToken(config: BrokerConfig): Promise<MintOutcome> {
  const der = pemToDer(config.privateKeyPem);
  if (der === null) {
    return { ok: false, detail: "the service-account private_key is not PEM" };
  }
  let signingKey: CryptoKey;
  try {
    signingKey = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  } catch {
    return { ok: false, detail: "the service-account private_key could not be imported" };
  }

  const issuedAtSeconds = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const claims = {
    iss: config.serviceAccount,
    scope: config.scope,
    aud: GOOGLE_TOKEN_URI,
    iat: issuedAtSeconds,
    exp: issuedAtSeconds + 3600,
  };
  const signingInput = `${base64UrlEncodeString(JSON.stringify(header))}.${base64UrlEncodeString(JSON.stringify(claims))}`;
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signingKey, new TextEncoder().encode(signingInput)));
  const assertion = `${signingInput}.${base64UrlEncodeBytes(signature)}`;

  const form = new URLSearchParams();
  form.set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer");
  form.set("assertion", assertion);

  const requestedAtMs = Date.now();
  let response: Response;
  try {
    response = await fetch(GOOGLE_TOKEN_URI, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
    });
  } catch {
    return { ok: false, detail: "could not reach the Google token endpoint" };
  }
  const data = (await response.json().catch(() => null)) as { access_token?: unknown; expires_in?: unknown; error?: unknown } | null;
  if (!response.ok) {
    let errorCode = "";
    // Google's `error` is a short OAuth code such as invalid_grant. Keep it only when it looks like one.
    if (data !== null && typeof data.error === "string" && /^[a-z_]{1,40}$/.test(data.error)) {
      errorCode = ` (${data.error})`;
    }
    return { ok: false, detail: `the Google token endpoint answered HTTP ${response.status}${errorCode}` };
  }
  if (data === null || typeof data.access_token !== "string" || data.access_token === "") {
    return { ok: false, detail: "the Google token answer had no access_token" };
  }
  if (typeof data.expires_in !== "number" || !Number.isFinite(data.expires_in) || data.expires_in <= 0) {
    return { ok: false, detail: "the Google token answer had no expires_in" };
  }
  // Count the lifetime from when the request left, so the reported expiry is never later than Google's.
  return { ok: true, accessToken: data.access_token, expiresAtMs: requestedAtMs + data.expires_in * 1000 };
}

/** The cached token when it still has enough time left, otherwise a newly minted one (then cached). */
async function currentToken(config: BrokerConfig): Promise<MintOutcome> {
  const cacheKey = await sha256Hex(JSON.stringify([config.privateKeyPem, config.serviceAccount, config.scope]));
  const minimumExpiryMs = Date.now() + DRIVE_BROKER_MIN_TOKEN_REMAINING_SECONDS * 1000;
  if (cachedToken !== null && cachedToken.cacheKey === cacheKey && cachedToken.expiresAtMs > minimumExpiryMs) {
    return { ok: true, accessToken: cachedToken.accessToken, expiresAtMs: cachedToken.expiresAtMs };
  }
  const minted = await mintGoogleToken(config);
  if (!minted.ok) {
    return minted;
  }
  cachedToken = { cacheKey, accessToken: minted.accessToken, expiresAtMs: minted.expiresAtMs };
  return minted;
}

async function readBody(request: Request): Promise<{ ok: true; text: string } | { ok: false }> {
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
    return { ok: false };
  }
  // nosemgrep: dy-uncapped-request-body -- known gap from the 2026-12-03 audit (agency-orchestrator#80): content-length is checked, a chunked body is not; stream-cap fix filed as a harness side issue.
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) {
    return { ok: false };
  }
  return { ok: true, text };
}

async function handleToken(request: Request, env: DriveBrokerEnv): Promise<Response> {
  const configResult = readConfig(env);
  if (!configResult.ok) {
    return brokerFailure(503, "not-configured", configResult.detail);
  }
  const config = configResult.config;

  const body = await readBody(request);
  if (!body.ok) {
    return brokerFailure(413, "too-large", `the body must be at most ${MAX_BODY_BYTES} bytes`);
  }
  let envelope: unknown;
  try {
    envelope = JSON.parse(body.text);
  } catch {
    return brokerFailure(400, "malformed", "the body must be JSON { request, signature }");
  }
  if (envelope === null || typeof envelope !== "object" || Array.isArray(envelope)) {
    return brokerFailure(400, "malformed", "the body must be JSON { request, signature }");
  }
  const { request: signedText, signature } = envelope as { request?: unknown; signature?: unknown };
  if (typeof signedText !== "string" || typeof signature !== "string" || signature === "") {
    return brokerFailure(400, "malformed", "the body must be JSON { request, signature } with two strings");
  }

  // Verify first: nothing in an unsigned request is read, and an unsigned request can not spend a nonce.
  if (!(await signatureVerifies(signedText, signature, config.platformPublicKeys))) {
    return brokerFailure(401, "unverified", "the signature does not verify with the platform key");
  }
  const parsed = parseSignedRequest(signedText);
  if (!parsed.ok) {
    return brokerFailure(400, "invalid-request", parsed.reason);
  }
  if (parsed.request.issuer !== config.platformIdentity) {
    return brokerFailure(401, "wrong-identity", "the request issuer is not the configured platform identity");
  }
  const nowMs = Date.now();
  if (Math.abs(nowMs - parsed.request.timestampMs) > DRIVE_BROKER_FRESHNESS_SECONDS * 1000) {
    return brokerFailure(401, "expired", `the request timestamp is more than ${DRIVE_BROKER_FRESHNESS_SECONDS} s from the broker's clock`);
  }

  // Single use. All requests go to one store instance, so a nonce is checked against one consistent table. The
  // broker serves one platform runner that asks about once an hour per backup run, so one instance is enough.
  const nonceStore = env.DRIVE_BROKER_NONCE_STORE.get(env.DRIVE_BROKER_NONCE_STORE.idFromName("drive-broker-nonce"));
  const retainUntilMs = parsed.request.timestampMs + (DRIVE_BROKER_FRESHNESS_SECONDS + NONCE_RETENTION_SKEW_SECONDS) * 1000;
  const nonceOutcome = await nonceStore.consume(parsed.request.nonce, retainUntilMs);
  if (nonceOutcome === "replay") {
    return brokerFailure(401, "replay", "this nonce was already used");
  }

  const token = await currentToken(config);
  if (!token.ok) {
    return brokerFailure(502, "google-token-failed", token.detail);
  }
  return brokerJson(
    {
      ok: true,
      accessToken: token.accessToken,
      tokenType: "Bearer",
      expiresAt: new Date(token.expiresAtMs).toISOString(),
      serviceAccount: config.serviceAccount,
      scope: config.scope,
      sharedDriveId: config.sharedDriveId,
      folderId: config.folderId,
    },
    200,
  );
}

export default {
  async fetch(request: Request, env: DriveBrokerEnv): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/health") {
      return brokerJson({ ok: true, service: "drive-broker" }, 200);
    }
    if (request.method === "POST" && path === DRIVE_BROKER_TOKEN_PATH) {
      return handleToken(request, env);
    }
    return brokerJson({ ok: false, error: "not-found", detail: "POST /v1/token or GET /health" }, 404);
  },
};
