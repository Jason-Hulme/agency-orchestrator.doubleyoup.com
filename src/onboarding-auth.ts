// agency-orchestrator#79: inbound proof + rate limit for the onboarding routes POST /validate,
// GET /whoami and POST /complete.
//
// These routes run billed probes with the agency's own credentials (GCP, S3 write probe, Stripe, AI,
// Cloudflare) and their answers name the agency's project, zone, bucket and account. So a caller must
// prove itself BEFORE any outbound call. Two proofs are accepted:
//
//   1. The setup secret — `Authorization: Bearer <DY_SETUP_SECRET>`. The agency operator sets
//      DY_SETUP_SECRET as a Worker secret and types it on the setup page (GET /). It is compared in
//      constant time (over SHA-256 digests, so the length of the secret does not leak either). Unset
//      or shorter than SETUP_SECRET_MIN_LENGTH => this proof is refused for every caller.
//
//   2. A signed control-plane job — header `X-DY-Dispatch-Proof: base64(JSON {job, signature})`, the
//      same {job, signature} envelope POST /actuate takes. It is verified exactly like /actuate
//      (ed25519 with DY_SIGNING_PUBLIC_KEY, freshness window, allowlisted op) and its nonce is spent in
//      the same nonce store instance as /actuate (dispatchNonceInstanceName), so one signed job proves
//      ONE request and can never also actuate.
//      A header (not the body) so GET /whoami can carry it too.
//
// No Cloudflare Access dependency: both proofs are checked by this Worker alone.
//
// RATE LIMIT. Every proven request counts against ONE per-Worker fixed window
// (ONBOARDING_RATE_LIMIT_PER_MINUTE for the three routes together), in the existing NONCE_STORE
// Durable Object on its own instance, so no new binding or migration. A caller without proof is
// refused with 401 before it reaches the counter: it costs no Durable Object call, and it cannot
// exhaust the window to lock the operator out. Guessing the setup secret is not practical at
// SETUP_SECRET_MIN_LENGTH characters, and a signed job cannot be guessed.

import type { Env } from "./env.js";
import { signingPublicKey, verifyDispatch } from "./dispatch-verify.js";
import { dispatchNonceInstanceName, nonceExpiresAtMs } from "./nonce-store.js";

/** DY_SETUP_SECRET must be at least this long; a shorter one is treated as not configured. */
export const SETUP_SECRET_MIN_LENGTH = 32;

/** Proven requests to /validate, /whoami and /complete together, per Worker, per minute. */
export const ONBOARDING_RATE_LIMIT_PER_MINUTE = 30;
const ONBOARDING_RATE_WINDOW_MS = 60_000;

// The NONCE_STORE instance that holds the window. One per Worker (that is, per agency).
const ONBOARDING_RATE_INSTANCE = "onboarding-rate";
const ONBOARDING_RATE_KEY = "onboarding";

export const DISPATCH_PROOF_HEADER = "x-dy-dispatch-proof";
const BEARER_PREFIX = "Bearer ";

// A base64 {job, signature} envelope is a few KB at most; refuse anything far larger before decoding.
const DISPATCH_PROOF_MAX_LENGTH = 16_384;

export type OnboardingProofKind = "setup-secret" | "signed-job";

export type OnboardingGateOutcome =
  | { ok: true; proof: OnboardingProofKind }
  | { ok: false; response: Response };

function refusal(status: number, error: string, extraHeaders: Record<string, string> = {}): Response {
  // The body names no account, project, zone or bucket: only the reason the request was refused.
  return new Response(JSON.stringify({ ok: false, error }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

/** The configured DY_SETUP_SECRET, or null when it is missing or too short to trust. */
export function configuredSetupSecret(env: Env): string | null {
  const secret = env.DY_SETUP_SECRET;
  if (typeof secret !== "string" || secret.length < SETUP_SECRET_MIN_LENGTH) {
    return null;
  }
  return secret;
}

async function sha256(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return new Uint8Array(digest);
}

/**
 * Constant-time comparison of a presented secret with the configured one. Both are hashed first, so
 * the compared values always have the same length and the time does not depend on either input.
 */
export async function setupSecretMatches(presented: string, configured: string): Promise<boolean> {
  const presentedDigest = await sha256(presented);
  const configuredDigest = await sha256(configured);
  let difference = 0;
  for (let index = 0; index < configuredDigest.length; index++) {
    difference |= presentedDigest[index] ^ configuredDigest[index];
  }
  return difference === 0;
}

async function hasValidSetupSecret(request: Request, env: Env): Promise<boolean> {
  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith(BEARER_PREFIX)) {
    return false;
  }
  const configured = configuredSetupSecret(env);
  if (configured === null) {
    return false;
  }
  const presented = authorization.slice(BEARER_PREFIX.length).trim();
  if (presented.length === 0) {
    return false;
  }
  return setupSecretMatches(presented, configured);
}

function decodeDispatchProof(headerValue: string): { job: unknown; signature: unknown } | null {
  if (headerValue.length > DISPATCH_PROOF_MAX_LENGTH) {
    return null;
  }
  let decoded: string;
  try {
    const bytes = Uint8Array.from(atob(headerValue.trim()), (char) => char.charCodeAt(0));
    decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const envelope = parsed as { job?: unknown; signature?: unknown };
  return { job: envelope.job, signature: envelope.signature };
}

async function hasValidSignedJob(request: Request, env: Env): Promise<boolean> {
  const headerValue = request.headers.get(DISPATCH_PROOF_HEADER);
  if (headerValue === null) {
    return false;
  }
  const envelope = decodeDispatchProof(headerValue);
  if (envelope === null) {
    return false;
  }
  const verdict = await verifyDispatch({
    rawJob: envelope.job,
    signatureB64: envelope.signature,
    publicKeyPem: signingPublicKey(env),
  });
  if (!verdict.ok) {
    console.log(`[onboarding-auth] signed proof refused: ${verdict.reason}`);
    return false;
  }
  // Spend the nonce in the same store /actuate uses: the job proves this one request only, and a job
  // captured here can never be replayed at /validate or at /actuate.
  const nonceStore = env.NONCE_STORE.get(env.NONCE_STORE.idFromName(dispatchNonceInstanceName(verdict.job.op, verdict.job.nonce)));
  const expiresAtMs = nonceExpiresAtMs(Date.parse(verdict.job.timestamp));
  const nonceOutcome = await nonceStore.consume(verdict.job.nonce, expiresAtMs);
  if (nonceOutcome === "replay") {
    console.log("[onboarding-auth] signed proof refused: replay");
    return false;
  }
  return true;
}

/**
 * Check the caller's proof, then the per-Worker rate limit. Runs before any handler of the three
 * routes does an outbound call. `{ ok: false }` carries the 401 or 429 answer to return as is.
 */
export async function gateOnboardingRequest(request: Request, env: Env): Promise<OnboardingGateOutcome> {
  let proof: OnboardingProofKind | null = null;
  if (await hasValidSetupSecret(request, env)) {
    proof = "setup-secret";
  } else if (await hasValidSignedJob(request, env)) {
    proof = "signed-job";
  }
  if (proof === null) {
    return {
      ok: false,
      response: refusal(
        401,
        "proof required: send Authorization: Bearer <DY_SETUP_SECRET> or a signed control-plane job",
        { "www-authenticate": "Bearer" },
      ),
    };
  }

  const rateStore = env.NONCE_STORE.get(env.NONCE_STORE.idFromName(ONBOARDING_RATE_INSTANCE));
  const rate = await rateStore.countRequest(ONBOARDING_RATE_KEY, ONBOARDING_RATE_WINDOW_MS, ONBOARDING_RATE_LIMIT_PER_MINUTE);
  if (!rate.allowed) {
    const retryAfterSeconds = Math.max(1, Math.ceil(rate.retryAfterMs / 1000));
    return {
      ok: false,
      response: refusal(429, `more than ${ONBOARDING_RATE_LIMIT_PER_MINUTE} onboarding checks a minute on this Worker`, {
        "retry-after": String(retryAfterSeconds),
      }),
    };
  }
  return { ok: true, proof };
}
