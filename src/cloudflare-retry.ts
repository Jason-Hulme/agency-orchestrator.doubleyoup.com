// hub#686 part 2 — a bounded retry of ONE Cloudflare API call.
//
// WHY: a session open (edge-gate-deploy, workers-route-upsert, dns-record-upsert, the host-session ops) is sent
// to this Worker once by the orchestrator, and the nonce of a signed job is burned, so one transient Cloudflare
// 5xx used to fail the whole Terminal open. This helper retries the single call that failed.
//
// RETRIES: a network error (fetch rejected), HTTP 5xx and HTTP 429. NEVER 401, 403, 404 or any other 4xx: those
// are answers, not transient faults, and the callers turn them into their own refusals.
//
// BOUNDS: at most CLOUDFLARE_MAX_ATTEMPTS calls in all. The wait before the 2nd call is 0.5 s, before the 3rd 1.5 s.
// A `Retry-After` of a 429 or 503 is honoured when it is longer, up to CLOUDFLARE_RETRY_AFTER_CAP_MS. So one call
// waits at most 2 x 2 s = 4 s in total, and a gate deploy (about 6 calls) adds at most about 24 s of waiting to
// the 90 s dispatch timeout of the orchestrator.
//
// ONLY FOR IDEMPOTENT CALLS. A caller must use this only for a call whose repeat leaves the same state: a read,
// a full-script PUT, a DNS PUT, or a create that Cloudflare refuses as a duplicate when it was applied already.
//
// A CALL WITH AN ABORT SIGNAL IS SENT ONCE (see fetchCloudflareWithRetry).
//
// NO SECRETS: this module reads and logs nothing from a request. Callers keep passing their failure details
// through withoutSecrets where they did before.

export const CLOUDFLARE_MAX_ATTEMPTS = 3;
/** The wait before attempt 2 and before attempt 3. */
export const CLOUDFLARE_RETRY_BACKOFF_MS = [500, 1500] as const;
/** The longest wait that a `Retry-After` header can ask for. A longer value is cut to this. */
export const CLOUDFLARE_RETRY_AFTER_CAP_MS = 2000;

export type CloudflareFetchOutcome =
  | { kind: "response"; response: Response; attempts: number; exhausted: boolean }
  | { kind: "network-error"; error: unknown; attempts: number; exhausted: boolean };

export interface CloudflareFetchOptions {
  /** Defaults to CLOUDFLARE_MAX_ATTEMPTS. A caller that must not retry passes 1. */
  maxAttempts?: number;
}

/** True for the statuses that are worth another try. */
export function isRetryableCloudflareStatus(status: number): boolean {
  if (status === 429) {
    return true;
  }
  return status >= 500 && status <= 599;
}

/** The `Retry-After` header in whole seconds as milliseconds, or null when it is absent or not a number of seconds. */
function retryAfterMilliseconds(response: Response): number | null {
  const headerValue = response.headers.get("retry-after");
  if (headerValue === null) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (!/^[0-9]{1,6}$/.test(trimmed)) {
    // An HTTP-date, or garbage: use the normal backoff.
    return null;
  }
  return Number(trimmed) * 1000;
}

/** How long to wait before attempt number `nextAttempt` (2 or 3). */
function waitBeforeAttempt(nextAttempt: number, previousResponse: Response | null): number {
  const backoffIndex = Math.min(nextAttempt - 2, CLOUDFLARE_RETRY_BACKOFF_MS.length - 1);
  const backoff = CLOUDFLARE_RETRY_BACKOFF_MS[backoffIndex] as number;
  if (previousResponse === null) {
    return backoff;
  }
  const retryAfter = retryAfterMilliseconds(previousResponse);
  if (retryAfter === null) {
    return backoff;
  }
  const cappedRetryAfter = Math.min(retryAfter, CLOUDFLARE_RETRY_AFTER_CAP_MS);
  return Math.max(backoff, cappedRetryAfter);
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

/**
 * fetch() with the bounded retry above. Never throws: a network error that survives every attempt is returned as
 * `network-error`, and the last answer is returned as `response` (whatever its status), so the caller keeps its
 * own status handling. `exhausted` is true only when the LAST attempt was still a retryable failure and no
 * attempt was left; the caller adds `attemptsNote` to its failure detail then.
 */
export async function fetchCloudflareWithRetry(url: string, init: RequestInit, options: CloudflareFetchOptions = {}): Promise<CloudflareFetchOutcome> {
  let maxAttempts = options.maxAttempts ?? CLOUDFLARE_MAX_ATTEMPTS;
  if (init.signal !== undefined && init.signal !== null) {
    // A caller that passes a timeout signal (waf-edge-sync, a guarded dns-record-upsert) works inside a run limit or
    // a lease that was sized for ONE call per step, and the signal stays aborted after it fires. Such a call is
    // sent once, exactly as before.
    maxAttempts = 1;
  }
  let attempt = 1;
  for (;;) {
    let response: Response | null = null;
    let networkError: unknown = null;
    try {
      response = await fetch(url, init);
    } catch (err) {
      networkError = err;
    }

    const lastAttempt = attempt >= maxAttempts;
    if (response !== null) {
      if (!isRetryableCloudflareStatus(response.status)) {
        return { kind: "response", response, attempts: attempt, exhausted: false };
      }
      if (lastAttempt) {
        return { kind: "response", response, attempts: attempt, exhausted: attempt > 1 };
      }
    } else if (lastAttempt) {
      return { kind: "network-error", error: networkError, attempts: attempt, exhausted: attempt > 1 };
    }

    const delayMilliseconds = waitBeforeAttempt(attempt + 1, response);
    if (response !== null) {
      // Free the connection of the answer that is dropped.
      await response.body?.cancel().catch(() => undefined);
    }
    await sleep(delayMilliseconds);
    attempt += 1;
  }
}

/** A suffix for a failure detail that says how many attempts ran (", after 3 attempts"), or "" when the retries did not run out. */
export function attemptsNote(outcome: CloudflareFetchOutcome): string {
  if (!outcome.exhausted) {
    return "";
  }
  return `, after ${outcome.attempts} attempts`;
}
