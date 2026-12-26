// agency-orchestrator — the agency-side glue Worker for the doubleyoup
// agency-cloud pivot. It runs onboarding, credential self-validation and the
// signed /actuate jobs that provision and tear down the agency's infrastructure
// (see doubleyoup-agency-cloud-pivot-answers.md Q4 and the repo README).
//
// This Worker is thin, always-on glue (answers Q1): it validates the agency's
// own service credentials (which live as Cloudflare secrets in the agency's
// account) and talks back to our control-plane app over Direction-A OAuth2.
//
// Routes:
//   GET  /health    — liveness.
//   POST /validate  — run every credential validator; the agency iterates until green.
//   GET  /whoami     — exercise the Direction-A round-trip against our app.
//   POST /complete  — if all green, tell our app onboarding is complete.
//   POST /actuate   — Direction-B: run a SIGNED job (ed25519) the platform dispatched
//                     through us, using the AGENCY's own credentials. Ops live in the
//                     registry (src/ops.ts): provision-r2 (create an R2 bucket),
//                     dns-record-upsert (upsert a record in an agency zone),
//                     cache-purge (purge an agency zone's cache), cache-rule-upsert
//                     (the one "edge page cache" Cache Rule in an agency zone),
//                     waf-rule-upsert (the edge-defense baseline in an agency zone: five
//                     WAF custom rules — country block, WP admin/login geo-lockdown, login
//                     managed-challenge, front-end geo challenge, the cell-agent host skip —
//                     plus, opt-in, the Cloudflare Managed Ruleset), wp-cli (run a
//                     wp-cli command on the agency's cell via its on-VM cell-agent),
//                     db-export (the cell exports its WP DB and uploads it to the
//                     agency's object store via a presigned URL), db-import (the cell
//                     downloads a dump from that store via a presigned URL and loads it
//                     with wp db import), and the gcp-* ops — gcp-instance-create (one
//                     Compute Engine VM), gcp-network-create (a VPC + subnet),
//                     gcp-firewall-create (one ingress rule), gcp-address-create (a
//                     static external IP), gcp-router-nat-create (a Cloud Router + NAT
//                     for private-VM egress) — each in the agency's own GCP project
//                     with its own service-account key. Verified before any side effect.
//   POST /media/sign-put, /media/replace, /media/delete, /media/rename, /media/list
//                   — hub#222: the SITE-FACING media API (src/media-site-api.ts). The site's
//                     mu-plugin calls it with its per-site credential (HMAC of MEDIA_SITE_SECRET
//                     and its bucket), not with a Direction-B signature. Delete, rename and
//                     overwrite move the old object to trash/ first; new objects are created
//                     once through a presigned PUT. /media/list (hub#588) only reads one page of
//                     the site's own live keys, never trash/. agency-orchestrator#242: a restore token
//                     (media-restore-write-credential) opens /media/sign-put, and /media/replace in
//                     replace mode, of its own bucket only, with its own rate counter.
//   POST /media/backup-actuate
//                   — agency-orchestrator#122: the cell backup runner redeems the app's signed
//                     media-backup-read-credential, media-backup-drive-token,
//                     media-backup-full-archive-read and media-restore-write-credential jobs. Same ed25519
//                     check and single-use nonce as /actuate; every other op is refused (403). It is
//                     under /media/ so the cell's own egress IPs reach it; /actuate stays platform-only.
//   GET  /enroll-host — hub#476: the manual enrol command for a self-hosted server Cloudflare cannot
//                     reach over SSH, rendered only from this Worker's own installer pin.
//   POST /enroll-host — hub#476: the installer trades the agency's one-time HOST_ENROLL_CODE and the
//                     cell's enrol facts for the bootstrap material (src/enroll-host.ts).
//
// Cron (agency-orchestrator#255, doubleyoup#22): every 5 minutes `scheduled` ticks the uptime discovery object
// (src/uptime-discovery.ts), which starts one uptime Durable Object per cell of this agency (src/uptime-cell.ts).
// Each cell probes its sites on its own alarm. The history is read only through the signed op uptime-history-get;
// there is no uptime HTTP route.
//
// NOTE on inbound auth: /validate, /whoami and /complete are not open (agency-orchestrator#79).
// Each request must carry the agency's setup secret (DY_SETUP_SECRET, typed on the setup page)
// or a signed control-plane job, and all three share one per-Worker rate limit — see
// src/onboarding-auth.ts. A caller without proof gets 401 before any outbound call (no probe, no
// S3 write, no identifier in the answer). /actuate is the Direction-B
// (platform → Worker) surface: it is NOT open — every request must carry a valid
// ed25519 signature over the canonical job, verified with the agency's own public key
// (DY_SIGNING_PUBLIC_KEY). An unverified request actuates NOTHING. /media/* is not open
// either: each request carries the site's own credential or a restore token, which opens that site's bucket only.

import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./env.js";
import { callApp } from "./app-client.js";
import { AGENT_CLI_ROUTE_PREFIX, handleAgentCliEvent, isAgentCliAction } from "./agent-cli-events.js";
import { validateAll, type AllValidations, type ValidationResult } from "./validators.js";
import { renderSetupPage } from "./setup-page.js";
import { errorMessage } from "./util.js";
import { verifyDispatch, signingPublicKey, type DispatchOp } from "./dispatch-verify.js";
import { DISPATCH_OP_REGISTRY, parseDispatchParams } from "./ops.js";
import { readBodyCapped } from "./actuate.js";
import { nonceExpiresAtMs } from "./nonce-store.js";
import { handleMediaSiteRequest, isMediaSiteAction } from "./media-site-api.js";
import { mintSessionGateIdToken, type SessionGateMintResult } from "./session-gate/minter.js";
import { ENROLL_HOST_PATH, handleEnrollHostPage, handleEnrollHostPost } from "./enroll-host.js";
import { gateOnboardingRequest } from "./onboarding-auth.js";
import {
  adminIpList,
  checkIpLock,
  ipLockMode,
  MEDIA_ROUTE_PREFIX,
  platformIpList,
  readCellIpRecord,
} from "./ip-lock.js";
import { handleSessionMcpRelay, SESSION_MCP_PATH } from "./session-mcp-relay.js";
import { checkCallerRateLimit } from "./caller-rate-limit.js";
import { WAF_EDGE_SYNC_BASELINE_KEYS, WAF_EDGE_SYNC_BLOCK_ENTRY_KEYS } from "./dispatch-params.js";
import { UPTIME_DISCOVERY_OBJECT_NAME } from "./uptime-protocol.js";

/**
 * What this Worker build accepts (hub planning/57 §9.2, §11.2). The Worker refuses an unknown key, so the
 * app reads `baselineKeys` and `blockEntryKeys` before it signs a new key: a fork that has not taken the
 * change lacks the key here, and the app does not send it. The lists are the validator's own constants,
 * so they cannot drift from what the Worker accepts.
 */
function healthCapabilities(): { baselineKeys: string[]; blockEntryKeys: string[] } {
  return {
    baselineKeys: [...WAF_EDGE_SYNC_BASELINE_KEYS],
    blockEntryKeys: [...WAF_EDGE_SYNC_BLOCK_ENTRY_KEYS],
  };
}

// Re-exported so wrangler can bind the Durable Object class declared in wrangler.toml. The
// DO must be an export of the configured `main` worker script.
export { NonceStore } from "./nonce-store.js";
// agency-orchestrator#255 (doubleyoup#22): the uptime Durable Objects (wrangler.toml UPTIME_CELL, UPTIME_DISCOVERY).
export { UptimeCell } from "./uptime-cell.js";
export { UptimeDiscovery } from "./uptime-discovery.js";

/**
 * planning/49 Phase 3 (I4), decision A: the session edge gate's ID-token minter. A NAMED entrypoint, so it
 * is reachable ONLY through a Workers service binding (the gate's DY_MINTER, which edge-gate-deploy points
 * at DY_WORKER_NAME + this class), never over HTTP. It needs no wrangler.toml entry: a named entrypoint is
 * just an export of the main module, so a fork that syncs gets it with no config change.
 *
 * One RPC method. It mints from the agency's own key ONLY for this project's session service URLs and
 * returns the token and its exp, or a reason code with no token (src/session-gate/minter.ts). It never logs.
 *
 * planning/49 Phase 4 (I3): a binding carries no caller identity, so the caller proves itself. `request` is
 * a v2 gate's `{ audience, ts, mac }` (a caller proof, src/session-gate/caller-key.ts), checked for every
 * audience. A v1 gate's bare audience string carries no proof and is served for term- and sterm- only.
 */
export class SessionGateMinter extends WorkerEntrypoint<Env> {
  async mintIdToken(request: unknown): Promise<SessionGateMintResult> {
    return mintSessionGateIdToken(this.env, request);
  }
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

// GET / — the guided, browser-only setup page. Instructs a non-terminal agency
// owner how to generate each credential and add it as a Cloudflare secret via
// the dashboard, and lets them validate live (the page's button calls /validate).
function handleSetupPage(request: Request, env: Env): Response {
  const visitorIp = request.headers.get("CF-Connecting-IP");
  return new Response(renderSetupPage(env, visitorIp), {
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function allGreen(results: AllValidations): boolean {
  return (
    results.gcp.ok &&
    results.s3.ok &&
    results.stripe.ok &&
    results.ai.ok &&
    results.r2Provision.ok &&
    results.cfDns.ok
  );
}

// hub#837: setup is complete only with an admin IP allow list. Without it the setup page would stay
// open to everyone, so /validate reports this row red and /complete refuses.
const ADMIN_IPS_MISSING_DETAIL =
  "ALLOWED_ADMIN_IPS is not set. Set it to your office IP (the setup page shows the command), then check again.";

function adminIpsResult(env: Env): ValidationResult {
  const adminList = adminIpList(env);
  if (adminList.length === 0) {
    return { ok: false, detail: ADMIN_IPS_MISSING_DETAIL };
  }
  return { ok: true, detail: `Admin IP allow list set (${adminList.length} valid entries).` };
}

// hub#840: the state of the caller guard (the IP lock). It is informational. In `log` mode it is never red:
// the lock refuses nothing then. In `enforce` mode an empty platform list is red, because /actuate and
// /health accept only the platform list, so that state refuses every /actuate call. The row holds counts,
// the mode and the cell list version only, never an IP.
async function callerGuardResult(env: Env): Promise<Record<string, unknown> & { ok: boolean }> {
  const mode = ipLockMode(env);
  const platformIpCount = platformIpList(env).length;

  let cellList: { synced: boolean; entryCount: number | null; version: number | null; detail?: string };
  try {
    const record = await readCellIpRecord(env);
    if (record === null) {
      cellList = { synced: false, entryCount: null, version: null };
    } else {
      cellList = { synced: true, entryCount: record.ips.length, version: record.version };
    }
  } catch (error) {
    console.warn(`validate: could not read the cell list from KV: ${errorMessage(error)}`);
    cellList = { synced: false, entryCount: null, version: null, detail: "the cell list could not be read" };
  }

  let cellListText = "cell list never synced";
  if (cellList.detail !== undefined) {
    cellListText = cellList.detail;
  } else if (cellList.synced) {
    cellListText = `cell list ${cellList.entryCount} entries, version ${cellList.version}`;
  }

  const platformListEmptyInEnforce = mode === "enforce" && platformIpCount === 0;
  let detail = `mode ${mode}, ${platformIpCount} valid platform entries, ${cellListText}.`;
  if (platformListEmptyInEnforce) {
    detail = `PLATFORM_IPS has no valid entry in enforce mode, so /actuate is refused. ${detail}`;
  }
  return {
    ok: !platformListEmptyInEnforce,
    detail,
    mode,
    platformIpCount,
    cellList,
  };
}

// POST /validate — run all validators and return each {ok, detail} plus an
// aggregate. This is the endpoint the agency polls while fixing red items.
async function handleValidate(env: Env): Promise<Response> {
  const results = await validateAll(env);
  const adminIps = adminIpsResult(env);
  const callerGuard = await callerGuardResult(env);
  return json({ ok: allGreen(results) && adminIps.ok && callerGuard.ok, ...results, adminIps, callerGuard });
}

// GET /whoami — proves the Direction-A token exchange end-to-end by calling our
// app's /api/agency/me with the bearer token and returning the resolved account.
async function handleWhoami(env: Env): Promise<Response> {
  try {
    const response = await callApp(env, "/api/agency/me", { method: "GET" });
    if (!response.ok) {
      const body = (await response.text()).slice(0, 300);
      return json(
        { ok: false, detail: `app /api/agency/me returned HTTP ${response.status}`, body },
        502,
      );
    }
    const data = (await response.json()) as { accountId?: string; account_id?: string };
    return json({ ok: true, accountId: data.accountId ?? data.account_id ?? null });
  } catch (err) {
    return json(
      { ok: false, detail: `Direction-A token exchange or app call failed: ${errorMessage(err)}` },
      502,
    );
  }
}

// POST /complete — re-validate; only if ALL green, call our app's
// onboarding-complete route (Slice E). That route may not exist yet, so a
// 404/non-200 is handled gracefully and reported — this Worker is
// forward-compatible: the callback simply flips to ok once the app route ships.
async function handleComplete(env: Env): Promise<Response> {
  const adminIps = adminIpsResult(env);
  if (!adminIps.ok) {
    return json({ ok: false, validation: null, callback: null, detail: ADMIN_IPS_MISSING_DETAIL }, 409);
  }
  const results = await validateAll(env);
  if (!allGreen(results)) {
    return json(
      {
        ok: false,
        validation: results,
        callback: null,
        detail: "Not all credentials validated — fix the red items and retry.",
      },
      409,
    );
  }

  try {
    const response = await callApp(env, "/api/agency/onboarding-complete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ validated: true }),
    });

    if (response.ok) {
      const data = await response.json().catch(() => ({}));
      return json({
        ok: true,
        validation: results,
        callback: { ok: true, status: response.status, response: data },
      });
    }

    if (response.status === 404) {
      // Slice E hasn't shipped the app route yet. Credentials are all green;
      // report clearly so the wizard can retry once the callback exists.
      return json({
        ok: true,
        validation: results,
        callback: {
          ok: false,
          status: 404,
          detail:
            "app onboarding-complete callback not yet available (Slice E) — credentials are all green; retry once the app route ships.",
        },
      });
    }

    const body = (await response.text()).slice(0, 300);
    return json({
      ok: true,
      validation: results,
      callback: {
        ok: false,
        status: response.status,
        detail: `app onboarding-complete callback returned HTTP ${response.status}: ${body}`,
      },
    });
  } catch (err) {
    return json({
      ok: true,
      validation: results,
      callback: { ok: false, detail: `app onboarding-complete callback failed: ${errorMessage(err)}` },
    });
  }
}

// The largest /actuate body. The biggest signed job carries up to two boot scripts of 256 KiB
// (HOST_SCRIPT_MAX_BYTES), which are JSON-escaped twice (inside `params`, then inside the body).
const ACTUATE_BODY_MAX_BYTES = 4 * 1024 * 1024;

// agency-orchestrator#122: the backup runner's route, POST /media/backup-actuate. The runner runs on the
// cell's own backup VM, so it calls from the cell's egress IP, not a platform IP. /actuate stays on the
// platform list only: it runs every op, including the ones that create VMs, write DNS and change the IP
// lock itself, so a cell IP must never reach it. This route is under /media/, which the IP lock opens to
// the cell list (the `IP_LOCK` KV value the platform writes with ip-lock-cell-ips-set) and the platform
// list. It runs only the ops the runner needs, each one signed by the app exactly like an /actuate
// job (the runner only forwards the app's envelope; it holds no signing key).
const MEDIA_BACKUP_ACTUATE_ACTION = "backup-actuate";
const MEDIA_BACKUP_ACTUATE_OPS: readonly DispatchOp[] = [
  "media-backup-read-credential",
  "media-backup-drive-token",
  // agency-orchestrator#133 (hub#892): the newest Tier-2 full archive of one site, copied next to its media.
  "media-backup-full-archive-read",
  // agency-orchestrator#242 (hub#896): the restore token for the runner's media restore into one site bucket.
  "media-restore-write-credential",
];
// Every job carries small params (a bucket and two prefixes, a slug and a TTL, or nothing), so the body cap is small too.
const MEDIA_BACKUP_ACTUATE_BODY_MAX_BYTES = 16 * 1024;

// POST /actuate — Direction-B signed dispatch. Body: { job, signature }. Every allowlisted op.
async function handleActuate(request: Request, env: Env): Promise<Response> {
  return runSignedDispatch(request, env, { routeLabel: "actuate", maxBodyBytes: ACTUATE_BODY_MAX_BYTES, allowedOps: null });
}

// POST /media/backup-actuate — the same signed dispatch, for the media backup ops only.
async function handleMediaBackupActuate(request: Request, env: Env): Promise<Response> {
  return runSignedDispatch(request, env, {
    routeLabel: "media backup-actuate",
    maxBodyBytes: MEDIA_BACKUP_ACTUATE_BODY_MAX_BYTES,
    allowedOps: MEDIA_BACKUP_ACTUATE_OPS,
  });
}

// One signed Direction-B job. Body: { job, signature }. The job is verified (ed25519 over the
// canonical bytes with the agency's own public key, a fresh timestamp, an allowlisted op) BEFORE
// anything happens; a failed verification returns 401 and does NOTHING. A route with its own op list
// (`allowedOps`) then refuses any other op with 403, before the nonce is spent. Then, in this fixed
// order: the nonce is consumed (single-use), the op is looked up in DISPATCH_OP_REGISTRY, the signed
// `params` string is parsed and validated for that op, and only then does the op's actuator run —
// with the agency's OWN credentials, never a platform credential (there is none here).
async function runSignedDispatch(
  request: Request,
  env: Env,
  options: { routeLabel: string; maxBodyBytes: number; allowedOps: readonly DispatchOp[] | null },
): Promise<Response> {
  const { routeLabel, maxBodyBytes, allowedOps } = options;
  // The route is public and the body is read BEFORE the signature is checked, so the caller picks the
  // size. Stream it with a cap: a huge body is cut off and never buffered whole.
  const read = await readBodyCapped(new Response(request.body), maxBodyBytes);
  if (!read.ok) {
    console.warn(`${routeLabel}: refused a body that is missing, unreadable or over the size cap`);
    return json({ ok: false, error: `body must be JSON of at most ${maxBodyBytes} bytes` }, 400);
  }
  let payload: unknown;
  try {
    payload = JSON.parse(read.text);
  } catch {
    return json({ ok: false, error: "body must be JSON" }, 400);
  }
  if (!payload || typeof payload !== "object") {
    return json({ ok: false, error: "body must be a JSON object { job, signature }" }, 400);
  }
  const { job, signature } = payload as { job?: unknown; signature?: unknown };

  const verdict = await verifyDispatch({
    rawJob: job,
    signatureB64: signature,
    publicKeyPem: signingPublicKey(env),
  });
  if (!verdict.ok) {
    // Fail closed: nothing is actuated. 401 for any verification failure (bad signature,
    // stale timestamp, disallowed op, missing key) — the reason is a non-secret code.
    return json({ ok: false, error: "unverified dispatch", reason: verdict.reason }, 401);
  }

  // A narrow route refuses every op outside its own list. This runs before the nonce is spent, so the
  // platform can still send the same signed job to /actuate.
  if (allowedOps !== null && !allowedOps.includes(verdict.job.op)) {
    console.warn(`${routeLabel}: refused op "${verdict.job.op}" (not allowed on this route)`);
    return json({ ok: false, error: `op "${verdict.job.op}" is not allowed on this route` }, 403);
  }

  // Verified: authentic + fresh + allowlisted op. Now enforce SINGLE-USE via the nonce DO,
  // BEFORE any side effect — the freshness window alone admits replay, so a captured signed
  // job must actuate at most once. Consuming happens only AFTER verification, so an unsigned
  // or invalid request can never spend a nonce or flood the store. Every actuation routes to
  // one singleton instance so nonces are checked against a single, strongly-consistent store
  // (see nonce-store.ts). The freshness-window check above stays in place as defense in depth.
  // Both routes share this store, so a job redeemed on one route is a replay on the other.
  const nonceStore = env.NONCE_STORE.get(env.NONCE_STORE.idFromName("dirb-nonce"));
  const expiresAtMs = nonceExpiresAtMs(Date.parse(verdict.job.timestamp));
  const nonceOutcome = await nonceStore.consume(verdict.job.nonce, expiresAtMs);
  if (nonceOutcome === "replay") {
    // A replayed job actuates NOTHING. Same fail-closed shape as a verification failure.
    return json({ ok: false, error: "unverified dispatch", reason: "replay" }, 401);
  }

  // Verified and single-use confirmed. Look the (already allowlisted) op up in the registry.
  // The registry is keyed on the same DISPATCH_OPS tuple verifyDispatch enforces, so a miss
  // here is unreachable in practice — belt-and-braces, fail closed.
  const registeredOp = Object.prototype.hasOwnProperty.call(DISPATCH_OP_REGISTRY, verdict.job.op)
    ? DISPATCH_OP_REGISTRY[verdict.job.op]
    : undefined;
  if (!registeredOp) {
    return json({ ok: false, error: `unsupported op "${verdict.job.op}"` }, 400);
  }

  // Only NOW parse the signed `params` string — its exact bytes were covered by the
  // signature that just verified — then validate the parsed object for this op. Either
  // failure is a 400 with nothing actuated. (The nonce is already spent: an authentic job
  // with unusable params needs a fresh signature anyway, and burning it keeps "consume
  // immediately after verify" the one invariant.)
  const parsedParams = parseDispatchParams(verdict.job.params);
  if (!parsedParams.ok) {
    return json({ ok: false, error: "invalid params", reason: parsedParams.reason }, 400);
  }
  const validatedParams = registeredOp.validateParams(parsedParams.params);
  if (!validatedParams.ok) {
    return json({ ok: false, error: "invalid params", reason: validatedParams.reason }, 400);
  }

  // agency-orchestrator#129: agent-cli-event-key-install tells the gateway where to send events — this origin.
  const actuateContext = { workerOrigin: new URL(request.url).origin };
  const result = await registeredOp.actuate(validatedParams.params, env, actuateContext);
  // Always 200 with a structured result: a CF failure is reported in ok:false + detail,
  // not as a transport error, so the orchestrator classifies it (not the HTTP layer).
  return json(result, 200);
}

// The onboarding routes that need a proof (src/onboarding-auth.ts).
function isOnboardingRoute(method: string, path: string): boolean {
  // nosemgrep: dy-public-route-allowlist -- agency-orchestrator#79: gateOnboardingRequest (proof + rate limit) runs before the handler.
  if (method === "POST" && path === "/validate") {
    return true;
  }
  // nosemgrep: dy-public-route-allowlist -- agency-orchestrator#79: gateOnboardingRequest (proof + rate limit) runs before the handler.
  if (method === "GET" && path === "/whoami") {
    return true;
  }
  // nosemgrep: dy-public-route-allowlist -- agency-orchestrator#79: gateOnboardingRequest (proof + rate limit) runs before the handler.
  if (method === "POST" && path === "/complete") {
    return true;
  }
  return false;
}

/**
 * agency-orchestrator#255: the cron entry (wrangler.toml [triggers], every 5 minutes). It only ticks the discovery
 * object, which keeps one uptime object per cell running; the probes run on each cell's own alarm. A Worker without
 * the uptime bindings or the Direction-A client credentials (not onboarded yet) does nothing.
 */
export async function runUptimeCron(env: Env): Promise<void> {
  const namespace = env.UPTIME_DISCOVERY;
  if (namespace === undefined) {
    console.warn("uptime: the UPTIME_DISCOVERY binding is missing; uptime monitoring is off in this Worker build");
    return;
  }
  if (!env.DY_CLIENT_ID || !env.DY_CLIENT_SECRET) {
    console.warn("uptime: DY_CLIENT_ID or DY_CLIENT_SECRET is not set; uptime discovery waits for onboarding");
    return;
  }
  await namespace.get(namespace.idFromName(UPTIME_DISCOVERY_OBJECT_NAME)).tick();
}

export default {
  async scheduled(_controller: ScheduledController, env: Env, context: ExecutionContext): Promise<void> {
    context.waitUntil(
      runUptimeCron(env).catch((error: unknown) => {
        console.error(`uptime: the discovery tick failed: ${errorMessage(error)}`);
      }),
    );
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    // Normalize a trailing slash so "/validate/" matches "/validate"; keep "/".
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method;

    // hub#837: the IP lock runs before any route. In `log` mode it only logs a miss; in `enforce`
    // mode a miss gets a bare 404 here.
    const ipLockRefusal = await checkIpLock(request, env, path);
    if (ipLockRefusal !== null) {
      return ipLockRefusal;
    }

    // hub#840: the per-IP rate limit runs after the lock and before any handler, so an over-limit
    // request never reads a body, verifies a signature, calls the nonce store or goes outbound.
    const rateLimitRefusal = await checkCallerRateLimit(request, env, path);
    if (rateLimitRefusal !== null) {
      return rateLimitRefusal;
    }

    if (method === "GET" && path === "/") {
      return handleSetupPage(request, env);
    }
    if (method === "GET" && path === "/health") {
      return json({ ok: true, service: "agency-orchestrator", ...healthCapabilities() });
    }
    if (isOnboardingRoute(method, path)) {
      // agency-orchestrator#79: proof and rate limit BEFORE the handler makes any outbound call.
      const gate = await gateOnboardingRequest(request, env);
      if (!gate.ok) {
        return gate.response;
      }
      // nosemgrep: dy-public-route-allowlist -- inside the isOnboardingRoute branch, after the agency-orchestrator#79 gate.
      if (path === "/validate") {
        return handleValidate(env);
      }
      // nosemgrep: dy-public-route-allowlist -- inside the isOnboardingRoute branch, after the agency-orchestrator#79 gate.
      if (path === "/whoami") {
        return handleWhoami(env);
      }
      return handleComplete(env);
    }
    if (method === "POST" && path === "/actuate") {
      return handleActuate(request, env);
    }
    if (method === "GET" && path === ENROLL_HOST_PATH) {
      return handleEnrollHostPage(request, env);
    }
    if (method === "POST" && path === ENROLL_HOST_PATH) {
      return handleEnrollHostPost(request, env);
    }
    if (method === "POST" && path.startsWith(MEDIA_ROUTE_PREFIX)) {
      const action = path.slice(MEDIA_ROUTE_PREFIX.length);
      // agency-orchestrator#122: the backup runner's signed route (see MEDIA_BACKUP_ACTUATE_OPS).
      if (action === MEDIA_BACKUP_ACTUATE_ACTION) {
        return handleMediaBackupActuate(request, env);
      }
      if (isMediaSiteAction(action)) {
        return handleMediaSiteRequest(request, env, action);
      }
    }

    // agency-orchestrator#129: the gateway watcher's signed events. handleAgentCliEvent verifies the per-cell event key MAC, the time window and the per-cell nonce before any app call.
    if (method === "POST" && path.startsWith(AGENT_CLI_ROUTE_PREFIX)) {
      const action = path.slice(AGENT_CLI_ROUTE_PREFIX.length);
      if (isAgentCliAction(action)) {
        return handleAgentCliEvent(request, env, action);
      }
    }

    // agency-orchestrator#203: the session MCP relay. The caller IP is not locked (terminal egress is shared); the session token is the proof and app checks it, and the per-IP and token rate limit above runs first.
    // nosemgrep: dy-public-route-allowlist -- the relay refuses a request without a well-formed session token and forwards the rest to app, which validates the token; checkCallerRateLimit (class sessionMcp) runs before it.
    if (method === "POST" && path === SESSION_MCP_PATH) {
      return handleSessionMcpRelay(request, env);
    }

    return json({ ok: false, error: "not found" }, 404);
  },
};
