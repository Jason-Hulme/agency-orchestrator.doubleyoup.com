// hub#622 / planning/62 §9 — the six self-hosted session ops (agency Worker side). Params in
// dispatch-params-host-session.ts.
//
// HOST-AGENT OPS (host-container-upsert, host-container-get, host-container-delete). The Worker sends each one to
// POST <hostAgentUrl>/v1/<op>, sealed with the cell's host-agent token exactly as the planning/58 §5.2 ops are
// (actuate-host.ts callHostAgent: AES-256-GCM, the time window and the nonce; the token is never sent). The body is
// the op's params without hostAgentUrl. `sessionHostKey` (a live key) travels only inside that sealed body: no log
// line names it, and no result or detail carries it.
//
// CLOUDFLARE OPS (host-session-gate-deploy, host-session-route-upsert, host-session-route-delete). The Worker runs
// them with its own CF_DNS_API_TOKEN (Workers Scripts: Edit, Workers Routes: Edit), as edge-gate-deploy and
// workers-route-* do. Both derive the script name `dy-gate-h-<cellId>` from the job's cellId, so a signed job can
// never point a route at another script or write another script.
//   - The gate deploy uploads THIS Worker's embedded gate (v4, src/session-gate/gate.js) in host mode, with the
//     bindings of planning/62 §10.2. It never takes over a script whose source does not start with the gate's
//     marker ("// dy-session-gate v"), and never puts an older gate over a newer one (the edge-gate-deploy rules).
//   - The route ops never take over, and never delete, a route with the same pattern that points at another
//     script (`foreign: true`). An absent route on delete is "already-absent".
//
// IDEMPOTENT: all six converge on a re-run (planning/62 §9.1).

import type { Env } from "./env.js";
import {
  type HostContainerDeleteParams,
  type HostContainerGetParams,
  type HostContainerUpsertParams,
  type HostSessionGateDeployParams,
  type HostSessionRouteDeleteParams,
  type HostSessionRouteUpsertParams,
  hostSessionGateScriptNameFor,
  hostSessionOriginHostFor,
} from "./dispatch-params-host-session.js";
import { workersRoutePatternFor } from "./dispatch-params.js";
import { CF_API, type CloudflareEnvelope, cloudflareErrorMessage, cloudflareHeaders, findWorkerRoutesByPattern, resolveZoneId } from "./actuate.js";
import { type HostAgentResult, callHostAgent, withoutUrl } from "./actuate-host.js";
import {
  BINDING_KEY_FINGERPRINT,
  BINDING_KEY_VERSION,
  BINDING_SESSION_SECRET,
  BINDING_ZONE_SUFFIX,
  type DeployedScriptSource,
  type GateBinding,
  isEmbeddedGate,
  readScriptMainModule,
  readScriptSettings,
  sessionGateVersionOf,
  sessionKeyFingerprint,
  settingsMatch,
  uploadGateScript,
  withoutSecrets,
} from "./actuate-edge-gate.js";
import { SESSION_GATE_SOURCE } from "./session-gate/gate-source.js";
import { errorMessage } from "./util.js";
import { attemptsNote, fetchCloudflareWithRetry } from "./cloudflare-retry.js";

/** The binding that switches the gate to host mode (planning/62 §10.1). */
const BINDING_SESSION_ORIGIN = "DY_SESSION_ORIGIN";

const WORKERS_ROUTE_UNAUTHORIZED_HINT =
  "Cloudflare denied the Workers route call — CF_DNS_API_TOKEN needs Zone → Workers Routes: Edit on this zone.";

// ── result types ──────────────────────────────────────────────────────────────────────────────────

export type HostSessionGateDeployStatus = "created" | "updated" | "unchanged";

export type HostSessionGateDeployResult =
  | {
      ok: true;
      op: "host-session-gate-deploy";
      script: string;
      status: HostSessionGateDeployStatus;
      /** The marker version of the gate now deployed. */
      gateVersion: number;
      keyVersion: number;
      /** sessionKeyFingerprint of the deployed secret, as edge-gate-deploy. Non-secret. */
      keyFingerprint: string;
      /** `https://cell-<label>-sess.<zone>`: the origin the gate forwards to. */
      sessionOrigin: string;
    }
  | { ok: false; op: "host-session-gate-deploy"; script: string; detail: string; foreign?: true };

export type HostSessionRouteUpsertResult =
  | { ok: true; op: "host-session-route-upsert"; pattern: string; script: string; routeId: string; status: "created" | "unchanged" }
  | { ok: false; op: "host-session-route-upsert"; pattern: string; script: string; detail: string; foreign?: true };

export type HostSessionRouteDeleteResult =
  | { ok: true; op: "host-session-route-delete"; pattern: string; script: string; status: "deleted" | "already-absent" }
  | { ok: false; op: "host-session-route-delete"; pattern: string; script: string; detail: string; foreign?: true };

export type HostSessionOpResult = HostAgentResult | HostSessionGateDeployResult | HostSessionRouteUpsertResult | HostSessionRouteDeleteResult;

function logHostSessionFailure(op: string, target: string, why: string): void {
  // One log line for every refusal or failure: the op, the target and a short reason. Never a key or a token.
  console.warn(`${op}: failed for ${target}: ${why}`);
}

// ── host-container-* (sealed host-agent ops) ─────────────────────────────────────────────────────

/**
 * Remove every copy of `secret` from the string fields of a host-agent answer. The host-agent never echoes the
 * session host key, but a result leaves this Worker for the platform, so it is checked here as well.
 */
function answerWithoutSecret(result: HostAgentResult, secret: string): HostAgentResult {
  const serialized = JSON.stringify(result);
  if (!serialized.includes(secret)) {
    return result;
  }
  const cleaned: Record<string, unknown> = {};
  for (const [field, value] of Object.entries(result)) {
    if (typeof value === "string") {
      cleaned[field] = withoutSecrets(value, [secret]);
      continue;
    }
    if (JSON.stringify(value)?.includes(secret)) {
      // A nested value that holds the key is dropped whole rather than rewritten.
      continue;
    }
    cleaned[field] = value;
  }
  return cleaned as HostAgentResult;
}

export async function actuateHostContainerUpsert(params: HostContainerUpsertParams, env: Env): Promise<HostAgentResult> {
  const result = await callHostAgent("host-container-upsert", params.cellId, params.hostAgentUrl, withoutUrl(params), env);
  return answerWithoutSecret(result, params.sessionHostKey);
}

export function actuateHostContainerGet(params: HostContainerGetParams, env: Env): Promise<HostAgentResult> {
  return callHostAgent("host-container-get", params.cellId, params.hostAgentUrl, withoutUrl(params), env);
}

export function actuateHostContainerDelete(params: HostContainerDeleteParams, env: Env): Promise<HostAgentResult> {
  return callHostAgent("host-container-delete", params.cellId, params.hostAgentUrl, withoutUrl(params), env);
}

// ── host-session-gate-deploy ──────────────────────────────────────────────────────────────────────

/** The bindings of a host-mode gate (planning/62 §10.2): no minter, no caller key, no Cloud Run suffix. */
function wantedHostGateBindings(input: { sessionSecret: string; zone: string; sessionOrigin: string; keyVersion: number; keyFingerprint: string }): GateBinding[] {
  return [
    { type: "secret_text", name: BINDING_SESSION_SECRET, text: input.sessionSecret },
    { type: "plain_text", name: BINDING_ZONE_SUFFIX, text: `.${input.zone}` },
    { type: "plain_text", name: BINDING_SESSION_ORIGIN, text: input.sessionOrigin },
    { type: "plain_text", name: BINDING_KEY_VERSION, text: String(input.keyVersion) },
    // As edge-gate-deploy: Cloudflare never returns the secret, so this fingerprint is the only way a later deploy
    // sees that the secret changed.
    { type: "plain_text", name: BINDING_KEY_FINGERPRINT, text: input.keyFingerprint },
  ];
}

export async function actuateHostSessionGateDeploy(params: HostSessionGateDeployParams, env: Env): Promise<HostSessionGateDeployResult> {
  const op = "host-session-gate-deploy" as const;
  const script = hostSessionGateScriptNameFor(params.cellId);
  const sessionOrigin = `https://${hostSessionOriginHostFor(params.label, params.zone)}`;
  const failure = (detail: string, foreign?: true): HostSessionGateDeployResult => {
    const cleanDetail = withoutSecrets(detail, [params.sessionSecret]);
    logHostSessionFailure(op, script, foreign ? "foreign script" : "refused");
    const result: HostSessionGateDeployResult = { ok: false, op, script, detail: cleanDetail };
    if (foreign) {
      result.foreign = true;
    }
    return result;
  };

  // 0. No network call before these.
  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure("CF_DNS_API_TOKEN is not configured on this Worker.");
  }
  const gateVersion = sessionGateVersionOf(SESSION_GATE_SOURCE);
  if (gateVersion === null) {
    // Unreachable while test/session-gate.test.ts passes; never upload a gate a later deploy cannot recognise.
    return failure("the embedded gate script does not start with its marker line, so it is not uploaded");
  }

  // 1. The zone's account: the gate must live in the account whose routes will run it.
  const zone = await resolveZoneId(token, params.zone);
  if ("error" in zone) {
    return failure(zone.error);
  }
  if (zone.accountId === null) {
    return failure(`the zone lookup for "${params.zone}" reported no Cloudflare account, so the gate has nowhere to go`);
  }

  // 2. The existing gate, if any. Never take over a script this platform did not make, never downgrade.
  const existing = await readScriptSettings(token, zone.accountId, script);
  if (existing.kind === "failed") {
    return failure(existing.detail);
  }
  let existingScript: DeployedScriptSource | null = null;
  if (existing.kind === "present") {
    const read = await readScriptMainModule(token, zone.accountId, script);
    if (!read.ok) {
      return failure(read.detail);
    }
    const existingVersion = sessionGateVersionOf(read.script.source);
    if (existingVersion === null) {
      return failure(
        `a Worker named "${script}" already exists and does not start with the session gate's marker, so this platform did not make it. It was left unchanged.`,
        true,
      );
    }
    if (existingVersion > gateVersion) {
      return failure(
        `the deployed "${script}" is session gate v${existingVersion}, newer than this Worker's v${gateVersion}: this fork is older ` +
          "than the deployed gate, so it does not overwrite it. Sync the fork, then deploy again.",
      );
    }
    existingScript = read.script;
  }

  // 3. Unchanged: exactly the embedded gate, with exactly the wanted settings.
  const keyFingerprint = await sessionKeyFingerprint(params.sessionSecret);
  const wanted = wantedHostGateBindings({
    sessionSecret: params.sessionSecret,
    zone: params.zone,
    sessionOrigin,
    keyVersion: params.keyVersion,
    keyFingerprint,
  });
  const success = (status: HostSessionGateDeployStatus): HostSessionGateDeployResult => ({
    ok: true,
    op,
    script,
    status,
    gateVersion,
    keyVersion: params.keyVersion,
    keyFingerprint,
    sessionOrigin,
  });
  if (existing.kind === "present" && existingScript !== null && isEmbeddedGate(existingScript) && settingsMatch(existing.settings, wanted)) {
    return success("unchanged");
  }

  // 4. One upload, then the read-back. The same unavoidable one-request race as edge-gate-deploy (review L2):
  // Cloudflare has no conditional PUT for a Worker script.
  const upload = await uploadGateScript(token, zone.accountId, script, wanted);
  if (!upload.ok) {
    return failure(upload.detail);
  }
  const readBack = await readScriptSettings(token, zone.accountId, script);
  if (readBack.kind !== "present") {
    let why = "the script is absent";
    if (readBack.kind === "failed") {
      why = readBack.detail;
    }
    return failure(`the gate script was uploaded, but its settings could not be read back: ${why}`);
  }
  if (!settingsMatch(readBack.settings, wanted)) {
    return failure(
      `the gate script was uploaded, but the settings Cloudflare reports for "${script}" (bindings, compatibility date or logging) are not the ones sent`,
    );
  }
  if (existing.kind === "absent") {
    return success("created");
  }
  return success("updated");
}

// ── host-session-route-upsert / host-session-route-delete ────────────────────────────────────────

export async function actuateHostSessionRouteUpsert(params: HostSessionRouteUpsertParams, env: Env): Promise<HostSessionRouteUpsertResult> {
  const op = "host-session-route-upsert" as const;
  const pattern = workersRoutePatternFor(params.host);
  const script = hostSessionGateScriptNameFor(params.cellId);
  const failure = (detail: string, foreign?: true): HostSessionRouteUpsertResult => {
    logHostSessionFailure(op, pattern, foreign ? "foreign route" : "refused");
    const result: HostSessionRouteUpsertResult = { ok: false, op, pattern, script, detail };
    if (foreign) {
      result.foreign = true;
    }
    return result;
  };

  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure("CF_DNS_API_TOKEN is not configured on this Worker.");
  }
  const zone = await resolveZoneId(token, params.zone);
  if ("error" in zone) {
    return failure(zone.error);
  }
  const existing = await findWorkerRoutesByPattern(token, zone.id, pattern);
  if ("error" in existing) {
    return failure(existing.error);
  }
  if (existing.routes.length > 1) {
    return failure(`${existing.routes.length} Workers routes already match "${pattern}" — ambiguous, refusing to change any of them.`);
  }

  const existingRoute = existing.routes[0];
  if (existingRoute) {
    if (existingRoute.script === script) {
      return { ok: true, op, pattern, script, routeId: existingRoute.id as string, status: "unchanged" };
    }
    const otherScript = existingRoute.script ?? "(no script)";
    return failure(`a Workers route for "${pattern}" already points at "${otherScript}", not "${script}". It was left unchanged.`, true);
  }

  // Retried on a network error, 5xx and 429 (hub#686). A create that was applied but answered 5xx is refused by
  // Cloudflare as a duplicate route on the repeat, so it ends in a failure, never in a second route.
  const outcome = await fetchCloudflareWithRetry(`${CF_API}/zones/${encodeURIComponent(zone.id)}/workers/routes`, {
    method: "POST",
    headers: cloudflareHeaders(token),
    body: JSON.stringify({ pattern, script }),
  });
  if (outcome.kind === "network-error") {
    return failure(`could not reach Cloudflare to create the Workers route: ${errorMessage(outcome.error)}${attemptsNote(outcome)}`);
  }
  const response = outcome.response;
  const body = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  if (response.status === 401 || response.status === 403) {
    return failure(WORKERS_ROUTE_UNAUTHORIZED_HINT);
  }
  let createdId: string | undefined;
  if (body?.success) {
    const created = body.result as { id?: string } | undefined;
    createdId = created?.id;
  }
  if (!createdId) {
    return failure(`Workers route create failed with HTTP ${response.status}${cloudflareErrorMessage(body)}${attemptsNote(outcome)}.`);
  }
  return { ok: true, op, pattern, script, routeId: createdId, status: "created" };
}

export async function actuateHostSessionRouteDelete(params: HostSessionRouteDeleteParams, env: Env): Promise<HostSessionRouteDeleteResult> {
  const op = "host-session-route-delete" as const;
  const pattern = workersRoutePatternFor(params.host);
  const script = hostSessionGateScriptNameFor(params.cellId);
  const failure = (detail: string, foreign?: true): HostSessionRouteDeleteResult => {
    logHostSessionFailure(op, pattern, foreign ? "foreign route" : "refused");
    const result: HostSessionRouteDeleteResult = { ok: false, op, pattern, script, detail };
    if (foreign) {
      result.foreign = true;
    }
    return result;
  };

  const token = env.CF_DNS_API_TOKEN;
  if (!token) {
    return failure("CF_DNS_API_TOKEN is not configured on this Worker.");
  }
  const zone = await resolveZoneId(token, params.zone);
  if ("error" in zone) {
    return failure(zone.error);
  }
  const existing = await findWorkerRoutesByPattern(token, zone.id, pattern);
  if ("error" in existing) {
    return failure(existing.error);
  }
  if (existing.routes.length === 0) {
    return { ok: true, op, pattern, script, status: "already-absent" };
  }
  if (existing.routes.length > 1) {
    return failure(`${existing.routes.length} Workers routes match "${pattern}" — ambiguous, refusing to delete one.`);
  }

  const route = existing.routes[0];
  if (route.script !== script) {
    const otherScript = route.script ?? "(no script)";
    return failure(`the Workers route for "${pattern}" points at "${otherScript}", not "${script}", so this platform did not make it. It was left in place.`, true);
  }

  let response: Response;
  try {
    response = await fetch(`${CF_API}/zones/${encodeURIComponent(zone.id)}/workers/routes/${encodeURIComponent(route.id as string)}`, {
      method: "DELETE",
      headers: cloudflareHeaders(token),
    });
  } catch (err) {
    return failure(`could not reach Cloudflare to delete the Workers route: ${errorMessage(err)}`);
  }
  // A delete converges: gone between the list and the delete is still the desired state.
  if (response.status === 404) {
    return { ok: true, op, pattern, script, status: "already-absent" };
  }
  const body = (await response.json().catch(() => null)) as CloudflareEnvelope | null;
  if (response.status === 401 || response.status === 403) {
    return failure(WORKERS_ROUTE_UNAUTHORIZED_HINT);
  }
  if (!body?.success) {
    return failure(`Workers route delete failed with HTTP ${response.status}${cloudflareErrorMessage(body)}.`);
  }
  return { ok: true, op, pattern, script, status: "deleted" };
}
