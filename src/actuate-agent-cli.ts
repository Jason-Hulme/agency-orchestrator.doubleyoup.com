// agency-orchestrator#129 (hub planning/64 §6.2, §9): the actuators of the two agent-cli ops.
//
//   agent-cli-event-key-install {cellId}           derive the per-cell event key from THIS Worker's DY_CLIENT_SECRET
//                                                  (agent-cli-events.ts) and post it, with this Worker's event URL, to
//                                                  the cell's gateway cell-agent. The platform never sees the key:
//                                                  the job carries only the cell id, and no answer repeats the key.
//   agent-cli-remove            {slug, sessionId}  ask the gateway cell-agent to delete one delivered session dir.
//
// ROTATION. The key is derived from the CURRENT DY_CLIENT_SECRET on every run. After a rotation, events signed
// with the old key are refused with the log line "event key mismatch" (agent-cli-events.ts), and app re-queues
// this op for the agency's own cells (planning/64 §6.2 "Credential rotation"); its next run installs the new key.
//
// WHICH GATEWAY. A job may carry the gateway pair (gatewayAgentUrl + gatewayAgentToken, as provision-ssh-keys does,
// agency-orchestrator#22): the pair wins and the secrets are not read. Without a pair the ops use the agency's
// CELL_GATEWAY_AGENT_URL + CELL_GATEWAY_AGENT_TOKEN. After a gateway replacement those secrets can still name the
// old node, so a current platform sends the pair. There is NO fallback to CELL_AGENT_URL: that is the web node,
// which runs no watcher. No pair and no secrets => ok:false, nothing is sent.
//
// Each actuator runs only after index.ts::handleActuate verified the signature, spent the nonce and validated the
// params. Each returns ok:false + detail for a failure and never throws. No detail repeats a token or the key.

import type { Env } from "./env.js";
import type { ActuateContext } from "./ops.js";
import type { AgentCliEventKeyInstallParams, AgentCliGatewayPair, AgentCliRemoveParams } from "./dispatch-params-agent-cli.js";
import { AGENT_CLI_ROUTE_PREFIX, deriveAgentCliEventKey } from "./agent-cli-events.js";
import { agentEdgeLockRefusalDetail, readBodyCapped } from "./actuate.js";
import { isUsableClientSecret } from "./session-gate/caller-key.js";
import { errorMessage, stripTrailingSlash } from "./util.js";

// The gateway answers a small status object; cap the buffered body (same reasoning as SSH_KEYS_RESPONSE_MAX_BYTES).
const GATEWAY_RESPONSE_MAX_BYTES = 64 * 1024;
const GATEWAY_ERROR_DETAIL_MAX_CHARS = 300;
const GATEWAY_NOT_CONFIGURED =
  "the job names no gateway cell-agent, and CELL_GATEWAY_AGENT_URL and CELL_GATEWAY_AGENT_TOKEN are not both set, so the cell's gateway cell-agent is unknown; nothing was sent. Set both as Worker secrets.";

type GatewayTarget = { url: string; token: string };

/**
 * The job's gateway pair when it has one (the validator guarantees both or neither); otherwise the Worker secrets.
 * The secrets are read only when the job has no pair.
 */
function resolveGatewayTarget(params: AgentCliGatewayPair, env: Env): GatewayTarget | null {
  if (params.gatewayAgentUrl !== undefined && params.gatewayAgentToken !== undefined) {
    return { url: params.gatewayAgentUrl, token: params.gatewayAgentToken };
  }
  const secretUrl = env.CELL_GATEWAY_AGENT_URL;
  const secretToken = env.CELL_GATEWAY_AGENT_TOKEN;
  if (!secretUrl || !secretToken) {
    return null;
  }
  return { url: secretUrl, token: secretToken };
}

export type AgentCliEventKeyInstallResult =
  | { ok: true; op: "agent-cli-event-key-install"; cellId: string }
  | { ok: false; op: "agent-cli-event-key-install"; cellId: string; detail: string };

export type AgentCliRemoveResult =
  | { ok: true; op: "agent-cli-remove"; slug: string; sessionId: string; removed: boolean }
  | { ok: false; op: "agent-cli-remove"; slug: string; sessionId: string; detail: string };

export type AgentCliOpResult = AgentCliEventKeyInstallResult | AgentCliRemoveResult;

function bytesToLowerHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

type GatewayCallOutcome =
  | { ok: true; reply: Record<string, unknown> }
  | { ok: false; detail: string };

/**
 * POST one JSON body to an endpoint of the gateway cell-agent and read its bounded JSON answer. The bearer goes
 * only to the configured host: a redirect is refused, never followed.
 */
async function callGatewayAgent(gatewayUrl: string, gatewayToken: string, endpoint: string, body: unknown): Promise<GatewayCallOutcome> {
  let response: Response;
  try {
    response = await fetch(stripTrailingSlash(gatewayUrl) + endpoint, {
      method: "POST",
      headers: {
        authorization: `Bearer ${gatewayToken}`,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(body),
      // "manual", not "error": workerd rejects redirect:"error" at runtime.
      redirect: "manual",
    });
  } catch (err) {
    return { ok: false, detail: `could not reach the gateway cell-agent ${endpoint}: ${errorMessage(err)}` };
  }

  if (response.status === 0 || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, detail: `the gateway cell-agent redirected unexpectedly (HTTP ${response.status}) — refusing to follow.` };
  }
  const edgeRefusal = await agentEdgeLockRefusalDetail(response, `the gateway cell-agent ${endpoint}`);
  if (edgeRefusal !== null) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, detail: edgeRefusal };
  }
  if (response.status === 401 || response.status === 403) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, detail: "the gateway cell-agent rejected the gateway bearer token (bearer auth failed)." };
  }

  const read = await readBodyCapped(response, GATEWAY_RESPONSE_MAX_BYTES);
  if (!read.ok) {
    return { ok: false, detail: read.detail };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(read.text);
  } catch {
    parsed = null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, detail: `the gateway cell-agent ${endpoint} answered HTTP ${response.status} with a body that is not a JSON object.` };
  }
  const reply = parsed as Record<string, unknown>;

  if (!response.ok) {
    let errorText = "";
    if (typeof reply.error === "string") {
      errorText = `: ${reply.error.slice(0, GATEWAY_ERROR_DETAIL_MAX_CHARS)}`;
    }
    return { ok: false, detail: `the gateway cell-agent ${endpoint} failed with HTTP ${response.status}${errorText}.` };
  }
  if (reply.ok !== true) {
    return { ok: false, detail: `the gateway cell-agent ${endpoint} did not answer ok:true.` };
  }
  return { ok: true, reply };
}

// ── agent-cli-event-key-install ───────────────────────────────────────────────────────────────

export async function actuateAgentCliEventKeyInstall(
  params: AgentCliEventKeyInstallParams,
  env: Env,
  context: ActuateContext | undefined,
): Promise<AgentCliEventKeyInstallResult> {
  const cellId = params.cellId;
  const op = "agent-cli-event-key-install";

  const clientSecret = env.DY_CLIENT_SECRET;
  if (!isUsableClientSecret(clientSecret)) {
    return { ok: false, op, cellId, detail: "DY_CLIENT_SECRET is not set or too short to derive an event key; nothing was sent." };
  }
  const gatewayTarget = resolveGatewayTarget(params, env);
  if (gatewayTarget === null) {
    return { ok: false, op, cellId, detail: GATEWAY_NOT_CONFIGURED };
  }

  if (context === undefined) {
    return { ok: false, op, cellId, detail: "this Worker's own origin is unknown, so the gateway cannot be told where to send events; nothing was sent." };
  }

  const eventKey = await deriveAgentCliEventKey(clientSecret, cellId);
  // The watcher signs with this key and posts to <eventUrl>login|save|end.
  const requestBody = {
    cellId,
    eventKey: bytesToLowerHex(eventKey),
    eventUrl: stripTrailingSlash(context.workerOrigin) + AGENT_CLI_ROUTE_PREFIX,
  };

  const outcome = await callGatewayAgent(gatewayTarget.url, gatewayTarget.token, "/agent-cli-event-key-install", requestBody);
  if (!outcome.ok) {
    return { ok: false, op, cellId, detail: outcome.detail };
  }
  if (outcome.reply.cellId !== cellId) {
    return { ok: false, op, cellId, detail: "the gateway cell-agent confirmed the event key of another cell, so this install is not confirmed." };
  }
  return { ok: true, op, cellId };
}

// ── agent-cli-remove ──────────────────────────────────────────────────────────────────────────

export async function actuateAgentCliRemove(params: AgentCliRemoveParams, env: Env): Promise<AgentCliRemoveResult> {
  const { slug, sessionId } = params;
  const op = "agent-cli-remove";

  const gatewayTarget = resolveGatewayTarget(params, env);
  if (gatewayTarget === null) {
    return { ok: false, op, slug, sessionId, detail: GATEWAY_NOT_CONFIGURED };
  }

  const outcome = await callGatewayAgent(gatewayTarget.url, gatewayTarget.token, "/agent-cli-remove", { slug, sessionId });
  if (!outcome.ok) {
    return { ok: false, op, slug, sessionId, detail: outcome.detail };
  }
  if (outcome.reply.sessionId !== sessionId) {
    return { ok: false, op, slug, sessionId, detail: "the gateway cell-agent answered for another session, so this remove is not confirmed." };
  }
  // removed:false = the dir was already gone (the session had ended); the remove is still done.
  const removed = outcome.reply.removed === true;
  return { ok: true, op, slug, sessionId, removed };
}
