// app#236 / doubleyoup#366 Zero Wire — `software-inventory-get`: READ one cell node's software
// inventory report (app docs/zero-wire-interfaces.md §3 and §4). Params: dispatch-params-software-inventory.ts.
//
// WHAT THIS DOES. Exactly one fixed GET, to one of two fixed paths, chosen by the signed params:
//   direct  GET <agentUrl>/software-inventory                              (the node's own cell agent)
//   relayed GET <relay.agentUrl>/software-inventory/relay?target=<privateIp> (infra#135's cell-local relay,
//           for a node with no public agent: today the data node's node-metrics exporter)
// No path, method, header, port or command comes from the job. The report body is returned as the
// agent answered it (parsed JSON), and the orchestrator posts it to app with the registry's cellNodeId.
//
// WHICH CREDENTIAL. Every cell and every node is selected explicitly, by the agent host of the signed
// job. There is NO fallback to CELL_AGENT_URL / CELL_AGENT_TOKEN (the v1 single-cell pair): a host that
// is not in SOFTWARE_INVENTORY_CREDENTIALS is refused before any request, so this op can only reach the
// agency's own configured agents. The relayed target's bearer is looked up under the RELAY's host and
// the target address, so the bearer of one cell's data node is never sent to another cell's relay.
// resolveInventoryRoute is the one place that reads the secret.
//
// WHERE THE VALUES COME FROM (agency-orchestrator#182). Each value is a token the node ALREADY has: the
// orchestrator derives it per cell (cell-bootstrap.ts deriveCellSecrets, HKDF-SHA256 of its own master
// key) and boot installs it. A web, file or gateway agent's bearer is its CELL_AGENT_TOKEN
// (/etc/doubleyoup/cell-agent.env, 0600 root); a data node's target bearer is its exporter's
// DY_METRICS_TOKEN (/etc/doubleyoup/node-metrics.env, 0600 root). Boot installs nothing new for this op.
// The Worker does NOT derive them: the orchestrator master key and the cell identity inputs are not
// the Worker's, and a Worker-owned derivation would be a second token on every node. The target bearer
// travels only in the one relay request, as X-Inventory-Target-Bearer; the relay passes it on STDIN to
// its fixed helper and keeps nothing (infra#135).
//
// FAILURES. A failed read answers ok:false with a fixed `reason` and a locally written `detail`, never a
// report, so a consumer cannot mistake it for a complete, empty inventory. No token, header or upstream
// body text reaches a detail or a log line: only the relay's fixed error words (matched against a strict
// pattern) and HTTP status codes do.

import type { Env } from "./env.js";
import { agentEdgeLockRefusalDetail, isTimeoutError, readBodyCapped } from "./actuate.js";
import type { SoftwareInventoryGetParams } from "./dispatch-params-software-inventory.js";

/** infra#135 agent.php SOFTWARE_INVENTORY_BODY_MAX: the agent and the relay never answer more. */
export const SOFTWARE_INVENTORY_BODY_MAX_BYTES = 2 * 1024 * 1024;
// The agent's collector may run 60 s plus 10 s for the php-fpm reader, and it gives each child 4 s of
// grace. 80 s leaves room for that and the network, and no more.
export const SOFTWARE_INVENTORY_DIRECT_TIMEOUT_MS = 80_000;
// The relay gives itself 25 s (agent.php SOFTWARE_INVENTORY_RELAY_TIMEOUT_S) plus 4 s of grace.
export const SOFTWARE_INVENTORY_RELAY_TIMEOUT_MS = 35_000;
/** An error answer of the agent is a small JSON object; read at most this much of it. */
const ERROR_BODY_MAX_BYTES = 4 * 1024;
/** The bearer grammar the relay accepts (agent.php X-Inventory-Target-Bearer). Used for every token here. */
const INVENTORY_BEARER_RE = /^[A-Za-z0-9._~+/=-]{16,512}$/;
/** The relay's own error codes are fixed words (agent.php, software-inventory-relay.py). */
const RELAY_ERROR_WORD_RE = /^[a-z_]{1,40}$/;

export type SoftwareInventoryFailureReason =
  | "not-configured"
  | "unreachable"
  | "timeout"
  | "redirect-refused"
  | "agent-refused"
  | "relay-refused"
  | "too-large"
  | "malformed-report";

export type SoftwareInventoryGetResult =
  | {
      ok: true;
      op: "software-inventory-get";
      cellNodeId: string;
      nodeName: string;
      route: "direct" | "relay";
      /** The §3 report as the agent answered it. `complete` and `incompleteReasons` are the node's own. */
      report: Record<string, unknown>;
    }
  | {
      ok: false;
      op: "software-inventory-get";
      cellNodeId: string;
      nodeName: string;
      route: "direct" | "relay";
      reason: SoftwareInventoryFailureReason;
      /** The agent's HTTP status, when it answered one. */
      httpStatus: number | null;
      /** The relay's fixed error word (e.g. target_outside_cell), when it answered one. */
      relayError: string | null;
      detail: string;
    };

/** The one GET this op sends, with its credentials. */
interface InventoryRequest {
  route: "direct" | "relay";
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The lowercase host of an agent URL the twin validator accepted (https://<host>, nothing else). */
function agentHostOf(agentUrl: string): string {
  return new URL(agentUrl).host;
}

/**
 * The parsed SOFTWARE_INVENTORY_CREDENTIALS secret, or a configuration error. Its shape:
 *   { "agents": { "<agent host>": "<that agent's bearer>" },
 *     "relayTargets": { "<relay agent host>": { "<target private IPv4>": "<target's bearer>" } } }
 * The error text names the secret and the shape only, never a value of it.
 */
function readInventoryCredentials(env: Env):
  | { ok: true; agents: Record<string, unknown>; relayTargets: Record<string, unknown> }
  | { ok: false; detail: string } {
  const raw = env.SOFTWARE_INVENTORY_CREDENTIALS;
  if (typeof raw !== "string" || raw.trim() === "") {
    return { ok: false, detail: "SOFTWARE_INVENTORY_CREDENTIALS is not set on this Worker; no inventory request was sent." };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, detail: "SOFTWARE_INVENTORY_CREDENTIALS is not valid JSON; no inventory request was sent." };
  }
  if (!isRecord(parsed) || !isRecord(parsed.agents)) {
    return { ok: false, detail: 'SOFTWARE_INVENTORY_CREDENTIALS must be { "agents": {...}, "relayTargets": {...} }; no inventory request was sent.' };
  }
  let relayTargets: Record<string, unknown> = {};
  if (parsed.relayTargets !== undefined) {
    if (!isRecord(parsed.relayTargets)) {
      return { ok: false, detail: "SOFTWARE_INVENTORY_CREDENTIALS.relayTargets must be an object; no inventory request was sent." };
    }
    relayTargets = parsed.relayTargets;
  }
  return { ok: true, agents: parsed.agents, relayTargets };
}

/** A bearer from the credential map, or null when it is absent or not of the accepted grammar. */
function bearerOrNull(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  if (!INVENTORY_BEARER_RE.test(value)) {
    return null;
  }
  return value;
}

/**
 * The one request for these params, or why there is none. Every agent host must be one this Worker
 * holds a credential for: that is the check of each URL against the agency's own configured hosts.
 */
export function resolveInventoryRoute(
  params: SoftwareInventoryGetParams,
  env: Env,
): { ok: true; request: InventoryRequest } | { ok: false; detail: string } {
  const credentials = readInventoryCredentials(env);
  if (!credentials.ok) {
    return credentials;
  }

  if (params.agentUrl !== null) {
    const host = agentHostOf(params.agentUrl);
    const agentBearer = bearerOrNull(credentials.agents[host]);
    if (agentBearer === null) {
      return { ok: false, detail: `agent host ${host} has no credential in SOFTWARE_INVENTORY_CREDENTIALS; no inventory request was sent.` };
    }
    return {
      ok: true,
      request: {
        route: "direct",
        url: `https://${host}/software-inventory`,
        headers: { authorization: `Bearer ${agentBearer}`, accept: "application/json" },
        timeoutMs: SOFTWARE_INVENTORY_DIRECT_TIMEOUT_MS,
      },
    };
  }

  // The twin validator guarantees a relay and a private target when agentUrl is null.
  const relay = params.relay;
  const targetPrivateIp = params.targetPrivateIp;
  if (relay === null || targetPrivateIp === null) {
    return { ok: false, detail: "a relayed read needs relay and targetPrivateIp; no inventory request was sent." };
  }
  const relayHost = agentHostOf(relay.agentUrl);
  const relayBearer = bearerOrNull(credentials.agents[relayHost]);
  if (relayBearer === null) {
    return { ok: false, detail: `relay agent host ${relayHost} has no credential in SOFTWARE_INVENTORY_CREDENTIALS; no inventory request was sent.` };
  }
  const targetsOfRelay = credentials.relayTargets[relayHost];
  let targetBearer: string | null = null;
  if (isRecord(targetsOfRelay)) {
    targetBearer = bearerOrNull(targetsOfRelay[targetPrivateIp]);
  }
  if (targetBearer === null) {
    return {
      ok: false,
      detail: `target ${targetPrivateIp} has no credential under relay host ${relayHost} in SOFTWARE_INVENTORY_CREDENTIALS; no inventory request was sent.`,
    };
  }
  const query = new URLSearchParams({ target: targetPrivateIp });
  return {
    ok: true,
    request: {
      route: "relay",
      url: `https://${relayHost}/software-inventory/relay?${query.toString()}`,
      headers: {
        authorization: `Bearer ${relayBearer}`,
        "x-inventory-target-bearer": targetBearer,
        accept: "application/json",
      },
      timeoutMs: SOFTWARE_INVENTORY_RELAY_TIMEOUT_MS,
    },
  };
}

/** The relay's fixed error word from a small error body, or null. Nothing else of the body is kept. */
async function relayErrorWord(response: Response): Promise<string | null> {
  const read = await readBodyCapped(response, ERROR_BODY_MAX_BYTES);
  if (!read.ok) {
    return null;
  }
  let body: unknown;
  try {
    body = JSON.parse(read.text);
  } catch {
    return null;
  }
  if (!isRecord(body)) {
    return null;
  }
  const word = body.error;
  if (typeof word !== "string" || !RELAY_ERROR_WORD_RE.test(word)) {
    return null;
  }
  return word;
}

/**
 * True when the body is a §3 report as far as this Worker can tell without app's full schema: schema
 * version 1, a boolean `complete`, and a `packages` list. app validates every field when it stores it.
 */
function looksLikeInventoryReport(body: unknown): body is Record<string, unknown> {
  if (!isRecord(body)) {
    return false;
  }
  if (body.schemaVersion !== 1) {
    return false;
  }
  if (typeof body.complete !== "boolean") {
    return false;
  }
  return Array.isArray(body.packages);
}

export async function actuateSoftwareInventoryGet(params: SoftwareInventoryGetParams, env: Env): Promise<SoftwareInventoryGetResult> {
  let routeName: "direct" | "relay" = "direct";
  if (params.agentUrl === null) {
    routeName = "relay";
  }
  const failure = (
    reason: SoftwareInventoryFailureReason,
    detail: string,
    extra: { httpStatus?: number; relayError?: string | null } = {},
  ): SoftwareInventoryGetResult => {
    // Only locally written text reaches here; no token, header or upstream body.
    console.warn(`software-inventory-get: ${params.nodeName} (${routeName}): ${reason}: ${detail}`);
    return {
      ok: false,
      op: "software-inventory-get",
      cellNodeId: params.cellNodeId,
      nodeName: params.nodeName,
      route: routeName,
      reason,
      httpStatus: extra.httpStatus ?? null,
      relayError: extra.relayError ?? null,
      detail,
    };
  };

  const resolved = resolveInventoryRoute(params, env);
  if (!resolved.ok) {
    return failure("not-configured", resolved.detail);
  }
  const request = resolved.request;

  let response: Response;
  try {
    response = await fetch(request.url, {
      method: "GET",
      headers: request.headers,
      // A redirect could carry the bearer to a host this Worker did not choose: never follow one.
      redirect: "manual",
      signal: AbortSignal.timeout(request.timeoutMs),
    });
  } catch (error) {
    if (isTimeoutError(error)) {
      return failure("timeout", `the agent did not answer within ${Math.round(request.timeoutMs / 1000)} s.`);
    }
    // The exception text is not echoed: it can hold the URL, and nothing upstream is trusted.
    return failure("unreachable", "the inventory request could not be sent or was cut off.");
  }

  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    return failure("redirect-refused", `the agent answered a redirect (HTTP ${response.status}); it was not followed.`, { httpStatus: response.status });
  }
  if (!response.ok) {
    // doubleyoup#926: a 403 that is not the agent's own JSON is the edge lock, not the agent.
    const edgeRefusal = await agentEdgeLockRefusalDetail(response, "the inventory agent");
    if (edgeRefusal !== null) {
      await response.body?.cancel().catch(() => {});
      let refusedReason: SoftwareInventoryFailureReason = "agent-refused";
      if (request.route === "relay") {
        refusedReason = "relay-refused";
      }
      return failure(refusedReason, edgeRefusal, { httpStatus: response.status });
    }
    // The agent checks its bearer before any route (agent.php answers 401 unauthorized), so a 401 means
    // the bearer this Worker holds for that host is wrong or stale, not that the node failed. Say so,
    // so the agency knows which SOFTWARE_INVENTORY_CREDENTIALS entry to fix. The value is never named.
    let credentialHint = "";
    if (response.status === 401) {
      credentialHint = " The agent refused this Worker's bearer for that host: check its entry under agents in SOFTWARE_INVENTORY_CREDENTIALS.";
    }
    if (request.route === "relay") {
      const word = await relayErrorWord(response);
      return failure("relay-refused", `the relay answered HTTP ${response.status}${word === null ? "" : ` (${word})`}.${credentialHint}`, {
        httpStatus: response.status,
        relayError: word,
      });
    }
    await response.body?.cancel();
    return failure("agent-refused", `the agent answered HTTP ${response.status}.${credentialHint}`, { httpStatus: response.status });
  }

  const read = await readBodyCapped(response, SOFTWARE_INVENTORY_BODY_MAX_BYTES);
  if (!read.ok) {
    if (read.reason === "over-cap") {
      return failure("too-large", `the report is larger than ${SOFTWARE_INVENTORY_BODY_MAX_BYTES} bytes.`);
    }
    if (read.reason === "timeout") {
      return failure("timeout", `the agent did not finish the report within ${Math.round(request.timeoutMs / 1000)} s.`);
    }
    return failure("unreachable", "the report could not be read to its end.");
  }
  let body: unknown;
  try {
    body = JSON.parse(read.text);
  } catch {
    return failure("malformed-report", "the agent answered a body that is not JSON.");
  }
  if (!looksLikeInventoryReport(body)) {
    return failure("malformed-report", "the agent answered JSON that is not a schema-version-1 inventory report.");
  }
  return {
    ok: true,
    op: "software-inventory-get",
    cellNodeId: params.cellNodeId,
    nodeName: params.nodeName,
    route: request.route,
    report: body,
  };
}
