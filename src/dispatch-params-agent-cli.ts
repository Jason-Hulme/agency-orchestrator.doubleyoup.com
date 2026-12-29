// agency-orchestrator#129 (hub planning/64 §6.2, §9): params of the two agent-cli ops (src/actuate-agent-cli.ts).
//
//   agent-cli-remove             {slug, sessionId, gatewayAgentUrl?, gatewayAgentToken?}
//                                                    delete one delivered per-session dir of saved Claude Code / Codex
//                                                    files on the site's gateway (a remove path of planning/64 §9).
//   agent-cli-event-key-install  {cellId, gatewayAgentUrl?, gatewayAgentToken?}
//                                                    derive the per-cell event key from this Worker's DY_CLIENT_SECRET
//                                                    and post it to the cell's gateway. The job carries the cell id
//                                                    (and the optional gateway pair): the platform never sees the key.
//
// The optional gateway pair (hub planning/gateway-rebuild-cutover.md §6 PR 4, doubleyoup#1285) names the gateway
// cell-agent of the site's own cell, so a gateway replacement needs no change of the CELL_GATEWAY_AGENT_* secrets.
// It uses the provision-ssh-keys grammar (src/dispatch-params.ts): both keys or neither.
//
// TWIN of the app's src/server/services/agency-dispatch-params-agent-cli.ts: the same keys, grammars and reason
// strings. Keep them in lockstep. Unknown keys are refused (not dropped), and no reason echoes a value.

import { isR2FileAgentUrl, type ParamsVerdict } from "./dispatch-params.js";

export interface AgentCliGatewayPair {
  gatewayAgentUrl?: string;
  gatewayAgentToken?: string;
}

export interface AgentCliRemoveParams extends AgentCliGatewayPair {
  slug: string;
  sessionId: string;
}

export interface AgentCliEventKeyInstallParams extends AgentCliGatewayPair {
  cellId: string;
}

/** A storage-tier slug: the same grammar as the provision-ssh-keys slug (the gateway login `site_<slug>`). */
export const AGENT_CLI_SLUG_RE = /^[a-z0-9-]{1,27}$/;
/** An AgentCliSession id: a Prisma cuid (lowercase letters and digits). */
export const AGENT_CLI_SESSION_ID_RE = /^[a-z0-9]{16,40}$/;
/** A Cell id: a Prisma cuid. */
export const AGENT_CLI_CELL_ID_RE = /^[a-z0-9]{16,40}$/;

/** The gateway agent's bearer: 64 lowercase hex, as in provision-ssh-keys. */
const AGENT_CLI_GATEWAY_TOKEN_RE = /^[a-f0-9]{64}$/;
/** A URL whose host ends in an all-digit label (an IPv4 literal such as https://10.0.0.5). */
const AGENT_CLI_NUMERIC_LAST_LABEL_RE = /\.[0-9]+$/;

function asPlainObject(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  return raw as Record<string, unknown>;
}

function hasOnlyKeys(record: Record<string, unknown>, allowedKeys: readonly string[]): boolean {
  for (const key of Object.keys(record)) {
    if (!allowedKeys.includes(key)) {
      return false;
    }
  }
  return true;
}

type GatewayPairVerdict = { ok: true; pair: AgentCliGatewayPair } | { ok: false; reason: string };

/**
 * The optional gateway agent pair: both or neither. Half a pair is a bug, and a URL must never meet another
 * source's token. A reason names the rule only, never the value (the token is a secret).
 */
function readGatewayPair(record: Record<string, unknown>): GatewayPairVerdict {
  const gatewayAgentUrl = record.gatewayAgentUrl;
  const gatewayAgentToken = record.gatewayAgentToken;
  if (gatewayAgentUrl === undefined && gatewayAgentToken === undefined) {
    return { ok: true, pair: {} };
  }
  // A cell's agents are reached by their tunnel DNS names, so an IP literal is refused.
  if (!isR2FileAgentUrl(gatewayAgentUrl) || AGENT_CLI_NUMERIC_LAST_LABEL_RE.test(gatewayAgentUrl)) {
    return {
      ok: false,
      reason: "gatewayAgentUrl must be exactly https://<lowercase DNS host> (no path, port, query or user part), sent together with gatewayAgentToken",
    };
  }
  if (typeof gatewayAgentToken !== "string" || !AGENT_CLI_GATEWAY_TOKEN_RE.test(gatewayAgentToken)) {
    return { ok: false, reason: "gatewayAgentToken must be 64 lowercase hex characters, sent together with gatewayAgentUrl" };
  }
  return { ok: true, pair: { gatewayAgentUrl, gatewayAgentToken } };
}

export function validateAgentCliRemoveParams(raw: unknown): ParamsVerdict<AgentCliRemoveParams> {
  const record = asPlainObject(raw);
  if (record === null) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  if (!hasOnlyKeys(record, ["slug", "sessionId", "gatewayAgentUrl", "gatewayAgentToken"])) {
    return { ok: false, reason: "agent-cli-remove accepts only slug, sessionId, gatewayAgentUrl and gatewayAgentToken" };
  }
  const slug = record.slug;
  if (typeof slug !== "string" || !AGENT_CLI_SLUG_RE.test(slug)) {
    return { ok: false, reason: "slug must be a storage-tier slug ([a-z0-9-], 1-27 chars)" };
  }
  const sessionId = record.sessionId;
  if (typeof sessionId !== "string" || !AGENT_CLI_SESSION_ID_RE.test(sessionId)) {
    return { ok: false, reason: "sessionId must be an agent-cli session id ([a-z0-9], 16-40 chars)" };
  }
  const pairVerdict = readGatewayPair(record);
  if (!pairVerdict.ok) {
    return { ok: false, reason: pairVerdict.reason };
  }
  return { ok: true, params: { slug, sessionId, ...pairVerdict.pair } };
}

export function validateAgentCliEventKeyInstallParams(raw: unknown): ParamsVerdict<AgentCliEventKeyInstallParams> {
  const record = asPlainObject(raw);
  if (record === null) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  if (!hasOnlyKeys(record, ["cellId", "gatewayAgentUrl", "gatewayAgentToken"])) {
    return { ok: false, reason: "agent-cli-event-key-install accepts only cellId, gatewayAgentUrl and gatewayAgentToken" };
  }
  const cellId = record.cellId;
  if (typeof cellId !== "string" || !AGENT_CLI_CELL_ID_RE.test(cellId)) {
    return { ok: false, reason: "cellId must be a cell id ([a-z0-9], 16-40 chars)" };
  }
  const pairVerdict = readGatewayPair(record);
  if (!pairVerdict.ok) {
    return { ok: false, reason: pairVerdict.reason };
  }
  return { ok: true, params: { cellId, ...pairVerdict.pair } };
}
