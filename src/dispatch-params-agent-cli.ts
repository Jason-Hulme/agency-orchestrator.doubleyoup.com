// agency-orchestrator#129 (hub planning/64 §6.2, §9): params of the two agent-cli ops (src/actuate-agent-cli.ts).
//
//   agent-cli-remove             {slug, sessionId}   delete one delivered per-session dir of saved Claude Code / Codex
//                                                    files on the site's gateway (a remove path of planning/64 §9).
//   agent-cli-event-key-install  {cellId}            derive the per-cell event key from this Worker's DY_CLIENT_SECRET
//                                                    and post it to the cell's gateway. The job carries ONLY the cell
//                                                    id: the platform never sees the key.
//
// TWIN of the app's src/server/services/agency-dispatch-params-agent-cli.ts: the same keys, grammars and reason
// strings. Keep them in lockstep. Unknown keys are refused (not dropped), and no reason echoes a value.

import type { ParamsVerdict } from "./dispatch-params.js";

export interface AgentCliRemoveParams {
  slug: string;
  sessionId: string;
}

export interface AgentCliEventKeyInstallParams {
  cellId: string;
}

/** A storage-tier slug: the same grammar as the provision-ssh-keys slug (the gateway login `site_<slug>`). */
export const AGENT_CLI_SLUG_RE = /^[a-z0-9-]{1,27}$/;
/** An AgentCliSession id: a Prisma cuid (lowercase letters and digits). */
export const AGENT_CLI_SESSION_ID_RE = /^[a-z0-9]{16,40}$/;
/** A Cell id: a Prisma cuid. */
export const AGENT_CLI_CELL_ID_RE = /^[a-z0-9]{16,40}$/;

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

export function validateAgentCliRemoveParams(raw: unknown): ParamsVerdict<AgentCliRemoveParams> {
  const record = asPlainObject(raw);
  if (record === null) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  if (!hasOnlyKeys(record, ["slug", "sessionId"])) {
    return { ok: false, reason: "agent-cli-remove accepts only slug and sessionId" };
  }
  const slug = record.slug;
  if (typeof slug !== "string" || !AGENT_CLI_SLUG_RE.test(slug)) {
    return { ok: false, reason: "slug must be a storage-tier slug ([a-z0-9-], 1-27 chars)" };
  }
  const sessionId = record.sessionId;
  if (typeof sessionId !== "string" || !AGENT_CLI_SESSION_ID_RE.test(sessionId)) {
    return { ok: false, reason: "sessionId must be an agent-cli session id ([a-z0-9], 16-40 chars)" };
  }
  return { ok: true, params: { slug, sessionId } };
}

export function validateAgentCliEventKeyInstallParams(raw: unknown): ParamsVerdict<AgentCliEventKeyInstallParams> {
  const record = asPlainObject(raw);
  if (record === null) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  if (!hasOnlyKeys(record, ["cellId"])) {
    return { ok: false, reason: "agent-cli-event-key-install accepts only cellId" };
  }
  const cellId = record.cellId;
  if (typeof cellId !== "string" || !AGENT_CLI_CELL_ID_RE.test(cellId)) {
    return { ok: false, reason: "cellId must be a cell id ([a-z0-9], 16-40 chars)" };
  }
  return { ok: true, params: { cellId } };
}
