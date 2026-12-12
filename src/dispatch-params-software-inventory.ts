// app#236 Zero Wire — the PARAMS of `software-inventory-get`, the signed read-only op that reads ONE
// cell node's software inventory (app docs/zero-wire-interfaces.md §4). The actuator lives in
// src/actuate-software-inventory.ts.
//
// WHY A FILE OF ITS OWN. dispatch-params.ts is shared by many branches at once (the agent-cli and
// custom-hostname validators sit in files of their own for the same reason).
//
// ── TWIN of the app's src/server/services/agency-dispatch-params-software-inventory.ts ─────────────
// The block between the two markers below must be BYTE-IDENTICAL in both repos, and both suites pin its
// sha256 (test/dispatch.test.ts here). Change both twins and both pins.
//
// WHAT IS NOT IN THE TWIN. Only app can check the values against the cell registry: that the node,
// its agent URL, the relay and the private address are what CellNode records for ONE cell of the
// dispatching account (agency-dispatch-binding.ts, softwareInventoryRefusal). The Worker checks the
// grammar here and that each URL is a host its own config serves.
//
// PURE: no DB, no network, no Node-only APIs.

import type { ParamsVerdict } from "./dispatch-params.js";

// ── software-inventory-get (app#236): twin block start
/**
 * software-inventory-get: READ ONE node's software inventory (schema version 1). Read-only: the
 * agent runs its FIXED inventory collector and nothing else. No path, command, port or free URL
 * travels in the job; each URL is the registry-recorded agent base URL, and the Worker appends the
 * fixed path itself.
 *
 * Exactly one route to the node:
 *   direct  `agentUrl` = the node's own agent; `relay` and `targetPrivateIp` are null.
 *   relay   for a node with no public agent (the data node): `relay` = another node of the SAME
 *           cell that has one, and `targetPrivateIp` = the node's recorded private address. The
 *           relay forwards ONLY the fixed inventory request to that private address.
 */
export interface SoftwareInventoryGetParams {
  /** The interface version of this op and of the report it returns. */
  schemaVersion: 1;
  /** The CellNode row id. The Worker returns it inside the report's target identity. */
  cellNodeId: string;
  /** The node's VM name (Compute Engine instance name). */
  nodeName: string;
  role: "web" | "file" | "data" | "gateway";
  agentUrl: string | null;
  relay: { nodeName: string; agentUrl: string } | null;
  targetPrivateIp: string | null;
}

export const SOFTWARE_INVENTORY_GET_KEYS: readonly string[] = ["schemaVersion", "cellNodeId", "nodeName", "role", "agentUrl", "relay", "targetPrivateIp"];
export const SOFTWARE_INVENTORY_ROLES: readonly string[] = ["web", "file", "data", "gateway"];
const SOFTWARE_INVENTORY_NODE_ID_RE = /^[a-z0-9]{8,64}$/;
const SOFTWARE_INVENTORY_NODE_NAME_RE = /^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
// https://<lowercase DNS host>, no port, path, query, fragment or user part.
const SOFTWARE_INVENTORY_AGENT_URL_RE = /^https:\/\/(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** True for a dotted-quad IPv4 in 10/8, 172.16/12 or 192.168/16 (a VPC address). */
export function isSoftwareInventoryPrivateIpv4(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(value);
  if (!match) return false;
  const octets = match.slice(1).map(Number);
  for (let index = 0; index < 4; index += 1) {
    if (octets[index] > 255 || String(octets[index]) !== match[index + 1]) return false;
  }
  if (octets[0] === 10) return true;
  if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
  return octets[0] === 192 && octets[1] === 168;
}

function isSoftwareInventoryAgentUrl(value: unknown): value is string {
  return typeof value === "string" && SOFTWARE_INVENTORY_AGENT_URL_RE.test(value);
}

function isSoftwareInventoryNodeName(value: unknown): value is string {
  return typeof value === "string" && SOFTWARE_INVENTORY_NODE_NAME_RE.test(value);
}

export function validateSoftwareInventoryGetParams(raw: unknown): ParamsVerdict<SoftwareInventoryGetParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "params must be a JSON object" };
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!SOFTWARE_INVENTORY_GET_KEYS.includes(key)) {
      return { ok: false, reason: `unknown param "${key}"` };
    }
  }
  const { schemaVersion, cellNodeId, nodeName, role, agentUrl, relay, targetPrivateIp } = record;
  if (schemaVersion !== 1) {
    return { ok: false, reason: "schemaVersion must be 1" };
  }
  if (typeof cellNodeId !== "string" || !SOFTWARE_INVENTORY_NODE_ID_RE.test(cellNodeId)) {
    return { ok: false, reason: "cellNodeId must be a CellNode id (8-64 lowercase letters and digits)" };
  }
  if (!isSoftwareInventoryNodeName(nodeName)) {
    return { ok: false, reason: "nodeName must be a Compute Engine instance name" };
  }
  if (typeof role !== "string" || !SOFTWARE_INVENTORY_ROLES.includes(role)) {
    return { ok: false, reason: "role must be one of web, file, data, gateway" };
  }
  const safeRole = role as SoftwareInventoryGetParams["role"];

  if (agentUrl !== null) {
    if (!isSoftwareInventoryAgentUrl(agentUrl)) {
      return { ok: false, reason: "agentUrl must be exactly https://<lowercase DNS host>, or null" };
    }
    if (relay !== null || targetPrivateIp !== null) {
      return { ok: false, reason: "a direct read (agentUrl set) takes relay null and targetPrivateIp null" };
    }
    return { ok: true, params: { schemaVersion: 1, cellNodeId, nodeName, role: safeRole, agentUrl, relay: null, targetPrivateIp: null } };
  }

  if (typeof relay !== "object" || relay === null || Array.isArray(relay)) {
    return { ok: false, reason: "relay must be { nodeName, agentUrl } when agentUrl is null" };
  }
  const relayRecord = relay as Record<string, unknown>;
  const relayKeys = Object.keys(relayRecord);
  if (relayKeys.length !== 2 || !relayKeys.includes("nodeName") || !relayKeys.includes("agentUrl")) {
    return { ok: false, reason: "relay takes exactly nodeName and agentUrl" };
  }
  if (!isSoftwareInventoryNodeName(relayRecord.nodeName) || !isSoftwareInventoryAgentUrl(relayRecord.agentUrl)) {
    return { ok: false, reason: "relay.nodeName must be an instance name and relay.agentUrl exactly https://<lowercase DNS host>" };
  }
  if (relayRecord.nodeName === nodeName) {
    return { ok: false, reason: "a node cannot relay to itself" };
  }
  if (!isSoftwareInventoryPrivateIpv4(targetPrivateIp)) {
    return { ok: false, reason: "targetPrivateIp must be a private IPv4 address (10/8, 172.16/12, 192.168/16) when relayed" };
  }
  return {
    ok: true,
    params: {
      schemaVersion: 1,
      cellNodeId,
      nodeName,
      role: safeRole,
      agentUrl: null,
      relay: { nodeName: relayRecord.nodeName, agentUrl: relayRecord.agentUrl },
      targetPrivateIp,
    },
  };
}
// ── software-inventory-get (app#236): twin block end
