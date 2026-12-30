// Direction-B signed-dispatch VERIFICATION (agency Worker side). This is the trust
// boundary: the platform (orchestrator) POSTs a job it wants THIS Worker to run, and
// this module decides whether to believe it — using ONLY the agency's own ed25519
// PUBLIC key (DY_SIGNING_PUBLIC_KEY). The matching PRIVATE key lives in our control-
// plane app and never leaves it, so a valid signature proves the job really came from
// the platform. Nothing in here can be actuated without a good signature.
//
// Worker-native only: Web Crypto (crypto.subtle) + fetch, matching the existing SigV4
// validators. ed25519 is verified with the standard { name: "Ed25519" } algorithm,
// which Cloudflare Workers support at the repo's compatibility_date.
//
// ── CANONICAL SERIALIZATION — MUST stay byte-for-byte identical to the app's ────────
// app/src/server/services/agency-dispatch-signing.ts::canonicalizeDispatchJob. A job is
// a FLAT map of exactly the five string fields in DISPATCH_JOB_KEYS; its canonical form
// is compact JSON with those five keys in ASCENDING codepoint order (the fixed order of
// the constant below), each key + value escaped by JSON.stringify, no whitespace. The
// signed/verified bytes are the UTF-8 encoding of that string. If these two functions
// ever diverge by a single byte, every verification silently fails. Do not "tidy" one
// without the other.
//
// ── `params` IS AN OPAQUE SIGNED STRING ─────────────────────────────────────────────
// The op-specific arguments travel as ONE string field, `params`, whose value is the
// app's JSON.stringify of the op's params object. The signature covers those exact
// bytes, so there is deliberately NO second canonicalizer for the params object: the
// Worker never re-serializes params, it only JSON.parses the identical string AFTER the
// signature verifies (see ops.ts / index.ts::handleActuate) and then validates the parsed
// object per op (dispatch-params.ts). Parsing after verification means a malformed
// params string can never reach an actuator, and re-serialization drift between the two
// runtimes cannot break verification because nothing is re-serialized.

import type { Env } from "./env.js";

// The ops this Worker will actuate. Enforced INDEPENDENTLY of the app's copy (defense in
// depth): a job whose `op` is not here is rejected before any side effect. Each op here
// MUST have an entry in ops.ts::DISPATCH_OP_REGISTRY (validateParams + actuate) — the
// registry's type is keyed on this tuple, so adding an op without a registry entry is a
// compile error. Single-use replay protection (NonceStore DO, src/nonce-store.ts) is
// enforced in index.ts::handleActuate, so a signed job actuates at most once. Keep this
// allowlist tight and add ops deliberately.
export const DISPATCH_OPS = [
  "provision-r2",
  "dns-record-upsert",
  // doubleyoup#277: read the records at one name (the app's preview diff and post-change check).
  "dns-record-get",
  "zone-cache-stats",
  // agency-orchestrator#131 (doubleyoup#903): read-only — one Cloudflare GraphQL Analytics query, scope-checked
  // against the zones, hosts and time window that the signed job names.
  "cf-graphql-read",
  "cache-purge",
  "cache-rule-upsert",
  // hub#747 — the three tracking-parameter Transform Rules of an agency zone (edge-cache-rule.ts).
  "tracking-param-rule-upsert",
  "waf-rule-upsert",
  // hub#44 phase 2 — ONE op owns every platform rule in an agency zone's firewall-custom phase: the six
  // baseline rules and the packed ban chunk rules. The job carries hosts, IPs and User-Agents, never rule text.
  "waf-edge-sync",
  // hub#46 — a customer domain of an agency cell site, as a Cloudflare-for-SaaS custom hostname in the
  // agency's OWN zone (CF_CUSTOM_HOSTNAME_ZONE; a job never names a zone). Create-or-report, read, delete.
  "custom-hostname-upsert",
  "custom-hostname-get",
  "custom-hostname-delete",
  // hub#133 part 2 — branded media on an agency cell: the route of one media host to the agency media
  // Worker (the script is MEDIA_WORKER_SCRIPT, never a job param) and its HOSTMAP entry (the namespace is
  // pinned, never a job param). No generic KV write and no route-any-script op.
  "worker-route-upsert",
  "worker-route-delete",
  "media-hostmap-upsert",
  "media-hostmap-delete",
  "cf-tunnel-create",
  "cf-tunnel-config",
  "cf-tunnel-delete",
  "dns-record-delete",
  "wp-cli",
  "db-export",
  "db-import",
  "gcp-instance-create",
  "gcp-network-create",
  "gcp-firewall-create",
  "gcp-address-create",
  "gcp-router-nat-create",
  "gcp-firewall-get",
  "gcp-router-get",
  // hub#837 — the IP lock: read a cell NAT's egress IPs, replace the cell list, read the lock's state.
  "gcp-router-nat-ips-get",
  "ip-lock-cell-ips-set",
  "ip-lock-state",
  // agency-orchestrator#220 — the cell egress IP list and the stale-cell-IP audit of the agency's own rules.
  "ip-lock-egress-list-set",
  "waf-cell-ip-audit",
  "gcp-instances-list",
  "gcp-instance-delete",
  "gcp-address-delete",
  "gcp-firewall-delete",
  "gcp-router-delete",
  "gcp-network-delete",
  "gcp-instance-set-metadata",
  "gcp-instance-restart",
  "provision-ssh-keys",
  // agency-orchestrator#129 (planning/64 §6.2, §9) — delete one delivered agent-cli session dir on the gateway,
  // and install the per-cell event key (derived here from DY_CLIENT_SECRET; the job carries only the cell id).
  "agent-cli-remove",
  "agent-cli-event-key-install",
  // planning/49 Phase 1 — READ one cell node's in-VPC private IP. Nothing else returns it, and a
  // Direct-VPC-egress Cloud Run service needs IP literals (it does not join the project's DNS).
  "gcp-instance-get",
  // app#236 Zero Wire — READ-ONLY: one cell node's software inventory, through its registry-recorded
  // agent (or, for a node with no public agent, a registry-recorded relay node of the same cell). No
  // path, command or free URL travels; app signs it only for a node of the account's own cell.
  "software-inventory-get",
  // planning/49 Phase 2 — the Cloud Run subnet on the cell's VPC (create, read, take back), the Cloud
  // Run service (upsert, read, delete), and the premise probe's invoke. Names are pinned in
  // dispatch-params.ts. No op writes IAM.
  "gcp-subnet-create",
  "gcp-subnet-get",
  "gcp-subnet-delete",
  "cloudrun-service-upsert",
  "cloudrun-service-get",
  "cloudrun-service-delete",
  "cloudrun-probe-invoke",
  // hub#93 — READ every per-site Run subnet of a cell (`dy-cell-<region>-run-s*`), so the cell
  // teardown finds them all, orphans included. The subnet ops above also gained a SITE form.
  "gcp-subnets-list",
  // planning/49 §8 + hub#93 — the edge-gate Workers route for ONE exact session host in the agency's
  // own zone. The agency site delete removes it after the session service is gone.
  "workers-route-upsert",
  "workers-route-delete",
  // planning/49 Phase 3 (I4) — deploy the cell's session edge gate: THIS Worker's own embedded gate script,
  // as `dy-gate-<project>-<region>`, with the cell's session secret. Never takes over a script without the
  // gate's marker line.
  "edge-gate-deploy",
  // hub#93 §1 "Quota", §6 — READ the agency project's live SUBNETWORKS usage and limit, which the
  // per-site Run slot allocator checks just before it allocates (the quota is per project).
  "gcp-project-quota-get",
  // hub#58 / planning/51 — manage syd through its Worker. READ one tunnel's ingress config (so a writer
  // keeps the rules it does not own), and SNAPSHOT one cell node's boot disk (the revert point before
  // a reboot). Neither changes a running resource.
  "cf-tunnel-get",
  "gcp-disk-snapshot-create",
  // hub#58 review finding 4: STOP one cell node and take its service account off (it can only remove
  // one, never attach one), so its startup-script can be set without iam.serviceAccounts.actAs.
  "gcp-instance-remove-service-account",
  // planning/47 decision G — READ one tunnel's connector token, so the CURRENT gateway.sh can be
  // published on a saga-built cell's gateway (which runs the connector). app binds it to the
  // account's recorded Cell.tunnelId.
  "cf-tunnel-token-get",
  // planning/47 review M1/M2 — READ-ONLY: the hash a set-metadata would write (no write), and one
  // tunnel's connectors (their origin IPs), for the pre-reboot checks.
  "gcp-instance-metadata-diff",
  "cf-tunnel-connections-get",
  // hub#340 (boot-state design §5.3) — the GUARDED boot-pin write of a release: writes a node's new
  // startup-script only when every readonly line other than the two bundle lines stays byte-identical.
  "gcp-instance-startup-script-pin",
  // agency-orchestrator#208 — READ a node's attached disks and the regional disk quota (both READ-ONLY);
  // GROW one attached disk in place, after an in-op quota recheck. Never shrinks.
  "gcp-instance-disks-get",
  "gcp-disk-quota-get",
  "gcp-disk-resize",
  // hub#1253 (planning/gateway-rebuild-cutover.md §4) — move ONE reserved external address from a cell's old
  // gateway VM to its replacement, then stop the old VM. Bound to one address and two instances of the key's
  // own project; `compareOnly` reads and tests permissions and writes nothing.
  "gcp-gateway-address-move",
  // hub#43 — agency-owned media. READ one media bucket and the keys minted for it; MINT one bucket-scoped
  // key and stage it straight onto the site's file node (no answer to the platform carries it); DELETE one such key.
  "r2-media-buckets",
  "r2-media-state",
  "r2-site-key-install",
  "r2-site-key-revoke",
  // hub#222 — media soft delete (actuate-media.ts): protect a media bucket's trash/, switch a site to Worker-mode
  // media (its credential goes Worker -> file node only), revoke its old R2 key, list and restore trash, and a
  // short-lived prefix-scoped R2 credential for a bulk offload engine.
  "media-bucket-protect",
  "media-site-credential-install",
  "media-site-key-revoke",
  "media-trash-list",
  "media-restore",
  "media-bulk-credential",
  // agency-orchestrator#67: a short-lived object-read-only R2 credential for one media bucket's live prefix and/or
  // trash/, for the platform backup runner (infra#132).
  "media-backup-read-credential",
  // agency-orchestrator#90: a short-lived Google Drive token from the agency's own service-account key, for the
  // backup runner's uploads to the agency's Shared Drive.
  "media-backup-drive-token",
  // agency-orchestrator#274 (doubleyoup#1520): the Worker-owned replacements of media-backup-drive-token. A
  // drive.readonly token; ONE new-file upload session (the writer key stays here); a guarded permanent delete with
  // the separate deleter key. media-backup-drive-token stays for the staged rollout and MUST be removed afterwards.
  "media-backup-drive-read-token",
  "media-backup-upload-session",
  "media-backup-delete",
  // agency-orchestrator#133 (hub#892): a presigned GET of one site's newest Tier-2 full archive in the Worker's own
  // S3_BUCKET, for the backup runner's copy to the agency's Shared Drive.
  "media-backup-full-archive-read",
  // agency-orchestrator#242 (hub#896): a short-lived restore token for one media bucket and one mode (add or replace),
  // for the backup runner's media restore through /media/sign-put and /media/replace.
  "media-restore-write-credential",
  // agency-orchestrator#169 (hub#986): read-only — the lock and lifecycle rules of one general R2 bucket in the
  // Worker's pinned account. Every Cloudflare call is a GET.
  "r2-bucket-rules-read",
  // agency-orchestrator#181 (hub#987): create the Worker's Tier-2 backup bucket (S3_BUCKET) when missing and set its
  // one owned WORM lock rule. It refuses the Tier-1 bucket.
  "backup-bucket-lock",
  // hub#476 / planning/58 §6 — self-hosted servers. Three SSH ops that log in with the agency's own key
  // (SELF_HOSTED_<N>_SSH_KEY) to a host key the agency pinned (SELF_HOSTED_<N>_HOST_KEY), and eight host-agent ops
  // that reach the server's host-agent over the cell's tunnel with sealed requests (HOST_AGENT_MASTER_KEY).
  "host-ssh-check",
  "host-bootstrap",
  "host-repair",
  "host-network-ensure",
  "host-vm-create",
  "host-vm-get",
  "host-vm-list",
  "host-vm-delete",
  "host-vm-restart",
  "host-vm-snapshot",
  "host-vm-set-boot-script",
  // hub#622 / planning/62 §9 — the self-hosted session tier. Three host-agent ops sealed like the ones above
  // (host-container-*), and three Cloudflare ops for the cell's host-mode gate and its routes (host-session-*).
  "host-container-upsert",
  "host-container-get",
  "host-container-delete",
  "host-session-gate-deploy",
  "host-session-route-upsert",
  "host-session-route-delete",
  // hub#817 / planning/65 §12 — a Playwright run on a GCP cell: one pwt-<slug> Cloud Run service per run.
  "cloudrun-pwt-upsert",
  "cloudrun-pwt-get",
  "cloudrun-pwt-delete",
] as const;
export type DispatchOp = (typeof DISPATCH_OPS)[number];

// The five canonical job keys, in the FIXED ascending-codepoint order the serializer
// emits them. Also the exact-key allowlist: a job with any other/missing key is rejected.
export const DISPATCH_JOB_KEYS = ["accountId", "nonce", "op", "params", "timestamp"] as const;

export interface DispatchJob {
  op: DispatchOp;
  /** The op's params object as the app's JSON.stringify output — opaque here until verified. */
  params: string;
  accountId: string;
  timestamp: string;
  nonce: string;
}

// How far the job's `timestamp` may be from "now" (either direction) and still be fresh.
//
// Replay protection is IMPLEMENTED via the single-use NonceStore Durable Object
// (src/nonce-store.ts), enforced in index.ts::handleActuate after this verification passes:
// each nonce actuates at most once, so a captured job cannot be replayed even within the
// window. This timestamp window is DEFENSE IN DEPTH alongside those single-use nonces —
// it bounds how long any captured job is even a candidate for replay, which in turn bounds
// how long the nonce store must retain each spent nonce (see nonce-store.ts::nonceExpiresAtMs).
export const FRESHNESS_WINDOW_SECONDS = 120;

// Byte-for-byte twin of the app's canonicalizeDispatchJob (see the header note).
export function canonicalizeDispatchJob(job: DispatchJob): string {
  const parts: string[] = [];
  for (const key of DISPATCH_JOB_KEYS) {
    const value = (job as unknown as Record<string, unknown>)[key];
    if (typeof value !== "string") {
      throw new Error(`dispatch job field "${key}" must be a string`);
    }
    parts.push(`${JSON.stringify(key)}:${JSON.stringify(value)}`);
  }
  return `{${parts.join(",")}}`;
}

// Ed25519 SPKI DER is a fixed 44-byte structure: a 12-byte prefix followed by the raw
// 32-byte public key. We import the RAW key (universally supported by Web Crypto) rather
// than depend on "spki" import in workerd. This prefix is the standard OID header for an
// Ed25519 SubjectPublicKeyInfo; a key that doesn't start with it isn't an Ed25519 SPKI.
const ED25519_SPKI_PREFIX_HEX = "302a300506032b6570032100";

/**
 * Parse an SPKI-PEM ed25519 public key into the raw 32 bytes, or return null if it is not
 * a well-formed ed25519 SPKI (fail closed — never guess).
 */
function ed25519RawPublicKeyFromSpkiPem(pem: string): Uint8Array | null {
  const base64Body = pem
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  let der: Uint8Array;
  try {
    der = Uint8Array.from(atob(base64Body), (char) => char.charCodeAt(0));
  } catch {
    return null;
  }
  if (der.length !== 44) return null;

  let prefixHex = "";
  for (let i = 0; i < 12; i++) prefixHex += der[i].toString(16).padStart(2, "0");
  if (prefixHex !== ED25519_SPKI_PREFIX_HEX) return null;

  return der.subarray(12);
}

/** Discriminated verification outcome. `reason` is a short, non-secret code for logging. */
export type VerifyResult =
  | { ok: true; job: DispatchJob }
  | { ok: false; reason: string };

/**
 * Validate an untrusted inbound job object into a typed DispatchJob, rejecting a job that
 * is missing a field, carries an extra field, or has a non-string value. Rejecting EXTRA
 * keys keeps the verified canonical bytes unambiguous (the signature only covers the five
 * canonical fields).
 */
function coerceJob(raw: unknown): DispatchJob | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== DISPATCH_JOB_KEYS.length) return null;
  for (const key of DISPATCH_JOB_KEYS) {
    if (typeof obj[key] !== "string") return null;
  }
  return {
    op: obj.op as DispatchOp,
    params: obj.params as string,
    accountId: obj.accountId as string,
    timestamp: obj.timestamp as string,
    nonce: obj.nonce as string,
  };
}

/**
 * Verify an inbound {job, signature} against the agency's public key. Fails CLOSED on:
 *   - a missing/malformed public key (can't verify => reject),
 *   - a malformed job (wrong/missing/extra fields, non-string values),
 *   - an `op` not on the allowlist,
 *   - a timestamp outside the ±FRESHNESS_WINDOW_SECONDS window (or unparseable),
 *   - a bad base64 signature,
 *   - a signature that doesn't verify over the canonical bytes.
 * Only { ok: true } means the caller may go on to parse `params` and actuate.
 *
 * `nowMs` and `freshnessWindowSeconds` are injectable for testing; they default to real
 * time and the standing window.
 */
export async function verifyDispatch(input: {
  rawJob: unknown;
  signatureB64: unknown;
  publicKeyPem: string | undefined;
  nowMs?: number;
  freshnessWindowSeconds?: number;
}): Promise<VerifyResult> {
  const { rawJob, signatureB64, publicKeyPem } = input;
  const nowMs = input.nowMs ?? Date.now();
  const windowSeconds = input.freshnessWindowSeconds ?? FRESHNESS_WINDOW_SECONDS;

  if (!publicKeyPem) {
    return { ok: false, reason: "signing public key not configured" };
  }
  if (typeof signatureB64 !== "string" || !signatureB64) {
    return { ok: false, reason: "missing signature" };
  }

  const job = coerceJob(rawJob);
  if (!job) {
    return { ok: false, reason: "malformed job (expected exactly the five string fields)" };
  }
  if (!DISPATCH_OPS.includes(job.op)) {
    return { ok: false, reason: `op "${job.op}" is not allowlisted` };
  }

  const jobMs = Date.parse(job.timestamp);
  if (!Number.isFinite(jobMs)) {
    return { ok: false, reason: "unparseable timestamp" };
  }
  if (Math.abs(nowMs - jobMs) > windowSeconds * 1000) {
    return { ok: false, reason: "timestamp outside freshness window" };
  }

  const rawKey = ed25519RawPublicKeyFromSpkiPem(publicKeyPem);
  if (!rawKey) {
    return { ok: false, reason: "signing public key is not a valid ed25519 SPKI PEM" };
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = Uint8Array.from(atob(signatureB64), (char) => char.charCodeAt(0));
  } catch {
    return { ok: false, reason: "signature is not valid base64" };
  }

  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    return { ok: false, reason: "could not import signing public key" };
  }

  const canonical = canonicalizeDispatchJob(job);
  // Wrap the verify: a throw (e.g. a malformed key/signature the importKey didn't catch, or
  // a runtime crypto error) must surface as a fail-closed {ok:false, reason} — the module's
  // uniform contract — NOT propagate out as a 500. Either way, nothing is actuated.
  let verified: boolean;
  try {
    verified = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      signatureBytes,
      new TextEncoder().encode(canonical),
    );
  } catch {
    return { ok: false, reason: "signature verify error" };
  }
  if (!verified) {
    return { ok: false, reason: "signature does not verify" };
  }

  return { ok: true, job };
}

/** Read the configured signing public key from the Worker env. */
export function signingPublicKey(env: Env): string | undefined {
  return env.DY_SIGNING_PUBLIC_KEY;
}
