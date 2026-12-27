// Direction-B signed-dispatch tests (agency Worker side).
//
// The security-critical assertion is the CROSS-SIDE round trip: a job signed with the
// SAME ed25519 scheme + public-key encoding our control-plane app uses (ed25519 over the
// canonical UTF-8 bytes; the public key exported as SPKI PEM, exactly what onboarding
// stores on Account.signingKeyPublic) MUST verify with the Worker's verifyDispatch — and
// every negative case (tampered job, wrong key, stale timestamp, disallowed op) MUST fail
// closed. Plus the /actuate route itself: an unverified request must actuate NOTHING (no
// fetch to Cloudflare), and the op registry must route each op to its own validator +
// actuator using ONLY the agency's own credential for that op.
//
// This test stays Worker-native (Web Crypto only, no node:crypto/Buffer) so the Worker
// repo keeps its "fetch + Web Crypto only, no nodejs_compat" guarantee. Web Crypto's
// ed25519 sign produces the identical signature scheme as the app's Node crypto.sign
// over the identical canonical bytes, so this is a faithful app->Worker round trip.

import { describe, it, expect, vi, afterEach, beforeAll } from "vitest";
// hub#93 twin-block pin: the Worker's own params source as text (Vite's `?raw`), so the check stays
// Worker-native — no node:fs, and the hash below is Web Crypto.
import dispatchParamsSource from "../src/dispatch-params.ts?raw";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import {
  type DispatchJob,
  canonicalizeDispatchJob,
  verifyDispatch,
} from "../src/dispatch-verify.js";
import {
  CACHE_PURGE_MODES,
  isValidR2BucketName,
  validateProvisionR2Params,
  validateDnsRecordUpsertParams,
  validateDnsRecordGetParams,
  validateCachePurgeParams,
  validateCfTunnelCreateParams,
  validateCfTunnelConfigParams,
  validateCfTunnelDeleteParams,
  validateDnsRecordDeleteParams,
  validateWpCliParams,
  validateDbExportParams,
  validateDbImportParams,
  validateGcpInstanceCreateParams,
  validateGcpNetworkCreateParams,
  validateGcpFirewallCreateParams,
  validateGcpAddressCreateParams,
  validateGcpRouterNatCreateParams,
  validateGcpFirewallGetParams,
  validateGcpRouterGetParams,
  validateGcpInstancesListParams,
  validateGcpInstanceDeleteParams,
  validateGcpAddressDeleteParams,
  validateGcpFirewallDeleteParams,
  validateGcpRouterDeleteParams,
  validateGcpNetworkDeleteParams,
  validateGcpInstanceSetMetadataParams,
  validateGcpInstanceRestartParams,
  validateProvisionSshKeysParams,
  validateGcpInstanceGetParams,
  validateGcpSubnetCreateParams,
  validateGcpSubnetGetParams,
  validateGcpSubnetDeleteParams,
  validateCloudRunServiceUpsertParams,
  validateCloudRunServiceGetParams,
  validateCloudRunServiceDeleteParams,
  validateCloudRunProbeInvokeParams,
  CLOUD_RUN_PROBE_IMAGE,
  CLOUD_RUN_PROBE_SERVICE_NAME,
  SESSION_IMAGE_NAMES,
  siteSessionNfsPathsFor,
  siteSessionReadOnlyNfsPathsFor,
  splitCloudRunSessionServiceName,
  isSiteSlug,
  isReservedSlotSlug,
  derivedSlotNameFor,
  CLOUD_RUN_SESSION_SERVICE_PREFIXES,
  siteStagingDatabaseNameFor,
  PMA_STAGING_SERVER_ENV_NAMES,
  validateGcpSubnetsListParams,
  validateGcpProjectQuotaGetParams,
  GCP_PROJECT_QUOTA_METRIC,
  validateWorkersRouteUpsertParams,
  validateWorkersRouteDeleteParams,
  validateEdgeGateDeployParams,
  SESSION_KEY_VERSION_MAX,
  isSiteRunSlot,
  siteRunSubnetCidrForSlot,
  cellSiteRunSubnetNameFor,
  isSiteRunSubnetNameForSlot,
  siteRunSlotFromSubnetName,
  siteSubnetDescriptionFor,
  siteSlugFromSubnetDescription,
  cellSessionsFirewallRuleFor,
  workersRoutePatternFor,
  edgeGateScriptNameFor,
  EDGE_GATE_SCRIPT_NAME_MAX_LENGTH,
  siteRunSlotFromPrefixedSubnetName,
  subnetsListNamePrefix,
  SITE_RUN_SUPERNET_CIDR,
  validateCacheRuleUpsertParams,
  validateTrackingParamRuleUpsertParams,
  validateWafRuleUpsertParams,
  edgeCacheZoneFromHostSuffix,
  GCP_FIREWALL_PROTOCOLS,
  GCP_METADATA_KEYS,
} from "../src/dispatch-params.js";
import {
  CLOUDFLARE_MANAGED_RULESET_ID,
  MANAGED_RULESET_RULE_DESCRIPTION,
  WAF_COUNTRY_BLOCK_DESCRIPTION,
  WAF_EXEC_SKIP_DESCRIPTION,
  WAF_EXPRESSION_MAX_LENGTH,
  WAF_FRONTEND_GEO_DESCRIPTION,
  WAF_LOGIN_GATE_DESCRIPTION,
  WAF_MANAGED_PHASE,
  WAF_PHASE,
  WAF_RULE_DESCRIPTIONS,
  WAF_UNKNOWN_PLAN_RULE_CAP,
  WAF_WPADMIN_GEO_DESCRIPTION,
  buildEdgeWafRules,
  buildManagedRulesetExecuteRule,
  edgeWafRulesInOrder,
  normalizeWafCountryCodes,
  planSupportsManagedRuleset,
  wafCountryBlockExpression,
  wafCustomRuleCapForPlan,
  wafExecSkipExpression,
  wafFrontendGeoExpression,
  wafLoginGateExpression,
  wafRuleDrifted,
  wafWpAdminGeoExpression,
  type WafRule,
  type WafRuleInput,
} from "../src/edge-waf-rule.js";
import {
  EDGE_CACHE_BYPASS_RULE_DESCRIPTION,
  EDGE_CACHE_RULE_DESCRIPTION,
  buildEdgeCacheRules,
  clampEdgeCacheTtl,
  edgeCacheRuleDrifted,
  edgeCacheRulesInOrder,
  jsonValuesEqual,
  TRACKING_EXCLUDED_HOSTS_MAX,
  TRACKING_EXCLUDED_HOSTS_MAX_CHARS,
  TRACKING_EXPRESSION_MAX_LENGTH,
  TRACKING_QUERY_PARAMETERS,
  TRACKING_QUERY_PARAMETER_PREFIXES,
  TRACKING_RULE_DESCRIPTIONS,
  applyTrackingParamRules,
  buildTrackingParamRules,
  trackingExcludedHostsChars,
  trackingParameterTests,
  trackingParamRulesSwitchOffOrder,
  trackingParamRulesWriteOrder,
  trackingPhaseBudgetRefusal,
  trackingPhaseRuleBudget,
  trackingRuleDrifted,
  type ListedPhaseRule,
  type TrackingParamRule,
  type TrackingParamRuleSet,
  type TrackingParamZoneAccess,
} from "../src/edge-cache-rule.js";
import { DISPATCH_OP_REGISTRY, parseDispatchParams } from "../src/ops.js";
import {
  actuateCfTunnelConfig,
  buildDbExportScript,
  buildDbImportScript,
  METADATA_PLACEHOLDER_NAMES,
  PLACEHOLDER_VALUES_SAFE_TO_ECHO,
  mergeMetadataItems,
  substituteMetadataPlaceholders,
  cloudRunProbeInvokeTuning,
  DNS_GUARDED_LEASE_TTL_MS,
  DNS_GUARDED_REQUEST_TIMEOUT_MS,
  dnsRecordLeaseInstanceName,
} from "../src/actuate.js";
import { GOOGLE_SCOPE_CLOUD_PLATFORM } from "../src/validators.js";

// ── Web-Crypto helpers (no Node APIs) ───────────────────────────────────────────────
function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

interface TestKeypair {
  publicKeyPem: string;
  privateKey: CryptoKey;
}

async function makeKeypair(): Promise<TestKeypair> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", kp.publicKey)) as ArrayBuffer);
  // SPKI PEM — exactly the encoding onboarding stores (line-wrapping is irrelevant; the
  // Worker strips all whitespace before decoding).
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(spki)}\n-----END PUBLIC KEY-----\n`;
  return { publicKeyPem, privateKey: kp.privateKey };
}

// Sign EXACTLY as app/src/server/services/agency-dispatch-signing.ts::signDispatchJob does:
// ed25519 over the canonical UTF-8 bytes, base64. Signing over the Worker's
// canonicalizeDispatchJob is legitimate because the test also asserts that output equals
// the pinned EXPECTED_CANONICAL that the app side is independently pinned to.
async function signAsApp(job: DispatchJob, privateKey: CryptoKey): Promise<string> {
  const canonical = canonicalizeDispatchJob(job);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(canonical)),
  );
  return bytesToBase64(sig);
}

// A fixed job so the canonical-bytes assertion below is stable. FREEZE_MS is this job's
// own timestamp, used as `nowMs` so the freshness window passes deterministically.
const FREEZE_MS = Date.parse("2026-09-05T00:00:00.000Z");
const R2_PARAMS = { bucketName: "dy-agency-proof-abc123" };
function sampleJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return {
    op: "provision-r2",
    // The app sets params = JSON.stringify(<op params object>) — mirror that exactly.
    params: JSON.stringify(R2_PARAMS),
    accountId: "acct_test_1",
    timestamp: "2026-09-05T00:00:00.000Z",
    nonce: "0123456789abcdef0123456789abcdef",
    ...overrides,
  };
}

// A dns-record-upsert job (all-string params, the signed-job convention).
const DNS_PARAMS = {
  zone: "jasonhulme.com",
  type: "TXT",
  name: "_dy-dirb-proof.jasonhulme.com",
  content: "dy-dirb-proof-abc123",
  proxied: "false",
  ttl: "1",
};
function dnsJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "dns-record-upsert",
    params: JSON.stringify(DNS_PARAMS),
    nonce: "fedcba9876543210fedcba9876543210",
    ...overrides,
  });
}

// A cache-purge job — a SAFE targeted (files) purge of one in-zone URL by default.
const CACHE_PARAMS = {
  zone: "doubleyoup.com",
  mode: "files",
  files: ["https://doubleyoup.com/_dy-dirb-proof-cache"],
};
function cachePurgeJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "cache-purge",
    params: JSON.stringify(CACHE_PARAMS),
    nonce: "aa55aa55aa55aa55aa55aa55aa55aa55",
    ...overrides,
  });
}

// A cache-rule-upsert job — the edge page-cache rule for an agency zone's production hosts.
const CACHE_RULE_PARAMS = { hostSuffix: "-production.example.com", edgeTtlSeconds: 600, enabled: true };
function cacheRuleJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "cache-rule-upsert",
    params: JSON.stringify(CACHE_RULE_PARAMS),
    nonce: "ab12ab12ab12ab12ab12ab12ab12ab12",
    ...overrides,
  });
}

// A tracking-param-rule-upsert job — the three tracking-parameter Transform Rules for an agency zone.
const TRACKING_RULE_PARAMS = {
  hostSuffix: "-production.example.com",
  excludedHosts: [] as string[],
  enabled: true,
  onlyIfPresent: false,
};
function trackingRuleJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "tracking-param-rule-upsert",
    params: JSON.stringify(TRACKING_RULE_PARAMS),
    nonce: "ac34ac34ac34ac34ac34ac34ac34ac34",
    ...overrides,
  });
}

// A waf-rule-upsert job — the edge-defense baseline for an agency zone: the zone, two host lists inside
// it and the Managed Ruleset switch. The country lists are Worker constants and never travel.
const WAF_RULE_PARAMS = {
  zone: "example.com",
  enabled: true,
  excludedHosts: ["cell-x.example.com", "host.example.com"],
  agentHosts: ["cell-x.example.com"],
  includeManagedRuleset: true,
};
function wafRuleJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "waf-rule-upsert",
    params: JSON.stringify(WAF_RULE_PARAMS),
    nonce: "cd34cd34cd34cd34cd34cd34cd34cd34",
    ...overrides,
  });
}

// THE LIVE syd RULES, copied verbatim from doubleyoup.com's http_request_firewall_custom phase
// (re-read 2026-10-07). For syd-equivalent hosts the builder renders the country block byte-for-byte
// and differs from the other four ONLY in the four deliberate ways pinned below.
const SYD_LIVE_LOGIN_GATE_EXPRESSION =
  '(http.request.uri.path eq "/wp-login.php") or (starts_with(http.request.uri.path, "/wp-admin/") and not (http.request.uri.path eq "/wp-admin/admin-ajax.php") and not (http.cookie contains "wordpress_logged_in_"))';
const SYD_LIVE_COUNTRY_BLOCK_EXPRESSION = 'ip.geoip.country in {"RU" "CN" "KP"}';
const SYD_LIVE_WPADMIN_GEO_EXPRESSION =
  '(http.request.uri.path contains "/wp-admin" or http.request.uri.path eq "/wp-login.php") and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN"})';
const SYD_LIVE_FRONTEND_GEO_EXPRESSION =
  'not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN"}) and not (cf.verified_bot_category eq "Search Engine Crawler") and not (http.host in {"app.doubleyoup.com" "status.doubleyoup.com" "media.doubleyoup.com" "host.doubleyoup.com" "cell-syd.doubleyoup.com"})';
// hub#997: the category clause that replaced the live one. Everything else in the front-end rule is
// unchanged, so the new expression is the live text with this one clause swapped.
const SYD_LIVE_CATEGORY_CLAUSE = 'and not (cf.verified_bot_category eq "Search Engine Crawler")';
const AI_EXEMPT_CATEGORY_CLAUSE = 'and not (cf.verified_bot_category in {"Search Engine Crawler" "AI Assistant" "AI Search"})';
// The live front-end text with the new category clause (and no media clause).
function sydFrontendGeoWithAiCategories(): string {
  return SYD_LIVE_FRONTEND_GEO_EXPRESSION.replace(SYD_LIVE_CATEGORY_CLAUSE, AI_EXEMPT_CATEGORY_CLAUSE);
}
const SYD_LIVE_EXEC_SKIP_EXPRESSION =
  '(http.host eq "cell-syd.doubleyoup.com" and starts_with(http.request.uri.path, "/exec"))';
const SYD_LIVE_EXEC_SKIP_DESCRIPTION = "skip managed WAF for cell-agent exec (internal bearer-authed endpoint)";
// Deliberate change 3 (review H1, 2026-10-07): the agent skip covers EVERY path on the agent hosts.
const EXPECTED_SYD_AGENT_SKIP_EXPRESSION = '(http.host in {"cell-syd.doubleyoup.com"})';

// The live login gate text after the two deliberate changes to it: doubleyoup#759 drops the forgeable
// logged-in cookie exemption, and doubleyoup#881 widens the admin-ajax.php exemption to the exact-path set.
function syd_live_login_gate_without_cookie_and_with_exempt_paths(): string {
  return SYD_LIVE_LOGIN_GATE_EXPRESSION.replace(' and not (http.cookie contains "wordpress_logged_in_"))', ")").replace(
    'not (http.request.uri.path eq "/wp-admin/admin-ajax.php")',
    'not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"})',
  );
}

// NOTE the two prefixes differ ON PURPOSE and must stay different: the geo rule uses "/wp-admin"
// (no trailing slash) so bare `/wp-admin` is caught, the login gate uses "/wp-admin/" (with)
// because the bare path is only a 301 into the area it already gates. See the builder's comments.
const EXPECTED_WPADMIN_GEO_EXPRESSION =
  '(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ' +
  'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}) ' +
  'and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN"})';

// A wp-cli job — a SAFE read-only command (option get siteurl) by default.
const WP_CLI_PARAMS = {
  docroot: "/var/www/example",
  args: ["option", "get", "siteurl"],
};
function wpCliJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "wp-cli",
    params: JSON.stringify(WP_CLI_PARAMS),
    nonce: "bb66bb66bb66bb66bb66bb66bb66bb66",
    ...overrides,
  });
}

// A db-export job — the orchestrator-generated object key for a real storage-tier dogfood site.
const DB_EXPORT_PARAMS = {
  docroot: "/sites/geelongns/public",
  objectKey: "db-exports/geelongns-2026-09-07t01-02-03z.sql",
};
function dbExportJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "db-export",
    params: JSON.stringify(DB_EXPORT_PARAMS),
    nonce: "cc77cc77cc77cc77cc77cc77cc77cc77",
    ...overrides,
  });
}

// A db-import job — the caller names an EXISTING dump (same object-key grammar as db-export).
const DB_IMPORT_PARAMS = {
  docroot: "/sites/geelongns/public",
  objectKey: "db-exports/geelongns-2026-09-07t01-02-03z.sql",
};
function dbImportJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "db-import",
    params: JSON.stringify(DB_IMPORT_PARAMS),
    nonce: "dd88dd88dd88dd88dd88dd88dd88dd88",
    ...overrides,
  });
}

// A provision-ssh-keys job — declare the FULL authorized-key set for a storage-tier dogfood site
// (planning/39). The gateway cell-agent writes them; nothing sensitive comes back.
// agency-orchestrator#22: the job carries app's push number and names the gateway of the site's own cell.
const SSH_KEYS_GATEWAY_URL = "https://cell-region-gw.example.test";
const SSH_KEYS_GATEWAY_TOKEN = "0123456789abcdef".repeat(4);
const SSH_KEYS_JOB_PARAMS = {
  project: "dy-agency-proof",
  slug: "geelongns",
  authorizedKeys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample000000000000000000000000000000000 dev@laptop"],
  generation: 42,
  gatewayAgentUrl: SSH_KEYS_GATEWAY_URL,
  gatewayAgentToken: SSH_KEYS_GATEWAY_TOKEN,
};
function sshKeysJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "provision-ssh-keys",
    params: JSON.stringify(SSH_KEYS_JOB_PARAMS),
    nonce: "ee99ee99ee99ee99ee99ee99ee99ee99",
    ...overrides,
  });
}

// A gcp-instance-create job — a throwaway proof VM in the agency's own project (Sydney zone).
const GCP_INSTANCE_PARAMS = {
  project: "dy-agency-proof",
  zone: "australia-southeast1-a",
  name: "dy-dirb-proof-vm",
  machineType: "e2-small",
};
function gcpInstanceCreateJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-instance-create",
    params: JSON.stringify(GCP_INSTANCE_PARAMS),
    nonce: "ee99ee99ee99ee99ee99ee99ee99ee99",
    ...overrides,
  });
}

// The cell-infra ops (planning/34 phase 2), all in the same agency project as the proof VM.
// A gcp-network-create job — a cell's dedicated custom-mode VPC + its one regional subnet.
const GCP_NETWORK_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  networkName: "dy-cell-australia-southeast1",
  subnetName: "dy-cell-australia-southeast1-subnet",
  ipCidr: "10.20.0.0/24",
};
function gcpNetworkCreateJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-network-create",
    params: JSON.stringify(GCP_NETWORK_PARAMS),
    nonce: "11aa11aa11aa11aa11aa11aa11aa11aa",
    ...overrides,
  });
}

// A gcp-firewall-create job — the gateway's public tcp:22 rule (hardened sshd + fail2ban behind it).
const GCP_FIREWALL_PARAMS = {
  project: "dy-agency-proof",
  networkName: "dy-cell-australia-southeast1",
  ruleName: "dy-cell-allow-gateway-ssh",
  allowed: [{ protocol: "tcp", ports: ["22"] }],
  sourceRanges: ["0.0.0.0/0"],
  targetTags: ["dy-gateway"],
};
function gcpFirewallCreateJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-firewall-create",
    params: JSON.stringify(GCP_FIREWALL_PARAMS),
    nonce: "22bb22bb22bb22bb22bb22bb22bb22bb",
    ...overrides,
  });
}

// A gcp-address-create job — the gateway's reserved static external IP.
const GCP_ADDRESS_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  addressName: "dy-cell-gateway-ip",
};
function gcpAddressCreateJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-address-create",
    params: JSON.stringify(GCP_ADDRESS_PARAMS),
    nonce: "33cc33cc33cc33cc33cc33cc33cc33cc",
    ...overrides,
  });
}

// A gcp-router-nat-create job — the cell's Cloud Router + inline NAT (egress for the private VMs).
const GCP_ROUTER_NAT_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  networkName: "dy-cell-australia-southeast1",
  routerName: "dy-cell-australia-southeast1-router",
  natName: "dy-cell-australia-southeast1-nat",
};
function gcpRouterNatCreateJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-router-nat-create",
    params: JSON.stringify(GCP_ROUTER_NAT_PARAMS),
    nonce: "44dd44dd44dd44dd44dd44dd44dd44dd",
    ...overrides,
  });
}

// A gcp-firewall-get job — READ-BACK a cell firewall rule on resume (finding 1 verification). Global,
// so no region.
const GCP_FIREWALL_GET_PARAMS = {
  project: "dy-agency-proof",
  ruleName: "dy-cell-australia-southeast1-gw-ssh",
};
function gcpFirewallGetJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-firewall-get",
    params: JSON.stringify(GCP_FIREWALL_GET_PARAMS),
    nonce: "55ee55ee55ee55ee55ee55ee55ee55ee",
    ...overrides,
  });
}

// A gcp-router-get job — READ-BACK a cell Cloud Router (and its NAT config names) on resume.
const GCP_ROUTER_GET_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  routerName: "dy-cell-australia-southeast1-router",
};
function gcpRouterGetJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-router-get",
    params: JSON.stringify(GCP_ROUTER_GET_PARAMS),
    nonce: "66ff66ff66ff66ff66ff66ff66ff66ff",
    ...overrides,
  });
}

// A gcp-instances-list job — READ-ONLY zone discovery: list the cell's VMs by name prefix on resume.
const GCP_INSTANCES_LIST_PARAMS = {
  project: "dy-agency-proof",
  namePrefix: "dy-",
};
function gcpInstancesListJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-instances-list",
    params: JSON.stringify(GCP_INSTANCES_LIST_PARAMS),
    nonce: "77aa77aa77aa77aa77aa77aa77aa77aa",
    ...overrides,
  });
}

// ── planning/49 ephemeral compute job fixtures ────────────────────────────────────────────────
// A gcp-instance-get job — READ one node's in-VPC private IPv4 (Phase 1: cell coordinates become facts).
const GCP_INSTANCE_GET_PARAMS = {
  project: "dy-agency-proof",
  zone: "australia-southeast1-a",
  name: "dy-file-australia-southeast1-1",
};
function gcpInstanceGetJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-instance-get",
    params: JSON.stringify(GCP_INSTANCE_GET_PARAMS),
    nonce: "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
    ...overrides,
  });
}

// planning/49 Phase 2 — the Cloud Run subnet, the Cloud Run service and the premise probe.
const GCP_SUBNET_CREATE_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  networkName: "dy-cell-australia-southeast1",
  subnetName: "dy-cell-australia-southeast1-run",
  ipCidr: "10.20.4.0/24",
};
const GCP_SUBNET_REF_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  subnetName: "dy-cell-australia-southeast1-run",
};
/** A terminal session service — the shape Phase 3 deploys. REFUSED for now: the upsert is probe-only until M4. */
const CLOUD_RUN_SESSION_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  serviceName: "term-docs-892769",
  image: "australia-southeast1-docker.pkg.dev/doubleyoup/dy-run-public/dy-run-terminal@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  runServiceAccount: "dy-run@dy-agency-proof.iam.gserviceaccount.com",
  network: "dy-cell-australia-southeast1",
  subnet: "dy-cell-australia-southeast1-run",
  cpu: "1",
  memory: "2Gi",
  maxInstances: 1,
};
// The pinned session image for a service name: the platform's public repo plus the image name of its
// prefix (planning/49 §4.5).
const SESSION_IMAGE_REPO_FOR_TESTS = "australia-southeast1-docker.pkg.dev/doubleyoup/dy-run-public";
function sessionImageFor(serviceName: string) {
  const prefix = serviceName.split("-")[0];
  let imageName = "dy-run-terminal";
  if (prefix === "pma" || prefix === "spma") {
    imageName = "dy-run-pma";
  }
  if (prefix === "staging" || prefix === "dev1" || prefix === "dev2" || prefix === "dev3") {
    imageName = "dy-run-wp";
  }
  return `${SESSION_IMAGE_REPO_FOR_TESTS}/${imageName}@sha256:` + "a".repeat(64);
}

/** The premise probe: the stock image, two targets, and nothing else. */
const CLOUD_RUN_PROBE_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  serviceName: "dy-run-probe",
  image: "docker.io/library/python@sha256:2b4f19dae3a777dfc3b76730bda1e82e1f66ab2a2686fa93ca78edbfb4f04ffe",
  runServiceAccount: "dy-run@dy-agency-proof.iam.gserviceaccount.com",
  network: "dy-cell-australia-southeast1",
  subnet: "dy-cell-australia-southeast1-run",
  cpu: "1",
  memory: "512Mi",
  maxInstances: 1,
  probe: {
    tcpTargets: [
      { ip: "10.20.0.4", port: "2049" },
      { ip: "10.20.0.2", port: "3306" },
    ],
  },
};
const CLOUD_RUN_PROBE_REF_PARAMS = { project: "dy-agency-proof", region: "australia-southeast1", serviceName: "dy-run-probe" };

// hub#93 / issue #1177: the planning/49 twin block of src/dispatch-params.ts is pinned PER REPO.
// The app's src/server/services/agency-dispatch-params.ts block is a near-twin: both copies carry the
// reserved-slug gate (isReservedSlotSlug / derivedSlotNameFor), but the sessions firewall helpers and
// the terminal staging-config helpers are written differently in each repo. So the bytes, and the
// sha256 pins, DIFFER between the repos; each repo pins its OWN block (from this marker up to, not
// including, the next section rule after it). What must not drift is the ACCEPTED PARAMS SHAPES:
// test/twin-parity.test.ts runs both blocks over the same inputs and asserts the same verdicts.
const TWIN_BLOCK_START_MARKER = "// ── planning/49: the agency-side ephemeral-compute ops";
const TWIN_BLOCK_SHA256 = "65a148820797fb600fd9e2dc8865f7ac3dd5bfae01ed8ca852c2f970bf646472";

function planning49Job(op: DispatchJob["op"], params: unknown, nonce: string): DispatchJob {
  return sampleJob({ op, params: JSON.stringify(params), nonce });
}

// The TEARDOWN ops (planning/34 teardown) — the reverse of the cell-infra creates above, against the
// same cell in the same agency project. Every one is idempotent: Google's 404 = already gone = ok.
// A gcp-instance-delete job — remove ONE cell VM (the FIRST teardown step; everything else is in use
// while a VM lives).
const GCP_INSTANCE_DELETE_PARAMS = {
  project: "dy-agency-proof",
  zone: "australia-southeast1-a",
  name: "dy-web-australia-southeast1-1",
};
function gcpInstanceDeleteJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-instance-delete",
    params: JSON.stringify(GCP_INSTANCE_DELETE_PARAMS),
    nonce: "88bb88bb88bb88bb88bb88bb88bb88bb",
    ...overrides,
  });
}

// A gcp-address-delete job — release the gateway's reserved static external IP (after the VMs).
const GCP_ADDRESS_DELETE_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  addressName: "dy-cell-gateway-ip",
};
function gcpAddressDeleteJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-address-delete",
    params: JSON.stringify(GCP_ADDRESS_DELETE_PARAMS),
    nonce: "99cc99cc99cc99cc99cc99cc99cc99cc",
    ...overrides,
  });
}

// A gcp-firewall-delete job — remove one cell firewall rule (GLOBAL, so no region).
const GCP_FIREWALL_DELETE_PARAMS = {
  project: "dy-agency-proof",
  ruleName: "dy-cell-australia-southeast1-gw-ssh",
};
function gcpFirewallDeleteJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-firewall-delete",
    params: JSON.stringify(GCP_FIREWALL_DELETE_PARAMS),
    nonce: "aa11aa11aa11aa11aa11aa11aa11aa11",
    ...overrides,
  });
}

// A gcp-router-delete job — remove the cell's Cloud Router; its inline NAT goes with it.
const GCP_ROUTER_DELETE_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  routerName: "dy-cell-australia-southeast1-router",
};
function gcpRouterDeleteJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-router-delete",
    params: JSON.stringify(GCP_ROUTER_DELETE_PARAMS),
    nonce: "bb22bb22bb22bb22bb22bb22bb22bb22",
    ...overrides,
  });
}

// A gcp-network-delete job — remove the cell's VPC: the subnet FIRST, then the network.
const GCP_NETWORK_DELETE_PARAMS = {
  project: "dy-agency-proof",
  region: "australia-southeast1",
  networkName: "dy-cell-australia-southeast1",
  subnetName: "dy-cell-australia-southeast1-subnet",
};
function gcpNetworkDeleteJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-network-delete",
    params: JSON.stringify(GCP_NETWORK_DELETE_PARAMS),
    nonce: "cc33cc33cc33cc33cc33cc33cc33cc33",
    ...overrides,
  });
}

// The two in-place UPDATE ops (planning/47), against the same cell's FILE node. The boot script the
// platform renders carries PLACEHOLDERS for the agency's object-store values (the Worker fills them
// from its own S3_* secrets) and may carry real platform secrets of its own (the restic password
// line below stands in for one — a FIXTURE value, not a credential), which a detail string must
// never echo.
const FILE_NODE_BOOT_SCRIPT =
  "#!/bin/bash\n" +
  "readonly DY_T2_ACCESS_KEY_ID='@@DY_T2_S3_ACCESS_KEY_ID@@'\n" +
  "readonly DY_T2_SECRET_ACCESS_KEY='@@DY_T2_S3_SECRET_ACCESS_KEY@@'\n" +
  "readonly DY_T2_ENDPOINT='@@DY_T2_S3_ENDPOINT@@'\n" +
  "readonly DY_T2_BUCKET='@@DY_T2_S3_BUCKET@@'\n" +
  "readonly DY_T2_REGION='@@DY_T2_S3_REGION@@'\n" +
  // hub#64: Tier-1's bucket is its own placeholder. envWith() leaves S3_BACKUP_BUCKET unset, so this
  // one renders to the SAME bucket as Tier-2 — the fallback every existing agency stays on.
  "readonly DY_T1_BUCKET='@@DY_T1_S3_BUCKET@@'\n" +
  "readonly RESTIC_PASSWORD='fixture-restic-password-must-not-echo'\n";
// What the Worker writes to Google for FILE_NODE_BOOT_SCRIPT under envWith()'s S3_* fixture values.
const FILE_NODE_BOOT_SCRIPT_RENDERED =
  "#!/bin/bash\n" +
  "readonly DY_T2_ACCESS_KEY_ID='s3-akid-example'\n" +
  "readonly DY_T2_SECRET_ACCESS_KEY='s3-secret-example'\n" +
  "readonly DY_T2_ENDPOINT='https://acct123.r2.example.test'\n" +
  "readonly DY_T2_BUCKET='agency-backups'\n" +
  "readonly DY_T2_REGION='auto'\n" +
  "readonly DY_T1_BUCKET='agency-backups'\n" +
  "readonly RESTIC_PASSWORD='fixture-restic-password-must-not-echo'\n";
const GCP_SET_METADATA_PARAMS = {
  project: "dy-agency-proof",
  zone: "australia-southeast1-a",
  name: "dy-file-australia-southeast1-1",
  items: [{ key: "startup-script", value: FILE_NODE_BOOT_SCRIPT }],
};
function gcpSetMetadataJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-instance-set-metadata",
    params: JSON.stringify(GCP_SET_METADATA_PARAMS),
    nonce: "dd44dd44dd44dd44dd44dd44dd44dd44",
    ...overrides,
  });
}

// A gcp-instance-restart job — graceful stop then start of the file node, so the new script runs.
const GCP_RESTART_PARAMS = {
  project: "dy-agency-proof",
  zone: "australia-southeast1-a",
  name: "dy-file-australia-southeast1-1",
};
function gcpRestartJob(overrides: Partial<DispatchJob> = {}): DispatchJob {
  return sampleJob({
    op: "gcp-instance-restart",
    params: JSON.stringify(GCP_RESTART_PARAMS),
    nonce: "ee55ee55ee55ee55ee55ee55ee55ee55",
    ...overrides,
  });
}

// Build a REAL service-account key JSON with a freshly generated RSA key, so the actuator's RS256
// JWT-bearer mint runs for real (only the token + Compute HTTP calls are mocked). Mirrors the
// helper in validators.test.ts; kept local so this file stays self-contained.
async function makeServiceAccountKey(projectId: string): Promise<string> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer);
  const base64 = bytesToBase64(pkcs8);
  const pem = `-----BEGIN PRIVATE KEY-----\n${base64.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
  return JSON.stringify({
    type: "service_account",
    project_id: projectId,
    private_key: pem,
    client_email: `sa@${projectId}.iam.gserviceaccount.com`,
    token_uri: "https://oauth2.googleapis.com/token",
  });
}

/** Decode the claims segment of a JWT assertion (base64url, no padding) so a test can read `scope`. */
function jwtClaimsOf(assertion: string): Record<string, unknown> {
  const claimsSegment = assertion.split(".")[1];
  const padded = claimsSegment
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(claimsSegment.length / 4) * 4, "=");
  return JSON.parse(atob(padded)) as Record<string, unknown>;
}

// The ONE canonical byte-string both sides must agree on. This exact literal is also
// pinned in the app's agency-dispatch-signing.test.ts — if either canonicalizer drifts,
// one of the two tests breaks. Note the params value is the app's JSON.stringify output,
// re-escaped as a JSON string by the canonicalizer (hence the \" sequences).
const EXPECTED_CANONICAL =
  `{"accountId":"acct_test_1",` +
  `"nonce":"0123456789abcdef0123456789abcdef",` +
  `"op":"provision-r2",` +
  `"params":"{\\"bucketName\\":\\"dy-agency-proof-abc123\\"}",` +
  `"timestamp":"2026-09-05T00:00:00.000Z"}`;

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("canonicalization agrees with the app (byte-for-byte)", () => {
  it("produces the pinned canonical string", () => {
    expect(canonicalizeDispatchJob(sampleJob())).toBe(EXPECTED_CANONICAL);
  });

  it("treats params as an opaque string — nested JSON survives canonicalize + parse exactly", () => {
    // A params string with nested objects/arrays/unicode/escapes: the canonicalizer must
    // not touch it (no re-serialization), and JSON.parse on the Worker must yield the
    // identical structure the app stringified.
    const nested = { a: { b: [1, "two", { c: null }] }, unicode: "zéro — ✓", quote: 'say "hi"' };
    const paramsString = JSON.stringify(nested);
    const job = sampleJob({ params: paramsString });
    const canonical = canonicalizeDispatchJob(job);
    expect(canonical).toContain(`"params":${JSON.stringify(paramsString)}`);
    const parsed = parseDispatchParams(job.params);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.params).toEqual(nested);
  });
});

describe("verifyDispatch — cross-side round trip + negatives", () => {
  it("verifies a job signed the app way with the matching public key", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    const verdict = await verifyDispatch({
      rawJob: job,
      signatureB64: signature,
      publicKeyPem,
      nowMs: FREEZE_MS,
    });
    expect(verdict.ok).toBe(true);
    if (verdict.ok) expect(verdict.job.params).toBe(JSON.stringify(R2_PARAMS));
  });

  it("verifies a dns-record-upsert job whose params string carries nested JSON", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);

    const verdict = await verifyDispatch({ rawJob: job, signatureB64: signature, publicKeyPem, nowMs: FREEZE_MS });
    expect(verdict.ok).toBe(true);
    if (verdict.ok) {
      const parsed = parseDispatchParams(verdict.job.params);
      expect(parsed.ok && parsed.params).toEqual(DNS_PARAMS);
    }
  });

  it("rejects a tampered job (params swapped after signing)", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    const tampered = { ...job, params: JSON.stringify({ bucketName: "attacker-bucket" }) };
    const verdict = await verifyDispatch({
      rawJob: tampered,
      signatureB64: signature,
      publicKeyPem,
      nowMs: FREEZE_MS,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/does not verify/);
  });

  it("rejects a semantically-equal params string with different bytes (signature is over exact bytes)", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    // Same JSON meaning, one extra space: NOT the signed bytes => must fail.
    const respaced = { ...job, params: '{"bucketName": "dy-agency-proof-abc123"}' };
    const verdict = await verifyDispatch({ rawJob: respaced, signatureB64: signature, publicKeyPem, nowMs: FREEZE_MS });
    expect(verdict.ok).toBe(false);
  });

  it("rejects a signature made with a different key", async () => {
    const signer = await makeKeypair();
    const other = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, signer.privateKey);

    const verdict = await verifyDispatch({
      rawJob: job,
      signatureB64: signature,
      publicKeyPem: other.publicKeyPem,
      nowMs: FREEZE_MS,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/does not verify/);
  });

  it("rejects a stale timestamp (outside the freshness window)", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    // "now" is 10 minutes after the job's timestamp — well outside ±120s.
    const verdict = await verifyDispatch({
      rawJob: job,
      signatureB64: signature,
      publicKeyPem,
      nowMs: FREEZE_MS + 10 * 60 * 1000,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/freshness window/);
  });

  it("rejects a non-allowlisted op even when correctly signed", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    // A validly-signed job whose op is not allowlisted must still be refused.
    const job = { ...sampleJob(), op: "delete-everything" } as unknown as DispatchJob;
    const signature = await signAsApp(job, privateKey);

    const verdict = await verifyDispatch({
      rawJob: job,
      signatureB64: signature,
      publicKeyPem,
      nowMs: FREEZE_MS,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/not allowlisted/);
  });

  it("rejects a job with an extra field (exact-key allowlist)", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    const withExtra = { ...job, extra: "x" };
    const verdict = await verifyDispatch({
      rawJob: withExtra,
      signatureB64: signature,
      publicKeyPem,
      nowMs: FREEZE_MS,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/malformed job/);
  });

  it("rejects the OLD five-field schema (bucketName instead of params)", async () => {
    const { publicKeyPem, privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    const legacy = { op: job.op, bucketName: "dy-agency-proof-abc123", accountId: job.accountId, timestamp: job.timestamp, nonce: job.nonce };
    const verdict = await verifyDispatch({ rawJob: legacy, signatureB64: signature, publicKeyPem, nowMs: FREEZE_MS });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/malformed job/);
  });

  it("fails closed when no public key is configured", async () => {
    const { privateKey } = await makeKeypair();
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    const verdict = await verifyDispatch({
      rawJob: job,
      signatureB64: signature,
      publicKeyPem: undefined,
      nowMs: FREEZE_MS,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/not configured/);
  });
});

describe("per-op params validation (Worker side — twin of the app's rules)", () => {
  it("parseDispatchParams fails closed on a malformed params string", () => {
    expect(parseDispatchParams("{not json").ok).toBe(false);
    expect(parseDispatchParams("").ok).toBe(false);
    expect(parseDispatchParams('{"a":1}')).toEqual({ ok: true, params: { a: 1 } });
  });

  it("isValidR2BucketName enforces the R2 grammar", () => {
    expect(isValidR2BucketName("dy-agency-proof-abc123")).toBe(true);
    expect(isValidR2BucketName("abc")).toBe(true);
    expect(isValidR2BucketName("AB-upper")).toBe(false);
    expect(isValidR2BucketName("-leading")).toBe(false);
    expect(isValidR2BucketName("trailing-")).toBe(false);
    expect(isValidR2BucketName("ab")).toBe(false);
    expect(isValidR2BucketName("a".repeat(64))).toBe(false);
    expect(isValidR2BucketName("under_score")).toBe(false);
  });

  it("provision-r2: accepts a valid bucketName and returns ONLY the known key", () => {
    const verdict = validateProvisionR2Params({ bucketName: "dy-ok-bucket", extra: "ignored" });
    expect(verdict).toEqual({ ok: true, params: { bucketName: "dy-ok-bucket" } });
  });

  it("provision-r2: rejects a non-object, a missing name, and an invalid name", () => {
    expect(validateProvisionR2Params("dy-ok-bucket").ok).toBe(false);
    expect(validateProvisionR2Params(null).ok).toBe(false);
    expect(validateProvisionR2Params([]).ok).toBe(false);
    expect(validateProvisionR2Params({}).ok).toBe(false);
    expect(validateProvisionR2Params({ bucketName: "Bad_Name" }).ok).toBe(false);
    expect(validateProvisionR2Params({ bucketName: 42 }).ok).toBe(false);
  });

  it("dns-record-upsert: accepts valid params (TXT, A, wildcard CNAME, apex) and returns only known keys", () => {
    expect(validateDnsRecordUpsertParams({ ...DNS_PARAMS, extra: "x" })).toEqual({ ok: true, params: DNS_PARAMS });

    const apexA = { zone: "example.com", type: "A", name: "example.com", content: "203.0.113.10", proxied: "true", ttl: "1" };
    expect(validateDnsRecordUpsertParams(apexA).ok).toBe(true);

    const wildcard = { zone: "example.com", type: "CNAME", name: "*.example.com", content: "host.doubleyoup.com", proxied: "true", ttl: "300" };
    expect(validateDnsRecordUpsertParams(wildcard).ok).toBe(true);

    const aaaa = { zone: "example.com", type: "AAAA", name: "v6.example.com", content: "2001:db8::1", proxied: "false", ttl: "86400" };
    expect(validateDnsRecordUpsertParams(aaaa).ok).toBe(true);
  });

  it("dns-record-upsert: rejects bad input field by field", () => {
    const bad = (overrides: Record<string, unknown>) => validateDnsRecordUpsertParams({ ...DNS_PARAMS, ...overrides });

    expect(validateDnsRecordUpsertParams(null).ok).toBe(false);
    expect(validateDnsRecordUpsertParams("string").ok).toBe(false);
    // type outside the allowlist
    expect(bad({ type: "MX" }).ok).toBe(false);
    expect(bad({ type: "txt" }).ok).toBe(false); // case-sensitive allowlist
    expect(bad({ type: undefined }).ok).toBe(false);
    // zone
    expect(bad({ zone: "" }).ok).toBe(false);
    expect(bad({ zone: "Jasonhulme.com" }).ok).toBe(false); // uppercase
    expect(bad({ zone: "localhost" }).ok).toBe(false); // single label
    expect(bad({ zone: "*.jasonhulme.com" }).ok).toBe(false); // wildcard zone
    // name
    expect(bad({ name: "" }).ok).toBe(false);
    expect(bad({ name: "proof.other-zone.com" }).ok).toBe(false); // outside zone
    expect(bad({ name: "notjasonhulme.com" }).ok).toBe(false); // suffix trick
    expect(bad({ name: "bad host.jasonhulme.com" }).ok).toBe(false); // space
    expect(bad({ name: "-lead.jasonhulme.com" }).ok).toBe(false);
    // content
    expect(bad({ content: "" }).ok).toBe(false);
    expect(bad({ content: " padded " }).ok).toBe(false);
    expect(bad({ content: 123 }).ok).toBe(false);
    expect(bad({ content: "x".repeat(4097) }).ok).toBe(false);
    // proxied (must be the STRING "true"/"false")
    expect(bad({ proxied: true }).ok).toBe(false);
    expect(bad({ proxied: "yes" }).ok).toBe(false);
    expect(bad({ type: "TXT", proxied: "true" }).ok).toBe(false); // TXT can't be proxied
    // ttl (numeric string: 1 or 30..86400)
    expect(bad({ ttl: 1 }).ok).toBe(false);
    expect(bad({ ttl: "auto" }).ok).toBe(false);
    expect(bad({ ttl: "0" }).ok).toBe(false);
    expect(bad({ ttl: "5" }).ok).toBe(false);
    expect(bad({ ttl: "86401" }).ok).toBe(false);
    expect(bad({ ttl: "-1" }).ok).toBe(false);
    expect(bad({ ttl: "1.5" }).ok).toBe(false);
  });

  it("cf-tunnel-create: accepts a valid tunnelName and returns ONLY the known key", () => {
    expect(validateCfTunnelCreateParams({ tunnelName: "dy-cell-australia-southeast2", extra: "x" })).toEqual({
      ok: true,
      params: { tunnelName: "dy-cell-australia-southeast2" },
    });
  });

  it("cf-tunnel-create: rejects a non-object and a bad tunnelName", () => {
    expect(validateCfTunnelCreateParams(null).ok).toBe(false);
    expect(validateCfTunnelCreateParams("dy-cell").ok).toBe(false);
    expect(validateCfTunnelCreateParams({}).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: "" }).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: "UPPER" }).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: "-lead" }).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: "trail-" }).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: "has space" }).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: "a".repeat(64) }).ok).toBe(false);
    expect(validateCfTunnelCreateParams({ tunnelName: 42 }).ok).toBe(false);
  });

  it("cf-tunnel-config: accepts valid ingress and returns only known keys (fresh rule objects)", () => {
    const params = {
      tunnelId: "0123456789abcdef0123456789abcdef",
      ingress: [
        { hostname: "cell-australia-southeast2.example.com", service: "http://dy-web-x.internal:9440", extra: "x" },
      ],
    };
    expect(validateCfTunnelConfigParams(params)).toEqual({
      ok: true,
      params: {
        tunnelId: "0123456789abcdef0123456789abcdef",
        ingress: [{ hostname: "cell-australia-southeast2.example.com", service: "http://dy-web-x.internal:9440" }],
      },
    });
    // https origin + no explicit port is fine too.
    expect(
      validateCfTunnelConfigParams({
        tunnelId: "0123456789abcdef0123456789abcdef",
        ingress: [{ hostname: "a.example.com", service: "https://origin.example.com" }],
      }).ok,
    ).toBe(true);
    // The REAL cfd_tunnel id format is a 36-char hyphenated UUID (regression: the live provision
    // returned 031b5bee-a61a-444f-882e-451fd644e59f and the old 32-hex-only grammar rejected it).
    expect(
      validateCfTunnelConfigParams({
        tunnelId: "031b5bee-a61a-444f-882e-451fd644e59f",
        ingress: [{ hostname: "a.example.com", service: "http://x.internal:9440" }],
      }).ok,
    ).toBe(true);
  });

  it("cf-tunnel-config: rejects a bad tunnelId, empty/oversized ingress, and bad rules", () => {
    const okId = "0123456789abcdef0123456789abcdef";
    const rule = { hostname: "a.example.com", service: "http://x.internal:9440" };
    expect(validateCfTunnelConfigParams(null).ok).toBe(false);
    expect(validateCfTunnelConfigParams("x").ok).toBe(false);
    // tunnelId must be 32 lowercase hex.
    expect(validateCfTunnelConfigParams({ tunnelId: "not-hex", ingress: [rule] }).ok).toBe(false);
    expect(validateCfTunnelConfigParams({ tunnelId: okId.toUpperCase(), ingress: [rule] }).ok).toBe(false);
    // ingress bounds.
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [] }).ok).toBe(false);
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: "x" }).ok).toBe(false);
    // doubleyoup#451: no 20-rule budget any more (app#253); 1000 is only an input-size bound.
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: Array(21).fill(rule) }).ok).toBe(true);
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: Array(1000).fill(rule) }).ok).toBe(true);
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: Array(1001).fill(rule) }).ok).toBe(false);
    // rule shape.
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [{ hostname: "a.example.com" }] }).ok).toBe(false);
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [{ hostname: "localhost", service: "http://x:9440" }] }).ok).toBe(false); // single-label host
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [{ hostname: "a.example.com", service: "ftp://x:9440" }] }).ok).toBe(false); // bad scheme
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [{ hostname: "a.example.com", service: "http://x/path" }] }).ok).toBe(false); // path not allowed
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [{ hostname: "a.example.com", service: "http://x:99999" }] }).ok).toBe(false); // port > 65535
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [{ hostname: "a.example.com", service: "http_status:404" }] }).ok).toBe(false); // caller can't inject the catch-all
  });

  it("cf-tunnel-config: catchAllService is OPTIONAL — absent => no key (the 404 default); present => an origin URL (a rule's grammar) or http_status:<3 digits>", () => {
    const okId = "0123456789abcdef0123456789abcdef";
    const rule = { hostname: "a.example.com", service: "http://x.internal:9440" };

    // Absent: the params object carries NO catchAllService key at all — the signed bytes + the
    // written config of every pre-existing caller are byte-identical (toEqual ignores undefined
    // props, so pin the key's absence explicitly).
    const absent = validateCfTunnelConfigParams({ tunnelId: okId, ingress: [rule] });
    expect(absent).toEqual({ ok: true, params: { tunnelId: okId, ingress: [rule] } });
    expect(absent.ok && "catchAllService" in absent.params).toBe(false);

    // The cell case: the web node's nginx over the VPC (an http origin URL, same grammar as a rule).
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [rule], catchAllService: "http://dy-web-x.internal:80" })).toEqual({
      ok: true,
      params: { tunnelId: okId, ingress: [rule], catchAllService: "http://dy-web-x.internal:80" },
    });
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [rule], catchAllService: "https://origin.example.com" }).ok).toBe(true);
    // The fixed-status form (the explicit default, or any other 3-digit status).
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [rule], catchAllService: "http_status:404" }).ok).toBe(true);
    expect(validateCfTunnelConfigParams({ tunnelId: okId, ingress: [rule], catchAllService: "http_status:503" }).ok).toBe(true);

    // Fails closed on anything else: wrong type, empty, a malformed status, a bad scheme/path/port.
    const bad: unknown[] = [
      null,
      42,
      "",
      "http_status:40",
      "http_status:4040",
      "http_status:abc",
      "ftp://x.internal:80",
      "http://x.internal/path",
      "http://x.internal:99999",
      "x.internal:80",
    ];
    for (const catchAllService of bad) {
      const verdict = validateCfTunnelConfigParams({ tunnelId: okId, ingress: [rule], catchAllService });
      expect(verdict.ok, `should reject ${JSON.stringify(catchAllService)}`).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(/^catchAllService/);
    }
  });

  it("cf-tunnel-delete: accepts a UUID/32-hex tunnelId and rejects junk (planning/40 Phase B)", () => {
    expect(validateCfTunnelDeleteParams({ tunnelId: "031b5bee-a61a-444f-882e-451fd644e59f", extra: "x" })).toEqual({
      ok: true,
      params: { tunnelId: "031b5bee-a61a-444f-882e-451fd644e59f" },
    });
    expect(validateCfTunnelDeleteParams({ tunnelId: "0123456789abcdef0123456789abcdef" }).ok).toBe(true);
    expect(validateCfTunnelDeleteParams(null).ok).toBe(false);
    expect(validateCfTunnelDeleteParams({}).ok).toBe(false);
    expect(validateCfTunnelDeleteParams({ tunnelId: "not-hex" }).ok).toBe(false);
    expect(validateCfTunnelDeleteParams({ tunnelId: "031B5BEE-A61A-444F-882E-451FD644E59F" }).ok).toBe(false); // uppercase
  });

  it("dns-record-delete: accepts an in-zone type+name and rejects out-of-zone / bad input (planning/40 Phase B)", () => {
    expect(validateDnsRecordDeleteParams({ zone: "example.com", type: "CNAME", name: "cell-x.example.com", extra: "x" })).toEqual({
      ok: true,
      params: { zone: "example.com", type: "CNAME", name: "cell-x.example.com" },
    });
    expect(validateDnsRecordDeleteParams(null).ok).toBe(false);
    expect(validateDnsRecordDeleteParams({ zone: "example.com", type: "CNAME", name: "cell-x.other.com" }).ok).toBe(false); // out of zone
    expect(validateDnsRecordDeleteParams({ zone: "example.com", type: "MX", name: "cell-x.example.com" }).ok).toBe(false); // type not allowed
    expect(validateDnsRecordDeleteParams({ zone: "Example.com", type: "CNAME", name: "cell-x.example.com" }).ok).toBe(false); // uppercase zone
  });

  // ── doubleyoup#277: dns-record-upsert `expect` guard + dns-record-get params ──────────

  it("dns-record-upsert: accepts both expect forms and returns only their known keys", () => {
    const recordId = "0123456789abcdef0123456789abcdef";
    expect(validateDnsRecordUpsertParams({ ...DNS_PARAMS, expect: { absent: true } })).toEqual({
      ok: true,
      params: { ...DNS_PARAMS, expect: { absent: true } },
    });
    expect(validateDnsRecordUpsertParams({ ...DNS_PARAMS, expect: { recordId, content: "old-value" } })).toEqual({
      ok: true,
      params: { ...DNS_PARAMS, expect: { recordId, content: "old-value" } },
    });
    // Without expect the validated params carry no expect key at all (unchanged shape).
    const withoutExpect = validateDnsRecordUpsertParams(DNS_PARAMS);
    expect(withoutExpect).toEqual({ ok: true, params: DNS_PARAMS });
    expect(withoutExpect.ok && "expect" in withoutExpect.params).toBe(false);
  });

  it("dns-record-upsert: refuses a malformed expect instead of dropping the guard", () => {
    const recordId = "0123456789abcdef0123456789abcdef";
    const bad = (expectValue: unknown) => validateDnsRecordUpsertParams({ ...DNS_PARAMS, expect: expectValue });
    expect(bad(null).ok).toBe(false);
    expect(bad("absent").ok).toBe(false);
    expect(bad([]).ok).toBe(false);
    expect(bad({}).ok).toBe(false);
    expect(bad({ absent: false }).ok).toBe(false);
    expect(bad({ absent: "true" }).ok).toBe(false); // a string is not the boolean true
    expect(bad({ absent: true, extra: "x" }).ok).toBe(false);
    expect(bad({ absent: true, recordId, content: "x" }).ok).toBe(false); // the two forms mixed
    expect(bad({ recordId }).ok).toBe(false); // content missing
    expect(bad({ content: "x" }).ok).toBe(false); // recordId missing
    expect(bad({ recordId: "rec-1", content: "x" }).ok).toBe(false); // not a Cloudflare id
    expect(bad({ recordId: recordId.toUpperCase(), content: "x" }).ok).toBe(false);
    expect(bad({ recordId, content: "" }).ok).toBe(false);
    expect(bad({ recordId, content: " padded" }).ok).toBe(false);
    expect(bad({ recordId, content: 42 }).ok).toBe(false);
    expect(bad({ recordId, content: "x", extra: "y" }).ok).toBe(false);
  });

  it("dns-record-get: accepts zone + name with and without type, and returns only known keys", () => {
    expect(validateDnsRecordGetParams({ zone: "example.com", name: "www.example.com", extra: "x" })).toEqual({
      ok: true,
      params: { zone: "example.com", name: "www.example.com" },
    });
    expect(validateDnsRecordGetParams({ zone: "example.com", name: "example.com", type: "A" })).toEqual({
      ok: true,
      params: { zone: "example.com", name: "example.com", type: "A" },
    });
    expect(validateDnsRecordGetParams({ zone: "example.com", name: "*.example.com", type: "CNAME" }).ok).toBe(true);
    expect(validateDnsRecordGetParams({ zone: "example.com", name: "_dmarc.example.com", type: "TXT" }).ok).toBe(true);
  });

  it("dns-record-get: rejects bad input field by field", () => {
    const good = { zone: "example.com", name: "www.example.com", type: "CNAME" };
    const bad = (overrides: Record<string, unknown>) => validateDnsRecordGetParams({ ...good, ...overrides });
    expect(validateDnsRecordGetParams(null).ok).toBe(false);
    expect(validateDnsRecordGetParams([]).ok).toBe(false);
    expect(validateDnsRecordGetParams("www.example.com").ok).toBe(false);
    expect(bad({ zone: undefined }).ok).toBe(false);
    expect(bad({ zone: "Example.com" }).ok).toBe(false);
    expect(bad({ zone: "localhost" }).ok).toBe(false);
    expect(bad({ name: undefined }).ok).toBe(false);
    expect(bad({ name: "WWW.example.com" }).ok).toBe(false);
    expect(bad({ name: "www.other.com" }).ok).toBe(false); // outside the zone
    expect(bad({ name: "evilexample.com" }).ok).toBe(false); // suffix but not a subdomain
    expect(bad({ type: "MX" }).ok).toBe(false);
    expect(bad({ type: "cname" }).ok).toBe(false);
    expect(bad({ type: null }).ok).toBe(false);
  });

  it("the op registry has exactly the allowlisted ops, each with validateParams + actuate", () => {
    expect(Object.keys(DISPATCH_OP_REGISTRY).sort()).toEqual([
      "agent-cli-event-key-install",
      "agent-cli-remove",
      "backup-bucket-lock",
      "cache-purge",
      "cache-rule-upsert",
      "cf-graphql-read",
      "cf-tunnel-config",
      "cf-tunnel-connections-get",
      "cf-tunnel-create",
      "cf-tunnel-delete",
      "cf-tunnel-get",
      "cf-tunnel-token-get",
      "cloudrun-probe-invoke",
      "cloudrun-pwt-delete",
      "cloudrun-pwt-get",
      "cloudrun-pwt-upsert",
      "cloudrun-service-delete",
      "cloudrun-service-get",
      "cloudrun-service-upsert",
      "custom-hostname-delete",
      "custom-hostname-get",
      "custom-hostname-upsert",
      "db-export",
      "db-import",
      "dns-record-delete",
      "dns-record-get",
      "dns-record-upsert",
      "edge-gate-deploy",
      "gcp-address-create",
      "gcp-address-delete",
      "gcp-disk-quota-get",
      "gcp-disk-resize",
      "gcp-disk-snapshot-create",
      "gcp-firewall-create",
      "gcp-firewall-delete",
      "gcp-firewall-get",
      "gcp-gateway-address-move",
      "gcp-instance-create",
      "gcp-instance-delete",
      "gcp-instance-disks-get",
      "gcp-instance-get",
      "gcp-instance-metadata-diff",
      "gcp-instance-remove-service-account",
      "gcp-instance-restart",
      "gcp-instance-set-metadata",
      "gcp-instance-startup-script-pin",
      "gcp-instances-list",
      "gcp-network-create",
      "gcp-network-delete",
      "gcp-project-quota-get",
      "gcp-router-delete",
      "gcp-router-get",
      "gcp-router-nat-create",
      "gcp-router-nat-ips-get",
      "gcp-subnet-create",
      "gcp-subnet-delete",
      "gcp-subnet-get",
      "gcp-subnets-list",
      "host-bootstrap",
      "host-container-delete",
      "host-container-get",
      "host-container-upsert",
      "host-network-ensure",
      "host-repair",
      "host-session-gate-deploy",
      "host-session-route-delete",
      "host-session-route-upsert",
      "host-ssh-check",
      "host-vm-create",
      "host-vm-delete",
      "host-vm-get",
      "host-vm-list",
      "host-vm-restart",
      "host-vm-set-boot-script",
      "host-vm-snapshot",
      "ip-lock-cell-ips-set",
      "ip-lock-egress-list-set",
      "ip-lock-state",
      "media-backup-drive-token",
      "media-backup-full-archive-read",
      "media-backup-read-credential",
      "media-bucket-protect",
      "media-bulk-credential",
      "media-hostmap-delete",
      "media-hostmap-upsert",
      "media-restore",
      "media-restore-write-credential",
      "media-site-credential-install",
      "media-site-key-revoke",
      "media-trash-list",
      "provision-r2",
      "provision-ssh-keys",
      "r2-bucket-rules-read",
      "r2-media-buckets",
      "r2-media-state",
      "r2-site-key-install",
      "r2-site-key-revoke",
      "software-inventory-get",
      "tracking-param-rule-upsert",
      "waf-cell-ip-audit",
      "waf-edge-sync",
      "waf-rule-upsert",
      "worker-route-delete",
      "worker-route-upsert",
      "workers-route-delete",
      "workers-route-upsert",
      "wp-cli",
      "zone-cache-stats",
    ]);
    for (const entry of Object.values(DISPATCH_OP_REGISTRY)) {
      expect(typeof entry.validateParams).toBe("function");
      expect(typeof entry.actuate).toBe("function");
    }
  });

  // ── cache-purge (twin of the app's rules) ─────────────────────────────────────────

  it("cache-purge exposes exactly the three modes", () => {
    expect([...CACHE_PURGE_MODES]).toEqual(["everything", "files", "hosts"]);
  });

  it("cache-purge: accepts everything / files / hosts and returns only known keys", () => {
    expect(validateCachePurgeParams({ zone: "doubleyoup.com", mode: "everything", extra: "x" })).toEqual({
      ok: true,
      params: { zone: "doubleyoup.com", mode: "everything" },
    });
    expect(validateCachePurgeParams({ ...CACHE_PARAMS, extra: "x" })).toEqual({ ok: true, params: CACHE_PARAMS });
    expect(
      validateCachePurgeParams({ zone: "doubleyoup.com", mode: "hosts", hosts: ["doubleyoup.com", "cdn.doubleyoup.com"] }),
    ).toEqual({ ok: true, params: { zone: "doubleyoup.com", mode: "hosts", hosts: ["doubleyoup.com", "cdn.doubleyoup.com"] } });
  });

  it("cache-purge: rejects bad input field by field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateCachePurgeParams({ zone: "doubleyoup.com", mode: "everything", ...overrides });

    expect(validateCachePurgeParams(null).ok).toBe(false);
    expect(validateCachePurgeParams("string").ok).toBe(false);
    expect(validateCachePurgeParams([]).ok).toBe(false);
    // zone
    expect(bad({ zone: "" }).ok).toBe(false);
    expect(bad({ zone: "Doubleyoup.com" }).ok).toBe(false); // uppercase
    expect(bad({ zone: "localhost" }).ok).toBe(false); // single label
    expect(bad({ zone: "*.doubleyoup.com" }).ok).toBe(false); // wildcard zone
    // mode
    expect(bad({ mode: "all" }).ok).toBe(false);
    expect(bad({ mode: "Everything" }).ok).toBe(false); // case-sensitive
    expect(bad({ mode: undefined }).ok).toBe(false);
    // everything must carry no list
    expect(bad({ mode: "everything", files: ["https://doubleyoup.com/x"] }).ok).toBe(false);
    expect(bad({ mode: "everything", hosts: ["doubleyoup.com"] }).ok).toBe(false);
    // files list shape
    expect(bad({ mode: "files" }).ok).toBe(false); // missing list
    expect(bad({ mode: "files", files: [] }).ok).toBe(false); // empty
    expect(bad({ mode: "files", files: Array.from({ length: 31 }, () => "https://doubleyoup.com/x") }).ok).toBe(false);
    expect(bad({ mode: "files", files: ["https://doubleyoup.com/x"], hosts: ["doubleyoup.com"] }).ok).toBe(false);
    // files entries
    expect(bad({ mode: "files", files: [42] }).ok).toBe(false); // non-string
    expect(bad({ mode: "files", files: ["http://doubleyoup.com/x"] }).ok).toBe(false); // not https
    expect(bad({ mode: "files", files: ["ftp://doubleyoup.com/x"] }).ok).toBe(false); // not https
    expect(bad({ mode: "files", files: ["/relative/path"] }).ok).toBe(false); // not absolute
    expect(bad({ mode: "files", files: ["not a url"] }).ok).toBe(false); // malformed
    expect(bad({ mode: "files", files: ["https://evil.com/x"] }).ok).toBe(false); // out of zone
    expect(bad({ mode: "files", files: ["https://notdoubleyoup.com/x"] }).ok).toBe(false); // suffix trick
    expect(bad({ mode: "files", files: [" https://doubleyoup.com/x "] }).ok).toBe(false); // padded
    expect(bad({ mode: "files", files: [`https://doubleyoup.com/${"a".repeat(2100)}`] }).ok).toBe(false); // too long
    // hosts list shape
    expect(bad({ mode: "hosts" }).ok).toBe(false); // missing list
    expect(bad({ mode: "hosts", hosts: [] }).ok).toBe(false); // empty
    expect(bad({ mode: "hosts", hosts: Array.from({ length: 31 }, () => "doubleyoup.com") }).ok).toBe(false);
    expect(bad({ mode: "hosts", hosts: ["doubleyoup.com"], files: ["https://doubleyoup.com/x"] }).ok).toBe(false);
    // hosts entries
    expect(bad({ mode: "hosts", hosts: [42] }).ok).toBe(false); // non-string
    expect(bad({ mode: "hosts", hosts: ["Doubleyoup.com"] }).ok).toBe(false); // uppercase
    expect(bad({ mode: "hosts", hosts: ["https://doubleyoup.com/x"] }).ok).toBe(false); // URL, not a hostname
    expect(bad({ mode: "hosts", hosts: ["*.doubleyoup.com"] }).ok).toBe(false); // wildcard
    expect(bad({ mode: "hosts", hosts: ["https://www.customer.example"] }).ok).toBe(false); // scheme
    expect(bad({ mode: "hosts", hosts: ["www.customer.example."] }).ok).toBe(false); // trailing dot
    expect(bad({ mode: "hosts", hosts: ["*.customer.example"] }).ok).toBe(false); // wildcard, outside the zone
    expect(bad({ mode: "hosts", hosts: ["WWW.customer.example"] }).ok).toBe(false); // uppercase, outside the zone
    expect(bad({ mode: "hosts", hosts: ["customer"] }).ok).toBe(false); // single label
    expect(bad({ mode: "hosts", hosts: ["192.0.2.1"] }).ok).toBe(false); // IPv4 literal
    expect(bad({ mode: "hosts", hosts: ["www.customer.example/path"] }).ok).toBe(false); // path
    expect(bad({ mode: "hosts", hosts: ["www.customer.example:8443"] }).ok).toBe(false); // port
    expect(bad({ mode: "hosts", hosts: [" www.customer.example"] }).ok).toBe(false); // padded
    expect(bad({ mode: "hosts", hosts: ["under_score.customer.example"] }).ok).toBe(false); // not a host name
    expect(bad({ mode: "hosts", hosts: [`${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}.${"e".repeat(60)}.example`] }).ok).toBe(false); // over 253
    // one bad entry refuses the whole list, even next to valid ones
    expect(bad({ mode: "hosts", hosts: ["www.customer.example", "*.customer.example"] }).ok).toBe(false);
  });

  it("cache-purge: mode hosts accepts a customer domain outside the zone, and keeps the entries unchanged", () => {
    const hosts = ["www.customer.example", "customer.example", "site-production.doubleyoup.com"];
    expect(validateCachePurgeParams({ zone: "doubleyoup.com", mode: "hosts", hosts })).toEqual({
      ok: true,
      params: { zone: "doubleyoup.com", mode: "hosts", hosts },
    });
    // The params carry a fresh array, not the caller's.
    const verdict = validateCachePurgeParams({ zone: "doubleyoup.com", mode: "hosts", hosts });
    expect(verdict.ok && verdict.params.mode === "hosts" && verdict.params.hosts !== hosts).toBe(true);
    // A list of exactly 30 customer domains is the cap, and passes.
    const thirty = Array.from({ length: 30 }, (_, index) => `www${index}.customer.example`);
    expect(validateCachePurgeParams({ zone: "doubleyoup.com", mode: "hosts", hosts: thirty }).ok).toBe(true);
  });

  it("cache-purge: mode files and mode everything still refuse a URL or host outside the zone", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateCachePurgeParams({ zone: "doubleyoup.com", mode: "everything", ...overrides });
    expect(bad({ mode: "files", files: ["https://www.customer.example/x"] }).ok).toBe(false);
    expect(bad({ mode: "files", files: ["https://doubleyoup.com/x", "https://www.customer.example/x"] }).ok).toBe(false);
    expect(bad({ mode: "everything", hosts: ["www.customer.example"] }).ok).toBe(false);
  });

  // ── cache-rule-upsert (twin of the app's rules) ───────────────────────────────────

  it("cache-rule-upsert: accepts a suffix + TTL, defaults enabled to true, and returns only known keys", () => {
    expect(
      validateCacheRuleUpsertParams({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600, extra: "x" }),
    ).toEqual({ ok: true, params: { hostSuffix: "-production.example.com", edgeTtlSeconds: 600, enabled: true } });
    expect(
      validateCacheRuleUpsertParams({ hostSuffix: "-production.example.com", edgeTtlSeconds: 60, enabled: false }),
    ).toEqual({ ok: true, params: { hostSuffix: "-production.example.com", edgeTtlSeconds: 60, enabled: false } });
    expect(validateCacheRuleUpsertParams({ hostSuffix: "-production.example.com", edgeTtlSeconds: 3600 }).ok).toBe(true);
    // NEVER a raw rule: an expression / action_parameters smuggled into the job is dropped.
    const smuggled = validateCacheRuleUpsertParams({
      ...CACHE_RULE_PARAMS,
      expression: "true",
      action_parameters: { cache: true, edge_ttl: { mode: "override_origin", default: 31536000 } },
    });
    expect(smuggled).toEqual({ ok: true, params: CACHE_RULE_PARAMS });
  });

  it("cache-rule-upsert: rejects bad input field by field (fails closed)", () => {
    const bad = (overrides: Record<string, unknown>) => validateCacheRuleUpsertParams({ ...CACHE_RULE_PARAMS, ...overrides });

    expect(validateCacheRuleUpsertParams(null).ok).toBe(false);
    expect(validateCacheRuleUpsertParams([]).ok).toBe(false);
    // hostSuffix
    expect(bad({ hostSuffix: undefined }).ok).toBe(false);
    expect(bad({ hostSuffix: "" }).ok).toBe(false);
    expect(bad({ hostSuffix: "example.com" }).ok).toBe(false); // no prefix
    expect(bad({ hostSuffix: ".example.com" }).ok).toBe(false); // no prefix
    expect(bad({ hostSuffix: "-staging.example.com" }).ok).toBe(false); // wrong environment
    expect(bad({ hostSuffix: "-production.com" }).ok).toBe(false); // single-label zone
    expect(bad({ hostSuffix: "-production.Example.com" }).ok).toBe(false); // uppercase
    expect(bad({ hostSuffix: "-production.*.example.com" }).ok).toBe(false); // wildcard
    expect(bad({ hostSuffix: " -production.example.com" }).ok).toBe(false); // padded
    expect(bad({ hostSuffix: '-production.example.com") or (true' }).ok).toBe(false); // expression injection
    expect(bad({ hostSuffix: "-production.example.com\\" }).ok).toBe(false); // backslash
    expect(bad({ hostSuffix: 42 }).ok).toBe(false);
    // edgeTtlSeconds
    expect(bad({ edgeTtlSeconds: undefined }).ok).toBe(false);
    expect(bad({ edgeTtlSeconds: 59 }).ok).toBe(false);
    expect(bad({ edgeTtlSeconds: 3601 }).ok).toBe(false);
    expect(bad({ edgeTtlSeconds: 600.5 }).ok).toBe(false); // not an integer
    expect(bad({ edgeTtlSeconds: "600" }).ok).toBe(false); // a string, not a number
    expect(bad({ edgeTtlSeconds: Number.NaN }).ok).toBe(false);
    // enabled
    expect(bad({ enabled: "false" }).ok).toBe(false);
    expect(bad({ enabled: 0 }).ok).toBe(false);
    expect(bad({ enabled: null }).ok).toBe(false);
  });

  it("cache-rule-upsert: the zone is exactly the suffix minus the -production. prefix", () => {
    expect(edgeCacheZoneFromHostSuffix("-production.example.com")).toBe("example.com");
    expect(edgeCacheZoneFromHostSuffix("-production.example.com")).toBe("example.com");
    expect(edgeCacheZoneFromHostSuffix("-production.com")).toBeNull();
    expect(edgeCacheZoneFromHostSuffix("x-production.example.com")).toBeNull();
  });

  // ── tracking-param-rule-upsert (twin of the app's rules) ──────────────────────────

  it("tracking-param-rule-upsert: accepts the four known keys and returns a fresh host array", () => {
    const excludedHosts = ["shop.example.com", "www.customer.example"];
    const verdict = validateTrackingParamRuleUpsertParams({ ...TRACKING_RULE_PARAMS, excludedHosts });
    expect(verdict).toEqual({
      ok: true,
      params: { ...TRACKING_RULE_PARAMS, excludedHosts: ["shop.example.com", "www.customer.example"] },
    });
    if (verdict.ok) {
      expect(verdict.params.excludedHosts).not.toBe(excludedHosts);
    }
    // The zone apex is in the zone.
    expect(validateTrackingParamRuleUpsertParams({ ...TRACKING_RULE_PARAMS, excludedHosts: ["example.com"] }).ok).toBe(true);
    expect(validateTrackingParamRuleUpsertParams({ ...TRACKING_RULE_PARAMS, onlyIfPresent: true, enabled: false }).ok).toBe(true);
  });

  it("tracking-param-rule-upsert: an UNKNOWN key fails the job (an expression or a parameter list is never dropped silently)", () => {
    for (const smuggled of [{ expression: "true" }, { parameters: ["utm_source"] }, { zone: "example.com" }]) {
      const verdict = validateTrackingParamRuleUpsertParams({ ...TRACKING_RULE_PARAMS, ...smuggled });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toMatch(/unknown param/);
      }
    }
  });

  it("tracking-param-rule-upsert: rejects bad input field by field (fails closed)", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateTrackingParamRuleUpsertParams({ ...TRACKING_RULE_PARAMS, ...overrides });

    expect(validateTrackingParamRuleUpsertParams(null).ok).toBe(false);
    expect(validateTrackingParamRuleUpsertParams([]).ok).toBe(false);
    // hostSuffix
    expect(bad({ hostSuffix: undefined }).ok).toBe(false);
    expect(bad({ hostSuffix: "example.com" }).ok).toBe(false);
    expect(bad({ hostSuffix: "-staging.example.com" }).ok).toBe(false);
    expect(bad({ hostSuffix: "-production.com" }).ok).toBe(false);
    expect(bad({ hostSuffix: '-production.example.com") or (true' }).ok).toBe(false);
    // excludedHosts: a host in the zone or a custom-hostname FQDN; nothing else.
    expect(bad({ excludedHosts: undefined }).ok).toBe(false);
    expect(bad({ excludedHosts: "shop.example.com" }).ok).toBe(false);
    expect(bad({ excludedHosts: ["Shop.example.com"] }).ok).toBe(false); // uppercase
    expect(bad({ excludedHosts: ["*.example.com"] }).ok).toBe(false); // wildcard
    expect(bad({ excludedHosts: ["localhost"] }).ok).toBe(false); // one label
    expect(bad({ excludedHosts: ["192.0.2.1"] }).ok).toBe(false); // IP literal
    expect(bad({ excludedHosts: ["https://shop.example.com"] }).ok).toBe(false); // scheme
    expect(bad({ excludedHosts: [" shop.example.com"] }).ok).toBe(false); // padded
    expect(bad({ excludedHosts: ['x" or true or "'] }).ok).toBe(false); // expression injection
    expect(bad({ excludedHosts: [42] }).ok).toBe(false);
    // 51 hosts are refused before the builder runs.
    const fiftyOne = Array.from({ length: 51 }, (_, index) => `site-${index}.example.com`);
    expect(bad({ excludedHosts: fiftyOne }).ok).toBe(false);
    expect(bad({ excludedHosts: fiftyOne.slice(0, 50) }).ok).toBe(true);
    // enabled / onlyIfPresent: required booleans.
    expect(bad({ enabled: undefined }).ok).toBe(false);
    expect(bad({ enabled: "true" }).ok).toBe(false);
    expect(bad({ onlyIfPresent: undefined }).ok).toBe(false);
    expect(bad({ onlyIfPresent: 1 }).ok).toBe(false);
  });

  // ── waf-rule-upsert (twin of the app's rules) ─────────────────────────────────────

  it("waf-rule-upsert: accepts the five known keys, defaults enabled to true, and returns fresh arrays", () => {
    const withoutEnabled = {
      zone: WAF_RULE_PARAMS.zone,
      excludedHosts: [...WAF_RULE_PARAMS.excludedHosts],
      agentHosts: [...WAF_RULE_PARAMS.agentHosts],
      includeManagedRuleset: true,
    };
    const verdict = validateWafRuleUpsertParams(withoutEnabled);
    expect(verdict).toEqual({ ok: true, params: WAF_RULE_PARAMS });
    if (!verdict.ok) throw new Error(verdict.reason);
    // FRESH arrays, never the caller's, so nothing can be mutated or smuggled in after validation.
    expect(verdict.params.excludedHosts).not.toBe(withoutEnabled.excludedHosts);
    expect(verdict.params.agentHosts).not.toBe(withoutEnabled.agentHosts);

    expect(validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: false })).toEqual({
      ok: true,
      params: { ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: false },
    });
    // The zone apex is a legitimate excluded host (and agent host).
    expect(
      validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, excludedHosts: ["example.com", "cell-x.example.com"] }).ok,
    ).toBe(true);
    expect(
      validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, excludedHosts: ["example.com"], agentHosts: ["example.com"] }).ok,
    ).toBe(true);
  });

  it("waf-rule-upsert: an UNKNOWN key FAILS the job — a country list or an expression is never silently dropped", () => {
    const smuggled: Array<Record<string, unknown>> = [
      { blockCountries: ["AU", "US", "GB"] },
      { allowCountries: ["KP"] },
      { adminAllowCountries: ["KP"] },
      { expression: "true" },
      { action: "block" },
      { description: "doubleyoup-country-block" },
      // The pre-2026-10-07 name: a stale caller fails closed instead of silently dropping the switch.
      { deployManagedRuleset: true },
    ];
    for (const extra of smuggled) {
      const verdict = validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, ...extra });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toMatch(/unknown param/);
      }
    }
  });

  it("waf-rule-upsert: rejects bad input field by field (fails closed)", () => {
    const bad = (overrides: Record<string, unknown>) => validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, ...overrides });

    expect(validateWafRuleUpsertParams(null).ok).toBe(false);
    expect(validateWafRuleUpsertParams([]).ok).toBe(false);
    expect(validateWafRuleUpsertParams("example.com").ok).toBe(false);
    // Every required key must be present.
    for (const key of ["zone", "excludedHosts", "agentHosts", "includeManagedRuleset"]) {
      const copy: Record<string, unknown> = { ...WAF_RULE_PARAMS };
      delete copy[key];
      expect(validateWafRuleUpsertParams(copy).ok).toBe(false);
    }
    // zone
    expect(bad({ zone: "" }).ok).toBe(false);
    expect(bad({ zone: "com" }).ok).toBe(false); // single-label
    expect(bad({ zone: "Example.com" }).ok).toBe(false); // uppercase
    expect(bad({ zone: "*.example.com" }).ok).toBe(false); // wildcard
    expect(bad({ zone: " example.com" }).ok).toBe(false); // padded
    expect(bad({ zone: "example.com." }).ok).toBe(false); // trailing dot
    expect(bad({ zone: 42 }).ok).toBe(false);
    expect(bad({ zone: `${"a".repeat(250)}.example.com` }).ok).toBe(false); // over 253 chars
    // enabled
    expect(bad({ enabled: "false" }).ok).toBe(false);
    expect(bad({ enabled: 0 }).ok).toBe(false);
    // excludedHosts
    expect(bad({ excludedHosts: [] }).ok).toBe(false);
    expect(bad({ excludedHosts: "cell-x.example.com" }).ok).toBe(false);
    expect(bad({ excludedHosts: ["cell-x.example.com", "app.other.com"] }).ok).toBe(false); // another zone
    expect(bad({ excludedHosts: ["cell-x.example.com", "evilexample.com"] }).ok).toBe(false); // suffix trick
    expect(bad({ excludedHosts: ["cell-x.example.com", "Host.example.com"] }).ok).toBe(false); // uppercase
    expect(bad({ excludedHosts: ["cell-x.example.com", 'a".example.com'] }).ok).toBe(false); // a quote
    expect(bad({ excludedHosts: ["cell-x.example.com", "*.example.com"] }).ok).toBe(false); // wildcard
    expect(bad({ excludedHosts: ["cell-x.example.com", "cell-x.example.com"] }).ok).toBe(false); // duplicate
    expect(bad({ excludedHosts: ["cell-x.example.com", 42] }).ok).toBe(false);
    const tooManyHosts = Array.from({ length: 101 }, (_, index) => `h${index}.example.com`);
    expect(bad({ excludedHosts: tooManyHosts, agentHosts: ["h0.example.com"] }).ok).toBe(false);
    // agentHosts
    expect(bad({ agentHosts: [] }).ok).toBe(false);
    expect(bad({ agentHosts: ["cell.other.com"] }).ok).toBe(false);
    // An agent host the front-end rule does not exempt would have its API challenged.
    const notExempted = bad({ agentHosts: ["cell-y.example.com"] });
    expect(notExempted.ok).toBe(false);
    if (!notExempted.ok) {
      expect(notExempted.reason).toMatch(/must also be in excludedHosts/);
    }
    const thirtyOneAgents = Array.from({ length: 31 }, (_, index) => `cell-${index}.example.com`);
    expect(bad({ excludedHosts: thirtyOneAgents, agentHosts: thirtyOneAgents }).ok).toBe(false);
    // includeManagedRuleset
    expect(bad({ includeManagedRuleset: "true" }).ok).toBe(false);
    expect(bad({ includeManagedRuleset: undefined }).ok).toBe(false);
  });

  it("waf-rule-upsert: frontendGeoExemptions — absent and [] mean none; a sorted list comes back as fresh entries (hub#598)", () => {
    // Absent and [] both validate to exactly the params of a job without the key.
    expect(validateWafRuleUpsertParams(WAF_RULE_PARAMS)).toEqual({ ok: true, params: WAF_RULE_PARAMS });
    expect(validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, frontendGeoExemptions: [] })).toEqual({
      ok: true,
      params: WAF_RULE_PARAMS,
    });

    const exemptions = [
      { host: "dash.example.com", cookie: "__Secure-app.session" },
      { host: "dash.example.com", cookie: "sid" },
      { host: "example.com", cookie: "a" },
      { host: "portal.example.com", cookie: "sid" },
    ];
    const verdict = validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, frontendGeoExemptions: exemptions });
    expect(verdict).toEqual({ ok: true, params: { ...WAF_RULE_PARAMS, frontendGeoExemptions: exemptions } });
    if (!verdict.ok) throw new Error(verdict.reason);
    expect(verdict.params.frontendGeoExemptions).not.toBe(exemptions);
    expect(verdict.params.frontendGeoExemptions?.[0]).not.toBe(exemptions[0]);

    // Five entries is the cap, and a 64-character cookie name is the longest.
    const five = Array.from({ length: 5 }, (_, index) => ({ host: `h${index}.example.com`, cookie: "c".repeat(64) }));
    expect(validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, frontendGeoExemptions: five }).ok).toBe(true);
  });

  it("waf-rule-upsert: frontendGeoExemptions — refuses every bad list (hub#598)", () => {
    const bad = (frontendGeoExemptions: unknown) => validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, frontendGeoExemptions });
    const refusals: Array<{ value: unknown; reason: RegExp }> = [
      { value: null, reason: /array of 0-5/ },
      { value: { host: "dash.example.com", cookie: "sid" }, reason: /array of 0-5/ },
      { value: ["dash.example.com"], reason: /exactly the keys host and cookie/ },
      // A bad host.
      { value: [{ host: "Dash.example.com", cookie: "sid" }], reason: /host must be a lowercase hostname/ },
      { value: [{ host: "*.example.com", cookie: "sid" }], reason: /host must be a lowercase hostname/ },
      { value: [{ host: 'a".example.com', cookie: "sid" }], reason: /host must be a lowercase hostname/ },
      { value: [{ host: 42, cookie: "sid" }], reason: /host must be a lowercase hostname/ },
      // A host outside the zone.
      { value: [{ host: "dash.other.com", cookie: "sid" }], reason: /not the zone apex or inside the zone/ },
      { value: [{ host: "evilexample.com", cookie: "sid" }], reason: /not the zone apex or inside the zone/ },
      // A host in excludedHosts.
      { value: [{ host: "host.example.com", cookie: "sid" }], reason: /is in excludedHosts/ },
      // A bad cookie name.
      { value: [{ host: "dash.example.com", cookie: "" }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: "-sid" }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: ".sid" }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: "sid=" }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: 'si"d' }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: "s id" }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: "c".repeat(65) }], reason: /cookie must match/ },
      { value: [{ host: "dash.example.com", cookie: 7 }], reason: /cookie must match/ },
      // An extra or a missing entry key.
      { value: [{ host: "dash.example.com", cookie: "sid", expression: "true" }], reason: /unknown key "expression"/ },
      { value: [{ host: "dash.example.com" }], reason: /cookie must match/ },
      { value: [{ cookie: "sid" }], reason: /host must be a lowercase hostname/ },
      // Six entries.
      {
        value: Array.from({ length: 6 }, (_, index) => ({ host: `h${index}.example.com`, cookie: "sid" })),
        reason: /array of 0-5/,
      },
      // Unsorted, by host and by cookie.
      {
        value: [
          { host: "portal.example.com", cookie: "sid" },
          { host: "dash.example.com", cookie: "sid" },
        ],
        reason: /strictly ascending/,
      },
      {
        value: [
          { host: "dash.example.com", cookie: "sid" },
          { host: "dash.example.com", cookie: "__Secure-app.session" },
        ],
        reason: /strictly ascending/,
      },
      // A duplicate.
      {
        value: [
          { host: "dash.example.com", cookie: "sid" },
          { host: "dash.example.com", cookie: "sid" },
        ],
        reason: /strictly ascending/,
      },
    ];
    for (const refusal of refusals) {
      const verdict = bad(refusal.value);
      if (verdict.ok) throw new Error(`accepted: ${JSON.stringify(refusal.value)}`);
      expect(verdict.reason).toMatch(refusal.reason);
    }
  });

  // ── waf-rule-upsert: the rule BUILDER (byte-identical twin of the orchestrator's) ──
  // Every expression below is pinned character for character, and the orchestrator's
  // src/edge-waf-rule.test.ts pins the SAME text, so a change on one side of the twin breaks that
  // side's test.
  //

  /** The hosts that make the builder's input equivalent to what is live on syd today. */
  const SYD_EQUIVALENT_INPUT = {
    zone: "doubleyoup.com",
    enabled: true,
    excludedHosts: [
      "app.doubleyoup.com",
      "status.doubleyoup.com",
      "media.doubleyoup.com",
      "host.doubleyoup.com",
      "cell-syd.doubleyoup.com",
    ],
    agentHosts: ["cell-syd.doubleyoup.com"],
  };

  const EXPECTED_COUNTRY_BLOCK_EXPRESSION = 'ip.geoip.country in {"RU" "CN" "KP"}';


  const EXPECTED_LOGIN_GATE_EXPRESSION =
    '(http.request.uri.path eq "/wp-login.php") ' +
    'or (starts_with(http.request.uri.path, "/wp-admin/") ' +
    'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}))';

  // The front-end rule for WAF_RULE_PARAMS (example.com, two excluded hosts).
  const EXPECTED_FRONTEND_GEO_EXPRESSION =
    'not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN"}) ' +
    `${AI_EXEMPT_CATEGORY_CLAUSE} ` +
    'and not (http.host in {"cell-x.example.com" "host.example.com"}) ' +
    'and not ends_with(http.host, "-media.example.com")';

  const EXPECTED_EXEC_SKIP_EXPRESSION = '(http.host in {"cell-x.example.com"})';

  /** The builder input equivalent to WAF_RULE_PARAMS. */
  const WAF_BUILD_INPUT = {
    zone: WAF_RULE_PARAMS.zone,
    enabled: true,
    excludedHosts: WAF_RULE_PARAMS.excludedHosts,
    agentHosts: WAF_RULE_PARAMS.agentHosts,
  };

  /** The five rules the Worker must build for `input`, or a thrown reason. */
  function builtWafRules(input: WafRuleInput = WAF_BUILD_INPUT) {
    const built = buildEdgeWafRules(input);
    if (!built.ok) throw new Error(built.reason);
    return built.rules;
  }

  it("waf-rule-upsert: syd-equivalent hosts render the LIVE syd rules — byte-identical except the four deliberate changes", () => {
    const rules = builtWafRules(SYD_EQUIVALENT_INPUT);
    // Deliberate change 4 (doubleyoup#759): the forgeable logged-in cookie exemption is dropped; the
    // rest of the live text is unchanged.
    expect(rules.loginGate.expression).toBe(
      syd_live_login_gate_without_cookie_and_with_exempt_paths(),
    );
    expect(rules.loginGate.expression).toBe(EXPECTED_LOGIN_GATE_EXPRESSION);
    // Byte-identical to live.
    expect(rules.countryBlock.expression).toBe(SYD_LIVE_COUNTRY_BLOCK_EXPRESSION);
    expect(rules.execSkip.description).toBe(SYD_LIVE_EXEC_SKIP_DESCRIPTION);
    // Deliberate change 3 (review H1): the skip covers every path on the agent host, not only /exec.
    expect(rules.execSkip.expression).not.toBe(SYD_LIVE_EXEC_SKIP_EXPRESSION);
    expect(rules.execSkip.expression).toBe(EXPECTED_SYD_AGENT_SKIP_EXPRESSION);
    expect(rules.execSkip.action).toBe("skip");
    expect(rules.execSkip.action_parameters).toEqual({ phases: ["http_request_firewall_managed"] });
    // Deliberate change 1 (2026-10-04): `starts_with` + the admin-ajax.php exemption.
    expect(rules.wpAdminGeo.expression).not.toBe(SYD_LIVE_WPADMIN_GEO_EXPRESSION);
    expect(rules.wpAdminGeo.expression).toBe(EXPECTED_WPADMIN_GEO_EXPRESSION);
    // Deliberate change 2 (2026-10-07): ONE clause appended for the per-site media hosts. Apart from
    // the hub#997 category swap, the rest of the live text is unchanged.
    expect(rules.frontendGeo.expression).toBe(
      `${sydFrontendGeoWithAiCategories()} and not ends_with(http.host, "-media.doubleyoup.com")`,
    );
    // Same descriptions and actions as live, in the order the descriptions are matched on.
    expect(edgeWafRulesInOrder(rules).map((rule) => [rule.description, rule.action, rule.enabled])).toEqual([
      ["doubleyoup-country-block", "block", true],
      ["doubleyoup-wpadmin-geo", "block", true],
      ["doubleyoup-login-gate", "managed_challenge", true],
      ["doubleyoup-frontend-geo", "managed_challenge", true],
      [SYD_LIVE_EXEC_SKIP_DESCRIPTION, "skip", true],
    ]);
  });

  it("waf-rule-upsert: the exact FIVE rule bodies, built from the Worker's OWN country constants", () => {
    const rules = builtWafRules();
    expect(rules.countryBlock).toEqual({
      description: "doubleyoup-country-block",
      expression: EXPECTED_COUNTRY_BLOCK_EXPRESSION,
      action: "block",
      enabled: true,
    });
    expect(rules.wpAdminGeo).toEqual({
      description: "doubleyoup-wpadmin-geo",
      expression: EXPECTED_WPADMIN_GEO_EXPRESSION,
      action: "block",
      enabled: true,
    });
    expect(rules.loginGate).toEqual({
      description: "doubleyoup-login-gate",
      expression: EXPECTED_LOGIN_GATE_EXPRESSION,
      action: "managed_challenge",
      enabled: true,
    });
    expect(rules.frontendGeo).toEqual({
      description: "doubleyoup-frontend-geo",
      expression: EXPECTED_FRONTEND_GEO_EXPRESSION,
      action: "managed_challenge",
      enabled: true,
    });
    expect(rules.execSkip).toEqual({
      description: WAF_EXEC_SKIP_DESCRIPTION,
      expression: EXPECTED_EXEC_SKIP_EXPRESSION,
      action: "skip",
      action_parameters: { phases: [WAF_MANAGED_PHASE] },
      enabled: true,
    });
    // Only the skip rule carries action_parameters — the key is absent, not undefined, elsewhere.
    expect(Object.keys(rules.countryBlock)).not.toContain("action_parameters");
    expect(WAF_PHASE).toBe("http_request_firewall_custom");
    expect(WAF_MANAGED_PHASE).toBe("http_request_firewall_managed");
  });

  it("waf-rule-upsert: the agent skip is a host SET covering every path (an agency cell has web, file and gateway agents)", () => {
    const agents = [
      "cell-australia-southeast2.example.com",
      "cell-australia-southeast2-file.example.com",
      "cell-australia-southeast2-gw.example.com",
    ];
    expect(wafExecSkipExpression(agents)).toBe(
      '(http.host in {"cell-australia-southeast2.example.com" "cell-australia-southeast2-file.example.com" "cell-australia-southeast2-gw.example.com"})',
    );
    expect(wafExecSkipExpression(["cell-syd.doubleyoup.com"])).toBe(EXPECTED_SYD_AGENT_SKIP_EXPRESSION);
    expect(wafFrontendGeoExpression(["AU"], ["cell-x.example.com"], "example.com")).toBe(
      `not (ip.geoip.country in {"AU"}) ${AI_EXEMPT_CATEGORY_CLAUSE} ` +
        'and not (http.host in {"cell-x.example.com"}) and not ends_with(http.host, "-media.example.com")',
    );
  });

  // hub#598: the three pinned front-end strings. The orchestrator's twin test pins the SAME text.
  const PINNED_FRONTEND_GEO_NO_EXEMPTIONS =
    `not (ip.geoip.country in {"AU"}) ${AI_EXEMPT_CATEGORY_CLAUSE} ` +
    'and not (http.host in {"cell-x.example.com"}) and not ends_with(http.host, "-media.example.com")';
  const PINNED_FRONTEND_GEO_ONE_EXEMPTION =
    PINNED_FRONTEND_GEO_NO_EXEMPTIONS +
    ' and not (http.host eq "dash.example.com" and http.cookie contains "__Secure-app.session=")';
  const PINNED_FRONTEND_GEO_TWO_EXEMPTIONS =
    PINNED_FRONTEND_GEO_ONE_EXEMPTION + ' and not (http.host eq "portal.example.com" and http.cookie contains "sid=")';
  const DASH_EXEMPTION = { host: "dash.example.com", cookie: "__Secure-app.session" };
  const PORTAL_EXEMPTION = { host: "portal.example.com", cookie: "sid" };

  it("waf-rule-upsert: frontendGeoExemptions append one clause each, in the given order — the pinned twin text (hub#598)", () => {
    expect(wafFrontendGeoExpression(["AU"], ["cell-x.example.com"], "example.com")).toBe(PINNED_FRONTEND_GEO_NO_EXEMPTIONS);
    expect(wafFrontendGeoExpression(["AU"], ["cell-x.example.com"], "example.com", [])).toBe(PINNED_FRONTEND_GEO_NO_EXEMPTIONS);
    expect(wafFrontendGeoExpression(["AU"], ["cell-x.example.com"], "example.com", [DASH_EXEMPTION])).toBe(
      PINNED_FRONTEND_GEO_ONE_EXEMPTION,
    );
    expect(wafFrontendGeoExpression(["AU"], ["cell-x.example.com"], "example.com", [DASH_EXEMPTION, PORTAL_EXEMPTION])).toBe(
      PINNED_FRONTEND_GEO_TWO_EXEMPTIONS,
    );
    // The builder does not sort: the validator demands the order, so the builder keeps what it got.
    expect(wafFrontendGeoExpression(["AU"], ["cell-x.example.com"], "example.com", [PORTAL_EXEMPTION, DASH_EXEMPTION])).toBe(
      PINNED_FRONTEND_GEO_NO_EXEMPTIONS +
        ' and not (http.host eq "portal.example.com" and http.cookie contains "sid=")' +
        ' and not (http.host eq "dash.example.com" and http.cookie contains "__Secure-app.session=")',
    );
  });

  it("waf-rule-upsert: absent and [] exemptions build today's five rules; a list changes the front-end rule ONLY (hub#598)", () => {
    const today = builtWafRules();
    const empty = buildEdgeWafRules({ ...WAF_BUILD_INPUT, frontendGeoExemptions: [] });
    if (!empty.ok) throw new Error(empty.reason);
    expect(empty.rules).toEqual(today);
    expect(today.frontendGeo.expression).toBe(EXPECTED_FRONTEND_GEO_EXPRESSION);

    const withList = buildEdgeWafRules({ ...WAF_BUILD_INPUT, frontendGeoExemptions: [DASH_EXEMPTION, PORTAL_EXEMPTION] });
    if (!withList.ok) throw new Error(withList.reason);
    expect(withList.rules.frontendGeo.expression).toBe(
      EXPECTED_FRONTEND_GEO_EXPRESSION +
        ' and not (http.host eq "dash.example.com" and http.cookie contains "__Secure-app.session=")' +
        ' and not (http.host eq "portal.example.com" and http.cookie contains "sid=")',
    );
    // Country lists, block rule, wp-admin geo, login gate, agent skip and the order do not move.
    expect(withList.rules.countryBlock).toEqual(today.countryBlock);
    expect(withList.rules.wpAdminGeo).toEqual(today.wpAdminGeo);
    expect(withList.rules.loginGate).toEqual(today.loginGate);
    expect(withList.rules.execSkip).toEqual(today.execSkip);
    expect({ ...withList.rules.frontendGeo, expression: "" }).toEqual({ ...today.frontendGeo, expression: "" });
    expect(edgeWafRulesInOrder(withList.rules).map((rule) => rule.description)).toEqual(
      edgeWafRulesInOrder(today).map((rule) => rule.description),
    );
  });

  it("waf-rule-upsert: the 4,096-character check covers the exemption clauses (hub#598)", () => {
    // Hosts that fit alone, but not with five long exemptions appended.
    const hosts = Array.from({ length: 70 }, (_, index) => `a-rather-long-infrastructure-host-${index}.example.com`);
    expect(buildEdgeWafRules({ ...WAF_BUILD_INPUT, excludedHosts: hosts, agentHosts: [hosts[0] as string] }).ok).toBe(true);
    const exemptions = Array.from({ length: 5 }, (_, index) => ({
      host: `${"x".repeat(60)}-${index}.example.com`,
      cookie: "c".repeat(64),
    }));
    const verdict = buildEdgeWafRules({
      ...WAF_BUILD_INPUT,
      excludedHosts: hosts,
      agentHosts: [hosts[0] as string],
      frontendGeoExemptions: exemptions,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) {
      expect(verdict.reason).toMatch(/doubleyoup-frontend-geo/);
    }
  });

  it("waf-rule-upsert: enabled:false switches the four PROTECTIONS off in place — never the /exec skip", () => {
    const disabled = builtWafRules({ ...WAF_BUILD_INPUT, enabled: false });
    expect(disabled.countryBlock.enabled).toBe(false);
    expect(disabled.wpAdminGeo.enabled).toBe(false);
    expect(disabled.loginGate.enabled).toBe(false);
    expect(disabled.frontendGeo.enabled).toBe(false);
    // The skip keeps the cell-agent's /exec working while the Managed Ruleset is deployed; switching it
    // off in a rollback would break every heavy op on the cell.
    expect(disabled.execSkip.enabled).toBe(true);
    // A rollback rewrites no expression.
    expect(disabled.countryBlock.expression).toBe(EXPECTED_COUNTRY_BLOCK_EXPRESSION);
    expect(disabled.frontendGeo.expression).toBe(EXPECTED_FRONTEND_GEO_EXPRESSION);
  });

  it("waf-rule-upsert: wpAdminCountryAdditions — absent and [] mean none; a valid list rides along fresh (agency-orchestrator#176)", () => {
    expect(validateWafRuleUpsertParams(WAF_RULE_PARAMS)).toEqual({ ok: true, params: WAF_RULE_PARAMS });
    expect(validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, wpAdminCountryAdditions: [] })).toEqual({ ok: true, params: WAF_RULE_PARAMS });
    const additions = ["DE", "JP", "SG"];
    const verdict = validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, wpAdminCountryAdditions: additions });
    expect(verdict).toEqual({ ok: true, params: { ...WAF_RULE_PARAMS, wpAdminCountryAdditions: ["DE", "JP", "SG"] } });
    if (!verdict.ok) throw new Error(verdict.reason);
    expect(verdict.params.wpAdminCountryAdditions).not.toBe(additions);
    // Twenty known codes are the ceiling.
    const twenty = ["AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF"];
    expect(validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, wpAdminCountryAdditions: twenty }).ok).toBe(true);
  });

  it("waf-rule-upsert: wpAdminCountryAdditions refuses unknown, lower-case, duplicate, unsorted, over-20, RU/CN/KP and non-arrays", () => {
    const bad = (wpAdminCountryAdditions: unknown) => validateWafRuleUpsertParams({ ...WAF_RULE_PARAMS, wpAdminCountryAdditions });
    const twentyOne = ["AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG"];
    for (const value of [
      ["ZZ"],
      ["XK"],
      ["T1"],
      ["de"],
      [" DE"],
      ["DE", "DE"],
      ["JP", "DE"],
      twentyOne,
      ["RU"],
      ["CN"],
      ["KP"],
      ["DE", "RU"],
      "DE",
      null,
      { DE: true },
      [1],
      ["ip.src in {1.2.3.4}"],
    ]) {
      expect(bad(value).ok, JSON.stringify(value)).toBe(false);
    }
    expect(bad(["CN"])).toEqual({
      ok: false,
      reason: 'wpAdminCountryAdditions[0] "CN" is blocked outright by the baseline and cannot be added to the wp-admin allow-list',
    });
  });

  it("waf-rule-upsert: wp-admin additions change ONLY the wp-admin rule; the IP list exempts every visitor rule — pinned texts for the orchestrator twin (agency-orchestrator#176, #206)", () => {
    const baseline = builtWafRules();
    // No additions and no list: byte-identical to the text before #176.
    expect(builtWafRules({ ...WAF_BUILD_INPUT, wpAdminCountryAdditions: [], wpAdminIpListReferenced: false })).toEqual(baseline);
    expect(baseline.wpAdminGeo.expression).toBe(EXPECTED_WPADMIN_GEO_EXPRESSION);

    // Additions: the baseline order is kept, then the sorted additions the baseline does not hold.
    const withAdditions = builtWafRules({ ...WAF_BUILD_INPUT, wpAdminCountryAdditions: ["DE", "IN", "JP"] });
    expect(withAdditions.wpAdminGeo.expression).toBe(
      '(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ' +
        'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}) ' +
        'and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN" "DE" "JP"})',
    );

    // The list alone: exactly one clause appended.
    const withList = builtWafRules({ ...WAF_BUILD_INPUT, wpAdminIpListReferenced: true });
    expect(withList.wpAdminGeo.expression).toBe(`${EXPECTED_WPADMIN_GEO_EXPRESSION} and not (ip.src in $doubleyoup_wpadmin_allow_ips)`);

    // Both together.
    const withBoth = builtWafRules({ ...WAF_BUILD_INPUT, wpAdminCountryAdditions: ["DE"], wpAdminIpListReferenced: true });
    expect(withBoth.wpAdminGeo.expression).toBe(
      '(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ' +
        'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}) ' +
        'and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN" "DE"}) ' +
        "and not (ip.src in $doubleyoup_wpadmin_allow_ips)",
    );

    // Additions alone leave every other rule exactly as the baseline builds it.
    expect(withAdditions.countryBlock).toEqual(baseline.countryBlock);
    expect(withAdditions.loginGate).toEqual(baseline.loginGate);
    expect(withAdditions.frontendGeo).toEqual(baseline.frontendGeo);
    expect(withAdditions.execSkip).toEqual(baseline.execSkip);

    // agency-orchestrator#206: the referenced list also exempts the other visitor rules (the login
    // gate's `or` is wrapped first). The exec skip is not a protective rule and stays unchanged.
    const exemption = " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";
    for (const changed of [withList, withBoth]) {
      expect(changed.countryBlock).toEqual({ ...baseline.countryBlock, expression: `${EXPECTED_COUNTRY_BLOCK_EXPRESSION}${exemption}` });
      expect(changed.loginGate).toEqual({ ...baseline.loginGate, expression: `(${EXPECTED_LOGIN_GATE_EXPRESSION})${exemption}` });
      expect(changed.frontendGeo).toEqual({ ...baseline.frontendGeo, expression: `${EXPECTED_FRONTEND_GEO_EXPRESSION}${exemption}` });
      expect(changed.execSkip).toEqual(baseline.execSkip);
    }

    // The action and the enabled flag of the wp-admin rule stay as the baseline builds them.
    for (const changed of [withAdditions, withList, withBoth]) {
      expect(changed.wpAdminGeo.action).toBe("block");
      expect(changed.wpAdminGeo.enabled).toBe(true);
      expect(changed.wpAdminGeo.description).toBe(WAF_WPADMIN_GEO_DESCRIPTION);
    }
    // A rollback keeps the additions and the list but switches the rule off, like the others.
    const rolledBack = builtWafRules({ ...WAF_BUILD_INPUT, enabled: false, wpAdminCountryAdditions: ["DE"], wpAdminIpListReferenced: true });
    expect(rolledBack.wpAdminGeo.expression).toBe(withBoth.wpAdminGeo.expression);
    expect(rolledBack.wpAdminGeo.enabled).toBe(false);
  });

  it("waf-rule-upsert: the expression helpers normalize codes and REFUSE an empty set", () => {
    expect(wafCountryBlockExpression(["RU", "CN", "KP"])).toBe(EXPECTED_COUNTRY_BLOCK_EXPRESSION);
    expect(wafCountryBlockExpression([" ru ", "cn", "RU", "kp"])).toBe(EXPECTED_COUNTRY_BLOCK_EXPRESSION);
    expect(wafWpAdminGeoExpression(["AU", "US", "GB", "NZ", "FR", "IE", "TH", "ID", "VN", "PH", "IN"])).toBe(EXPECTED_WPADMIN_GEO_EXPRESSION);
    expect(wafLoginGateExpression()).toBe(EXPECTED_LOGIN_GATE_EXPRESSION);
    expect(normalizeWafCountryCodes([" ru ", "cn", "RU", "", "kp"])).toEqual(["RU", "CN", "KP"]);
    // `block nothing` and `allow nobody` are both silent disasters; CF rejects `{}` anyway.
    expect(wafCountryBlockExpression([])).toBeNull();
    expect(wafCountryBlockExpression(["", "  "])).toBeNull();
    expect(wafWpAdminGeoExpression([])).toBeNull();
    // Empty host lists are refused by the builder too (the validator refuses them first).
    expect(buildEdgeWafRules({ ...WAF_BUILD_INPUT, excludedHosts: [] }).ok).toBe(false);
    expect(buildEdgeWafRules({ ...WAF_BUILD_INPUT, agentHosts: [] }).ok).toBe(false);
  });

  it("waf-rule-upsert: an over-long host list is refused by the BUILDER (Cloudflare's 4,096-character limit)", () => {
    const hosts = Array.from({ length: 100 }, (_, index) => `a-rather-long-infrastructure-host-${index}.example.com`);
    const verdict = buildEdgeWafRules({ ...WAF_BUILD_INPUT, excludedHosts: hosts, agentHosts: [hosts[0] as string] });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) {
      expect(verdict.reason).toMatch(/doubleyoup-frontend-geo/);
      expect(verdict.reason).toMatch(new RegExp(`${WAF_EXPRESSION_MAX_LENGTH}-character`));
    }
  });

  it("waf-rule-upsert: strictest-first order, exact descriptions, plan caps and Managed Ruleset availability", () => {
    const ordered = edgeWafRulesInOrder(builtWafRules());
    expect(ordered.map((rule) => rule.description)).toEqual([
      "doubleyoup-country-block",
      "doubleyoup-wpadmin-geo",
      "doubleyoup-login-gate",
      "doubleyoup-frontend-geo",
      "skip managed WAF for cell-agent exec (internal bearer-authed endpoint)",
    ]);
    expect([...WAF_RULE_DESCRIPTIONS]).toEqual(ordered.map((rule) => rule.description));
    expect(new Set(ordered.map((rule) => rule.description)).size).toBe(ordered.length);
    // Cloudflare's per-plan custom-rule allowance (developers.cloudflare.com/waf/custom-rules).
    expect(wafCustomRuleCapForPlan("free")).toBe(5);
    expect(wafCustomRuleCapForPlan("pro")).toBe(20);
    expect(wafCustomRuleCapForPlan("business")).toBe(100);
    expect(wafCustomRuleCapForPlan("enterprise")).toBe(1000);
    // An unknown or missing plan is treated as the SMALLEST, so a guess can only refuse.
    expect(wafCustomRuleCapForPlan(null)).toBe(WAF_UNKNOWN_PLAN_RULE_CAP);
    expect(wafCustomRuleCapForPlan("some-new-plan")).toBe(5);
    // The Managed Ruleset is Pro and above; unknown => no.
    expect(planSupportsManagedRuleset("free")).toBe(false);
    expect(planSupportsManagedRuleset("pro")).toBe(true);
    expect(planSupportsManagedRuleset("business")).toBe(true);
    expect(planSupportsManagedRuleset("enterprise")).toBe(true);
    expect(planSupportsManagedRuleset(null)).toBe(false);
    expect(planSupportsManagedRuleset("some-new-plan")).toBe(false);
    expect(CLOUDFLARE_MANAGED_RULESET_ID).toBe("efb7b8c949ac4650a09736fc376e9aee");
    expect(buildManagedRulesetExecuteRule()).toEqual({
      description: MANAGED_RULESET_RULE_DESCRIPTION,
      expression: "true",
      action: "execute",
      action_parameters: { id: "efb7b8c949ac4650a09736fc376e9aee" },
      enabled: true,
    });
  });

  it("waf-rule-upsert: the drift check covers action, expression, enabled and action_parameters", () => {
    const loginGate = builtWafRules().loginGate;
    const echoed = {
      action: "managed_challenge",
      expression: EXPECTED_LOGIN_GATE_EXPRESSION,
      enabled: true,
    };
    expect(wafRuleDrifted(echoed, loginGate)).toBe(false);
    expect(wafRuleDrifted({ ...echoed, enabled: false }, loginGate)).toBe(true);
    expect(wafRuleDrifted({ ...echoed, action: "block" }, loginGate)).toBe(true);
    expect(wafRuleDrifted({ ...echoed, expression: "true" }, loginGate)).toBe(true);
    // A live rule Cloudflare echoes WITHOUT `enabled` is drift against our `enabled:true` — we
    // would rather PATCH a rule that was already right than leave a disabled one in place.
    expect(wafRuleDrifted({ action: echoed.action, expression: echoed.expression }, loginGate)).toBe(true);
    // A block/challenge rule carries no parameters: absent, null or {} all match; anything else is drift.
    expect(wafRuleDrifted({ ...echoed, action_parameters: null }, loginGate)).toBe(false);
    expect(wafRuleDrifted({ ...echoed, action_parameters: {} }, loginGate)).toBe(false);
    expect(wafRuleDrifted({ ...echoed, action_parameters: { response: { status_code: 200 } } }, loginGate)).toBe(true);
    // The skip rule's phases must match exactly; Cloudflare's own extra fields never count.
    const execSkip = builtWafRules().execSkip;
    const echoedSkip = { ...execSkip, id: "rule-1", ref: "cf-ref", version: "3", logging: { enabled: true } };
    expect(wafRuleDrifted(echoedSkip, execSkip)).toBe(false);
    expect(wafRuleDrifted({ ...echoedSkip, action_parameters: { phases: ["http_ratelimit"] } }, execSkip)).toBe(true);
    expect(wafRuleDrifted({ ...echoedSkip, action_parameters: undefined }, execSkip)).toBe(true);
  });

  // ── waf-rule-upsert: request-level behaviour ──────────────────────────────────────
  // A tiny evaluator for EXACTLY the clause grammar these five rules emit, so the policy is pinned
  // as REQUESTS rather than as strings. The orchestrator's twin test runs the same cases.

  interface SimulatedRequest {
    country: string;
    path: string;
    cookie: string;
    host: string;
    /** cf.verified_bot_category — "" for an ordinary visitor. */
    botCategory: string;
  }

  /** Split `text` on a top-level operator (never inside parentheses). Null when absent. */
  function splitTopLevel(text: string, operator: " and " | " or "): string[] | null {
    const parts: string[] = [];
    let depth = 0;
    let current = "";
    for (let index = 0; index < text.length; index += 1) {
      const char = text[index]!;
      if (char === "(") depth += 1;
      if (char === ")") depth -= 1;
      if (depth === 0 && text.startsWith(operator, index)) {
        parts.push(current);
        current = "";
        index += operator.length - 1;
        continue;
      }
      current += char;
    }
    if (parts.length === 0) return null;
    parts.push(current);
    return parts;
  }

  /** True when the whole string is ONE parenthesised group (not "(a) and (b)"). */
  function isWrappedInParentheses(text: string): boolean {
    if (!text.startsWith("(") || !text.endsWith(")")) return false;
    let depth = 0;
    for (let index = 0; index < text.length; index += 1) {
      if (text[index] === "(") depth += 1;
      if (text[index] === ")") depth -= 1;
      if (depth === 0 && index < text.length - 1) return false;
    }
    return true;
  }

  /**
   * The quoted members of a Rules-language set body, e.g. `"a" "b"` -> ["a", "b"]. A member can
   * hold spaces ("Search Engine Crawler"), so the body is read by its quoted strings, not split on spaces.
   */
  function setMembers(body: string): string[] {
    return [...body.matchAll(/"([^"]*)"/g)].map((match) => match[1]!);
  }

  function evaluateExpression(expression: string, request: SimulatedRequest): boolean {
    const text = expression.trim();

    const orParts = splitTopLevel(text, " or ");
    if (orParts) return orParts.some((part) => evaluateExpression(part, request));
    const andParts = splitTopLevel(text, " and ");
    if (andParts) return andParts.every((part) => evaluateExpression(part, request));
    if (text.startsWith("not ")) return !evaluateExpression(text.slice(4), request);
    if (isWrappedInParentheses(text)) return evaluateExpression(text.slice(1, -1), request);

    let match = /^ip\.geoip\.country in \{(.+)\}$/.exec(text);
    if (match) return setMembers(match[1]!).includes(request.country);
    match = /^http\.host in \{(.+)\}$/.exec(text);
    if (match) return setMembers(match[1]!).includes(request.host);
    match = /^http\.host eq "(.+)"$/.exec(text);
    if (match) return request.host === match[1]!;
    match = /^ends_with\(http\.host, "(.+)"\)$/.exec(text);
    if (match) return request.host.endsWith(match[1]!);
    match = /^cf\.verified_bot_category in \{(.+)\}$/.exec(text);
    if (match) return setMembers(match[1]!).includes(request.botCategory);
    match = /^cf\.verified_bot_category eq "(.+)"$/.exec(text);
    if (match) return request.botCategory === match[1]!;
    match = /^http\.request\.uri\.path contains "(.+)"$/.exec(text);
    if (match) return request.path.includes(match[1]!);
    match = /^http\.request\.uri\.path in \{(.+)\}$/.exec(text);
    if (match) return setMembers(match[1]!).includes(request.path);
    match = /^http\.request\.uri\.path eq "(.+)"$/.exec(text);
    if (match) return request.path === match[1]!;
    match = /^starts_with\(http\.request\.uri\.path, "(.+)"\)$/.exec(text);
    if (match) return request.path.startsWith(match[1]!);
    match = /^http\.cookie contains "(.+)"$/.exec(text);
    if (match) return request.cookie.includes(match[1]!);
    throw new Error(`evaluator does not understand clause: ${expression}`);
  }

  /**
   * The action of the FIRST matching TERMINATING rule, else "reaches-origin". The skip rule does not
   * decide a request's fate in this phase (it only switches the Managed Ruleset off), so it is
   * stepped over here and checked separately by managedRulesetSkipped().
   */
  function edgeVerdict(request: SimulatedRequest): "block" | "managed_challenge" | "reaches-origin" {
    const ordered: WafRule[] = edgeWafRulesInOrder(builtWafRules());
    for (const rule of ordered) {
      if (rule.action === "skip") continue;
      if (evaluateExpression(rule.expression, request)) return rule.action;
    }
    return "reaches-origin";
  }

  /** True when the /exec skip rule matches, i.e. the Managed Ruleset is skipped for this request. */
  function managedRulesetSkipped(request: SimulatedRequest): boolean {
    return evaluateExpression(builtWafRules().execSkip.expression, request);
  }

  const ANON_PAGE: SimulatedRequest = {
    country: "AU",
    path: "/about-us/",
    cookie: "_ga=GA1.1",
    host: "shop-production.example.com",
    botCategory: "",
  };

  it("waf-rule-upsert: a normal page from an allowed country is UNTOUCHED — it reaches the site", () => {
    for (const country of ["AU", "US", "GB", "NZ", "FR", "IE", "TH", "ID", "VN", "PH", "IN"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country })).toBe("reaches-origin");
    }
    expect(edgeVerdict({ ...ANON_PAGE, path: "/" })).toBe("reaches-origin");
    expect(edgeVerdict({ ...ANON_PAGE, path: "/shop/product/widget/" })).toBe("reaches-origin");
    // A customer domain (a CF-for-SaaS custom hostname on the zone) is covered by the same rules.
    expect(edgeVerdict({ ...ANON_PAGE, host: "www.customer-site.com.au" })).toBe("reaches-origin");
  });

  it("waf-rule-upsert: a country outside the allow-list is CHALLENGED on the front end — not blocked", () => {
    for (const country of ["DE", "ZA", "BR", "SG", "CA"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country })).toBe("managed_challenge");
      expect(edgeVerdict({ ...ANON_PAGE, country, host: "www.customer-site.com.au" })).toBe("managed_challenge");
    }
  });

  it("waf-rule-upsert: a VERIFIED search crawler is not challenged on the front end, but gets no admin surface", () => {
    const crawler = { ...ANON_PAGE, country: "US", botCategory: "Search Engine Crawler" };
    expect(edgeVerdict({ ...crawler, country: "DE" })).toBe("reaches-origin");
    // An UNVERIFIED claim (a spoofed user agent) is just an ordinary visitor.
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", botCategory: "" })).toBe("managed_challenge");
    // The admin geo rule runs first, so a crawler outside the allow-list still cannot reach wp-admin,
    // and a blocked country is blocked whoever it claims to be.
    expect(edgeVerdict({ ...crawler, country: "DE", path: "/wp-admin/" })).toBe("block");
    expect(edgeVerdict({ ...crawler, country: "RU" })).toBe("block");
  });

  it("waf-rule-upsert: verified AI Assistant and AI Search bots reach public pages outside the allow-list (hub#997)", () => {
    for (const botCategory of ["AI Assistant", "AI Search", "Search Engine Crawler"]) {
      const verifiedBot = { ...ANON_PAGE, country: "DE", botCategory };
      expect(edgeVerdict(verifiedBot), botCategory).toBe("reaches-origin");
      expect(edgeVerdict({ ...verifiedBot, path: "/shop/product/widget/" }), botCategory).toBe("reaches-origin");
    }
    // Not exempt: an empty category, AI Crawler (training) and an unrelated verified category.
    for (const botCategory of ["", "AI Crawler", "Monitoring & Analytics"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country: "DE", botCategory }), botCategory).toBe("managed_challenge");
    }
    // A spoofed bot name in the user agent is not a category: only Cloudflare's verified category counts.
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", botCategory: "" })).toBe("managed_challenge");
  });

  it("waf-rule-upsert: every verified AI category still gets the admin surface and the country block", () => {
    for (const botCategory of ["AI Assistant", "AI Search"]) {
      for (const path of ["/wp-admin", "/wp-admin/", "/wp-login.php"]) {
        expect(edgeVerdict({ ...ANON_PAGE, country: "DE", botCategory, path }), `${botCategory} ${path}`).toBe("block");
        // An allowed country keeps the login-gate challenge: the exemption never skips it.
        expect(edgeVerdict({ ...ANON_PAGE, country: "AU", botCategory, path }), `${botCategory} ${path}`).toBe(
          path === "/wp-admin" ? "reaches-origin" : "managed_challenge",
        );
      }
      for (const country of ["RU", "CN", "KP"]) {
        expect(edgeVerdict({ ...ANON_PAGE, country, botCategory }), `${botCategory} ${country}`).toBe("block");
      }
    }
  });

  it("waf-rule-upsert: the zone's infrastructure hosts and its per-site media hosts are NOT challenged", () => {
    const foreign = { ...ANON_PAGE, country: "DE" };
    // excludedHosts (the cell agent, the CF-for-SaaS fallback origin).
    expect(edgeVerdict({ ...foreign, host: "cell-x.example.com", path: "/health" })).toBe("reaches-origin");
    expect(edgeVerdict({ ...foreign, host: "host.example.com" })).toBe("reaches-origin");
    // A per-site media host: an image cannot solve a challenge, so it must never get one.
    expect(edgeVerdict({ ...foreign, host: "vegaevents-media.example.com", path: "/vegaevents/2026/10/a.jpg" })).toBe(
      "reaches-origin",
    );
    // The suffix carries the leading "-": `media.<zone>` and look-alikes outside the zone are NOT exempt.
    expect(edgeVerdict({ ...foreign, host: "media.example.com" })).toBe("managed_challenge");
    expect(edgeVerdict({ ...foreign, host: "vegaevents-media.example.com.attacker.net" })).toBe("managed_challenge");
    // Case-sensitive on purpose (byte-identity with the live rules): a mixed-case Host fails SAFE.
    expect(edgeVerdict({ ...foreign, host: "Cell-X.example.com" })).toBe("managed_challenge");
    // Exempt from the CHALLENGE only — the country block and the admin rules still apply there.
    expect(edgeVerdict({ ...foreign, country: "RU", host: "cell-x.example.com" })).toBe("block");
    expect(edgeVerdict({ ...foreign, host: "host.example.com", path: "/wp-login.php" })).toBe("block");
  });

  it("waf-rule-upsert: the Managed Ruleset is skipped for EVERY path on an agent host — and nowhere else", () => {
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "cell-x.example.com", path: "/exec" })).toBe(true);
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "cell-x.example.com", path: "/exec/async" })).toBe(true);
    // The agents' other endpoints carry the same kind of body (review H1), so they are skipped too.
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "cell-x.example.com", path: "/provision-site" })).toBe(true);
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "cell-x.example.com", path: "/health" })).toBe(true);
    // /exec on any other host, or a mixed-case agent host: the Managed Ruleset runs.
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "host.example.com", path: "/exec" })).toBe(false);
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "shop-production.example.com", path: "/exec" })).toBe(false);
    expect(managedRulesetSkipped({ ...ANON_PAGE, host: "CELL-X.example.com", path: "/exec" })).toBe(false);
  });

  it("waf-rule-upsert: a blocked country does NOT reach the site, on any path", () => {
    for (const country of ["RU", "CN", "KP"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country })).toBe("block");
      // The country block is FIRST, so a blocked country is blocked on the login surface too —
      // never handed the softer managed challenge, and no exemption rescues it.
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-login.php" })).toBe("block");
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/" })).toBe("block");
      expect(
        edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/admin-ajax.php", cookie: "wordpress_logged_in_x=a" }),
      ).toBe("block");
    }
  });

  it("waf-rule-upsert: /wp-admin and /wp-login.php from a non-allowed country are BLOCKED", () => {
    for (const country of ["DE", "ZA", "BR", "SG"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/" })).toBe("block");
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-login.php" })).toBe("block");
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/edit.php" })).toBe("block");
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/network/sites.php" })).toBe("block");
      // The BARE path, with no trailing slash: WordPress 301s it to /wp-admin/, and that redirect
      // must not be reachable either. This is why the geo rule's prefix carries NO trailing slash
      // while the login gate's does — do not harmonise them.
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin" })).toBe("block");
      // The admin-geo rule runs BEFORE the login gate, so the gate's logged-in-cookie exemption
      // does not rescue a non-allowed country.
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/", cookie: "wordpress_logged_in_x=a" })).toBe("block");
    }
  });

  it("waf-rule-upsert: admin-ajax.php from a NON-allowed country is NOT blocked — it is front-end, so it gets the front-end challenge", () => {
    // The bug the 2026-10-04 exemption fixes: admin-ajax.php serves contact forms, add-to-cart, search
    // filters and load-more in most themes and plugins. The admin rules must not BLOCK it. A visitor
    // from outside the allow-list meets the same front-end challenge as on every other page.
    for (const country of ["DE", "ZA", "BR", "SG"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/admin-ajax.php" })).toBe("managed_challenge");
    }
    // An allow-listed country reaches it — the login gate exempts it too, so the exemptions agree.
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/admin-ajax.php" })).toBe("reaches-origin");
    // The exemption is EXACT, not a prefix: it must not become a hole.
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-admin/admin-ajax.php.bak" })).toBe("block");
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-admin/admin-ajax.phpx" })).toBe("block");
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-admin/admin-post.php" })).toBe("block");
    // A BLOCKED country still gets nothing: the country rule runs first and has no exemptions.
    for (const country of ["RU", "CN", "KP"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/wp-admin/admin-ajax.php" })).toBe("block");
    }
  });

  it("waf-rule-upsert: the exempt core static files reach the origin from an allowed country with no cookies (doubleyoup#881)", () => {
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/js/password-strength-meter.min.js" })).toBe("reaches-origin");
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/js/password-strength-meter.js" })).toBe("reaches-origin");
    // The rest of the admin surface stays challenged, and /wp-login.php has no exemption.
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-login.php" })).toBe("managed_challenge");
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/" })).toBe("managed_challenge");
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/js/common.min.js" })).toBe("managed_challenge");
    // Near misses: the exemption is an exact path, never a prefix and never a .php path.
    for (const nearMiss of [
      "/wp-admin/js/password-strength-meter.min.js.php",
      "/wp-admin/js/password-strength-meter.min.jsx",
      "/wp-admin/js/password-strength-meter.min.js/x",
      "/wp-admin/js/password-strength-meter.php",
    ]) {
      expect(edgeVerdict({ ...ANON_PAGE, path: nearMiss })).toBe("managed_challenge");
    }
  });

  it("waf-rule-upsert: the exempt core static files from a NON-allowed country are not blocked by the admin geo rule, only front-end challenged (doubleyoup#881)", () => {
    for (const exemptPath of [
      "/wp-admin/js/password-strength-meter.min.js",
      "/wp-admin/js/password-strength-meter.js",
    ]) {
      expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: exemptPath })).toBe("managed_challenge");
      // A blocked country still gets nothing: the country rule runs first.
      expect(edgeVerdict({ ...ANON_PAGE, country: "RU", path: exemptPath })).toBe("block");
    }
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-admin/js/common.min.js" })).toBe("block");
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-admin/js/password-strength-meter.min.js.php" })).toBe("block");
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-admin/js/password-strength-meter.min.jsx" })).toBe("block");
  });

  it("waf-rule-upsert: the admin-geo rule is ANCHORED at the path root — an ordinary article is not admin", () => {
    // The regression `starts_with` fixes (2026-10-04). The rule used to say `contains "/wp-admin"`,
    // which matched the substring ANYWHERE, so a visitor outside the allow-list was BLOCKED from an
    // ordinary article whose URL happens to contain "wp-admin". Now that visitor meets only the
    // front-end challenge, like on any other article.
    for (const country of ["DE", "ZA", "BR", "SG"]) {
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/docs/wp-admin-tips/" })).toBe("managed_challenge");
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/blog/how-to-secure-wp-admin/" })).toBe("managed_challenge");
      // A WordPress install BELOW the docroot root would also fall out of the admin rule — the
      // deliberate trade. Nothing on this platform can produce one, so this pins the trade, not a layout.
      expect(edgeVerdict({ ...ANON_PAGE, country, path: "/blog/wp-admin/" })).toBe("managed_challenge");
    }
    expect(edgeVerdict({ ...ANON_PAGE, path: "/docs/wp-admin-tips/" })).toBe("reaches-origin");
    // The one false positive `starts_with` keeps: a ROOT path that begins "wp-admin". No WordPress
    // route uses it, and it is a far smaller surface than any-substring-anywhere.
    expect(edgeVerdict({ ...ANON_PAGE, country: "DE", path: "/wp-administrator/" })).toBe("block");
  });

  it("waf-rule-upsert: the login gate challenges an ALLOWED country's login surface, with its one exemption", () => {
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-login.php" })).toBe("managed_challenge");
    // A forged logged-in cookie must NOT bypass the login endpoint itself.
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-login.php", cookie: "wordpress_logged_in_x=a" })).toBe("managed_challenge");
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/" })).toBe("managed_challenge");
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/options-general.php" })).toBe("managed_challenge");
    // ...except admin-ajax.
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/admin-ajax.php" })).toBe("reaches-origin");
    // doubleyoup#759: a logged-in cookie is NOT an exemption any more; anyone can send (forge) it.
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin/", cookie: "_ga=1; wordpress_logged_in_abc=a%7C1" })).toBe("managed_challenge");
    // The login gate's prefix DOES carry a trailing slash, so bare /wp-admin is not challenged —
    // it is a 301 into /wp-admin/, which is. The geo rule above covers the bare path.
    expect(edgeVerdict({ ...ANON_PAGE, path: "/wp-admin" })).toBe("reaches-origin");
  });

  // ── wp-cli (twin of the app's rules) ──────────────────────────────────────────────

  it("wp-cli: accepts BOTH docroot forms (/var/www/<slug> and /sites/<slug>/public) and returns only known keys", () => {
    expect(validateWpCliParams({ ...WP_CLI_PARAMS, extra: "x" })).toEqual({ ok: true, params: WP_CLI_PARAMS });
    // Docker-era /var/www form.
    expect(validateWpCliParams({ docroot: "/var/www/site1", args: ["cache"] }).ok).toBe(true);
    // Storage-tier /sites/<slug>/public form — the live cell layout, incl. real dogfood slugs.
    expect(validateWpCliParams({ docroot: "/sites/geelongns/public", args: ["option", "get", "siteurl"] }).ok).toBe(true);
    expect(validateWpCliParams({ docroot: "/sites/docs-892769/public", args: ["cache"] }).ok).toBe(true);
    expect(validateWpCliParams({ docroot: "/sites/examplegamer-19f933/public", args: ["cache"] }).ok).toBe(true);
    // A 30-arg list is the max.
    expect(
      validateWpCliParams({ docroot: "/var/www/a", args: Array.from({ length: 30 }, (_, i) => `a${i}`) }).ok,
    ).toBe(true);
  });

  it("wp-cli: rejects a bad docroot (wrong root, traversal, trailing slash, extra/short segment, bad slug, metachars)", () => {
    const bad = (docroot: unknown) => validateWpCliParams({ docroot, args: ["option", "get", "siteurl"] });
    expect(validateWpCliParams(null).ok).toBe(false);
    expect(validateWpCliParams("string").ok).toBe(false);
    expect(bad(42).ok).toBe(false);
    expect(bad("").ok).toBe(false);
    expect(bad("/etc/passwd").ok).toBe(false); // wrong root
    expect(bad("relative/path").ok).toBe(false); // not absolute
    // /var/www/<slug> form
    expect(bad("/var/www/").ok).toBe(false); // no slug
    expect(bad("/var/www/site/").ok).toBe(false); // trailing slash
    expect(bad("/var/www/site/public").ok).toBe(false); // extra path segment
    expect(bad("/var/www/../etc").ok).toBe(false); // traversal
    expect(bad("/var/www/../../etc/passwd").ok).toBe(false); // traversal
    expect(bad("/var/www/Site").ok).toBe(false); // uppercase slug
    expect(bad("/var/www/site;rm").ok).toBe(false); // shell metachar
    expect(bad("/var/www/site space").ok).toBe(false); // space
    // /sites/<slug>/public form
    expect(bad("/sites//public").ok).toBe(false); // empty slug
    expect(bad("/sites/site").ok).toBe(false); // missing /public suffix
    expect(bad("/sites/site/private").ok).toBe(false); // non-/public suffix
    expect(bad("/sites/site/public/").ok).toBe(false); // trailing slash
    expect(bad("/sites/site/public/wp").ok).toBe(false); // extra path segment past /public
    expect(bad("/sites/x/public/../..").ok).toBe(false); // traversal
    expect(bad("/sites/Site/public").ok).toBe(false); // uppercase slug
    expect(bad("/sites/site;rm/public").ok).toBe(false); // shell metachar in slug
    expect(bad("/sites/site space/public").ok).toBe(false); // space
  });

  it("wp-cli: rejects a bad args list (missing, empty, oversized, non-string, empty entry, mega-string)", () => {
    const bad = (args: unknown) => validateWpCliParams({ docroot: "/var/www/example", args });
    expect(bad(undefined).ok).toBe(false); // missing
    expect(bad("option get siteurl").ok).toBe(false); // not an array
    expect(bad([]).ok).toBe(false); // empty
    expect(bad(Array.from({ length: 31 }, () => "x")).ok).toBe(false); // oversized
    expect(bad(["option", 42]).ok).toBe(false); // non-string entry
    expect(bad(["option", ""]).ok).toBe(false); // empty entry
    expect(bad(["option", "a".repeat(8193)]).ok).toBe(false); // over per-arg cap
  });

  it("wp-cli: does NOT reject metacharacters in args (they are shell-quoted by the actuator, not banned here)", () => {
    // The injection defense is per-arg shell-quoting in the actuator, NOT charset-banning here —
    // a real wp-cli value can legitimately contain these characters, so validation must accept them.
    expect(validateWpCliParams({ docroot: "/var/www/example", args: ["option", "update", "blogname", "A; B & C"] }).ok).toBe(true);
    expect(validateWpCliParams({ docroot: "/var/www/example", args: ["eval", "$(reboot)"] }).ok).toBe(true);
    expect(validateWpCliParams({ docroot: "/var/www/example", args: ["x", "`id`"] }).ok).toBe(true);
    expect(validateWpCliParams({ docroot: "/var/www/example", args: ["say", "it's \"quoted\""] }).ok).toBe(true);
  });

  // ── db-export (twin of the app's rules) ───────────────────────────────────────────

  it("db-export: accepts BOTH docroot forms + a well-formed objectKey and returns only known keys", () => {
    expect(validateDbExportParams({ ...DB_EXPORT_PARAMS, extra: "x" })).toEqual({ ok: true, params: DB_EXPORT_PARAMS });
    expect(validateDbExportParams({ docroot: "/var/www/site1", objectKey: "db-exports/site1-2026-09-07t01-02-03z.sql" }).ok).toBe(true);
    expect(validateDbExportParams({ docroot: "/sites/docs-892769/public", objectKey: "db-exports/docs-892769-20260907.sql" }).ok).toBe(true);
    // Dots and underscores are legitimate inside the filename; the shortest name is one char.
    expect(validateDbExportParams({ docroot: "/var/www/a", objectKey: "db-exports/a.sql" }).ok).toBe(true);
    expect(validateDbExportParams({ docroot: "/var/www/a", objectKey: "db-exports/a_b.c-d.sql" }).ok).toBe(true);
    // The longest admissible name: 1 + 120 chars before ".sql".
    expect(validateDbExportParams({ docroot: "/var/www/a", objectKey: `db-exports/a${"b".repeat(120)}.sql` }).ok).toBe(true);
  });

  it("db-export: rejects a bad docroot with the same grammar as wp-cli", () => {
    const bad = (docroot: unknown) => validateDbExportParams({ docroot, objectKey: DB_EXPORT_PARAMS.objectKey });
    expect(validateDbExportParams(null).ok).toBe(false);
    expect(validateDbExportParams("string").ok).toBe(false);
    expect(bad(undefined).ok).toBe(false);
    expect(bad("/etc/passwd").ok).toBe(false); // wrong root
    expect(bad("/var/www/../etc").ok).toBe(false); // traversal
    expect(bad("/var/www/site/").ok).toBe(false); // trailing slash
    expect(bad("/sites/site").ok).toBe(false); // missing /public
    expect(bad("/sites/x/public/../..").ok).toBe(false); // traversal
    expect(bad("/sites/Site/public").ok).toBe(false); // uppercase slug
    expect(bad("/sites/site;rm/public").ok).toBe(false); // shell metachar
  });

  it("db-export: rejects a bad objectKey (prefix, leading slash, extra segment, '..', case, suffix, charset, length)", () => {
    const bad = (objectKey: unknown) => validateDbExportParams({ docroot: DB_EXPORT_PARAMS.docroot, objectKey });
    expect(bad(undefined).ok).toBe(false); // missing
    expect(bad(42).ok).toBe(false); // non-string
    expect(bad("").ok).toBe(false);
    expect(bad("geelongns.sql").ok).toBe(false); // outside the db-exports/ prefix
    expect(bad("backups/geelongns.sql").ok).toBe(false); // wrong prefix
    expect(bad("/db-exports/geelongns.sql").ok).toBe(false); // leading slash
    expect(bad("db-exports/").ok).toBe(false); // no name
    expect(bad("db-exports/.sql").ok).toBe(false); // empty name
    expect(bad("db-exports/sub/geelongns.sql").ok).toBe(false); // extra path segment
    expect(bad("db-exports/../etc/passwd.sql").ok).toBe(false); // traversal
    expect(bad("db-exports/a..sql").ok).toBe(false); // ".." inside the name (explicit rule)
    expect(bad("db-exports/-lead.sql").ok).toBe(false); // must start alphanumeric
    expect(bad("db-exports/Geelongns.sql").ok).toBe(false); // uppercase
    expect(bad("db-exports/geelongns.SQL").ok).toBe(false); // uppercase suffix
    expect(bad("db-exports/geelongns.sql.gz").ok).toBe(false); // not .sql
    expect(bad("db-exports/geelongns").ok).toBe(false); // no suffix
    expect(bad("db-exports/geelongns 1.sql").ok).toBe(false); // space
    expect(bad("db-exports/geelongns;rm.sql").ok).toBe(false); // shell metachar
    expect(bad("db-exports/geelongns?x=1.sql").ok).toBe(false); // URL metachar
    expect(bad("db-exports/geelongns%2f.sql").ok).toBe(false); // percent-encoding
    expect(bad(`db-exports/a${"b".repeat(121)}.sql`).ok).toBe(false); // one over the length cap
  });

  it("db-export: a verdict names the offending field", () => {
    const docrootVerdict = validateDbExportParams({ docroot: "/etc", objectKey: DB_EXPORT_PARAMS.objectKey });
    expect(docrootVerdict.ok).toBe(false);
    if (!docrootVerdict.ok) expect(docrootVerdict.reason).toMatch(/^docroot must be/);
    const keyVerdict = validateDbExportParams({ docroot: DB_EXPORT_PARAMS.docroot, objectKey: "x.sql" });
    expect(keyVerdict.ok).toBe(false);
    if (!keyVerdict.ok) expect(keyVerdict.reason).toMatch(/^objectKey must be db-exports\//);
  });

  // ── db-import (twin of the app's rules; same two-field shape as db-export) ─────────
  it("db-import: accepts BOTH docroot forms + a well-formed objectKey and returns only known keys", () => {
    expect(validateDbImportParams({ ...DB_IMPORT_PARAMS, extra: "x" })).toEqual({ ok: true, params: DB_IMPORT_PARAMS });
    expect(validateDbImportParams({ docroot: "/var/www/site1", objectKey: "db-exports/site1-2026-09-07t01-02-03z.sql" }).ok).toBe(true);
    expect(validateDbImportParams({ docroot: "/sites/docs-892769/public", objectKey: "db-exports/docs-892769-20260907.sql" }).ok).toBe(true);
  });

  it("db-import: rejects a bad docroot with the same grammar as wp-cli/db-export", () => {
    const bad = (docroot: unknown) => validateDbImportParams({ docroot, objectKey: DB_IMPORT_PARAMS.objectKey });
    expect(validateDbImportParams(null).ok).toBe(false);
    expect(bad("/etc").ok).toBe(false);
    expect(bad("/var/www/../etc").ok).toBe(false);
    expect(bad("/sites/geelongns").ok).toBe(false); // missing /public
    expect(bad("/var/www/Site").ok).toBe(false); // uppercase slug
    expect(bad("/var/www/site/").ok).toBe(false); // trailing slash
  });

  it("db-import: rejects a bad objectKey (prefix, leading slash, extra segment, '..', case, suffix, charset)", () => {
    const bad = (objectKey: unknown) => validateDbImportParams({ docroot: DB_IMPORT_PARAMS.docroot, objectKey });
    expect(bad("geelongns.sql").ok).toBe(false); // outside the db-exports/ prefix
    expect(bad("/db-exports/geelongns.sql").ok).toBe(false); // leading slash
    expect(bad("db-exports/sub/geelongns.sql").ok).toBe(false); // extra path segment
    expect(bad("db-exports/../etc/passwd.sql").ok).toBe(false); // traversal
    expect(bad("db-exports/a..sql").ok).toBe(false); // ".." inside the name
    expect(bad("db-exports/Geelongns.sql").ok).toBe(false); // uppercase
    expect(bad("db-exports/geelongns.SQL").ok).toBe(false); // uppercase suffix
    expect(bad("db-exports/geelongns.sql.gz").ok).toBe(false); // not .sql
    expect(bad("db-exports/geelongns;rm.sql").ok).toBe(false); // shell metachar
  });

  it("db-import: a verdict names the offending field", () => {
    const docrootVerdict = validateDbImportParams({ docroot: "/etc", objectKey: DB_IMPORT_PARAMS.objectKey });
    expect(docrootVerdict.ok).toBe(false);
    if (!docrootVerdict.ok) expect(docrootVerdict.reason).toMatch(/^docroot must be/);
    const keyVerdict = validateDbImportParams({ docroot: DB_IMPORT_PARAMS.docroot, objectKey: "x.sql" });
    expect(keyVerdict.ok).toBe(false);
    if (!keyVerdict.ok) expect(keyVerdict.reason).toMatch(/^objectKey must be db-exports\//);
  });

  // ── provision-ssh-keys (twin of the app's rules) ──────────────────────────────────
  // The gateway writes each `authorizedKeys` line into an authorized_keys FILE, so the strict
  // single-line OpenSSH grammar (+ the length/array caps) is the guard against a smuggled second
  // authorized_keys line or a private key.
  const SSH_ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample000000000000000000000000000000000 dev@laptop";
  const SSH_RSA = `ssh-rsa ${"A".repeat(372)}== ci@runner`;
  const SSH_ECDSA = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBExample00000000000";
  const SSH_KEYS_PARAMS = { project: "dy-agency-proof", slug: "geelongns", authorizedKeys: [SSH_ED25519], generation: 7 };

  it("provision-ssh-keys: accepts ed25519 / rsa / ecdsa keys, an EMPTY set (revoke-all), and returns only known keys", () => {
    expect(validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, extra: "x" })).toEqual({ ok: true, params: SSH_KEYS_PARAMS });
    expect(validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, authorizedKeys: [SSH_RSA] }).ok).toBe(true);
    expect(validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, authorizedKeys: [SSH_ECDSA] }).ok).toBe(true);
    // A key WITHOUT a comment is valid (the comment is optional).
    expect(
      validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, authorizedKeys: [SSH_ED25519.split(" ").slice(0, 2).join(" ")] }).ok,
    ).toBe(true);
    // The FULL desired set can be empty — that revokes every key on the gateway.
    expect(validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, authorizedKeys: [] })).toEqual({
      ok: true,
      params: { project: "dy-agency-proof", slug: "geelongns", authorizedKeys: [], generation: 7 },
    });
    // Multiple keys are rebuilt into a fresh array of exactly the validated lines.
    expect(
      validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, authorizedKeys: [SSH_ED25519, SSH_RSA] }),
    ).toEqual({ ok: true, params: { project: "dy-agency-proof", slug: "geelongns", authorizedKeys: [SSH_ED25519, SSH_RSA], generation: 7 } });
  });

  it("provision-ssh-keys: rejects a bad project / slug field by field", () => {
    const bad = (overrides: Record<string, unknown>) => validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, ...overrides });
    expect(validateProvisionSshKeysParams(null).ok).toBe(false);
    expect(validateProvisionSshKeysParams("string").ok).toBe(false);
    expect(validateProvisionSshKeysParams([]).ok).toBe(false);
    // project (GCP project grammar)
    expect(bad({ project: "" }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false); // uppercase
    expect(bad({ project: "ab" }).ok).toBe(false); // too short
    expect(bad({ project: 42 }).ok).toBe(false);
    // slug (storage-tier grammar, <=27)
    expect(bad({ slug: "" }).ok).toBe(false);
    expect(bad({ slug: "Geelongns" }).ok).toBe(false); // uppercase
    expect(bad({ slug: "a".repeat(28) }).ok).toBe(false); // too long for site_<slug>
    expect(bad({ slug: "bad_slug" }).ok).toBe(false); // underscore not in [a-z0-9-]
    expect(bad({ slug: 7 }).ok).toBe(false);
  });

  it("provision-ssh-keys: rejects a private key, a multi-line value, garbage, an over-cap key, and an over-long list", () => {
    const bad = (authorizedKeys: unknown) => validateProvisionSshKeysParams({ ...SSH_KEYS_PARAMS, authorizedKeys });
    // A PEM PRIVATE key has no key-type token -> rejected.
    expect(bad(["-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"]).ok).toBe(false);
    // A multi-line value could smuggle a second authorized_keys line -> rejected (anchored regex).
    expect(bad([`${SSH_ED25519}\nssh-ed25519 AAAAsecond key`]).ok).toBe(false);
    expect(bad([`${SSH_ED25519}\r\nevil`]).ok).toBe(false);
    // Garbage / wrong type / empty entry / non-string.
    expect(bad(["not a key"]).ok).toBe(false);
    expect(bad(["ssh-dss AAAAB3Nza..."]).ok).toBe(false); // dss is not on the type allowlist
    expect(bad([""]).ok).toBe(false);
    expect(bad([42]).ok).toBe(false);
    // authorizedKeys must be an ARRAY.
    expect(bad(SSH_ED25519).ok).toBe(false);
    expect(bad(undefined).ok).toBe(false);
    // Over the per-key length cap (8192).
    expect(bad([`ssh-rsa ${"A".repeat(9000)}`]).ok).toBe(false);
    // Over the array cap (50).
    expect(bad(Array.from({ length: 51 }, () => SSH_ED25519)).ok).toBe(false);
  });

  // ── gcp-instance-create (twin of the app's rules) ─────────────────────────────────
  // The four fields are the ONLY job-derived data that reaches Google (two as URL path segments,
  // all four in the JSON body), so these grammars ARE the injection guard.

  it("gcp-instance-create: accepts valid params and returns ONLY the four known keys", () => {
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, extra: "x" })).toEqual({
      ok: true,
      params: GCP_INSTANCE_PARAMS,
    });
    // Other real zones / machine types.
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, zone: "us-central1-f" }).ok).toBe(true);
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, zone: "europe-west4-b" }).ok).toBe(true);
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, machineType: "n2-standard-4" }).ok).toBe(true);
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, machineType: "e2-custom-2-4096" }).ok).toBe(true);
    // Grammar edges: a 6-char + a 30-char project, a 1-char + a 63-char name.
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, project: "abcde1" }).ok).toBe(true);
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, project: `a${"b".repeat(28)}1` }).ok).toBe(true);
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, name: "a" }).ok).toBe(true);
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, name: `a${"b".repeat(61)}1` }).ok).toBe(true);
  });

  it("gcp-instance-create: rejects bad input field by field (URL/JSON metacharacters, case, length, shape)", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, ...overrides });

    expect(validateGcpInstanceCreateParams(null).ok).toBe(false);
    expect(validateGcpInstanceCreateParams("string").ok).toBe(false);
    expect(validateGcpInstanceCreateParams([]).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false); // missing
    expect(bad({ project: 42 }).ok).toBe(false); // non-string
    expect(bad({ project: "" }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false); // uppercase
    expect(bad({ project: "abcde" }).ok).toBe(false); // too short (5)
    expect(bad({ project: `a${"b".repeat(29)}1` }).ok).toBe(false); // too long (31)
    expect(bad({ project: "1dy-agency" }).ok).toBe(false); // digit first
    expect(bad({ project: "dy-agency-" }).ok).toBe(false); // hyphen last
    expect(bad({ project: "dy-agency/x" }).ok).toBe(false); // path separator
    expect(bad({ project: "dy-agency.x" }).ok).toBe(false); // dot
    expect(bad({ project: "dy-agency%2f" }).ok).toBe(false); // percent-encoding
    expect(bad({ project: "../dy-agency" }).ok).toBe(false); // traversal
    // zone
    expect(bad({ zone: undefined }).ok).toBe(false); // missing
    expect(bad({ zone: "Australia-Southeast1-a" }).ok).toBe(false); // uppercase
    expect(bad({ zone: "australia-southeast1" }).ok).toBe(false); // a region, not a zone
    expect(bad({ zone: "australia-southeast1-ab" }).ok).toBe(false); // two-letter suffix
    expect(bad({ zone: "australia-southeast1-a/../.." }).ok).toBe(false); // traversal
    expect(bad({ zone: "australia southeast1-a" }).ok).toBe(false); // space
    expect(bad({ zone: "australia-southeast1-a?x=1" }).ok).toBe(false); // URL metachar
    expect(bad({ zone: `${"a".repeat(60)}-b1-c` }).ok).toBe(false); // over the length cap
    // name
    expect(bad({ name: undefined }).ok).toBe(false); // missing
    expect(bad({ name: "" }).ok).toBe(false);
    expect(bad({ name: "Bad-Name" }).ok).toBe(false); // uppercase
    expect(bad({ name: "1vm" }).ok).toBe(false); // digit first
    expect(bad({ name: "-lead" }).ok).toBe(false); // hyphen first
    expect(bad({ name: "trail-" }).ok).toBe(false); // hyphen last
    expect(bad({ name: `a${"b".repeat(63)}` }).ok).toBe(false); // 64 chars
    expect(bad({ name: "a.b" }).ok).toBe(false); // dot
    expect(bad({ name: "a/b" }).ok).toBe(false); // path separator
    expect(bad({ name: "a b" }).ok).toBe(false); // space
    // machineType
    expect(bad({ machineType: undefined }).ok).toBe(false); // missing
    expect(bad({ machineType: "e2small" }).ok).toBe(false); // no hyphen
    expect(bad({ machineType: "E2-small" }).ok).toBe(false); // uppercase
    expect(bad({ machineType: "e2-small/x" }).ok).toBe(false); // path separator
    expect(bad({ machineType: "e2-small?x" }).ok).toBe(false); // URL metachar
    expect(bad({ machineType: "e2-small x" }).ok).toBe(false); // space
    expect(bad({ machineType: `e2-${"a".repeat(64)}` }).ok).toBe(false); // over the length cap
  });

  it("gcp-instance-create: a verdict names the offending field", () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ zone: "nope" }, /^zone must be/],
      [{ name: "Bad" }, /^name must be/],
      [{ machineType: "nope" }, /^machineType must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, ...overrides });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  it("gcp-instance-create: accepts an OPTIONAL dataDiskGb at the range edges and carries it as a fifth key", () => {
    // Absent => still ONLY the four keys (backward-compatible; the acceptance test above proves this too).
    expect(validateGcpInstanceCreateParams(GCP_INSTANCE_PARAMS)).toEqual({ ok: true, params: GCP_INSTANCE_PARAMS });
    // Present at the floor (10), the ceiling (65536), and a mid value => the fifth key rides through.
    for (const size of [10, 200, 65536]) {
      expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, dataDiskGb: size })).toEqual({
        ok: true,
        params: { ...GCP_INSTANCE_PARAMS, dataDiskGb: size },
      });
    }
    // An explicit `undefined` is the same as absent — accepted, and the key is NOT added.
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, dataDiskGb: undefined })).toEqual({
      ok: true,
      params: GCP_INSTANCE_PARAMS,
    });
  });

  it("gcp-instance-create: rejects an out-of-range or non-integer dataDiskGb, and names the field", () => {
    const bad = (dataDiskGb: unknown) => validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, dataDiskGb });
    expect(bad(9).ok).toBe(false); // below the floor
    expect(bad(65537).ok).toBe(false); // above the ceiling
    expect(bad(0).ok).toBe(false);
    expect(bad(-10).ok).toBe(false);
    expect(bad(10.5).ok).toBe(false); // not an integer
    expect(bad(Number.NaN).ok).toBe(false);
    expect(bad(Number.POSITIVE_INFINITY).ok).toBe(false);
    expect(bad("20").ok).toBe(false); // a string, not a number
    expect(bad(null).ok).toBe(false); // null is not "absent"
    expect(bad({}).ok).toBe(false);
    const verdict = bad(9);
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(/^dataDiskGb/);
  });

  // ── gcp-instance-create: the OPTIONAL networking fields (planning/34 phase 2) ────────
  // network / subnetwork / tags / externalIp / startupScript. Each is checked only when present and
  // rides in the fresh params object ONLY when present, so an absent field keeps the signed params
  // (and the instance body) identical to the four-field form.

  const GCP_INSTANCE_NETWORKING = {
    network: "dy-cell-australia-southeast1",
    subnetwork: "dy-cell-australia-southeast1-subnet",
    tags: ["dy-gateway", "dy-cell-node"],
    externalIp: "35.244.66.16",
    startupScript: "#!/bin/sh\necho 'hello; $(whoami)' > \"/tmp/x y\"\n",
  };

  it("gcp-instance-create: accepts the OPTIONAL networking fields and carries each ONLY when present", () => {
    const full = { ...GCP_INSTANCE_PARAMS, dataDiskGb: 200, ...GCP_INSTANCE_NETWORKING };
    expect(validateGcpInstanceCreateParams({ ...full, extra: "x" })).toEqual({ ok: true, params: full });
    // Each field alone rides as the ONLY extra key.
    for (const [field, value] of Object.entries(GCP_INSTANCE_NETWORKING)) {
      expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, [field]: value })).toEqual({
        ok: true,
        params: { ...GCP_INSTANCE_PARAMS, [field]: value },
      });
    }
    // An explicit `undefined` is the same as absent — none of the keys is added.
    expect(
      validateGcpInstanceCreateParams({
        ...GCP_INSTANCE_PARAMS,
        network: undefined,
        subnetwork: undefined,
        tags: undefined,
        externalIp: undefined,
        startupScript: undefined,
      }),
    ).toEqual({ ok: true, params: GCP_INSTANCE_PARAMS });
    // The edges: 64 tags (Google's cap), a 256 KB startup script, and the tags array is a FRESH copy.
    const maxTags = Array.from({ length: 64 }, (_, i) => `tag-${i}`);
    const tagsVerdict = validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, tags: maxTags });
    expect(tagsVerdict.ok).toBe(true);
    if (tagsVerdict.ok) {
      expect(tagsVerdict.params.tags).toEqual(maxTags);
      expect(tagsVerdict.params.tags).not.toBe(maxTags);
    }
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, startupScript: "x".repeat(256 * 1024) }).ok).toBe(true);
    // A startup script is OPAQUE: shell metacharacters, quotes, newlines, unicode all pass.
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, startupScript: "rm -rf / ; `id` $(x) \"q\" 'q' \\ é\n" }).ok).toBe(true);
  });

  it("gcp-instance-create: rejects a bad optional networking field (a URL or another project's network is NOT a name), and names it", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, ...overrides });

    // network / subnetwork — bare resource names ONLY: never a URL, a path, or another project.
    for (const field of ["network", "subnetwork"]) {
      expect(bad({ [field]: "" }).ok).toBe(false);
      expect(bad({ [field]: 42 }).ok).toBe(false);
      expect(bad({ [field]: null }).ok).toBe(false); // null is not "absent"
      expect(bad({ [field]: "Bad-Net" }).ok).toBe(false); // uppercase
      expect(bad({ [field]: "1net" }).ok).toBe(false); // digit first
      expect(bad({ [field]: "net-" }).ok).toBe(false); // hyphen last
      expect(bad({ [field]: "global/networks/default" }).ok).toBe(false); // a relative URL
      expect(bad({ [field]: "projects/victim/global/networks/vpc" }).ok).toBe(false); // another project
      expect(bad({ [field]: "https://www.googleapis.com/compute/v1/projects/victim/global/networks/vpc" }).ok).toBe(false);
      expect(bad({ [field]: "../default" }).ok).toBe(false); // traversal
      expect(bad({ [field]: "a.b" }).ok).toBe(false); // dot
      expect(bad({ [field]: `a${"b".repeat(63)}` }).ok).toBe(false); // 64 chars
      const verdict = bad({ [field]: "Bad" });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(new RegExp(`^${field}, when present, must be a Compute Engine resource name`));
    }
    // tags — 1-64 resource names
    expect(bad({ tags: [] }).ok).toBe(false); // present but empty
    expect(bad({ tags: "dy-gateway" }).ok).toBe(false); // not an array
    expect(bad({ tags: null }).ok).toBe(false);
    expect(bad({ tags: ["Dy-Gateway"] }).ok).toBe(false); // uppercase
    expect(bad({ tags: ["dy gateway"] }).ok).toBe(false); // space
    expect(bad({ tags: ["dy/gateway"] }).ok).toBe(false); // path separator
    expect(bad({ tags: [42] }).ok).toBe(false); // non-string entry
    expect(bad({ tags: ["ok", ""] }).ok).toBe(false); // empty entry
    expect(bad({ tags: Array.from({ length: 65 }, (_, i) => `tag-${i}`) }).ok).toBe(false); // over Google's cap
    // externalIp — a plain IPv4 address, nothing else
    expect(bad({ externalIp: "" }).ok).toBe(false);
    expect(bad({ externalIp: 35 }).ok).toBe(false);
    expect(bad({ externalIp: null }).ok).toBe(false);
    expect(bad({ externalIp: "35.244.66" }).ok).toBe(false); // three octets
    expect(bad({ externalIp: "35.244.66.256" }).ok).toBe(false); // octet > 255
    expect(bad({ externalIp: "35.244.066.16" }).ok).toBe(false); // leading zero
    expect(bad({ externalIp: "35.244.66.16/32" }).ok).toBe(false); // a CIDR, not an address
    expect(bad({ externalIp: "2001:db8::1" }).ok).toBe(false); // IPv6
    expect(bad({ externalIp: "dy-cell-gateway-ip" }).ok).toBe(false); // a NAME, not an address
    expect(bad({ externalIp: " 35.244.66.16" }).ok).toBe(false); // whitespace
    // startupScript — opaque but bounded: non-empty, at most 256 KB
    expect(bad({ startupScript: "" }).ok).toBe(false);
    expect(bad({ startupScript: 42 }).ok).toBe(false);
    expect(bad({ startupScript: null }).ok).toBe(false);
    expect(bad({ startupScript: "x".repeat(256 * 1024 + 1) }).ok).toBe(false);
    // Google's cap is BYTES: 100,000 box-drawing characters (3 bytes each) are well UNDER the cap in
    // characters but 300,000 bytes, so only a byte-counting guard rejects this.
    const multiByteVerdict = bad({ startupScript: "\u2500".repeat(100_000) });
    expect(multiByteVerdict.ok).toBe(false);
    if (!multiByteVerdict.ok) expect(multiByteVerdict.reason).toMatch(/at most 262144 bytes$/);
    // 87,381 x 3 bytes = 262,143: under the cap in bytes, so accepted.
    expect(validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, startupScript: "\u2500".repeat(87_381) }).ok).toBe(true);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ tags: [] }, /^tags, when present/],
      [{ externalIp: "nope" }, /^externalIp, when present/],
      [{ startupScript: "" }, /^startupScript, when present/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-network-create (twin of the app's rules) ──────────────────────────────────
  // Every value is a URL path segment or a JSON body field of a Compute call, so these grammars ARE
  // the injection guard (as for gcp-instance-create).

  it("gcp-network-create: accepts valid params and returns ONLY the five known keys", () => {
    expect(validateGcpNetworkCreateParams({ ...GCP_NETWORK_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_NETWORK_PARAMS });
    // Other real regions.
    expect(validateGcpNetworkCreateParams({ ...GCP_NETWORK_PARAMS, region: "us-central1" }).ok).toBe(true);
    expect(validateGcpNetworkCreateParams({ ...GCP_NETWORK_PARAMS, region: "europe-west4" }).ok).toBe(true);
    // Every RFC 1918 block at its range edges (/8-/29, /12-/29, /16-/29).
    for (const ipCidr of [
      "10.0.0.0/8",
      "10.20.0.0/24",
      "10.255.255.248/29",
      "172.16.0.0/12",
      "172.31.0.0/16",
      "172.20.1.0/29",
      "192.168.0.0/16",
      "192.168.1.0/24",
      "192.168.1.8/29",
    ]) {
      expect(validateGcpNetworkCreateParams({ ...GCP_NETWORK_PARAMS, ipCidr }).ok).toBe(true);
    }
  });

  it("gcp-network-create: rejects bad input field by field (a zone is not a region; a public or too-small block is not a subnet)", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpNetworkCreateParams({ ...GCP_NETWORK_PARAMS, ...overrides });

    expect(validateGcpNetworkCreateParams(null).ok).toBe(false);
    expect(validateGcpNetworkCreateParams("string").ok).toBe(false);
    expect(validateGcpNetworkCreateParams([]).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false); // uppercase
    expect(bad({ project: "dy-agency/x" }).ok).toBe(false); // path separator
    expect(bad({ project: "../dy-agency" }).ok).toBe(false); // traversal
    // region
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false); // a ZONE, not a region
    expect(bad({ region: "Australia-Southeast1" }).ok).toBe(false); // uppercase
    expect(bad({ region: "australia" }).ok).toBe(false); // no area
    expect(bad({ region: "australia-southeast1/../.." }).ok).toBe(false); // traversal
    expect(bad({ region: "australia southeast1" }).ok).toBe(false); // space
    expect(bad({ region: "australia-southeast1?x=1" }).ok).toBe(false); // URL metachar
    expect(bad({ region: `${"a".repeat(62)}-b1` }).ok).toBe(false); // over the length cap (65 chars)
    // networkName / subnetName (resource-name grammar)
    for (const field of ["networkName", "subnetName"]) {
      expect(bad({ [field]: undefined }).ok).toBe(false);
      expect(bad({ [field]: "" }).ok).toBe(false);
      expect(bad({ [field]: "Bad-Name" }).ok).toBe(false); // uppercase
      expect(bad({ [field]: "1net" }).ok).toBe(false); // digit first
      expect(bad({ [field]: "net-" }).ok).toBe(false); // hyphen last
      expect(bad({ [field]: "a/b" }).ok).toBe(false); // path separator
      expect(bad({ [field]: "a.b" }).ok).toBe(false); // dot
      expect(bad({ [field]: "a b" }).ok).toBe(false); // space
      expect(bad({ [field]: `a${"b".repeat(63)}` }).ok).toBe(false); // 64 chars
    }
    // ipCidr — a PRIVATE block between /8 and /29
    expect(bad({ ipCidr: undefined }).ok).toBe(false);
    expect(bad({ ipCidr: 42 }).ok).toBe(false);
    expect(bad({ ipCidr: "10.20.0.0" }).ok).toBe(false); // no prefix
    expect(bad({ ipCidr: "10.20.0.0/30" }).ok).toBe(false); // smaller than GCP's /29 floor
    expect(bad({ ipCidr: "10.20.0.0/32" }).ok).toBe(false);
    expect(bad({ ipCidr: "10.20.0.0/7" }).ok).toBe(false); // wider than 10/8
    expect(bad({ ipCidr: "10.256.0.0/24" }).ok).toBe(false); // octet > 255
    expect(bad({ ipCidr: "10.020.0.0/24" }).ok).toBe(false); // leading zero
    expect(bad({ ipCidr: "8.8.8.0/24" }).ok).toBe(false); // public
    expect(bad({ ipCidr: "0.0.0.0/0" }).ok).toBe(false); // everything
    expect(bad({ ipCidr: "172.15.0.0/16" }).ok).toBe(false); // just outside 172.16/12
    expect(bad({ ipCidr: "172.32.0.0/16" }).ok).toBe(false);
    expect(bad({ ipCidr: "172.16.0.0/11" }).ok).toBe(false); // wider than 172.16/12
    expect(bad({ ipCidr: "192.168.0.0/15" }).ok).toBe(false); // wider than 192.168/16
    expect(bad({ ipCidr: "192.169.0.0/16" }).ok).toBe(false);
    expect(bad({ ipCidr: "10.20.0.0/24 " }).ok).toBe(false); // whitespace
    expect(bad({ ipCidr: "10.20.0.0/24/x" }).ok).toBe(false); // path junk
    expect(bad({ ipCidr: "fd00::/8" }).ok).toBe(false); // IPv6
  });

  it("gcp-network-create: a verdict names the offending field", () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "australia-southeast1-a" }, /^region must be/],
      [{ networkName: "Bad" }, /^networkName must be/],
      [{ subnetName: "Bad" }, /^subnetName must be/],
      [{ ipCidr: "8.8.8.0/24" }, /^ipCidr must be a private/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = validateGcpNetworkCreateParams({ ...GCP_NETWORK_PARAMS, ...overrides });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-firewall-create (twin of the app's rules) ─────────────────────────────────

  it("gcp-firewall-create exposes exactly the four protocols", () => {
    expect([...GCP_FIREWALL_PROTOCOLS]).toEqual(["tcp", "udp", "icmp", "all"]);
  });

  it("gcp-firewall-create: accepts valid params, rebuilds every list fresh, and returns ONLY known keys", () => {
    // An extra key at the top level AND inside an allowed entry is dropped.
    expect(
      validateGcpFirewallCreateParams({
        ...GCP_FIREWALL_PARAMS,
        extra: "x",
        allowed: [{ protocol: "tcp", ports: ["22"], extra: "y" }],
      }),
    ).toEqual({ ok: true, params: GCP_FIREWALL_PARAMS });
    // The internal allow-all rule: every protocol, no ports, the subnet as source, a node tag.
    const internal = {
      project: "dy-agency-proof",
      networkName: "dy-cell-australia-southeast1",
      ruleName: "dy-cell-allow-internal",
      allowed: [{ protocol: "all" }],
      sourceRanges: ["10.20.0.0/24"],
      targetTags: ["dy-cell-node"],
    };
    expect(validateGcpFirewallCreateParams(internal)).toEqual({ ok: true, params: internal });
    // Ports at the edges (0, 65535, a full range), udp, icmp without ports, several sources + tags.
    const rich = {
      ...GCP_FIREWALL_PARAMS,
      allowed: [
        { protocol: "tcp", ports: ["0", "22", "8000-8080", "65535", "0-65535"] },
        { protocol: "udp", ports: ["53"] },
        { protocol: "icmp" },
      ],
      sourceRanges: ["0.0.0.0/0", "10.20.0.0/24", "203.0.113.7/32"],
      targetTags: ["dy-gateway", "dy-web"],
    };
    expect(validateGcpFirewallCreateParams(rich)).toEqual({ ok: true, params: rich });
    // The returned lists are FRESH copies, never the caller's arrays/objects.
    const verdict = validateGcpFirewallCreateParams(GCP_FIREWALL_PARAMS);
    expect(verdict.ok).toBe(true);
    if (verdict.ok) {
      expect(verdict.params.allowed).not.toBe(GCP_FIREWALL_PARAMS.allowed);
      expect(verdict.params.allowed[0]).not.toBe(GCP_FIREWALL_PARAMS.allowed[0]);
      expect(verdict.params.allowed[0].ports).not.toBe(GCP_FIREWALL_PARAMS.allowed[0].ports);
      expect(verdict.params.sourceRanges).not.toBe(GCP_FIREWALL_PARAMS.sourceRanges);
      expect(verdict.params.targetTags).not.toBe(GCP_FIREWALL_PARAMS.targetTags);
    }
  });

  it("gcp-firewall-create: rejects bad input field by field (protocol allowlist, ports on icmp/all, port grammar, CIDR grammar, EMPTY targetTags)", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpFirewallCreateParams({ ...GCP_FIREWALL_PARAMS, ...overrides });

    expect(validateGcpFirewallCreateParams(null).ok).toBe(false);
    expect(validateGcpFirewallCreateParams([]).ok).toBe(false);
    // project / networkName / ruleName
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Bad" }).ok).toBe(false);
    expect(bad({ networkName: undefined }).ok).toBe(false);
    expect(bad({ networkName: "Bad-Net" }).ok).toBe(false);
    expect(bad({ networkName: "global/networks/default" }).ok).toBe(false); // a URL, not a name
    expect(bad({ ruleName: undefined }).ok).toBe(false);
    expect(bad({ ruleName: "rule.name" }).ok).toBe(false);
    expect(bad({ ruleName: "rule/name" }).ok).toBe(false);
    // allowed — list shape
    expect(bad({ allowed: undefined }).ok).toBe(false);
    expect(bad({ allowed: [] }).ok).toBe(false); // empty
    expect(bad({ allowed: "tcp" }).ok).toBe(false); // not an array
    expect(bad({ allowed: Array.from({ length: 33 }, () => ({ protocol: "tcp" })) }).ok).toBe(false); // oversized
    expect(bad({ allowed: ["tcp"] }).ok).toBe(false); // entry not an object
    expect(bad({ allowed: [null] }).ok).toBe(false);
    expect(bad({ allowed: [["tcp"]] }).ok).toBe(false);
    // allowed — protocol
    expect(bad({ allowed: [{ ports: ["22"] }] }).ok).toBe(false); // missing
    expect(bad({ allowed: [{ protocol: "TCP" }] }).ok).toBe(false); // case-sensitive
    expect(bad({ allowed: [{ protocol: "sctp" }] }).ok).toBe(false); // outside the allowlist
    expect(bad({ allowed: [{ protocol: "6" }] }).ok).toBe(false); // a protocol NUMBER
    expect(bad({ allowed: [{ protocol: 6 }] }).ok).toBe(false);
    // allowed — ports
    expect(bad({ allowed: [{ protocol: "icmp", ports: ["22"] }] }).ok).toBe(false); // ports on icmp
    expect(bad({ allowed: [{ protocol: "all", ports: ["22"] }] }).ok).toBe(false); // ports on all
    expect(bad({ allowed: [{ protocol: "tcp", ports: [] }] }).ok).toBe(false); // present but empty
    expect(bad({ allowed: [{ protocol: "tcp", ports: "22" }] }).ok).toBe(false); // not an array
    expect(bad({ allowed: [{ protocol: "tcp", ports: [22] }] }).ok).toBe(false); // a number, not a string
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["65536"] }] }).ok).toBe(false); // over the port max
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["22-65536"] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["022"] }] }).ok).toBe(false); // leading zero
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["8080-8000"] }] }).ok).toBe(false); // inverted range
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["22-"] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["-22"] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["22,80"] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: ["ssh"] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: [" 22"] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: [""] }] }).ok).toBe(false);
    expect(bad({ allowed: [{ protocol: "tcp", ports: Array.from({ length: 257 }, (_, i) => String(i)) }] }).ok).toBe(false); // oversized
    // sourceRanges — IPv4 CIDR blocks
    expect(bad({ sourceRanges: undefined }).ok).toBe(false);
    expect(bad({ sourceRanges: [] }).ok).toBe(false);
    expect(bad({ sourceRanges: "0.0.0.0/0" }).ok).toBe(false); // not an array
    expect(bad({ sourceRanges: ["0.0.0.0"] }).ok).toBe(false); // no prefix
    expect(bad({ sourceRanges: ["0.0.0.0/33"] }).ok).toBe(false);
    expect(bad({ sourceRanges: ["256.0.0.0/8"] }).ok).toBe(false);
    expect(bad({ sourceRanges: ["10.020.0.0/24"] }).ok).toBe(false); // leading zero
    expect(bad({ sourceRanges: ["::/0"] }).ok).toBe(false); // IPv6
    expect(bad({ sourceRanges: ["any"] }).ok).toBe(false);
    expect(bad({ sourceRanges: [42] }).ok).toBe(false);
    expect(bad({ sourceRanges: ["0.0.0.0/0", ""] }).ok).toBe(false);
    expect(bad({ sourceRanges: Array.from({ length: 257 }, () => "0.0.0.0/0") }).ok).toBe(false);
    // targetTags — REQUIRED non-empty: a rule always names its target scope
    expect(bad({ targetTags: undefined }).ok).toBe(false);
    expect(bad({ targetTags: [] }).ok).toBe(false);
    expect(bad({ targetTags: "dy-gateway" }).ok).toBe(false);
    expect(bad({ targetTags: ["Dy-Gateway"] }).ok).toBe(false);
    expect(bad({ targetTags: ["dy gateway"] }).ok).toBe(false);
    expect(bad({ targetTags: ["dy/gateway"] }).ok).toBe(false);
    expect(bad({ targetTags: [42] }).ok).toBe(false);
    expect(bad({ targetTags: Array.from({ length: 257 }, () => "t") }).ok).toBe(false);
  });

  it("gcp-firewall-create: a verdict names the offending field", () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ networkName: "Bad" }, /^networkName must be/],
      [{ ruleName: "Bad" }, /^ruleName must be/],
      [{ allowed: [] }, /^allowed must be an array/],
      [{ allowed: [{ protocol: "sctp" }] }, /protocol must be one of tcp, udp, icmp, all/],
      [{ allowed: [{ protocol: "icmp", ports: ["22"] }] }, /ports apply to tcp\/udp only/],
      [{ allowed: [{ protocol: "tcp", ports: ["x"] }] }, /^each allowed port must be/],
      [{ sourceRanges: ["nope"] }, /^each sourceRanges entry must be an IPv4 CIDR/],
      [{ targetTags: [] }, /^targetTags must be an array of 1-256/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = validateGcpFirewallCreateParams({ ...GCP_FIREWALL_PARAMS, ...overrides });
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-address-create (twin of the app's rules) ──────────────────────────────────

  it("gcp-address-create: accepts valid params and returns ONLY the three known keys", () => {
    expect(validateGcpAddressCreateParams({ ...GCP_ADDRESS_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_ADDRESS_PARAMS });
    expect(validateGcpAddressCreateParams({ ...GCP_ADDRESS_PARAMS, region: "us-central1" }).ok).toBe(true);
    expect(validateGcpAddressCreateParams({ ...GCP_ADDRESS_PARAMS, addressName: "a" }).ok).toBe(true);
    expect(validateGcpAddressCreateParams({ ...GCP_ADDRESS_PARAMS, addressName: `a${"b".repeat(61)}1` }).ok).toBe(true);
  });

  it("gcp-address-create: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpAddressCreateParams({ ...GCP_ADDRESS_PARAMS, ...overrides });

    expect(validateGcpAddressCreateParams(null).ok).toBe(false);
    expect(validateGcpAddressCreateParams([]).ok).toBe(false);
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false); // a zone
    expect(bad({ region: "australia-southeast1/../.." }).ok).toBe(false); // traversal
    expect(bad({ addressName: undefined }).ok).toBe(false);
    expect(bad({ addressName: "" }).ok).toBe(false);
    expect(bad({ addressName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ addressName: "1ip" }).ok).toBe(false);
    expect(bad({ addressName: "a/b" }).ok).toBe(false);
    expect(bad({ addressName: "35.244.66.16" }).ok).toBe(false); // an ADDRESS, not a name
    expect(bad({ addressName: `a${"b".repeat(63)}` }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "nope" }, /^region must be/],
      [{ addressName: "Bad" }, /^addressName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-router-nat-create (twin of the app's rules) ───────────────────────────────

  it("gcp-router-nat-create: accepts valid params and returns ONLY the five known keys", () => {
    expect(validateGcpRouterNatCreateParams({ ...GCP_ROUTER_NAT_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_ROUTER_NAT_PARAMS });
    expect(validateGcpRouterNatCreateParams({ ...GCP_ROUTER_NAT_PARAMS, region: "us-central1" }).ok).toBe(true);
    expect(validateGcpRouterNatCreateParams({ ...GCP_ROUTER_NAT_PARAMS, routerName: "r" }).ok).toBe(true);
    expect(validateGcpRouterNatCreateParams({ ...GCP_ROUTER_NAT_PARAMS, natName: `a${"b".repeat(61)}1` }).ok).toBe(true);
  });

  it("gcp-router-nat-create: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpRouterNatCreateParams({ ...GCP_ROUTER_NAT_PARAMS, ...overrides });

    expect(validateGcpRouterNatCreateParams(null).ok).toBe(false);
    expect(validateGcpRouterNatCreateParams("string").ok).toBe(false);
    expect(validateGcpRouterNatCreateParams([]).ok).toBe(false);
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false); // a zone
    expect(bad({ region: "australia-southeast1/../.." }).ok).toBe(false); // traversal
    expect(bad({ networkName: undefined }).ok).toBe(false);
    expect(bad({ networkName: "global/networks/dy-cell" }).ok).toBe(false); // a URL, not a name
    expect(bad({ routerName: undefined }).ok).toBe(false);
    expect(bad({ routerName: "" }).ok).toBe(false);
    expect(bad({ routerName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ routerName: "1router" }).ok).toBe(false);
    expect(bad({ routerName: "a/b" }).ok).toBe(false);
    expect(bad({ routerName: `a${"b".repeat(63)}` }).ok).toBe(false);
    expect(bad({ natName: undefined }).ok).toBe(false);
    expect(bad({ natName: "nat_1" }).ok).toBe(false);
    expect(bad({ natName: "nat-" }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "nope" }, /^region must be/],
      [{ networkName: "Bad" }, /^networkName must be/],
      [{ routerName: "Bad" }, /^routerName must be/],
      [{ natName: "Bad" }, /^natName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-firewall-get (twin of the app's rules) ────────────────────────────────────

  it("gcp-firewall-get: accepts valid params and returns ONLY the two known keys (no region — firewalls are global)", () => {
    expect(validateGcpFirewallGetParams({ ...GCP_FIREWALL_GET_PARAMS, extra: "x", region: "australia-southeast1" })).toEqual({
      ok: true,
      params: GCP_FIREWALL_GET_PARAMS,
    });
    expect(validateGcpFirewallGetParams({ ...GCP_FIREWALL_GET_PARAMS, ruleName: "r" }).ok).toBe(true);
  });

  it("gcp-firewall-get: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpFirewallGetParams({ ...GCP_FIREWALL_GET_PARAMS, ...overrides });

    expect(validateGcpFirewallGetParams(null).ok).toBe(false);
    expect(validateGcpFirewallGetParams([]).ok).toBe(false);
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ ruleName: undefined }).ok).toBe(false);
    expect(bad({ ruleName: "" }).ok).toBe(false);
    expect(bad({ ruleName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ ruleName: "1rule" }).ok).toBe(false);
    expect(bad({ ruleName: "a/b" }).ok).toBe(false);
    expect(bad({ ruleName: `a${"b".repeat(63)}` }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ ruleName: "Bad" }, /^ruleName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-router-get (twin of the app's rules) ──────────────────────────────────────

  it("gcp-router-get: accepts valid params and returns ONLY the three known keys", () => {
    expect(validateGcpRouterGetParams({ ...GCP_ROUTER_GET_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_ROUTER_GET_PARAMS });
    expect(validateGcpRouterGetParams({ ...GCP_ROUTER_GET_PARAMS, region: "us-central1" }).ok).toBe(true);
    expect(validateGcpRouterGetParams({ ...GCP_ROUTER_GET_PARAMS, routerName: "r" }).ok).toBe(true);
  });

  it("gcp-router-get: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpRouterGetParams({ ...GCP_ROUTER_GET_PARAMS, ...overrides });

    expect(validateGcpRouterGetParams(null).ok).toBe(false);
    expect(validateGcpRouterGetParams([]).ok).toBe(false);
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false); // a zone
    expect(bad({ region: "australia-southeast1/../.." }).ok).toBe(false); // traversal
    expect(bad({ routerName: undefined }).ok).toBe(false);
    expect(bad({ routerName: "" }).ok).toBe(false);
    expect(bad({ routerName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ routerName: "a/b" }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "nope" }, /^region must be/],
      [{ routerName: "Bad" }, /^routerName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-instances-list (twin of the app's rules) ──────────────────────────────────

  it("gcp-instances-list: accepts valid params and returns ONLY the two known keys (a trailing-hyphen prefix is allowed)", () => {
    expect(validateGcpInstancesListParams({ ...GCP_INSTANCES_LIST_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_INSTANCES_LIST_PARAMS });
    expect(validateGcpInstancesListParams({ project: "dy-agency-proof", namePrefix: "dy-web-australia-southeast1-" }).ok).toBe(true);
    expect(validateGcpInstancesListParams({ project: "dy-agency-proof", namePrefix: "d" }).ok).toBe(true);
  });

  it("gcp-instances-list: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpInstancesListParams({ ...GCP_INSTANCES_LIST_PARAMS, ...overrides });

    expect(validateGcpInstancesListParams(null).ok).toBe(false);
    expect(validateGcpInstancesListParams([]).ok).toBe(false);
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ namePrefix: undefined }).ok).toBe(false);
    expect(bad({ namePrefix: "" }).ok).toBe(false);
    expect(bad({ namePrefix: "Dy-" }).ok).toBe(false); // uppercase
    expect(bad({ namePrefix: "1dy" }).ok).toBe(false); // must start with a letter
    expect(bad({ namePrefix: "dy/.." }).ok).toBe(false); // path/regex metacharacter
    expect(bad({ namePrefix: `a${"b".repeat(63)}` }).ok).toBe(false); // 64 chars, over the cap

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ namePrefix: "Bad" }, /^namePrefix must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── the five teardown ops (twin of the app's rules) ───────────────────────────────
  // Each delete reuses the SAME grammar as its create twin, because every value is still a URL path
  // segment of a Compute call. So a name the create ops could never have produced can never be named
  // for deletion either, and a verdict always names the offending field.

  it("gcp-instance-delete: accepts valid params and returns ONLY the three known keys", () => {
    expect(validateGcpInstanceDeleteParams({ ...GCP_INSTANCE_DELETE_PARAMS, extra: "x" })).toEqual({
      ok: true,
      params: GCP_INSTANCE_DELETE_PARAMS,
    });
    expect(validateGcpInstanceDeleteParams({ ...GCP_INSTANCE_DELETE_PARAMS, zone: "us-central1-b" }).ok).toBe(true);
  });

  it("gcp-instance-delete: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpInstanceDeleteParams({ ...GCP_INSTANCE_DELETE_PARAMS, ...overrides });

    expect(validateGcpInstanceDeleteParams(null).ok).toBe(false);
    expect(validateGcpInstanceDeleteParams("string").ok).toBe(false);
    expect(validateGcpInstanceDeleteParams([]).ok).toBe(false);
    expect(validateGcpInstanceDeleteParams({}).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false); // uppercase
    expect(bad({ project: "../dy-agency" }).ok).toBe(false); // traversal
    expect(bad({ project: 42 }).ok).toBe(false);
    // zone — a REGION is not a zone
    expect(bad({ zone: undefined }).ok).toBe(false);
    expect(bad({ zone: "australia-southeast1" }).ok).toBe(false);
    expect(bad({ zone: "Australia-Southeast1-A" }).ok).toBe(false); // uppercase
    expect(bad({ zone: "australia-southeast1-a/../.." }).ok).toBe(false); // traversal
    expect(bad({ zone: "australia southeast1-a" }).ok).toBe(false); // space
    expect(bad({ zone: `${"a".repeat(62)}-b1-c` }).ok).toBe(false); // over the length cap
    // name
    expect(bad({ name: undefined }).ok).toBe(false);
    expect(bad({ name: "" }).ok).toBe(false);
    expect(bad({ name: "Bad-Name" }).ok).toBe(false); // uppercase
    expect(bad({ name: "1web" }).ok).toBe(false); // digit first
    expect(bad({ name: "web-" }).ok).toBe(false); // hyphen last
    expect(bad({ name: "a/b" }).ok).toBe(false); // path separator
    expect(bad({ name: "dy-web-*" }).ok).toBe(false); // wildcard
    expect(bad({ name: `a${"b".repeat(63)}` }).ok).toBe(false); // 64 chars
    expect(bad({ name: 42 }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ zone: "australia-southeast1" }, /^zone must be/],
      [{ name: "Bad" }, /^name must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  it("gcp-address-delete: accepts valid params and returns ONLY the three known keys", () => {
    expect(validateGcpAddressDeleteParams({ ...GCP_ADDRESS_DELETE_PARAMS, extra: "x" })).toEqual({
      ok: true,
      params: GCP_ADDRESS_DELETE_PARAMS,
    });
    expect(validateGcpAddressDeleteParams({ ...GCP_ADDRESS_DELETE_PARAMS, region: "europe-west4" }).ok).toBe(true);
  });

  it("gcp-address-delete: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpAddressDeleteParams({ ...GCP_ADDRESS_DELETE_PARAMS, ...overrides });

    expect(validateGcpAddressDeleteParams(null).ok).toBe(false);
    expect(validateGcpAddressDeleteParams([]).ok).toBe(false);
    expect(validateGcpAddressDeleteParams({}).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    // region — a ZONE is not a region
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1/../.." }).ok).toBe(false);
    expect(bad({ region: `${"a".repeat(62)}-b1` }).ok).toBe(false); // over the length cap
    // addressName
    expect(bad({ addressName: undefined }).ok).toBe(false);
    expect(bad({ addressName: "" }).ok).toBe(false);
    expect(bad({ addressName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ addressName: "ip-" }).ok).toBe(false);
    expect(bad({ addressName: "a/b" }).ok).toBe(false);
    expect(bad({ addressName: 42 }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "australia-southeast1-a" }, /^region must be/],
      [{ addressName: "Bad" }, /^addressName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  it("gcp-firewall-delete: accepts valid params and returns ONLY the two known keys (GLOBAL — no region)", () => {
    expect(validateGcpFirewallDeleteParams({ ...GCP_FIREWALL_DELETE_PARAMS, extra: "x", region: "australia-southeast1" })).toEqual({
      ok: true,
      params: GCP_FIREWALL_DELETE_PARAMS,
    });
  });

  it("gcp-firewall-delete: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpFirewallDeleteParams({ ...GCP_FIREWALL_DELETE_PARAMS, ...overrides });

    expect(validateGcpFirewallDeleteParams(null).ok).toBe(false);
    expect(validateGcpFirewallDeleteParams([]).ok).toBe(false);
    expect(validateGcpFirewallDeleteParams({}).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ project: "dy-agency/x" }).ok).toBe(false);
    // ruleName
    expect(bad({ ruleName: undefined }).ok).toBe(false);
    expect(bad({ ruleName: "" }).ok).toBe(false);
    expect(bad({ ruleName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ ruleName: "rule-" }).ok).toBe(false);
    expect(bad({ ruleName: "global/firewalls/rule" }).ok).toBe(false); // a path, not a name
    expect(bad({ ruleName: `a${"b".repeat(63)}` }).ok).toBe(false);
    expect(bad({ ruleName: 42 }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ ruleName: "Bad" }, /^ruleName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  it("gcp-router-delete: accepts valid params and returns ONLY the three known keys (the NAT needs no param)", () => {
    expect(validateGcpRouterDeleteParams({ ...GCP_ROUTER_DELETE_PARAMS, extra: "x", natName: "dy-cell-nat" })).toEqual({
      ok: true,
      params: GCP_ROUTER_DELETE_PARAMS,
    });
  });

  it("gcp-router-delete: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpRouterDeleteParams({ ...GCP_ROUTER_DELETE_PARAMS, ...overrides });

    expect(validateGcpRouterDeleteParams(null).ok).toBe(false);
    expect(validateGcpRouterDeleteParams([]).ok).toBe(false);
    expect(validateGcpRouterDeleteParams({}).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    // region — a ZONE is not a region
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1?x=1" }).ok).toBe(false); // URL metachar
    expect(bad({ region: `${"a".repeat(62)}-b1` }).ok).toBe(false); // over the length cap
    // routerName
    expect(bad({ routerName: undefined }).ok).toBe(false);
    expect(bad({ routerName: "" }).ok).toBe(false);
    expect(bad({ routerName: "Bad-Name" }).ok).toBe(false);
    expect(bad({ routerName: "router-" }).ok).toBe(false);
    expect(bad({ routerName: "a.b" }).ok).toBe(false);
    expect(bad({ routerName: 42 }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "australia-southeast1-a" }, /^region must be/],
      [{ routerName: "Bad" }, /^routerName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  it("gcp-network-delete: accepts valid params and returns ONLY the four known keys (no ipCidr — a delete names no range)", () => {
    expect(validateGcpNetworkDeleteParams({ ...GCP_NETWORK_DELETE_PARAMS, extra: "x", ipCidr: "10.20.0.0/24" })).toEqual({
      ok: true,
      params: GCP_NETWORK_DELETE_PARAMS,
    });
    expect(validateGcpNetworkDeleteParams({ ...GCP_NETWORK_DELETE_PARAMS, region: "us-central1" }).ok).toBe(true);
  });

  it("gcp-network-delete: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpNetworkDeleteParams({ ...GCP_NETWORK_DELETE_PARAMS, ...overrides });

    expect(validateGcpNetworkDeleteParams(null).ok).toBe(false);
    expect(validateGcpNetworkDeleteParams([]).ok).toBe(false);
    expect(validateGcpNetworkDeleteParams({}).ok).toBe(false);
    // project
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    // region — a ZONE is not a region
    expect(bad({ region: undefined }).ok).toBe(false);
    expect(bad({ region: "australia-southeast1-a" }).ok).toBe(false);
    expect(bad({ region: `${"a".repeat(62)}-b1` }).ok).toBe(false); // over the length cap
    // networkName / subnetName (resource-name grammar)
    for (const field of ["networkName", "subnetName"]) {
      expect(bad({ [field]: undefined }).ok).toBe(false);
      expect(bad({ [field]: "" }).ok).toBe(false);
      expect(bad({ [field]: "Bad-Name" }).ok).toBe(false); // uppercase
      expect(bad({ [field]: "1net" }).ok).toBe(false); // digit first
      expect(bad({ [field]: "net-" }).ok).toBe(false); // hyphen last
      expect(bad({ [field]: "a/b" }).ok).toBe(false); // path separator
      expect(bad({ [field]: "global/networks/dy-cell" }).ok).toBe(false); // a path, not a name
      expect(bad({ [field]: `a${"b".repeat(63)}` }).ok).toBe(false); // 64 chars
      expect(bad({ [field]: 42 }).ok).toBe(false);
    }

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ region: "australia-southeast1-a" }, /^region must be/],
      [{ networkName: "Bad" }, /^networkName must be/],
      [{ subnetName: "Bad" }, /^subnetName must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── gcp-instance-set-metadata / gcp-instance-restart (planning/47, twins of the app's rules) ──
  // The update ops reuse the instance grammars (project / zone / name are URL path segments). The
  // metadata `items` list is rebuilt FRESH (known keys only), each key pinned to Google's metadata-key
  // grammar and unique, each value non-empty and under the 256 KB cap. Placeholders are NOT checked
  // here — that is the actuator's job (only it holds env) — so a value with `@@` passes validation.

  it("gcp-instance-set-metadata: accepts `startup-script` and returns ONLY the known keys, items rebuilt fresh", () => {
    const withExtras = {
      ...GCP_SET_METADATA_PARAMS,
      extra: "x",
      items: [{ ...GCP_SET_METADATA_PARAMS.items[0], smuggled: "y" }],
    };
    expect(validateGcpInstanceSetMetadataParams(withExtras)).toEqual({
      ok: true,
      params: GCP_SET_METADATA_PARAMS,
    });
    // A value exactly at the 256 KB cap is admitted.
    expect(validateGcpInstanceSetMetadataParams({ ...GCP_SET_METADATA_PARAMS, items: [{ key: "startup-script", value: "a".repeat(256 * 1024) }] }).ok).toBe(true);
    // The allowlist is exactly one key today.
    expect([...GCP_METADATA_KEYS]).toEqual(["startup-script"]);
  });

  it("gcp-instance-set-metadata: the KEY allowlist — `ssh-keys` (and every other grammar-valid key) is refused by NAME; a mixed list is refused WHOLE", () => {
    const bad = (items: unknown) => validateGcpInstanceSetMetadataParams({ ...GCP_SET_METADATA_PARAMS, items });

    // Each of these passes Google's key grammar and would open its own access path — refused.
    for (const key of ["ssh-keys", "enable-oslogin", "serial-port-enable", "shutdown-script", "startup-script-url", "Startup-Script"]) {
      const verdict = bad([{ key, value: "v" }]);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason).toBe(`each items entry's key must be one of the allowlisted metadata keys (startup-script); got "${key}"`);
      }
    }
    // One allowed + one disallowed => the WHOLE request is refused (a verdict is all-or-nothing; the
    // actuator never sees a partial list, so nothing can be partially applied).
    const mixed = bad([GCP_SET_METADATA_PARAMS.items[0], { key: "ssh-keys", value: "jason:ssh-ed25519 AAAA" }]);
    expect(mixed.ok).toBe(false);
    if (!mixed.ok) expect(mixed.reason).toMatch(/got "ssh-keys"/);
    const mixedOtherOrder = bad([{ key: "ssh-keys", value: "jason:ssh-ed25519 AAAA" }, GCP_SET_METADATA_PARAMS.items[0]]);
    expect(mixedOtherOrder.ok).toBe(false);
  });

  it("gcp-instance-set-metadata: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpInstanceSetMetadataParams({ ...GCP_SET_METADATA_PARAMS, ...overrides });
    const badItems = (items: unknown) => bad({ items });

    expect(validateGcpInstanceSetMetadataParams(null).ok).toBe(false);
    expect(validateGcpInstanceSetMetadataParams([]).ok).toBe(false);
    expect(validateGcpInstanceSetMetadataParams({}).ok).toBe(false);
    // project / zone / name — the instance grammars
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ zone: "australia-southeast1" }).ok).toBe(false); // a region is not a zone
    expect(bad({ zone: "australia-southeast1-a/../.." }).ok).toBe(false);
    expect(bad({ name: "Bad-Name" }).ok).toBe(false);
    expect(bad({ name: "a/b" }).ok).toBe(false);
    // items — shape + count
    expect(badItems(undefined).ok).toBe(false);
    expect(badItems("startup-script=x").ok).toBe(false);
    expect(badItems([]).ok).toBe(false);
    expect(badItems(Array.from({ length: 33 }, () => ({ key: "startup-script", value: "v" }))).ok).toBe(false);
    expect(badItems(["startup-script"]).ok).toBe(false);
    expect(badItems([null]).ok).toBe(false);
    // items — key grammar (checked BEFORE the allowlist, so a junk key is never echoed in a reason)
    expect(badItems([{ key: "", value: "v" }]).ok).toBe(false);
    expect(badItems([{ key: "has space", value: "v" }]).ok).toBe(false);
    expect(badItems([{ key: "a/b", value: "v" }]).ok).toBe(false);
    expect(badItems([{ key: "a.b", value: "v" }]).ok).toBe(false);
    expect(badItems([{ key: "k".repeat(129), value: "v" }]).ok).toBe(false);
    expect(badItems([{ key: 42, value: "v" }]).ok).toBe(false);
    // items — a key named twice is ambiguous
    expect(badItems([{ key: "startup-script", value: "a" }, { key: "startup-script", value: "b" }]).ok).toBe(false);
    // items — value: non-empty string under the cap
    expect(badItems([{ key: "startup-script", value: "" }]).ok).toBe(false);
    expect(badItems([{ key: "startup-script", value: 42 }]).ok).toBe(false);
    expect(badItems([{ key: "startup-script" }]).ok).toBe(false);
    expect(badItems([{ key: "startup-script", value: "a".repeat(256 * 1024 + 1) }]).ok).toBe(false);
    // Bytes, not characters: 100,000 three-byte characters are under the cap in characters only.
    const multiByteItems = badItems([{ key: "startup-script", value: "\u2500".repeat(100_000) }]);
    expect(multiByteItems.ok).toBe(false);
    if (!multiByteItems.ok) expect(multiByteItems.reason).toMatch(/at most 262144 bytes$/);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ zone: "australia-southeast1" }, /^zone must be/],
      [{ name: "Bad" }, /^name must be/],
      [{ items: [] }, /^items must be an array of 1-32/],
      [{ items: [{ key: "bad key", value: "v" }] }, /^each items entry's key must be a Compute Engine metadata key/],
      [{ items: [{ key: "ssh-keys", value: "v" }] }, /^each items entry's key must be one of the allowlisted metadata keys \(startup-script\); got "ssh-keys"$/],
      [{ items: [{ key: "startup-script", value: "a" }, { key: "startup-script", value: "b" }] }, /names the metadata key "startup-script" more than once/],
      [{ items: [{ key: "startup-script", value: "" }] }, /value must be a non-empty string/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // agency-orchestrator#122: the cell's stopped-by-default backup VM (dy-backup-<cell>-<n>) is driven by the
  // same five instance ops as every other node. Their name rule is the Compute Engine grammar, so a
  // backup name passes like a web or file node name, and a malformed one fails like any other.
  it("gcp-instance create/get/set-metadata/restart/delete accept a backup node name and refuse malformed names", () => {
    const backupNames = ["dy-backup-australia-southeast2-1", "dy-backup-syd-1", "dy-backup-cell-7-12"];
    const malformedNames = ["DY-BACKUP-SYD-1", "dy-backup-syd-1-", "1-dy-backup", "dy_backup_syd_1", "", "a".repeat(64)];
    const validators: Array<[string, (name: unknown) => { ok: boolean }]> = [
      ["create", (name) => validateGcpInstanceCreateParams({ ...GCP_INSTANCE_PARAMS, name })],
      ["get", (name) => validateGcpInstanceGetParams({ ...GCP_INSTANCE_GET_PARAMS, name })],
      ["set-metadata", (name) => validateGcpInstanceSetMetadataParams({ ...GCP_SET_METADATA_PARAMS, name })],
      ["restart", (name) => validateGcpInstanceRestartParams({ ...GCP_RESTART_PARAMS, name })],
      ["delete", (name) => validateGcpInstanceDeleteParams({ ...GCP_INSTANCE_DELETE_PARAMS, name })],
    ];
    for (const [label, validate] of validators) {
      for (const name of backupNames) {
        expect(validate(name).ok, `${label} accepts ${name}`).toBe(true);
      }
      for (const name of malformedNames) {
        expect(validate(name).ok, `${label} refuses ${JSON.stringify(name)}`).toBe(false);
      }
      expect(validate(42).ok, `${label} refuses a number`).toBe(false);
    }
  });

  it("gcp-instance-restart: accepts valid params and returns ONLY the three known keys", () => {
    expect(validateGcpInstanceRestartParams({ ...GCP_RESTART_PARAMS, extra: "x" })).toEqual({
      ok: true,
      params: GCP_RESTART_PARAMS,
    });
  });

  it("gcp-instance-restart: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) =>
      validateGcpInstanceRestartParams({ ...GCP_RESTART_PARAMS, ...overrides });

    expect(validateGcpInstanceRestartParams(null).ok).toBe(false);
    expect(validateGcpInstanceRestartParams([]).ok).toBe(false);
    expect(validateGcpInstanceRestartParams({}).ok).toBe(false);
    expect(bad({ project: undefined }).ok).toBe(false);
    expect(bad({ project: "Dy-Agency" }).ok).toBe(false);
    expect(bad({ zone: undefined }).ok).toBe(false);
    expect(bad({ zone: "australia-southeast1" }).ok).toBe(false); // a region is not a zone
    expect(bad({ zone: "australia southeast1-a" }).ok).toBe(false);
    expect(bad({ name: undefined }).ok).toBe(false);
    expect(bad({ name: "" }).ok).toBe(false);
    expect(bad({ name: "Bad-Name" }).ok).toBe(false);
    expect(bad({ name: "dy-file-*" }).ok).toBe(false);
    expect(bad({ name: 42 }).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ zone: "australia-southeast1" }, /^zone must be/],
      [{ name: "Bad" }, /^name must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── planning/49 Phase 1: gcp-instance-get (twin of the app's rules) ──────────────────

  it("gcp-instance-get: accepts valid params and returns ONLY the three known keys", () => {
    expect(validateGcpInstanceGetParams({ ...GCP_INSTANCE_GET_PARAMS, extra: "x" })).toEqual({
      ok: true,
      params: GCP_INSTANCE_GET_PARAMS,
    });
  });

  it("gcp-instance-get: rejects bad input field by field, and names the field", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpInstanceGetParams({ ...GCP_INSTANCE_GET_PARAMS, ...overrides });

    expect(validateGcpInstanceGetParams(null).ok).toBe(false);
    expect(validateGcpInstanceGetParams([]).ok).toBe(false);

    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ project: "Bad" }, /^project must be/],
      [{ zone: "australia-southeast1" }, /^zone must be/],
      [{ zone: `${"a".repeat(62)}-b-c` }, /^zone must be/],
      [{ name: "Bad_Name" }, /^name must be/],
      [{ name: "a/b" }, /^name must be/],
      [{ name: undefined }, /^name must be/],
    ];
    for (const [overrides, expected] of cases) {
      const verdict = bad(overrides);
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.reason).toMatch(expected);
    }
  });

  // ── planning/49 Phase 2: subnet + Cloud Run + probe validators (twin of the app's rules) ────

  /** Assert a verdict is a refusal whose reason matches. */
  function expectRefused(verdict: { ok: boolean; reason?: string }, expected: RegExp): void {
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toMatch(expected);
  }

  it("gcp-subnet-create: accepts the cell's OWN network + Run subnet and returns ONLY the known keys", () => {
    expect(validateGcpSubnetCreateParams({ ...GCP_SUBNET_CREATE_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_SUBNET_CREATE_PARAMS });
  });

  it("gcp-subnet-create: the Run range has its own /26 floor (review L4) — a /27 is refused, a /26 accepted", () => {
    expect(validateGcpSubnetCreateParams({ ...GCP_SUBNET_CREATE_PARAMS, ipCidr: "10.20.4.0/26" }).ok).toBe(true);
    for (const ipCidr of ["10.20.4.0/27", "10.20.4.0/29", "172.16.0.0/28", "192.168.4.0/27"]) {
      expectRefused(validateGcpSubnetCreateParams({ ...GCP_SUBNET_CREATE_PARAMS, ipCidr }), /^ipCidr must be a private .* between \/8 and \/26/);
    }
  });

  it("gcp-subnet-create: the network AND the subnet name are PINNED to the region (review M3)", () => {
    const bad = (overrides: Record<string, unknown>) => validateGcpSubnetCreateParams({ ...GCP_SUBNET_CREATE_PARAMS, ...overrides });
    expectRefused(bad({ networkName: "default" }), /^networkName must be exactly "dy-cell-australia-southeast1"/);
    expectRefused(bad({ networkName: "dy-cell-australia-southeast2" }), /^networkName must be exactly/);
    // The NODE subnet is one typo away and must be unreachable from here.
    expectRefused(bad({ subnetName: "dy-cell-australia-southeast1-subnet" }), /^subnetName must be exactly "dy-cell-australia-southeast1-run"/);
    expectRefused(bad({ subnetName: "dy-cell-australia-southeast2-run" }), /^subnetName must be exactly/);
    expectRefused(bad({ ipCidr: "8.8.8.0/24" }), /^ipCidr must be a private/);
    expectRefused(bad({ ipCidr: "10.20.4.0/30" }), /^ipCidr must be a private/);
    expectRefused(bad({ project: "Bad" }), /^project must be/);
    expectRefused(bad({ region: "australia-southeast1-a" }), /^region must be/);
    expect(validateGcpSubnetCreateParams(null).ok).toBe(false);
  });

  it("gcp-subnet-get: a READ is not pinned (the node subnet may be read), but every field is grammar-checked", () => {
    expect(validateGcpSubnetGetParams({ ...GCP_SUBNET_REF_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_SUBNET_REF_PARAMS });
    const nodeSubnet = { ...GCP_SUBNET_REF_PARAMS, subnetName: "dy-cell-australia-southeast1-subnet" };
    expect(validateGcpSubnetGetParams(nodeSubnet)).toEqual({ ok: true, params: nodeSubnet });
    expectRefused(validateGcpSubnetGetParams({ ...GCP_SUBNET_REF_PARAMS, subnetName: "a/b" }), /^subnetName must be/);
  });

  it("gcp-subnet-delete: ONLY dy-cell-<region>-run — the cell's NODE subnet is unreachable", () => {
    expect(validateGcpSubnetDeleteParams({ ...GCP_SUBNET_REF_PARAMS, extra: "x" })).toEqual({ ok: true, params: GCP_SUBNET_REF_PARAMS });
    for (const subnetName of ["dy-cell-australia-southeast1-subnet", "dy-cell-australia-southeast2-run", "dy-cell-australia-southeast1", "default"]) {
      expectRefused(validateGcpSubnetDeleteParams({ ...GCP_SUBNET_REF_PARAMS, subnetName }), /^subnetName must be exactly "dy-cell-australia-southeast1-run"/);
    }
  });

  it("cloudrun-service-upsert: accepts the probe, returning ONLY the known keys; the image is pinned BY DIGEST", () => {
    expect(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, extra: "x" })).toEqual({ ok: true, params: CLOUD_RUN_PROBE_PARAMS });
    expect(CLOUD_RUN_PROBE_IMAGE).toBe("docker.io/library/python@sha256:2b4f19dae3a777dfc3b76730bda1e82e1f66ab2a2686fa93ca78edbfb4f04ffe");
    expect(CLOUD_RUN_PROBE_SERVICE_NAME).toBe("dy-run-probe");
  });

  it("cloudrun-service-upsert (hub#93 M4 lift): a session on the SHARED probe subnet, or with no slot, is still refused", () => {
    for (const serviceName of [
      "term-docs-892769",
      "pma-docs-892769",
      "staging-docs-892769",
      "sterm-docs-892769",
      "spma-docs-892769",
      "dev1-docs-892769",
      "dev2-docs-892769",
      "dev3-docs-892769",
    ]) {
      // The pre-M4 shape: no slot, the probe subnet. Never signable for a session.
      expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName }), /^a session service must carry its site's Run slot/);
      expectRefused(
        validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, slot: 3 }),
        /^subnet must be the site's own Run subnet for slot 3: .*"003"/,
      );
    }
    // The probe must use the probe name.
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, serviceName: "term-docs-892769" }), /^serviceName must be exactly "dy-run-probe"/);
  });

  it("cloudrun-service-upsert: an image is accepted ONLY when pinned by @sha256: digest (review M1/L2)", () => {
    for (const image of ["docker.io/library/python:3.12-slim", "docker.io/library/python", "docker.io/library/python:3.12-slim@sha256:" + "a".repeat(63)]) {
      expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, image }), /^image must be a container image reference pinned by digest/);
    }
    // A well-formed digest that is not THE probe digest is refused too.
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, image: "docker.io/library/python@sha256:" + "b".repeat(64) }), /^a probe must run exactly/);
  });

  it("cloudrun-service-upsert: network, subnet and runtime identity are PINNED (review M3)", () => {
    const bad = (overrides: Record<string, unknown>) => validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, ...overrides });
    expectRefused(bad({ network: "default" }), /^network must be exactly "dy-cell-australia-southeast1"/);
    expectRefused(bad({ subnet: "dy-cell-australia-southeast1-subnet" }), /^subnet must be exactly "dy-cell-australia-southeast1-run"/);
    expectRefused(bad({ runServiceAccount: "other@dy-agency-proof.iam.gserviceaccount.com" }), /^runServiceAccount must be exactly "dy-run@dy-agency-proof/);
    expectRefused(bad({ runServiceAccount: "dy-run@someone-else.iam.gserviceaccount.com" }), /^runServiceAccount must be exactly/);
    expectRefused(bad({ runServiceAccount: "123-compute@developer.gserviceaccount.com" }), /^runServiceAccount must be exactly/);
  });

  it("cloudrun-service-upsert: the NFS shape rules still run (for M4 later), and NO unauthenticated key is honoured", () => {
    const volume = { name: "sites", server: "10.20.0.4", path: "/srv/dy-storage/sites/docs-892769", mountPath: "/sites/docs-892769" };
    // While the upsert is probe-only, any NFS volume is refused; a malformed one names its own fault first.
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, nfsVolumes: [volume] }), /^a probe must not mount nfsVolumes/);
    for (const server of ["dy-file-australia-southeast1-1", "8.8.8.8", "10.20.0.256", "10.20.0.4 "]) {
      expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, nfsVolumes: [{ ...volume, server }] }), /server must be a PRIVATE/);
    }
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, nfsVolumes: [{ ...volume, path: "/srv/../etc" }] }), /path must be an absolute POSIX path/);
    // An unauthenticated / ingress / template key is DROPPED, never honoured.
    const verdict = validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, allowUnauthenticated: true, ingress: "x", template: {} });
    expect(verdict).toEqual({ ok: true, params: CLOUD_RUN_PROBE_PARAMS });
  });

  it("cloudrun-service-upsert PROBE: the stock image only, its targets only, and nothing else (Jason 2026-10-12)", () => {
    const bad = (overrides: Record<string, unknown>) => validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, ...overrides });
    expectRefused(bad({ image: "docker.io/library/python@sha256:" + "c".repeat(64) }), /^a probe must run exactly "docker.io\/library\/python@sha256:2b4f19da/);
    expectRefused(
      bad({ nfsVolumes: [{ name: "sites", server: "10.20.0.4", path: "/srv/dy-storage/sites", mountPath: "/sites" }] }),
      /^a probe must not mount nfsVolumes/,
    );
    expectRefused(bad({ env: [{ name: "X", value: "y" }] }), /^a probe must not carry env or secretEnv/);
    expectRefused(bad({ secretEnv: [{ name: "X", secretName: "s", version: "latest" }] }), /^a probe must not carry env or secretEnv/);
    expectRefused(bad({ maxInstances: 2 }), /^a probe must have maxInstances exactly 1/);
    // Targets: private literals, the two allowed ports (as strings), no repeats, 1-8 of them.
    expectRefused(bad({ probe: { tcpTargets: [{ ip: "8.8.8.8", port: "2049" }] } }), /ip must be a PRIVATE/);
    expectRefused(bad({ probe: { tcpTargets: [{ ip: "dy-file-x-1", port: "2049" }] } }), /ip must be a PRIVATE/);
    expectRefused(bad({ probe: { tcpTargets: [{ ip: "10.20.0.4", port: "22" }] } }), /port must be one of 2049, 3306/);
    expectRefused(bad({ probe: { tcpTargets: [{ ip: "10.20.0.4", port: 2049 }] } }), /port must be one of/);
    expectRefused(
      bad({ probe: { tcpTargets: [{ ip: "10.20.0.4", port: "2049" }, { ip: "10.20.0.4", port: "2049" }] } }),
      /names 10.20.0.4:2049 more than once/,
    );
    expectRefused(bad({ probe: { tcpTargets: [] } }), /^probe.tcpTargets must be an array of 1-8/);
    expectRefused(bad({ probe: "yes" }), /^probe, when present, must be an object/);
    // A probe target object carries ONLY ip + port into the signed params.
    const verdict = bad({ probe: { tcpTargets: [{ ip: "10.20.0.4", port: "2049", command: "rm" }], extra: 1 } });
    expect(verdict).toEqual({ ok: true, params: { ...CLOUD_RUN_PROBE_PARAMS, probe: { tcpTargets: [{ ip: "10.20.0.4", port: "2049" }] } } });
  });

  it("cloudrun-service-get / -delete accept a session name or the probe; cloudrun-probe-invoke accepts ONLY the probe", () => {
    const session = { project: "dy-agency-proof", region: "australia-southeast1", serviceName: "term-docs-892769" };
    for (const validate of [validateCloudRunServiceGetParams, validateCloudRunServiceDeleteParams]) {
      expect(validate({ ...session, extra: "x" })).toEqual({ ok: true, params: session });
      expect(validate(CLOUD_RUN_PROBE_REF_PARAMS)).toEqual({ ok: true, params: CLOUD_RUN_PROBE_REF_PARAMS });
      expectRefused(validate({ ...session, serviceName: "someone-elses-service" }), /^serviceName must be a session service name .* or "dy-run-probe"/);
    }
    expect(validateCloudRunProbeInvokeParams(CLOUD_RUN_PROBE_REF_PARAMS)).toEqual({ ok: true, params: CLOUD_RUN_PROBE_REF_PARAMS });
    expectRefused(validateCloudRunProbeInvokeParams(session), /^serviceName must be exactly "dy-run-probe"/);
  });

  // ── hub#93: per-site Run subnets (twin of the app's rules) ──────────────────────────────────

  /** A session service upsert ON its site's own subnet (slot 3 of the fixture region). */
  const SITE_SESSION_PARAMS = {
    ...CLOUD_RUN_SESSION_PARAMS,
    subnet: "dy-cell-australia-southeast1-run-s003",
    slot: 3,
  };

  it("hub#93 helpers: slot N -> 10.20.(128+N).0/24 and dy-cell-<region>-run-s<NNN>; 128, -1 and 1.5 are refused", () => {
    expect(siteRunSubnetCidrForSlot(0)).toBe("10.20.128.0/24");
    expect(siteRunSubnetCidrForSlot(1)).toBe("10.20.129.0/24");
    expect(siteRunSubnetCidrForSlot(127)).toBe("10.20.255.0/24");
    expect(cellSiteRunSubnetNameFor("australia-southeast2", 0)).toBe("dy-cell-australia-southeast2-run-s000");
    expect(cellSiteRunSubnetNameFor("australia-southeast2", 7)).toBe("dy-cell-australia-southeast2-run-s007");
    expect(cellSiteRunSubnetNameFor("australia-southeast2", 127)).toBe("dy-cell-australia-southeast2-run-s127");
    for (const bad of [128, -1, 1.5, Number.NaN]) {
      expect(isSiteRunSlot(bad)).toBe(false);
      expect(() => siteRunSubnetCidrForSlot(bad)).toThrow(RangeError);
      expect(() => cellSiteRunSubnetNameFor("australia-southeast2", bad)).toThrow(RangeError);
    }
    expect(SITE_RUN_SUPERNET_CIDR).toBe("10.20.128.0/17");
    // The name parses back to its slot only in the canonical three-digit form.
    expect(siteRunSlotFromSubnetName("australia-southeast2", "dy-cell-australia-southeast2-run-s042")).toBe(42);
    for (const name of ["dy-cell-australia-southeast2-run-s42", "dy-cell-australia-southeast2-run-s128", "dy-cell-australia-southeast2-run", "dy-cell-australia-southeast1-run-s001"]) {
      expect(siteRunSlotFromSubnetName("australia-southeast2", name)).toBe(null);
    }
    // The description binds a subnet to EXACTLY one slug.
    expect(siteSubnetDescriptionFor("docs-892769")).toBe("doubleyoup site subnet: docs-892769");
    expect(siteSlugFromSubnetDescription("doubleyoup site subnet: docs-892769")).toBe("docs-892769");
    for (const description of ["doubleyoup site subnet: ", "doubleyoup site subnet: Docs", "doubleyoup site subnet: a b", "other", null, undefined]) {
      expect(siteSlugFromSubnetDescription(description)).toBe(null);
    }
  });

  it("gcp-subnet-create/-get/-delete SITE form: {project, region, slot, siteSlug} only, never a free-form name or range", () => {
    const site = { project: "dy-agency-proof", region: "australia-southeast2", slot: 5, siteSlug: "docs-892769" };
    for (const validate of [validateGcpSubnetCreateParams, validateGcpSubnetGetParams, validateGcpSubnetDeleteParams]) {
      expect(validate({ ...site, extra: "x" })).toEqual({ ok: true, params: site });
      expectRefused(validate({ ...site, slot: 128 }), /^slot must be a Run slot: an integer from 0 to 127/);
      expectRefused(validate({ ...site, slot: -1 }), /^slot must be a Run slot/);
      expectRefused(validate({ ...site, slot: "5" }), /^slot must be a Run slot/);
      expectRefused(validate({ ...site, siteSlug: "Docs" }), /^siteSlug must be a site slug/);
      expectRefused(validate({ ...site, siteSlug: "docs/../x" }), /^siteSlug must be a site slug/);
      expectRefused(validate({ project: "dy-agency-proof", region: "australia-southeast2", slot: 5 }), /^siteSlug must be a site slug/);
      for (const extra of [{ subnetName: "dy-cell-australia-southeast2-subnet" }, { ipCidr: "10.20.0.0/24" }, { networkName: "default" }]) {
        expectRefused(validate({ ...site, ...extra }), /must not carry networkName, subnetName or ipCidr/);
      }
    }
    // The probe forms are unchanged.
    expect(validateGcpSubnetCreateParams(GCP_SUBNET_CREATE_PARAMS)).toEqual({ ok: true, params: GCP_SUBNET_CREATE_PARAMS });
    expect(validateGcpSubnetDeleteParams(GCP_SUBNET_REF_PARAMS)).toEqual({ ok: true, params: GCP_SUBNET_REF_PARAMS });
  });

  it("gcp-subnets-list: project + region only; the name prefix is derived, never a parameter", () => {
    const params = { project: "dy-agency-proof", region: "australia-southeast2" };
    expect(validateGcpSubnetsListParams({ ...params, namePrefix: "dy-" })).toEqual({ ok: true, params });
    expectRefused(validateGcpSubnetsListParams({ ...params, region: "australia-southeast2-a" }), /^region must be/);
    expectRefused(validateGcpSubnetsListParams({ ...params, project: "Bad" }), /^project must be/);
    expect(subnetsListNamePrefix(params)).toBe("dy-cell-australia-southeast2-run-s");
  });

  it("gcp-subnets-list (planning/49 Phase 3): network + subnetPrefix together or neither, each grammar-checked", () => {
    const params = { project: "dy-agency-proof", region: "australia-southeast1" };
    const registry = { ...params, network: "dy-vpc", subnetPrefix: "dy-subnet-run-syd-s" };
    expect(validateGcpSubnetsListParams({ ...registry, namePrefix: "x" })).toEqual({ ok: true, params: registry });
    expect(subnetsListNamePrefix(registry)).toBe("dy-subnet-run-syd-s");
    expectRefused(validateGcpSubnetsListParams({ ...params, network: "dy-vpc" }), /takes network and subnetPrefix together, or neither/);
    expectRefused(validateGcpSubnetsListParams({ ...params, subnetPrefix: "dy-subnet-run-syd-s" }), /takes network and subnetPrefix together, or neither/);
    expectRefused(validateGcpSubnetsListParams({ ...registry, network: "Dy-vpc" }), /^network must be/);
    for (const subnetPrefix of ["", "Dy-subnet", "0dy", "dy.subnet", "dy-subnet.*", "a" + "b".repeat(60), 7]) {
      expectRefused(validateGcpSubnetsListParams({ ...registry, subnetPrefix }), /^subnetPrefix must be a registry Run subnet name prefix/);
    }
  });

  it("planning/49 Phase 3: siteRunSlotFromPrefixedSubnetName parses the slot under a given prefix, canonical NNN only", () => {
    expect(siteRunSlotFromPrefixedSubnetName("dy-subnet-run-syd-s", "dy-subnet-run-syd-s000")).toBe(0);
    expect(siteRunSlotFromPrefixedSubnetName("dy-subnet-run-syd-s", "dy-subnet-run-syd-s127")).toBe(127);
    for (const name of ["dy-subnet-run-syd-s128", "dy-subnet-run-syd-s07", "dy-subnet-run-syd-s1007", "dy-subnet-run-syd", "dy-cell-australia-southeast1-run-s007"]) {
      expect(siteRunSlotFromPrefixedSubnetName("dy-subnet-run-syd-s", name)).toBe(null);
    }
    // The saga form delegates to it.
    expect(siteRunSlotFromSubnetName("australia-southeast1", "dy-cell-australia-southeast1-run-s042")).toBe(42);
  });

  it("gcp-project-quota-get: project only; the metric is fixed, never a parameter", () => {
    expect(GCP_PROJECT_QUOTA_METRIC).toBe("SUBNETWORKS");
    const params = { project: "dy-agency-proof" };
    expect(validateGcpProjectQuotaGetParams({ ...params, metric: "FIREWALLS" })).toEqual({ ok: true, params });
    expectRefused(validateGcpProjectQuotaGetParams({ project: "Bad" }), /^project must be/);
    expectRefused(validateGcpProjectQuotaGetParams({}), /^project must be/);
    expectRefused(validateGcpProjectQuotaGetParams(["dy-agency-proof"]), /^params must be a JSON object/);
  });

  it("cloudrun-service-upsert SESSION (hub#93 M4): accepted only on the subnet derived from its slot, with ONLY the known keys", () => {
    expect(validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, extra: "x", allowUnauthenticated: true })).toEqual({
      ok: true,
      params: SITE_SESSION_PARAMS,
    });
    const bad = (overrides: Record<string, unknown>) => validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, ...overrides });
    // A mismatched NNN: the subnet of another slot.
    expectRefused(bad({ subnet: "dy-cell-australia-southeast1-run-s004" }), /^subnet must be the site's own Run subnet for slot 3: .*"003"/);
    // NNN > 127 and other non-slots.
    expectRefused(bad({ slot: 128, subnet: "dy-cell-australia-southeast1-run-s128" }), /^a session service must carry its site's Run slot/);
    expectRefused(bad({ slot: -1 }), /^a session service must carry its site's Run slot/);
    expectRefused(bad({ slot: "3" }), /^a session service must carry its site's Run slot/);
    // One instance per service (the /24 is sized for it, G1).
    expectRefused(bad({ maxInstances: 2 }), /^a session service must have maxInstances exactly 1/);
    // The probe never carries a slot.
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, slot: 0 }), /^a probe must not carry a slot/);
    // The probe's params are byte-identical to before (no slot key appears).
    const probe = validateCloudRunServiceUpsertParams(CLOUD_RUN_PROBE_PARAMS);
    expect(probe.ok && "slot" in probe.params).toBe(false);
  });

  it("planning/49 Phase 3: isSiteRunSubnetNameForSlot takes <registry prefix><NNN> for exactly the slot's digits", () => {
    expect(isSiteRunSubnetNameForSlot("dy-subnet-run-syd-s007", 7)).toBe(true);
    expect(isSiteRunSubnetNameForSlot("dy-cell-australia-southeast1-run-s007", 7)).toBe(true);
    expect(isSiteRunSubnetNameForSlot("dy-subnet-run-syd-s127", 127)).toBe(true);
    // The longest prefix (60 characters) still gives a 63-character Compute name.
    expect(isSiteRunSubnetNameForSlot("a" + "b".repeat(59) + "000", 0)).toBe(true);
    // The twin cannot know WHICH prefix the cell records: "dy-subnet-run-syd-s1" + "007" is grammar-valid,
    // and app refuses it before signing because it is not the recorded prefix plus NNN. Each name still
    // encodes exactly ONE slot: its last three digits.
    expect(isSiteRunSubnetNameForSlot("dy-subnet-run-syd-s1007", 7)).toBe(true);
    const refused: Array<[unknown, number]> = [
      ["dy-subnet-run-syd-s008", 7], // another slot's digits
      ["dy-subnet-run-syd-s07", 7], // not three digits
      ["Dy-subnet-run-syd-s007", 7], // not lowercase
      ["0dy-subnet-s007", 7], // the prefix must start with a letter
      ["007", 7], // no prefix at all
      ["a" + "b".repeat(60) + "000", 0], // a 61-character prefix: past the Compute 63
      ["dy-subnet-run-syd-s128", 128], // not a slot
      ["dy-subnet-run-syd-s007", -1],
      [7, 7],
      [null, 7],
    ];
    for (const [name, slot] of refused) {
      expect(isSiteRunSubnetNameForSlot(name, slot)).toBe(false);
    }
  });

  it("cloudrun-service-upsert SESSION (planning/49 Phase 3): REGISTRY names pass, and the grammar still bounds them", () => {
    // syd's names: the registry VPC and the registry subnet prefix. The twin checks the grammar only;
    // app binds the names to the cell's recorded ones before it signs.
    const registry = { ...SITE_SESSION_PARAMS, network: "dy-vpc", subnet: "dy-subnet-run-syd-s003" };
    expect(validateCloudRunServiceUpsertParams(registry)).toEqual({ ok: true, params: registry });
    const bad = (overrides: Record<string, unknown>) => validateCloudRunServiceUpsertParams({ ...registry, ...overrides });
    expectRefused(bad({ network: "Dy-vpc" }), /^network must be .*\(the cell's own VPC\)/);
    expectRefused(bad({ network: "a/b" }), /^network must be/);
    expectRefused(bad({ network: 7 }), /^network must be/);
    expectRefused(bad({ subnet: "dy-subnet-run-syd-s004" }), /^subnet must be the site's own Run subnet for slot 3/);
    expectRefused(bad({ subnet: "dy-subnet-run-syd" }), /^subnet must be the site's own Run subnet for slot 3/);
    expectRefused(bad({ subnet: undefined }), /^subnet must be the site's own Run subnet for slot 3/);
    // The probe keeps its EXACT names: a registry network is refused there.
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, network: "dy-vpc" }), /^network must be exactly "dy-cell-australia-southeast1"/);
  });

  it("cloudrun-service-upsert (planning/49 Phase 3): specLabel is a GCP label value on a session, and never on the probe", () => {
    const withLabel = { ...SITE_SESSION_PARAMS, specLabel: "v1-3f9a_c0" };
    expect(validateCloudRunServiceUpsertParams(withLabel)).toEqual({ ok: true, params: withLabel });
    expect(validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, specLabel: "a".repeat(63) }).ok).toBe(true);
    for (const specLabel of ["", "A1", "a".repeat(64), "a.b", "a b", 7, null]) {
      expectRefused(validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, specLabel }), /^specLabel, when present, must be a GCP label value/);
    }
    // No specLabel: the params carry no specLabel key at all.
    const without = validateCloudRunServiceUpsertParams(SITE_SESSION_PARAMS);
    expect(without.ok && "specLabel" in without.params).toBe(false);
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, specLabel: "v1" }), /^a probe must not carry a specLabel/);
  });

  it("gcp-subnet-create/-get/-delete SITE form (planning/49 Phase 3): network + subnet together or neither, each grammar-checked", () => {
    const site = { project: "dy-agency-proof", region: "australia-southeast1", slot: 5, siteSlug: "docs-892769" };
    const registry = { ...site, network: "dy-vpc", subnet: "dy-subnet-run-syd-s005" };
    for (const validate of [validateGcpSubnetCreateParams, validateGcpSubnetGetParams, validateGcpSubnetDeleteParams]) {
      // Both: six keys, nothing else.
      expect(validate({ ...registry, extra: "x" })).toEqual({ ok: true, params: registry });
      // The saga names spelled out are accepted too.
      const saga = { ...site, network: "dy-cell-australia-southeast1", subnet: "dy-cell-australia-southeast1-run-s005" };
      expect(validate(saga)).toEqual({ ok: true, params: saga });
      // One alone is refused.
      expectRefused(validate({ ...site, network: "dy-vpc" }), /takes network and subnet together, or neither/);
      expectRefused(validate({ ...site, subnet: "dy-subnet-run-syd-s005" }), /takes network and subnet together, or neither/);
      // Grammar.
      expectRefused(validate({ ...registry, network: "Dy-vpc" }), /^network must be/);
      expectRefused(validate({ ...registry, network: "" }), /^network must be/);
      expectRefused(validate({ ...registry, subnet: "dy-subnet-run-syd-s006" }), /^subnet must be the site's own Run subnet for slot 5/);
      expectRefused(validate({ ...registry, subnet: "dy-subnet-run-syd" }), /^subnet must be the site's own Run subnet for slot 5/);
      // The probe form's keys stay refused alongside the pair.
      for (const extra of [{ subnetName: "dy-subnet-run-syd-s005" }, { ipCidr: "10.20.133.0/24" }, { networkName: "dy-vpc" }]) {
        expectRefused(validate({ ...registry, ...extra }), /must not carry networkName, subnetName or ipCidr/);
      }
    }
  });

  it("cloudrun-service-upsert SESSION (planning/49 §4.5): the image is pinned to the platform's public repo and the image name of its prefix", () => {
    const repo = "australia-southeast1-docker.pkg.dev/doubleyoup/dy-run-public";
    const digest = "@sha256:" + "b".repeat(64);
    const withImage = (serviceName: string, image: string) =>
      validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, serviceName, image });
    expect(withImage("term-docs-892769", repo + "/dy-run-terminal" + digest).ok).toBe(true);
    expect(withImage("sterm-docs-892769", repo + "/dy-run-terminal" + digest).ok).toBe(true);
    expect(withImage("pma-docs-892769", repo + "/dy-run-pma" + digest).ok).toBe(true);
    expect(withImage("spma-docs-892769", repo + "/dy-run-pma" + digest).ok).toBe(true);
    // planning/49 Phase 4: pma runs the platform's derived image, never the stock phpMyAdmin.
    expectRefused(withImage("pma-docs-892769", repo + "/phpmyadmin" + digest), /^a pma- session service must run .*\/dy-run-pma@sha256:<64 hex>/);
    expectRefused(withImage("spma-docs-892769", repo + "/phpmyadmin" + digest), /^a spma- session service must run .*\/dy-run-pma@sha256:<64 hex>/);
    // A staging- session must also carry its two staging volumes (hub#223), so this check adds them.
    const stagingVolumes = [
      { name: "sites", server: "10.20.0.4", path: "/srv/dy-storage/sites/docs-892769/staging", mountPath: "/sites/docs-892769/staging" },
      { name: "platstaging", server: "10.20.0.4", path: "/srv/dy-storage/platform/docs-892769-staging", mountPath: "/platform/docs-892769-staging", readOnly: true },
    ];
    const stagingVerdict = validateCloudRunServiceUpsertParams({
      ...SITE_SESSION_PARAMS,
      serviceName: "staging-docs-892769",
      image: repo + "/dy-run-wp" + digest,
      nfsVolumes: stagingVolumes,
    });
    expect(stagingVerdict.ok).toBe(true);
    const reason = /^a term- session service must run australia-southeast1-docker\.pkg\.dev\/doubleyoup\/dy-run-public\/dy-run-terminal@sha256:<64 hex> \(the platform's public session image repo, planning\/49 §4\.5\)$/;
    // Another registry, with the right name.
    expectRefused(withImage("term-docs-892769", "docker.io/library/dy-run-terminal" + digest), reason);
    expectRefused(withImage("term-docs-892769", "europe-docker.pkg.dev/doubleyoup/dy-run-public/dy-run-terminal" + digest), reason);
    // The right repo, the name of another prefix.
    expectRefused(withImage("term-docs-892769", repo + "/dy-run-pma" + digest), reason);
    expectRefused(withImage("staging-docs-892769", repo + "/dy-run-terminal" + digest), /^a staging- session service must run /);
    // A name that only starts with the right name.
    expectRefused(withImage("term-docs-892769", repo + "/dy-run-terminal-x" + digest), reason);
    // A tag form stays refused by the digest grammar.
    // Images that pass the generic grammar but fail the pin.
    const pinnedName = "/dy-run-terminal";
    expectRefused(withImage("term-docs-892769", repo + "/x" + pinnedName + digest), reason);
    expectRefused(withImage("term-docs-892769", "australia-southeast1-docker.pkg.dev.evil.io/doubleyoup/dy-run-public" + pinnedName + digest), reason);
    expectRefused(withImage("term-docs-892769", "australia-southeast1-docker.pkg.dev:443/doubleyoup/dy-run-public" + pinnedName + digest), reason);
    expectRefused(withImage("term-docs-892769", "australia-southeast1-docker.pkg.dev/doubleyoup/dy-run-public-x" + pinnedName + digest), reason);
    // A malformed session image gets the pin refusal, not the generic grammar one.
    expectRefused(withImage("term-docs-892769", repo + "/dy-run-terminal:v5"), reason);
    expectRefused(withImage("term-docs-892769", repo + pinnedName + "@sha256:" + "B".repeat(64)), reason);
    expectRefused(withImage("term-docs-892769", repo + pinnedName + digest + "\n"), reason);
    // A non-string image keeps the generic grammar refusal.
    expectRefused(validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: 5 }), /^image must be a container image reference pinned by digest/);
    // The probe still accepts exactly CLOUD_RUN_PROBE_IMAGE.
    expect(validateCloudRunServiceUpsertParams(CLOUD_RUN_PROBE_PARAMS).ok).toBe(true);
    expectRefused(validateCloudRunServiceUpsertParams({ ...CLOUD_RUN_PROBE_PARAMS, image: repo + "/dy-run-terminal" + digest }), /^a probe must run exactly/);
  });

  it("cloudrun-service-upsert SESSION: each NFS path is one of the EXACT per-purpose paths for the service's OWN slug", () => {
    const volume = (path: string, name = "v") => ({ name, server: "10.20.0.4", path, mountPath: `/m/${name}` });
    // A platform/<slug>-staging volume must be read-only (planning/49 Phase 4), so it carries readOnly here.
    const accept = (serviceName: string, paths: string[]) => {
      const nfsVolumes = paths.map((path, index) => ({ ...volume(path, `v${index}`), readOnly: path.endsWith("-staging") }));
      const verdict = validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, nfsVolumes });
      expect(verdict.ok).toBe(true);
    };
    accept("term-docs-892769", ["/srv/dy-storage/sites/docs-892769", "/srv/dy-storage/platform/docs-892769"]);
    accept("staging-docs-892769", ["/srv/dy-storage/sites/docs-892769/staging", "/srv/dy-storage/platform/docs-892769-staging"]);
    accept("sterm-docs-892769", ["/srv/dy-storage/sites/docs-892769/staging", "/srv/dy-storage/platform/docs-892769-staging"]);

    const refuse = (serviceName: string, path: string) =>
      expectRefused(validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, nfsVolumes: [volume(path)] }), /session for "docs-892769" may mount/);
    // Another site's tree — including the prefix trap (docs-892769 vs docs-892769-x).
    refuse("term-docs-892769", "/srv/dy-storage/sites/geelongns");
    refuse("term-docs-892769", "/srv/dy-storage/sites/docs-892769-x");
    refuse("term-docs-892769", "/srv/dy-storage/sites");
    refuse("term-docs-892769", "/srv/dy-storage/sites/docs-892769/public");
    // A staging service never gets the LIVE platform dir (the live DB password).
    refuse("staging-docs-892769", "/srv/dy-storage/platform/docs-892769");
    refuse("sterm-docs-892769", "/srv/dy-storage/sites/docs-892769");
    // phpMyAdmin never gets the site's files, and spma never the LIVE platform dir.
    refuse("pma-docs-892769", "/srv/dy-storage/sites/docs-892769");
    refuse("spma-docs-892769", "/srv/dy-storage/platform/docs-892769");
    // The server rule still applies to a session.
    expectRefused(
      validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, nfsVolumes: [{ ...volume("/srv/dy-storage/sites/docs-892769"), server: "dy-file-x-1" }] }),
      /server must be a PRIVATE/,
    );
  });

  it("cloudrun-service-upsert SESSION (planning/49 Phase 4, DS10): staging and sterm mount only sites/<slug>/staging and a read-only platform/<slug>-staging", () => {
    const sitesStaging = "/srv/dy-storage/sites/docs-892769/staging";
    const platformStaging = "/srv/dy-storage/platform/docs-892769-staging";
    const volume = (path: string, name: string, readOnly?: boolean) => {
      const entry: Record<string, unknown> = { name, server: "10.20.0.4", path, mountPath: `/m/${name}` };
      if (readOnly !== undefined) {
        entry.readOnly = readOnly;
      }
      return entry;
    };
    const upsert = (serviceName: string, nfsVolumes: unknown) =>
      validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, nfsVolumes });

    for (const serviceName of ["staging-docs-892769", "sterm-docs-892769"]) {
      const prefix = serviceName.split("-")[0];
      // The staging tree may be read-write (absent, false) or read-only; the config dir only read-only.
      for (const sitesReadOnly of [undefined, false, true]) {
        const verdict = upsert(serviceName, [volume(sitesStaging, "sites", sitesReadOnly), volume(platformStaging, "platform", true)]);
        expect(verdict.ok).toBe(true);
      }
      // The WHOLE sites/<slug> holds the LIVE docroot: refused, also read-only.
      for (const readOnly of [undefined, true]) {
        expectRefused(
          upsert(serviceName, [volume("/srv/dy-storage/sites/docs-892769", "sites", readOnly)]),
          new RegExp(`^a ${prefix}- session for "docs-892769" may mount only \\/srv\\/dy-storage\\/sites\\/docs-892769\\/staging or \\/srv\\/dy-storage\\/platform\\/docs-892769-staging — not "\\/srv\\/dy-storage\\/sites\\/docs-892769"$`),
        );
      }
      // The live public docroot and the live config dir are refused too.
      expectRefused(upsert(serviceName, [volume("/srv/dy-storage/sites/docs-892769/public", "sites")]), /may mount only/);
      expectRefused(upsert(serviceName, [volume("/srv/dy-storage/platform/docs-892769", "platform", true)]), /may mount only/);
      // platform/<slug>-staging without readOnly: true is refused (absent means read-write).
      for (const readOnly of [undefined, false]) {
        expectRefused(
          upsert(serviceName, [volume(sitesStaging, "sites"), volume(platformStaging, "platform", readOnly)]),
          new RegExp(`^a ${prefix}- session must mount "\\/srv\\/dy-storage\\/platform\\/docs-892769-staging" read-only \\(readOnly: true\\)$`),
        );
      }
    }
    expect(siteSessionNfsPathsFor("staging", "docs-892769")).toEqual([sitesStaging, platformStaging]);
    expect(siteSessionNfsPathsFor("sterm", "docs-892769")).toEqual([sitesStaging, platformStaging]);
    for (const prefix of ["staging", "sterm", "spma"] as const) {
      expect(siteSessionReadOnlyNfsPathsFor(prefix, "docs-892769")).toEqual([platformStaging]);
    }
  });

  it("cloudrun-service-upsert SESSION (hub#223): a staging- upsert is exactly the pinned dy-run-wp and its two staging volumes from one file node", () => {
    const sitesStaging = "/srv/dy-storage/sites/docs-892769/staging";
    const platformStaging = "/srv/dy-storage/platform/docs-892769-staging";
    const stagingVolumes = [
      { name: "sites", server: "10.20.0.4", path: sitesStaging, mountPath: "/sites/docs-892769/staging" },
      { name: "platstaging", server: "10.20.0.4", path: platformStaging, mountPath: "/platform/docs-892769-staging", readOnly: true },
    ];
    const stagingUpsert = (overrides: Record<string, unknown>) =>
      validateCloudRunServiceUpsertParams({
        ...SITE_SESSION_PARAMS,
        serviceName: "staging-docs-892769",
        image: sessionImageFor("staging-docs-892769"),
        nfsVolumes: stagingVolumes,
        ...overrides,
      });
    const shapeRefusal = /^a staging- session for "docs-892769" must mount exactly two NFS volumes, /;

    // The valid spec passes and the volumes survive into the signed params unchanged.
    const verdict = stagingUpsert({});
    expect(verdict.ok).toBe(true);
    if (verdict.ok) {
      expect(verdict.params.serviceName).toBe("staging-docs-892769");
      expect(verdict.params.nfsVolumes).toEqual(stagingVolumes);
    }

    // Production's tree and production's config dir are refused.
    expectRefused(stagingUpsert({ nfsVolumes: [stagingVolumes[0], { ...stagingVolumes[1], path: "/srv/dy-storage/platform/docs-892769" }] }), /may mount only/);
    expectRefused(stagingUpsert({ nfsVolumes: [{ ...stagingVolumes[0], path: "/srv/dy-storage/sites/docs-892769" }, stagingVolumes[1]] }), /may mount only/);
    // Another site's staging paths are refused, the prefix trap too.
    expectRefused(stagingUpsert({ nfsVolumes: [{ ...stagingVolumes[0], path: "/srv/dy-storage/sites/geelongns/staging" }, stagingVolumes[1]] }), /may mount only/);
    expectRefused(stagingUpsert({ nfsVolumes: [stagingVolumes[0], { ...stagingVolumes[1], path: "/srv/dy-storage/platform/docs-892769-x-staging" }] }), /may mount only/);

    // A third volume is refused, also when it repeats an allowed path at another mount point.
    const thirdVolume = { ...stagingVolumes[0], name: "extra", mountPath: "/extra" };
    expectRefused(stagingUpsert({ nfsVolumes: [...stagingVolumes, thirdVolume] }), shapeRefusal);
    // One volume, no volume, or the same path twice is refused.
    expectRefused(stagingUpsert({ nfsVolumes: [stagingVolumes[0]] }), shapeRefusal);
    expectRefused(stagingUpsert({ nfsVolumes: undefined }), shapeRefusal);
    expectRefused(stagingUpsert({ nfsVolumes: [stagingVolumes[0], { ...stagingVolumes[0], name: "again", mountPath: "/again" }] }), shapeRefusal);
    // The two volumes must come from the same server (app binds that server to the cell's file node).
    expectRefused(
      stagingUpsert({ nfsVolumes: [stagingVolumes[0], { ...stagingVolumes[1], server: "10.20.0.9" }] }),
      /^a staging- session for "docs-892769" must mount exactly two NFS volumes, .* — not from two different servers$/,
    );

    // An unpinned image is refused: another image name, another repo, a tag instead of a digest.
    const digest = "@sha256:" + "a".repeat(64);
    for (const image of [
      `${SESSION_IMAGE_REPO_FOR_TESTS}/dy-run-terminal${digest}`,
      `${SESSION_IMAGE_REPO_FOR_TESTS}/dy-run-pma${digest}`,
      `docker.io/library/wordpress${digest}`,
      `${SESSION_IMAGE_REPO_FOR_TESTS}/dy-run-wp:latest`,
    ]) {
      expectRefused(stagingUpsert({ image }), /^a staging- session service must run .*\/dy-run-wp@sha256:<64 hex>/);
    }
  });

  it("cloudrun-service-upsert SESSION (hub#473): a dev<N>- upsert is exactly the pinned dy-run-wp and its OWN slot's two volumes", () => {
    const devPrefixes = ["dev1", "dev2", "dev3"] as const;
    for (const prefix of devPrefixes) {
      const serviceName = `${prefix}-docs-892769`;
      const sitesSlot = `/srv/dy-storage/sites/docs-892769/${prefix}`;
      const platformSlot = `/srv/dy-storage/platform/docs-892769-${prefix}`;
      const slotVolumes = [
        { name: "sites", server: "10.20.0.4", path: sitesSlot, mountPath: `/sites/docs-892769/${prefix}` },
        { name: "platslot", server: "10.20.0.4", path: platformSlot, mountPath: `/platform/docs-892769-${prefix}`, readOnly: true },
      ];
      const devUpsert = (overrides: Record<string, unknown>) =>
        validateCloudRunServiceUpsertParams({
          ...SITE_SESSION_PARAMS,
          serviceName,
          image: sessionImageFor(serviceName),
          nfsVolumes: slotVolumes,
          ...overrides,
        });
      const withSitesPath = (path: string) => devUpsert({ nfsVolumes: [{ ...slotVolumes[0], path }, slotVolumes[1]] });
      const withPlatformPath = (path: string) => devUpsert({ nfsVolumes: [slotVolumes[0], { ...slotVolumes[1], path }] });
      const shapeRefusal = new RegExp(`^a ${prefix}- session for "docs-892769" must mount exactly two NFS volumes, `);

      // The paths are exact: the slot's tree read-write, the slot's config dir read-only.
      expect(siteSessionNfsPathsFor(prefix, "docs-892769")).toEqual([sitesSlot, platformSlot]);
      expect(siteSessionReadOnlyNfsPathsFor(prefix, "docs-892769")).toEqual([platformSlot]);
      expect(SESSION_IMAGE_NAMES[prefix]).toBe("dy-run-wp");

      // The valid spec passes and the volumes survive into the signed params unchanged.
      const verdict = devUpsert({});
      expect(verdict.ok, serviceName).toBe(true);
      if (verdict.ok) {
        expect(verdict.params.serviceName).toBe(serviceName);
        expect(verdict.params.nfsVolumes).toEqual(slotVolumes);
      }

      // The live tree and the live public docroot are refused.
      expectRefused(withSitesPath("/srv/dy-storage/sites/docs-892769"), /may mount only/);
      expectRefused(withSitesPath("/srv/dy-storage/sites/docs-892769/public"), /may mount only/);
      // The staging tree and the staging config dir are refused.
      expectRefused(withSitesPath("/srv/dy-storage/sites/docs-892769/staging"), /may mount only/);
      expectRefused(withPlatformPath("/srv/dy-storage/platform/docs-892769-staging"), /may mount only/);
      // The live platform/<slug> (the live DB password) is refused.
      expectRefused(withPlatformPath("/srv/dy-storage/platform/docs-892769"), /may mount only/);
      // Another dev slot of the same site is refused, tree and config dir alike.
      for (const otherPrefix of devPrefixes) {
        if (otherPrefix === prefix) {
          continue;
        }
        expectRefused(withSitesPath(`/srv/dy-storage/sites/docs-892769/${otherPrefix}`), /may mount only/);
        expectRefused(withPlatformPath(`/srv/dy-storage/platform/docs-892769-${otherPrefix}`), /may mount only/);
      }
      // Another site's slot is refused, the prefix trap too.
      expectRefused(withSitesPath(`/srv/dy-storage/sites/geelongns/${prefix}`), /may mount only/);
      expectRefused(withPlatformPath(`/srv/dy-storage/platform/docs-892769-x-${prefix}`), /may mount only/);

      expect(devUpsert({ nfsVolumes: [{ ...slotVolumes[0], readOnly: false }, slotVolumes[1]] }).ok).toBe(true);
      expectRefused(
        devUpsert({ nfsVolumes: [{ ...slotVolumes[0], readOnly: true }, slotVolumes[1]] }),
        new RegExp(`^a ${prefix}- session must mount .* read-write`),
      );

      // The config dir without readOnly: true is refused (absent means read-write).
      for (const readOnly of [undefined, false]) {
        const platformVolume: Record<string, unknown> = { ...slotVolumes[1] };
        delete platformVolume.readOnly;
        if (readOnly !== undefined) {
          platformVolume.readOnly = readOnly;
        }
        expectRefused(
          devUpsert({ nfsVolumes: [slotVolumes[0], platformVolume] }),
          new RegExp(`^a ${prefix}- session must mount "\\/srv\\/dy-storage\\/platform\\/docs-892769-${prefix}" read-only \\(readOnly: true\\)$`),
        );
      }

      // Exactly the two volumes, each once, from one server.
      expectRefused(devUpsert({ nfsVolumes: [...slotVolumes, { ...slotVolumes[0], name: "extra", mountPath: "/extra" }] }), shapeRefusal);
      expectRefused(devUpsert({ nfsVolumes: [slotVolumes[0]] }), shapeRefusal);
      expectRefused(devUpsert({ nfsVolumes: undefined }), shapeRefusal);
      expectRefused(devUpsert({ nfsVolumes: [slotVolumes[0], { ...slotVolumes[0], name: "again", mountPath: "/again" }] }), shapeRefusal);
      expectRefused(devUpsert({ nfsVolumes: [slotVolumes[0], { ...slotVolumes[1], server: "10.20.0.9" }] }), /— not from two different servers$/);

      // Only dy-run-wp, pinned by digest, as staging.
      const digest = "@sha256:" + "a".repeat(64);
      for (const image of [
        `${SESSION_IMAGE_REPO_FOR_TESTS}/dy-run-terminal${digest}`,
        `${SESSION_IMAGE_REPO_FOR_TESTS}/dy-run-pma${digest}`,
        `docker.io/library/wordpress${digest}`,
        `${SESSION_IMAGE_REPO_FOR_TESTS}/dy-run-wp:latest`,
      ]) {
        expectRefused(devUpsert({ image }), new RegExp(`^a ${prefix}- session service must run .*\\/dy-run-wp@sha256:<64 hex>`));
      }
    }

    // dev0-, dev4- and dev- are not session names.
    for (const serviceName of ["dev0-docs-892769", "dev4-docs-892769", "dev-docs-892769"]) {
      expect(splitCloudRunSessionServiceName(serviceName), serviceName).toBeNull();
    }
    // The 49-character label budget holds: dev1- plus a 44-character slug is the longest name.
    expect(splitCloudRunSessionServiceName(`dev1-${"d".repeat(44)}`)).toEqual({ prefix: "dev1", slug: "d".repeat(44) });
    expect(splitCloudRunSessionServiceName(`dev1-${"d".repeat(45)}`)).toBeNull();
  });

  it("a slug in a derived slot's name space is refused, so a preview's config dir never equals another site's live one", () => {
    // The collision: the dev1 preview of site "docs" mounts platform/docs-dev1, which is also the live
    // config dir of a site slugged "docs-dev1" (term-docs-dev1 or pma-docs-dev1 would mount it as LIVE).
    // The same holds for "-staging" (staging-docs vs a site slugged "docs-staging"). Every slug that
    // ends in a reserved slot suffix, or starts with the staging media prefix "sg-", is refused.
    const reservedSlugs = ["docs-dev1", "docs-dev2", "docs-dev3", "docs-staging", "sg-docs", "a-dev1", "x-staging"];
    for (const slug of reservedSlugs) {
      expect(isSiteSlug(slug), slug).toBe(false);
      expect(isReservedSlotSlug(slug), slug).toBe(true);
      for (const prefix of CLOUD_RUN_SESSION_SERVICE_PREFIXES) {
        expect(splitCloudRunSessionServiceName(`${prefix}-${slug}`), `${prefix}-${slug}`).toBeNull();
        expectRefused(
          validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(`${prefix}-${slug}`), serviceName: `${prefix}-${slug}` }),
          /^serviceName must be a session service name/,
        );
        expectRefused(validateCloudRunServiceGetParams({ project: "dy-agency-proof", region: "australia-southeast1", serviceName: `${prefix}-${slug}` }), /^serviceName must be/);
        expectRefused(validateCloudRunServiceDeleteParams({ project: "dy-agency-proof", region: "australia-southeast1", serviceName: `${prefix}-${slug}` }), /^serviceName must be/);
        expect(() => siteSessionNfsPathsFor(prefix, slug), `${prefix} ${slug}`).toThrow(RangeError);
        expect(() => siteSessionReadOnlyNfsPathsFor(prefix, slug), `${prefix} ${slug}`).toThrow(RangeError);
      }
      expectRefused(
        validateGcpSubnetCreateParams({ project: "dy-agency-proof", region: "australia-southeast2", slot: 5, siteSlug: slug }),
        /^siteSlug must be a site slug .* not end in -dev1, -dev2, -dev3 or -staging, and not start with sg-/,
      );
      expect(siteSlugFromSubnetDescription(`doubleyoup site subnet: ${slug}`), slug).toBe(null);
    }

    // So no two (prefix, slug) pairs that the Worker accepts reach the same platform/ config dir.
    const ownerByConfigDir = new Map<string, string>();
    for (const slug of ["docs", "docs-dev1", "docs-staging", "sg-docs", "docs-dev12", "docs-devs", "dev1-docs", "staging-docs", "sgdocs", "docs-sg"]) {
      for (const prefix of CLOUD_RUN_SESSION_SERVICE_PREFIXES) {
        const serviceName = `${prefix}-${slug}`;
        const split = splitCloudRunSessionServiceName(serviceName);
        if (split === null) {
          continue;
        }
        for (const path of siteSessionNfsPathsFor(split.prefix, split.slug)) {
          if (!path.startsWith("/srv/dy-storage/platform/")) {
            continue;
          }
          // One config dir serves one site: the same site's term- and pma- may share it, another site may not.
          const owner = ownerByConfigDir.get(path);
          if (owner !== undefined) {
            expect(owner, `${path} is reached by ${owner} and ${slug}`).toBe(split.slug);
          }
          ownerByConfigDir.set(path, split.slug);
        }
      }
    }

    // Slugs that only look close stay valid: the reservation is the exact suffix or prefix.
    for (const slug of ["docs", "docs-dev12", "docs-dev4", "docs-devs", "docs-stagingx", "dev1-docs", "staging-docs", "sgdocs", "docs-sg"]) {
      expect(isSiteSlug(slug), slug).toBe(true);
      expect(isReservedSlotSlug(slug), slug).toBe(false);
    }
    // The helper builds each slot name from a valid slug, and refuses an invalid or reserved one.
    expect(derivedSlotNameFor("docs", "staging")).toBe("docs-staging");
    expect(derivedSlotNameFor("docs", "dev2")).toBe("docs-dev2");
    expect(() => derivedSlotNameFor("docs-dev1", "dev1")).toThrow(RangeError);
    expect(() => derivedSlotNameFor("Docs", "staging")).toThrow(RangeError);
  });

  it("cloudrun-service-upsert SESSION (planning/49 Phase 4): pma mounts only platform/<slug>, spma only platform/<slug>-staging, both read-only", () => {
    const volume = (path: string, readOnly?: boolean) => {
      const entry: Record<string, unknown> = { name: "platform", server: "10.20.0.4", path, mountPath: "/platform/docs-892769" };
      if (readOnly !== undefined) {
        entry.readOnly = readOnly;
      }
      return entry;
    };
    const upsert = (serviceName: string, nfsVolumes: unknown) =>
      validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, nfsVolumes });

    // The one allowed path, read-only, passes, and readOnly survives into the signed params.
    const pmaVerdict = upsert("pma-docs-892769", [volume("/srv/dy-storage/platform/docs-892769", true)]);
    expect(pmaVerdict.ok).toBe(true);
    if (pmaVerdict.ok) {
      expect(pmaVerdict.params.nfsVolumes).toEqual([volume("/srv/dy-storage/platform/docs-892769", true)]);
    }
    expect(upsert("spma-docs-892769", [volume("/srv/dy-storage/platform/docs-892769-staging", true)]).ok).toBe(true);
    // No volume at all still passes the twin (app's site binding decides what a pma open needs).
    expect(upsert("pma-docs-892769", undefined).ok).toBe(true);

    // Any other path is refused: the site's files, the staging config, another site's config, the parent.
    const pathRefusal =
      /^a pma- session for "docs-892769" may mount only \/srv\/dy-storage\/platform\/docs-892769 or \/srv\/dy-storage\/platform\/docs-892769-staging — not /;
    for (const path of [
      "/srv/dy-storage/sites/docs-892769",
      "/srv/dy-storage/platform/docs-892769-x",
      "/srv/dy-storage/platform/geelongns",
      "/srv/dy-storage/platform",
      "/srv/dy-storage/platform/docs-892769/x",
    ]) {
      expectRefused(upsert("pma-docs-892769", [volume(path, true)]), pathRefusal);
    }
    // spma never gets the LIVE platform dir (the live DB password).
    expectRefused(
      upsert("spma-docs-892769", [volume("/srv/dy-storage/platform/docs-892769", true)]),
      /^a spma- session for "docs-892769" may mount only \/srv\/dy-storage\/platform\/docs-892769-staging — not /,
    );

    // The right path without readOnly: true is refused: absent means read-write, and false is read-write.
    for (const readOnly of [undefined, false]) {
      expectRefused(
        upsert("pma-docs-892769", [volume("/srv/dy-storage/platform/docs-892769", readOnly)]),
        /^a pma- session must mount "\/srv\/dy-storage\/platform\/docs-892769" read-only \(readOnly: true\)$/,
      );
      expectRefused(
        upsert("spma-docs-892769", [volume("/srv/dy-storage/platform/docs-892769-staging", readOnly)]),
        /^a spma- session must mount "\/srv\/dy-storage\/platform\/docs-892769-staging" read-only \(readOnly: true\)$/,
      );
    }
  });

  it("cloudrun-service-upsert SESSION (hub#223 D3): one shared pma lists prod and staging; a staging entry on another schema is refused", () => {
    const liveVolume = { name: "platform", server: "10.20.0.4", path: "/srv/dy-storage/platform/docs-892769", mountPath: "/platform/docs-892769", readOnly: true };
    const stagingVolume = {
      name: "platstaging",
      server: "10.20.0.4",
      path: "/srv/dy-storage/platform/docs-892769-staging",
      mountPath: "/platform/docs-892769-staging",
      readOnly: true,
    };
    // The single-server env of planning/49 Phase 4, unchanged, plus the staging entry.
    const liveEnv = [
      { name: "RUN_AS_UID", value: "200001" },
      { name: "RUN_AS_GID", value: "200001" },
      { name: "DY_SLUG", value: "docs-892769" },
      { name: "DY_PUBLIC_HOST", value: "pma-docs-892769.example.com" },
      { name: "DY_WPCONFIG_REAL", value: "/platform/docs-892769/wp-config-real.php" },
      { name: "DY_DB_HOST", value: "10.20.0.2" },
    ];
    const stagingEntry = [
      { name: "DY_STAGING_WPCONFIG_REAL", value: "/platform/docs-892769-staging/wp-config-real.php" },
      { name: "DY_STAGING_DB_NAME", value: "docs_892769_staging" },
    ];
    const pmaUpsert = (env: unknown, nfsVolumes: unknown) =>
      validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, serviceName: "pma-docs-892769", image: sessionImageFor("pma-docs-892769"), env, nfsVolumes });

    expect(siteStagingDatabaseNameFor("docs-892769")).toBe("docs_892769_staging");
    expect(siteStagingDatabaseNameFor("lawnsbydavid")).toBe("lawnsbydavid_staging");
    expect(PMA_STAGING_SERVER_ENV_NAMES).toEqual(["DY_STAGING_WPCONFIG_REAL", "DY_STAGING_DB_NAME"]);

    // Two servers: prod and staging, each config dir read-only. The env survives into the signed params.
    const twoServerVerdict = pmaUpsert([...liveEnv, ...stagingEntry], [liveVolume, stagingVolume]);
    expect(twoServerVerdict.ok).toBe(true);
    if (twoServerVerdict.ok) {
      expect(twoServerVerdict.params.env).toEqual([...liveEnv, ...stagingEntry]);
      expect(twoServerVerdict.params.nfsVolumes).toEqual([liveVolume, stagingVolume]);
    }
    // One server (prod only) still passes exactly as before.
    expect(pmaUpsert(liveEnv, [liveVolume]).ok).toBe(true);

    // A staging entry on another schema is refused: the live schema, another site's, a near miss.
    const schemaRefusal = /^a pma- session's staging server entry must use the schema docs_892769_staging \(DY_STAGING_DB_NAME\), not another schema$/;
    for (const otherSchema of ["docs_892769", "geelongns_staging", "docs_892769_staging2", "docs-892769_staging", "DOCS_892769_STAGING", ""]) {
      const env = [...liveEnv, stagingEntry[0], { name: "DY_STAGING_DB_NAME", value: otherSchema }];
      // The anchored reason also proves that no env value is echoed (planning/49 §5.2).
      expectRefused(pmaUpsert(env, [liveVolume, stagingVolume]), schemaRefusal);
    }
    // The staging config must be this site's staging config.
    for (const otherConfig of ["/platform/docs-892769/wp-config-real.php", "/platform/geelongns-staging/wp-config-real.php"]) {
      expectRefused(
        pmaUpsert([...liveEnv, { name: "DY_STAGING_WPCONFIG_REAL", value: otherConfig }, stagingEntry[1]], [liveVolume, stagingVolume]),
        /^a pma- session's staging server entry must read \/platform\/docs-892769-staging\/wp-config-real\.php \(DY_STAGING_WPCONFIG_REAL\), not another file$/,
      );
    }
    // Half an entry is refused.
    const halfRefusal = /^a pma- session's staging server entry needs both DY_STAGING_WPCONFIG_REAL and DY_STAGING_DB_NAME, or neither$/;
    expectRefused(pmaUpsert([...liveEnv, stagingEntry[0]], [liveVolume, stagingVolume]), halfRefusal);
    expectRefused(pmaUpsert([...liveEnv, stagingEntry[1]], [liveVolume, stagingVolume]), halfRefusal);
    // The staging config dir is mounted when, and only when, the staging entry is present, and read-only.
    expectRefused(pmaUpsert([...liveEnv, ...stagingEntry], [liveVolume]), /^a pma- session that lists the staging DB must mount \/srv\/dy-storage\/platform\/docs-892769-staging read-only$/);
    expectRefused(pmaUpsert(liveEnv, [liveVolume, stagingVolume]), /^a pma- session may mount \/srv\/dy-storage\/platform\/docs-892769-staging only when it lists the staging DB /);
    expectRefused(
      pmaUpsert([...liveEnv, ...stagingEntry], [liveVolume, { ...stagingVolume, readOnly: false }]),
      /^a pma- session must mount "\/srv\/dy-storage\/platform\/docs-892769-staging" read-only \(readOnly: true\)$/,
    );
    // Another site's staging config dir is refused by the path rule.
    expectRefused(
      pmaUpsert([...liveEnv, ...stagingEntry], [liveVolume, { ...stagingVolume, path: "/srv/dy-storage/platform/geelongns-staging" }]),
      /may mount only/,
    );
  });

  it("cloudrun-service-upsert SESSION (planning/49 Phase 4): the terminal's volumes are unchanged (read-write stays allowed)", () => {
    const terminalVolumes = (readOnly?: boolean) =>
      ["/srv/dy-storage/sites/docs-892769", "/srv/dy-storage/platform/docs-892769"].map((path, index) => {
        const entry: Record<string, unknown> = { name: `v${index}`, server: "10.20.0.4", path, mountPath: `/m/v${index}` };
        if (readOnly !== undefined) {
          entry.readOnly = readOnly;
        }
        return entry;
      });
    const serviceName = "term-docs-892769";
    for (const readOnly of [undefined, false, true]) {
      const verdict = validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, nfsVolumes: terminalVolumes(readOnly) });
      expect(verdict.ok).toBe(true);
    }
    expect(SESSION_IMAGE_NAMES.term).toBe("dy-run-terminal");
    expect(SESSION_IMAGE_NAMES.sterm).toBe("dy-run-terminal");
    expect(siteSessionReadOnlyNfsPathsFor("term", "docs-892769")).toEqual(["/srv/dy-storage/platform/docs-892769-staging"]);
    expect(siteSessionReadOnlyNfsPathsFor("pma", "docs-892769")).toEqual(["/srv/dy-storage/platform/docs-892769", "/srv/dy-storage/platform/docs-892769-staging"]);
    expect(siteSessionNfsPathsFor("term", "docs-892769")).toEqual([
      "/srv/dy-storage/sites/docs-892769",
      "/srv/dy-storage/platform/docs-892769",
      "/srv/dy-storage/platform/docs-892769-staging",
    ]);
  });

  it("cloudrun-service-upsert SESSION (hub#898): a term- session may also mount platform/<slug>-staging, read-only and once", () => {
    const sitesVolume = { name: "sites", server: "10.20.0.4", path: "/srv/dy-storage/sites/docs-892769", mountPath: "/sites/docs-892769" };
    const platformVolume = { name: "platform", server: "10.20.0.4", path: "/srv/dy-storage/platform/docs-892769", mountPath: "/platform/docs-892769" };
    const stagingConfigVolume = {
      name: "platstaging",
      server: "10.20.0.4",
      path: "/srv/dy-storage/platform/docs-892769-staging",
      mountPath: "/platform/docs-892769-staging",
      readOnly: true,
    };
    const serviceName = "term-docs-892769";
    const termUpsert = (nfsVolumes: unknown) =>
      validateCloudRunServiceUpsertParams({ ...SITE_SESSION_PARAMS, image: sessionImageFor(serviceName), serviceName, nfsVolumes });
    const withStagingConfig = (overrides: Record<string, unknown>) => termUpsert([sitesVolume, platformVolume, { ...stagingConfigVolume, ...overrides }]);

    // The three-volume spec passes, and the volumes survive into the signed params unchanged.
    const threeVolumeVerdict = termUpsert([sitesVolume, platformVolume, stagingConfigVolume]);
    expect(threeVolumeVerdict.ok).toBe(true);
    if (threeVolumeVerdict.ok) {
      expect(threeVolumeVerdict.params.nfsVolumes).toEqual([sitesVolume, platformVolume, stagingConfigVolume]);
    }
    // The two-volume spec (a site with no staging) passes exactly as before.
    const twoVolumeVerdict = termUpsert([sitesVolume, platformVolume]);
    expect(twoVolumeVerdict.ok).toBe(true);
    if (twoVolumeVerdict.ok) {
      expect(twoVolumeVerdict.params.nfsVolumes).toEqual([sitesVolume, platformVolume]);
    }

    // Only an explicit readOnly: true passes: false and absent both mean read-write.
    const readOnlyRefusal = /^a term- session must mount "\/srv\/dy-storage\/platform\/docs-892769-staging" read-only \(readOnly: true\)$/;
    expectRefused(withStagingConfig({ readOnly: false }), readOnlyRefusal);
    const volumeWithoutReadOnly: Record<string, unknown> = { ...stagingConfigVolume };
    delete volumeWithoutReadOnly.readOnly;
    expectRefused(termUpsert([sitesVolume, platformVolume, volumeWithoutReadOnly]), readOnlyRefusal);

    // Mounted twice (at a second mount point) is refused.
    expectRefused(
      termUpsert([sitesVolume, platformVolume, stagingConfigVolume, { ...stagingConfigVolume, name: "again", mountPath: "/again" }]),
      /^a term- session may mount \/srv\/dy-storage\/platform\/docs-892769-staging at most once, read-only$/,
    );

    // Any other staging-like path is refused: another site's staging dir, the prefix trap, a dev slot,
    // -staging-staging, and the staging tree itself.
    for (const otherPath of [
      "/srv/dy-storage/platform/geelongns-staging",
      "/srv/dy-storage/platform/docs-892769-x-staging",
      "/srv/dy-storage/platform/docs-892769-dev1",
      "/srv/dy-storage/platform/docs-892769-staging-staging",
      "/srv/dy-storage/sites/docs-892769/staging",
    ]) {
      expectRefused(withStagingConfig({ path: otherPath }), /^a term- session for "docs-892769" may mount only /);
    }

    // The purposes that did not allow the staging config dir still refuse it.
    for (const otherServiceName of ["dev1-docs-892769", "dev2-docs-892769", "dev3-docs-892769"]) {
      expectRefused(
        validateCloudRunServiceUpsertParams({
          ...SITE_SESSION_PARAMS,
          image: sessionImageFor(otherServiceName),
          serviceName: otherServiceName,
          nfsVolumes: [stagingConfigVolume],
        }),
        /may mount only/,
      );
    }
    // A pma- session still needs the staging DB entry before it may mount the staging config dir.
    expectRefused(
      validateCloudRunServiceUpsertParams({
        ...SITE_SESSION_PARAMS,
        image: sessionImageFor("pma-docs-892769"),
        serviceName: "pma-docs-892769",
        nfsVolumes: [{ ...platformVolume, readOnly: true }, stagingConfigVolume],
      }),
      /^a pma- session may mount \/srv\/dy-storage\/platform\/docs-892769-staging only when it lists the staging DB /,
    );
  });

  it("workers-route-upsert/-delete: EXACTLY <session service>.<zone>; no wildcard, no bare zone, no extra label", () => {
    const params = { zone: "example.com", host: "term-docs-892769.example.com", project: "example-project-123456", region: "australia-southeast2" };
    for (const validate of [validateWorkersRouteUpsertParams, validateWorkersRouteDeleteParams]) {
      expect(validate({ ...params, script: "evil", pattern: "*.example.com/*" })).toEqual({ ok: true, params });
      // hub#473: the dev-branch preview hosts dev<N>-<slug>.<zone>.
      for (const host of ["dev1-docs-892769.example.com", "dev2-docs-892769.example.com", "dev3-docs-892769.example.com"]) {
        expect(validate({ ...params, host })).toEqual({ ok: true, params: { ...params, host } });
      }
      for (const host of [
        "dev0-docs-892769.example.com",
        "dev4-docs-892769.example.com",
        "dev-docs-892769.example.com",
        "dev1-docs-892769.other.com",
        "a.dev1-docs-892769.example.com",
        "example.com",
        "*.example.com",
        "*-docs.example.com",
        "term-*.example.com",
        "a.term-docs-892769.example.com",
        "www.example.com",
        "dy-run-probe.example.com",
        "term-docs-892769.other.com",
        "TERM-docs.example.com",
        "term-docs-892769.example.com/*",
      ]) {
        expectRefused(validate({ ...params, host }), /^host must be exactly <session service name>\.example\.com/);
      }
      expectRefused(validate({ ...params, zone: "*.example.com" }), /^zone must be a lowercase DNS zone name/);
      // planning/49 Phase 3: project and region are REQUIRED and grammar-checked.
      expectRefused(validate({ zone: params.zone, host: params.host, region: params.region }), /^project must be/);
      expectRefused(validate({ ...params, project: "Bad" }), /^project must be/);
      expectRefused(validate({ zone: params.zone, host: params.host, project: params.project }), /^region must be a Compute Engine region name/);
      expectRefused(validate({ ...params, region: "australia-southeast2-a" }), /^region must be a Compute Engine region name/);
    }
    expect(workersRoutePatternFor("term-docs-892769.example.com")).toBe("term-docs-892769.example.com/*");
  });

  it("workers-route-upsert/-delete (hub#268): an OPTIONAL routeId of 32 lowercase hex is kept; any other routeId is refused", () => {
    const params = { zone: "example.com", host: "term-docs-892769.example.com", project: "example-project-123456", region: "australia-southeast2" };
    const routeId = "0123456789abcdef0123456789abcdef";
    for (const validate of [validateWorkersRouteUpsertParams, validateWorkersRouteDeleteParams]) {
      expect(validate({ ...params, routeId })).toEqual({ ok: true, params: { ...params, routeId } });
      for (const badRouteId of ["", "r-1", routeId.toUpperCase(), `${routeId}0`, routeId.slice(1), 42, null]) {
        expectRefused(validate({ ...params, routeId: badRouteId }), /^routeId must be a Workers route id/);
      }
    }
  });

  it("workers-route ops (planning/49 Phase 3): the script is DERIVED per cell, dy-gate-<project>-<region>, capped at 63 characters", () => {
    expect(edgeGateScriptNameFor("example-project-123456", "australia-southeast2")).toBe("dy-gate-example-project-123456-australia-southeast2");
    expect(edgeGateScriptNameFor("doubleyoup", "australia-southeast1")).toBe("dy-gate-doubleyoup-australia-southeast1");
    expect(EDGE_GATE_SCRIPT_NAME_MAX_LENGTH).toBe(63);
    // The longest real pair: a 30-character project and northamerica-northeast1 (23) give 62 characters.
    const longestProject = "a" + "b".repeat(28) + "c";
    expect(edgeGateScriptNameFor(longestProject, "northamerica-northeast1")).toHaveLength(62);
    const base = { zone: "example.com", host: "term-docs-892769.example.com" };
    expect(validateWorkersRouteUpsertParams({ ...base, project: longestProject, region: "northamerica-northeast1" }).ok).toBe(true);
    // Exactly 63 still passes; a grammar-valid region long enough to push the name to 64 is refused,
    // naming the derived script.
    expect(validateWorkersRouteUpsertParams({ ...base, project: longestProject, region: "northamerica-northeast12" }).ok).toBe(true);
    for (const validate of [validateWorkersRouteUpsertParams, validateWorkersRouteDeleteParams]) {
      expectRefused(
        validate({ ...base, project: longestProject, region: "northamerica-northeast123" }),
        /^the derived edge-gate script name "dy-gate-a.*-northamerica-northeast123" is 64 characters — a Worker name must be at most 63/,
      );
    }
  });

  // ── planning/49 Phase 3 (I4): edge-gate-deploy (twin of the app's rules) ──────────────────────
  const EDGE_GATE_PARAMS = {
    project: "example-project-123456",
    region: "australia-southeast2",
    zone: "example.com",
    sessionSecret: "603807493e9f841f3f587631aad45bc075fa1cc8ec73adba4872405dc05ba367",
    keyVersion: 1,
  };

  it("edge-gate-deploy: accepts the five params and returns ONLY them (no script, no source, no bindings from the job)", () => {
    expect(
      validateEdgeGateDeployParams({ ...EDGE_GATE_PARAMS, script: "dy-edge-gate", source: "export default {}", bindings: [] }),
    ).toEqual({ ok: true, params: EDGE_GATE_PARAMS });
    expect(validateEdgeGateDeployParams({ ...EDGE_GATE_PARAMS, keyVersion: SESSION_KEY_VERSION_MAX }).ok).toBe(true);
    expect(SESSION_KEY_VERSION_MAX).toBe(9999);
  });

  it("edge-gate-deploy: refuses each bad param by its rule, and NO reason names the secret", () => {
    const secret = EDGE_GATE_PARAMS.sessionSecret;
    const refusals: Array<[Record<string, unknown> | unknown, RegExp]> = [
      [null, /^params must be a JSON object$/],
      [[EDGE_GATE_PARAMS], /^params must be a JSON object$/],
      [{ ...EDGE_GATE_PARAMS, project: "Bad_Project" }, /^project must be/],
      [{ ...EDGE_GATE_PARAMS, project: undefined }, /^project must be/],
      [{ ...EDGE_GATE_PARAMS, region: "australia-southeast2-a" }, /^region must be a Compute Engine region name/],
      [{ ...EDGE_GATE_PARAMS, region: undefined }, /^region must be a Compute Engine region name/],
      [{ ...EDGE_GATE_PARAMS, zone: "*.example.com" }, /^zone must be a lowercase DNS zone name/],
      [{ ...EDGE_GATE_PARAMS, zone: "Example.com" }, /^zone must be a lowercase DNS zone name/],
      [{ ...EDGE_GATE_PARAMS, sessionSecret: secret.toUpperCase() }, /^sessionSecret must be exactly 64 lowercase hex characters/],
      [{ ...EDGE_GATE_PARAMS, sessionSecret: secret.slice(1) }, /^sessionSecret must be exactly 64 lowercase hex characters/],
      [{ ...EDGE_GATE_PARAMS, sessionSecret: `${secret}0` }, /^sessionSecret must be exactly 64 lowercase hex characters/],
      [{ ...EDGE_GATE_PARAMS, sessionSecret: ` ${secret}` }, /^sessionSecret must be exactly 64 lowercase hex characters/],
      [{ ...EDGE_GATE_PARAMS, sessionSecret: "unit-test-master-key-not-a-real-secret" }, /^sessionSecret must be exactly 64/],
      [{ ...EDGE_GATE_PARAMS, sessionSecret: 42 }, /^sessionSecret must be exactly 64/],
      [{ ...EDGE_GATE_PARAMS, keyVersion: 0 }, /^keyVersion must be an integer from 1 to 9999$/],
      [{ ...EDGE_GATE_PARAMS, keyVersion: 10000 }, /^keyVersion must be an integer from 1 to 9999$/],
      [{ ...EDGE_GATE_PARAMS, keyVersion: 1.5 }, /^keyVersion must be an integer from 1 to 9999$/],
      [{ ...EDGE_GATE_PARAMS, keyVersion: "1" }, /^keyVersion must be an integer from 1 to 9999$/],
      [{ ...EDGE_GATE_PARAMS, keyVersion: undefined }, /^keyVersion must be an integer from 1 to 9999$/],
      [
        { ...EDGE_GATE_PARAMS, project: `a${"b".repeat(29)}`, region: "northamerica-northeast123" },
        /^the derived edge-gate script name "dy-gate-ab+-northamerica-northeast123" is 64 characters/,
      ],
    ];
    for (const [raw, expected] of refusals) {
      const verdict = validateEdgeGateDeployParams(raw);
      expectRefused(verdict, expected);
      expect(JSON.stringify(verdict)).not.toContain(secret);
      expect(JSON.stringify(verdict)).not.toContain(secret.toUpperCase());
      expect(JSON.stringify(verdict)).not.toContain(secret.slice(1));
    }
  });

  it("gcp-firewall-create: the sessions rule is pinned to its EXACT shape; other rule names are unaffected", () => {
    const sessionsRule = cellSessionsFirewallRuleFor("dy-agency-proof", "australia-southeast2");
    expect(sessionsRule).toEqual({
      project: "dy-agency-proof",
      networkName: "dy-cell-australia-southeast2",
      ruleName: "dy-cell-australia-southeast2-sessions-to-nodes",
      allowed: [
        { protocol: "tcp", ports: ["3306", "2049", "22000-32767"] },
        { protocol: "udp", ports: ["2049"] },
      ],
      sourceRanges: ["10.20.128.0/17"],
      targetTags: ["dy-cell-australia-southeast2-node"],
    });
    expect(validateGcpFirewallCreateParams(sessionsRule)).toEqual({ ok: true, params: sessionsRule });
    // hub#940 transition window: the LEGACY shape (no Redis range) is still accepted.
    const legacyRule = {
      ...sessionsRule,
      allowed: [
        { protocol: "tcp", ports: ["3306", "2049"] },
        { protocol: "udp", ports: ["2049"] },
      ],
    };
    expect(validateGcpFirewallCreateParams(legacyRule)).toEqual({ ok: true, params: legacyRule });
    const bad = (overrides: Record<string, unknown>) => validateGcpFirewallCreateParams({ ...sessionsRule, ...overrides });
    expectRefused(bad({ sourceRanges: ["0.0.0.0/0"] }), /^a sessions rule must have exactly the source range 10\.20\.128\.0\/17/);
    expectRefused(bad({ sourceRanges: ["10.20.128.0/17", "10.20.4.0/24"] }), /^a sessions rule must have exactly the source range/);
    const allowedRefusal = /^a sessions rule must allow exactly tcp 3306, 2049 and 22000-32767, then udp 2049 \(or the legacy tcp 3306 and 2049, then udp 2049\)/;
    expectRefused(bad({ allowed: [{ protocol: "all" }] }), allowedRefusal);
    // A third shape is refused: a wider Redis range, a reordered list, and the Redis range on udp too.
    expectRefused(bad({ allowed: [{ protocol: "tcp", ports: ["3306", "2049", "1024-65535"] }, { protocol: "udp", ports: ["2049"] }] }), allowedRefusal);
    expectRefused(bad({ allowed: [{ protocol: "udp", ports: ["2049"] }, { protocol: "tcp", ports: ["3306", "2049", "22000-32767"] }] }), allowedRefusal);
    expectRefused(bad({ allowed: [{ protocol: "tcp", ports: ["3306", "2049", "22000-32767"] }, { protocol: "udp", ports: ["2049", "22000-32767"] }] }), allowedRefusal);
    // The legacy allowed list does not loosen any other part of the rule.
    expectRefused(validateGcpFirewallCreateParams({ ...legacyRule, sourceRanges: ["0.0.0.0/0"] }), /^a sessions rule must have exactly the source range/);
    expectRefused(bad({ targetTags: ["dy-gateway"] }), /^a sessions rule must target exactly/);
    expectRefused(bad({ networkName: "default" }), /^a sessions rule must attach to "dy-cell-australia-southeast2"/);
    expectRefused(bad({ ruleName: "dy-cell-a-b-c-sessions-to-nodes" }), /^a sessions rule must be named dy-cell-<region>-sessions-to-nodes/);
    // Any other rule name is not pinned (the probe rule, for one).
    expect(validateGcpFirewallCreateParams({ ...sessionsRule, ruleName: "dy-cell-australia-southeast2-run-to-nodes", sourceRanges: ["10.20.4.0/24"] }).ok).toBe(true);
  });

  it("the planning/49 twin block matches this repo's pin (per-repo pin — the app copy is a near-twin; shapes are checked in twin-parity.test.ts)", async () => {
    const start = dispatchParamsSource.indexOf(TWIN_BLOCK_START_MARKER);
    const end = dispatchParamsSource.indexOf("\n// ── shared", start);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const block = dispatchParamsSource.slice(start, end);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(block)));
    let hex = "";
    for (const byte of digest) {
      hex += byte.toString(16).padStart(2, "0");
    }
    expect(hex).toBe(TWIN_BLOCK_SHA256);
  });
});

describe("POST /actuate route", () => {
  let publicKeyPem: string;
  let privateKey: CryptoKey;
  // The agency's GCP service-account key (a real RSA key so the JWT mint runs), used ONLY by
  // the gcp-instance-create tests via envWith({ GCP_SERVICE_ACCOUNT_KEY }).
  let serviceAccountKey: string;
  beforeAll(async () => {
    ({ publicKeyPem, privateKey } = await makeKeypair());
    serviceAccountKey = await makeServiceAccountKey(GCP_INSTANCE_PARAMS.project);
  });

  // A stand-in NONCE_STORE binding for these Node tests. They exercise the ACTUATE path
  // (real actuators, fetch mocked), NOT replay defense — that has dedicated real-DO tests
  // under the workers pool (test/nonce-store.worker.test.ts). It always reports the nonce as
  // fresh so actuation proceeds.
  // Its lease methods always grant the lease: the guarded dns-record-upsert tests that need a real
  // "busy" use RecordingLeaseStore below.
  const freshNonceStore = {
    idFromName: () => ({}),
    get: () => ({
      consume: async () => "fresh" as const,
      acquireLease: async () => "acquired" as const,
      releaseLease: async () => undefined,
    }),
  } as unknown as Env["NONCE_STORE"];

  // A NONCE_STORE with working leases (one lease table per instance name, as the real Durable Object
  // has). It records every acquire so a test can see which instance and key a run locked.
  class RecordingLeaseStore {
    leases = new Map<string, string>();
    acquires: Array<{ instance: string; leaseKey: string; ttlMs: number; outcome: "acquired" | "busy" }> = [];
    releases: Array<{ instance: string; leaseKey: string }> = [];

    idFromName(name: string): string {
      return name;
    }

    get(instance: string) {
      return {
        consume: async () => "fresh" as const,
        acquireLease: async (leaseKey: string, holder: string, ttlMs: number): Promise<"acquired" | "busy"> => {
          const slot = `${instance}|${leaseKey}`;
          let outcome: "acquired" | "busy" = "acquired";
          if (this.leases.has(slot)) {
            outcome = "busy";
          } else {
            this.leases.set(slot, holder);
          }
          this.acquires.push({ instance, leaseKey, ttlMs, outcome });
          return outcome;
        },
        releaseLease: async (leaseKey: string, holder: string): Promise<void> => {
          const slot = `${instance}|${leaseKey}`;
          this.releases.push({ instance, leaseKey });
          if (this.leases.get(slot) === holder) {
            this.leases.delete(slot);
          }
        },
      };
    }

    asBinding(): Env["NONCE_STORE"] {
      return this as unknown as Env["NONCE_STORE"];
    }
  }

  // A NONCE_STORE whose consume() rejects — models the DO being unavailable / a storage
  // error. handleActuate deliberately has no try/catch around consume, so this must surface
  // as a rejection (a 5xx over HTTP), never a 200, and must NOT actuate.
  const throwingNonceStore = {
    idFromName: () => ({}),
    get: () => ({
      consume: async () => {
        throw new Error("nonce store unavailable");
      },
    }),
  } as unknown as Env["NONCE_STORE"];

  function envWith(overrides: Partial<Env> = {}): Env {
    return {
      APP_BASE_URL: "https://app.example.test",
      DY_CLIENT_ID: "client-abc",
      DY_CLIENT_SECRET: "secret-xyz",
      DY_SIGNING_PUBLIC_KEY: publicKeyPem,
      R2_PROVISION_API_TOKEN: "cf-token-xyz",
      CF_DNS_API_TOKEN: "cf-dns-token-abc",
      CELL_AGENT_URL: "https://cell.example.test",
      CELL_AGENT_TOKEN: "cell-token-123",
      // The agency's object store (R2-shaped), as the db-export actuator presigns against it.
      S3_ACCESS_KEY_ID: "s3-akid-example",
      S3_SECRET_ACCESS_KEY: "s3-secret-example",
      S3_REGION: "auto",
      S3_BUCKET: "agency-backups",
      S3_ENDPOINT: "https://acct123.r2.example.test",
      NONCE_STORE: freshNonceStore,
      ...overrides,
    };
  }

  function actuateRequest(body: unknown): Request {
    return new Request("http://localhost/actuate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  function jsonResponse(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }

  function urlOf(input: RequestInfo | URL): string {
    if (typeof input === "string") return input;
    if (input instanceof URL) return input.toString();
    return input.url;
  }

  it("returns 401 and calls NO Cloudflare API for an unverified (unsigned) request", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(
      actuateRequest({ job: sampleJob(), signature: "not-a-real-signature" }),
      envWith(),
    );
    expect(response.status).toBe(401);
    const body = (await response.json()) as { ok: boolean; reason?: string };
    expect(body.ok).toBe(false);
    // Nothing was actuated: the CF API was never touched.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("fails closed (no actuation, never 200) when the nonce store errors", async () => {
    // Verification passes (valid signature + fresh timestamp), so control reaches the nonce
    // consume — which here throws. A future refactor must never let this become a bypass:
    // the request must fail (rejection / 5xx), and the actuator must not run.
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    await expect(
      worker.fetch(actuateRequest({ job, signature }), envWith({ NONCE_STORE: throwingNonceStore })),
    ).rejects.toThrow(/nonce store unavailable/);

    // The actuator was never reached — no Cloudflare call, no side effect.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("returns 400 and actuates NOTHING for a correctly-signed job whose params is not JSON", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sampleJob({ params: "{not json" });
    const signature = await signAsApp(job, privateKey); // authentic, but params unusable
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { ok: boolean; error: string; reason: string };
    expect(body).toMatchObject({ ok: false, error: "invalid params" });
    expect(body.reason).toMatch(/not valid JSON/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("returns 400 and actuates NOTHING for a correctly-signed job whose params fail the op's validation", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sampleJob({ params: JSON.stringify({ bucketName: "Bad_Name" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { ok: boolean; error: string; reason: string };
    expect(body).toMatchObject({ ok: false, error: "invalid params" });
    expect(body.reason).toMatch(/bucketName/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("returns 400 and actuates NOTHING when a valid op is given ANOTHER op's params", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    // dns params under the provision-r2 op: the registry routes to the R2 validator, which
    // must reject (no bucketName), so the op/params pairing can't be crossed.
    const job = sampleJob({ params: JSON.stringify(DNS_PARAMS) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("actuates a verified provision-r2 job via the agency's own R2 token (created)", async () => {
    // Freeze time so the fixed-timestamp job is fresh at fetch time.
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      calls.push(url);
      // 1) account resolution
      if (url.includes("/accounts?per_page=1")) {
        return jsonResponse({ success: true, result: [{ id: "acct-cf-1", name: "Agency" }] });
      }
      // 2) bucket create — assert it used the agency token, not any platform credential
      if (/\/accounts\/acct-cf-1\/r2\/buckets$/.test(url)) {
        const auth = new Headers(init?.headers).get("authorization");
        expect(auth).toBe("Bearer cf-token-xyz");
        expect(JSON.parse(String(init?.body))).toEqual({ name: R2_PARAMS.bucketName });
        return jsonResponse({ success: true, result: { name: R2_PARAMS.bucketName } });
      }
      throw new Error(`unexpected fetch to ${url}`);
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      ok: boolean;
      op: string;
      bucket: string;
      status: string;
      accountId: string;
    };
    expect(body).toMatchObject({
      ok: true,
      op: "provision-r2",
      bucket: "dy-agency-proof-abc123",
      status: "created",
      accountId: "acct-cf-1",
    });
    expect(calls.some((u) => u.includes("/r2/buckets"))).toBe(true);
  });

  it("treats an existing bucket (409) as idempotent success", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = urlOf(input);
      if (url.includes("/accounts?per_page=1")) {
        return jsonResponse({ success: true, result: [{ id: "acct-cf-1" }] });
      }
      return jsonResponse({ success: false, errors: [{ code: 10004, message: "The bucket already exists." }] }, 409);
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; status: string };
    expect(body.ok).toBe(true);
    expect(body.status).toBe("already-existed");
  });

  it("reports a clean failure (no platform fallback) when the agency R2 token is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sampleJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ R2_PROVISION_API_TOKEN: undefined }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail?: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/R2_PROVISION_API_TOKEN is not configured/);
    // It did not try to reach Cloudflare with some other credential.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── dns-record-upsert through the registry ────────────────────────────────────────

  // A routed CF DNS API mock: zone lookup, record list (configurable matches), then the
  // create (POST) or update (PUT) call. Every call must carry the DNS token and never
  // the R2 token — the op's own credential, no cross-credential leakage.
  function mockDnsApi(
    existing: Array<{ id: string; type: string; name: string; content?: string }>,
    updatableRecordId = "rec-existing",
  ) {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      expect(auth).toBe("Bearer cf-dns-token-abc");
      expect(auth).not.toContain("cf-token-xyz");
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });

      const parsed = new URL(url);
      if (parsed.pathname === "/client/v4/zones" && method === "GET") {
        expect(parsed.searchParams.get("name")).toBe("jasonhulme.com");
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/dns_records" && method === "GET") {
        expect(parsed.searchParams.get("type")).toBe("TXT");
        expect(parsed.searchParams.get("name")).toBe("_dy-dirb-proof.jasonhulme.com");
        return jsonResponse({ success: true, result: existing });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/dns_records" && method === "POST") {
        return jsonResponse({ success: true, result: { id: "rec-new", name: "_dy-dirb-proof.jasonhulme.com" } });
      }
      if (parsed.pathname === `/client/v4/zones/zone-1/dns_records/${updatableRecordId}` && method === "PUT") {
        return jsonResponse({ success: true, result: { id: updatableRecordId, name: "_dy-dirb-proof.jasonhulme.com" } });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  it("dns-record-upsert: CREATES (POST) when no record matches, using CF_DNS_API_TOKEN only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockDnsApi([]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body).toEqual({
      ok: true,
      op: "dns-record-upsert",
      action: "created",
      recordId: "rec-new",
      name: "_dy-dirb-proof.jasonhulme.com",
    });

    const write = calls.find((c) => c.method === "POST");
    expect(write).toBeDefined();
    // Real JSON types on the wire (proxied boolean, ttl number), built with JSON.stringify.
    expect(write?.body).toEqual({
      type: "TXT",
      name: "_dy-dirb-proof.jasonhulme.com",
      content: "dy-dirb-proof-abc123",
      proxied: false,
      ttl: 1,
    });
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });

  it("dns-record-upsert: UPDATES (PUT) the one matching record when it already exists", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockDnsApi([{ id: "rec-existing", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com" }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "dns-record-upsert",
      action: "updated",
      recordId: "rec-existing",
      name: "_dy-dirb-proof.jasonhulme.com",
    });
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    expect(calls.filter((c) => c.method === "PUT")).toHaveLength(1);
  });

  it("dns-record-upsert: refuses to guess when 2+ records match (no write)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockDnsApi([
      { id: "rec-a", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com" },
      { id: "rec-b", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com" },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/ambiguous/);
    expect(calls.every((c) => c.method === "GET")).toBe(true);
  });

  it("dns-record-upsert: fails cleanly when the token cannot see the zone (no write)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      jsonResponse({ success: true, result: [] }),
    );

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/not visible to CF_DNS_API_TOKEN/);
    expect(fetchSpy).toHaveBeenCalledTimes(1); // the zone lookup only
  });

  it("dns-record-upsert: surfaces a Cloudflare write error as ok:false (still HTTP 200)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const parsed = new URL(urlOf(input));
      if (parsed.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if ((init?.method ?? "GET") === "GET") return jsonResponse({ success: true, result: [] });
      return jsonResponse({ success: false, errors: [{ code: 9005, message: "Content for TXT record is invalid." }] }, 400);
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/create failed with HTTP 400: Content for TXT record is invalid/);
  });

  it("dns-record-upsert: reports a clean failure and touches NO API when CF_DNS_API_TOKEN is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // R2 token IS present — it must not be used as a substitute.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ CF_DNS_API_TOKEN: undefined }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("dns-record-upsert: a signed job with invalid DNS params is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, type: "MX" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/type must be one of/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── doubleyoup#277: dns-record-upsert with an `expect` guard ──────────────────────

  const PREVIEWED_RECORD_ID = "0123456789abcdef0123456789abcdef";

  it("dns-record-upsert expect absent: creates when no record exists", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsApi([]);
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, expect: { absent: true } }) });
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "dns-record-upsert",
      action: "created",
      recordId: "rec-new",
      name: "_dy-dirb-proof.jasonhulme.com",
    });
    expect(calls.map((call) => call.method)).toEqual(["GET", "GET", "POST"]);
    // The guard is never sent to Cloudflare.
    expect(calls[2].body).not.toHaveProperty("expect");
  });

  it("dns-record-upsert expect absent: refuses a newly appeared record and writes nothing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsApi([
      { id: "rec-appeared", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com", content: "someone-else" },
    ]);
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, expect: { absent: true } }) });
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/^record changed since preview/);
    expect(calls.map((call) => call.method)).toEqual(["GET", "GET"]);
  });

  it("dns-record-upsert expect record: updates when exactly that record holds that content", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsApi(
      [{ id: PREVIEWED_RECORD_ID, type: "TXT", name: "_dy-dirb-proof.jasonhulme.com", content: "old-value" }],
      PREVIEWED_RECORD_ID,
    );
    const job = dnsJob({
      params: JSON.stringify({ ...DNS_PARAMS, expect: { recordId: PREVIEWED_RECORD_ID, content: "old-value" } }),
    });
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; action: string; recordId: string };
    expect(body.ok).toBe(true);
    expect(body.action).toBe("updated");
    expect(body.recordId).toBe(PREVIEWED_RECORD_ID);
    expect(calls.map((call) => call.method)).toEqual(["GET", "GET", "PUT"]);
    expect(calls[2].url).toContain(`/dns_records/${PREVIEWED_RECORD_ID}`);
  });

  it("dns-record-upsert expect record: refuses changed content, a different record and a vanished record", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const guardedParams = JSON.stringify({
      ...DNS_PARAMS,
      expect: { recordId: PREVIEWED_RECORD_ID, content: "old-value" },
    });
    const cases: Array<{ existing: Array<{ id: string; type: string; name: string; content: string }>; nonce: string }> = [
      {
        existing: [{ id: PREVIEWED_RECORD_ID, type: "TXT", name: "_dy-dirb-proof.jasonhulme.com", content: "edited" }],
        nonce: "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1",
      },
      {
        existing: [{ id: "fedcba9876543210fedcba9876543210", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com", content: "old-value" }],
        nonce: "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2",
      },
      { existing: [], nonce: "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3" },
    ];
    for (const testCase of cases) {
      vi.restoreAllMocks();
      const calls = mockDnsApi(testCase.existing);
      const job = dnsJob({ params: guardedParams, nonce: testCase.nonce });
      const signature = await signAsApp(job, privateKey);

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      expect(response.status).toBe(200);
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/^record changed since preview/);
      // Fail closed: only the two reads, no POST or PUT.
      expect(calls.map((call) => call.method)).toEqual(["GET", "GET"]);
    }
  });

  it("dns-record-upsert expect: two matches stay ambiguous, before the guard is even checked", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsApi([
      { id: PREVIEWED_RECORD_ID, type: "TXT", name: "_dy-dirb-proof.jasonhulme.com" },
      { id: "fedcba9876543210fedcba9876543210", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com" },
    ]);
    const job = dnsJob({
      params: JSON.stringify({ ...DNS_PARAMS, expect: { recordId: PREVIEWED_RECORD_ID, content: "old-value" } }),
    });
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/ambiguous/);
    expect(calls.map((call) => call.method)).toEqual(["GET", "GET"]);
  });

  // The reviewer's interleaving: jobs A and B (different nonces) both previewed record R holding
  // "old-value". A's write is in flight when B arrives. Without the lease, B would pass its check
  // and overwrite A's write. With it, B is refused while A runs and by its expect after A ends.
  it("dns-record-upsert expect: a second guarded job for the same record cannot overwrite the first", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const recordName = "_dy-dirb-proof.jasonhulme.com";
    const zoneRecords = [{ id: PREVIEWED_RECORD_ID, type: "TXT", name: recordName, content: "old-value" }];
    const writes: string[] = [];
    let finishFirstWrite: () => void = () => undefined;
    const firstWriteFinished = new Promise<void>((resolve) => {
      finishFirstWrite = resolve;
    });
    let firstWriteStarted: () => void = () => undefined;
    const firstWriteInFlight = new Promise<void>((resolve) => {
      firstWriteStarted = resolve;
    });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const parsed = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      if (parsed.pathname === "/client/v4/zones" && method === "GET") {
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/dns_records" && method === "GET") {
        return jsonResponse({ success: true, result: zoneRecords.map((record) => ({ ...record })) });
      }
      if (parsed.pathname === `/client/v4/zones/zone-1/dns_records/${PREVIEWED_RECORD_ID}` && method === "PUT") {
        const newContent = (JSON.parse(String(init?.body)) as { content: string }).content;
        writes.push(newContent);
        if (writes.length === 1) {
          firstWriteStarted();
          await firstWriteFinished;
        }
        zoneRecords[0].content = newContent;
        return jsonResponse({ success: true, result: { id: PREVIEWED_RECORD_ID, name: recordName } });
      }
      throw new Error(`unexpected fetch ${method} ${parsed.toString()}`);
    });

    const leaseStore = new RecordingLeaseStore();
    const expectOld = { recordId: PREVIEWED_RECORD_ID, content: "old-value" };
    const jobA = dnsJob({
      params: JSON.stringify({ ...DNS_PARAMS, content: "value-from-a", expect: expectOld }),
      nonce: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
    });
    const jobB = dnsJob({
      params: JSON.stringify({ ...DNS_PARAMS, content: "value-from-b", expect: expectOld }),
      nonce: "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
    });
    const signatureA = await signAsApp(jobA, privateKey);
    const signatureB = await signAsApp(jobB, privateKey);

    const responseAPromise = worker.fetch(
      actuateRequest({ job: jobA, signature: signatureA }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    await firstWriteInFlight;

    // B arrives while A's write is in flight: refused, nothing written.
    const responseBDuring = await worker.fetch(
      actuateRequest({ job: jobB, signature: signatureB }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const bodyBDuring = (await responseBDuring.json()) as { ok: boolean; detail: string };
    expect(bodyBDuring.ok).toBe(false);
    expect(bodyBDuring.detail).toMatch(/^record changed since preview/);
    expect(writes).toEqual(["value-from-a"]);

    finishFirstWrite();
    const bodyA = (await (await responseAPromise).json()) as { ok: boolean; action: string };
    expect(bodyA).toMatchObject({ ok: true, action: "updated" });
    expect(leaseStore.leases.size).toBe(0);

    // B retried after A ended (a fresh nonce): its expect sees A's content and refuses.
    const jobBRetry = dnsJob({
      params: JSON.stringify({ ...DNS_PARAMS, content: "value-from-b", expect: expectOld }),
      nonce: "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    });
    const responseBAfter = await worker.fetch(
      actuateRequest({ job: jobBRetry, signature: await signAsApp(jobBRetry, privateKey) }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const bodyBAfter = (await responseBAfter.json()) as { ok: boolean; detail: string };
    expect(bodyBAfter.ok).toBe(false);
    expect(bodyBAfter.detail).toMatch(/^record changed since preview/);
    expect(writes).toEqual(["value-from-a"]);
    expect(zoneRecords[0].content).toBe("value-from-a");

    // Every lease was on the record's own instance (zone + type + name), never the nonce singleton.
    for (const acquire of leaseStore.acquires) {
      expect(acquire.instance).toBe(dnsRecordLeaseInstanceName("jasonhulme.com", "TXT", recordName));
      expect(acquire.leaseKey).toBe(`TXT ${recordName}`);
      expect(acquire.ttlMs).toBe(DNS_GUARDED_LEASE_TTL_MS);
    }
    expect(leaseStore.acquires.map((acquire) => acquire.outcome)).toEqual(["acquired", "busy", "acquired"]);
  });

  it("dns-record-upsert expect: a guarded write with no answer keeps its lease until it expires", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const parsed = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      if (parsed.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/dns_records" && method === "GET") {
        return jsonResponse({ success: true, result: [] });
      }
      throw new TypeError("network connection lost");
    });
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const leaseStore = new RecordingLeaseStore();
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, expect: { absent: true } }) });

    const response = await worker.fetch(
      actuateRequest({ job, signature: await signAsApp(job, privateKey) }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/could not reach Cloudflare to write/);
    expect(leaseStore.releases).toEqual([]);
    expect(leaseStore.leases.size).toBe(1);
  });

  // A zone with record R ("old-value") at the proof name, whose write answers with `writeAnswer`.
  // Returns the contents written, in order.
  function mockGuardedWrite(writeAnswer: () => Response): string[] {
    const writes: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const parsed = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      if (parsed.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/dns_records" && method === "GET") {
        return jsonResponse({
          success: true,
          result: [{ id: PREVIEWED_RECORD_ID, type: "TXT", name: "_dy-dirb-proof.jasonhulme.com", content: "old-value" }],
        });
      }
      writes.push((JSON.parse(String(init?.body)) as { content: string }).content);
      return writeAnswer();
    });
    return writes;
  }

  function guardedJob(content: string, nonce: string): DispatchJob {
    return dnsJob({
      nonce,
      params: JSON.stringify({ ...DNS_PARAMS, content, expect: { recordId: PREVIEWED_RECORD_ID, content: "old-value" } }),
    });
  }

  it.each([502, 503, 504, 520, 521, 522, 523, 524])(
    "dns-record-upsert expect: a guarded write answered HTTP %i keeps its lease (the write may still land)",
    async (gatewayStatus) => {
      vi.setSystemTime(new Date(FREEZE_MS));
      mockGuardedWrite(() => new Response("<html>gateway</html>", { status: gatewayStatus }));
      vi.spyOn(console, "warn").mockImplementation(() => undefined);
      const leaseStore = new RecordingLeaseStore();
      const job = guardedJob("value-from-a", "a1111111111111111111111111111111");

      const response = await worker.fetch(
        actuateRequest({ job, signature: await signAsApp(job, privateKey) }),
        envWith({ NONCE_STORE: leaseStore.asBinding() }),
      );
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toContain(`HTTP ${gatewayStatus}, which does not say whether the write was applied`);
      expect(leaseStore.releases).toEqual([]);
      expect(leaseStore.leases.size).toBe(1);
    },
  );

  it("dns-record-upsert expect: a guarded write answered 2xx with an unreadable body keeps its lease", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGuardedWrite(() => new Response("{not json", { status: 200 }));
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const leaseStore = new RecordingLeaseStore();
    const job = guardedJob("value-from-a", "a1111111111111111111111111111111");

    const response = await worker.fetch(
      actuateRequest({ job, signature: await signAsApp(job, privateKey) }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toContain("HTTP 200, which does not say whether the write was applied");
    expect(leaseStore.releases).toEqual([]);
    expect(leaseStore.leases.size).toBe(1);
  });

  // The reviewer's gateway interleaving: A's write gets a 504 while Cloudflare still processes it.
  // B previewed the same "old-value" and arrives next. B must be refused and write nothing, so A's
  // late write cannot overwrite a change that B's user confirmed.
  it("dns-record-upsert expect: after a gateway timeout a second guarded job is refused and writes nothing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const writes = mockGuardedWrite(() => new Response("", { status: 504 }));
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const leaseStore = new RecordingLeaseStore();
    const env = envWith({ NONCE_STORE: leaseStore.asBinding() });

    const jobA = guardedJob("value-from-a", "a1111111111111111111111111111111");
    const responseA = await worker.fetch(actuateRequest({ job: jobA, signature: await signAsApp(jobA, privateKey) }), env);
    expect(((await responseA.json()) as { ok: boolean }).ok).toBe(false);

    const jobB = guardedJob("value-from-b", "b2222222222222222222222222222222");
    const responseB = await worker.fetch(actuateRequest({ job: jobB, signature: await signAsApp(jobB, privateKey) }), env);
    const bodyB = (await responseB.json()) as { ok: boolean; detail: string };
    expect(bodyB.ok).toBe(false);
    expect(bodyB.detail).toMatch(/^record changed since preview/);
    expect(writes).toEqual(["value-from-a"]);
    expect(leaseStore.acquires.map((acquire) => acquire.outcome)).toEqual(["acquired", "busy"]);
  });

  it.each([400, 500])("dns-record-upsert expect: a definite HTTP %i failure releases the lease", async (definiteStatus) => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGuardedWrite(() =>
      jsonResponse({ success: false, errors: [{ code: 9000, message: "refused" }] }, definiteStatus),
    );
    const leaseStore = new RecordingLeaseStore();
    const job = guardedJob("value-from-a", "a1111111111111111111111111111111");

    const response = await worker.fetch(
      actuateRequest({ job, signature: await signAsApp(job, privateKey) }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toContain(`failed with HTTP ${definiteStatus}`);
    expect(leaseStore.releases).toHaveLength(1);
    expect(leaseStore.leases.size).toBe(0);
  });

  it("dns-record-upsert expect: each record has its own lease instance, so different records never share one", () => {
    const proofRecord = dnsRecordLeaseInstanceName("jasonhulme.com", "TXT", "_dy-dirb-proof.jasonhulme.com");
    const otherName = dnsRecordLeaseInstanceName("jasonhulme.com", "TXT", "site-b.jasonhulme.com");
    const otherType = dnsRecordLeaseInstanceName("jasonhulme.com", "CNAME", "_dy-dirb-proof.jasonhulme.com");
    expect(new Set([proofRecord, otherName, otherType]).size).toBe(3);
    expect(proofRecord).not.toBe("dirb-nonce");
  });

  it("dns-record-upsert expect: a refused guard releases the lease", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockDnsApi([{ id: "rec-appeared", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com", content: "someone-else" }]);
    const leaseStore = new RecordingLeaseStore();
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, expect: { absent: true } }) });

    const response = await worker.fetch(
      actuateRequest({ job, signature: await signAsApp(job, privateKey) }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.detail).toMatch(/^record changed since preview/);
    expect(leaseStore.acquires).toHaveLength(1);
    expect(leaseStore.leases.size).toBe(0);
  });

  it("dns-record-upsert without expect takes no lease (unchanged behaviour)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsApi([{ id: "rec-existing", type: "TXT", name: "_dy-dirb-proof.jasonhulme.com" }]);
    const leaseStore = new RecordingLeaseStore();
    const job = dnsJob();

    const response = await worker.fetch(
      actuateRequest({ job, signature: await signAsApp(job, privateKey) }),
      envWith({ NONCE_STORE: leaseStore.asBinding() }),
    );
    const body = (await response.json()) as { ok: boolean; action: string };
    expect(body).toMatchObject({ ok: true, action: "updated" });
    expect(calls.map((call) => call.method)).toEqual(["GET", "GET", "PUT"]);
    expect(leaseStore.acquires).toEqual([]);
  });

  it("dns-record-upsert expect: the lease outlasts the longest guarded run", () => {
    // Three Cloudflare calls (zone, records, write), each bounded by its timeout.
    const longestRunMs = 3 * DNS_GUARDED_REQUEST_TIMEOUT_MS;
    expect(DNS_GUARDED_LEASE_TTL_MS).toBeGreaterThan(2 * longestRunMs);
  });

  it("dns-record-upsert: a malformed expect in a signed job is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, expect: { absent: false } }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── doubleyoup#277: dns-record-get through the registry ───────────────────────────

  const DNS_GET_PARAMS = { zone: "jasonhulme.com", name: "www.jasonhulme.com" };
  function dnsGetJob(params: unknown, nonce = "d9e7d9e7d9e7d9e7d9e7d9e7d9e7d9e7"): DispatchJob {
    return sampleJob({ op: "dns-record-get", params: JSON.stringify(params), nonce });
  }

  // A routed read-only mock: zone lookup (configurable: visible or not), then one record list.
  // Any write method is a test failure. Every call carries the DNS token.
  function mockDnsGetApi(options: {
    zoneVisible: boolean;
    records?: unknown[];
    totalPages?: number;
    resultInfo?: Record<string, unknown>;
  }) {
    const calls: Array<{ method: string; url: string }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      expect(method).toBe("GET");
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer cf-dns-token-abc");
      calls.push({ method, url });

      const parsed = new URL(url);
      if (parsed.pathname === "/client/v4/zones") {
        if (!options.zoneVisible) {
          return jsonResponse({ success: true, result: [] });
        }
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/dns_records") {
        return jsonResponse({
          success: true,
          result: options.records ?? [],
          result_info: options.resultInfo ?? { page: 1, total_pages: options.totalPages ?? 1 },
        });
      }
      throw new Error(`unexpected Cloudflare call: ${method} ${url}`);
    });
    return calls;
  }

  function cloudflareRecord(id: string, type: string, content: string, extra: Record<string, unknown> = {}) {
    return { id, type, name: "www.jasonhulme.com", content, ttl: 1, proxied: true, zone_id: "zone-1", ...extra };
  }

  it("dns-record-get: zone not in the account is zoneFound false (ok, not an error), with no record lookup", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsGetApi({ zoneVisible: false });
    const job = dnsGetJob(DNS_GET_PARAMS);
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, op: "dns-record-get", zoneFound: false, records: [] });
    expect(calls).toHaveLength(1);
  });

  it("dns-record-get: zone found with no records", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockDnsGetApi({ zoneVisible: true, records: [] });
    const job = dnsGetJob({ ...DNS_GET_PARAMS, type: "CNAME" });
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(await response.json()).toEqual({ ok: true, op: "dns-record-get", zoneFound: true, records: [] });
  });

  it("dns-record-get: one record, filtered by type, with only the diff fields", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsGetApi({
      zoneVisible: true,
      records: [cloudflareRecord("rec-cname", "CNAME", "host.doubleyoup.com")],
    });
    const job = dnsGetJob({ ...DNS_GET_PARAMS, type: "CNAME" });
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(await response.json()).toEqual({
      ok: true,
      op: "dns-record-get",
      zoneFound: true,
      records: [{ id: "rec-cname", type: "CNAME", name: "www.jasonhulme.com", content: "host.doubleyoup.com", ttl: 1, proxied: true }],
    });
    const listUrl = new URL(calls[1].url);
    expect(listUrl.searchParams.get("name")).toBe("www.jasonhulme.com");
    expect(listUrl.searchParams.get("type")).toBe("CNAME");
  });

  it("dns-record-get: many records of any type when no type is given; drops rows for another name", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockDnsGetApi({
      zoneVisible: true,
      records: [
        cloudflareRecord("rec-a1", "A", "203.0.113.10"),
        cloudflareRecord("rec-a2", "A", "203.0.113.11", { proxied: false, ttl: 300 }),
        cloudflareRecord("rec-txt", "TXT", "v=spf1 -all", { proxied: false }),
        cloudflareRecord("rec-other", "A", "198.51.100.1", { name: "other.jasonhulme.com" }),
      ],
    });
    const job = dnsGetJob(DNS_GET_PARAMS);
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; zoneFound: boolean; records: Array<{ id: string }> };
    expect(body.ok).toBe(true);
    expect(body.zoneFound).toBe(true);
    expect(body.records.map((record) => record.id)).toEqual(["rec-a1", "rec-a2", "rec-txt"]);
    expect(new URL(calls[1].url).searchParams.has("type")).toBe(false);
  });

  it("dns-record-get: fails closed on more than one page, never a partial list", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockDnsGetApi({ zoneVisible: true, records: [cloudflareRecord("rec-a1", "A", "203.0.113.10")], totalPages: 2 });
    const job = dnsGetJob(DNS_GET_PARAMS);
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/partial list/);
  });

  it("dns-record-get: a full page is a partial list unless total_count confirms it", async () => {
    const fullPage = Array.from({ length: 100 }, (_, index) =>
      cloudflareRecord(`rec-${String(index).padStart(3, "0")}`, "A", `203.0.113.${index}`),
    );
    const cases: Array<{ resultInfo: Record<string, unknown>; ok: boolean; nonce: string }> = [
      // The reviewer's case: no total_pages, but total_count shows one record beyond the page.
      { resultInfo: { page: 1, per_page: 100, count: 100, total_count: 101 }, ok: false, nonce: "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1" },
      // No counts at all: a full page cannot be told apart from the first page of a longer list.
      { resultInfo: { page: 1, per_page: 100, count: 100 }, ok: false, nonce: "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2" },
      // Exactly 100 records, and Cloudflare says so.
      { resultInfo: { page: 1, per_page: 100, count: 100, total_count: 100, total_pages: 1 }, ok: true, nonce: "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3" },
    ];
    for (const testCase of cases) {
      vi.restoreAllMocks();
      vi.setSystemTime(new Date(FREEZE_MS));
      mockDnsGetApi({ zoneVisible: true, records: fullPage, resultInfo: testCase.resultInfo });
      const job = dnsGetJob(DNS_GET_PARAMS, testCase.nonce);
      const signature = await signAsApp(job, privateKey);

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      const body = (await response.json()) as { ok: boolean; detail?: string; records?: unknown[] };
      expect(body.ok).toBe(testCase.ok);
      if (testCase.ok) {
        expect(body.records).toHaveLength(100);
      } else {
        expect(body.detail).toMatch(/partial list/);
      }
    }
  });

  it("dns-record-get: total_count above the rows returned is a partial list, even on a short page", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockDnsGetApi({
      zoneVisible: true,
      records: [cloudflareRecord("rec-a1", "A", "203.0.113.10")],
      resultInfo: { page: 1, per_page: 100, count: 1, total_count: 2 },
    });
    const job = dnsGetJob(DNS_GET_PARAMS);
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/partial list/);
  });

  it("dns-record-get: a rejected token is an error, not zoneFound false, and the token is never echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({ success: false, errors: [] }, 403));
    const job = dnsGetJob(DNS_GET_PARAMS);
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const text = await response.text();
    expect(text).not.toContain("cf-dns-token-abc");
    const body = JSON.parse(text) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/rejected CF_DNS_API_TOKEN/);
  });

  it("dns-record-get: bad params are 400 before any Cloudflare call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const badParamsList = [
      { zone: "jasonhulme.com", name: "www.other.com" },
      { zone: "jasonhulme.com", name: "www.jasonhulme.com", type: "MX" },
      { zone: "JasonHulme.com", name: "www.jasonhulme.com" },
    ];
    let nonceCounter = 0;
    for (const badParams of badParamsList) {
      nonceCounter += 1;
      const job = dnsGetJob(badParams, `bad0bad0bad0bad0bad0bad0bad0bad${nonceCounter}`);
      const signature = await signAsApp(job, privateKey);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      expect(response.status).toBe(400);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("dns-record-get: a missing CF_DNS_API_TOKEN fails cleanly with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const job = dnsGetJob(DNS_GET_PARAMS);
    const signature = await signAsApp(job, privateKey);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ CF_DNS_API_TOKEN: undefined }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("dns-record-get: an unsigned job actuates NOTHING", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(
      actuateRequest({ job: dnsGetJob(DNS_GET_PARAMS), signature: "not-a-signature" }),
      envWith(),
    );
    expect(response.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── cache-purge through the registry ──────────────────────────────────────────────

  // A routed CF cache-purge API mock: zone lookup, then the POST /zones/:id/purge_cache.
  // Every call must carry the DNS token and never the R2 token — the op's own credential.
  function mockCachePurgeApi() {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      expect(auth).toBe("Bearer cf-dns-token-abc");
      expect(auth).not.toContain("cf-token-xyz");
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });

      const parsed = new URL(url);
      if (parsed.pathname === "/client/v4/zones" && method === "GET") {
        expect(parsed.searchParams.get("name")).toBe("doubleyoup.com");
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "doubleyoup.com" }] });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/purge_cache" && method === "POST") {
        return jsonResponse({ success: true, result: { id: "zone-1" } });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  it("cache-purge: files mode POSTs {files:[...]} using CF_DNS_API_TOKEN only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCachePurgeApi();

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "cache-purge",
      mode: "files",
      zone: "doubleyoup.com",
      count: 1,
    });
    const write = calls.find((c) => c.method === "POST");
    expect(write?.url).toMatch(/\/zones\/zone-1\/purge_cache$/);
    expect(write?.body).toEqual({ files: ["https://doubleyoup.com/_dy-dirb-proof-cache"] });
  });

  it("cache-purge: everything mode POSTs {purge_everything:true}", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob({ params: JSON.stringify({ zone: "doubleyoup.com", mode: "everything" }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCachePurgeApi();

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "cache-purge",
      mode: "everything",
      zone: "doubleyoup.com",
      count: 0,
    });
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ purge_everything: true });
  });

  it("cache-purge: hosts mode POSTs {hosts:[...]}", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob({
      params: JSON.stringify({ zone: "doubleyoup.com", mode: "hosts", hosts: ["doubleyoup.com", "cdn.doubleyoup.com"] }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCachePurgeApi();

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; count: number };
    expect(body.ok).toBe(true);
    expect(body.count).toBe(2);
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ hosts: ["doubleyoup.com", "cdn.doubleyoup.com"] });
  });

  it("cache-purge: hosts mode sends a customer domain (outside the zone) to the zone's purge_cache unchanged", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const hosts = ["www.customer.example", "customer.example", "site-production.doubleyoup.com"];
    const job = cachePurgeJob({ params: JSON.stringify({ zone: "doubleyoup.com", mode: "hosts", hosts }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCachePurgeApi();

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; count: number };
    expect(body.ok).toBe(true);
    expect(body.count).toBe(3);
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ hosts });
  });

  it("cache-purge: fails cleanly when the token cannot see the zone (no purge)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      jsonResponse({ success: true, result: [] }),
    );

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/not visible to CF_DNS_API_TOKEN/);
    expect(fetchSpy).toHaveBeenCalledTimes(1); // the zone lookup only — no purge attempted
  });

  it("cache-purge: surfaces a Cloudflare purge error as ok:false (still HTTP 200)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob();
    const signature = await signAsApp(job, privateKey);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const parsed = new URL(urlOf(input));
      if (parsed.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "doubleyoup.com" }] });
      }
      if ((init?.method ?? "GET") === "POST") {
        return jsonResponse({ success: false, errors: [{ code: 1012, message: "Request must contain one of..." }] }, 400);
      }
      throw new Error("unexpected");
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/cache purge failed with HTTP 400/);
  });

  it("cache-purge: reports a clean failure and touches NO API when CF_DNS_API_TOKEN is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // R2 token IS present — it must not be used as a substitute.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ CF_DNS_API_TOKEN: undefined }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("cache-purge: a signed job with invalid params is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cachePurgeJob({ params: JSON.stringify({ zone: "doubleyoup.com", mode: "files", files: ["https://evil.com/x"] }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/within zone/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── cache-rule-upsert through the registry ────────────────────────────────────────

  // The TWO rules the Worker must build for CACHE_RULE_PARAMS — what every write body is compared to.
  // The op applies the BYPASS rule first, then the CACHE rule (edgeCacheRulesInOrder).
  function expectedRules(enabled = true) {
    const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600, enabled });
    if (!built.ok) throw new Error(built.reason);
    return built.rules;
  }
  function expectedCacheRule(enabled = true) {
    return expectedRules(enabled).cache;
  }
  function expectedBypassRule(enabled = true) {
    return expectedRules(enabled).bypass;
  }
  // The id the mock assigns a newly written rule, by which of our two rules it is.
  function newIdFor(description: unknown) {
    return description === EDGE_CACHE_BYPASS_RULE_DESCRIPTION ? "rule-new-bypass" : "rule-new-cache";
  }

  // A routed CF ruleset API mock: zone lookup, the cache-settings entrypoint GET, and the three
  // writes (create entrypoint / append rule / patch rule). `entrypointRules` = the rules the zone
  // already has; null => 404 (no Cache Rules yet). `denyStatus` makes the entrypoint GET answer
  // 401/403. Every call must carry the DNS token — the op's own credential, never the R2 token.
  function mockCacheRuleApi(entrypointRules: Array<Record<string, unknown>> | null, denyStatus?: number) {
    const calls: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      expect(auth).toBe("Bearer cf-dns-token-abc");
      const parsed = new URL(url);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      calls.push({ method, path: parsed.pathname, body });

      if (parsed.pathname === "/client/v4/zones" && method === "GET") {
        expect(parsed.searchParams.get("name")).toBe("example.com");
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "example.com" }] });
      }
      if (
        parsed.pathname === "/client/v4/zones/zone-1/rulesets/phases/http_request_cache_settings/entrypoint" &&
        method === "GET"
      ) {
        if (denyStatus !== undefined) {
          return jsonResponse({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, denyStatus);
        }
        if (entrypointRules === null) {
          return jsonResponse({ success: false, errors: [{ code: 10003, message: "could not find entrypoint ruleset" }] }, 404);
        }
        return jsonResponse({ success: true, result: { id: "rs-1", rules: entrypointRules } });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/rulesets" && method === "POST") {
        const createdRules = (body?.rules as Array<Record<string, unknown>>).map((rule) => ({ ...rule, id: newIdFor(rule.description) }));
        return jsonResponse({ success: true, result: { id: "rs-new", rules: createdRules } });
      }
      // Append to ANY ruleset id (rs-1 = the zone's existing entrypoint, rs-new = one this op just
      // created for the bypass rule). Stateless: the reply is the initial rules + this write.
      const appendMatch = /^\/client\/v4\/zones\/zone-1\/rulesets\/(rs-[a-z0-9-]+)\/rules$/.exec(parsed.pathname);
      if (appendMatch && method === "POST") {
        return jsonResponse({
          success: true,
          result: { id: appendMatch[1], rules: [...(entrypointRules ?? []), { ...body, id: newIdFor(body?.description) }] },
        });
      }
      if (parsed.pathname.startsWith("/client/v4/zones/zone-1/rulesets/rs-1/rules/") && method === "PATCH") {
        return jsonResponse({ success: true, result: { id: "rs-1", rules: entrypointRules } });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  it("cache-rule-upsert: no Cache Rules yet => creates the entrypoint with the BYPASS rule, then appends the CACHE rule to it (one read, no second create)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCacheRuleApi(null);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "cache-rule-upsert",
      zone: "example.com",
      action: "created",
      ruleId: "rule-new-cache",
      enabled: true,
      cacheAction: "created",
      bypassRuleId: "rule-new-bypass",
      bypassAction: "created",
      otherCacheRules: [],
    });
    // Exactly ONE entrypoint read, then two writes: create (bypass) + append (cache) to the NEW ruleset.
    const entrypointReads = calls.filter((call) => call.method === "GET" && call.path.endsWith("/entrypoint"));
    expect(entrypointReads).toHaveLength(1);
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes).toHaveLength(2);
    expect(writes[0]?.path).toBe("/client/v4/zones/zone-1/rulesets");
    expect(writes[0]?.body).toEqual({
      name: "default",
      kind: "zone",
      phase: "http_request_cache_settings",
      rules: [expectedBypassRule()],
    });
    expect(writes[1]?.method).toBe("POST");
    expect(writes[1]?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-new/rules");
    expect(writes[1]?.body).toEqual(expectedCacheRule());
  });

  it("cache-rule-upsert: an existing ruleset without our rule => APPENDS it and never touches the other rules", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const agencyOwnRule = {
      id: "agency-rule-1",
      description: "agency: cache images longer",
      expression: 'http.request.uri.path.extension eq "jpg"',
      action: "set_cache_settings",
      action_parameters: { cache: true },
      enabled: true,
    };
    const calls = mockCacheRuleApi([agencyOwnRule]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; action: string; ruleId: string; bypassRuleId: string; otherCacheRules: string[] };
    expect(body).toMatchObject({ ok: true, action: "created", ruleId: "rule-new-cache", bypassRuleId: "rule-new-bypass" });
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes).toHaveLength(2);
    expect(writes.map((call) => call.method)).toEqual(["POST", "POST"]);
    expect(writes.map((call) => call.path)).toEqual([
      "/client/v4/zones/zone-1/rulesets/rs-1/rules",
      "/client/v4/zones/zone-1/rulesets/rs-1/rules",
    ]);
    expect(writes[0]?.body).toEqual(expectedBypassRule());
    expect(writes[1]?.body).toEqual(expectedCacheRule());
    // The agency's own rule is never the target of a write — but it IS reported, so the platform
    // can warn if it turns out to be a stray force-cache rule.
    expect(writes.some((call) => call.path.includes("agency-rule-1"))).toBe(false);
    expect(body.otherCacheRules).toEqual(["agency: cache images longer [agency-rule-1] enabled cache=true"]);
  });

  it("cache-rule-upsert: enabled:false PATCHes BOTH existing rules in place (rollback without delete)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob({ params: JSON.stringify({ ...CACHE_RULE_PARAMS, enabled: false }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCacheRuleApi([
      { ...expectedBypassRule(true), id: "rule-ours-bypass" },
      { ...expectedCacheRule(true), id: "rule-ours" },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "cache-rule-upsert",
      zone: "example.com",
      action: "updated",
      ruleId: "rule-ours",
      enabled: false,
      cacheAction: "updated",
      bypassRuleId: "rule-ours-bypass",
      bypassAction: "updated",
      otherCacheRules: [],
    });
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes).toHaveLength(2);
    expect(writes.map((call) => call.method)).toEqual(["PATCH", "PATCH"]);
    expect(writes[0]?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-ours-bypass");
    expect(writes[0]?.body).toEqual(expectedBypassRule(false));
    expect(writes[1]?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-ours");
    expect(writes[1]?.body).toEqual(expectedCacheRule(false));
  });

  it("cache-rule-upsert: a zone still carrying the shelved force-cache rule (override_origin) is PATCHed to the respect-origin action_parameters", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    // The retired force-cache body, as a live zone would echo it: mode override_origin + a rule TTL +
    // status_code_ttl. Re-applying the new rule must treat it as drift and PATCH it away.
    const drifted = {
      ...expectedCacheRule(),
      id: "rule-ours",
      action_parameters: {
        cache: true,
        edge_ttl: {
          mode: "override_origin",
          default: 600,
          status_code_ttl: [
            { status_code_range: { from: 302, to: 307 }, value: -1 },
            { status_code_range: { from: 400, to: 599 }, value: -1 },
          ],
        },
        browser_ttl: { mode: "respect_origin" },
      },
    };
    const calls = mockCacheRuleApi([drifted]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; action: string; cacheAction: string; bypassAction: string };
    // The legacy zone had only the old cache rule: the bypass rule is NEW (appended) and the cache
    // rule is PATCHed — the combined action reports the strongest, the per-rule fields the detail.
    expect(body).toMatchObject({ ok: true, action: "created", cacheAction: "updated", bypassAction: "created" });
    const patch = calls.find((call) => call.method === "PATCH");
    expect(patch?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-ours");
    expect(patch?.body).toEqual(expectedCacheRule());
    expect(calls.find((call) => call.method === "POST")?.body).toEqual(expectedBypassRule());
  });

  it("cache-rule-upsert: a matching rule (keys in another order) => NO write at all", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const desired = expectedCacheRule();
    // Cloudflare may echo object keys in a different order; the drift check must not care.
    const sameButReordered = {
      enabled: true,
      id: "rule-ours",
      action_parameters: {
        browser_ttl: { mode: "respect_origin" },
        edge_ttl: { mode: "bypass_by_default" },
        cache: true,
      },
      action: desired.action,
      expression: desired.expression,
      description: desired.description,
    };
    const bypassReordered = {
      action_parameters: { cache: false },
      enabled: true,
      expression: expectedBypassRule().expression,
      id: "rule-ours-bypass",
      action: "set_cache_settings",
      description: expectedBypassRule().description,
    };
    const calls = mockCacheRuleApi([sameButReordered, bypassReordered]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(await response.json()).toEqual({
      ok: true,
      op: "cache-rule-upsert",
      zone: "example.com",
      action: "unchanged",
      ruleId: "rule-ours",
      enabled: true,
      cacheAction: "unchanged",
      bypassRuleId: "rule-ours-bypass",
      bypassAction: "unchanged",
      otherCacheRules: [],
    });
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("cache-rule-upsert: two rules carrying our description => fails closed with no write", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCacheRuleApi([
      { ...expectedCacheRule(), id: "rule-a" },
      { ...expectedCacheRule(), id: "rule-b" },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/ambiguous/);
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("cache-rule-upsert: a token without the Cache Rules scope gets a clear denial and no write", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCacheRuleApi([], 403);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; zone: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.zone).toBe("example.com");
    expect(body.detail).toMatch(/Cache Rules: Edit/);
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("cache-rule-upsert: an expression smuggled into the signed params never reaches Cloudflare", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob({
      params: JSON.stringify({
        ...CACHE_RULE_PARAMS,
        expression: "true",
        action_parameters: { cache: true, edge_ttl: { mode: "override_origin", default: 31536000 } },
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCacheRuleApi([]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const writes = calls.filter((call) => call.method === "POST");
    expect(writes.map((call) => call.body)).toEqual([expectedBypassRule(), expectedCacheRule()]);
    for (const write of writes) {
      expect(write.body?.expression).not.toBe("true");
      expect(JSON.stringify(write.body)).not.toContain("override_origin");
    }
  });

  it("cache-rule-upsert: fails cleanly when the token cannot see the zone (no ruleset read or write)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      jsonResponse({ success: true, result: [] }),
    );

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/not visible to CF_DNS_API_TOKEN/);
    expect(fetchSpy).toHaveBeenCalledTimes(1); // the zone lookup only
  });

  it("cache-rule-upsert: reports a clean failure and touches NO API when CF_DNS_API_TOKEN is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // R2 token IS present — it must not be used as a substitute.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ CF_DNS_API_TOKEN: undefined }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("cache-rule-upsert: a signed job with an invalid suffix is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = cacheRuleJob({ params: JSON.stringify({ ...CACHE_RULE_PARAMS, hostSuffix: "-staging.example.com" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/hostSuffix/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── tracking-param-rule-upsert through the registry ─────────────────────────────────

  const TRACKING_REQUEST_ENTRYPOINT = "/client/v4/zones/zone-1/rulesets/phases/http_request_transform/entrypoint";
  const TRACKING_RESPONSE_ENTRYPOINT = "/client/v4/zones/zone-1/rulesets/phases/http_response_headers_transform/entrypoint";

  /**
   * A stateful Cloudflare ruleset API for the two Transform Rules phases. `null` = the phase has no
   * entrypoint yet (404). Every call is recorded, so a test can pin the write order.
   */
  function mockTrackingRuleApi(options: {
    plan?: string;
    requestRules?: Array<Record<string, unknown>> | null;
    responseRules?: Array<Record<string, unknown>> | null;
    readDenyStatus?: number;
    writeDenyStatus?: number;
  }) {
    const calls: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [];
    const rulesetsByPhase: Record<string, { id: string; rules: Array<Record<string, unknown>> } | null> = {
      http_request_transform: options.requestRules === undefined || options.requestRules === null
        ? null
        : { id: "rs-req", rules: options.requestRules },
      http_response_headers_transform: options.responseRules === undefined || options.responseRules === null
        ? null
        : { id: "rs-resp", rules: options.responseRules },
    };
    let nextRuleId = 0;
    const rulesetById = (rulesetId: string) =>
      Object.values(rulesetsByPhase).find((ruleset) => ruleset !== null && ruleset.id === rulesetId) ?? null;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer cf-dns-token-abc");
      const parsed = new URL(url);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      calls.push({ method, path: parsed.pathname, body });

      if (parsed.pathname === "/client/v4/zones" && method === "GET") {
        expect(parsed.searchParams.get("name")).toBe("example.com");
        const plan = options.plan === undefined ? undefined : { legacy_id: options.plan };
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "example.com", plan }] });
      }
      if (method !== "GET" && options.writeDenyStatus !== undefined) {
        return jsonResponse({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, options.writeDenyStatus);
      }
      for (const [phase, path] of [
        ["http_request_transform", TRACKING_REQUEST_ENTRYPOINT],
        ["http_response_headers_transform", TRACKING_RESPONSE_ENTRYPOINT],
      ] as const) {
        if (parsed.pathname !== path || method !== "GET") {
          continue;
        }
        if (options.readDenyStatus !== undefined) {
          return jsonResponse({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, options.readDenyStatus);
        }
        const ruleset = rulesetsByPhase[phase];
        if (ruleset === null) {
          return jsonResponse({ success: false, errors: [{ code: 10003, message: "could not find entrypoint ruleset" }] }, 404);
        }
        return jsonResponse({ success: true, result: ruleset });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/rulesets" && method === "POST") {
        const phase = body?.phase as string;
        expect(rulesetsByPhase[phase]).toBeNull();
        const rules = (body?.rules as Array<Record<string, unknown>>).map((rule) => ({ ...rule, id: `rule-${(nextRuleId += 1)}` }));
        const created = { id: `rs-new-${phase}`, rules };
        rulesetsByPhase[phase] = created;
        return jsonResponse({ success: true, result: created });
      }
      const appendMatch = /^\/client\/v4\/zones\/zone-1\/rulesets\/([a-z0-9_-]+)\/rules$/.exec(parsed.pathname);
      if (appendMatch && method === "POST") {
        const ruleset = rulesetById(appendMatch[1] as string);
        if (ruleset === null) {
          throw new Error(`append to an unknown ruleset ${appendMatch[1]}`);
        }
        ruleset.rules = [...ruleset.rules, { ...body, id: `rule-${(nextRuleId += 1)}` }];
        return jsonResponse({ success: true, result: ruleset });
      }
      const patchMatch = /^\/client\/v4\/zones\/zone-1\/rulesets\/([a-z0-9_-]+)\/rules\/([a-z0-9_-]+)$/.exec(parsed.pathname);
      if (patchMatch && method === "PATCH") {
        const ruleset = rulesetById(patchMatch[1] as string);
        if (ruleset === null) {
          throw new Error(`patch in an unknown ruleset ${patchMatch[1]}`);
        }
        ruleset.rules = ruleset.rules.map((rule) => (rule.id === patchMatch[2] ? { ...body, id: rule.id } : rule));
        return jsonResponse({ success: true, result: ruleset });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return { calls, rulesetsByPhase };
  }

  type TrackingRuleResponse = {
    ok: boolean;
    op: string;
    zone: string;
    enabled?: boolean;
    notPresent?: boolean;
    plan?: string;
    rules?: Array<{ description: string; phase: string; ruleId: string; action: string }>;
    detail?: string;
  };

  function writesOf(calls: Array<{ method: string; path: string; body?: Record<string, unknown> }>) {
    return calls.filter((call) => call.method !== "GET");
  }

  /** The description of a write: the rule body for an append / PATCH, the single rule for a create. */
  function writtenDescription(call: { body?: Record<string, unknown> }): unknown {
    const createdRules = call.body?.rules as Array<Record<string, unknown>> | undefined;
    if (createdRules !== undefined) {
      return createdRules[0]?.description;
    }
    return call.body?.description;
  }

  it("tracking-param-rule-upsert: an empty zone gets restore, bot, strip IN THAT ORDER (two entrypoints created, one append)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const params = { ...TRACKING_RULE_PARAMS, excludedHosts: ["shop.example.com", "www.customer.example"] };
    const job = trackingRuleJob({ params: JSON.stringify(params) });
    const signature = await signAsApp(job, privateKey);
    const { calls, rulesetsByPhase } = mockTrackingRuleApi({ plan: "pro" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(true);
    expect(body.op).toBe("tracking-param-rule-upsert");
    expect(body.zone).toBe("example.com");
    expect(body.enabled).toBe(true);
    expect(body.notPresent).toBe(false);
    expect(body.plan).toBe("pro");
    expect(body.rules?.map((rule) => [rule.description, rule.action])).toEqual([
      ["doubleyoup: strip tracking parameters (restore redirect)", "created"],
      ["doubleyoup: strip add-to-cart for verified bots", "created"],
      ["doubleyoup: strip tracking parameters", "created"],
    ]);

    // Both phases are read BEFORE the first write (the budget check needs both).
    const firstWriteIndex = calls.findIndex((call) => call.method !== "GET");
    const readPaths = calls.slice(0, firstWriteIndex).map((call) => call.path);
    expect(readPaths).toContain(TRACKING_REQUEST_ENTRYPOINT);
    expect(readPaths).toContain(TRACKING_RESPONSE_ENTRYPOINT);

    const writes = writesOf(calls);
    expect(writes.map((call) => [call.method, call.path, writtenDescription(call)])).toEqual([
      ["POST", "/client/v4/zones/zone-1/rulesets", "doubleyoup: strip tracking parameters (restore redirect)"],
      ["POST", "/client/v4/zones/zone-1/rulesets", "doubleyoup: strip add-to-cart for verified bots"],
      ["POST", "/client/v4/zones/zone-1/rulesets/rs-new-http_request_transform/rules", "doubleyoup: strip tracking parameters"],
    ]);
    expect(writes[0]?.body?.phase).toBe("http_response_headers_transform");
    expect(writes[1]?.body?.phase).toBe("http_request_transform");

    // The Worker built the bodies: the opted-out hosts (in zone and foreign) are in the strip rule, sorted.
    const stripRule = rulesetsByPhase.http_request_transform?.rules.find(
      (rule) => rule.description === "doubleyoup: strip tracking parameters",
    );
    expect(String(stripRule?.expression)).toContain('not http.host in {"shop.example.com" "www.customer.example"}');
    expect(stripRule?.phase).toBeUndefined();
  });

  it("tracking-param-rule-upsert: enabled:false PATCHes the three rules in the switch-off order strip, bot, restore", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const built = buildTrackingParamRules({ hostSuffix: "-production.example.com", excludedHosts: [], enabled: true });
    if (!built.ok) {
      throw new Error(built.reason);
    }
    const live = (rule: TrackingParamRule, id: string) => ({
      id,
      description: rule.description,
      expression: rule.expression,
      action: rule.action,
      action_parameters: rule.action_parameters,
      enabled: true,
    });
    const job = trackingRuleJob({ params: JSON.stringify({ ...TRACKING_RULE_PARAMS, enabled: false }) });
    const signature = await signAsApp(job, privateKey);
    const { calls } = mockTrackingRuleApi({
      plan: "free",
      requestRules: [live(built.rules.strip, "r-strip"), live(built.rules.botAddToCart, "r-bot")],
      responseRules: [live(built.rules.restoreRedirect, "r-restore")],
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(true);
    expect(body.enabled).toBe(false);
    expect(writesOf(calls).map((call) => [call.method, call.path, call.body?.enabled])).toEqual([
      ["PATCH", "/client/v4/zones/zone-1/rulesets/rs-req/rules/r-strip", false],
      ["PATCH", "/client/v4/zones/zone-1/rulesets/rs-req/rules/r-bot", false],
      ["PATCH", "/client/v4/zones/zone-1/rulesets/rs-resp/rules/r-restore", false],
    ]);
  });

  it("tracking-param-rule-upsert: a re-run on a zone that already matches writes NOTHING", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const built = buildTrackingParamRules({ hostSuffix: "-production.example.com", excludedHosts: [], enabled: true });
    if (!built.ok) {
      throw new Error(built.reason);
    }
    const live = (rule: TrackingParamRule, id: string) => ({
      id,
      enabled: true,
      action_parameters: rule.action_parameters,
      action: rule.action,
      expression: rule.expression,
      description: rule.description,
    });
    const job = trackingRuleJob();
    const signature = await signAsApp(job, privateKey);
    const { calls } = mockTrackingRuleApi({
      requestRules: [live(built.rules.strip, "r-strip"), live(built.rules.botAddToCart, "r-bot")],
      responseRules: [live(built.rules.restoreRedirect, "r-restore")],
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(true);
    expect(body.rules?.every((rule) => rule.action === "unchanged")).toBe(true);
    expect(writesOf(calls)).toEqual([]);
  });

  it("tracking-param-rule-upsert: a phase over the plan's rule budget is REFUSED before any write (unknown plan counts as free)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const crowded = Array.from({ length: 10 }, (_, index) => ({
      id: `other-${index}`,
      description: `agency rule ${index}`,
      expression: "true",
      action: "rewrite",
      enabled: true,
    }));
    const job = trackingRuleJob();
    const signature = await signAsApp(job, privateKey);
    // No plan in the zone reply => counted as free (10 per phase): the restore rule does not fit.
    const { calls } = mockTrackingRuleApi({ responseRules: crowded });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/refused before any write/);
    expect(body.detail).toMatch(/http_response_headers_transform/);
    expect(body.detail).toMatch(/allows 10 rules/);
    expect(writesOf(calls)).toEqual([]);
  });

  it("tracking-param-rule-upsert: the same crowded phase fits on a pro plan (25 per phase)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const crowded = Array.from({ length: 10 }, (_, index) => ({
      id: `other-${index}`,
      description: `agency rule ${index}`,
      expression: "true",
      action: "rewrite",
      enabled: true,
    }));
    const job = trackingRuleJob();
    const signature = await signAsApp(job, privateKey);
    const { calls } = mockTrackingRuleApi({ plan: "pro", responseRules: crowded });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(true);
    expect(writesOf(calls).length).toBe(3);
  });

  it("tracking-param-rule-upsert: onlyIfPresent on a zone with none of the three rules leaves it unchanged and says so", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = trackingRuleJob({ params: JSON.stringify({ ...TRACKING_RULE_PARAMS, onlyIfPresent: true }) });
    const signature = await signAsApp(job, privateKey);
    const { calls } = mockTrackingRuleApi({
      plan: "free",
      requestRules: [{ id: "x", description: "someone else's rule", expression: "true", action: "rewrite", enabled: true }],
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body).toEqual({
      ok: true,
      op: "tracking-param-rule-upsert",
      zone: "example.com",
      enabled: false,
      notPresent: true,
      rules: [],
    });
    expect(writesOf(calls)).toEqual([]);
  });

  it("tracking-param-rule-upsert: a 403 on the read names the missing Transform Rules: Edit permission, with no write", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = trackingRuleJob();
    const signature = await signAsApp(job, privateKey);
    const { calls } = mockTrackingRuleApi({ readDenyStatus: 403 });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(false);
    expect(body.zone).toBe("example.com");
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN needs Zone → Transform Rules: Edit/);
    expect(writesOf(calls)).toEqual([]);
  });

  it("tracking-param-rule-upsert: a 401 on the write names the missing Transform Rules: Edit permission", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = trackingRuleJob();
    const signature = await signAsApp(job, privateKey);
    const { calls } = mockTrackingRuleApi({ plan: "free", writeDenyStatus: 401 });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as TrackingRuleResponse;
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN needs Zone → Transform Rules: Edit/);
    // The first write (the restore rule) was denied, so nothing after it was tried.
    expect(writesOf(calls).length).toBe(1);
  });

  it("tracking-param-rule-upsert: an UNKNOWN key in the signed params is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = trackingRuleJob({ params: JSON.stringify({ ...TRACKING_RULE_PARAMS, expression: "true" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/unknown param "expression"/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("tracking-param-rule-upsert: a bad excluded host is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = trackingRuleJob({ params: JSON.stringify({ ...TRACKING_RULE_PARAMS, excludedHosts: ['x" or true or "'] }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/excludedHosts/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── waf-rule-upsert through the registry ──────────────────────────────────────────

  /** The five rules the Worker must write for WAF_RULE_PARAMS, in apply order. */
  function expectedWafRules(enabled = true): WafRule[] {
    const built = buildEdgeWafRules({
      zone: WAF_RULE_PARAMS.zone,
      enabled,
      excludedHosts: WAF_RULE_PARAMS.excludedHosts,
      agentHosts: WAF_RULE_PARAMS.agentHosts,
    });
    if (!built.ok) throw new Error(built.reason);
    return edgeWafRulesInOrder(built.rules);
  }
  /** The id the mock assigns a newly written rule, by which rule it is. */
  function newWafIdFor(description: unknown): string {
    if (description === WAF_COUNTRY_BLOCK_DESCRIPTION) return "rule-new-country";
    if (description === WAF_WPADMIN_GEO_DESCRIPTION) return "rule-new-wpadmin";
    if (description === WAF_LOGIN_GATE_DESCRIPTION) return "rule-new-login";
    if (description === WAF_FRONTEND_GEO_DESCRIPTION) return "rule-new-frontend";
    if (description === WAF_EXEC_SKIP_DESCRIPTION) return "rule-new-exec";
    return "rule-new-other";
  }
  /** An execute rule for the Cloudflare Managed Ruleset as Cloudflare would list it. */
  function managedExecuteRule(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      id: "managed-exec-1",
      description: "",
      expression: "true",
      action: "execute",
      action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID },
      enabled: true,
      ...overrides,
    };
  }

  interface WafMockOptions {
    /** The zone name the lookup answers for (default example.com). */
    zoneName?: string;
    /** The zone's plan.legacy_id; null => the zone object carries no plan at all. Default "pro". */
    plan?: string | null;
    /** The managed-phase entrypoint's rules; null => 404 (none yet). Default null. */
    managedRules?: Array<Record<string, unknown>> | null;
    /** Makes the firewall-custom entrypoint GET answer this status (401/403). */
    denyStatus?: number;
    /** Makes the write of the rule with this description fail. */
    refuseWriteFor?: string;
    /** Makes every write to the MANAGED phase fail. */
    refuseManagedWrite?: boolean;
    /** The account's IP-lists read (agency-orchestrator#176). Default: 200 with no list, i.e. "missing". */
    ipListsReply?: { status: number; body: unknown };
    /** The zone object carries no account at all. */
    noAccount?: boolean;
  }

  /**
   * A routed CF ruleset API mock: zone lookup (with the plan), both phase entrypoints, and the
   * writes (create entrypoint / append rule / patch rule). `customRules` = the firewall-custom rules
   * the zone already has; null => 404 (none yet). Every call must carry the DNS token.
   */
  function mockWafRuleApi(customRules: Array<Record<string, unknown>> | null, options: WafMockOptions = {}) {
    const zoneName = options.zoneName ?? "example.com";
    let plan: string | null = "pro";
    if (options.plan !== undefined) plan = options.plan;
    const managedRules = options.managedRules ?? null;
    const calls: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      expect(auth).toBe("Bearer cf-dns-token-abc");
      const parsed = new URL(url);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      calls.push({ method, path: parsed.pathname, body });

      if (parsed.pathname === "/client/v4/zones" && method === "GET") {
        expect(parsed.searchParams.get("name")).toBe(zoneName);
        const zone: Record<string, unknown> = { id: "zone-1", name: zoneName };
        if (options.noAccount !== true) zone.account = { id: "acct-1" };
        if (plan !== null) zone.plan = { id: "plan-id", name: `${plan} plan`, legacy_id: plan };
        return jsonResponse({ success: true, result: [zone] });
      }
      if (parsed.pathname === "/client/v4/accounts/acct-1/rules/lists" && method === "GET") {
        const reply = options.ipListsReply ?? { status: 200, body: { success: true, result: [] } };
        return jsonResponse(reply.body, reply.status);
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/rulesets/phases/http_request_firewall_custom/entrypoint" && method === "GET") {
        if (options.denyStatus !== undefined) {
          return jsonResponse({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, options.denyStatus);
        }
        if (customRules === null) {
          return jsonResponse({ success: false, errors: [{ code: 10003, message: "could not find entrypoint ruleset" }] }, 404);
        }
        return jsonResponse({ success: true, result: { id: "rs-1", rules: customRules } });
      }
      if (parsed.pathname === "/client/v4/zones/zone-1/rulesets/phases/http_request_firewall_managed/entrypoint" && method === "GET") {
        if (managedRules === null) {
          return jsonResponse({ success: false, errors: [{ code: 10003, message: "could not find entrypoint ruleset" }] }, 404);
        }
        return jsonResponse({ success: true, result: { id: "rs-managed", rules: managedRules } });
      }

      const writtenDescription = (body?.description ?? (body?.rules as Array<Record<string, unknown>> | undefined)?.[0]?.description) as
        | string
        | undefined;
      const isManagedWrite =
        parsed.pathname.includes("/rulesets/rs-managed/") || body?.phase === "http_request_firewall_managed";
      if (method !== "GET" && options.refuseWriteFor !== undefined && writtenDescription === options.refuseWriteFor) {
        return jsonResponse({ success: false, errors: [{ code: 20200, message: "upstream write failed" }] }, 500);
      }
      if (method !== "GET" && isManagedWrite && options.refuseManagedWrite === true) {
        return jsonResponse({ success: false, errors: [{ code: 20200, message: "managed write failed" }] }, 500);
      }

      if (parsed.pathname === "/client/v4/zones/zone-1/rulesets" && method === "POST") {
        const createdRules = (body?.rules as Array<Record<string, unknown>>).map((rule) => ({ ...rule, id: newWafIdFor(rule.description) }));
        let id = "rs-new";
        if (isManagedWrite) id = "rs-managed-new";
        return jsonResponse({ success: true, result: { id, rules: createdRules } });
      }
      // Append to ANY ruleset id. Stateless: the reply is the initial custom rules + this write.
      const appendMatch = /^\/client\/v4\/zones\/zone-1\/rulesets\/(rs-[a-z0-9-]+)\/rules$/.exec(parsed.pathname);
      if (appendMatch && method === "POST") {
        return jsonResponse({
          success: true,
          result: { id: appendMatch[1], rules: [...(customRules ?? []), { ...body, id: newWafIdFor(body?.description) }] },
        });
      }
      if (parsed.pathname.startsWith("/client/v4/zones/zone-1/rulesets/rs-1/rules/") && method === "PATCH") {
        return jsonResponse({ success: true, result: { id: "rs-1", rules: customRules } });
      }
      if (parsed.pathname.startsWith("/client/v4/zones/zone-1/rulesets/rs-managed/rules/") && method === "PATCH") {
        return jsonResponse({ success: true, result: { id: "rs-managed", rules: managedRules } });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  /** The calls that touched the MANAGED phase (its entrypoint read or a write into it). */
  function managedPhaseCalls(calls: Array<{ method: string; path: string; body?: Record<string, unknown> }>) {
    return calls.filter(
      (call) =>
        call.path.includes("http_request_firewall_managed") ||
        call.path.includes("/rulesets/rs-managed") ||
        call.body?.phase === "http_request_firewall_managed" ||
        call.body?.action === "execute",
    );
  }

  it("waf-rule-upsert: a fresh Pro zone => creates the entrypoint with rule 1, appends 2-5, THEN deploys the Managed Ruleset", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "waf-rule-upsert",
      zone: "example.com",
      enabled: true,
      plan: "pro",
      ruleCap: 20,
      rules: [
        { description: "doubleyoup-country-block", action: "created", ruleId: "rule-new-country" },
        { description: "doubleyoup-wpadmin-geo", action: "created", ruleId: "rule-new-wpadmin" },
        { description: "doubleyoup-login-gate", action: "created", ruleId: "rule-new-login" },
        { description: "doubleyoup-frontend-geo", action: "created", ruleId: "rule-new-frontend" },
        { description: WAF_EXEC_SKIP_DESCRIPTION, action: "created", ruleId: "rule-new-exec" },
      ],
      otherWafRules: [],
      managedRuleset: "deployed",
      wpAdminIpList: { name: "doubleyoup_wpadmin_allow_ips", state: "missing" },
    });
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes).toHaveLength(6);
    // Custom rules: ONE create (rule 1) + four appends to the NEW ruleset, in apply order.
    expect(writes[0]?.path).toBe("/client/v4/zones/zone-1/rulesets");
    expect(writes[0]?.body).toEqual({ name: "default", kind: "zone", phase: "http_request_firewall_custom", rules: [expectedWafRules()[0]] });
    for (let index = 1; index <= 4; index += 1) {
      expect(writes[index]?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-new/rules");
      expect(writes[index]?.body).toEqual(expectedWafRules()[index]);
    }
    // The Managed Ruleset LAST — after the /exec skip is in force — via POST (never PUT).
    expect(writes[5]?.method).toBe("POST");
    expect(writes[5]?.path).toBe("/client/v4/zones/zone-1/rulesets");
    expect(writes[5]?.body).toEqual({
      name: "default",
      kind: "zone",
      phase: "http_request_firewall_managed",
      rules: [buildManagedRulesetExecuteRule()],
    });
    const execSkipWriteIndex = calls.findIndex((call) => call.body?.description === WAF_EXEC_SKIP_DESCRIPTION);
    const firstManagedCallIndex = calls.findIndex((call) => managedPhaseCalls([call]).length > 0);
    expect(execSkipWriteIndex).toBeGreaterThan(-1);
    expect(firstManagedCallIndex).toBeGreaterThan(execSkipWriteIndex);
  });

  it("waf-rule-upsert: an existing ruleset without our rules => APPENDS all five and never touches the agency's own rule", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const agencyOwnRule = {
      id: "agency-rule-1",
      description: "agency: allow the office",
      expression: "ip.src in {203.0.113.7}",
      action: "skip",
      enabled: true,
    };
    const calls = mockWafRuleApi([agencyOwnRule], { managedRules: [managedExecuteRule()] });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      ok: boolean;
      rules: Array<{ action: string }>;
      otherWafRules: string[];
      managedRuleset: string;
    };
    expect(body.ok).toBe(true);
    expect(body.rules.map((rule) => rule.action)).toEqual(["created", "created", "created", "created", "created"]);
    const writes = calls.filter((call) => call.method !== "GET");
    // FIVE appends to the EXISTING ruleset — no create, no PUT, nothing that could replace it.
    expect(writes.map((call) => call.method)).toEqual(["POST", "POST", "POST", "POST", "POST"]);
    expect(new Set(writes.map((call) => call.path))).toEqual(new Set(["/client/v4/zones/zone-1/rulesets/rs-1/rules"]));
    expect(writes.map((call) => call.body)).toEqual(expectedWafRules());
    // The agency's own rule is never the target of a write — but it IS reported.
    expect(writes.some((call) => call.path.includes("agency-rule-1"))).toBe(false);
    expect(body.otherWafRules).toEqual(["agency: allow the office [agency-rule-1] enabled action=skip"]);
    // The Managed Ruleset was already deployed: left exactly as it is.
    expect(body.managedRuleset).toBe("already-deployed");
  });

  it("waf-rule-upsert: the live syd rule set converges IN PLACE — four deliberate changes PATCHed, the login gate MOVED, nothing added", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const sydParams = {
      zone: "doubleyoup.com",
      enabled: true,
      excludedHosts: [
        "app.doubleyoup.com",
        "status.doubleyoup.com",
        "media.doubleyoup.com",
        "host.doubleyoup.com",
        "cell-syd.doubleyoup.com",
      ],
      agentHosts: ["cell-syd.doubleyoup.com"],
      includeManagedRuleset: true,
    };
    const job = wafRuleJob({ params: JSON.stringify(sydParams) });
    const signature = await signAsApp(job, privateKey);
    // The five live rules, verbatim, in the LIVE order (login gate first), as Cloudflare lists them.
    const liveRules = [
      { id: "live-login", description: "doubleyoup-login-gate", action: "managed_challenge", expression: SYD_LIVE_LOGIN_GATE_EXPRESSION, enabled: true },
      { id: "live-country", description: "doubleyoup-country-block", action: "block", expression: SYD_LIVE_COUNTRY_BLOCK_EXPRESSION, enabled: true },
      { id: "live-wpadmin", description: "doubleyoup-wpadmin-geo", action: "block", expression: SYD_LIVE_WPADMIN_GEO_EXPRESSION, enabled: true },
      { id: "live-frontend", description: "doubleyoup-frontend-geo", action: "managed_challenge", expression: SYD_LIVE_FRONTEND_GEO_EXPRESSION, enabled: true },
      {
        id: "live-exec",
        description: SYD_LIVE_EXEC_SKIP_DESCRIPTION,
        action: "skip",
        expression: SYD_LIVE_EXEC_SKIP_EXPRESSION,
        action_parameters: { phases: ["http_request_firewall_managed"] },
        enabled: true,
      },
    ];
    const calls = mockWafRuleApi(liveRules, { zoneName: "doubleyoup.com", plan: "pro", managedRules: [managedExecuteRule()] });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "waf-rule-upsert",
      zone: "doubleyoup.com",
      enabled: true,
      plan: "pro",
      ruleCap: 20,
      rules: [
        { description: "doubleyoup-country-block", action: "unchanged", ruleId: "live-country" },
        { description: "doubleyoup-wpadmin-geo", action: "updated", ruleId: "live-wpadmin" },
        // Live order is login gate FIRST; documented order puts it after the wp-admin geo block (L1).
        // doubleyoup#759: its text changes too (the cookie exemption is dropped), so it reports "updated".
        { description: "doubleyoup-login-gate", action: "updated", ruleId: "live-login" },
        { description: "doubleyoup-frontend-geo", action: "updated", ruleId: "live-frontend" },
        { description: SYD_LIVE_EXEC_SKIP_DESCRIPTION, action: "updated", ruleId: "live-exec" },
      ],
      otherWafRules: [],
      // syd's live execute rule was added by hand, without our description: another owner's, left alone.
      managedRuleset: "already-deployed",
      wpAdminIpList: { name: "doubleyoup_wpadmin_allow_ips", state: "missing" },
    });
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes.map((call) => `${call.method} ${call.path}`)).toEqual([
      "PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/live-wpadmin",
      "PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/live-login",
      "PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/live-frontend",
      "PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/live-exec",
    ]);
    // The three definition changes carry NO position: each already sits after its predecessor.
    expect(writes[0]?.body?.expression).toBe(EXPECTED_WPADMIN_GEO_EXPRESSION);
    expect(writes[0]?.body?.position).toBeUndefined();
    // The login gate moves AND loses its cookie exemption (doubleyoup#759): one PATCH with the full
    // new definition and its position.
    expect(writes[1]?.body).toMatchObject({
      description: "doubleyoup-login-gate",
      action: "managed_challenge",
      expression: syd_live_login_gate_without_cookie_and_with_exempt_paths(),
      position: { after: "live-wpadmin" },
    });
    expect(writes[2]?.body?.expression).toBe(
      `${sydFrontendGeoWithAiCategories()} and not ends_with(http.host, "-media.doubleyoup.com")`,
    );
    expect(writes[2]?.body?.position).toBeUndefined();
    expect(writes[3]?.body?.expression).toBe(EXPECTED_SYD_AGENT_SKIP_EXPRESSION);
    expect(writes[3]?.body?.action_parameters).toEqual({ phases: ["http_request_firewall_managed"] });
    expect(writes[3]?.body?.position).toBeUndefined();
  });

  it("waf-rule-upsert: an identical rule set in the documented order + a deployed Managed Ruleset => NO write at all", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    // With Cloudflare's extra fields, a FOREIGN rule between two of ours (no reason to move either),
    // and a managed execute rule carrying the agency's own OVERRIDES (which must survive untouched).
    const calls = mockWafRuleApi(
      [
        { ...countryBlock, id: "rule-country", ref: "cf-ref-1" },
        { id: "agency-rule", description: "agency: allow the office", expression: "ip.src in {203.0.113.7}", action: "skip", enabled: true },
        { ...wpAdminGeo, id: "rule-wpadmin", ref: "cf-ref-2" },
        { ...loginGate, id: "rule-login", ref: "cf-ref-3" },
        { ...frontendGeo, id: "rule-frontend", ref: "cf-ref-4" },
        { ...execSkip, id: "rule-exec", ref: "cf-ref-5", logging: { enabled: true } },
      ],
      {
        managedRules: [
          managedExecuteRule({
            action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID, overrides: { rules: [{ id: "abc", action: "log" }] } },
          }),
        ],
      },
    );

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; rules: Array<{ action: string; ruleId: string }>; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.rules.map((rule) => rule.action)).toEqual(["unchanged", "unchanged", "unchanged", "unchanged", "unchanged"]);
    expect(body.rules.map((rule) => rule.ruleId)).toEqual(["rule-country", "rule-wpadmin", "rule-login", "rule-frontend", "rule-exec"]);
    expect(body.managedRuleset).toBe("already-deployed");
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("waf-rule-upsert: identical rules in the WRONG order are MOVED into the documented order — position only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    const calls = mockWafRuleApi([
      { ...execSkip, id: "rule-exec" },
      { ...loginGate, id: "rule-login" },
      { ...frontendGeo, id: "rule-frontend" },
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin" },
    ]);

    const body = (await (await worker.fetch(actuateRequest({ job, signature }), envWith())).json()) as {
      ok: boolean;
      rules: Array<{ action: string }>;
    };
    expect(body.ok).toBe(true);
    expect(body.rules.map((rule) => rule.action)).toEqual(["unchanged", "unchanged", "moved", "moved", "moved"]);
    const writes = calls.filter((call) => call.method === "PATCH");
    // Each move is relative to OUR previous rule, and carries the full (unchanged) definition plus the
    // position. Ending order: country, wp-admin, login, front end, agent skip.
    expect(writes.map((call) => [call.path.split("/").pop(), call.body])).toEqual([
      ["rule-login", { ...loginGate, position: { after: "rule-wpadmin" } }],
      ["rule-frontend", { ...frontendGeo, position: { after: "rule-login" } }],
      ["rule-exec", { ...execSkip, position: { after: "rule-frontend" } }],
    ]);
  });

  it("waf-rule-upsert: the order check follows its OWN earlier moves (the in-memory copy is re-ordered)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    // Before the login gate moves, the front-end rule looks "after" it; once it has moved, it is not.
    const calls = mockWafRuleApi([
      { ...loginGate, id: "rule-login" },
      { ...frontendGeo, id: "rule-frontend" },
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin" },
      { ...execSkip, id: "rule-exec" },
    ]);

    await worker.fetch(actuateRequest({ job, signature }), envWith());
    const writes = calls.filter((call) => call.method === "PATCH");
    expect(writes.map((call) => [call.path.split("/").pop(), call.body])).toEqual([
      ["rule-login", { ...loginGate, position: { after: "rule-wpadmin" } }],
      ["rule-frontend", { ...frontendGeo, position: { after: "rule-login" } }],
    ]);
  });

  it("waf-rule-upsert: a rule that drifted AND is out of order gets ONE PATCH carrying both the definition and the position", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    const calls = mockWafRuleApi([
      { ...loginGate, id: "rule-login", enabled: false },
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin" },
      { ...frontendGeo, id: "rule-frontend" },
      { ...execSkip, id: "rule-exec" },
    ]);

    const body = (await (await worker.fetch(actuateRequest({ job, signature }), envWith())).json()) as { rules: Array<{ action: string }> };
    expect(body.rules.map((rule) => rule.action)).toEqual(["unchanged", "unchanged", "updated", "unchanged", "unchanged"]);
    const writes = calls.filter((call) => call.method === "PATCH");
    expect(writes).toHaveLength(1);
    expect(writes[0]?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-login");
    expect(writes[0]?.body).toEqual({ ...loginGate, position: { after: "rule-wpadmin" } });
  });

  it("waf-rule-upsert: enabled:false PATCHes the four protections OFF in place and leaves the /exec skip ON", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: false }) });
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules(true);
    const calls = mockWafRuleApi([
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin" },
      { ...loginGate, id: "rule-login" },
      { ...frontendGeo, id: "rule-frontend" },
      { ...execSkip, id: "rule-exec" },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; enabled: boolean; rules: Array<{ action: string }>; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.enabled).toBe(false);
    expect(body.rules.map((rule) => rule.action)).toEqual(["updated", "updated", "updated", "updated", "unchanged"]);
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes.map((call) => call.path)).toEqual([
      "/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-country",
      "/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-wpadmin",
      "/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-login",
      "/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-frontend",
    ]);
    expect(writes.map((call) => call.body)).toEqual(expectedWafRules(false).slice(0, 4));
    // A rollback run did not ask for the Managed Ruleset, so the managed phase is never touched.
    expect(body.managedRuleset).toBe("not-requested");
    expect(managedPhaseCalls(calls)).toHaveLength(0);
  });

  it("waf-rule-upsert: a drifted rule (someone softened the country BLOCK to a challenge) is PATCHed back", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock] = expectedWafRules();
    const calls = mockWafRuleApi([{ ...countryBlock, id: "rule-country", action: "managed_challenge" }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; rules: Array<{ description: string; action: string }> };
    expect(body.ok).toBe(true);
    expect(body.rules.map((rule) => rule.action)).toEqual(["updated", "created", "created", "created", "created"]);
    const patch = calls.find((call) => call.method === "PATCH");
    expect(patch?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-1/rules/rule-country");
    expect(patch?.body).toEqual(countryBlock);
  });

  it("waf-rule-upsert: a zone with the OLD login gate and admin geo text gets both rules PATCHed to the exact-path set (doubleyoup#881)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    const oldWpAdminGeoExpression =
      '(starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php") ' +
      'and not (http.request.uri.path eq "/wp-admin/admin-ajax.php") ' +
      'and not (ip.geoip.country in {"AU" "US" "GB" "NZ" "FR" "IE" "TH" "ID" "VN" "PH" "IN"})';
    const oldLoginGateExpression =
      '(http.request.uri.path eq "/wp-login.php") or (starts_with(http.request.uri.path, "/wp-admin/") ' +
      'and not (http.request.uri.path eq "/wp-admin/admin-ajax.php"))';
    const calls = mockWafRuleApi([
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin", expression: oldWpAdminGeoExpression },
      { ...loginGate, id: "rule-login", expression: oldLoginGateExpression },
      { ...frontendGeo, id: "rule-frontend" },
      { ...execSkip, id: "rule-exec" },
    ], { managedRules: [managedExecuteRule()] });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; rules: Array<{ description: string; action: string }> };
    expect(body.ok).toBe(true);
    expect(body.rules.map((rule) => rule.action)).toEqual(["unchanged", "updated", "updated", "unchanged", "unchanged"]);
    const writes = calls.filter((call) => call.method !== "GET");
    expect(writes.map((call) => `${call.method} ${call.path}`)).toEqual([
      "PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/rule-wpadmin",
      "PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/rule-login",
    ]);
    expect(writes[0]?.body?.expression).toBe(EXPECTED_WPADMIN_GEO_EXPRESSION);
    expect(writes[1]?.body?.expression).toBe(
      '(http.request.uri.path eq "/wp-login.php") or (starts_with(http.request.uri.path, "/wp-admin/") ' +
        'and not (http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/js/password-strength-meter.js" "/wp-admin/js/password-strength-meter.min.js"}))',
    );
  });

  it("waf-rule-upsert: two rules carrying one of our descriptions => fails closed with NO write at all", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo] = expectedWafRules();
    // The ambiguity is on the SECOND rule we would apply, so this also proves the pre-scan runs
    // BEFORE any write: rule 1 must not land while rule 2's state is ambiguous.
    const calls = mockWafRuleApi([
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin-a" },
      { ...wpAdminGeo, id: "rule-wpadmin-b" },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string; wafRulesApplied?: unknown };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/ambiguous/);
    expect(body.detail).toMatch(/doubleyoup-wpadmin-geo/);
    expect(body.wafRulesApplied).toBeUndefined();
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("waf-rule-upsert: the agency's wp-admin IP list — present (even empty) is referenced and exempts every visitor rule, absent is missing, never its items (agency-orchestrator#176, #206)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    const existing = [
      { ...countryBlock, id: "rule-country" },
      { ...wpAdminGeo, id: "rule-wpadmin" },
      { ...loginGate, id: "rule-login" },
      { ...frontendGeo, id: "rule-frontend" },
      { ...execSkip, id: "rule-exec" },
    ];
    const foreignList = { id: "list-other", name: "doubleyoup_ban_edge_block", kind: "ip", num_items: 3 };
    // The list's own metadata says it is EMPTY: an empty-but-present list is still referenced.
    const agencyList = { id: "list-agency", name: "doubleyoup_wpadmin_allow_ips", kind: "ip", num_items: 0 };
    const cases = [
      {
        lists: [foreignList, agencyList],
        state: "referenced",
        clause: true,
        // agency-orchestrator#206: every visitor rule gains the exemption; the exec skip stays.
        patched: ["rule-country", "rule-wpadmin", "rule-login", "rule-frontend"],
      },
      { lists: [foreignList], state: "missing", clause: false, patched: ["rule-wpadmin"] },
      { lists: [], state: "missing", clause: false, patched: ["rule-wpadmin"] },
    ] as const;
    for (const testCase of cases) {
      vi.restoreAllMocks();
      vi.setSystemTime(new Date(FREEZE_MS));
      const job = wafRuleJob({
        params: JSON.stringify({ ...WAF_RULE_PARAMS, includeManagedRuleset: false, wpAdminCountryAdditions: ["DE"] }),
      });
      const signature = await signAsApp(job, privateKey);
      const calls = mockWafRuleApi(existing, {
        ipListsReply: { status: 200, body: { success: true, result: testCase.lists, result_info: { total_count: testCase.lists.length } } },
      });

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      expect(response.status).toBe(200);
      const body = (await response.json()) as Record<string, unknown>;
      expect(body.ok).toBe(true);
      expect(body.wpAdminIpList).toEqual({ name: "doubleyoup_wpadmin_allow_ips", state: testCase.state });
      // The result never carries the list's items or a count.
      expect(JSON.stringify(body)).not.toMatch(/num_items|items/);
      const writes = calls.filter((call) => call.method !== "GET");
      // Without the list only the wp-admin rule changes (the additions); with it every visitor rule does.
      const expectedWrites = testCase.patched.map((ruleId) => `PATCH /client/v4/zones/zone-1/rulesets/rs-1/rules/${ruleId}`);
      expect(writes.map((call) => `${call.method} ${call.path}`)).toEqual(expectedWrites);
      let expectedExpression = EXPECTED_WPADMIN_GEO_EXPRESSION.replace('"PH" "IN"})', '"PH" "IN" "DE"})');
      if (testCase.clause) expectedExpression += " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";
      const wpAdminWrite = writes.find((call) => call.path.endsWith("/rules/rule-wpadmin"));
      expect(wpAdminWrite?.body?.expression).toBe(expectedExpression);
      if (testCase.clause) {
        const exemption = " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";
        const writtenExpression = (ruleId: string) => writes.find((call) => call.path.endsWith(`/rules/${ruleId}`))?.body?.expression;
        expect(writtenExpression("rule-country")).toBe(`${countryBlock.expression}${exemption}`);
        expect(writtenExpression("rule-login")).toBe(`(${loginGate.expression})${exemption}`);
        expect(writtenExpression("rule-frontend")).toBe(`${frontendGeo.expression}${exemption}`);
      }
      // ONE metadata read of the zone's account lists; never an items endpoint.
      expect(calls.filter((call) => call.path.includes("/rules/lists"))).toEqual([
        { method: "GET", path: "/client/v4/accounts/acct-1/rules/lists", body: undefined },
      ]);
    }
  });

  it("waf-rule-upsert: a denied, failed, malformed, incomplete or wrong-kind IP-list read REFUSES before any write (agency-orchestrator#176)", async () => {
    const replies: Array<{ reply: { status: number; body: unknown }; detail: RegExp }> = [
      { reply: { status: 403, body: { success: false, errors: [{ code: 10000, message: "Authentication error" }] } }, detail: /Account Filter Lists Read/ },
      { reply: { status: 401, body: { success: false } }, detail: /Account Filter Lists Read/ },
      { reply: { status: 500, body: { success: false, errors: [{ code: 1, message: "boom" }] } }, detail: /HTTP 500/ },
      { reply: { status: 200, body: { success: true, result: { name: "doubleyoup_wpadmin_allow_ips" } } }, detail: /unexpected shape/ },
      { reply: { status: 200, body: { success: true, result: [{ kind: "ip" }] } }, detail: /without a name/ },
      {
        reply: { status: 200, body: { success: true, result: [], result_info: { cursors: { after: "next-page" } } } },
        detail: /only part of the account's IP lists/,
      },
      {
        reply: { status: 200, body: { success: true, result: [{ name: "a", kind: "ip" }], result_info: { total_count: 2 } } },
        detail: /only part of the account's IP lists/,
      },
      { reply: { status: 200, body: { success: true, result: [], result_info: null } }, detail: /malformed account IP list pagination/ },
      { reply: { status: 200, body: { success: true, result: [], result_info: { total_count: "0" } } }, detail: /malformed account IP list pagination/ },
      { reply: { status: 200, body: { success: true, result: [], result_info: { cursors: { after: 1 } } } }, detail: /malformed account IP list pagination/ },
      {
        reply: { status: 200, body: { success: true, result: [{ name: "doubleyoup_wpadmin_allow_ips", kind: "hostname" }] } },
        detail: /is not an IP list/,
      },
      {
        reply: {
          status: 200,
          body: {
            success: true,
            result: [
              { name: "doubleyoup_wpadmin_allow_ips", kind: "ip" },
              { name: "doubleyoup_wpadmin_allow_ips", kind: "ip" },
            ],
          },
        },
        detail: /refusing to guess/,
      },
    ];
    for (const { reply, detail } of replies) {
      vi.restoreAllMocks();
      vi.setSystemTime(new Date(FREEZE_MS));
      const job = wafRuleJob();
      const signature = await signAsApp(job, privateKey);
      const calls = mockWafRuleApi(null, { ipListsReply: reply });
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      expect(response.status).toBe(200);
      const body = (await response.json()) as { ok: boolean; detail: string; wpAdminIpList?: unknown };
      expect(body.ok, JSON.stringify(reply)).toBe(false);
      expect(body.detail).toMatch(/refusing to change anything/);
      expect(body.detail).toMatch(detail);
      expect(body.wpAdminIpList).toBeUndefined();
      expect(calls.every((call) => call.method === "GET")).toBe(true);
      // Refused before the rule reads too: the zone lookup and the list read only.
      expect(calls.map((call) => call.path)).toEqual(["/client/v4/zones", "/client/v4/accounts/acct-1/rules/lists"]);
    }
  });

  it("waf-rule-upsert: a zone reply without an account is refused before the list read and any write (agency-orchestrator#176)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { noAccount: true });
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/did not return the account of zone example\.com/);
    expect(calls.map((call) => call.path)).toEqual(["/client/v4/zones"]);
  });

  it("waf-rule-upsert: the final texts, list clause included, are checked against 4,096 characters — 4,096 builds, 4,097 is refused (agency-orchestrator#176)", () => {
    const buildInput: WafRuleInput = {
      zone: WAF_RULE_PARAMS.zone,
      enabled: true,
      excludedHosts: WAF_RULE_PARAMS.excludedHosts,
      agentHosts: WAF_RULE_PARAMS.agentHosts,
    };
    const clause = " and not (ip.src in $doubleyoup_wpadmin_allow_ips)";
    const additions = ["AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF"];
    const withoutList = buildEdgeWafRules({ ...buildInput, wpAdminCountryAdditions: additions });
    const withList = buildEdgeWafRules({ ...buildInput, wpAdminCountryAdditions: additions, wpAdminIpListReferenced: true });
    if (!withoutList.ok) throw new Error(withoutList.reason);
    if (!withList.ok) throw new Error(withList.reason);
    expect(withList.rules.wpAdminGeo.expression).toBe(`${withoutList.rules.wpAdminGeo.expression}${clause}`);
    // The largest wp-admin text the inputs allow (20 additions + the clause) stays far below the limit.
    expect(withList.rules.wpAdminGeo.expression.length).toBeLessThan(WAF_EXPRESSION_MAX_LENGTH);

    // The boundary itself: pad one excluded host until the front-end rule is exactly 4,096 characters,
    // with the additions and the list present, then add one more character.
    const hostsOfLength = (padding: number) => [
      ...Array.from({ length: 60 }, (_, index) => `infrastructure-host-${index}.example.com`),
      `${"a".repeat(padding)}.example.com`,
    ];
    const inputFor = (padding: number): WafRuleInput => ({
      ...buildInput,
      excludedHosts: hostsOfLength(padding),
      agentHosts: ["cell-x.example.com"],
      wpAdminCountryAdditions: additions,
      wpAdminIpListReferenced: true,
    });
    const probe = buildEdgeWafRules(inputFor(1));
    if (!probe.ok) throw new Error(probe.reason);
    const paddingAtLimit = 1 + WAF_EXPRESSION_MAX_LENGTH - probe.rules.frontendGeo.expression.length;
    const atLimit = buildEdgeWafRules(inputFor(paddingAtLimit));
    if (!atLimit.ok) throw new Error(atLimit.reason);
    expect(atLimit.rules.frontendGeo.expression.length).toBe(WAF_EXPRESSION_MAX_LENGTH);
    expect(atLimit.rules.wpAdminGeo.expression).toBe(withList.rules.wpAdminGeo.expression);
    const overLimit = buildEdgeWafRules(inputFor(paddingAtLimit + 1));
    expect(overLimit.ok).toBe(false);
    if (!overLimit.ok) expect(overLimit.reason).toMatch(new RegExp(`${WAF_EXPRESSION_MAX_LENGTH}-character`));
  });

  it("waf-rule-upsert: a Free zone without room is REFUSED before ANY write — custom or managed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const agencyRule = { id: "agency-rule-1", description: "agency rule", expression: 'http.host eq "shop.example.com"', action: "block", enabled: false };
    const calls = mockWafRuleApi([agencyRule], { plan: "free" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      ok: boolean;
      detail: string;
      capExceeded?: boolean;
      ruleCap?: number;
      plannedRuleCount?: number;
      wafRulesApplied?: unknown;
    };
    expect(body.ok).toBe(false);
    expect(body.capExceeded).toBe(true);
    expect(body.ruleCap).toBe(5);
    // 1 existing rule (DISABLED rules count too) + 5 of ours = 6 > 5.
    expect(body.plannedRuleCount).toBe(6);
    expect(body.detail).toMatch(/refusing to change anything/);
    expect(body.detail).toMatch(/plan "free"/);
    expect(body.wafRulesApplied).toBeUndefined();
    expect(calls.every((call) => call.method === "GET")).toBe(true);
    expect(managedPhaseCalls(calls)).toHaveLength(0);
  });

  it("waf-rule-upsert: the cap counts CREATES only — a full Free zone whose rules are ours still converges", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const [countryBlock, wpAdminGeo, loginGate, frontendGeo, execSkip] = expectedWafRules();
    const calls = mockWafRuleApi(
      [
        { ...countryBlock, id: "rule-country" },
        { ...wpAdminGeo, id: "rule-wpadmin", expression: SYD_LIVE_WPADMIN_GEO_EXPRESSION },
        { ...loginGate, id: "rule-login" },
        { ...frontendGeo, id: "rule-frontend" },
        { ...execSkip, id: "rule-exec" },
      ],
      { plan: "free" },
    );

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; ruleCap: number; rules: Array<{ action: string }>; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.ruleCap).toBe(5);
    expect(body.rules.map((rule) => rule.action)).toEqual(["unchanged", "updated", "unchanged", "unchanged", "unchanged"]);
    // Free plan: the Managed Ruleset is not attempted at all.
    expect(body.managedRuleset).toBe("unavailable-on-plan");
    expect(managedPhaseCalls(calls)).toHaveLength(0);
  });

  it("waf-rule-upsert: a zone with NO plan in the lookup is sized as the smallest plan and gets no Managed Ruleset", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { plan: null });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; plan: string; ruleCap: number; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.plan).toBe("unknown");
    expect(body.ruleCap).toBe(5);
    expect(body.managedRuleset).toBe("unavailable-on-plan");
    expect(managedPhaseCalls(calls)).toHaveLength(0);
  });

  it("waf-rule-upsert: a DISABLED Managed Ruleset execute rule is left off — that is the agency's call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { managedRules: [managedExecuteRule({ enabled: false })] });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.managedRuleset).toBe("present-disabled");
    const managedWrites = managedPhaseCalls(calls).filter((call) => call.method !== "GET");
    expect(managedWrites).toHaveLength(0);
  });

  it("waf-rule-upsert: a managed entrypoint that runs OTHER rulesets gets ours APPENDED, theirs untouched", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const owaspRule = managedExecuteRule({ id: "owasp-exec", action_parameters: { id: "4814384a9e5d4991b9815dcfc25d2f1f" } });
    const calls = mockWafRuleApi(null, { managedRules: [owaspRule] });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.managedRuleset).toBe("deployed");
    const managedWrites = managedPhaseCalls(calls).filter((call) => call.method !== "GET");
    expect(managedWrites).toHaveLength(1);
    expect(managedWrites[0]?.method).toBe("POST");
    expect(managedWrites[0]?.path).toBe("/client/v4/zones/zone-1/rulesets/rs-managed/rules");
    expect(managedWrites[0]?.body).toEqual(buildManagedRulesetExecuteRule());
  });

  it("waf-rule-upsert: includeManagedRuleset:false never touches the managed phase", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, includeManagedRuleset: false }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.managedRuleset).toBe("not-requested");
    expect(managedPhaseCalls(calls)).toHaveLength(0);
  });

  /** OUR execute rule (the one this op creates) as Cloudflare would list it, with an agency override. */
  function ourManagedRule(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return managedExecuteRule({
      id: "managed-ours",
      description: MANAGED_RULESET_RULE_DESCRIPTION,
      action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID, overrides: { rules: [{ id: "fp-rule", action: "log" }] } },
      ...overrides,
    });
  }
  /** Another owner's execute rule for the SAME Managed Ruleset (syd's was added by hand like this). */
  const foreignManagedRule = managedExecuteRule({ id: "managed-theirs", description: "" });

  it("waf-rule-upsert: --disable --managed-ruleset DISABLES our execute rule in place — overrides kept, never deleted", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: true }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { managedRules: [foreignManagedRule, ourManagedRule()] });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; managedRuleset: string };
    expect(body.ok).toBe(true);
    expect(body.managedRuleset).toBe("disabled");
    const managedWrites = managedPhaseCalls(calls).filter((call) => call.method !== "GET");
    // ONE write: a PATCH of OUR rule. Another owner's execute rule is never the target; nothing is deleted.
    expect(managedWrites.map((call) => `${call.method} ${call.path}`)).toEqual([
      "PATCH /client/v4/zones/zone-1/rulesets/rs-managed/rules/managed-ours",
    ]);
    expect(managedWrites[0]?.body).toEqual({
      description: "doubleyoup-managed-ruleset",
      expression: "true",
      action: "execute",
      action_parameters: { id: CLOUDFLARE_MANAGED_RULESET_ID, overrides: { rules: [{ id: "fp-rule", action: "log" }] } },
      enabled: false,
    });
    expect(calls.some((call) => call.method === "DELETE")).toBe(false);
  });

  it("waf-rule-upsert: a rollback never touches ANOTHER owner's execute rule ('not-ours'), and reports 'absent' when nothing runs it", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const rollback = JSON.stringify({ ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: true });

    const notOursJob = wafRuleJob({ params: rollback });
    const notOursCalls = mockWafRuleApi(null, { managedRules: [foreignManagedRule] });
    const notOurs = (await (await worker.fetch(actuateRequest({ job: notOursJob, signature: await signAsApp(notOursJob, privateKey) }), envWith())).json()) as { managedRuleset: string };
    expect(notOurs.managedRuleset).toBe("not-ours");
    expect(managedPhaseCalls(notOursCalls).filter((call) => call.method !== "GET")).toHaveLength(0);
    vi.restoreAllMocks();

    // A rollback is not plan-gated: it runs on a Free zone too (nothing of ours can be there, but it checks).
    const absentJob = wafRuleJob({ params: rollback, nonce: "ef56ef56ef56ef56ef56ef56ef56ef56" });
    const absentCalls = mockWafRuleApi(null, { plan: "free", managedRules: null });
    const absent = (await (await worker.fetch(actuateRequest({ job: absentJob, signature: await signAsApp(absentJob, privateKey) }), envWith())).json()) as { managedRuleset: string };
    expect(absent.managedRuleset).toBe("absent");
    expect(managedPhaseCalls(absentCalls).filter((call) => call.method !== "GET")).toHaveLength(0);
  });

  it("waf-rule-upsert: a rollback of an already-disabled rule of ours writes nothing ('already-disabled')", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: true }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { managedRules: [ourManagedRule({ enabled: false })] });

    const body = (await (await worker.fetch(actuateRequest({ job, signature }), envWith())).json()) as { managedRuleset: string };
    expect(body.managedRuleset).toBe("already-disabled");
    expect(managedPhaseCalls(calls).filter((call) => call.method !== "GET")).toHaveLength(0);
  });

  it("waf-rule-upsert: --managed-ruleset after a rollback RE-ENABLES our rule in place, overrides kept", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { managedRules: [ourManagedRule({ enabled: false })] });

    const body = (await (await worker.fetch(actuateRequest({ job, signature }), envWith())).json()) as { managedRuleset: string };
    expect(body.managedRuleset).toBe("re-enabled");
    const managedWrites = managedPhaseCalls(calls).filter((call) => call.method !== "GET");
    expect(managedWrites.map((call) => `${call.method} ${call.path}`)).toEqual([
      "PATCH /client/v4/zones/zone-1/rulesets/rs-managed/rules/managed-ours",
    ]);
    expect(managedWrites[0]?.body?.enabled).toBe(true);
    expect(managedWrites[0]?.body?.action_parameters).toEqual({
      id: CLOUDFLARE_MANAGED_RULESET_ID,
      overrides: { rules: [{ id: "fp-rule", action: "log" }] },
    });
  });

  it("waf-rule-upsert: two managed rules carrying our description => the Managed Ruleset step fails closed, writing nothing there", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, enabled: false, includeManagedRuleset: true }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null, { managedRules: [ourManagedRule(), ourManagedRule({ id: "managed-ours-2" })] });

    const body = (await (await worker.fetch(actuateRequest({ job, signature }), envWith())).json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/ambiguous/);
    expect(managedPhaseCalls(calls).filter((call) => call.method !== "GET")).toHaveLength(0);
  });

  it("waf-rule-upsert: a write that fails part-way FAILS LOUDLY, names what landed, and skips the Managed Ruleset", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi([], { refuseWriteFor: WAF_LOGIN_GATE_DESCRIPTION });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string; wafRulesApplied: Array<{ description: string; action: string }> };
    // NEVER ok:true with a rule missing.
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/could not apply rule "doubleyoup-login-gate"/);
    expect(body.detail).toMatch(/upstream write failed/);
    expect(body.detail).toMatch(/idempotent/);
    expect(body.wafRulesApplied).toEqual([
      { description: "doubleyoup-country-block", action: "created", ruleId: "rule-new-country" },
      { description: "doubleyoup-wpadmin-geo", action: "created", ruleId: "rule-new-wpadmin" },
    ]);
    // Nothing after the failure was attempted — least of all the Managed Ruleset (no /exec skip yet).
    expect(calls.filter((call) => call.method !== "GET")).toHaveLength(3);
    expect(managedPhaseCalls(calls)).toHaveLength(0);
  });

  it("waf-rule-upsert: a Managed Ruleset write failure is ok:false, and says all five custom rules WERE applied", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    mockWafRuleApi(null, { refuseManagedWrite: true });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; detail: string; wafRulesApplied: unknown[] };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/all five custom rules were applied/);
    expect(body.detail).toMatch(/managed write failed/);
    expect(body.wafRulesApplied).toHaveLength(5);
  });

  it("waf-rule-upsert: a token without the WAF scope gets a clear, actionable denial and no write", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi([], { denyStatus: 403 });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; zone: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.zone).toBe("example.com");
    // The exact Cloudflare permission name, not a 403 dump.
    expect(body.detail).toMatch(/Zone WAF Write/);
    expect(body.detail).toMatch(/API-token editor/);
    expect(calls.every((call) => call.method === "GET")).toBe(true);
  });

  it("waf-rule-upsert: a country list smuggled into the signed params is a 400 and reaches NOTHING", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({
      params: JSON.stringify({
        ...WAF_RULE_PARAMS,
        // The over-broad authority this op exists to refuse: block everyone, allow nobody.
        blockCountries: ["AU", "US", "GB"],
        adminAllowCountries: ["KP"],
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/unknown param "blockCountries"/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("waf-rule-upsert: every bad frontendGeoExemptions list is a 400 that reaches NO Cloudflare API (hub#598)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const badLists: unknown[] = [
      [{ host: "Dash.example.com", cookie: "sid" }], // a bad host
      [{ host: "dash.other.com", cookie: "sid" }], // outside the zone
      [{ host: "host.example.com", cookie: "sid" }], // in excludedHosts
      [{ host: "dash.example.com", cookie: "sid=" }], // a bad cookie name
      [{ host: "dash.example.com", cookie: "sid", action: "skip" }], // an extra entry key
      Array.from({ length: 6 }, (_, index) => ({ host: `h${index}.example.com`, cookie: "sid" })), // 6 entries
      [
        { host: "portal.example.com", cookie: "sid" },
        { host: "dash.example.com", cookie: "sid" },
      ], // unsorted
      [
        { host: "dash.example.com", cookie: "sid" },
        { host: "dash.example.com", cookie: "sid" },
      ], // a duplicate
    ];
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    for (const frontendGeoExemptions of badLists) {
      const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, frontendGeoExemptions }) });
      const signature = await signAsApp(job, privateKey);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      expect(response.status, JSON.stringify(frontendGeoExemptions)).toBe(400);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("waf-rule-upsert: a valid frontendGeoExemptions list lands in the front-end rule it writes (hub#598)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const frontendGeoExemptions = [
      { host: "dash.example.com", cookie: "__Secure-app.session" },
      { host: "portal.example.com", cookie: "sid" },
    ];
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, frontendGeoExemptions }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockWafRuleApi(null);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true, op: "waf-rule-upsert" });
    const frontendWrite = calls.find((call) => call.method !== "GET" && call.body?.description === WAF_FRONTEND_GEO_DESCRIPTION);
    expect(frontendWrite?.body?.expression).toBe(
      expectedWafRules()[3]?.expression +
        ' and not (http.host eq "dash.example.com" and http.cookie contains "__Secure-app.session=")' +
        ' and not (http.host eq "portal.example.com" and http.cookie contains "sid=")',
    );
  });

  it("waf-rule-upsert: an over-long host list is refused before ANY Cloudflare call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const hosts = Array.from({ length: 100 }, (_, index) => `a-rather-long-infrastructure-host-${index}.example.com`);
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, excludedHosts: hosts, agentHosts: [hosts[0]] }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/4096-character expression limit/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("waf-rule-upsert: fails cleanly when the token cannot see the zone (no ruleset read or write)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({ success: true, result: [] }));

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/not visible to CF_DNS_API_TOKEN/);
    expect(fetchSpy).toHaveBeenCalledTimes(1); // the zone lookup only
  });

  it("waf-rule-upsert: reports a clean failure and touches NO API when CF_DNS_API_TOKEN is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // R2 + cell tokens ARE present — neither may be used as a substitute.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ CF_DNS_API_TOKEN: undefined }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CF_DNS_API_TOKEN is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("waf-rule-upsert: a signed job with an invalid zone is 400 with no API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wafRuleJob({ params: JSON.stringify({ ...WAF_RULE_PARAMS, zone: "*.example.com" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/zone must be a lowercase DNS zone name/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("waf-rule-upsert: an unsigned or tampered job actuates NOTHING", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(actuateRequest({ job: wafRuleJob(), signature: "not-a-signature" }), envWith());
    expect(response.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── wp-cli through the registry ───────────────────────────────────────────────────
  // The cell-agent's /exec: POST { script, docroot, timeoutMs }, Authorization: Bearer <token>,
  // answers HTTP 200 with { code, stdout, stderr } (even for a non-zero code). The critical
  // assertions here are that a metacharacter-laden arg is SHELL-QUOTED into one literal token
  // (command-injection defense), and that the agency's OWN cell token is used, never a platform
  // credential.
  function mockCellAgent(
    reply: { code?: number; stdout?: string; stderr?: string; error?: string },
    status = 200,
  ) {
    const calls: Array<{
      url: string;
      method: string;
      auth: string | null;
      redirect: RequestInit["redirect"];
      body: { script?: string; docroot?: string; timeoutMs?: number };
    }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      calls.push({ url, method, auth, redirect: init?.redirect, body });
      if (url.endsWith("/exec") && method === "POST") {
        return jsonResponse(reply, status);
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  it("wp-cli: relays `wp <args>` to the cell-agent /exec using CELL_AGENT_TOKEN only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "https://example.test\n", stderr: "" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "wp-cli",
      exitCode: 0,
      stdout: "https://example.test\n",
      stderr: "",
    });
    expect(calls).toHaveLength(1);
    const call = calls[0];
    expect(call.url).toBe("https://cell.example.test/exec");
    expect(call.method).toBe("POST");
    // The agency's OWN cell token — never a platform / Cloudflare credential.
    expect(call.auth).toBe("Bearer cell-token-123");
    expect(call.auth).not.toContain("cf-token-xyz");
    expect(call.auth).not.toContain("cf-dns-token-abc");
    expect(call.body.docroot).toBe("/var/www/example");
    // Each arg is single-quoted: `wp 'option' 'get' 'siteurl'`.
    expect(call.body.script).toBe("wp 'option' 'get' 'siteurl'");
  });

  it("wp-cli: SHELL-QUOTES a metacharacter-laden arg into ONE literal token (command-injection defense)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob({
      params: JSON.stringify({ docroot: "/var/www/example", args: ["option", "get", "; rm -rf /"] }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    // The dangerous arg is a SINGLE single-quoted token — the cell-agent's `sh -lc` hands it to
    // wp-cli literally and never interprets the `;` or runs `rm`.
    expect(calls[0].body.script).toBe("wp 'option' 'get' '; rm -rf /'");
  });

  it("wp-cli: command-substitution + backtick args are quoted literally (no shell interpretation)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob({
      params: JSON.stringify({ docroot: "/var/www/example", args: ["eval", "$(reboot)", "`id`"] }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(calls[0].body.script).toBe("wp 'eval' '$(reboot)' '`id`'");
  });

  it("wp-cli: an embedded single quote is escaped as '\\'' and stays one token", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob({
      params: JSON.stringify({ docroot: "/var/www/example", args: ["eval", "echo 'pwned'"] }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    await worker.fetch(actuateRequest({ job, signature }), envWith());
    // POSIX close-quote / escaped-quote / reopen-quote: 'echo '\''pwned'\''' is one literal arg.
    expect(calls[0].body.script).toBe("wp 'eval' 'echo '\\''pwned'\\'''");
  });

  it("wp-cli: fails closed (ok:false) when the cell-agent reply exceeds the byte cap (no OOM)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    // A reply whose stdout alone is > 1 MiB — the Worker must STOP reading the stream and fail,
    // never buffer the whole body (that is the OOM footgun this cap closes).
    const huge = "a".repeat(1024 * 1024 + 1024);
    mockCellAgent({ code: 0, stdout: huge, stderr: "" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/output exceeded/);
  });

  it("wp-cli: a large-but-under-cap reply streams + parses; the RETURN is truncated to the relay cap", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    // 100 KiB stdout: under the 1 MiB memory cap (so it succeeds) but over the 64 KiB relay cap
    // (so the RETURN payload is truncated — the two caps are different concerns).
    const bigButOk = "b".repeat(100 * 1024);
    mockCellAgent({ code: 0, stdout: bigButOk, stderr: "" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; stdout: string };
    expect(body.ok).toBe(true);
    expect(body.stdout.length).toBeLessThan(100 * 1024);
    expect(body.stdout).toMatch(/\[truncated\]$/);
  });

  it("wp-cli: a non-zero exit code is a successful exec (ok:true) with the code carried back", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ code: 1, stdout: "", stderr: "Error: option not found" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "wp-cli",
      exitCode: 1,
      stdout: "",
      stderr: "Error: option not found",
    });
  });

  it("wp-cli: a cell-agent 401 becomes a clean ok:false (no bypass)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ error: "unauthorized" }, 401);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/rejected CELL_AGENT_TOKEN/);
  });

  it("wp-cli: a cell-agent 3xx redirect is fail-closed (ok:false), not followed", async () => {
    // The fetch uses redirect:"manual" (workerd rejects redirect:"error" at runtime), so a
    // redirect surfaces as a 3xx (or an opaqueredirect status 0). Either way the Worker must
    // REFUSE to follow it — a redirect means a misconfigured CELL_AGENT_URL, not a valid exec.
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      calls.push(urlOf(input));
      return new Response(null, { status: 302, headers: { location: "https://elsewhere.example/exec" } });
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/redirected unexpectedly \(HTTP 302\)/);
    // Exactly one request was issued (the /exec) — the redirect target was NOT fetched.
    expect(calls).toEqual(["https://cell.example.test/exec"]);
  });

  it("wp-cli: a cell-agent 400 (e.g. bad docroot on the VM) surfaces as ok:false, still HTTP 200", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ error: "docroot must be under /var/www or /sites/<slug>/public" }, 400);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/cell-agent \/exec failed with HTTP 400/);
  });

  it("wp-cli: reports a clean failure and touches NO cell-agent when CELL_AGENT_URL/TOKEN are missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ CELL_AGENT_URL: undefined, CELL_AGENT_TOKEN: undefined }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CELL_AGENT_URL \/ CELL_AGENT_TOKEN are not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("wp-cli: a signed job with an invalid docroot is 400 with no cell-agent call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = wpCliJob({
      params: JSON.stringify({ docroot: "/var/www/../etc", args: ["option", "get", "siteurl"] }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/docroot must be/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── provision-ssh-keys through the registry ────────────────────────────────────────
  // The Worker relays {slug, authorizedKeys, generation} to the DEDICATED /provision-ssh-keys endpoint
  // (NOT /exec — key material must never be shell-quoted) of the GATEWAY agent the signed job names,
  // with that job's gateway token. The web node's CELL_AGENT_* pair is never used for this op.
  // test/provision-ssh-keys.test.ts covers the target choice and the confirmation rules in depth.
  function mockSshKeysAgent(reply: Record<string, unknown>, status = 200) {
    const calls: Array<{
      url: string;
      method: string;
      auth: string | null;
      body: { slug?: string; authorizedKeys?: string[]; project?: string; generation?: number; gatewayAgentToken?: string };
    }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      calls.push({ url, method, auth, body });
      if (url.endsWith("/provision-ssh-keys") && method === "POST") {
        return jsonResponse(reply, status);
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  it("provision-ssh-keys: relays {slug, authorizedKeys, generation} to the job's gateway /provision-ssh-keys with the job's gateway token only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sshKeysJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockSshKeysAgent({ ok: true, slug: "geelongns", count: 1, generation: 42, transportRevocationsEnforced: true });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, op: "provision-ssh-keys", slug: "geelongns", count: 1, generation: 42, transportRevocationsEnforced: true });
    expect(calls).toHaveLength(1);
    const call = calls[0];
    expect(call.url).toBe(`${SSH_KEYS_GATEWAY_URL}/provision-ssh-keys`);
    expect(call.method).toBe("POST");
    // The job's gateway token — never the web node's CELL_AGENT_TOKEN or a Cloudflare credential.
    expect(call.auth).toBe(`Bearer ${SSH_KEYS_GATEWAY_TOKEN}`);
    expect(call.auth).not.toContain("cell-token-123");
    expect(call.auth).not.toContain("cf-token-xyz");
    // The gateway needs slug + the full key set + the push number; the project and the token stay out of the body.
    expect(call.body.slug).toBe("geelongns");
    expect(call.body.authorizedKeys).toEqual(SSH_KEYS_JOB_PARAMS.authorizedKeys);
    expect(call.body.generation).toBe(42);
    expect(call.body.project).toBeUndefined();
    expect(call.body.gatewayAgentToken).toBeUndefined();
  });

  it("provision-ssh-keys: an EMPTY set (revoke-all) relays authorizedKeys:[] and reports count 0 with the echo", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sshKeysJob({ params: JSON.stringify({ ...SSH_KEYS_JOB_PARAMS, authorizedKeys: [] }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockSshKeysAgent({ ok: true, slug: "geelongns", count: 0, generation: 42, transportRevocationsEnforced: true });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, op: "provision-ssh-keys", slug: "geelongns", count: 0, generation: 42, transportRevocationsEnforced: true });
    expect(calls[0].body.authorizedKeys).toEqual([]);
  });

  it("provision-ssh-keys: a gateway 401 becomes a clean ok:false (no bypass) that never repeats the token", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sshKeysJob();
    const signature = await signAsApp(job, privateKey);
    mockSshKeysAgent({ error: "unauthorized" }, 401);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/rejected the gatewayAgentToken of the signed job/);
    expect(body.detail).not.toContain(SSH_KEYS_GATEWAY_TOKEN);
  });

  it("provision-ssh-keys: a gateway 500 (script failure) surfaces as ok:false, still HTTP 200", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sshKeysJob();
    const signature = await signAsApp(job, privateKey);
    mockSshKeysAgent({ error: "chroot /sites/geelongns missing" }, 500);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/gateway cell-agent \/provision-ssh-keys failed with HTTP 500: chroot \/sites\/geelongns missing/);
  });

  it("provision-ssh-keys: a job without the gateway pair is refused with NO call, even with CELL_AGENT_URL/TOKEN set", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const { gatewayAgentUrl: _url, gatewayAgentToken: _token, ...withoutGateway } = SSH_KEYS_JOB_PARAMS;
    const job = sshKeysJob({ params: JSON.stringify(withoutGateway) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/names no gateway cell-agent/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("provision-ssh-keys: a signed job carrying a private key is 400 with no cell-agent call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sshKeysJob({
      params: JSON.stringify({
        ...SSH_KEYS_JOB_PARAMS,
        authorizedKeys: ["-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"],
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/each authorizedKeys entry must be a single-line OpenSSH public key/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── db-export through the registry ────────────────────────────────────────────────
  // The Worker presigns a single-object PUT with the agency's S3_* credential and relays ONE
  // script to the cell-agent /exec (same relay + CELL_AGENT_TOKEN as wp-cli). The load-bearing
  // assertions: the presigned URL is the ONLY store-related thing in the script (no S3 secret),
  // the script exports to a temp FILE then uploads then cleans up, the result is small and never
  // echoes the URL, and every relay failure mode is fail-closed exactly like wp-cli.

  /** Pull the single-quoted presigned URL back out of the relayed script. */
  function presignedUrlIn(script: string): string {
    const match = /--upload-file "\$T" '([^']+)'$/.exec(script);
    if (!match) throw new Error(`no quoted presigned URL at the end of the script: ${script}`);
    return match[1];
  }

  it("db-export: relays export -> upload-to-presigned-URL -> cleanup to the cell-agent using CELL_AGENT_TOKEN only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    // A SMALL result: exactly these four keys — never the dump, never the presigned URL.
    expect(await response.json()).toEqual({
      ok: true,
      op: "db-export",
      objectKey: DB_EXPORT_PARAMS.objectKey,
      exitCode: 0,
    });

    expect(calls).toHaveLength(1);
    const call = calls[0];
    expect(call.url).toBe("https://cell.example.test/exec");
    expect(call.method).toBe("POST");
    // The agency's OWN cell token — never a platform / Cloudflare / S3 credential.
    expect(call.auth).toBe("Bearer cell-token-123");
    // workerd: redirect:"manual" (never follow; a 3xx is rejected below).
    expect(call.redirect).toBe("manual");
    expect(call.body.docroot).toBe("/sites/geelongns/public");
    // The exec timeout sits just inside the 600 s presign window.
    expect(call.body.timeoutMs).toBe(540_000);

    const script = call.body.script ?? "";
    const presignedUrl = presignedUrlIn(script);
    // The exact script shape (buildDbExportScript is the single source of truth for it).
    expect(script).toBe(buildDbExportScript(presignedUrl));
    expect(script).toBe(
      "set -eu; " +
        "T=$(mktemp); " +
        `trap 'rm -f "$T"' EXIT INT TERM; ` +
        'wp db export "$T" --add-drop-table --quiet; ' +
        `curl -sS --fail-with-body --upload-file "$T" '${presignedUrl}'`,
    );

    // The presigned URL targets the agency's bucket + the signed objectKey, path-style at the
    // configured endpoint, with the full SigV4 query set and a 600 s expiry.
    const url = new URL(presignedUrl);
    expect(url.origin).toBe("https://acct123.r2.example.test");
    expect(url.pathname).toBe(`/agency-backups/${DB_EXPORT_PARAMS.objectKey}`);
    expect(url.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^s3-akid-example\/\d{8}\/auto\/s3\/aws4_request$/);
    expect(url.searchParams.get("X-Amz-Expires")).toBe("600");
    expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(url.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
    // NO object-store credential reaches the cell — only the derived URL.
    expect(script).not.toContain("s3-secret-example");
    expect(JSON.stringify(call.body)).not.toContain("s3-secret-example");
  });

  it("db-export: targets AWS virtual-hosted-style when the agency has no S3_ENDPOINT", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ S3_ENDPOINT: undefined, S3_REGION: "us-east-1" }),
    );
    expect(response.status).toBe(200);
    const url = new URL(presignedUrlIn(calls[0].body.script ?? ""));
    expect(url.host).toBe("agency-backups.s3.us-east-1.amazonaws.com");
    expect(url.pathname).toBe(`/${DB_EXPORT_PARAMS.objectKey}`);
  });

  it("db-export: a NON-ZERO exit is ok:false (unlike wp-cli) with the cell's output quoted and the URL redacted", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    // A store rejection: --fail-with-body exits 22 with the S3 error XML on stdout; make the
    // stderr ALSO echo the full presigned URL (curl does not normally, but the detail must be
    // safe even if a future curl/wp did) to prove the redaction.
    let relayedScript = "";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const body = JSON.parse(String(init?.body)) as { script: string };
      relayedScript = body.script;
      const presignedUrl = presignedUrlIn(body.script);
      return jsonResponse({
        code: 22,
        stdout: "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>",
        stderr: `curl: (22) The requested URL returned error: 403 for ${presignedUrl}`,
      });
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; objectKey: string; exitCode: number; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("db-export");
    expect(body.objectKey).toBe(DB_EXPORT_PARAMS.objectKey);
    expect(body.exitCode).toBe(22);
    expect(body.detail).toMatch(/DB export or upload failed on the cell \(exit 22\)/);
    // The operator sees WHICH step failed and the store's reason ...
    expect(body.detail).toContain("curl: (22)");
    expect(body.detail).toContain("AccessDenied");
    // ... but NEVER the still-valid upload capability or the access-key ID.
    const presignedUrl = presignedUrlIn(relayedScript);
    expect(body.detail).not.toContain(presignedUrl);
    expect(body.detail).not.toMatch(/X-Amz-Signature=[0-9a-f]{64}/);
    expect(body.detail).not.toContain("s3-akid-example");
    expect(body.detail).toContain("[presigned-url]");
  });

  it("db-export: a wp-cli/mysqldump failure (export step) surfaces stderr in the detail", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ code: 1, stdout: "", stderr: "Error: Failed to get current SQL modes. Reason: Access denied for user" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; exitCode: number; detail: string };
    expect(body.ok).toBe(false);
    expect(body.exitCode).toBe(1);
    expect(body.detail).toMatch(/exit 1\) — stderr: Error: Failed to get current SQL modes/);
  });

  it("db-export: a cell-agent 3xx redirect is fail-closed (ok:false), not followed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      calls.push(urlOf(input));
      return new Response(null, { status: 302, headers: { location: "https://elsewhere.example/exec" } });
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/redirected unexpectedly \(HTTP 302\)/);
    expect(calls).toEqual(["https://cell.example.test/exec"]);
  });

  it("db-export: a cell-agent 401 becomes a clean ok:false (no bypass)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ error: "unauthorized" }, 401);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/rejected CELL_AGENT_TOKEN/);
  });

  it("db-export: a cell-agent 400 (e.g. bad docroot on the VM) surfaces as ok:false, still HTTP 200", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ error: "docroot must be under /var/www or /sites/<slug>/public" }, 400);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/cell-agent \/exec failed with HTTP 400/);
  });

  it("db-export: reports a clean failure and touches NOTHING when the S3_* credential is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    for (const missing of ["S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "S3_BUCKET"] as const) {
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ [missing]: undefined }));
      expect(response.status).toBe(200);
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/S3_ACCESS_KEY_ID \/ S3_SECRET_ACCESS_KEY \/ S3_BUCKET are not configured/);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("db-export: reports a clean failure and touches NO cell-agent when CELL_AGENT_URL/TOKEN are missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ CELL_AGENT_URL: undefined, CELL_AGENT_TOKEN: undefined }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CELL_AGENT_URL \/ CELL_AGENT_TOKEN are not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("db-export: a signed job with an invalid objectKey is 400 with no presign and no cell-agent call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob({
      params: JSON.stringify({ docroot: "/sites/geelongns/public", objectKey: "../../etc/passwd.sql" }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/objectKey must be db-exports\//);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("db-export: a valid op given wp-cli's params is 400 with no cell-agent call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbExportJob({ params: JSON.stringify(WP_CLI_PARAMS) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── db-import through the registry ──────────────────────────────────────────────────
  // The reverse of db-export: the Worker presigns a single-object GET with the agency's S3_*
  // credential and relays ONE script to the cell-agent /exec (same relay + CELL_AGENT_TOKEN).
  // Load-bearing assertions: the presigned GET URL is the ONLY store-related thing in the script
  // (no S3 secret), the script DOWNLOADS to a temp FILE BEFORE `wp db import` (so a failed download
  // never half-replaces the DB), the result is small and never echoes the URL, and a non-zero exit
  // is ok:false with the URL redacted.

  /** Pull the single-quoted presigned GET URL back out of the relayed import script. */
  function presignedGetUrlIn(script: string): string {
    const match = /-o "\$T" '([^']+)'/.exec(script);
    if (!match) throw new Error(`no quoted presigned URL in the download step: ${script}`);
    return match[1];
  }

  it("db-import: relays download-to-file -> wp db import to the cell-agent using CELL_AGENT_TOKEN only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    // A SMALL result: exactly these four keys — never the dump, never the presigned URL.
    expect(await response.json()).toEqual({
      ok: true,
      op: "db-import",
      objectKey: DB_IMPORT_PARAMS.objectKey,
      exitCode: 0,
    });

    expect(calls).toHaveLength(1);
    const call = calls[0];
    expect(call.url).toBe("https://cell.example.test/exec");
    expect(call.method).toBe("POST");
    // The agency's OWN cell token — never a platform / Cloudflare / S3 credential.
    expect(call.auth).toBe("Bearer cell-token-123");
    expect(call.redirect).toBe("manual");
    expect(call.body.docroot).toBe("/sites/geelongns/public");
    expect(call.body.timeoutMs).toBe(540_000);

    const script = call.body.script ?? "";
    const presignedUrl = presignedGetUrlIn(script);
    // The exact script shape (buildDbImportScript is the single source of truth for it): DOWNLOAD
    // (curl -o) comes BEFORE the import (wp db import), so a failed download aborts under set -e.
    expect(script).toBe(buildDbImportScript(presignedUrl));
    expect(script).toBe(
      "set -eu; " +
        "T=$(mktemp); " +
        `trap 'rm -f "$T"' EXIT INT TERM; ` +
        `curl -sS --fail-with-body -o "$T" '${presignedUrl}'; ` +
        'wp db import "$T"',
    );
    expect(script.indexOf("curl")).toBeLessThan(script.indexOf("wp db import"));

    // The presigned URL is a GET, targets the agency's bucket + the signed objectKey, path-style at
    // the configured endpoint, with the full SigV4 query set and a 600 s expiry.
    const url = new URL(presignedUrl);
    expect(url.origin).toBe("https://acct123.r2.example.test");
    expect(url.pathname).toBe(`/agency-backups/${DB_IMPORT_PARAMS.objectKey}`);
    expect(url.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^s3-akid-example\/\d{8}\/auto\/s3\/aws4_request$/);
    expect(url.searchParams.get("X-Amz-Expires")).toBe("600");
    expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(url.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
    // NO object-store credential reaches the cell — only the derived URL.
    expect(script).not.toContain("s3-secret-example");
    expect(JSON.stringify(call.body)).not.toContain("s3-secret-example");
  });

  it("db-import: targets AWS virtual-hosted-style when the agency has no S3_ENDPOINT", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockCellAgent({ code: 0, stdout: "", stderr: "" });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ S3_ENDPOINT: undefined, S3_REGION: "us-east-1" }),
    );
    expect(response.status).toBe(200);
    const url = new URL(presignedGetUrlIn(calls[0].body.script ?? ""));
    expect(url.host).toBe("agency-backups.s3.us-east-1.amazonaws.com");
    expect(url.pathname).toBe(`/${DB_IMPORT_PARAMS.objectKey}`);
  });

  it("db-import: a NON-ZERO exit is ok:false with the cell's output quoted and the URL redacted", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob();
    const signature = await signAsApp(job, privateKey);
    // A download rejection: --fail-with-body exits 22; make stderr echo the full presigned URL to
    // prove the redaction (curl does not normally, but the detail must be safe even if it did).
    let relayedScript = "";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const body = JSON.parse(String(init?.body)) as { script: string };
      relayedScript = body.script;
      const presignedUrl = presignedGetUrlIn(body.script);
      return jsonResponse({
        code: 22,
        stdout: "",
        stderr: `curl: (22) The requested URL returned error: 403 for ${presignedUrl}`,
      });
    });

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; objectKey: string; exitCode: number; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("db-import");
    expect(body.objectKey).toBe(DB_IMPORT_PARAMS.objectKey);
    expect(body.exitCode).toBe(22);
    expect(body.detail).toMatch(/DB download or import failed on the cell \(exit 22\)/);
    expect(body.detail).toContain("curl: (22)");
    // ... but NEVER the still-valid download capability or the access-key ID.
    const presignedUrl = presignedGetUrlIn(relayedScript);
    expect(body.detail).not.toContain(presignedUrl);
    expect(body.detail).not.toMatch(/X-Amz-Signature=[0-9a-f]{64}/);
    expect(body.detail).not.toContain("s3-akid-example");
    expect(body.detail).toContain("[presigned-url]");
  });

  it("db-import: a cell-agent 401 becomes a clean ok:false (no bypass)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob();
    const signature = await signAsApp(job, privateKey);
    mockCellAgent({ error: "unauthorized" }, 401);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/rejected CELL_AGENT_TOKEN/);
  });

  it("db-import: reports a clean failure and touches NOTHING when the S3_* credential is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    for (const missing of ["S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "S3_BUCKET"] as const) {
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ [missing]: undefined }));
      expect(response.status).toBe(200);
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/S3_ACCESS_KEY_ID \/ S3_SECRET_ACCESS_KEY \/ S3_BUCKET are not configured/);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("db-import: reports a clean failure and touches NO cell-agent when CELL_AGENT_URL/TOKEN are missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ CELL_AGENT_URL: undefined, CELL_AGENT_TOKEN: undefined }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/CELL_AGENT_URL \/ CELL_AGENT_TOKEN are not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("db-import: a signed job with an invalid objectKey is 400 with no presign and no cell-agent call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = dbImportJob({
      params: JSON.stringify({ docroot: "/sites/geelongns/public", objectKey: "../../etc/passwd.sql" }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/objectKey must be db-exports\//);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── gcp-instance-create through the registry ────────────────────────────────────────
  // The first GCP WRITE: the Worker mints a Google access token from the agency's OWN
  // GCP_SERVICE_ACCOUNT_KEY (FULL cloud-platform scope — the write scope this op needs) and POSTs
  // instances.insert. Load-bearing assertions: the JWT asks for the FULL scope (not read-only), the
  // token goes ONLY into the Compute call's Authorization header and never into the result, the
  // URL path is built from the two grammar-checked segments, the body is the MINIMAL private shape
  // (no accessConfigs => no external IP, no serviceAccounts), a 2xx Operation is ACCEPTED, and every
  // non-2xx (403 / 409 / 404) is a TERMINAL ok:false — a 409 is NOT an idempotent success here.

  const GCP_ACCESS_TOKEN = "ya29.agency-token-never-echoed";
  /** planning/49: the ID token the probe invoke mints. It must never appear in a result either. */
  const GCP_ID_TOKEN = "eyJ.agency-id-token-never-echoed.sig";

  /** The claims of a JWT assertion the Worker sent to the token endpoint (no signature check). */
  function jwtClaimsOf(assertion: string): Record<string, unknown> {
    const payload = assertion.split(".")[1] ?? "";
    const json = Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    return JSON.parse(json) as Record<string, unknown>;
  }
  const GCP_INSERT_URL =
    "https://compute.googleapis.com/compute/v1/projects/dy-agency-proof/zones/australia-southeast1-a/instances";

  /** Route the two Google calls: the token endpoint (always succeeds) and instances.insert (programmable). */
  function mockGcpApi(insertReply: { body: unknown; status?: number }) {
    const calls: Array<{ method: string; url: string; auth: string | null; body?: unknown; form?: URLSearchParams }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      if (url === "https://oauth2.googleapis.com/token") {
        calls.push({ method, url, auth, form: new URLSearchParams(String(init?.body)) });
        return jsonResponse({ access_token: GCP_ACCESS_TOKEN, expires_in: 3600, token_type: "Bearer" });
      }
      if (url.startsWith("https://compute.googleapis.com/")) {
        calls.push({ method, url, auth, body: init?.body ? JSON.parse(String(init.body)) : undefined });
        return jsonResponse(insertReply.body, insertReply.status ?? 200);
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  /**
   * Route the Google calls for a MULTI-call op: the token endpoint always succeeds; each Compute call
   * consumes the NEXT programmed reply in order (an extra call throws — a test must program every call
   * it expects). Records every call: URL, method, auth header, the raw + parsed JSON body, and the
   * token form.
   */
  function mockGcpApiQueue(computeReplies: Array<{ body: unknown; status?: number }>) {
    const calls: Array<{
      method: string;
      url: string;
      auth: string | null;
      body?: unknown;
      rawBody?: string;
      form?: URLSearchParams;
      redirect?: RequestInit["redirect"];
    }> = [];
    const queue = [...computeReplies];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      if (url === "https://oauth2.googleapis.com/token") {
        const form = new URLSearchParams(String(init?.body));
        calls.push({ method, url, auth, form });
        // planning/49: an assertion that carries target_audience asks for an ID TOKEN, not an access token.
        if (jwtClaimsOf(form.get("assertion") ?? "").target_audience !== undefined) {
          return jsonResponse({ id_token: GCP_ID_TOKEN });
        }
        return jsonResponse({ access_token: GCP_ACCESS_TOKEN, expires_in: 3600, token_type: "Bearer" });
      }
      // Cloud Run (planning/49) and the probe's own *.run.app URL share the ONE ordered queue with
      // Compute, so a test's reply list stays in the order of the calls it asserts.
      if (url.startsWith("https://compute.googleapis.com/") || url.startsWith("https://run.googleapis.com/") || url.includes(".run.app")) {
        const rawBody = init?.body ? String(init.body) : undefined;
        calls.push({ method, url, auth, rawBody, body: rawBody ? JSON.parse(rawBody) : undefined, redirect: init?.redirect });
        const reply = queue.shift();
        if (!reply) {
          // gcp-instance-create now WAITS on its insert operation (planning/34 zone fallback). A test
          // that does not care about that follow-up poll need not program it: an UNPROGRAMMED
          // operations.wait call auto-answers with a clean DONE (the VM's insert finished). A test that
          // DOES care (exhaustion, still-running) programs the wait reply itself, so the queue is
          // non-empty here and this fallback never fires. Any other unexpected call still throws.
          if (url.includes("/operations/") && url.endsWith("/wait")) {
            return jsonResponse({ status: "DONE" }, 200);
          }
          throw new Error(`unexpected extra Compute call ${method} ${url}`);
        }
        return jsonResponse(reply.body, reply.status ?? 200);
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  /** Only the Compute Engine calls (the token mint filtered out). */
  function computeCalls<T extends { url: string }>(calls: T[]): T[] {
    return calls.filter((call) => call.url.startsWith("https://compute.googleapis.com/"));
  }

  const GCP_PROJECT_URL = "https://compute.googleapis.com/compute/v1/projects/dy-agency-proof";
  const GCP_REGION_URL = `${GCP_PROJECT_URL}/regions/australia-southeast1`;
  /** Google's 409 for an insert of a name that already exists. */
  function alreadyExists409(resource: string) {
    const message = `The resource '${resource}' already exists`;
    return { status: 409, body: { error: { code: 409, message, errors: [{ reason: "alreadyExists", message }] } } };
  }
  /** Google's 403 for a missing IAM permission. */
  function denied403(permission: string) {
    return { status: 403, body: { error: { code: 403, message: `Required '${permission}' permission`, status: "PERMISSION_DENIED" } } };
  }

  it("gcp-instance-create: mints a FULL-scope token from the agency's SA key and POSTs a minimal PRIVATE instance", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApi({ body: { name: "operation-1234", status: "PENDING", operationType: "insert" } });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    // The insert is ACCEPTED, then its operation is WAITED (planning/34 zone fallback). This mock
    // returns the SAME PENDING operation for the wait poll too, so within the bounded wait the op is
    // still not DONE — the op falls back to reporting the accepted async Operation (status PENDING).
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-instance-create",
      instanceName: "dy-dirb-proof-vm",
      operationName: "operation-1234",
      status: "PENDING",
    });
    // The minted token is NEVER echoed in the result.
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    // token mint + instances.insert + ONE bounded operations.wait poll.
    expect(calls).toHaveLength(3);
    const [tokenCall, insertCall, waitCall] = calls;
    expect(waitCall.method).toBe("POST");
    expect(waitCall.url).toBe(`${GCP_INSERT_URL.replace("/instances", "")}/operations/operation-1234/wait`);

    // 1) The JWT-bearer grant, signed by the agency's SA key, asks for the FULL cloud-platform
    //    scope — the write scope this op needs (validateGCP's probe stays read-only, tested in
    //    validators.test.ts).
    expect(tokenCall.method).toBe("POST");
    expect(tokenCall.form?.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const claims = jwtClaimsOf(tokenCall.form?.get("assertion") ?? "");
    expect(claims.scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);
    expect(claims.scope).toBe("https://www.googleapis.com/auth/cloud-platform");
    expect(claims.iss).toBe("sa@dy-agency-proof.iam.gserviceaccount.com");
    expect(claims.aud).toBe("https://oauth2.googleapis.com/token");

    // 2) instances.insert at the grammar-checked path, bearing the minted token ONLY (never a
    //    Cloudflare / cell credential), with the minimal private body.
    expect(insertCall.url).toBe(GCP_INSERT_URL);
    expect(insertCall.method).toBe("POST");
    expect(insertCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(insertCall.auth).not.toContain("cf-token-xyz");
    expect(insertCall.auth).not.toContain("cf-dns-token-abc");
    expect(insertCall.auth).not.toContain("cell-token-123");
    expect(insertCall.body).toEqual({
      name: "dy-dirb-proof-vm",
      machineType: "zones/australia-southeast1-a/machineTypes/e2-small",
      disks: [
        {
          boot: true,
          autoDelete: true,
          initializeParams: { sourceImage: "projects/debian-cloud/global/images/family/debian-12" },
        },
      ],
      networkInterfaces: [{ network: "global/networks/default" }],
    });
    // Explicitly: NO external IP (no accessConfigs) and NO attached service account.
    const insertBody = insertCall.body as { networkInterfaces: Array<Record<string, unknown>>; serviceAccounts?: unknown };
    expect(insertBody.networkInterfaces[0]).not.toHaveProperty("accessConfigs");
    expect(insertBody).not.toHaveProperty("serviceAccounts");
    // The SA private key never leaves the Worker.
    expect(JSON.stringify(insertCall.body)).not.toContain("PRIVATE KEY");
  });

  it("gcp-instance-create: REJECTS a project that is not the SA key's own project — no token minted, no GCP call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob(); // targets project "dy-agency-proof"
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApi({ body: { name: "operation-should-not-happen", status: "PENDING" } });
    // A VALID key, but for a DIFFERENT project the agency's SA might also hold IAM in.
    const otherProjectKey = await makeServiceAccountKey("some-other-project");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-create");
    expect(body.detail).toMatch(/own project/);
    // The pin fires BEFORE minting a token or calling Compute — zero GCP fetches.
    expect(calls).toHaveLength(0);
  });

  it("gcp-instance-create: a 403 (missing compute permission) is a TERMINAL ok:false carrying Google's message, token not echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApi({
      status: 403,
      body: {
        error: {
          code: 403,
          message: "Required 'compute.instances.create' permission for 'projects/dy-agency-proof/zones/australia-southeast1-a/instances/dy-dirb-proof-vm'",
          status: "PERMISSION_DENIED",
        },
      },
    });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; instanceName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-create");
    expect(body.instanceName).toBe("dy-dirb-proof-vm");
    expect(body.detail).toMatch(/denied the instance create \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.instances.create' permission");
    expect(body.detail).toMatch(/roles\/compute\.instanceAdmin\.v1/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("gcp-instance-create: a 409 (name already exists) is ok:false — NOT an idempotent success like provision-r2", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApi({
      status: 409,
      body: { error: { code: 409, message: "The resource 'projects/dy-agency-proof/zones/australia-southeast1-a/instances/dy-dirb-proof-vm' already exists", status: "ALREADY_EXISTS" } },
    });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string; alreadyExisted?: boolean };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/already exists in dy-agency-proof\/australia-southeast1-a/);
    expect(body.detail).toMatch(/not idempotent/);
    // The DISCRIMINABLE already-existed signal a cell-level resume keys on (planning/34): a field,
    // so the orchestrator never has to match the detail string.
    expect(body.alreadyExisted).toBe(true);
  });

  it("gcp-instance-create: only a 409 carries alreadyExisted — a 403 denial does not", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApi({
      status: 403,
      body: { error: { code: 403, message: "Required 'compute.instances.create' permission", status: "PERMISSION_DENIED" } },
    });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    const body = (await response.json()) as { ok: boolean; alreadyExisted?: boolean };
    expect(body.ok).toBe(false);
    expect("alreadyExisted" in body).toBe(false);
  });

  it("gcp-instance-create: any other non-2xx (e.g. 404 no default network) is ok:false with Google's message", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApi({
      status: 404,
      body: { error: { code: 404, message: "The resource 'projects/dy-agency-proof/global/networks/default' was not found", status: "NOT_FOUND" } },
    });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/instance create failed with HTTP 404: The resource .*networks\/default' was not found/);
  });

  it("gcp-instance-create: a 2xx WITHOUT an operation is fail-closed ok:false (cannot confirm acceptance)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApi({ body: {} });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/HTTP 200 but no operation/);
  });

  it("gcp-instance-create: an already-DONE operation carrying errors is a failed create, not a success", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApi({
      body: { name: "operation-err", status: "DONE", error: { errors: [{ code: "QUOTA_EXCEEDED", message: "Quota 'CPUS' exceeded." }] } },
    });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/operation operation-err failed: Quota 'CPUS' exceeded/);
  });

  // ── gcp-instance-create: the bounded operation WAIT + the zone-exhaustion signal (planning/34) ──

  it("gcp-instance-create: WAITS on the insert operation and, when it completes DONE, reports status DONE", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-1234", status: "PENDING" } }, // insert ACCEPTED (async)
      { body: { name: "operation-1234", status: "DONE" } }, // operations.wait: finished cleanly
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instance-create",
      instanceName: "dy-dirb-proof-vm",
      operationName: "operation-1234",
      status: "DONE",
    });
    const [insertCall, waitCall] = computeCalls(calls);
    expect(insertCall.method).toBe("POST");
    expect(insertCall.url).toBe(GCP_INSERT_URL);
    expect(waitCall.method).toBe("POST");
    expect(waitCall.url).toBe(`${GCP_PROJECT_URL}/zones/australia-southeast1-a/operations/operation-1234/wait`);
    expect(waitCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
  });

  it("gcp-instance-create: an insert operation that completes with ZONE_RESOURCE_POOL_EXHAUSTED is ok:false with the DISCRIMINABLE exhausted:true (never a detail-string match) — the zone-fallback signal", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      { body: { name: "operation-1234", status: "PENDING" } },
      {
        body: {
          name: "operation-1234",
          status: "DONE",
          error: { errors: [{ code: "ZONE_RESOURCE_POOL_EXHAUSTED", message: "The zone 'australia-southeast1-a' does not have enough resources available." }] },
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; instanceName: string; detail: string; exhausted?: boolean; alreadyExisted?: boolean };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-create");
    expect(body.instanceName).toBe("dy-dirb-proof-vm");
    expect(body.exhausted).toBe(true);
    expect("alreadyExisted" in body).toBe(false);
    expect(body.detail).toMatch(/does not have enough resources/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("gcp-instance-create: an insert operation that completes with a NON-exhaustion error is ok:false WITHOUT exhausted (a genuine create failure, not a zone retry)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      { body: { name: "operation-1234", status: "PENDING" } },
      { body: { name: "operation-1234", status: "DONE", error: { errors: [{ code: "QUOTA_EXCEEDED", message: "Quota 'CPUS' exceeded." }] } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string; exhausted?: boolean };
    expect(body.ok).toBe(false);
    expect("exhausted" in body).toBe(false);
    expect(body.detail).toMatch(/Quota 'CPUS' exceeded/);
  });

  it("gcp-instance-create: an insert operation STILL RUNNING after the bounded wait falls back to async ok:true (the documented residual — a late exhaustion is missed)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      { body: { name: "operation-1234", status: "PENDING" } }, // insert ACCEPTED
      { body: { name: "operation-1234", status: "RUNNING" } }, // wait: still not DONE within the bound
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instance-create",
      instanceName: "dy-dirb-proof-vm",
      operationName: "operation-1234",
      status: "PENDING",
    });
  });

  it("gcp-instance-create: an already-DONE-at-insert ZONE_RESOURCE_POOL_EXHAUSTED is exhausted:true too (no separate wait needed)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      {
        body: {
          name: "operation-1234",
          status: "DONE",
          error: { errors: [{ code: "ZONE_RESOURCE_POOL_EXHAUSTED", message: "The zone does not have enough resources available." }] },
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; exhausted?: boolean };
    expect(body.ok).toBe(false);
    expect(body.exhausted).toBe(true);
  });

  it("gcp-instance-create: a token-mint failure is ok:false and Compute is NEVER called", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      calls.push(urlOf(input));
      return jsonResponse({ error: "invalid_grant", error_description: "Invalid JWT Signature." }, 400);
    });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/could not mint a Google access token/);
    expect(body.detail).toContain("invalid_grant");
    // Only the token endpoint was contacted — no write was attempted without a token.
    expect(calls).toEqual(["https://oauth2.googleapis.com/token"]);
  });

  it("gcp-instance-create: reports a clean failure and touches NO API when GCP_SERVICE_ACCOUNT_KEY is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // Every OTHER agency credential is present — none may be used as a substitute.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/GCP_SERVICE_ACCOUNT_KEY is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-create: a malformed or incomplete SA key is ok:false with NO API call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    for (const badKey of ["{not json", "null", '"a string"']) {
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: badKey }));
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/not valid JSON/);
    }
    // Valid JSON but not a service-account key (an OAuth client id has no private_key).
    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: JSON.stringify({ client_email: "sa@x.iam.gserviceaccount.com" }) }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/missing client_email or private_key/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-create: a signed job with a path-traversal zone is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({
      params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, zone: "australia-southeast1-a/../../projects/victim/zones/us-central1-a" }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/^zone must be/);
    // No token was minted and no write was attempted.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-create: a valid op given db-import's params is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({ params: JSON.stringify(DB_IMPORT_PARAMS) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-create: with dataDiskGb attaches a SECOND non-boot pd-balanced data disk (autoDelete:false)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({ params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, dataDiskGb: 200 }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApi({ body: { name: "operation-1234", status: "PENDING", operationType: "insert" } });

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(200);
    const resultBody = (await response.json()) as { ok: boolean };
    expect(resultBody.ok).toBe(true);

    const [, insertCall] = calls;
    // The boot disk is UNCHANGED and a second data disk is appended: boot:false, autoDelete:FALSE
    // (survives VM deletion), pd-balanced, sized to the validated dataDiskGb. The zone in the diskType
    // path is the same grammar-checked value as the machineType path.
    expect(insertCall.body).toEqual({
      name: "dy-dirb-proof-vm",
      machineType: "zones/australia-southeast1-a/machineTypes/e2-small",
      disks: [
        {
          boot: true,
          autoDelete: true,
          initializeParams: { sourceImage: "projects/debian-cloud/global/images/family/debian-12" },
        },
        {
          boot: false,
          autoDelete: false,
          initializeParams: {
            diskType: "zones/australia-southeast1-a/diskTypes/pd-balanced",
            diskSizeGb: 200,
          },
        },
      ],
      networkInterfaces: [{ network: "global/networks/default" }],
    });
    const insertBody = insertCall.body as { disks: Array<Record<string, unknown>> };
    expect(insertBody.disks).toHaveLength(2);
    expect(insertBody.disks[1].boot).toBe(false);
    expect(insertBody.disks[1].autoDelete).toBe(false);
  });

  it("gcp-instance-create: an out-of-range dataDiskGb is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({ params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, dataDiskGb: 5 }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/^dataDiskGb/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── gcp-instance-create: the OPTIONAL networking fields through the registry ──────────
  // Backward compatibility is the load-bearing claim: with NONE of the new fields present the
  // instances.insert body is BYTE-identical to the pre-extension body (pinned as the exact JSON
  // string below). With them present, each adds exactly its own piece: the cell's own network +
  // subnet (project-relative paths derived from the validated names, the subnet's region from the
  // zone), a ONE_TO_ONE_NAT access config carrying the reserved IP, network tags, and the
  // startup-script metadata item — verbatim, as a JSON value, never in a URL.

  const PRE_EXTENSION_INSTANCE_BODY =
    '{"name":"dy-dirb-proof-vm","machineType":"zones/australia-southeast1-a/machineTypes/e2-small",' +
    '"disks":[{"boot":true,"autoDelete":true,"initializeParams":{"sourceImage":"projects/debian-cloud/global/images/family/debian-12"}}],' +
    '"networkInterfaces":[{"network":"global/networks/default"}]}';

  it("gcp-instance-create: with NO optional networking field the insert body is BYTE-identical to the pre-extension body", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-1234", status: "PENDING" } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const [insertCall] = computeCalls(calls);
    expect(insertCall.rawBody).toBe(PRE_EXTENSION_INSTANCE_BODY);
  });

  it("gcp-instance-create: with every optional field present the body carries the cell's network/subnet, the reserved IP, tags and the startup script", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const startupScript = "#!/bin/sh\necho 'hello; $(whoami)' > \"/tmp/x y\"\n";
    const job = gcpInstanceCreateJob({
      params: JSON.stringify({
        ...GCP_INSTANCE_PARAMS,
        dataDiskGb: 200,
        network: "dy-cell-australia-southeast1",
        subnetwork: "dy-cell-australia-southeast1-subnet",
        tags: ["dy-gateway", "dy-cell-node"],
        externalIp: "35.244.66.16",
        startupScript,
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-1234", status: "PENDING" } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(((await response.json()) as { ok: boolean }).ok).toBe(true);

    const [insertCall] = computeCalls(calls);
    expect(insertCall.url).toBe(GCP_INSERT_URL);
    expect(insertCall.body).toEqual({
      name: "dy-dirb-proof-vm",
      machineType: "zones/australia-southeast1-a/machineTypes/e2-small",
      disks: [
        { boot: true, autoDelete: true, initializeParams: { sourceImage: "projects/debian-cloud/global/images/family/debian-12" } },
        { boot: false, autoDelete: false, initializeParams: { diskType: "zones/australia-southeast1-a/diskTypes/pd-balanced", diskSizeGb: 200 } },
      ],
      networkInterfaces: [
        {
          // Project-relative paths built from the validated NAMES; the subnet's region derived from the zone.
          network: "global/networks/dy-cell-australia-southeast1",
          subnetwork: "regions/australia-southeast1/subnetworks/dy-cell-australia-southeast1-subnet",
          accessConfigs: [{ name: "External NAT", type: "ONE_TO_ONE_NAT", natIP: "35.244.66.16" }],
        },
      ],
      tags: { items: ["dy-gateway", "dy-cell-node"] },
      metadata: { items: [{ key: "startup-script", value: startupScript }] },
    });
    // The default network is NOT also present, and the script is verbatim (a JSON value, not a URL).
    expect(insertCall.rawBody).not.toContain("global/networks/default");
    expect(insertCall.url).not.toContain("startup");
  });

  it("gcp-instance-create: `subnetwork` alone attaches to the subnet with NO `network` key (Google infers it) and still NO external IP", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({ params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, subnetwork: "dy-subnet" }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-1234", status: "PENDING" } }]);

    await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const [insertCall] = computeCalls(calls);
    const insertBody = insertCall.body as { networkInterfaces: Array<Record<string, unknown>>; tags?: unknown; metadata?: unknown };
    expect(insertBody.networkInterfaces).toEqual([{ subnetwork: "regions/australia-southeast1/subnetworks/dy-subnet" }]);
    expect(insertBody.networkInterfaces[0]).not.toHaveProperty("accessConfigs");
    expect(insertBody).not.toHaveProperty("tags");
    expect(insertBody).not.toHaveProperty("metadata");
  });

  it("gcp-instance-create: `externalIp` alone keeps the default network and adds ONLY the ONE_TO_ONE_NAT access config", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({ params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, externalIp: "35.244.66.16" }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-1234", status: "PENDING" } }]);

    await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const [insertCall] = computeCalls(calls);
    const insertBody = insertCall.body as { networkInterfaces: Array<Record<string, unknown>>; tags?: unknown; metadata?: unknown };
    expect(insertBody.networkInterfaces).toEqual([
      { network: "global/networks/default", accessConfigs: [{ name: "External NAT", type: "ONE_TO_ONE_NAT", natIP: "35.244.66.16" }] },
    ]);
    expect(insertBody).not.toHaveProperty("tags");
    expect(insertBody).not.toHaveProperty("metadata");
  });

  it("gcp-instance-create: `tags` alone adds ONLY tags.items; the interface stays the private default", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceCreateJob({ params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, tags: ["dy-web"] }) });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-1234", status: "PENDING" } }]);

    await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const [insertCall] = computeCalls(calls);
    const insertBody = insertCall.body as { networkInterfaces: unknown; tags?: unknown; metadata?: unknown };
    expect(insertBody.networkInterfaces).toEqual([{ network: "global/networks/default" }]);
    expect(insertBody.tags).toEqual({ items: ["dy-web"] });
    expect(insertBody).not.toHaveProperty("metadata");
  });

  it("gcp-instance-create: a URL-shaped or other-project `network` is 400 with NO Google call (bare names only)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const network of ["projects/victim/global/networks/vpc", "https://www.googleapis.com/compute/v1/projects/victim/global/networks/vpc", "global/networks/default"]) {
      const job = gcpInstanceCreateJob({ params: JSON.stringify({ ...GCP_INSTANCE_PARAMS, network }) });
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      const body = (await response.json()) as { reason: string };
      expect(body.reason).toMatch(/^network, when present/);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  // ── gcp-network-create through the registry ──────────────────────────────────────────
  // The cell's VPC: networks.insert (custom mode) -> WAIT for its operation -> subnetworks.insert
  // -> WAIT for its operation. Load-bearing: the FULL-scope token from the agency's own SA key goes
  // ONLY into Compute Authorization headers; the URLs are built from the grammar-checked project +
  // region; both bodies hold exactly the validated fields; a 409 alreadyExists on either insert is
  // an idempotent SUCCESS (with no wait — nothing to wait on); any other failure stops the sequence
  // (a network failure means NO subnet insert); the project pin fires with ZERO fetches.

  it("gcp-network-create: creates the custom-mode VPC, WAITS for it, creates the regional subnet, WAITS for it — agency SA only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-net", status: "RUNNING", operationType: "insert" } }, // networks.insert
      { body: { name: "operation-net", status: "DONE" } }, // globalOperations.wait
      { body: { name: "operation-subnet", status: "RUNNING", operationType: "insert" } }, // subnetworks.insert
      { body: { name: "operation-subnet", status: "DONE" } }, // regionOperations.wait
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-network-create",
      networkName: "dy-cell-australia-southeast1",
      networkStatus: "created",
      subnetName: "dy-cell-australia-southeast1-subnet",
      subnetStatus: "created",
    });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    // The token mint asks for the FULL scope with the agency's SA identity.
    expect(calls).toHaveLength(5);
    const [tokenCall] = calls;
    expect(tokenCall.url).toBe("https://oauth2.googleapis.com/token");
    const claims = jwtClaimsOf(tokenCall.form?.get("assertion") ?? "");
    expect(claims.scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);
    expect(claims.iss).toBe("sa@dy-agency-proof.iam.gserviceaccount.com");

    const [networkInsert, networkWait, subnetInsert, subnetWait] = computeCalls(calls);
    for (const call of [networkInsert, networkWait, subnetInsert, subnetWait]) {
      expect(call.method).toBe("POST");
      expect(call.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    }
    expect(networkInsert.url).toBe(`${GCP_PROJECT_URL}/global/networks`);
    expect(networkInsert.body).toEqual({ name: "dy-cell-australia-southeast1", autoCreateSubnetworks: false });
    expect(networkWait.url).toBe(`${GCP_PROJECT_URL}/global/operations/operation-net/wait`);
    expect(subnetInsert.url).toBe(`${GCP_REGION_URL}/subnetworks`);
    expect(subnetInsert.body).toEqual({
      name: "dy-cell-australia-southeast1-subnet",
      network: "global/networks/dy-cell-australia-southeast1",
      ipCidrRange: "10.20.0.0/24",
      region: "regions/australia-southeast1",
    });
    expect(subnetWait.url).toBe(`${GCP_REGION_URL}/operations/operation-subnet/wait`);
    // The SA private key never leaves the Worker.
    expect(JSON.stringify(calls.map((call) => call.body))).not.toContain("PRIVATE KEY");
  });

  it("gcp-network-create: a re-run where BOTH already exist (409 + 409) is ok:true already-existed, with NO wait calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      alreadyExists409("projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1"),
      alreadyExists409("projects/dy-agency-proof/regions/australia-southeast1/subnetworks/dy-cell-australia-southeast1-subnet"),
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-network-create",
      networkName: "dy-cell-australia-southeast1",
      networkStatus: "already-existed",
      subnetName: "dy-cell-australia-southeast1-subnet",
      subnetStatus: "already-existed",
    });
    // Exactly the two inserts — no operation to wait on.
    expect(computeCalls(calls).map((call) => call.url)).toEqual([`${GCP_PROJECT_URL}/global/networks`, `${GCP_REGION_URL}/subnetworks`]);
  });

  it("gcp-network-create: network already exists but the subnet is new => waits ONLY for the subnet (resume of a half-built cell)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      alreadyExists409("projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1"),
      { body: { name: "operation-subnet", status: "RUNNING" } },
      { body: { name: "operation-subnet", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; networkStatus: string; subnetStatus: string };
    expect(body.ok).toBe(true);
    expect(body.networkStatus).toBe("already-existed");
    expect(body.subnetStatus).toBe("created");
    expect(computeCalls(calls).map((call) => call.url)).toEqual([
      `${GCP_PROJECT_URL}/global/networks`,
      `${GCP_REGION_URL}/subnetworks`,
      `${GCP_REGION_URL}/operations/operation-subnet/wait`,
    ]);
  });

  it("gcp-network-create: a 403 on the network insert is a TERMINAL ok:false with Google's message and NO subnet insert", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([denied403("compute.networks.create")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; networkName: string; subnetName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-network-create");
    expect(body.networkName).toBe("dy-cell-australia-southeast1");
    expect(body.subnetName).toBe("dy-cell-australia-southeast1-subnet");
    expect(body.detail).toMatch(/denied the network "dy-cell-australia-southeast1" create \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.networks.create' permission");
    expect(body.detail).toMatch(/roles\/compute\.networkAdmin/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-network-create: a network operation that finishes with errors is ok:false and NO subnet insert follows", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-net", status: "RUNNING" } },
      { body: { name: "operation-net", status: "DONE", error: { errors: [{ code: "QUOTA_EXCEEDED", message: "Quota 'NETWORKS' exceeded." }] } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/network "dy-cell-australia-southeast1" create operation failed: Quota 'NETWORKS' exceeded/);
    expect(computeCalls(calls)).toHaveLength(2);
  });

  it("gcp-network-create: an operation still RUNNING after every bounded wait is ok:false (re-run resumes), NO subnet insert", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-net", status: "RUNNING" } },
      { body: { name: "operation-net", status: "RUNNING" } },
      { body: { name: "operation-net", status: "RUNNING" } },
      { body: { name: "operation-net", status: "RUNNING" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/still not DONE after 3 waits/);
    // 1 insert + exactly 3 waits, then it stopped.
    const urls = computeCalls(calls).map((call) => call.url);
    expect(urls).toHaveLength(4);
    expect(urls.filter((url) => url.endsWith("/operations/operation-net/wait"))).toHaveLength(3);
  });

  it("gcp-network-create: a subnet insert rejected by Google (e.g. resourceNotReady / bad range) is ok:false with Google's message", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      alreadyExists409("projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1"),
      { status: 400, body: { error: { code: 400, message: "The resource 'projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1' is not ready", errors: [{ reason: "resourceNotReady" }] } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/subnetwork "dy-cell-australia-southeast1-subnet" create failed with HTTP 400: .*is not ready/);
  });

  it("gcp-network-create: a 409 whose reason is NOT alreadyExists is a failure, not an idempotent success", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { status: 409, body: { error: { code: 409, message: "Operation in progress", errors: [{ reason: "resourceInUseByAnotherResource" }] } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/create failed with HTTP 409: Operation in progress/);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-network-create: REJECTS a project that is not the SA key's own project — no token minted, ZERO GCP calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-should-not-happen", status: "RUNNING" } }]);
    const otherProjectKey = await makeServiceAccountKey("some-other-project");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-network-create");
    expect(body.detail).toMatch(/does not match the service-account key's own project \("some-other-project"\)/);
    expect(body.detail).toMatch(/own project/);
    expect(calls).toHaveLength(0);
  });

  it("gcp-network-create: a public ipCidr is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob({ params: JSON.stringify({ ...GCP_NETWORK_PARAMS, ipCidr: "8.8.8.0/24" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/^ipCidr must be a private/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-network-create: reports a clean failure and touches NO API when GCP_SERVICE_ACCOUNT_KEY is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkCreateJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // Every OTHER agency credential is present — none may be used as a substitute.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/GCP_SERVICE_ACCOUNT_KEY is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── gcp-firewall-create through the registry ─────────────────────────────────────────

  it("gcp-firewall-create: POSTs ONE INGRESS rule with the validated allowed/sources/tags (protocol -> IPProtocol), agency SA only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallCreateJob({
      params: JSON.stringify({
        ...GCP_FIREWALL_PARAMS,
        allowed: [{ protocol: "tcp", ports: ["22", "8000-8080"] }, { protocol: "icmp" }],
        sourceRanges: ["0.0.0.0/0", "10.20.0.0/24"],
        targetTags: ["dy-gateway", "dy-web"],
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-fw", status: "RUNNING", operationType: "insert" } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({ ok: true, op: "gcp-firewall-create", ruleName: "dy-cell-allow-gateway-ssh", status: "created" });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    const [tokenCall] = calls;
    expect(jwtClaimsOf(tokenCall.form?.get("assertion") ?? "").scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);
    const [insertCall] = computeCalls(calls);
    expect(insertCall.method).toBe("POST");
    expect(insertCall.url).toBe(`${GCP_PROJECT_URL}/global/firewalls`);
    expect(insertCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(insertCall.body).toEqual({
      name: "dy-cell-allow-gateway-ssh",
      network: "global/networks/dy-cell-australia-southeast1",
      direction: "INGRESS",
      allowed: [{ IPProtocol: "tcp", ports: ["22", "8000-8080"] }, { IPProtocol: "icmp" }],
      sourceRanges: ["0.0.0.0/0", "10.20.0.0/24"],
      targetTags: ["dy-gateway", "dy-web"],
    });
    // icmp carries NO ports key at all, and nothing else rides along.
    const allowed = (insertCall.body as { allowed: Array<Record<string, unknown>> }).allowed;
    expect(allowed[1]).not.toHaveProperty("ports");
    expect(insertCall.body).not.toHaveProperty("denied");
    expect(insertCall.body).not.toHaveProperty("sourceTags");
  });

  it("gcp-firewall-create: the allow-all internal rule maps protocol \"all\" to IPProtocol \"all\"", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallCreateJob({
      params: JSON.stringify({
        ...GCP_FIREWALL_PARAMS,
        ruleName: "dy-cell-allow-internal",
        allowed: [{ protocol: "all" }],
        sourceRanges: ["10.20.0.0/24"],
        targetTags: ["dy-cell-node"],
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-fw", status: "RUNNING" } }]);

    await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const [insertCall] = computeCalls(calls);
    expect((insertCall.body as { allowed: unknown }).allowed).toEqual([{ IPProtocol: "all" }]);
    expect((insertCall.body as { sourceRanges: unknown }).sourceRanges).toEqual(["10.20.0.0/24"]);
  });

  it("gcp-firewall-create: a 409 (rule already exists) is ok:true already-existed — idempotent by name", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([alreadyExists409("projects/dy-agency-proof/global/firewalls/dy-cell-allow-gateway-ssh")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({ ok: true, op: "gcp-firewall-create", ruleName: "dy-cell-allow-gateway-ssh", status: "already-existed" });
    expect(computeCalls(calls)).toHaveLength(1);
  });

  // ── hub#940: the sessions rule converges one way (legacy -> current) on a 409 ──────────

  const SESSIONS_RULE_NAME = "dy-cell-australia-southeast1-sessions-to-nodes";
  const SESSIONS_RULE_URL = `${GCP_PROJECT_URL}/global/firewalls/${SESSIONS_RULE_NAME}`;
  const CURRENT_SESSIONS_ALLOWED = [
    { protocol: "tcp", ports: ["3306", "2049", "22000-32767"] },
    { protocol: "udp", ports: ["2049"] },
  ];
  const LEGACY_SESSIONS_ALLOWED = [
    { protocol: "tcp", ports: ["3306", "2049"] },
    { protocol: "udp", ports: ["2049"] },
  ];
  function sessionsRuleJob(allowed: unknown): DispatchJob {
    return gcpFirewallCreateJob({
      params: JSON.stringify({
        project: "dy-agency-proof",
        networkName: "dy-cell-australia-southeast1",
        ruleName: SESSIONS_RULE_NAME,
        allowed,
        sourceRanges: ["10.20.128.0/17"],
        targetTags: ["dy-cell-australia-southeast1-node"],
      }),
    });
  }
  /** What firewalls.get answers for the sessions rule, with Google's `IPProtocol` spelling. */
  function liveSessionsRule(allowed: Array<{ protocol: string; ports?: string[] }>, overrides: Record<string, unknown> = {}) {
    return {
      body: {
        name: SESSIONS_RULE_NAME,
        network: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1",
        direction: "INGRESS",
        priority: 1000,
        allowed: allowed.map((entry) => ({ IPProtocol: entry.protocol, ports: entry.ports })),
        sourceRanges: ["10.20.128.0/17"],
        targetTags: ["dy-cell-australia-southeast1-node"],
        ...overrides,
      },
    };
  }
  const SESSIONS_409 = alreadyExists409(`projects/dy-agency-proof/global/firewalls/${SESSIONS_RULE_NAME}`);

  it("gcp-firewall-create (hub#940): a live LEGACY sessions rule and a CURRENT request -> PATCH the allowed list, wait, report success", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sessionsRuleJob(CURRENT_SESSIONS_ALLOWED);
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      SESSIONS_409,
      liveSessionsRule(LEGACY_SESSIONS_ALLOWED),
      { body: { name: "operation-fw-patch", status: "RUNNING", operationType: "patch" } },
      { body: { name: "operation-fw-patch", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-firewall-create",
      ruleName: SESSIONS_RULE_NAME,
      status: "already-existed",
      allowedUpdated: true,
    });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    const [insertCall, readCall, patchCall, waitCall] = computeCalls(calls);
    expect(insertCall.method).toBe("POST");
    expect(insertCall.url).toBe(`${GCP_PROJECT_URL}/global/firewalls`);
    expect(readCall.method).toBe("GET");
    expect(readCall.url).toBe(SESSIONS_RULE_URL);
    expect(patchCall.method).toBe("PATCH");
    expect(patchCall.url).toBe(SESSIONS_RULE_URL);
    expect(patchCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    // Only the allowed list changes; the network, sources and targets are left as they are.
    expect(patchCall.body).toEqual({
      allowed: [
        { IPProtocol: "tcp", ports: ["3306", "2049", "22000-32767"] },
        { IPProtocol: "udp", ports: ["2049"] },
      ],
    });
    expect(waitCall.method).toBe("POST");
    expect(waitCall.url).toBe(`${GCP_PROJECT_URL}/global/operations/operation-fw-patch/wait`);
    expect(computeCalls(calls)).toHaveLength(4);
  });

  it("gcp-firewall-create (hub#940): a failed PATCH or a failed wait is ok:false (the converge is not reported as done)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const denied = sessionsRuleJob(CURRENT_SESSIONS_ALLOWED);
    mockGcpApiQueue([SESSIONS_409, liveSessionsRule(LEGACY_SESSIONS_ALLOWED), denied403("compute.firewalls.update")]);
    const deniedResponse = await worker.fetch(
      actuateRequest({ job: denied, signature: await signAsApp(denied, privateKey) }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    const deniedBody = (await deniedResponse.json()) as { ok: boolean; detail: string };
    expect(deniedBody.ok).toBe(false);
    expect(deniedBody.detail).toMatch(/denied the firewall rule "dy-cell-australia-southeast1-sessions-to-nodes" update \(HTTP 403\)/);
    expect(deniedBody.detail).toMatch(/compute\.firewalls\.update/);
    vi.restoreAllMocks();

    const failedWait = sessionsRuleJob(CURRENT_SESSIONS_ALLOWED);
    mockGcpApiQueue([
      SESSIONS_409,
      liveSessionsRule(LEGACY_SESSIONS_ALLOWED),
      { body: { name: "operation-fw-patch", status: "RUNNING" } },
      { body: { name: "operation-fw-patch", status: "DONE", error: { errors: [{ code: "INVALID_USAGE", message: "bad patch" }] } } },
    ]);
    const failedWaitResponse = await worker.fetch(
      actuateRequest({ job: failedWait, signature: await signAsApp(failedWait, privateKey) }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }),
    );
    const failedWaitBody = (await failedWaitResponse.json()) as { ok: boolean; detail: string };
    expect(failedWaitBody.ok).toBe(false);
    expect(failedWaitBody.detail).toMatch(/update operation failed/);
  });

  it("gcp-firewall-create (hub#940): a live CURRENT sessions rule and a LEGACY request is a no-op — the Redis ports are never stripped", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sessionsRuleJob(LEGACY_SESSIONS_ALLOWED);
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([SESSIONS_409]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({ ok: true, op: "gcp-firewall-create", ruleName: SESSIONS_RULE_NAME, status: "already-existed" });
    // A legacy request never reads or writes the live rule: only the insert ran.
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-firewall-create (hub#940): a live CURRENT sessions rule and a CURRENT request is a no-op (read, no write)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sessionsRuleJob(CURRENT_SESSIONS_ALLOWED);
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([SESSIONS_409, liveSessionsRule(CURRENT_SESSIONS_ALLOWED)]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({ ok: true, op: "gcp-firewall-create", ruleName: SESSIONS_RULE_NAME, status: "already-existed" });
    expect(computeCalls(calls).map((call) => call.method)).toEqual(["POST", "GET"]);
  });

  it("gcp-firewall-create (hub#940): a live sessions rule that matches NEITHER shape is a no-op — a foreign rule is never overwritten", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const foreignBodies = [
      liveSessionsRule([{ protocol: "tcp", ports: ["3306"] }]),
      liveSessionsRule([{ protocol: "all" }]),
      liveSessionsRule(LEGACY_SESSIONS_ALLOWED, { sourceRanges: ["0.0.0.0/0"] }),
      liveSessionsRule(LEGACY_SESSIONS_ALLOWED, { targetTags: ["dy-gateway"] }),
      liveSessionsRule(LEGACY_SESSIONS_ALLOWED, { network: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/default" }),
      liveSessionsRule(LEGACY_SESSIONS_ALLOWED, { sourceServiceAccounts: ["someone@dy-agency-proof.iam.gserviceaccount.com"] }),
    ];
    for (const foreignBody of foreignBodies) {
      const job = sessionsRuleJob(CURRENT_SESSIONS_ALLOWED);
      const signature = await signAsApp(job, privateKey);
      const calls = mockGcpApiQueue([SESSIONS_409, foreignBody]);

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(await response.json()).toEqual({ ok: true, op: "gcp-firewall-create", ruleName: SESSIONS_RULE_NAME, status: "already-existed" });
      expect(computeCalls(calls).map((call) => call.method)).toEqual(["POST", "GET"]);
      vi.restoreAllMocks();
    }
  });

  it("gcp-firewall-create (hub#940): a 409 on any OTHER rule name keeps the plain no-op, even with the current sessions ports", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallCreateJob({
      params: JSON.stringify({
        project: "dy-agency-proof",
        networkName: "dy-cell-australia-southeast1",
        ruleName: "dy-cell-australia-southeast1-run-to-nodes",
        allowed: CURRENT_SESSIONS_ALLOWED,
        sourceRanges: ["10.20.4.0/24"],
        targetTags: ["dy-cell-australia-southeast1-node"],
      }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([alreadyExists409("projects/dy-agency-proof/global/firewalls/dy-cell-australia-southeast1-run-to-nodes")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-firewall-create",
      ruleName: "dy-cell-australia-southeast1-run-to-nodes",
      status: "already-existed",
    });
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-firewall-create (hub#940): a NEW sessions rule is a plain insert with the current shape (no read, no patch)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = sessionsRuleJob(CURRENT_SESSIONS_ALLOWED);
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-fw", status: "RUNNING" } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({ ok: true, op: "gcp-firewall-create", ruleName: SESSIONS_RULE_NAME, status: "created" });
    const [insertCall] = computeCalls(calls);
    expect((insertCall.body as { allowed: unknown }).allowed).toEqual([
      { IPProtocol: "tcp", ports: ["3306", "2049", "22000-32767"] },
      { IPProtocol: "udp", ports: ["2049"] },
    ]);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-firewall-create: a 403 is a TERMINAL ok:false naming the permission, token not echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([denied403("compute.firewalls.create")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; ruleName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-firewall-create");
    expect(body.ruleName).toBe("dy-cell-allow-gateway-ssh");
    expect(body.detail).toMatch(/denied the firewall rule "dy-cell-allow-gateway-ssh" create \(HTTP 403\)/);
    expect(body.detail).toMatch(/roles\/compute\.securityAdmin/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("gcp-firewall-create: REJECTS a project that is not the SA key's own project — ZERO GCP calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-should-not-happen", status: "RUNNING" } }]);
    const otherProjectKey = await makeServiceAccountKey("some-other-project");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-firewall-create");
    expect(body.detail).toMatch(/own project/);
    expect(calls).toHaveLength(0);
  });

  it("gcp-firewall-create: ports on icmp (or an empty targetTags) is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const [overrides, expected] of [
      [{ allowed: [{ protocol: "icmp", ports: ["22"] }] }, /ports apply to tcp\/udp only/],
      [{ targetTags: [] }, /^targetTags must be an array of 1-256/],
    ] as Array<[Record<string, unknown>, RegExp]>) {
      const job = gcpFirewallCreateJob({ params: JSON.stringify({ ...GCP_FIREWALL_PARAMS, ...overrides }) });
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      const body = (await response.json()) as { reason: string };
      expect(body.reason).toMatch(expected);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  // ── gcp-address-create through the registry ──────────────────────────────────────────
  // addresses.insert (EXTERNAL, regional) then addresses.get to read the reserved IP back.

  it("gcp-address-create: reserves an EXTERNAL regional address, reads it back, and returns the IP — agency SA only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-addr", status: "RUNNING", operationType: "insert" } }, // addresses.insert
      { body: { name: "dy-cell-gateway-ip", address: "35.244.66.16", status: "RESERVED", addressType: "EXTERNAL" } }, // addresses.get
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-address-create",
      addressName: "dy-cell-gateway-ip",
      address: "35.244.66.16",
      status: "created",
    });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    const [tokenCall] = calls;
    expect(jwtClaimsOf(tokenCall.form?.get("assertion") ?? "").scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);
    const [insertCall, getCall] = computeCalls(calls);
    expect(insertCall.method).toBe("POST");
    expect(insertCall.url).toBe(`${GCP_REGION_URL}/addresses`);
    expect(insertCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(insertCall.body).toEqual({ name: "dy-cell-gateway-ip", addressType: "EXTERNAL" });
    expect(getCall.method).toBe("GET");
    expect(getCall.url).toBe(`${GCP_REGION_URL}/addresses/dy-cell-gateway-ip`);
    expect(getCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(getCall.body).toBeUndefined();
  });

  it("gcp-address-create: a 409 (already reserved) reads the EXISTING reservation back — ok:true already-existed with its IP", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      alreadyExists409("projects/dy-agency-proof/regions/australia-southeast1/addresses/dy-cell-gateway-ip"),
      { body: { name: "dy-cell-gateway-ip", address: "35.244.66.16", status: "IN_USE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-address-create",
      addressName: "dy-cell-gateway-ip",
      address: "35.244.66.16",
      status: "already-existed",
    });
    expect(computeCalls(calls).map((call) => call.method)).toEqual(["POST", "GET"]);
  });

  it("gcp-address-create: an IP not yet assigned (RESERVING without `address`, or a 404 before it is visible) is ok:true with address null", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const getReply of [
      { body: { name: "dy-cell-gateway-ip", status: "RESERVING" } },
      { status: 404, body: { error: { code: 404, message: "The resource 'projects/dy-agency-proof/regions/australia-southeast1/addresses/dy-cell-gateway-ip' was not found" } } },
    ]) {
      const job = gcpAddressCreateJob();
      const signature = await signAsApp(job, privateKey);
      mockGcpApiQueue([{ body: { name: "operation-addr", status: "RUNNING" } }, getReply]);

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(await response.json()).toEqual({
        ok: true,
        op: "gcp-address-create",
        addressName: "dy-cell-gateway-ip",
        address: null,
        status: "created",
      });
      vi.restoreAllMocks();
    }
  });

  it("gcp-address-create: a read-back failure other than not-yet-visible (e.g. 403 on get) is ok:false — the reservation stands, a re-run re-reads", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressCreateJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([{ body: { name: "operation-addr", status: "RUNNING" } }, denied403("compute.addresses.get")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; addressName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.addressName).toBe("dy-cell-gateway-ip");
    expect(body.detail).toMatch(/was reserved but reading it back failed with HTTP 403/);
    expect(body.detail).toContain("Required 'compute.addresses.get' permission");
  });

  it("gcp-address-create: a 403 on the insert is a TERMINAL ok:false and NO read-back follows", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([denied403("compute.addresses.create")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-address-create");
    expect(body.detail).toMatch(/denied the address "dy-cell-gateway-ip" create \(HTTP 403\)/);
    expect(body.detail).toMatch(/roles\/compute\.networkAdmin/);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-address-create: REJECTS a project that is not the SA key's own project — ZERO GCP calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-should-not-happen", status: "RUNNING" } }]);
    const otherProjectKey = await makeServiceAccountKey("some-other-project");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-address-create");
    expect(body.detail).toMatch(/own project/);
    expect(calls).toHaveLength(0);
  });

  it("gcp-address-create: a zone in place of the region is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressCreateJob({ params: JSON.stringify({ ...GCP_ADDRESS_PARAMS, region: "australia-southeast1-a" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(400);
    const body = (await response.json()) as { reason: string };
    expect(body.reason).toMatch(/^region must be/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── gcp-router-nat-create through the registry ───────────────────────────────────────
  // routers.insert (ONE router with the NAT inline) -> WAIT for its regional operation. The NAT is the
  // private VMs' only egress, so "created" must mean it EXISTS (the same wait contract as the network).

  it("gcp-router-nat-create: POSTs ONE regional router carrying the inline NAT (AUTO_ONLY, all subnets), WAITS for it — agency SA only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterNatCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-router", status: "RUNNING", operationType: "insert" } }, // routers.insert
      { body: { name: "operation-router", status: "DONE" } }, // regionOperations.wait
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-router-nat-create",
      routerName: "dy-cell-australia-southeast1-router",
      natName: "dy-cell-australia-southeast1-nat",
      status: "created",
    });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    const [tokenCall] = calls;
    expect(jwtClaimsOf(tokenCall.form?.get("assertion") ?? "").scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);
    const [insertCall, waitCall] = computeCalls(calls);
    expect(insertCall.method).toBe("POST");
    expect(insertCall.url).toBe(`${GCP_REGION_URL}/routers`);
    expect(insertCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(insertCall.body).toEqual({
      name: "dy-cell-australia-southeast1-router",
      network: "global/networks/dy-cell-australia-southeast1",
      nats: [
        {
          name: "dy-cell-australia-southeast1-nat",
          sourceSubnetworkIpRangesToNat: "ALL_SUBNETWORKS_ALL_IP_RANGES",
          natIpAllocateOption: "AUTO_ONLY",
        },
      ],
    });
    expect(waitCall.method).toBe("POST");
    expect(waitCall.url).toBe(`${GCP_REGION_URL}/operations/operation-router/wait`);
    expect(waitCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(JSON.stringify(calls.map((call) => call.body))).not.toContain("PRIVATE KEY");
  });

  it("gcp-router-nat-create: a 409 (router already exists) is ok:true already-existed with NO wait call — idempotent by name", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterNatCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([alreadyExists409("projects/dy-agency-proof/regions/australia-southeast1/routers/dy-cell-australia-southeast1-router")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-router-nat-create",
      routerName: "dy-cell-australia-southeast1-router",
      natName: "dy-cell-australia-southeast1-nat",
      status: "already-existed",
    });
    expect(computeCalls(calls).map((call) => call.url)).toEqual([`${GCP_REGION_URL}/routers`]);
  });

  it("gcp-router-nat-create: a router operation that finishes with errors is ok:false carrying Google's message", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterNatCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-router", status: "RUNNING" } },
      { body: { name: "operation-router", status: "DONE", error: { errors: [{ code: "QUOTA_EXCEEDED", message: "Quota 'ROUTERS' exceeded." }] } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; routerName: string; natName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-router-nat-create");
    expect(body.routerName).toBe("dy-cell-australia-southeast1-router");
    expect(body.natName).toBe("dy-cell-australia-southeast1-nat");
    expect(body.detail).toMatch(/router "dy-cell-australia-southeast1-router" create operation failed: Quota 'ROUTERS' exceeded/);
    expect(computeCalls(calls)).toHaveLength(2);
  });

  it("gcp-router-nat-create: a 403 on the insert is a TERMINAL ok:false naming the permission, token not echoed, NO wait", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterNatCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([denied403("compute.routers.create")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-router-nat-create");
    expect(body.detail).toMatch(/denied the router "dy-cell-australia-southeast1-router" create \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.routers.create' permission");
    expect(body.detail).toMatch(/roles\/compute\.networkAdmin/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-router-nat-create: REJECTS a project that is not the SA key's own project — no token minted, ZERO GCP calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterNatCreateJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "operation-should-not-happen", status: "RUNNING" } }]);
    const otherProjectKey = await makeServiceAccountKey("some-other-project");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-router-nat-create");
    expect(body.detail).toMatch(/does not match the service-account key's own project \("some-other-project"\)/);
    expect(calls).toHaveLength(0);
  });

  it("gcp-router-nat-create: a zone in place of the region (or a URL as networkName) is 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const [overrides, expected] of [
      [{ region: "australia-southeast1-a" }, /^region must be/],
      [{ networkName: "global/networks/dy-cell-australia-southeast1" }, /^networkName must be/],
    ] as Array<[Record<string, unknown>, RegExp]>) {
      const job = gcpRouterNatCreateJob({ params: JSON.stringify({ ...GCP_ROUTER_NAT_PARAMS, ...overrides }) });
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      const body = (await response.json()) as { reason: string };
      expect(body.reason).toMatch(expected);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  it("gcp-router-nat-create: reports a clean failure and touches NO API when GCP_SERVICE_ACCOUNT_KEY is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterNatCreateJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/GCP_SERVICE_ACCOUNT_KEY is not configured/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── planning/49 Phase 1: gcp-instance-get through the registry ───────────────────────
  // It reads ONE node's in-VPC private IPv4: the fact nothing else records, and the one a
  // Direct-VPC-egress Cloud Run service cannot do without (it does not join internal DNS).

  it("gcp-instance-get: GETs the instance and reports its first interface's networkIP + status", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceGetJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      {
        body: {
          name: "dy-file-australia-southeast1-1",
          status: "RUNNING",
          lastStartTimestamp: "2026-10-17T03:05:12.345-07:00",
          machineType: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/zones/australia-southeast1-a/machineTypes/e2-standard-2",
          networkInterfaces: [
            {
              networkIP: "10.20.0.4",
              name: "nic0",
              network: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1",
            },
          ],
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body).toEqual({
      ok: true,
      op: "gcp-instance-get",
      instanceName: "dy-file-australia-southeast1-1",
      found: true,
      privateIp: "10.20.0.4",
      network: "dy-cell-australia-southeast1",
      status: "RUNNING",
      // No serviceAccounts field in Google's answer = the VM runs as no account (hub#58 finding 4).
      serviceAccounts: [],
      // planning/47: no metadata in Google's answer = no fingerprint and no startup-script reported.
      metadata: { fingerprint: null, otherBootKeys: [], startupScript: null },
      // No accessConfigs in the answer = no external IP.
      externalIp: null,
      // planning/47 review N1: Google's RFC 3339 lastStartTimestamp, passed through as it is.
      lastStartTimestamp: "2026-10-17T03:05:12.345-07:00",
      // Only the short name of Google's machineType URL, never the URL itself.
      machineType: "e2-standard-2",
      // No tags field in Google's answer = the VM has no network tags (hub#1253).
      tags: [],
    });

    const [getCall] = computeCalls(calls);
    expect(getCall.method).toBe("GET");
    expect(getCall.url).toBe(`${GCP_PROJECT_URL}/zones/australia-southeast1-a/instances/dy-file-australia-southeast1-1`);
    expect(getCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(getCall.body).toBeUndefined();
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("gcp-instance-get: a MISSING instance is ok:true found:false with nulls, not a failure", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instance-get",
      instanceName: "dy-file-australia-southeast1-1",
      found: false,
      privateIp: null,
      network: null,
      status: null,
      serviceAccounts: null,
      metadata: null,
      externalIp: null,
      lastStartTimestamp: null,
      machineType: null,
      tags: null,
    });
  });

  it("gcp-instance-get: an instance with NO usable interface address reports privateIp null (never a blank string)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const networkInterfaces of [[], [{ networkIP: "" }], [{ name: "nic0" }]]) {
      const job = gcpInstanceGetJob();
      const signature = await signAsApp(job, privateKey);
      mockGcpApiQueue([{ body: { name: "dy-file-australia-southeast1-1", status: "TERMINATED", networkInterfaces } }]);

      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(await response.json()).toEqual({
        ok: true,
        op: "gcp-instance-get",
        instanceName: "dy-file-australia-southeast1-1",
        found: true,
        privateIp: null,
        network: null,
        status: "TERMINATED",
        serviceAccounts: [],
        metadata: { fingerprint: null, otherBootKeys: [], startupScript: null },
        externalIp: null,
        // No lastStartTimestamp in Google's answer (a TERMINATED VM that never started) = null.
        lastStartTimestamp: null,
        // No machineType in Google's answer = null.
        machineType: null,
        tags: [],
      });
      vi.restoreAllMocks();
    }
  });

  it("gcp-instance-get: reports the service accounts the VM runs as, and null for a shape it does not understand (hub#58 finding 4)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const cases: Array<{ serviceAccounts: unknown; expected: string[] | null }> = [
      {
        serviceAccounts: [{ email: "123456789-compute@developer.gserviceaccount.com", scopes: ["https://www.googleapis.com/auth/cloud-platform"] }],
        expected: ["123456789-compute@developer.gserviceaccount.com"],
      },
      { serviceAccounts: "not-an-array", expected: null },
      { serviceAccounts: [{ scopes: [] }], expected: null },
      { serviceAccounts: [{ email: "NOT AN EMAIL" }], expected: null },
    ];
    for (const { serviceAccounts, expected } of cases) {
      const job = gcpInstanceGetJob();
      const signature = await signAsApp(job, privateKey);
      mockGcpApiQueue([{ body: { name: "dy-file-australia-southeast1-1", status: "RUNNING", networkInterfaces: [], serviceAccounts } }]);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      const body = (await response.json()) as { ok: boolean; serviceAccounts: string[] | null };
      expect(body.ok).toBe(true);
      expect(body.serviceAccounts).toEqual(expected);
      vi.restoreAllMocks();
    }
  });

  it("gcp-instance-get: reports the network tags in Google's order, [] for none, and null for a shape it does not understand (hub#1253)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const cases: Array<{ tags: unknown; expected: string[] | null }> = [
      { tags: { items: ["example-cell-node", "example-public-ssh"], fingerprint: "abc=" }, expected: ["example-cell-node", "example-public-ssh"] },
      { tags: undefined, expected: [] },
      { tags: { fingerprint: "abc=" }, expected: [] },
      { tags: { items: [] }, expected: [] },
      { tags: "not-an-object", expected: null },
      { tags: ["example-cell-node"], expected: null },
      { tags: { items: "example-cell-node" }, expected: null },
      { tags: { items: [7] }, expected: null },
      { tags: { items: ["Not A Tag"] }, expected: null },
    ];
    for (const { tags, expected } of cases) {
      const job = gcpInstanceGetJob();
      const signature = await signAsApp(job, privateKey);
      mockGcpApiQueue([{ body: { name: "dy-file-australia-southeast1-1", status: "RUNNING", networkInterfaces: [], tags } }]);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      const body = (await response.json()) as { ok: boolean; tags: string[] | null };
      expect(body.ok).toBe(true);
      expect(body.tags).toEqual(expected);
      vi.restoreAllMocks();
    }
  });

  it("gcp-instance-get: a 403 is ok:false naming the read permission, token not echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([denied403("compute.instances.get")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-get");
    expect(body.detail).toMatch(/compute\.instances\.get/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("gcp-instance-get: pinned to the SA key's OWN project, with NO Google call for another project", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceGetJob({ params: JSON.stringify({ ...GCP_INSTANCE_GET_PARAMS, project: "some-other-project" }) });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/does not match the service-account key's own project/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── planning/49 Phase 2 through the registry: subnet, Cloud Run service, premise probe ─────────

  /** Every non-token call the mock recorded, in order (Compute, Cloud Run and the probe URL). */
  function googleCalls<T extends { url: string }>(calls: T[]): T[] {
    return calls.filter((call) => call.url !== "https://oauth2.googleapis.com/token");
  }

  async function actuate(job: DispatchJob): Promise<Record<string, unknown>> {
    const signature = await signAsApp(job, privateKey);
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    return (await response.json()) as Record<string, unknown>;
  }

  const CLOUD_RUN_SERVICES_URL = "https://run.googleapis.com/v2/projects/dy-agency-proof/locations/australia-southeast1/services";
  const CLOUD_RUN_OPERATION = "projects/dy-agency-proof/locations/australia-southeast1/operations/op-123";
  const PROBE_URI = "https://dy-run-probe-abc123xyz-ts.a.run.app";
  const PROBE_DETERMINISTIC_URL = "https://dy-run-probe-123456789012.australia-southeast1.run.app";
  const MANAGED_LABELS = { "managed-by": "doubleyoup" };
  const DEPLOYED_TARGETS = [
    { ip: "10.20.0.4", port: "2049" },
    { ip: "10.20.0.2", port: "3306" },
  ];
  /** A settled service as Cloud Run returns it on read-back, carrying the probe targets it was deployed with. */
  function settledService(name: string, extra: Record<string, unknown> = {}) {
    return {
      name: `projects/dy-agency-proof/locations/australia-southeast1/services/${name}`,
      template: { containers: [{ env: [{ name: "DY_PROBE_TARGETS", value: JSON.stringify(DEPLOYED_TARGETS) }] }] },
      uri: PROBE_URI,
      urls: [PROBE_URI, PROBE_DETERMINISTIC_URL],
      labels: MANAGED_LABELS,
      reconciling: false,
      latestCreatedRevision: `projects/dy-agency-proof/locations/australia-southeast1/services/${name}/revisions/${name}-00001-abc`,
      terminalCondition: { type: "Ready", state: "CONDITION_SUCCEEDED" },
      ...extra,
    };
  }

  it("gcp-subnet-create: inserts the PINNED subnet project-relative and WAITS for the operation", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: { name: "op-subnet-1", status: "RUNNING" } }, { body: { status: "DONE" } }]);

    const body = await actuate(planning49Job("gcp-subnet-create", GCP_SUBNET_CREATE_PARAMS, "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"));
    expect(body).toEqual({ ok: true, op: "gcp-subnet-create", subnetName: "dy-cell-australia-southeast1-run", status: "created" });

    const [insert, wait] = googleCalls(calls);
    expect(insert.method).toBe("POST");
    expect(insert.url).toBe(`${GCP_REGION_URL}/subnetworks`);
    expect(insert.body).toEqual({
      name: "dy-cell-australia-southeast1-run",
      network: "global/networks/dy-cell-australia-southeast1",
      ipCidrRange: "10.20.4.0/24",
      region: "regions/australia-southeast1",
    });
    expect(wait.url).toBe(`${GCP_REGION_URL}/operations/op-subnet-1/wait`);
  });

  it("gcp-subnet-create: a re-run of an existing subnet is already-existed, with nothing waited on", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([alreadyExists409("dy-cell-australia-southeast1-run")]);
    const body = await actuate(planning49Job("gcp-subnet-create", GCP_SUBNET_CREATE_PARAMS, "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"));
    expect(body).toEqual({ ok: true, op: "gcp-subnet-create", subnetName: "dy-cell-australia-southeast1-run", status: "already-existed" });
    expect(googleCalls(calls)).toHaveLength(1);
  });

  it("gcp-subnet-get: reports found + the primary range; a 404 is a clean found:false", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: { name: "dy-cell-australia-southeast1-run", ipCidrRange: "10.20.4.0/24" } }]);
    expect(await actuate(planning49Job("gcp-subnet-get", GCP_SUBNET_REF_PARAMS, "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"))).toEqual({
      ok: true,
      op: "gcp-subnet-get",
      subnetName: "dy-cell-australia-southeast1-run",
      found: true,
      ipCidrRange: "10.20.4.0/24",
    });
    expect(googleCalls(calls)[0]?.url).toBe(`${GCP_REGION_URL}/subnetworks/dy-cell-australia-southeast1-run`);
    vi.restoreAllMocks();

    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    expect(await actuate(planning49Job("gcp-subnet-get", GCP_SUBNET_REF_PARAMS, "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5"))).toEqual({
      ok: true,
      op: "gcp-subnet-get",
      subnetName: "dy-cell-australia-southeast1-run",
      found: false,
      ipCidrRange: null,
    });
  });

  it("gcp-subnet-delete: DELETEs the regional Run subnet and WAITS; a 404 is already-absent", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: { name: "op-del-1", status: "RUNNING" } }, { body: { status: "DONE" } }]);
    expect(await actuate(planning49Job("gcp-subnet-delete", GCP_SUBNET_REF_PARAMS, "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6"))).toEqual({
      ok: true,
      op: "gcp-subnet-delete",
      subnetName: "dy-cell-australia-southeast1-run",
      status: "deleted",
    });
    const [deleteCall, waitCall] = googleCalls(calls);
    expect(deleteCall.method).toBe("DELETE");
    expect(deleteCall.url).toBe(`${GCP_REGION_URL}/subnetworks/dy-cell-australia-southeast1-run`);
    expect(waitCall.url).toBe(`${GCP_REGION_URL}/operations/op-del-1/wait`);
    vi.restoreAllMocks();

    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    expect(await actuate(planning49Job("gcp-subnet-delete", GCP_SUBNET_REF_PARAMS, "d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7"))).toMatchObject({
      ok: true,
      status: "already-absent",
    });
  });

  it("gcp-subnet-delete: Google's resourceInUse is ok:false with inUse:true and a retry-later detail (review L4)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const message = "The subnetwork resource is already being used by 'projects/dy-agency-proof/regions/australia-southeast1/addresses/serverless-ipv4-1'";
    mockGcpApiQueue([{ status: 400, body: { error: { code: 400, message, errors: [{ reason: "resourceInUseByAnotherResource", message }] } } }]);
    const body = await actuate(planning49Job("gcp-subnet-delete", GCP_SUBNET_REF_PARAMS, "d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8"));
    expect(body.ok).toBe(false);
    expect(body.inUse).toBe(true);
    expect(body.detail).toMatch(/Re-run later/);
    vi.restoreAllMocks();

    // Any OTHER failure is inUse:false.
    mockGcpApiQueue([denied403("compute.subnetworks.delete")]);
    const denied = await actuate(planning49Job("gcp-subnet-delete", GCP_SUBNET_REF_PARAMS, "d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9"));
    expect(denied.ok).toBe(false);
    expect(denied.inUse).toBe(false);
  });

  it("gcp-subnet-delete: a signed job naming the cell's NODE subnet is refused BEFORE any Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = planning49Job("gcp-subnet-delete", { ...GCP_SUBNET_REF_PARAMS, subnetName: "dy-cell-australia-southeast1-subnet" }, "dadadadadadadadadadadadadadadada");
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── hub#93 through the registry: per-site subnets, the subnet list, the session bind ─────────────

  const SITE_SUBNET_PARAMS = { project: "dy-agency-proof", region: "australia-southeast1", slot: 7, siteSlug: "docs-892769" };
  const SITE_SUBNET_NAME = "dy-cell-australia-southeast1-run-s007";
  const SITE_SUBNET_RANGE = "10.20.135.0/24";
  const SITE_SUBNET_DESCRIPTION = "doubleyoup site subnet: docs-892769";
  const SITE_SUBNET_NETWORK = "dy-cell-australia-southeast1";
  /** Compute answers a subnet's network as a full resource URL; the Worker compares its last segment. */
  const SITE_SUBNET_NETWORK_URL = `https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/${SITE_SUBNET_NETWORK}`;
  /** What a site subnet reads back as: on the saga network, with this site's range and description. */
  const SITE_SUBNET_READ = { name: SITE_SUBNET_NAME, network: SITE_SUBNET_NETWORK_URL, ipCidrRange: SITE_SUBNET_RANGE, description: SITE_SUBNET_DESCRIPTION };
  /** The echo every site-form subnet result carries (planning/49 Phase 3). */
  const SITE_SUBNET_ECHO = { network: SITE_SUBNET_NETWORK, subnet: SITE_SUBNET_NAME };

  it("gcp-subnet-create SITE form: inserts the DERIVED name, range and description on the cell's VPC, and WAITS", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: { name: "op-site-1", status: "RUNNING" } }, { body: { status: "DONE" } }]);
    const body = await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0"));
    expect(body).toEqual({ ok: true, op: "gcp-subnet-create", subnetName: SITE_SUBNET_NAME, status: "created", ...SITE_SUBNET_ECHO });
    const [insert, wait] = googleCalls(calls);
    expect(insert.method).toBe("POST");
    expect(insert.url).toBe(`${GCP_REGION_URL}/subnetworks`);
    expect(insert.body).toEqual({
      name: SITE_SUBNET_NAME,
      network: "global/networks/dy-cell-australia-southeast1",
      ipCidrRange: SITE_SUBNET_RANGE,
      region: "regions/australia-southeast1",
      description: SITE_SUBNET_DESCRIPTION,
    });
    expect(wait.url).toBe(`${GCP_REGION_URL}/operations/op-site-1/wait`);
  });

  it("gcp-subnet-create SITE form: a 409 is success ONLY when the read-back is this site's range AND description", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGcpApiQueue([alreadyExists409(SITE_SUBNET_NAME), { body: SITE_SUBNET_READ }]);
    expect(await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"))).toEqual({
      ok: true,
      op: "gcp-subnet-create",
      subnetName: SITE_SUBNET_NAME,
      status: "already-existed",
      ...SITE_SUBNET_ECHO,
    });
    vi.restoreAllMocks();

    // Another site's description on the same name: a conflict, never adopted.
    mockGcpApiQueue([alreadyExists409(SITE_SUBNET_NAME), { body: { ...SITE_SUBNET_READ, description: "doubleyoup site subnet: geelongns" } }]);
    const conflict = await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"));
    expect(conflict.ok).toBe(false);
    expect(conflict.outcome).toBe("conflict");
    expect(conflict.detail).toMatch(/not this site's subnet/);
    expect(conflict).toMatchObject(SITE_SUBNET_ECHO);
  });

  it("gcp-subnet-create SITE form: every failure says refused (definite) or unknown, for the slot release rule (M5)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    // A 4xx (here a quota refusal) is DEFINITE: no subnet was made.
    mockGcpApiQueue([{ status: 403, body: { error: { code: 403, message: "Quota 'SUBNETWORKS' exceeded. Limit: 100.0 globally." } } }]);
    const refused = await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3"));
    expect(refused).toMatchObject({ ok: false, outcome: "refused" });
    vi.restoreAllMocks();

    // A 5xx may or may not have created it: UNKNOWN.
    mockGcpApiQueue([{ status: 503, body: { error: { code: 503, message: "backend error" } } }]);
    expect(await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4"))).toMatchObject({ ok: false, outcome: "unknown" });
    vi.restoreAllMocks();

    // An accepted insert whose wait never sees DONE: UNKNOWN.
    mockGcpApiQueue([{ body: { name: "op-site-2", status: "RUNNING" } }, { body: { status: "RUNNING" } }, { body: { status: "RUNNING" } }, { body: { status: "RUNNING" } }]);
    expect(await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"))).toMatchObject({ ok: false, outcome: "unknown" });
    vi.restoreAllMocks();

    // An operation that FINISHED with errors: DEFINITE.
    mockGcpApiQueue([{ body: { name: "op-site-3", status: "RUNNING" } }, { body: { status: "DONE", error: { errors: [{ code: "IP_SPACE_OVERLAP", message: "overlaps" }] } } }]);
    expect(await actuate(planning49Job("gcp-subnet-create", SITE_SUBNET_PARAMS, "e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6"))).toMatchObject({ ok: false, outcome: "refused" });
  });

  it("gcp-subnet-get SITE form: reads the derived name and reports matchesSite (range AND description)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: SITE_SUBNET_READ }]);
    expect(await actuate(planning49Job("gcp-subnet-get", SITE_SUBNET_PARAMS, "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7"))).toEqual({
      ok: true,
      op: "gcp-subnet-get",
      subnetName: SITE_SUBNET_NAME,
      found: true,
      ipCidrRange: SITE_SUBNET_RANGE,
      description: SITE_SUBNET_DESCRIPTION,
      slot: 7,
      siteSlug: "docs-892769",
      matchesSite: true,
      ...SITE_SUBNET_ECHO,
    });
    expect(googleCalls(calls)[0]?.url).toBe(`${GCP_REGION_URL}/subnetworks/${SITE_SUBNET_NAME}`);
    vi.restoreAllMocks();

    mockGcpApiQueue([{ body: { ...SITE_SUBNET_READ, ipCidrRange: "10.20.4.0/24" } }]);
    expect(await actuate(planning49Job("gcp-subnet-get", SITE_SUBNET_PARAMS, "e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8"))).toMatchObject({ found: true, matchesSite: false });
    vi.restoreAllMocks();

    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    expect(await actuate(planning49Job("gcp-subnet-get", SITE_SUBNET_PARAMS, "e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9"))).toMatchObject({
      found: false,
      matchesSite: false,
      description: null,
      ...SITE_SUBNET_ECHO,
    });
  });

  it("gcp-subnet-delete SITE form: deletes ONLY a subnet whose description names THIS site; absent is already-absent", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([
      { body: SITE_SUBNET_READ },
      { body: { name: "op-del-site", status: "RUNNING" } },
      { body: { status: "DONE" } },
    ]);
    expect(await actuate(planning49Job("gcp-subnet-delete", SITE_SUBNET_PARAMS, "eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea"))).toEqual({
      ok: true,
      op: "gcp-subnet-delete",
      subnetName: SITE_SUBNET_NAME,
      status: "deleted",
      ...SITE_SUBNET_ECHO,
    });
    const [read, deleteCall] = googleCalls(calls);
    expect(read.method).toBe("GET");
    expect(deleteCall.method).toBe("DELETE");
    expect(deleteCall.url).toBe(`${GCP_REGION_URL}/subnetworks/${SITE_SUBNET_NAME}`);
    vi.restoreAllMocks();

    // Another site's (or no) doubleyoup description: refused, and NO delete call is made.
    for (const description of ["doubleyoup site subnet: geelongns", "doubleyoup site subnet: docs-892769-x", undefined]) {
      const refusedCalls = mockGcpApiQueue([{ body: { ...SITE_SUBNET_READ, description } }]);
      const refused = await actuate(planning49Job("gcp-subnet-delete", SITE_SUBNET_PARAMS, "ebebebebebebebebebebebebebebebeb"));
      expect(refused).toMatchObject({ ok: false, foreign: true, inUse: false, ...SITE_SUBNET_ECHO });
      expect(googleCalls(refusedCalls).filter((call) => call.method === "DELETE")).toHaveLength(0);
      vi.restoreAllMocks();
    }

    const absentCalls = mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    expect(await actuate(planning49Job("gcp-subnet-delete", SITE_SUBNET_PARAMS, "ecececececececececececececececec"))).toMatchObject({
      ok: true,
      status: "already-absent",
      ...SITE_SUBNET_ECHO,
    });
    expect(googleCalls(absentCalls)).toHaveLength(1);
  });

  it("gcp-subnets-list: filters on the DERIVED prefix, reads every page, and parses slot + site from each entry", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([
      {
        body: {
          items: [
            { name: "dy-cell-australia-southeast1-run-s000", ipCidrRange: "10.20.128.0/24", description: "doubleyoup site subnet: docs-892769", network: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1" },
          ],
          nextPageToken: "page-2",
        },
      },
      { body: { items: [{ name: "dy-cell-australia-southeast1-run-s200", ipCidrRange: "10.20.200.0/24" }] } },
    ]);
    const body = await actuate(planning49Job("gcp-subnets-list", { project: "dy-agency-proof", region: "australia-southeast1" }, "edededededededededededededededed"));
    expect(body).toEqual({
      ok: true,
      op: "gcp-subnets-list",
      // planning/49 Phase 3: the echo. The saga form lists under the saga prefix with no network filter.
      subnetPrefix: "dy-cell-australia-southeast1-run-s",
      network: null,
      subnets: [
        { name: "dy-cell-australia-southeast1-run-s000", slot: 0, ipCidrRange: "10.20.128.0/24", description: "doubleyoup site subnet: docs-892769", siteSlug: "docs-892769", network: "dy-cell-australia-southeast1" },
        // An orphan the teardown must still SEE: not a canonical slot, not a doubleyoup description.
        { name: "dy-cell-australia-southeast1-run-s200", slot: null, ipCidrRange: "10.20.200.0/24", description: null, siteSlug: null, network: null },
      ],
    });
    const [first, second] = googleCalls(calls);
    const firstUrl = new URL(first.url);
    expect(firstUrl.pathname).toBe("/compute/v1/projects/dy-agency-proof/regions/australia-southeast1/subnetworks");
    expect(firstUrl.searchParams.get("filter")).toBe('name eq "dy-cell-australia-southeast1-run-s.*"');
    expect(new URL(second.url).searchParams.get("pageToken")).toBe("page-2");
    vi.restoreAllMocks();

    mockGcpApiQueue([denied403("compute.subnetworks.list")]);
    const denied = await actuate(planning49Job("gcp-subnets-list", { project: "dy-agency-proof", region: "australia-southeast1" }, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"));
    expect(denied.ok).toBe(false);
    expect(denied.detail).toMatch(/compute\.subnetworks\.list/);
    expect(denied).toMatchObject({ subnetPrefix: "dy-cell-australia-southeast1-run-s", network: null });
  });

  it("gcp-subnets-list with the registry pair (planning/49 Phase 3): lists under THAT prefix, only on THAT network, and parses slots under it", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const networkUrl = (name: string) => `https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/${name}`;
    const calls = mockGcpApiQueue([
      {
        body: {
          items: [
            { name: "dy-subnet-run-syd-s000", ipCidrRange: "10.20.128.0/24", description: "doubleyoup site subnet: docs", network: networkUrl("dy-vpc") },
            // Same prefix, ANOTHER network: left out.
            { name: "dy-subnet-run-syd-s001", ipCidrRange: "10.20.129.0/24", description: "doubleyoup site subnet: other", network: networkUrl("default") },
            // No network at all: left out (it cannot be shown to be on dy-vpc).
            { name: "dy-subnet-run-syd-s002", ipCidrRange: "10.20.130.0/24" },
            // An orphan on the right network with a non-canonical suffix: still listed, slot null.
            { name: "dy-subnet-run-syd-s200", ipCidrRange: "10.20.200.0/24", network: networkUrl("dy-vpc") },
            // A name outside the prefix (the server filter should not return it): re-checked and left out.
            { name: "dy-subnet-syd", ipCidrRange: "10.20.0.0/24", network: networkUrl("dy-vpc") },
          ],
        },
      },
    ]);
    const params = { project: "dy-agency-proof", region: "australia-southeast1", network: "dy-vpc", subnetPrefix: "dy-subnet-run-syd-s" };
    expect(await actuate(planning49Job("gcp-subnets-list", params, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a1a1"))).toEqual({
      ok: true,
      op: "gcp-subnets-list",
      subnetPrefix: "dy-subnet-run-syd-s",
      network: "dy-vpc",
      subnets: [
        { name: "dy-subnet-run-syd-s000", slot: 0, ipCidrRange: "10.20.128.0/24", description: "doubleyoup site subnet: docs", siteSlug: "docs", network: "dy-vpc" },
        { name: "dy-subnet-run-syd-s200", slot: null, ipCidrRange: "10.20.200.0/24", description: null, siteSlug: null, network: "dy-vpc" },
      ],
    });
    expect(new URL(googleCalls(calls)[0].url).searchParams.get("filter")).toBe('name eq "dy-subnet-run-syd-s.*"');
  });

  it("gcp-project-quota-get: reads projects.get and reports the ONE SUBNETWORKS entry's usage and limit", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([
      {
        body: {
          name: "dy-agency-proof",
          quotas: [
            { metric: "FIREWALLS", limit: 100, usage: 9 },
            { metric: "SUBNETWORKS", limit: 100, usage: 3 },
            { metric: "NETWORKS", limit: 5, usage: 2 },
          ],
        },
      },
    ]);
    const body = await actuate(planning49Job("gcp-project-quota-get", { project: "dy-agency-proof" }, "c0ffee00c0ffee00c0ffee00c0ffee00"));
    expect(body).toEqual({ ok: true, op: "gcp-project-quota-get", project: "dy-agency-proof", metric: "SUBNETWORKS", usage: 3, limit: 100 });
    const [read] = googleCalls(calls);
    expect(read.method).toBe("GET");
    expect(read.url).toBe(GCP_PROJECT_URL);
    expect(read.auth).toMatch(/^Bearer /);
  });

  it("gcp-project-quota-get: fails CLOSED on a missing, repeated or malformed SUBNETWORKS entry, and on a denied read", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const badQuotaLists: unknown[] = [
      undefined,
      [],
      [{ metric: "FIREWALLS", limit: 100, usage: 9 }],
      [
        { metric: "SUBNETWORKS", limit: 100, usage: 3 },
        { metric: "SUBNETWORKS", limit: 100, usage: 4 },
      ],
      [{ metric: "SUBNETWORKS", limit: 100.5, usage: 3 }],
      [{ metric: "SUBNETWORKS", limit: 100, usage: -1 }],
      [{ metric: "SUBNETWORKS", limit: "100", usage: 3 }],
      [{ metric: "SUBNETWORKS", limit: 100 }],
    ];
    let nonceIndex = 0;
    for (const quotas of badQuotaLists) {
      nonceIndex += 1;
      mockGcpApiQueue([{ body: { name: "dy-agency-proof", quotas } }]);
      // A fresh 32-hex-digit nonce per case: c2ffee01c2ffee01..., c2ffee02c2ffee02..., and so on.
      const nonce = `c2ffee${String(nonceIndex).padStart(2, "0")}`.repeat(4);
      const body = await actuate(planning49Job("gcp-project-quota-get", { project: "dy-agency-proof" }, nonce));
      expect(body.ok).toBe(false);
      expect(body.op).toBe("gcp-project-quota-get");
      expect(String(body.detail)).toMatch(/SUBNETWORKS/);
      vi.restoreAllMocks();
    }

    mockGcpApiQueue([denied403("compute.projects.get")]);
    const denied = await actuate(planning49Job("gcp-project-quota-get", { project: "dy-agency-proof" }, "c0ffee01c0ffee01c0ffee01c0ffee01"));
    expect(denied.ok).toBe(false);
    expect(denied.detail).toMatch(/compute\.projects\.get/);
  });

  /** A session upsert of term-docs-892769 on its own subnet (slot 7). */
  const SITE_SESSION_UPSERT_PARAMS = { ...CLOUD_RUN_SESSION_PARAMS, subnet: SITE_SUBNET_NAME, slot: 7 };

  it("cloudrun-service-upsert SESSION: reads the subnet FIRST and refuses, with NO Cloud Run call, unless it is this site's (D7)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const cases: Array<[unknown, RegExp]> = [
      [{ ...SITE_SUBNET_READ, description: "doubleyoup site subnet: geelongns" }, /does not bind it to "docs-892769"/],
      [{ ...SITE_SUBNET_READ, ipCidrRange: "10.20.4.0/24" }, /has the range 10\.20\.4\.0\/24, not 10\.20\.135\.0\/24/],
      // planning/49 Phase 3: the subnet must sit on the job's network.
      [
        { ...SITE_SUBNET_READ, network: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/default" },
        /is on the network "default", not "dy-cell-australia-southeast1"/,
      ],
      [{ ...SITE_SUBNET_READ, network: undefined }, /is on the network "\(none\)"/],
    ];
    for (const [subnetBody, expected] of cases) {
      const calls = mockGcpApiQueue([{ body: subnetBody }]);
      const body = await actuate(planning49Job("cloudrun-service-upsert", SITE_SESSION_UPSERT_PARAMS, "efefefefefefefefefefefefefefefef"));
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(expected);
      expect(googleCalls(calls).filter((call) => call.url.startsWith("https://run.googleapis.com/"))).toHaveLength(0);
      vi.restoreAllMocks();
    }
    const absentCalls = mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    const absent = await actuate(planning49Job("cloudrun-service-upsert", SITE_SESSION_UPSERT_PARAMS, "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0"));
    expect(absent.detail).toMatch(/does not exist — create the site's subnet before its session service/);
    expect(googleCalls(absentCalls)).toHaveLength(1);
  });

  it("cloudrun-service-upsert SESSION: with a bound subnet it CREATEs the service on THAT subnet", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const serviceName = "term-docs-892769";
    const calls = mockGcpApiQueue([
      { body: SITE_SUBNET_READ },
      { status: 404, body: { error: { code: 404, message: "not found" } } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: true } },
      { body: settledService(serviceName) },
    ]);
    const body = await actuate(planning49Job("cloudrun-service-upsert", SITE_SESSION_UPSERT_PARAMS, "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"));
    expect(body).toMatchObject({ ok: true, op: "cloudrun-service-upsert", serviceName, status: "created" });
    const create = googleCalls(calls).find((call) => call.method === "POST" && call.url.startsWith(CLOUD_RUN_SERVICES_URL));
    const createBody = create?.body as { labels: Record<string, string>; template: { vpcAccess: { networkInterfaces: Array<{ subnetwork: string }> } } };
    expect(createBody.template.vpcAccess.networkInterfaces).toEqual([{ network: "dy-cell-australia-southeast1", subnetwork: SITE_SUBNET_NAME }]);
    // No specLabel on the job: no dy-spec label.
    expect(createBody.labels).toEqual(MANAGED_LABELS);
  });

  // ── planning/49 Phase 3: REGISTRY names (syd: dy-vpc + dy-subnet-run-syd-s<NNN>) and the dy-spec label ──

  const REGISTRY_NETWORK = "dy-vpc";
  const REGISTRY_SUBNET = "dy-subnet-run-syd-s007";
  const REGISTRY_NETWORK_URL = `https://www.googleapis.com/compute/v1/projects/dy-agency-proof/global/networks/${REGISTRY_NETWORK}`;
  const REGISTRY_SITE_SUBNET_PARAMS = { ...SITE_SUBNET_PARAMS, network: REGISTRY_NETWORK, subnet: REGISTRY_SUBNET };
  const REGISTRY_SUBNET_READ = { ...SITE_SUBNET_READ, name: REGISTRY_SUBNET, network: REGISTRY_NETWORK_URL };
  const REGISTRY_ECHO = { network: REGISTRY_NETWORK, subnet: REGISTRY_SUBNET };

  it("gcp-subnet-create SITE form with registry names: inserts THAT name on THAT network, derived range + description, and echoes both", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: { name: "op-reg-1", status: "RUNNING" } }, { body: { status: "DONE" } }]);
    const body = await actuate(planning49Job("gcp-subnet-create", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a101"));
    expect(body).toEqual({ ok: true, op: "gcp-subnet-create", subnetName: REGISTRY_SUBNET, status: "created", ...REGISTRY_ECHO });
    const [insert] = googleCalls(calls);
    expect(insert.body).toEqual({
      name: REGISTRY_SUBNET,
      network: "global/networks/dy-vpc",
      ipCidrRange: SITE_SUBNET_RANGE,
      region: "regions/australia-southeast1",
      description: SITE_SUBNET_DESCRIPTION,
    });
    vi.restoreAllMocks();

    // A 409 whose read-back sits on ANOTHER network is a conflict, never adopted, even with this site's range and description.
    mockGcpApiQueue([alreadyExists409(REGISTRY_SUBNET), { body: { ...REGISTRY_SUBNET_READ, network: SITE_SUBNET_NETWORK_URL } }]);
    const conflict = await actuate(planning49Job("gcp-subnet-create", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a102"));
    expect(conflict).toMatchObject({ ok: false, outcome: "conflict", ...REGISTRY_ECHO });
    expect(conflict.detail).toMatch(/dy-cell-australia-southeast1/);
    expect(conflict.detail).toMatch(/dy-vpc/);
    vi.restoreAllMocks();

    // The same 409 on the RIGHT network is already-existed.
    mockGcpApiQueue([alreadyExists409(REGISTRY_SUBNET), { body: REGISTRY_SUBNET_READ }]);
    expect(await actuate(planning49Job("gcp-subnet-create", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a103"))).toEqual({
      ok: true,
      op: "gcp-subnet-create",
      subnetName: REGISTRY_SUBNET,
      status: "already-existed",
      ...REGISTRY_ECHO,
    });
  });

  it("gcp-subnet-get SITE form with registry names: reads THAT name; a subnet on another network does not match the site", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: REGISTRY_SUBNET_READ }]);
    expect(await actuate(planning49Job("gcp-subnet-get", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a104"))).toMatchObject({
      ok: true,
      subnetName: REGISTRY_SUBNET,
      found: true,
      matchesSite: true,
      ...REGISTRY_ECHO,
    });
    expect(googleCalls(calls)[0]?.url).toBe(`${GCP_REGION_URL}/subnetworks/${REGISTRY_SUBNET}`);
    vi.restoreAllMocks();

    mockGcpApiQueue([{ body: { ...REGISTRY_SUBNET_READ, network: SITE_SUBNET_NETWORK_URL } }]);
    expect(await actuate(planning49Job("gcp-subnet-get", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a105"))).toMatchObject({
      found: true,
      matchesSite: false,
      ...REGISTRY_ECHO,
    });
  });

  it("gcp-subnet-delete SITE form with registry names: deletes THAT name; one on another network is foreign and left in place", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: REGISTRY_SUBNET_READ }, { body: { name: "op-reg-del", status: "RUNNING" } }, { body: { status: "DONE" } }]);
    expect(await actuate(planning49Job("gcp-subnet-delete", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a106"))).toEqual({
      ok: true,
      op: "gcp-subnet-delete",
      subnetName: REGISTRY_SUBNET,
      status: "deleted",
      ...REGISTRY_ECHO,
    });
    expect(googleCalls(calls)[1]?.url).toBe(`${GCP_REGION_URL}/subnetworks/${REGISTRY_SUBNET}`);
    vi.restoreAllMocks();

    const foreignCalls = mockGcpApiQueue([{ body: { ...REGISTRY_SUBNET_READ, network: SITE_SUBNET_NETWORK_URL } }]);
    const foreign = await actuate(planning49Job("gcp-subnet-delete", REGISTRY_SITE_SUBNET_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a107"));
    expect(foreign).toMatchObject({ ok: false, foreign: true, inUse: false, ...REGISTRY_ECHO });
    expect(foreign.detail).toMatch(/is on the network "dy-cell-australia-southeast1", not "dy-vpc"/);
    expect(googleCalls(foreignCalls).filter((call) => call.method === "DELETE")).toHaveLength(0);
  });

  /** A session upsert of term-docs-892769 on syd-style registry names (slot 7). */
  const REGISTRY_SESSION_UPSERT_PARAMS = { ...CLOUD_RUN_SESSION_PARAMS, network: REGISTRY_NETWORK, subnet: REGISTRY_SUBNET, slot: 7 };

  it("cloudrun-service-upsert SESSION with registry names: checks THAT subnet on THAT network, deploys onto them, and writes dy-spec", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const serviceName = "term-docs-892769";
    const calls = mockGcpApiQueue([
      { body: REGISTRY_SUBNET_READ },
      { status: 404, body: { error: { code: 404, message: "not found" } } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: true } },
      { body: settledService(serviceName) },
    ]);
    const params = { ...REGISTRY_SESSION_UPSERT_PARAMS, specLabel: "v1-3f9a" };
    const body = await actuate(planning49Job("cloudrun-service-upsert", params, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a108"));
    expect(body).toMatchObject({ ok: true, serviceName, status: "created" });
    const google = googleCalls(calls);
    expect(google[0]?.url).toBe(`${GCP_REGION_URL}/subnetworks/${REGISTRY_SUBNET}`);
    const create = google.find((call) => call.method === "POST" && call.url.startsWith(CLOUD_RUN_SERVICES_URL));
    const createBody = create?.body as { labels: Record<string, string>; template: { vpcAccess: { networkInterfaces: unknown } } };
    expect(createBody.template.vpcAccess.networkInterfaces).toEqual([{ network: REGISTRY_NETWORK, subnetwork: REGISTRY_SUBNET }]);
    expect(createBody.labels).toEqual({ ...MANAGED_LABELS, "dy-spec": "v1-3f9a" });
    vi.restoreAllMocks();

    // The registry subnet on the saga network (not the job's): refused before any Cloud Run call.
    const refusedCalls = mockGcpApiQueue([{ body: { ...REGISTRY_SUBNET_READ, network: SITE_SUBNET_NETWORK_URL } }]);
    const refused = await actuate(planning49Job("cloudrun-service-upsert", params, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a109"));
    expect(refused.ok).toBe(false);
    expect(refused.detail).toMatch(/is on the network "dy-cell-australia-southeast1", not "dy-vpc"/);
    expect(googleCalls(refusedCalls).filter((call) => call.url.startsWith("https://run.googleapis.com/"))).toHaveLength(0);
  });

  it("cloudrun-service-upsert SESSION patch: dy-spec is written with a specLabel and REMOVED without one (the labels map is replaced whole)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const serviceName = "term-docs-892769";
    const existingWithSpec = settledService(serviceName, { labels: { ...MANAGED_LABELS, "dy-spec": "v0-old" } });
    const patchQueue = () => [
      { body: REGISTRY_SUBNET_READ },
      { body: existingWithSpec },
      { body: { bindings: [{ role: "roles/run.invoker", members: ["serviceAccount:agency-worker@dy-agency-proof.iam.gserviceaccount.com"] }] } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: true } },
      { body: settledService(serviceName) },
    ];

    let calls = mockGcpApiQueue(patchQueue());
    const withLabel = await actuate(planning49Job("cloudrun-service-upsert", { ...REGISTRY_SESSION_UPSERT_PARAMS, specLabel: "v1-new" }, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a10a"));
    expect(withLabel).toMatchObject({ ok: true, status: "updated" });
    let patch = googleCalls(calls).find((call) => call.method === "PATCH");
    expect((patch?.body as Record<string, unknown>).labels).toEqual({ ...MANAGED_LABELS, "dy-spec": "v1-new" });
    vi.restoreAllMocks();

    calls = mockGcpApiQueue(patchQueue());
    const withoutLabel = await actuate(planning49Job("cloudrun-service-upsert", REGISTRY_SESSION_UPSERT_PARAMS, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a10b"));
    expect(withoutLabel).toMatchObject({ ok: true, status: "updated" });
    patch = googleCalls(calls).find((call) => call.method === "PATCH");
    expect((patch?.body as Record<string, unknown>).labels).toEqual(MANAGED_LABELS);
  });

  // ── planning/49 §8 + hub#93: workers-route-upsert / workers-route-delete ─────────────────────────

  // The project is the Worker's own (the SA key fixture's project); the region names the cell.
  const ROUTE_PARAMS = { zone: "example.com", host: "term-docs-892769.example.com", project: "dy-agency-proof", region: "australia-southeast2" };
  const ROUTE_PATTERN = "term-docs-892769.example.com/*";
  const ROUTE_SCRIPT = "dy-gate-dy-agency-proof-australia-southeast2";

  /** A routed Cloudflare mock: the zone lookup, the route list, then the write. Records every call. */
  function mockWorkersRoutesApi(existingRoutes: Array<{ id: string; pattern: string; script?: string }>, writeReply: { status?: number; body: unknown }) {
    const calls: Array<{ method: string; url: string; body?: unknown; auth: string | null }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("authorization");
      calls.push({ method, url: url.toString(), body: init?.body ? JSON.parse(String(init.body)) : undefined, auth });
      if (url.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-example", name: "example.com" }] });
      }
      if (url.pathname === "/client/v4/zones/zone-example/workers/routes" && method === "GET") {
        return jsonResponse({ success: true, result: existingRoutes });
      }
      const byIdPrefix = "/client/v4/zones/zone-example/workers/routes/";
      if (url.pathname.startsWith(byIdPrefix) && method === "GET") {
        const routeId = url.pathname.slice(byIdPrefix.length);
        const found = existingRoutes.find((route) => route.id === routeId);
        if (found === undefined) {
          return jsonResponse({ success: false, errors: [{ code: 10020, message: "route not found" }] }, 404);
        }
        return jsonResponse({ success: true, result: found });
      }
      return jsonResponse(writeReply.body, writeReply.status ?? 200);
    });
    return calls;
  }

  const ROUTE_LIST_URL = "https://api.cloudflare.com/client/v4/zones/zone-example/workers/routes";
  const KNOWN_ROUTE_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const STALE_ROUTE_ID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  async function actuateRoute(
    op: "workers-route-upsert" | "workers-route-delete",
    nonce: string,
    params: Record<string, unknown> = ROUTE_PARAMS,
  ): Promise<Record<string, unknown>> {
    const job = planning49Job(op, params, nonce);
    const signature = await signAsApp(job, privateKey);
    // The route ops pin `project` to the service-account key's own project, so the key is configured.
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    return (await response.json()) as Record<string, unknown>;
  }

  it("workers-route-upsert: POSTs the DERIVED exact-host pattern to the edge gate script with the agency's own token", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockWorkersRoutesApi([{ id: "r-other", pattern: "other.example.com/*", script: ROUTE_SCRIPT }], { body: { success: true, result: { id: "r-new" } } });
    expect(await actuateRoute("workers-route-upsert", "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2")).toEqual({
      ok: true,
      op: "workers-route-upsert",
      pattern: ROUTE_PATTERN,
      script: ROUTE_SCRIPT,
      routeId: "r-new",
      status: "created",
    });
    const post = calls.find((call) => call.method === "POST");
    expect(post?.url).toBe("https://api.cloudflare.com/client/v4/zones/zone-example/workers/routes");
    expect(post?.body).toEqual({ pattern: ROUTE_PATTERN, script: ROUTE_SCRIPT });
    for (const call of calls) {
      expect(call.auth).toBe("Bearer cf-dns-token-abc");
    }
  });

  it("workers-route-upsert: a route already on the gate is unchanged; one pointing ELSEWHERE is never taken over", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const unchangedCalls = mockWorkersRoutesApi([{ id: "r-1", pattern: ROUTE_PATTERN, script: ROUTE_SCRIPT }], { status: 500, body: {} });
    expect(await actuateRoute("workers-route-upsert", "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3")).toEqual({
      ok: true,
      op: "workers-route-upsert",
      pattern: ROUTE_PATTERN,
      script: ROUTE_SCRIPT,
      routeId: "r-1",
      status: "unchanged",
    });
    expect(unchangedCalls.filter((call) => call.method !== "GET")).toHaveLength(0);
    vi.restoreAllMocks();

    // Another script — including the old fixed `dy-edge-gate` and ANOTHER cell's gate — is never taken over.
    for (const otherScript of ["agency-own-worker", "dy-edge-gate", "dy-gate-dy-agency-proof-australia-southeast1"]) {
      const foreignCalls = mockWorkersRoutesApi([{ id: "r-2", pattern: ROUTE_PATTERN, script: otherScript }], { status: 500, body: {} });
      const foreign = await actuateRoute("workers-route-upsert", "f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4");
      expect(foreign).toMatchObject({ ok: false, foreign: true, script: ROUTE_SCRIPT });
      expect(foreign.detail).toContain(`already points at "${otherScript}", not "${ROUTE_SCRIPT}"`);
      expect(foreignCalls.filter((call) => call.method !== "GET")).toHaveLength(0);
      vi.restoreAllMocks();
    }
  });

  it("workers-route ops (planning/49 Phase 3): a project that is not the Worker's own is refused BEFORE any Cloudflare call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const op of ["workers-route-upsert", "workers-route-delete"] as const) {
      const calls = mockWorkersRoutesApi([], { status: 500, body: {} });
      const refused = await actuateRoute(op, "f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8", { ...ROUTE_PARAMS, project: "someone-else-1" });
      expect(refused).toMatchObject({ ok: false, op, pattern: ROUTE_PATTERN, script: "dy-gate-someone-else-1-australia-southeast2" });
      expect(refused.detail).toMatch(/dy-agency-proof/);
      expect(calls).toHaveLength(0);
      vi.restoreAllMocks();
    }
  });

  it("workers-route-delete: deletes the gate's route; absent is already-absent; a route to another script is left in place", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockWorkersRoutesApi([{ id: "r-1", pattern: ROUTE_PATTERN, script: ROUTE_SCRIPT }], { body: { success: true, result: { id: "r-1" } } });
    expect(await actuateRoute("workers-route-delete", "f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5")).toEqual({
      ok: true,
      op: "workers-route-delete",
      pattern: ROUTE_PATTERN,
      script: ROUTE_SCRIPT,
      status: "deleted",
    });
    expect(calls.find((call) => call.method === "DELETE")?.url).toBe("https://api.cloudflare.com/client/v4/zones/zone-example/workers/routes/r-1");
    vi.restoreAllMocks();

    mockWorkersRoutesApi([], { status: 500, body: {} });
    expect(await actuateRoute("workers-route-delete", "f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6")).toMatchObject({ ok: true, status: "already-absent", script: ROUTE_SCRIPT });
    vi.restoreAllMocks();

    for (const otherScript of ["agency-own-worker", "dy-edge-gate"]) {
      const foreignCalls = mockWorkersRoutesApi([{ id: "r-2", pattern: ROUTE_PATTERN, script: otherScript }], { status: 500, body: {} });
      expect(await actuateRoute("workers-route-delete", "f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7")).toMatchObject({ ok: false, foreign: true, script: ROUTE_SCRIPT });
      expect(foreignCalls.filter((call) => call.method === "DELETE")).toHaveLength(0);
      vi.restoreAllMocks();
    }
  });

  it("workers-route ops (hub#268): with a routeId, ONE read by id and no list of the zone's routes", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const ourRoute = { id: KNOWN_ROUTE_ID, pattern: ROUTE_PATTERN, script: ROUTE_SCRIPT };
    const upsertCalls = mockWorkersRoutesApi([ourRoute], { status: 500, body: {} });
    expect(await actuateRoute("workers-route-upsert", "f9a1f9a1f9a1f9a1f9a1f9a1f9a1f9a1", { ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID })).toEqual({
      ok: true,
      op: "workers-route-upsert",
      pattern: ROUTE_PATTERN,
      script: ROUTE_SCRIPT,
      routeId: KNOWN_ROUTE_ID,
      status: "unchanged",
    });
    expect(upsertCalls.map((call) => call.url)).toContain(`${ROUTE_LIST_URL}/${KNOWN_ROUTE_ID}`);
    expect(upsertCalls.filter((call) => call.url === ROUTE_LIST_URL)).toHaveLength(0);
    expect(upsertCalls.filter((call) => call.method !== "GET")).toHaveLength(0);
    vi.restoreAllMocks();

    const deleteCalls = mockWorkersRoutesApi([ourRoute], { body: { success: true, result: { id: KNOWN_ROUTE_ID } } });
    expect(await actuateRoute("workers-route-delete", "f9a2f9a2f9a2f9a2f9a2f9a2f9a2f9a2", { ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID })).toMatchObject({
      ok: true,
      status: "deleted",
    });
    expect(deleteCalls.filter((call) => call.url === ROUTE_LIST_URL)).toHaveLength(0);
    expect(deleteCalls.find((call) => call.method === "DELETE")?.url).toBe(`${ROUTE_LIST_URL}/${KNOWN_ROUTE_ID}`);
  });

  it("workers-route ops (hub#268): a stale routeId (404) falls back to the list, so a replacement route is still found", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const replacement = { id: "r-replacement", pattern: ROUTE_PATTERN, script: ROUTE_SCRIPT };
    const upsertCalls = mockWorkersRoutesApi([replacement], { status: 500, body: {} });
    expect(await actuateRoute("workers-route-upsert", "f9b1f9b1f9b1f9b1f9b1f9b1f9b1f9b1", { ...ROUTE_PARAMS, routeId: STALE_ROUTE_ID })).toMatchObject({
      ok: true,
      routeId: "r-replacement",
      status: "unchanged",
    });
    expect(upsertCalls.filter((call) => call.url === ROUTE_LIST_URL)).toHaveLength(1);
    vi.restoreAllMocks();

    // A stale id never turns into a false "already-absent": the list finds the replacement and the delete removes it.
    const deleteCalls = mockWorkersRoutesApi([replacement], { body: { success: true, result: { id: "r-replacement" } } });
    expect(await actuateRoute("workers-route-delete", "f9b2f9b2f9b2f9b2f9b2f9b2f9b2f9b2", { ...ROUTE_PARAMS, routeId: STALE_ROUTE_ID })).toMatchObject({
      ok: true,
      status: "deleted",
    });
    expect(deleteCalls.find((call) => call.method === "DELETE")?.url).toBe(`${ROUTE_LIST_URL}/r-replacement`);
    vi.restoreAllMocks();

    // Stale id and no route at all: the upsert creates one.
    mockWorkersRoutesApi([], { body: { success: true, result: { id: "r-new" } } });
    expect(await actuateRoute("workers-route-upsert", "f9b3f9b3f9b3f9b3f9b3f9b3f9b3f9b3", { ...ROUTE_PARAMS, routeId: STALE_ROUTE_ID })).toMatchObject({
      ok: true,
      routeId: "r-new",
      status: "created",
    });
  });

  it("workers-route ops (hub#268): a routeId of ANOTHER host's route is refused, and a foreign script is still never touched", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const otherHostRoute = { id: KNOWN_ROUTE_ID, pattern: "pma-docs-892769.example.com/*", script: ROUTE_SCRIPT };
    for (const op of ["workers-route-upsert", "workers-route-delete"] as const) {
      const calls = mockWorkersRoutesApi([otherHostRoute], { status: 500, body: {} });
      const refused = await actuateRoute(op, "f9c1f9c1f9c1f9c1f9c1f9c1f9c1f9c1", { ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID });
      expect(refused).toMatchObject({ ok: false, op, pattern: ROUTE_PATTERN });
      expect(refused.detail).toContain(`has the pattern "pma-docs-892769.example.com/*", not "${ROUTE_PATTERN}"`);
      expect(calls.filter((call) => call.method !== "GET")).toHaveLength(0);
      vi.restoreAllMocks();
    }

    const foreignRoute = { id: KNOWN_ROUTE_ID, pattern: ROUTE_PATTERN, script: "agency-own-worker" };
    for (const op of ["workers-route-upsert", "workers-route-delete"] as const) {
      const calls = mockWorkersRoutesApi([foreignRoute], { status: 500, body: {} });
      expect(await actuateRoute(op, "f9c2f9c2f9c2f9c2f9c2f9c2f9c2f9c2", { ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID })).toMatchObject({
        ok: false,
        foreign: true,
      });
      expect(calls.filter((call) => call.method !== "GET")).toHaveLength(0);
      vi.restoreAllMocks();
    }
  });

  // ── hub#686 part 2: the Cloudflare calls of workers-route-upsert and dns-record-upsert are retried ──

  // The real timer, kept before any test installs fake timers, so the loop below can wait in real time.
  const realSetTimeout = globalThis.setTimeout;

  /**
   * Waits for `promise` while moving fake time forward, so the retry backoff (0.5 s, then 1.5 s) does not slow the
   * test. The actuation does real async work (signature check, the fake fetch) between two waits, so time moves in
   * small steps until the promise settles.
   */
  async function settleWithFakeTimers<T>(promise: Promise<T>): Promise<T> {
    let settled = false;
    const tracked = promise.finally(() => {
      settled = true;
    });
    tracked.catch(() => undefined);
    while (!settled) {
      // Give the real async work (the signature check runs on the crypto thread pool) a real moment to finish
      // before fake time moves. Without it a loaded machine runs hundreds of 500 ms steps while the check is
      // still pending, fake time passes the 120 s freshness window, and the job is refused with a 401 (hub#698).
      await new Promise<void>((resolve) => realSetTimeout(resolve, 1));
      await vi.advanceTimersByTimeAsync(500);
    }
    return tracked;
  }

  /** A routed Cloudflare mock whose write call answers each status of `writeStatuses` in turn (0 = the fetch rejects). */
  function mockWorkersRoutesWithFlakyWrite(writeStatuses: number[]) {
    const calls: Array<{ method: string; url: string }> = [];
    let writesSeen = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      calls.push({ method, url: url.toString() });
      if (url.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-example", name: "example.com" }] });
      }
      if (url.pathname === "/client/v4/zones/zone-example/workers/routes" && method === "GET") {
        return jsonResponse({ success: true, result: [] });
      }
      const status = writeStatuses[writesSeen] ?? 200;
      writesSeen += 1;
      if (status === 0) {
        throw new TypeError("network connection lost");
      }
      if (status !== 200) {
        return jsonResponse({ success: false, errors: [{ code: 10000, message: "upstream unavailable" }] }, status);
      }
      return jsonResponse({ success: true, result: { id: "r-new" } });
    });
    return calls;
  }

  it("workers-route-upsert: a 503 and then a 200 on the route create gives a created route", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    const calls = mockWorkersRoutesWithFlakyWrite([503]);
    const result = await settleWithFakeTimers(actuateRoute("workers-route-upsert", "fa1afa1afa1afa1afa1afa1afa1afa1a"));
    expect(result).toMatchObject({ ok: true, op: "workers-route-upsert", routeId: "r-new", status: "created" });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(2);
  });

  it("workers-route-upsert: a network error and then a 200 on the route list gives a created route", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    const calls: Array<{ method: string }> = [];
    let listsSeen = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      calls.push({ method });
      if (url.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-example", name: "example.com" }] });
      }
      if (method === "GET") {
        listsSeen += 1;
        if (listsSeen === 1) {
          throw new TypeError("network connection lost");
        }
        return jsonResponse({ success: true, result: [] });
      }
      return jsonResponse({ success: true, result: { id: "r-new" } });
    });
    const result = await settleWithFakeTimers(actuateRoute("workers-route-upsert", "fa2afa2afa2afa2afa2afa2afa2afa2a"));
    expect(result).toMatchObject({ ok: true, status: "created" });
    expect(listsSeen).toBe(2);
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(1);
  });

  it("workers-route-upsert: a 503 on every attempt of the create fails after 3 attempts, with the count in the detail", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    const calls = mockWorkersRoutesWithFlakyWrite([503, 503, 503]);
    const result = await settleWithFakeTimers(actuateRoute("workers-route-upsert", "fa3afa3afa3afa3afa3afa3afa3afa3a"));
    expect(result).toEqual({
      ok: false,
      op: "workers-route-upsert",
      pattern: ROUTE_PATTERN,
      script: ROUTE_SCRIPT,
      detail: "Workers route create failed with HTTP 503: upstream unavailable, after 3 attempts.",
    });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(3);
    expect(JSON.stringify(result)).not.toContain("cf-dns-token-abc");
  });

  it("workers-route-upsert: 401, 403, 404 and 400 on the create are not retried", async () => {
    for (const status of [401, 403, 404, 400]) {
      vi.useFakeTimers({ now: FREEZE_MS });
      const calls = mockWorkersRoutesWithFlakyWrite([status]);
      const result = await settleWithFakeTimers(actuateRoute("workers-route-upsert", "fa4afa4afa4afa4afa4afa4afa4afa4a"));
      expect(result.ok).toBe(false);
      expect(String(result.detail)).not.toContain("attempts");
      expect(calls.filter((call) => call.method === "POST")).toHaveLength(1);
      vi.restoreAllMocks();
      vi.useRealTimers();
    }
  });

  /** A routed Cloudflare DNS mock (no record yet) whose create answers each status of `writeStatuses` in turn. */
  function mockDnsApiWithFlakyWrite(writeStatuses: number[]) {
    const calls: Array<{ method: string; url: string }> = [];
    let writesSeen = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url });
      const parsed = new URL(url);
      if (parsed.pathname === "/client/v4/zones") {
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (method === "GET") {
        return jsonResponse({ success: true, result: [] });
      }
      const status = writeStatuses[writesSeen] ?? 200;
      writesSeen += 1;
      if (status === 0) {
        throw new TypeError("network connection lost");
      }
      if (status !== 200) {
        return jsonResponse({ success: false, errors: [{ code: 10000, message: "upstream unavailable" }] }, status);
      }
      return jsonResponse({ success: true, result: { id: "rec-new", name: "_dy-dirb-proof.jasonhulme.com" } });
    });
    return calls;
  }

  async function actuateDnsJob(job: DispatchJob): Promise<Record<string, unknown>> {
    const signature = await signAsApp(job, privateKey);
    const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
    expect(response.status).toBe(200);
    return (await response.json()) as Record<string, unknown>;
  }

  it("dns-record-upsert: a 503 and then a 200 on the create gives a created record", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    const calls = mockDnsApiWithFlakyWrite([503]);
    const result = await settleWithFakeTimers(actuateDnsJob(dnsJob()));
    expect(result).toEqual({ ok: true, op: "dns-record-upsert", action: "created", recordId: "rec-new", name: "_dy-dirb-proof.jasonhulme.com" });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(2);
  });

  it("dns-record-upsert: a 429 and then a 200 on the zone lookup gives a created record", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    let zoneLookups = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const parsed = new URL(urlOf(input));
      const method = init?.method ?? "GET";
      if (parsed.pathname === "/client/v4/zones") {
        zoneLookups += 1;
        if (zoneLookups === 1) {
          return jsonResponse({ success: false, errors: [] }, 429);
        }
        return jsonResponse({ success: true, result: [{ id: "zone-1", name: "jasonhulme.com" }] });
      }
      if (method === "GET") {
        return jsonResponse({ success: true, result: [] });
      }
      return jsonResponse({ success: true, result: { id: "rec-new", name: "_dy-dirb-proof.jasonhulme.com" } });
    });
    const result = await settleWithFakeTimers(actuateDnsJob(dnsJob()));
    expect(result).toMatchObject({ ok: true, action: "created" });
    expect(zoneLookups).toBe(2);
  });

  it("dns-record-upsert: a 503 on every attempt of the create fails after 3 attempts, with the count in the detail", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    const calls = mockDnsApiWithFlakyWrite([503, 503, 503]);
    const result = await settleWithFakeTimers(actuateDnsJob(dnsJob()));
    expect(result).toEqual({
      ok: false,
      op: "dns-record-upsert",
      name: "_dy-dirb-proof.jasonhulme.com",
      detail: "DNS record create failed with HTTP 503: upstream unavailable, after 3 attempts.",
    });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(3);
    expect(JSON.stringify(result)).not.toContain("cf-dns-token-abc");
  });

  it("dns-record-upsert: 401, 403, 404 and 400 on the create are not retried", async () => {
    for (const status of [401, 403, 404, 400]) {
      vi.useFakeTimers({ now: FREEZE_MS });
      const calls = mockDnsApiWithFlakyWrite([status]);
      const result = await settleWithFakeTimers(actuateDnsJob(dnsJob()));
      expect(result.ok).toBe(false);
      expect(String(result.detail)).not.toContain("attempts");
      expect(calls.filter((call) => call.method === "POST")).toHaveLength(1);
      vi.restoreAllMocks();
      vi.useRealTimers();
    }
  });

  it("dns-record-upsert with an expect guard: the guarded write is sent once, its lease rules need one call", async () => {
    vi.useFakeTimers({ now: FREEZE_MS });
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const calls = mockDnsApiWithFlakyWrite([503]);
    const job = dnsJob({ params: JSON.stringify({ ...DNS_PARAMS, expect: { absent: true } }) });
    const result = await settleWithFakeTimers(actuateDnsJob(job));
    expect(result).toMatchObject({ ok: false, op: "dns-record-upsert" });
    expect(String(result.detail)).not.toContain("attempts");
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(1);
  });

  // ── planning/49 Phase 3 (I4): edge-gate-deploy through POST /actuate ────────────────────────────
  const EDGE_GATE_SECRET = "603807493e9f841f3f587631aad45bc075fa1cc8ec73adba4872405dc05ba367";
  const EDGE_GATE_JOB_PARAMS = { project: "dy-agency-proof", region: "australia-southeast2", zone: "example.com", sessionSecret: EDGE_GATE_SECRET, keyVersion: 1 };
  const EDGE_GATE_SCRIPT = "dy-gate-dy-agency-proof-australia-southeast2";

  /** A minimal Cloudflare + Google for one gate deploy: no gate yet, the minter Worker present. */
  function mockEdgeGateApis() {
    const calls: Array<{ method: string; url: string }> = [];
    let uploadedMetadata: { bindings: Array<Record<string, unknown>>; [key: string]: unknown } | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url });
      if (url === "https://oauth2.googleapis.com/token") {
        return jsonResponse({ access_token: "google-read-only", expires_in: 3600 });
      }
      if (url === "https://cloudresourcemanager.googleapis.com/v1/projects/dy-agency-proof") {
        return jsonResponse({ projectId: "dy-agency-proof", projectNumber: "123456789012" });
      }
      if (url.startsWith("https://api.cloudflare.com/client/v4/zones?")) {
        return jsonResponse({ success: true, result: [{ id: "zone-example", name: "example.com", account: { id: "acct-example" } }] });
      }
      const scripts = "https://api.cloudflare.com/client/v4/accounts/acct-example/workers/scripts";
      if (url === `${scripts}/example-agency/settings`) {
        return jsonResponse({ success: true, result: { bindings: [] } });
      }
      if (url === `${scripts}/${EDGE_GATE_SCRIPT}/settings`) {
        if (uploadedMetadata === null) {
          return jsonResponse({ success: false, errors: [{ code: 10007 }] }, 404);
        }
        // Cloudflare reports what the upload set, without the secret_text value.
        const reported = uploadedMetadata.bindings.map((binding) => {
          if (binding.type === "secret_text") {
            return { type: "secret_text", name: binding.name };
          }
          return binding;
        });
        return jsonResponse({
          success: true,
          result: {
            bindings: reported,
            compatibility_date: uploadedMetadata.compatibility_date,
            logpush: uploadedMetadata.logpush,
            observability: uploadedMetadata.observability,
            tail_consumers: uploadedMetadata.tail_consumers,
          },
        });
      }
      if (url === `${scripts}/${EDGE_GATE_SCRIPT}` && method === "PUT") {
        uploadedMetadata = JSON.parse(await ((init?.body as FormData).get("metadata") as Blob).text()) as {
          bindings: Array<Record<string, unknown>>;
        };
        return jsonResponse({ success: true, result: { id: EDGE_GATE_SCRIPT } });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    });
    return calls;
  }

  it("edge-gate-deploy: a signed job deploys the gate, and the secret is in no answer and no log", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const consoleSpies = [vi.spyOn(console, "log"), vi.spyOn(console, "info"), vi.spyOn(console, "warn"), vi.spyOn(console, "error"), vi.spyOn(console, "debug")];
    const calls = mockEdgeGateApis();
    const job = planning49Job("edge-gate-deploy", EDGE_GATE_JOB_PARAMS, "e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9");
    const signature = await signAsApp(job, privateKey);

    // planning/49 Phase 4 (I3): DY_CLIENT_SECRET is the root of the gate's caller key, so it must have the
    // length app issues (43 characters); the deploy refuses a shorter one.
    const clientSecret = "unit-test-client-secret-not-a-real-one-0001";
    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey, DY_WORKER_NAME: "example-agency", DY_CLIENT_SECRET: clientSecret }),
    );

    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).not.toContain(EDGE_GATE_SECRET);
    expect(text).not.toContain(clientSecret);
    expect(JSON.parse(text)).toMatchObject({
      ok: true,
      op: "edge-gate-deploy",
      script: EDGE_GATE_SCRIPT,
      status: "created",
      gateVersion: 5,
      keyVersion: 1,
      runUrlSuffix: "-123456789012.australia-southeast2.run.app",
      minterWorker: "example-agency",
    });
    expect(calls.filter((call) => call.method === "PUT")).toHaveLength(1);
    for (const spy of consoleSpies) {
      expect(JSON.stringify(spy.mock.calls)).not.toContain(EDGE_GATE_SECRET);
    }
  });

  it("edge-gate-deploy: a signed job with a bad param is a 400 that names the rule, never the secret, and actuates nothing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const badJobs = [
      { ...EDGE_GATE_JOB_PARAMS, keyVersion: 0 },
      { ...EDGE_GATE_JOB_PARAMS, sessionSecret: `${EDGE_GATE_SECRET}ff` },
      { ...EDGE_GATE_JOB_PARAMS, sessionSecret: EDGE_GATE_SECRET.toUpperCase() },
    ];
    let index = 0;
    for (const params of badJobs) {
      index += 1;
      const job = planning49Job("edge-gate-deploy", params, `ea${String(index).padStart(30, "0")}`);
      const signature = await signAsApp(job, privateKey);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey, DY_WORKER_NAME: "example-agency" }));
      expect(response.status).toBe(400);
      const text = await response.text();
      expect(text).not.toContain(EDGE_GATE_SECRET);
      expect(text).not.toContain(EDGE_GATE_SECRET.toUpperCase());
      expect(JSON.parse(text)).toMatchObject({ ok: false, error: "invalid params" });
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("cloudrun-service-upsert: a MISSING service is CREATEd with the label + invoker IAM ON, waited, then re-read", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([
      { status: 404, body: { error: { code: 404, message: "not found" } } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: true } },
      { body: settledService("dy-run-probe") },
    ]);

    const body = await actuate(planning49Job("cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS, "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"));
    expect(body).toEqual({
      ok: true,
      op: "cloudrun-service-upsert",
      serviceName: "dy-run-probe",
      status: "created",
      uri: PROBE_URI,
      urls: [PROBE_URI, PROBE_DETERMINISTIC_URL],
      revision: "dy-run-probe-00001-abc",
    });

    const run = googleCalls(calls);
    expect(run.map((call) => call.method)).toEqual(["GET", "POST", "POST", "GET"]);
    expect(run[1].url).toBe(`${CLOUD_RUN_SERVICES_URL}?serviceId=dy-run-probe`);
    expect(run[2].url).toBe(`https://run.googleapis.com/v2/${CLOUD_RUN_OPERATION}:wait`);
    const created = run[1].body as Record<string, unknown> & { template: Record<string, unknown> };
    expect(created.labels).toEqual(MANAGED_LABELS);
    expect(created.ingress).toBe("INGRESS_TRAFFIC_ALL");
    expect(created.invokerIamDisabled).toBe(false);
    expect(created.template.serviceAccount).toBe("dy-run@dy-agency-proof.iam.gserviceaccount.com");
    expect(created.template.timeout).toBe("3600s");
    expect(created.template.executionEnvironment).toBe("EXECUTION_ENVIRONMENT_GEN2");
    expect(created.template.scaling).toEqual({ minInstanceCount: 0, maxInstanceCount: 1 });
    expect(created.template.vpcAccess).toEqual({
      networkInterfaces: [{ network: "dy-cell-australia-southeast1", subnetwork: "dy-cell-australia-southeast1-run" }],
      egress: "PRIVATE_RANGES_ONLY",
    });
    // NO IAM is written anywhere.
    expect(run.some((call) => call.url.includes(":setIamPolicy"))).toBe(false);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("cloudrun-service-upsert: an EXISTING labelled, settled, private service is PATCHed after an IAM read", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([
      { body: settledService("dy-run-probe") },
      { body: { bindings: [{ role: "roles/run.invoker", members: ["serviceAccount:agency-worker@dy-agency-proof.iam.gserviceaccount.com"] }] } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: true } },
      { body: settledService("dy-run-probe") },
    ]);
    const body = await actuate(planning49Job("cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS, "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"));
    expect(body).toMatchObject({ ok: true, status: "updated" });
    const run = googleCalls(calls);
    expect(run.map((call) => call.method)).toEqual(["GET", "GET", "PATCH", "POST", "GET"]);
    expect(run[1].url).toBe(`${CLOUD_RUN_SERVICES_URL}/dy-run-probe:getIamPolicy`);
    expect(run[2].url).toBe(`${CLOUD_RUN_SERVICES_URL}/dy-run-probe`);
    expect((run[2].body as Record<string, unknown>).labels).toEqual(MANAGED_LABELS);
  });

  it("cloudrun-service-upsert REFUSES to take over: no label, still reconciling, or a public binding — and never PATCHes (review M1, L5)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const cases: Array<[Array<{ body: unknown; status?: number }>, RegExp]> = [
      [[{ body: settledService("dy-run-probe", { labels: {} }) }], /does not carry the managed-by=doubleyoup label/],
      [[{ body: settledService("dy-run-probe", { labels: { "managed-by": "someone-else" } }) }], /does not carry the managed-by=doubleyoup label/],
      [[{ body: settledService("dy-run-probe", { reconciling: true }) }], /still reconciling/],
      [
        [{ body: settledService("dy-run-probe") }, { body: { bindings: [{ role: "roles/run.invoker", members: ["allUsers"] }] } }],
        /public IAM binding \(allUsers\)/,
      ],
      [
        [{ body: settledService("dy-run-probe") }, { body: { bindings: [{ role: "roles/run.invoker", members: ["allAuthenticatedUsers"] }] } }],
        /public IAM binding \(allAuthenticatedUsers\)/,
      ],
    ];
    let nonce = 0;
    for (const [replies, expected] of cases) {
      nonce += 1;
      const calls = mockGcpApiQueue(replies);
      const body = await actuate(planning49Job("cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS, `e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3${String(nonce).padStart(2, "0")}`));
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(expected);
      expect(googleCalls(calls).some((call) => call.method === "PATCH" || call.method === "POST")).toBe(false);
      vi.restoreAllMocks();
    }
  });

  it("cloudrun-service-upsert PROBE: the Worker's own command + program under the stock image, ONE env var, no volumes", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([
      { status: 404, body: { error: { code: 404, message: "not found" } } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: true } },
      { body: settledService("dy-run-probe") },
    ]);
    const body = await actuate(planning49Job("cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS, "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4"));
    expect(body).toMatchObject({ ok: true, status: "created", serviceName: "dy-run-probe" });

    const create = googleCalls(calls)[1];
    const template = (create.body as { template: { containers: Array<Record<string, unknown>>; volumes?: unknown } }).template;
    const container = template.containers[0] ?? {};
    expect(container.image).toBe("docker.io/library/python@sha256:2b4f19dae3a777dfc3b76730bda1e82e1f66ab2a2686fa93ca78edbfb4f04ffe");
    expect(container.command).toEqual(["python3"]);
    expect((container.args as string[])[0]).toBe("-c");
    expect((container.args as string[])[1]).toMatch(/ThreadingHTTPServer/);
    expect(container.env).toEqual([
      {
        name: "DY_PROBE_TARGETS",
        value: JSON.stringify([
          { ip: "10.20.0.4", port: "2049" },
          { ip: "10.20.0.2", port: "3306" },
        ]),
      },
    ]);
    expect(container.volumeMounts).toBeUndefined();
    expect(template.volumes).toBeUndefined();
  });

  it("cloudrun-service-get: reports found, uri, urls, ready, managed and reconciling; a 404 is a clean found:false", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGcpApiQueue([{ body: settledService("dy-run-probe") }]);
    expect(await actuate(planning49Job("cloudrun-service-get", CLOUD_RUN_PROBE_REF_PARAMS, "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"))).toEqual({
      ok: true,
      op: "cloudrun-service-get",
      serviceName: "dy-run-probe",
      found: true,
      uri: PROBE_URI,
      urls: [PROBE_URI, PROBE_DETERMINISTIC_URL],
      ready: true,
      managedByPlatform: true,
      reconciling: false,
      // The fixture carries no egress interface, no image and no dy-spec label.
      network: null,
      subnet: null,
      image: null,
      specLabel: null,
      // The fixture has no latestReadyRevision, so no revision is read.
      revision: null,
      imageDigest: null,
    });
    vi.restoreAllMocks();

    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    expect(await actuate(planning49Job("cloudrun-service-get", CLOUD_RUN_PROBE_REF_PARAMS, "e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6"))).toEqual({
      ok: true,
      op: "cloudrun-service-get",
      serviceName: "dy-run-probe",
      found: false,
      uri: null,
      urls: [],
      ready: false,
      managedByPlatform: false,
      reconciling: false,
      network: null,
      subnet: null,
      image: null,
      specLabel: null,
      revision: null,
      imageDigest: null,
    });
  });

  it("cloudrun-service-get (planning/49 Phase 3): also reports the egress network + subnet (short names), the image and dy-spec", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const image = sessionImageFor("term-docs-892769");
    const service = settledService("term-docs-892769", {
      labels: { ...MANAGED_LABELS, "dy-spec": "v1-3f9a" },
      template: {
        containers: [{ image }],
        // Cloud Run may answer a full resource path; the short name is reported either way.
        vpcAccess: { networkInterfaces: [{ network: "projects/dy-agency-proof/global/networks/dy-vpc", subnetwork: "dy-subnet-run-syd-s007" }] },
      },
    });
    mockGcpApiQueue([{ body: service }]);
    const sessionRef = { project: "dy-agency-proof", region: "australia-southeast1", serviceName: "term-docs-892769" };
    expect(await actuate(planning49Job("cloudrun-service-get", sessionRef, "a1b2a1b2a1b2a1b2a1b2a1b2a1b2a10c"))).toMatchObject({
      ok: true,
      found: true,
      network: "dy-vpc",
      subnet: "dy-subnet-run-syd-s007",
      image,
      specLabel: "v1-3f9a",
    });
  });

  it("cloudrun-service-delete: deletes a LABELLED service and waits; refuses an unlabelled one; a missing one is already-absent", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    let calls = mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { body: { name: CLOUD_RUN_OPERATION } }, { body: { name: CLOUD_RUN_OPERATION, done: true } }]);
    expect(await actuate(planning49Job("cloudrun-service-delete", CLOUD_RUN_PROBE_REF_PARAMS, "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7"))).toEqual({
      ok: true,
      op: "cloudrun-service-delete",
      serviceName: "dy-run-probe",
      status: "deleted",
    });
    expect(googleCalls(calls).map((call) => call.method)).toEqual(["GET", "DELETE", "POST"]);
    vi.restoreAllMocks();

    calls = mockGcpApiQueue([{ body: settledService("dy-run-probe", { labels: {} }) }]);
    const refused = await actuate(planning49Job("cloudrun-service-delete", CLOUD_RUN_PROBE_REF_PARAMS, "e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8"));
    expect(refused.ok).toBe(false);
    expect(refused.detail).toMatch(/does not carry the managed-by=doubleyoup label/);
    expect(googleCalls(calls).some((call) => call.method === "DELETE")).toBe(false);
    vi.restoreAllMocks();

    calls = mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    expect(await actuate(planning49Job("cloudrun-service-delete", CLOUD_RUN_PROBE_REF_PARAMS, "e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9"))).toMatchObject({
      ok: true,
      status: "already-absent",
    });
    expect(googleCalls(calls)).toHaveLength(1);
  });

  it("cloudrun-probe-invoke: no token is refused (403), the agency's ID token gets the results — tokens never echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const results = [
      { ip: "10.20.0.4", port: "2049", result: "open" },
      { ip: "10.20.0.2", port: "3306", result: "open" },
    ];
    const calls = mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 403, body: { error: "Forbidden" } }, { body: { results } }]);

    const body = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"));
    expect(body).toEqual({
      ok: true,
      op: "cloudrun-probe-invoke",
      serviceName: "dy-run-probe",
      uri: PROBE_URI,
      unauthenticatedStatus: 403,
      authenticatedStatus: 200,
      results,
    });

    const [read, unauthenticated, authenticated] = googleCalls(calls);
    expect(read.url).toBe(`${CLOUD_RUN_SERVICES_URL}/dy-run-probe`);
    expect(unauthenticated.url).toBe(PROBE_URI);
    expect(unauthenticated.auth).toBeNull();
    expect(authenticated.url).toBe(PROBE_URI);
    expect(authenticated.auth).toBe(`Bearer ${GCP_ID_TOKEN}`);
    // The ID token was minted for the probe's OWN uri, from the agency's key.
    const idTokenMint = calls.find((call) => call.form !== undefined && jwtClaimsOf(call.form.get("assertion") ?? "").target_audience !== undefined);
    expect(jwtClaimsOf(idTokenMint?.form?.get("assertion") ?? "").target_audience).toBe(PROBE_URI);
    expect(JSON.stringify(body)).not.toContain(GCP_ID_TOKEN);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("cloudrun-probe-invoke: a cold 429 is retried; a non-200 or a body that is not the probe's is ok:false", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    cloudRunProbeInvokeTuning.retryDelayMs = 0;
    const results = [
      { ip: "10.20.0.4", port: "2049", result: "refused" },
      { ip: "10.20.0.2", port: "3306", result: "open" },
    ];
    mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 403, body: {} }, { status: 429, body: {} }, { body: { results } }]);
    expect(await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2"))).toMatchObject({ ok: true, results });
    vi.restoreAllMocks();

    mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 403, body: {} }, { status: 403, body: {} }]);
    const denied = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3"));
    expect(denied.ok).toBe(false);
    expect(denied.detail).toMatch(/run\.invoker/);
    vi.restoreAllMocks();

    mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 403, body: {} }, { body: { results: [{ ip: "x", port: "1", result: "<script>" }] } }]);
    const junk = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4"));
    expect(junk.ok).toBe(false);
    expect(junk.detail).toMatch(/not the probe's results/);
    cloudRunProbeInvokeTuning.retryDelayMs = 3000;
  });

  it("cloudrun-probe-invoke: a token-less request that is NOT refused is ok:false with public:true (review L1)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 200, body: { results: [] } }]);
    const body = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7"));
    expect(body.ok).toBe(false);
    expect(body.public).toBe(true);
    expect(body.unauthenticatedStatus).toBe(200);
    expect(body.detail).toMatch(/may be PUBLIC/);
    // It stops there: no ID token is minted and no authenticated request is made.
    expect(googleCalls(calls)).toHaveLength(2);
    // The token-less request does not follow a redirect, so a 3xx stays visible as a 3xx.
    expect(googleCalls(calls)[1]?.redirect).toBe("manual");
  });

  it("cloudrun-probe-invoke: a token-less 3xx is public too; a token-less 404, 429 or 5xx is a plain failure, NOT public (re-review L1)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const redirected = mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 302, body: {} }]);
    const redirectBody = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "fdfdfdfdfdfdfdfdfdfdfdfdfdfdfd01"));
    expect(redirectBody).toMatchObject({ ok: false, public: true, unauthenticatedStatus: 302 });
    expect(googleCalls(redirected)).toHaveLength(2);
    vi.restoreAllMocks();

    const failingStatuses = [404, 429, 500, 503];
    for (const [index, status] of failingStatuses.entries()) {
      const calls = mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status, body: {} }]);
      const nonce = `fdfdfdfdfdfdfdfdfdfdfdfdfdfdfd${String(index + 10)}`;
      const body = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, nonce));
      expect(body.ok).toBe(false);
      expect(body.public).toBeUndefined();
      expect(body.unauthenticatedStatus).toBe(status);
      expect(body.detail).toMatch(/proves nothing about public access/);
      // It stops there too: no ID token is minted and no authenticated request is made.
      expect(googleCalls(calls)).toHaveLength(2);
      vi.restoreAllMocks();
    }
  });

  it("cloudrun-probe-invoke: the results must be EXACTLY the deployed targets — none missing, none extra, none repeated (review L3)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const both = [
      { ip: "10.20.0.4", port: "2049", result: "open" },
      { ip: "10.20.0.2", port: "3306", result: "open" },
    ];
    const badAnswers: unknown[] = [
      { results: [both[0]] },
      { results: [...both, { ip: "10.20.0.9", port: "3306", result: "open" }] },
      { results: [both[0], both[0]] },
      { results: [both[0], { ip: "10.20.0.9", port: "3306", result: "open" }] },
      { results: [] },
      { notResults: true },
    ];
    let nonce = 0;
    for (const answer of badAnswers) {
      nonce += 1;
      mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 403, body: {} }, { body: answer }]);
      const body = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, `f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8${String(nonce).padStart(2, "0")}`));
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/exactly the targets it was deployed with/);
      vi.restoreAllMocks();
    }
  });

  it("cloudrun-probe-invoke: an answer bigger than the cap is refused while it streams (review L3)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const huge = { results: [{ ip: "10.20.0.4", port: "2049", result: "open" }], padding: "x".repeat(20 * 1024) };
    mockGcpApiQueue([{ body: settledService("dy-run-probe") }, { status: 403, body: {} }, { body: huge }]);
    const body = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9"));
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/could not be read within 16384 bytes/);
  });

  it("cloudrun-probe-invoke: a probe service with no deployed targets is refused before any request to its URL", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const calls = mockGcpApiQueue([{ body: settledService("dy-run-probe", { template: { containers: [{ env: [] }] } }) }]);
    const body = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "fcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfc"));
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/carries no well-formed DY_PROBE_TARGETS/);
    expect(googleCalls(calls)).toHaveLength(1);
  });

  it("cloudrun-service-upsert: a deploy still running at the wait bound is ok:false with unconfirmed:true; a Google 400 is NOT unconfirmed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGcpApiQueue([
      { status: 404, body: { error: { code: 404, message: "not found" } } },
      { body: { name: CLOUD_RUN_OPERATION } },
      { body: { name: CLOUD_RUN_OPERATION, done: false } },
      { body: { name: CLOUD_RUN_OPERATION, done: false } },
      { body: { name: CLOUD_RUN_OPERATION, done: false } },
    ]);
    const stillRunning = await actuate(planning49Job("cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS, "fdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfd"));
    expect(stillRunning.ok).toBe(false);
    expect(stillRunning.unconfirmed).toBe(true);
    vi.restoreAllMocks();

    mockGcpApiQueue([
      { status: 404, body: { error: { code: 404, message: "not found" } } },
      { status: 400, body: { error: { code: 400, message: "Invalid VPC network" } } },
    ]);
    const refused = await actuate(planning49Job("cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS, "fefefefefefefefefefefefefefefefe"));
    expect(refused.ok).toBe(false);
    expect(refused.unconfirmed).toBeUndefined();
    expect(refused.detail).toMatch(/Invalid VPC network/);
  });

  it("cloudrun-probe-invoke: refuses a missing or unlabelled probe before any request to its URL", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    let calls = mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);
    const missing = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5"));
    expect(missing.ok).toBe(false);
    expect(googleCalls(calls)).toHaveLength(1);
    vi.restoreAllMocks();

    calls = mockGcpApiQueue([{ body: settledService("dy-run-probe", { labels: {} }) }]);
    const unlabelled = await actuate(planning49Job("cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS, "f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6"));
    expect(unlabelled.ok).toBe(false);
    expect(googleCalls(calls)).toHaveLength(1);
  });

  it("the Phase 2 ops touch NO API without GCP_SERVICE_ACCOUNT_KEY, and refuse another project with no Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const jobs: Array<[DispatchJob["op"], Record<string, unknown>]> = [
      ["gcp-subnet-create", GCP_SUBNET_CREATE_PARAMS],
      ["gcp-subnet-get", GCP_SUBNET_REF_PARAMS],
      ["gcp-subnet-delete", GCP_SUBNET_REF_PARAMS],
      ["cloudrun-service-upsert", CLOUD_RUN_PROBE_PARAMS],
      ["cloudrun-service-get", CLOUD_RUN_PROBE_REF_PARAMS],
      ["cloudrun-service-delete", CLOUD_RUN_PROBE_REF_PARAMS],
      ["cloudrun-probe-invoke", CLOUD_RUN_PROBE_REF_PARAMS],
    ];
    let nonce = 0;
    for (const [op, params] of jobs) {
      nonce += 1;
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const job = planning49Job(op, params, `fafafafafafafafafafafafafafafa${String(nonce).padStart(2, "0")}`);
      const signature = await signAsApp(job, privateKey);
      const noKey = (await (await worker.fetch(actuateRequest({ job, signature }), envWith())).json()) as { ok: boolean; detail: string };
      expect(noKey.ok).toBe(false);
      expect(noKey.detail).toMatch(/GCP_SERVICE_ACCOUNT_KEY is not configured/);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
    // Another project: the pin refuses before any token mint.
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const otherProject = { ...GCP_SUBNET_REF_PARAMS, project: "some-other-project" };
    const job = planning49Job("gcp-subnet-get", otherProject, "fbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfb");
    const signature = await signAsApp(job, privateKey);
    const body = (await (await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }))).json()) as {
      ok: boolean;
      detail: string;
    };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/does not match the service-account key's own project/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  // ── gcp-firewall-get through the registry ────────────────────────────────────────────
  // firewalls.get (GLOBAL) — resume verification: confirm a cell rule is really present (finding 1).

  it("gcp-firewall-get: GETs the GLOBAL firewall rule and reports found:true — agency SA only, read-only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallGetJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: { name: "dy-cell-australia-southeast1-gw-ssh", network: "x" } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({ ok: true, op: "gcp-firewall-get", ruleName: "dy-cell-australia-southeast1-gw-ssh", found: true });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    const [getCall] = computeCalls(calls);
    expect(getCall.method).toBe("GET");
    expect(getCall.url).toBe(`${GCP_PROJECT_URL}/global/firewalls/dy-cell-australia-southeast1-gw-ssh`);
    expect(getCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(getCall.body).toBeUndefined();
  });

  it("gcp-firewall-get: a 404 is a clean found:false (NOT a failure)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-firewall-get",
      ruleName: "dy-cell-australia-southeast1-gw-ssh",
      found: false,
    });
  });

  it("gcp-firewall-get: a 403 is ok:false naming the read permission, token not echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([denied403("compute.firewalls.get")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-firewall-get");
    expect(body.detail).toMatch(/denied reading firewall rule "dy-cell-australia-southeast1-gw-ssh" \(HTTP 403\)/);
    expect(body.detail).toMatch(/compute\.firewalls\.get/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  // ── gcp-router-get through the registry ──────────────────────────────────────────────
  // routers.get (REGIONAL) — resume verification: confirm the router AND its NAT are present.

  it("gcp-router-get: GETs the REGIONAL router and reports found:true with its NAT config names", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterGetJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "dy-cell-australia-southeast1-router", nats: [{ name: "dy-cell-australia-southeast1-nat" }] } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-router-get",
      routerName: "dy-cell-australia-southeast1-router",
      found: true,
      natNames: ["dy-cell-australia-southeast1-nat"],
    });

    const [getCall] = computeCalls(calls);
    expect(getCall.method).toBe("GET");
    expect(getCall.url).toBe(`${GCP_REGION_URL}/routers/dy-cell-australia-southeast1-router`);
    expect(getCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
  });

  it("gcp-router-get: a router present WITHOUT any NAT config reports found:true, natNames [] (the no-egress case)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([{ body: { name: "dy-cell-australia-southeast1-router" } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-router-get",
      routerName: "dy-cell-australia-southeast1-router",
      found: true,
      natNames: [],
    });
  });

  it("gcp-router-get: a 404 is a clean found:false with natNames [] (NOT a failure)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([{ status: 404, body: { error: { code: 404, message: "not found" } } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-router-get",
      routerName: "dy-cell-australia-southeast1-router",
      found: false,
      natNames: [],
    });
  });

  it("gcp-router-get: a 403 is ok:false naming the read permission, token not echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterGetJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([denied403("compute.routers.get")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-router-get");
    expect(body.detail).toMatch(/denied reading router "dy-cell-australia-southeast1-router" \(HTTP 403\)/);
    expect(body.detail).toMatch(/compute\.routers\.get/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  // ── gcp-instances-list through the registry ──────────────────────────────────────────
  // instances.aggregatedList (spans ALL zones) — resume zone discovery (planning/34 zone fallback).

  it("gcp-instances-list: aggregatedList returns each matching instance's name + SHORT zone (parsed from the zone URL), across zones — agency SA only, read-only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstancesListJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      {
        body: {
          items: {
            "zones/australia-southeast1-b": {
              instances: [
                { name: "dy-web-australia-southeast1-1", zone: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/zones/australia-southeast1-b" },
                { name: "dy-file-australia-southeast1-1", zone: "https://www.googleapis.com/compute/v1/projects/dy-agency-proof/zones/australia-southeast1-b" },
              ],
            },
            // a scope with no instances (Google's NO_RESULTS_ON_PAGE warning) is skipped cleanly.
            "zones/australia-southeast1-a": { warning: { code: "NO_RESULTS_ON_PAGE" } },
          },
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instances-list",
      instances: [
        { name: "dy-web-australia-southeast1-1", zone: "australia-southeast1-b" },
        { name: "dy-file-australia-southeast1-1", zone: "australia-southeast1-b" },
      ],
    });
    const [listCall] = computeCalls(calls);
    expect(listCall.method).toBe("GET");
    expect(listCall.url.startsWith(`${GCP_PROJECT_URL}/aggregated/instances?`)).toBe(true);
    expect(listCall.url).toContain("filter=");
    expect(listCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
  });

  it("gcp-instances-list: no matching instances is ok:true with instances [] (a clean 'none' — the fresh-cell case)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstancesListJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([{ body: { items: { "zones/australia-southeast1-a": { warning: { code: "NO_RESULTS_ON_PAGE" } } } } }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({ ok: true, op: "gcp-instances-list", instances: [] });
  });

  it("gcp-instances-list: instances in DIFFERENT zones are each returned with their own zone (so the caller can detect a corrupt multi-zone cell)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstancesListJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      {
        body: {
          items: {
            "zones/australia-southeast1-a": { instances: [{ name: "dy-web-australia-southeast1-1", zone: "zones/australia-southeast1-a" }] },
            "zones/australia-southeast1-b": { instances: [{ name: "dy-data-australia-southeast1-1", zone: "zones/australia-southeast1-b" }] },
          },
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instances-list",
      instances: [
        { name: "dy-web-australia-southeast1-1", zone: "australia-southeast1-a" },
        { name: "dy-data-australia-southeast1-1", zone: "australia-southeast1-b" },
      ],
    });
  });

  it("gcp-instances-list: follows nextPageToken across pages and returns the UNION (a truncated read would risk a duplicate VM)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstancesListJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { items: { "zones/australia-southeast1-a": { instances: [{ name: "dy-web-australia-southeast1-1", zone: "zones/australia-southeast1-a" }] } }, nextPageToken: "PAGE2" } },
      { body: { items: { "zones/australia-southeast1-a": { instances: [{ name: "dy-data-australia-southeast1-1", zone: "zones/australia-southeast1-a" }] } } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instances-list",
      instances: [
        { name: "dy-web-australia-southeast1-1", zone: "australia-southeast1-a" },
        { name: "dy-data-australia-southeast1-1", zone: "australia-southeast1-a" },
      ],
    });
    const listCalls = computeCalls(calls);
    expect(listCalls).toHaveLength(2);
    expect(listCalls[1]!.url).toContain("pageToken=PAGE2");
  });

  it("gcp-instances-list: a 403 is ok:false naming the read permission, token not echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstancesListJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([denied403("compute.instances.list")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instances-list");
    expect(body.detail).toMatch(/denied listing instances \(HTTP 403\)/);
    expect(body.detail).toMatch(/compute\.instances\.list/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
  });

  it("gcp-instances-list: a 200 PARTIAL success (unreachables) FAILS CLOSED — never reported as a complete 'none' (a missed zone would duplicate a VM)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstancesListJob();
    const signature = await signAsApp(job, privateKey);
    // Zone -a is reachable and empty; zone -b could NOT be read (its instances are OMITTED) but the
    // call still returns HTTP 200 with `unreachables`. If this were treated as complete, discovery
    // would say "none" and the orchestrator would create a duplicate VM in a fresh zone.
    mockGcpApiQueue([
      {
        body: {
          items: { "zones/australia-southeast1-a": { instances: [] } },
          unreachables: ["zones/australia-southeast1-b"],
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instances-list");
    expect(body.detail).toMatch(/unreachable/);
    expect(body.detail).toMatch(/australia-southeast1-b/);
    expect(body.detail).toMatch(/re-run to resume/);
  });

  it("the three cell-infra GET ops REJECT a project that is not the SA key's own project — ZERO GCP calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const otherProjectKey = await makeServiceAccountKey("some-other-project");
    for (const job of [gcpFirewallGetJob(), gcpRouterGetJob(), gcpInstancesListJob()]) {
      const signature = await signAsApp(job, privateKey);
      const calls = mockGcpApiQueue([{ body: { name: "should-not-happen" } }]);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/own project/);
      expect(calls).toHaveLength(0);
      vi.restoreAllMocks();
    }
  });

  it("the four cell-infra ops given another op's params are 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const jobs = [
      gcpNetworkCreateJob({ params: JSON.stringify(GCP_INSTANCE_PARAMS) }),
      gcpFirewallCreateJob({ params: JSON.stringify(GCP_NETWORK_PARAMS) }),
      gcpAddressCreateJob({ params: JSON.stringify(GCP_FIREWALL_PARAMS) }),
      gcpRouterNatCreateJob({ params: JSON.stringify(GCP_ADDRESS_PARAMS) }),
    ];
    for (const job of jobs) {
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  // ── the five teardown (delete) ops through the registry ──────────────────────────────
  // The mirror of the create ops: each DELETEs one Compute resource with the agency's OWN SA token
  // and WAITS for the operation, so "deleted" means GONE (a later step fails with resourceInUse
  // otherwise). Load-bearing assertions: a 404 is the idempotent "already-absent" SUCCESS with
  // nothing to wait on; a 401/403 names the delete permission; gcp-instance-delete reports an
  // unconfirmed operation with the DISCRIMINABLE `stillRunning: true` (never a detail-string match);
  // and gcp-network-delete removes the SUBNET first and only then the network.

  const GCP_ZONE_URL = `${GCP_PROJECT_URL}/zones/australia-southeast1-a`;
  /** Google's 404 for a delete of a resource that is not there — the idempotent teardown success. */
  function notFound404(resource: string) {
    const message = `The resource '${resource}' was not found`;
    return { status: 404, body: { error: { code: 404, message, errors: [{ reason: "notFound", message }] } } };
  }

  it("gcp-instance-delete: DELETEs the ZONAL VM and WAITS for its operation — ok:true deleted, agency SA only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-web", status: "RUNNING", operationType: "delete" } }, // instances.delete
      { body: { name: "operation-del-web", status: "DONE" } }, // zoneOperations.wait
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-instance-delete",
      instanceName: "dy-web-australia-southeast1-1",
      status: "deleted",
      operationName: "operation-del-web",
    });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    // The token mint asks for the FULL scope with the agency's SA identity.
    const [tokenCall] = calls;
    expect(tokenCall.url).toBe("https://oauth2.googleapis.com/token");
    expect(jwtClaimsOf(tokenCall.form?.get("assertion") ?? "").scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);

    const [deleteCall, waitCall] = computeCalls(calls);
    expect(deleteCall.method).toBe("DELETE");
    expect(deleteCall.url).toBe(`${GCP_ZONE_URL}/instances/dy-web-australia-southeast1-1`);
    expect(deleteCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(deleteCall.body).toBeUndefined();
    expect(waitCall.method).toBe("POST");
    expect(waitCall.url).toBe(`${GCP_ZONE_URL}/operations/operation-del-web/wait`);
    expect(computeCalls(calls)).toHaveLength(2);
  });

  it("gcp-instance-delete: a 404 is already-absent (ok:true) with NOTHING to wait on — the idempotent re-run path", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      notFound404("projects/dy-agency-proof/zones/australia-southeast1-a/instances/dy-web-australia-southeast1-1"),
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    // No operationName: nothing was deleted, so there is no operation to report.
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instance-delete",
      instanceName: "dy-web-australia-southeast1-1",
      status: "already-absent",
    });
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-instance-delete: an operation still RUNNING after every bounded wait is ok:false with stillRunning:true (re-run to resume)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-web", status: "RUNNING" } },
      { body: { name: "operation-del-web", status: "RUNNING" } },
      { body: { name: "operation-del-web", status: "RUNNING" } },
      { body: { name: "operation-del-web", status: "RUNNING" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; instanceName: string; detail: string; stillRunning?: true };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-delete");
    expect(body.instanceName).toBe("dy-web-australia-southeast1-1");
    // The DISCRIMINABLE field is the contract; the detail string is for humans only.
    expect(body.stillRunning).toBe(true);
    expect(body.detail).toMatch(/delete operation was still not DONE after 3 waits/);
    // 1 delete + exactly 3 waits, then it stopped.
    expect(computeCalls(calls)).toHaveLength(4);
  });

  it("gcp-instance-delete: a 2xx WITHOUT an operation is ok:false WITH stillRunning:true (unconfirmed, not an observed failure)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([{ body: {} }]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string; stillRunning?: true };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-delete");
    // Google may well have ACCEPTED this delete, so the caller must be able to re-run and resume.
    expect(body.stillRunning).toBe(true);
    expect(body.detail).toMatch(/HTTP 200 but no operation — cannot confirm the instance "dy-web-australia-southeast1-1" delete was accepted/);
    // The delete was issued once; with no operation name there is nothing to wait on.
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-instance-delete: an operation that FINISHES with errors is ok:false WITHOUT stillRunning (an observed failure, not an unconfirmed one)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-web", status: "RUNNING" } },
      {
        body: {
          name: "operation-del-web",
          status: "DONE",
          error: { errors: [{ code: "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE", message: "The instance is in use." }] },
        },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body).not.toHaveProperty("stillRunning");
    expect(body.detail).toMatch(/instance "dy-web-australia-southeast1-1" delete operation failed: The instance is in use/);
    expect(computeCalls(calls)).toHaveLength(2);
  });

  it("gcp-instance-delete: a 403 is ok:false naming compute.instances.delete, token not echoed, NO wait", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpInstanceDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([denied403("compute.instances.delete")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-delete");
    expect(body).not.toHaveProperty("stillRunning");
    expect(body.detail).toMatch(/denied the instance "dy-web-australia-southeast1-1" delete \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.instances.delete' permission");
    expect(body.detail).toMatch(/roles\/compute\.instanceAdmin\.v1/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-address-delete: DELETEs the REGIONAL reservation and WAITS for its operation", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-ip", status: "RUNNING" } },
      { body: { name: "operation-del-ip", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-address-delete",
      addressName: "dy-cell-gateway-ip",
      status: "deleted",
    });
    const [deleteCall, waitCall] = computeCalls(calls);
    expect(deleteCall.method).toBe("DELETE");
    expect(deleteCall.url).toBe(`${GCP_REGION_URL}/addresses/dy-cell-gateway-ip`);
    expect(waitCall.url).toBe(`${GCP_REGION_URL}/operations/operation-del-ip/wait`);
  });

  it("gcp-address-delete: a 404 is already-absent (ok:true); a 403 names compute.addresses.delete", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpAddressDeleteJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([notFound404("projects/dy-agency-proof/regions/australia-southeast1/addresses/dy-cell-gateway-ip")]);

    const absent = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await absent.json()).toEqual({
      ok: true,
      op: "gcp-address-delete",
      addressName: "dy-cell-gateway-ip",
      status: "already-absent",
    });

    vi.restoreAllMocks();
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGcpApiQueue([denied403("compute.addresses.delete")]);
    const denied = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await denied.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/denied the address "dy-cell-gateway-ip" delete \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.addresses.delete' permission");
  });

  it("gcp-firewall-delete: DELETEs the GLOBAL rule and waits on the GLOBAL operation", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-rule", status: "RUNNING" } },
      { body: { name: "operation-del-rule", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-firewall-delete",
      ruleName: "dy-cell-australia-southeast1-gw-ssh",
      status: "deleted",
    });
    expect(computeCalls(calls).map((call) => call.url)).toEqual([
      `${GCP_PROJECT_URL}/global/firewalls/dy-cell-australia-southeast1-gw-ssh`,
      `${GCP_PROJECT_URL}/global/operations/operation-del-rule/wait`,
    ]);
  });

  it("gcp-firewall-delete: a 404 is already-absent (ok:true); a 403 names compute.firewalls.delete", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpFirewallDeleteJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([notFound404("projects/dy-agency-proof/global/firewalls/dy-cell-australia-southeast1-gw-ssh")]);

    const absent = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await absent.json()).toEqual({
      ok: true,
      op: "gcp-firewall-delete",
      ruleName: "dy-cell-australia-southeast1-gw-ssh",
      status: "already-absent",
    });

    vi.restoreAllMocks();
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGcpApiQueue([denied403("compute.firewalls.delete")]);
    const denied = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await denied.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/denied the firewall rule "dy-cell-australia-southeast1-gw-ssh" delete \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.firewalls.delete' permission");
    expect(body.detail).toMatch(/roles\/compute\.securityAdmin/);
  });

  it("gcp-router-delete: DELETEs the REGIONAL router (its inline NAT goes with it — no separate NAT call)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-router", status: "RUNNING" } },
      { body: { name: "operation-del-router", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-router-delete",
      routerName: "dy-cell-australia-southeast1-router",
      status: "deleted",
    });
    // Exactly the router delete + its wait — the NAT is a FIELD of the router, never its own call.
    expect(computeCalls(calls).map((call) => call.url)).toEqual([
      `${GCP_REGION_URL}/routers/dy-cell-australia-southeast1-router`,
      `${GCP_REGION_URL}/operations/operation-del-router/wait`,
    ]);
  });

  it("gcp-router-delete: a 404 is already-absent (ok:true); a 403 names compute.routers.delete", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRouterDeleteJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([notFound404("projects/dy-agency-proof/regions/australia-southeast1/routers/dy-cell-australia-southeast1-router")]);

    const absent = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await absent.json()).toEqual({
      ok: true,
      op: "gcp-router-delete",
      routerName: "dy-cell-australia-southeast1-router",
      status: "already-absent",
    });

    vi.restoreAllMocks();
    vi.setSystemTime(new Date(FREEZE_MS));
    mockGcpApiQueue([denied403("compute.routers.delete")]);
    const denied = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await denied.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/denied the router "dy-cell-australia-southeast1-router" delete \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.routers.delete' permission");
  });

  it("gcp-network-delete: deletes the SUBNET first (waiting for it) and only THEN the network", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-subnet", status: "RUNNING" } }, // subnetworks.delete
      { body: { name: "operation-del-subnet", status: "DONE" } }, // regionOperations.wait
      { body: { name: "operation-del-net", status: "RUNNING" } }, // networks.delete
      { body: { name: "operation-del-net", status: "DONE" } }, // globalOperations.wait
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-network-delete",
      networkName: "dy-cell-australia-southeast1",
      subnetName: "dy-cell-australia-southeast1-subnet",
      subnetStatus: "deleted",
      networkStatus: "deleted",
    });
    // The ORDER is the contract: a networks.delete with a live subnet is Google's resourceInUse.
    const computed = computeCalls(calls);
    expect(computed.map((call) => call.url)).toEqual([
      `${GCP_REGION_URL}/subnetworks/dy-cell-australia-southeast1-subnet`,
      `${GCP_REGION_URL}/operations/operation-del-subnet/wait`,
      `${GCP_PROJECT_URL}/global/networks/dy-cell-australia-southeast1`,
      `${GCP_PROJECT_URL}/global/operations/operation-del-net/wait`,
    ]);
    expect(computed.map((call) => call.method)).toEqual(["DELETE", "POST", "DELETE", "POST"]);
  });

  it("gcp-network-delete: BOTH already gone (404 + 404) is ok:true already-absent, with NO wait calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      notFound404("projects/dy-agency-proof/regions/australia-southeast1/subnetworks/dy-cell-australia-southeast1-subnet"),
      notFound404("projects/dy-agency-proof/global/networks/dy-cell-australia-southeast1"),
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-network-delete",
      networkName: "dy-cell-australia-southeast1",
      subnetName: "dy-cell-australia-southeast1-subnet",
      subnetStatus: "already-absent",
      networkStatus: "already-absent",
    });
    expect(computeCalls(calls).map((call) => call.url)).toEqual([
      `${GCP_REGION_URL}/subnetworks/dy-cell-australia-southeast1-subnet`,
      `${GCP_PROJECT_URL}/global/networks/dy-cell-australia-southeast1`,
    ]);
  });

  it("gcp-network-delete: a re-run that already removed the subnet still removes the network (mixed statuses)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      notFound404("projects/dy-agency-proof/regions/australia-southeast1/subnetworks/dy-cell-australia-southeast1-subnet"),
      { body: { name: "operation-del-net", status: "RUNNING" } },
      { body: { name: "operation-del-net", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; subnetStatus: string; networkStatus: string };
    expect(body.ok).toBe(true);
    expect(body.subnetStatus).toBe("already-absent");
    expect(body.networkStatus).toBe("deleted");
  });

  it("gcp-network-delete: a FAILED subnet delete stops the op — the network delete is never issued", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    // Google's answer while something (a VM) still holds the subnet.
    const calls = mockGcpApiQueue([
      {
        status: 400,
        body: { error: { code: 400, message: "The subnetwork resource is already being used", errors: [{ reason: "resourceInUse" }] } },
      },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; networkName: string; subnetName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-network-delete");
    expect(body.networkName).toBe("dy-cell-australia-southeast1");
    expect(body.subnetName).toBe("dy-cell-australia-southeast1-subnet");
    expect(body.detail).toMatch(/subnetwork "dy-cell-australia-southeast1-subnet" delete failed with HTTP 400: .*already being used/);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-network-delete: an UNCONFIRMED subnet delete also stops the op — the network is never deleted under a live subnet", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      { body: { name: "operation-del-subnet", status: "RUNNING" } },
      { body: { name: "operation-del-subnet", status: "RUNNING" } },
      { body: { name: "operation-del-subnet", status: "RUNNING" } },
      { body: { name: "operation-del-subnet", status: "RUNNING" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/subnetwork "dy-cell-australia-southeast1-subnet" delete operation was still not DONE after 3 waits/);
    // 1 subnet delete + exactly 3 waits — the network delete never ran.
    expect(computeCalls(calls)).toHaveLength(4);
  });

  it("gcp-network-delete: a 403 on the SUBNET delete names compute.subnetworks.delete and issues no network delete", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([denied403("compute.subnetworks.delete")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/denied the subnetwork "dy-cell-australia-southeast1-subnet" delete \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.subnetworks.delete' permission");
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-network-delete: a 403 on the NETWORK delete names compute.networks.delete (the subnet already went)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpNetworkDeleteJob();
    const signature = await signAsApp(job, privateKey);
    mockGcpApiQueue([
      notFound404("projects/dy-agency-proof/regions/australia-southeast1/subnetworks/dy-cell-australia-southeast1-subnet"),
      denied403("compute.networks.delete"),
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/denied the network "dy-cell-australia-southeast1" delete \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.networks.delete' permission");
    expect(body.detail).toMatch(/roles\/compute\.networkAdmin/);
  });

  it("the five teardown ops REJECT a project that is not the SA key's own project — ZERO GCP calls", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const otherProjectKey = await makeServiceAccountKey("some-other-project");
    const jobs = [
      gcpInstanceDeleteJob(),
      gcpAddressDeleteJob(),
      gcpFirewallDeleteJob(),
      gcpRouterDeleteJob(),
      gcpNetworkDeleteJob(),
    ];
    for (const job of jobs) {
      const signature = await signAsApp(job, privateKey);
      const calls = mockGcpApiQueue([{ body: { name: "operation-should-not-happen", status: "RUNNING" } }]);
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/own project/);
      expect(calls).toHaveLength(0);
      vi.restoreAllMocks();
    }
  });

  it("the five teardown ops report a clean failure and touch NO API when GCP_SERVICE_ACCOUNT_KEY is missing", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const jobs = [
      gcpInstanceDeleteJob(),
      gcpAddressDeleteJob(),
      gcpFirewallDeleteJob(),
      gcpRouterDeleteJob(),
      gcpNetworkDeleteJob(),
    ];
    for (const job of jobs) {
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      // Every OTHER agency credential is present — none may be used as a substitute.
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      expect(response.status).toBe(200);
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/GCP_SERVICE_ACCOUNT_KEY is not configured/);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  it("the teardown ops given another op's params are 400 with NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const jobs = [
      // No zone / name.
      gcpInstanceDeleteJob({ params: JSON.stringify(GCP_ADDRESS_DELETE_PARAMS) }),
      // No addressName.
      gcpAddressDeleteJob({ params: JSON.stringify(GCP_ROUTER_DELETE_PARAMS) }),
      // No ruleName.
      gcpFirewallDeleteJob({ params: JSON.stringify(GCP_NETWORK_DELETE_PARAMS) }),
      // No routerName.
      gcpRouterDeleteJob({ params: JSON.stringify(GCP_INSTANCE_DELETE_PARAMS) }),
      // No networkName / subnetName.
      gcpNetworkDeleteJob({ params: JSON.stringify(GCP_ADDRESS_DELETE_PARAMS) }),
    ];
    for (const job of jobs) {
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  // ── gcp-instance-set-metadata through the registry (planning/47) ──────────────────────
  // The in-place update op. Load-bearing assertions: the Worker SUBSTITUTES its own S3_* values for
  // the allowlisted placeholders BEFORE any Google call (an unknown placeholder or a missing secret
  // touches NOTHING — not even the token mint); the write goes out under the fingerprint it READ,
  // with every unrelated existing key preserved IN PLACE; a stale fingerprint (412) surfaces as the
  // DISCRIMINABLE `staleFingerprint: true`, never a blind retry; and no secret — the agency's S3
  // secret, the script's own restic line, the access token — ever appears in a result or detail.

  const FILE_NODE_URL = `${GCP_ZONE_URL}/instances/dy-file-australia-southeast1-1`;
  /** instances.get for the file node with an existing boot script and two UNRELATED keys around it. */
  function fileNodeInstance(overrides: Record<string, unknown> = {}) {
    return {
      body: {
        name: "dy-file-australia-southeast1-1",
        status: "RUNNING",
        metadata: {
          fingerprint: "fp-abc123",
          items: [
            { key: "enable-oslogin", value: "TRUE" },
            { key: "startup-script", value: "#!/bin/bash\necho old\n" },
            { key: "dy-cell-bundle", value: "20260916-9c25cfd" },
          ],
        },
        ...overrides,
      },
    };
  }
  /** sha256 hex of a string's UTF-8 bytes, with Web Crypto (what the Worker reports as valuesSha256). */
  async function sha256HexOf(text: string): Promise<string> {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
    return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  }
  /** Google's 412 for a setMetadata whose fingerprint is stale. */
  const STALE_FINGERPRINT_412 = {
    status: 412,
    body: {
      error: {
        code: 412,
        message: "Supplied fingerprint does not match current metadata fingerprint.",
        errors: [{ reason: "conditionNotMet", message: "Supplied fingerprint does not match current metadata fingerprint." }],
      },
    },
  };

  it("gcp-instance-set-metadata: substitutes the allowlisted placeholders from the Worker's OWN S3_* secrets, MERGES under the read fingerprint (unrelated keys survive in place), WAITS to DONE — and echoes no secret", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(), // instances.get
      { body: { name: "operation-setmeta", status: "RUNNING", operationType: "setMetadata" } }, // instances.setMetadata
      { body: { name: "operation-setmeta", status: "DONE" } }, // zoneOperations.wait
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-instance-set-metadata",
      instanceName: "dy-file-australia-southeast1-1",
      keysSet: ["startup-script"],
      placeholdersSubstituted: [
        "@@DY_T2_S3_ACCESS_KEY_ID@@",
        "@@DY_T2_S3_SECRET_ACCESS_KEY@@",
        "@@DY_T2_S3_ENDPOINT@@",
        "@@DY_T2_S3_BUCKET@@",
        "@@DY_T2_S3_REGION@@",
        "@@DY_T1_S3_BUCKET@@",
      ],
      // hub#64: the RESOLVED values of the four non-secret placeholders, so the operator sees WHICH
      // bucket Tier-1 landed on rather than only that a substitution happened. envWith() leaves
      // S3_BACKUP_BUCKET unset, so Tier-1 falls back to S3_BUCKET and the two buckets are equal.
      placeholderValues: {
        "@@DY_T2_S3_ENDPOINT@@": "https://acct123.r2.example.test",
        "@@DY_T2_S3_BUCKET@@": "agency-backups",
        "@@DY_T2_S3_REGION@@": "auto",
        "@@DY_T1_S3_BUCKET@@": "agency-backups",
      },
      // planning/47: the hash of the script AS WRITTEN (after the substitution), never the script.
      valuesSha256: { "startup-script": await sha256HexOf(FILE_NODE_BOOT_SCRIPT_RENDERED) },
      unchangedKeys: [],
      expectedFingerprintChecked: false,
      operationName: "operation-setmeta",
    });
    // Names only in the result — never the agency's secret, the script's restic line, or the token.
    const resultText = JSON.stringify(resultBody);
    expect(resultText).not.toContain("s3-secret-example");
    expect(resultText).not.toContain("s3-akid-example");
    expect(resultText).not.toContain("fixture-restic-password");
    expect(resultText).not.toContain(GCP_ACCESS_TOKEN);
    // The two CREDENTIAL placeholders are ABSENT from the value map — not masked, not truncated.
    const reported = (resultBody as { placeholderValues: Record<string, string> }).placeholderValues;
    expect(Object.keys(reported)).not.toContain("@@DY_T2_S3_ACCESS_KEY_ID@@");
    expect(Object.keys(reported)).not.toContain("@@DY_T2_S3_SECRET_ACCESS_KEY@@");

    const [tokenCall] = calls;
    expect(tokenCall.url).toBe("https://oauth2.googleapis.com/token");
    expect(jwtClaimsOf(tokenCall.form?.get("assertion") ?? "").scope).toBe(GOOGLE_SCOPE_CLOUD_PLATFORM);

    const [getCall, setCall, waitCall] = computeCalls(calls);
    expect(getCall.method).toBe("GET");
    expect(getCall.url).toBe(FILE_NODE_URL);
    expect(getCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(setCall.method).toBe("POST");
    expect(setCall.url).toBe(`${FILE_NODE_URL}/setMetadata`);
    expect(setCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    // The fingerprint we READ is the one we WRITE under; the two unrelated keys are untouched and in
    // their original positions; the named key is replaced in place with the RENDERED script.
    expect(setCall.body).toEqual({
      fingerprint: "fp-abc123",
      items: [
        { key: "enable-oslogin", value: "TRUE" },
        { key: "startup-script", value: FILE_NODE_BOOT_SCRIPT_RENDERED },
        { key: "dy-cell-bundle", value: "20260916-9c25cfd" },
      ],
    });
    // Not a single placeholder sigil survives into the boot script Google receives.
    expect(setCall.rawBody).not.toContain("@@");
    expect(waitCall.method).toBe("POST");
    expect(waitCall.url).toBe(`${GCP_ZONE_URL}/operations/operation-setmeta/wait`);
    expect(computeCalls(calls)).toHaveLength(3);
  });

  it("gcp-instance-set-metadata: a VM with no startup-script yet gets it APPENDED after its existing items (nothing else changes); a value with no placeholder needs NO S3_* configured", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const plainScript = "#!/bin/bash\necho 'no placeholders'\n";
    const job = gcpSetMetadataJob({
      params: JSON.stringify({ ...GCP_SET_METADATA_PARAMS, items: [{ key: "startup-script", value: plainScript }] }),
    });
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance({
        metadata: {
          fingerprint: "fp-abc123",
          items: [
            { key: "enable-oslogin", value: "TRUE" },
            { key: "dy-cell-bundle", value: "20260916-9c25cfd" },
          ],
        },
      }),
      { body: { name: "operation-setmeta-2", status: "RUNNING" } },
      { body: { name: "operation-setmeta-2", status: "DONE" } },
    ]);

    // Every S3_* variable UNSET: a value without a placeholder must not even look at them.
    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({
        GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey,
        S3_ACCESS_KEY_ID: undefined,
        S3_SECRET_ACCESS_KEY: undefined,
        S3_BUCKET: undefined,
        S3_REGION: undefined,
        S3_ENDPOINT: undefined,
      }),
    );
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instance-set-metadata",
      instanceName: "dy-file-australia-southeast1-1",
      keysSet: ["startup-script"],
      placeholdersSubstituted: [],
      // Nothing was substituted, so there is nothing to report a value for.
      placeholderValues: {},
      valuesSha256: { "startup-script": await sha256HexOf(plainScript) },
      unchangedKeys: [],
      expectedFingerprintChecked: false,
      operationName: "operation-setmeta-2",
    });
    const [, setCall] = computeCalls(calls);
    expect(setCall.body).toEqual({
      fingerprint: "fp-abc123",
      items: [
        { key: "enable-oslogin", value: "TRUE" },
        { key: "dy-cell-bundle", value: "20260916-9c25cfd" },
        { key: "startup-script", value: plainScript },
      ],
    });
  });

  it("gcp-instance-set-metadata: the KEY allowlist through /actuate — `ssh-keys` alone, and a MIXED list of startup-script + ssh-keys, are both refused WHOLE as 400 with NO Google call (no token mint, no read, no write)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const sshKeyItem = { key: "ssh-keys", value: "jason:ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXT" };
    const jobs = [
      gcpSetMetadataJob({ params: JSON.stringify({ ...GCP_SET_METADATA_PARAMS, items: [sshKeyItem] }) }),
      // Mixed, allowed key FIRST: the valid startup-script must NOT be applied while ssh-keys is refused.
      gcpSetMetadataJob({ params: JSON.stringify({ ...GCP_SET_METADATA_PARAMS, items: [GCP_SET_METADATA_PARAMS.items[0], sshKeyItem] }) }),
      // Mixed, disallowed key FIRST.
      gcpSetMetadataJob({ params: JSON.stringify({ ...GCP_SET_METADATA_PARAMS, items: [sshKeyItem, GCP_SET_METADATA_PARAMS.items[0]] }) }),
    ];
    for (const job of jobs) {
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      const body = (await response.json()) as { ok: boolean; error: string; reason: string };
      expect(body.ok).toBe(false);
      expect(body.error).toBe("invalid params");
      expect(body.reason).toBe('each items entry\'s key must be one of the allowlisted metadata keys (startup-script); got "ssh-keys"');
      // Nothing was applied, partially or otherwise: not one outbound request.
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });

  it("gcp-instance-set-metadata: an UNKNOWN @@PLACEHOLDER@@ is REFUSED — ok:false naming the token, NO Google call at all (not even the token mint), and no script text echoed", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const script =
      "#!/bin/bash\n" +
      "readonly DY_T2_BUCKET='@@DY_T2_S3_BUCKET@@'\n" +
      "readonly RESTIC_PASSWORD='@@DY_RESTIC_PASSWORD@@'\n" +
      "readonly SENTINEL='script-text-must-not-echo'\n";
    const job = gcpSetMetadataJob({
      params: JSON.stringify({ ...GCP_SET_METADATA_PARAMS, items: [{ key: "startup-script", value: script }] }),
    });
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; instanceName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-set-metadata");
    expect(body.instanceName).toBe("dy-file-australia-southeast1-1");
    expect(body.detail).toMatch(/metadata key "startup-script": the placeholder @@DY_RESTIC_PASSWORD@@ is not on this Worker's allowlist/);
    expect(body.detail).toMatch(/refusing to write it into instance metadata/);
    expect(body.detail).not.toContain("script-text-must-not-echo");
    expect(body.detail).not.toContain("agency-backups");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-set-metadata: a MISSING required S3 secret FAILS (naming the variable) rather than substituting an empty credential — NO Google call", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey, S3_SECRET_ACCESS_KEY: undefined }),
    );
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/S3_SECRET_ACCESS_KEY is not configured on this Worker/);
    expect(body.detail).toMatch(/refusing to write a boot script with an empty one/);
    expect(body.detail).not.toContain("s3-akid-example");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-set-metadata: hub#64 — an S3_BACKUP_BUCKET holding a URL is refused BEFORE the token mint and any Google call, naming the variable", async () => {
    // The live 2026-10-06 mistake, through the whole route: the agency's S3 API URL in the optional
    // Tier-1 bucket secret. The refusal must cost nothing — no minted credential, no instance read,
    // certainly no metadata write — exactly like the unknown-placeholder and missing-secret refusals.
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey, S3_BACKUP_BUCKET: "https://acct123.r2.example.test" }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { ok: boolean; op: string; instanceName: string; detail: string };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-set-metadata");
    expect(body.detail).toMatch(/metadata key "startup-script": S3_BACKUP_BUCKET looks like an endpoint URL, not a bucket name/);
    expect(body.detail).not.toContain("acct123");
    expect(body.detail).not.toContain("fixture-restic-password");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("gcp-instance-set-metadata: hub#64 — a SET S3_BACKUP_BUCKET is reported as Tier-1's own bucket, DIFFERENT from Tier-2's", async () => {
    // The whole point of the value report: the two buckets differ, visibly, from the control plane.
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(),
      { body: { name: "operation-setmeta-t1", status: "RUNNING" } },
      { body: { name: "operation-setmeta-t1", status: "DONE" } },
    ]);

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey, S3_BACKUP_BUCKET: "agency-backups-tier1" }),
    );
    const body = (await response.json()) as { ok: boolean; placeholderValues: Record<string, string> };
    expect(body.ok).toBe(true);
    expect(body.placeholderValues["@@DY_T1_S3_BUCKET@@"]).toBe("agency-backups-tier1");
    expect(body.placeholderValues["@@DY_T2_S3_BUCKET@@"]).toBe("agency-backups");
    expect(Object.keys(body.placeholderValues).sort()).toEqual([
      "@@DY_T1_S3_BUCKET@@",
      "@@DY_T2_S3_BUCKET@@",
      "@@DY_T2_S3_ENDPOINT@@",
      "@@DY_T2_S3_REGION@@",
    ]);
    // The published script really carries the split, not just the report.
    const [, setCall] = computeCalls(calls);
    const written = (setCall.body as { items: Array<{ key: string; value: string }> }).items[1];
    expect(written.value).toContain("readonly DY_T1_BUCKET='agency-backups-tier1'\n");
    expect(written.value).toContain("readonly DY_T2_BUCKET='agency-backups'\n");
  });

  it("gcp-instance-set-metadata: an UNSET S3_ENDPOINT substitutes '' (the backup runner's encoding of native AWS) while the credentials still substitute for real", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(),
      { body: { name: "operation-setmeta-3", status: "RUNNING" } },
      { body: { name: "operation-setmeta-3", status: "DONE" } },
    ]);

    const response = await worker.fetch(
      actuateRequest({ job, signature }),
      envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey, S3_ENDPOINT: undefined, S3_REGION: "ap-southeast-2" }),
    );
    const body = (await response.json()) as { ok: boolean };
    expect(body.ok).toBe(true);
    const [, setCall] = computeCalls(calls);
    const written = (setCall.body as { items: Array<{ key: string; value: string }> }).items[1];
    expect(written.key).toBe("startup-script");
    expect(written.value).toContain("readonly DY_T2_ENDPOINT=''\n");
    expect(written.value).toContain("readonly DY_T2_ACCESS_KEY_ID='s3-akid-example'\n");
    expect(written.value).toContain("readonly DY_T2_SECRET_ACCESS_KEY='s3-secret-example'\n");
    expect(written.value).toContain("readonly DY_T2_REGION='ap-southeast-2'\n");
    expect(written.value).not.toContain("@@");
  });

  it("gcp-instance-set-metadata: a STALE fingerprint (412) is ok:false with the DISCRIMINABLE staleFingerprint:true — nothing written, NO blind re-read/re-write, NO wait", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([fileNodeInstance(), STALE_FINGERPRINT_412]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; op: string; detail: string; staleFingerprint?: true; unconfirmed?: true };
    expect(body.ok).toBe(false);
    expect(body.op).toBe("gcp-instance-set-metadata");
    // The FIELD is the contract; the detail is for humans.
    expect(body.staleFingerprint).toBe(true);
    expect(body).not.toHaveProperty("unconfirmed");
    expect(body.detail).toMatch(/changed between read and write \(HTTP 412, stale fingerprint\)/);
    expect(body.detail).toMatch(/nothing was written; re-run to merge against the current metadata/);
    // Exactly one GET + one setMetadata — the Worker did NOT loop on a fresh fingerprint.
    expect(computeCalls(calls)).toHaveLength(2);
    expect(JSON.stringify(body)).not.toContain("s3-secret-example");
  });

  it("gcp-instance-set-metadata: an instance that is NOT there is ok:false (nothing to update — a 404 is not a converged success here), NO write", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([notFound404("projects/dy-agency-proof/zones/australia-southeast1-a/instances/dy-file-australia-southeast1-1")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/instance "dy-file-australia-southeast1-1" was not found in project "dy-agency-proof" — nothing to update/);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-instance-set-metadata: an instance read WITHOUT a metadata fingerprint is refused — no unguarded write", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([fileNodeInstance({ metadata: { items: [] } })]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.detail).toMatch(/returned no metadata fingerprint — refusing to write metadata without the concurrency guard/);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-instance-set-metadata: a write whose operation is still not DONE after the ONE bounded wait is ok:false with unconfirmed:true (re-run converges)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(),
      { body: { name: "operation-setmeta-slow", status: "RUNNING" } },
      { body: { name: "operation-setmeta-slow", status: "RUNNING" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string; unconfirmed?: true; staleFingerprint?: true };
    expect(body.ok).toBe(false);
    expect(body.unconfirmed).toBe(true);
    expect(body).not.toHaveProperty("staleFingerprint");
    expect(body.detail).toMatch(/metadata write operation was still not DONE after 1 waits/);
    // 1 GET + 1 setMetadata + exactly 1 wait.
    expect(computeCalls(calls)).toHaveLength(3);
  });

  it("gcp-instance-set-metadata: a 403 on the write names compute.instances.setMetadata, token not echoed, NO wait", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpSetMetadataJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([fileNodeInstance(), denied403("compute.instances.setMetadata")]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; detail: string; staleFingerprint?: true };
    expect(body.ok).toBe(false);
    expect(body).not.toHaveProperty("staleFingerprint");
    expect(body.detail).toMatch(/denied setting metadata on instance "dy-file-australia-southeast1-1" \(HTTP 403\)/);
    expect(body.detail).toContain("Required 'compute.instances.setMetadata' permission");
    expect(body.detail).toMatch(/roles\/compute\.instanceAdmin\.v1/);
    expect(JSON.stringify(body)).not.toContain(GCP_ACCESS_TOKEN);
    expect(computeCalls(calls)).toHaveLength(2);
  });

  // ── gcp-instance-restart through the registry (planning/47) ───────────────────────────
  // A GRACEFUL stop then start (never reset — the file node is an NFS server). Load-bearing
  // assertions: a RUNNING VM is stopped (operation WAITED to DONE) and then started (waited again);
  // a TERMINATED VM is only started ("already-stopped"); a transitional VM is refused, not raced;
  // and a failure names the PHASE plus whether the VM was confirmed stopped, with `unconfirmed`
  // only when Google accepted the action but the bounded wait could not see it finish.

  it("gcp-instance-restart: RUNNING -> stop (wait DONE) -> start (wait DONE) is ok:true stopped+started, with both operation names, agency SA only", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(), // instances.get -> RUNNING
      { body: { name: "operation-stop", status: "RUNNING", operationType: "stop" } }, // instances.stop
      { body: { name: "operation-stop", status: "DONE" } }, // wait -> TERMINATED
      { body: { name: "operation-start", status: "RUNNING", operationType: "start" } }, // instances.start
      { body: { name: "operation-start", status: "DONE" } }, // wait -> RUNNING
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(response.status).toBe(200);
    const resultBody = await response.json();
    expect(resultBody).toEqual({
      ok: true,
      op: "gcp-instance-restart",
      instanceName: "dy-file-australia-southeast1-1",
      stopStatus: "stopped",
      startStatus: "started",
      stopOperationName: "operation-stop",
      startOperationName: "operation-start",
    });
    expect(JSON.stringify(resultBody)).not.toContain(GCP_ACCESS_TOKEN);

    const [getCall, stopCall, stopWait, startCall, startWait] = computeCalls(calls);
    expect(getCall.method).toBe("GET");
    expect(getCall.url).toBe(FILE_NODE_URL);
    // stop, NOT reset — and an empty body.
    expect(stopCall.method).toBe("POST");
    expect(stopCall.url).toBe(`${FILE_NODE_URL}/stop`);
    expect(stopCall.body).toBeUndefined();
    expect(stopCall.auth).toBe(`Bearer ${GCP_ACCESS_TOKEN}`);
    expect(stopWait.url).toBe(`${GCP_ZONE_URL}/operations/operation-stop/wait`);
    expect(startCall.method).toBe("POST");
    expect(startCall.url).toBe(`${FILE_NODE_URL}/start`);
    expect(startCall.body).toBeUndefined();
    expect(startWait.url).toBe(`${GCP_ZONE_URL}/operations/operation-start/wait`);
    expect(computeCalls(calls)).toHaveLength(5);
    expect(computeCalls(calls).some((call) => call.url.endsWith("/reset"))).toBe(false);
  });

  it("gcp-instance-restart: a VM already TERMINATED is only STARTED — stopStatus already-stopped, no stop call, no stopOperationName", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance({ status: "TERMINATED" }),
      { body: { name: "operation-start", status: "RUNNING" } },
      { body: { name: "operation-start", status: "DONE" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    expect(await response.json()).toEqual({
      ok: true,
      op: "gcp-instance-restart",
      instanceName: "dy-file-australia-southeast1-1",
      stopStatus: "already-stopped",
      startStatus: "started",
      startOperationName: "operation-start",
    });
    const [, startCall] = computeCalls(calls);
    expect(startCall.url).toBe(`${FILE_NODE_URL}/start`);
    expect(computeCalls(calls)).toHaveLength(3);
  });

  it("gcp-instance-restart: a VM in a TRANSITIONAL state (STOPPING) is refused — phase stop, stopped:false, no action issued", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([fileNodeInstance({ status: "STOPPING" })]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; phase: string; stopped: boolean; detail: string; unconfirmed?: true };
    expect(body.ok).toBe(false);
    expect(body.phase).toBe("stop");
    expect(body.stopped).toBe(false);
    expect(body).not.toHaveProperty("unconfirmed");
    expect(body.detail).toMatch(/is STOPPING — a restart needs it RUNNING .* or TERMINATED .*; re-run once it settles/);
    expect(computeCalls(calls)).toHaveLength(1);
  });

  it("gcp-instance-restart: a stop still not DONE after its TWO bounded waits is phase stop, stopped:false, unconfirmed:true — the start is NEVER issued", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(),
      { body: { name: "operation-stop", status: "RUNNING" } },
      { body: { name: "operation-stop", status: "RUNNING" } },
      { body: { name: "operation-stop", status: "RUNNING" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; phase: string; stopped: boolean; detail: string; unconfirmed?: true };
    expect(body.ok).toBe(false);
    expect(body.phase).toBe("stop");
    expect(body.stopped).toBe(false);
    expect(body.unconfirmed).toBe(true);
    expect(body.detail).toMatch(/stop operation was still not DONE after 2 waits/);
    // GET + stop + exactly 2 waits; no start.
    expect(computeCalls(calls)).toHaveLength(4);
    expect(computeCalls(calls).some((call) => call.url.endsWith("/start"))).toBe(false);
  });

  it("gcp-instance-restart: stop confirmed but the start not DONE after its ONE wait is phase start, stopped:TRUE, unconfirmed:true (the operator-visible 'down and not back' case)", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(),
      { body: { name: "operation-stop", status: "RUNNING" } },
      { body: { name: "operation-stop", status: "DONE" } },
      { body: { name: "operation-start", status: "RUNNING" } },
      { body: { name: "operation-start", status: "RUNNING" } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; phase: string; stopped: boolean; detail: string; unconfirmed?: true };
    expect(body.ok).toBe(false);
    expect(body.phase).toBe("start");
    expect(body.stopped).toBe(true);
    expect(body.unconfirmed).toBe(true);
    expect(body.detail).toMatch(/start operation was still not DONE after 1 waits/);
    expect(computeCalls(calls)).toHaveLength(5);
  });

  it("gcp-instance-restart: a stop operation that FINISHES with errors is phase stop WITHOUT unconfirmed (an observed failure), and the start is never issued", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const calls = mockGcpApiQueue([
      fileNodeInstance(),
      { body: { name: "operation-stop", status: "RUNNING" } },
      { body: { name: "operation-stop", status: "DONE", error: { errors: [{ code: "INTERNAL_ERROR", message: "Guest shutdown failed." }] } } },
    ]);

    const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const body = (await response.json()) as { ok: boolean; phase: string; stopped: boolean; detail: string };
    expect(body.ok).toBe(false);
    expect(body.phase).toBe("stop");
    expect(body.stopped).toBe(false);
    expect(body).not.toHaveProperty("unconfirmed");
    expect(body.detail).toMatch(/instance "dy-file-australia-southeast1-1" stop operation failed: Guest shutdown failed/);
    expect(computeCalls(calls)).toHaveLength(3);
  });

  it("gcp-instance-restart: a 403 on the stop names compute.instances.stop (phase stop, token not echoed); a missing instance is phase stop too", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    const job = gcpRestartJob();
    const signature = await signAsApp(job, privateKey);
    const deniedCalls = mockGcpApiQueue([fileNodeInstance(), denied403("compute.instances.stop")]);

    const deniedResponse = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const denied = (await deniedResponse.json()) as { ok: boolean; phase: string; stopped: boolean; detail: string };
    expect(denied.ok).toBe(false);
    expect(denied.phase).toBe("stop");
    expect(denied.stopped).toBe(false);
    expect(denied.detail).toMatch(/denied the instance "dy-file-australia-southeast1-1" stop \(HTTP 403\)/);
    expect(denied.detail).toContain("Required 'compute.instances.stop' permission");
    expect(JSON.stringify(denied)).not.toContain(GCP_ACCESS_TOKEN);
    expect(computeCalls(deniedCalls)).toHaveLength(2);
    vi.restoreAllMocks();

    const missingCalls = mockGcpApiQueue([notFound404("projects/dy-agency-proof/zones/australia-southeast1-a/instances/dy-file-australia-southeast1-1")]);
    const missingResponse = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
    const missing = (await missingResponse.json()) as { ok: boolean; phase: string; stopped: boolean; detail: string };
    expect(missing.ok).toBe(false);
    expect(missing.phase).toBe("stop");
    expect(missing.stopped).toBe(false);
    expect(missing.detail).toMatch(/was not found in project "dy-agency-proof"/);
    expect(computeCalls(missingCalls)).toHaveLength(1);
  });

  it("the two update ops report a clean failure and touch NO API when GCP_SERVICE_ACCOUNT_KEY is missing; are pinned to the key's OWN project; and are 400 on another op's params", async () => {
    vi.setSystemTime(new Date(FREEZE_MS));
    for (const job of [gcpSetMetadataJob(), gcpRestartJob()]) {
      const signature = await signAsApp(job, privateKey);
      // No SA key — every OTHER agency credential is present and none may substitute.
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith());
      const body = (await response.json()) as { ok: boolean; detail: string };
      expect(body.ok).toBe(false);
      expect(body.detail).toMatch(/GCP_SERVICE_ACCOUNT_KEY is not configured/);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();

      // A key for ANOTHER project: refused before any Compute call.
      const otherProjectKey = await makeServiceAccountKey("some-other-project");
      const calls = mockGcpApiQueue([{ body: { name: "should-not-happen" } }]);
      const pinned = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: otherProjectKey }));
      const pinnedBody = (await pinned.json()) as { ok: boolean; detail: string };
      expect(pinnedBody.ok).toBe(false);
      expect(pinnedBody.detail).toMatch(/own project/);
      expect(calls).toHaveLength(0);
      vi.restoreAllMocks();
    }

    // Another op's params (no items / no zone): 400, nothing called.
    const wrongParamsJobs = [
      gcpSetMetadataJob({ params: JSON.stringify(GCP_INSTANCE_DELETE_PARAMS) }),
      gcpRestartJob({ params: JSON.stringify(GCP_ADDRESS_DELETE_PARAMS) }),
    ];
    for (const job of wrongParamsJobs) {
      const signature = await signAsApp(job, privateKey);
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const response = await worker.fetch(actuateRequest({ job, signature }), envWith({ GCP_SERVICE_ACCOUNT_KEY: serviceAccountKey }));
      expect(response.status).toBe(400);
      expect(fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
    }
  });
});

// ── cf-tunnel-config: the appended catch-all rule ──────────────────────────────────────────
// The actuator writes the FULL ingress (a PUT) and appends the catch-all itself. Pin the two shapes
// the config PUT can take: the default (http_status:404 — every pre-existing caller) and a caller-
// named service (a cell's web-node nginx, so site hosts on the cell route by nginx server_name).
describe("actuateCfTunnelConfig: the catch-all rule", () => {
  const TUNNEL_ID = "031b5bee-a61a-444f-882e-451fd644e59f";
  const RULE = { hostname: "cell-australia-southeast2.example.com", service: "http://dy-web-x.internal:9440" };
  const env: Env = {
    APP_BASE_URL: "https://app.example.test",
    DY_CLIENT_ID: "client-abc",
    DY_CLIENT_SECRET: "secret-xyz",
    CF_DNS_API_TOKEN: "cf-dns-token-abc",
    NONCE_STORE: undefined as unknown as Env["NONCE_STORE"],
  };

  /** Mock CF: account resolution + the config PUT; returns the PUT body's ingress for assertions. */
  function mockConfigPut(): { putIngress: () => Array<{ hostname?: string; service: string }> | null } {
    let captured: Array<{ hostname?: string; service: string }> | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/accounts?per_page=1")) {
        return new Response(JSON.stringify({ success: true, result: [{ id: "acct-cf-1" }] }), { status: 200 });
      }
      if (url.endsWith(`/accounts/acct-cf-1/cfd_tunnel/${TUNNEL_ID}/configurations`) && init?.method === "PUT") {
        captured = (JSON.parse(String(init.body)) as { config: { ingress: Array<{ hostname?: string; service: string }> } }).config.ingress;
        return new Response(JSON.stringify({ success: true, result: {} }), { status: 200 });
      }
      throw new Error(`unexpected fetch to ${url}`);
    });
    return { putIngress: () => captured };
  }

  it("omitted catchAllService => the config ends with http_status:404 (unchanged default)", async () => {
    const { putIngress } = mockConfigPut();
    const result = await actuateCfTunnelConfig({ tunnelId: TUNNEL_ID, ingress: [RULE] }, env);
    expect(result).toEqual({ ok: true, op: "cf-tunnel-config", tunnelId: TUNNEL_ID, ruleCount: 1 });
    expect(putIngress()).toEqual([RULE, { service: "http_status:404" }]);
  });

  it("a given catchAllService becomes the LAST (hostname-less) rule, after every named rule", async () => {
    const { putIngress } = mockConfigPut();
    const result = await actuateCfTunnelConfig(
      { tunnelId: TUNNEL_ID, ingress: [RULE], catchAllService: "http://dy-web-x.internal:80" },
      env,
    );
    expect(result.ok).toBe(true);
    expect(putIngress()).toEqual([RULE, { service: "http://dy-web-x.internal:80" }]);
    // ruleCount reports the NAMED rules only — the catch-all is the actuator's, not the caller's.
    expect(result.ok && result.ruleCount).toBe(1);
  });
});

// ── edge page-cache rule builder (Worker copy — TWIN of the orchestrator's) ─────────────

describe("buildEdgeCacheRules: the Worker builds BOTH rules from three narrow inputs", () => {
  // ── THE TWIN PROOF ───────────────────────────────────────────────────────────────────
  // The two blocks below are the literal text BOTH repos must emit for the SAME zone. They are
  // duplicated VERBATIM in orchestrator.doubleyoup.com/src/edge-cache-rule.test.ts (there as
  // TWIN_CACHE_EXPRESSION / TWIN_BYPASS_EXPRESSION), and both repos assert against them — so a
  // change made on only one side of the twin fails that side's test.
  // The host clause, pinned on its own as well: the internal `<slug>-production.<zone>` routing
  // hosts OR a foreign domain on the zone (a Cloudflare-for-SaaS custom hostname = a CUSTOMER
  // DOMAIN), minus the zone apex and the branded media hosts. See edge-cache-rule.ts's
  // "WHICH HOSTS" header for why each exclusion is there and why `contains` rather than `ends_with`.
  const EXPECTED_HOST_CLAUSE =
    '(ends_with(http.host, "-production.example.com") or (not http.host contains ".example.com" ' +
    'and http.host ne "example.com" and not starts_with(http.host, "media.")))';

  const EXPECTED_EXPRESSION = [
    '(http.request.method in {"GET" "HEAD"})',
    'and (ends_with(http.host, "-production.example.com") or (not http.host contains ".example.com" and http.host ne "example.com" and not starts_with(http.host, "media.")))',
    'and (http.request.uri.path.extension in {"" "php" "html"})',
    'and not starts_with(http.request.uri.path, "/wp-admin")',
    'and not starts_with(http.request.uri.path, "/wp-login.php")',
    'and not starts_with(http.request.uri.path, "/wp-json")',
    'and not starts_with(http.request.uri.path, "/xmlrpc.php")',
    'and not starts_with(http.request.uri.path, "/wp-cron.php")',
    'and not starts_with(http.request.uri.path, "/cart")',
    'and not starts_with(http.request.uri.path, "/checkout")',
    'and not starts_with(http.request.uri.path, "/my-account")',
    'and not starts_with(http.request.uri.path, "/wc-api")',
    'and not http.request.uri.query contains "preview="',
    'and not http.request.uri.query contains "add-to-cart"',
    'and not http.request.uri.query contains "wc-ajax"',
    'and not http.cookie contains "wordpress_logged_in_"',
    'and not http.cookie contains "wp-postpass_"',
    'and not http.cookie contains "comment_author_"',
    'and not http.cookie contains "wp_woocommerce_session_"',
    'and not http.cookie contains "woocommerce_cart_hash"',
    'and not http.cookie contains "woocommerce_recently_viewed"',
    'and not http.cookie contains "store_notice"',
  ].join(" ");

  // The BYPASS rule: the same host + HTML-page clauses, then the personal cookies ORed. Byte-identical
  // to the orchestrator's pin.
  const EXPECTED_BYPASS_EXPRESSION = [
    '(ends_with(http.host, "-production.example.com") or (not http.host contains ".example.com" and http.host ne "example.com" and not starts_with(http.host, "media.")))',
    'and (http.request.uri.path.extension in {"" "php" "html"})',
    'and (http.cookie contains "wordpress_logged_in_"',
    'or http.cookie contains "wp-postpass_"',
    'or http.cookie contains "comment_author_"',
    'or http.cookie contains "wp_woocommerce_session_"',
    'or http.cookie contains "woocommerce_cart_hash"',
    'or http.cookie contains "woocommerce_recently_viewed"',
    'or http.cookie contains "store_notice")',
  ].join(" ");

  it("builds the exact TWO rule bodies (description, expression, action, action_parameters, enabled)", () => {
    const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    expect(built).toEqual({
      ok: true,
      rules: {
        bypass: {
          description: "doubleyoup: edge page cache (bypass personal cookies)",
          expression: EXPECTED_BYPASS_EXPRESSION,
          action: "set_cache_settings",
          // BYPASS: a personal-cookie request is neither served from nor stored to the cache.
          action_parameters: { cache: false },
          enabled: true,
        },
        cache: {
          description: "doubleyoup: edge page cache",
          expression: EXPECTED_EXPRESSION,
          action: "set_cache_settings",
          // RESPECT-ORIGIN: eligible for cache, but Cloudflare stores a response ONLY when the origin
          // sends a cacheable Cache-Control (bypass_by_default) — no rule-side TTL, no status_code_ttl.
          // Pinned so a drift back to the force-cache `override_origin` mode fails this test.
          action_parameters: {
            cache: true,
            edge_ttl: { mode: "bypass_by_default" },
            browser_ttl: { mode: "respect_origin" },
          },
          enabled: true,
        },
      },
    });
    if (!built.ok) throw new Error(built.reason);
    expect(edgeCacheRulesInOrder(built.rules)).toEqual([built.rules.bypass, built.rules.cache]);
    expect(EDGE_CACHE_RULE_DESCRIPTION).toBe("doubleyoup: edge page cache");
    expect(EDGE_CACHE_BYPASS_RULE_DESCRIPTION).toBe("doubleyoup: edge page cache (bypass personal cookies)");
  });

  // THE EMPTY CART. `woocommerce_items_in_cart` is deliberately absent from BOTH expressions: WP
  // Engine value-matches `=[1-9]+` so an empty cart keeps its cache, and Cloudflare cannot read a
  // cookie's VALUE below a Business plan (`matches` is Business+). The origin makes the precise
  // call instead — the cell's nginx map and the mu-plugin both test `=[1-9]`. The BYPASS rule
  // loses nothing by it: WooCommerce writes and clears the counter and `woocommerce_cart_hash`
  // in the same call, so a real cart always carries the hash, which IS still a bypass cookie.
  it("neither rule mentions woocommerce_items_in_cart (an empty cart keeps its cache; the origin decides)", () => {
    const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    if (!built.ok) throw new Error(built.reason);
    expect(built.rules.cache.expression).not.toContain("woocommerce_items_in_cart");
    expect(built.rules.bypass.expression).not.toContain("woocommerce_items_in_cart");
    // The cookie a filled cart always carries alongside it is still on both sides.
    expect(built.rules.bypass.expression).toContain('http.cookie contains "woocommerce_cart_hash"');
    expect(built.rules.cache.expression).toContain('and not http.cookie contains "woocommerce_cart_hash"');
  });

  it("a personal-cookie request (woocommerce_cart_hash, wordpress_logged_in_) is claimed by the BYPASS rule and refused by the CACHE rule", () => {
    const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    if (!built.ok) throw new Error(built.reason);
    for (const cookieFragment of [
      "woocommerce_cart_hash",
      "wordpress_logged_in_",
      "wp_woocommerce_session_",
      "comment_author_",
      "wp-postpass_",
      "woocommerce_recently_viewed",
      "store_notice",
    ]) {
      // The bypass rule's cookie group CONTAINS the fragment (ORed) and carries cache:false ...
      expect(built.rules.bypass.expression).toContain(`or http.cookie contains "${cookieFragment}"`.replace(/^or /, ""));
      expect(built.rules.bypass.action_parameters).toEqual({ cache: false });
      // ... and the cache rule NEGATES the same fragment, so the two can never both match one request.
      expect(built.rules.cache.expression).toContain(`and not http.cookie contains "${cookieFragment}"`);
    }
    // Both rules are scoped to HTML-ish pages on one of our hosts, so a logged-in admin's static
    // assets are left to Cloudflare's default (not bypassed).
    expect(built.rules.bypass.expression).toContain(`${EXPECTED_HOST_CLAUSE} and (http.request.uri.path.extension in {"" "php" "html"})`);
  });

  it("enabled:false produces two disabled rules; absent means enabled", () => {
    const disabled = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600, enabled: false });
    expect(disabled.ok && disabled.rules.cache.enabled).toBe(false);
    expect(disabled.ok && disabled.rules.bypass.enabled).toBe(false);
    const enabled = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    expect(enabled.ok && enabled.rules.cache.enabled).toBe(true);
    expect(enabled.ok && enabled.rules.bypass.enabled).toBe(true);
  });

  it("clamps the edge TTL to 60..3600 whole seconds", () => {
    expect(clampEdgeCacheTtl(600)).toBe(600);
    expect(clampEdgeCacheTtl(10)).toBe(60);
    expect(clampEdgeCacheTtl(0)).toBe(60);
    expect(clampEdgeCacheTtl(-5)).toBe(60);
    expect(clampEdgeCacheTtl(99_999)).toBe(3600);
    expect(clampEdgeCacheTtl(600.4)).toBe(600);
    expect(clampEdgeCacheTtl(Number.NaN)).toBeNull();
    expect(clampEdgeCacheTtl(Number.POSITIVE_INFINITY)).toBeNull();
    // The builder still runs the clamp (a non-finite TTL is refused) but the TTL never reaches a
    // rule: the origin's s-maxage is the edge TTL now, so 86400s and 600s build the SAME rules.
    const clamped = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 86_400 });
    expect(clamped).toEqual(buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 }));
    expect(clamped.ok && "default" in (clamped.rules.cache.action_parameters.edge_ttl as Record<string, unknown>)).toBe(false);
    expect(buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: Number.NaN }).ok).toBe(false);
  });

  it("refuses any suffix that is not exactly -production.<zone> (nothing unsafe reaches the quoted expression)", () => {
    for (const hostSuffix of [
      "",
      "example.com",
      "-production.com",
      "-production.Example.com",
      '-production.example.com") or (true',
      "-production.example.com\\",
      " -production.example.com",
      "-staging.example.com",
    ]) {
      expect(buildEdgeCacheRules({ hostSuffix, edgeTtlSeconds: 600 }).ok).toBe(false);
    }
  });

  it("the host clause is the exact twin text, for a .com zone and for a multi-label agency zone", () => {
    const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    if (!built.ok) throw new Error(built.reason);
    expect(built.rules.cache.expression).toContain(EXPECTED_HOST_CLAUSE);
    expect(built.rules.bypass.expression).toContain(EXPECTED_HOST_CLAUSE);
    // A real agency zone has a multi-label public suffix; the zone name lands in the clause four
    // times, so pin that shape too.
    const agency = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    if (!agency.ok) throw new Error(agency.reason);
    expect(agency.rules.bypass.expression).toContain(
      '(ends_with(http.host, "-production.example.com") or (not http.host contains ".example.com" ' +
        'and http.host ne "example.com" and not starts_with(http.host, "media.")))',
    );
    // Cloudflare caps a rule expression at 4096 characters; the host clause must not push us near it.
    expect(agency.rules.cache.expression.length).toBeLessThan(2000);
  });
});

// ── WHICH HOSTS the rules claim (agency zone) ──────────────────────────────────────────
// The same request-level proof the orchestrator's twin test runs, against the text THIS Worker
// emits. The evaluator below understands exactly the clause grammar the builder produces — it is
// not a Rules-language engine, it exists so "a customer domain is cached, the agency's own hosts
// are not" is pinned as a REQUEST and not only as a string.

interface SimulatedRequest {
  method: string;
  host: string;
  path: string;
  query: string;
  cookie: string;
}

function pathExtension(path: string): string {
  const lastSegment = path.slice(path.lastIndexOf("/") + 1);
  const dot = lastSegment.lastIndexOf(".");
  if (dot < 0) {
    return "";
  }
  return lastSegment.slice(dot + 1);
}

/**
 * Split `text` on every top-level occurrence of `separator` (never inside a parenthesised group).
 * Returns a single-element array when the separator appears only inside groups.
 */
function splitTopLevel(text: string, separator: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]!;
    if (char === "(") depth += 1;
    if (char === ")") depth -= 1;
    if (depth === 0 && text.startsWith(separator, index)) {
      parts.push(current);
      current = "";
      index += separator.length - 1;
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

/**
 * Drop the parentheses that wrap the WHOLE text, repeatedly. A naive slice(1, -1) would corrupt
 * `(a) or (b)` — whose first and last characters are also parens but which is not one group — so
 * each round first checks that the opening paren's partner is the final character.
 */
function stripOuterParens(text: string): string {
  let current = text.trim();
  while (current.startsWith("(") && current.endsWith(")")) {
    let depth = 0;
    let closesAtTheEnd = true;
    for (let index = 0; index < current.length; index += 1) {
      if (current[index] === "(") depth += 1;
      if (current[index] === ")") {
        depth -= 1;
        if (depth === 0 && index < current.length - 1) {
          closesAtTheEnd = false;
          break;
        }
      }
    }
    if (!closesAtTheEnd) {
      return current;
    }
    current = current.slice(1, -1).trim();
  }
  return current;
}

function evaluateClause(clause: string, request: SimulatedRequest): boolean {
  const text = stripOuterParens(clause);
  // Cloudflare's precedence: `not` binds tighter than `and`, which binds tighter than `or`. Split in
  // the same order, so the host clause's `A or (B and C and D)` is read the way Cloudflare reads it.
  const orParts = splitTopLevel(text, " or ");
  if (orParts.length > 1) {
    return orParts.some((part) => evaluateClause(part, request));
  }
  const andParts = splitTopLevel(text, " and ");
  if (andParts.length > 1) {
    return andParts.every((part) => evaluateClause(part, request));
  }
  if (text.startsWith("not ")) {
    return !evaluateClause(text.slice(4), request);
  }
  let match = /^http\.request\.method in \{(.+)\}$/.exec(text);
  if (match) {
    return match[1]!.split(" ").map((item) => item.replace(/"/g, "")).includes(request.method);
  }
  match = /^http\.request\.uri\.path\.extension in \{(.+)\}$/.exec(text);
  if (match) {
    return match[1]!.split(" ").map((item) => item.replace(/"/g, "")).includes(pathExtension(request.path));
  }
  match = /^ends_with\(http\.host, "(.+)"\)$/.exec(text);
  if (match) {
    return request.host.endsWith(match[1]!);
  }
  match = /^starts_with\(http\.host, "(.+)"\)$/.exec(text);
  if (match) {
    return request.host.startsWith(match[1]!);
  }
  match = /^http\.host contains "(.+)"$/.exec(text);
  if (match) {
    return request.host.includes(match[1]!);
  }
  match = /^http\.host ne "(.+)"$/.exec(text);
  if (match) {
    return request.host !== match[1]!;
  }
  match = /^starts_with\(http\.request\.uri\.path, "(.+)"\)$/.exec(text);
  if (match) {
    return request.path.startsWith(match[1]!);
  }
  match = /^http\.request\.uri\.query contains "(.+)"$/.exec(text);
  if (match) {
    return request.query.includes(match[1]!);
  }
  match = /^http\.cookie contains "(.+)"$/.exec(text);
  if (match) {
    return request.cookie.includes(match[1]!);
  }
  throw new Error(`evaluator does not understand clause: ${clause}`);
}

describe("the edge-cache host predicate, as requests against an agency zone", () => {
  const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
  if (!built.ok) throw new Error(built.reason);
  const rules = built.rules;

  const ANON_PAGE: SimulatedRequest = { method: "GET", host: "", path: "/shop/", query: "", cookie: "_ga=GA1.1" };

  /** The cache setting the matching rule applies: "cache" / "bypass" / "none" (Cloudflare default). */
  function selectedAction(request: SimulatedRequest): "cache" | "bypass" | "none" {
    const bypassMatches = evaluateClause(rules.bypass.expression, request);
    const cacheMatches = evaluateClause(rules.cache.expression, request);
    expect(bypassMatches && cacheMatches).toBe(false);
    if (bypassMatches) return "bypass";
    if (cacheMatches) return "cache";
    return "none";
  }

  it("CACHES a customer domain onboarded as a custom hostname, and the internal -production hosts", () => {
    for (const host of ["customer.example.org", "www.customer.example.org", "shop.example.net"]) {
      expect(selectedAction({ ...ANON_PAGE, host })).toBe("cache");
      expect(selectedAction({ ...ANON_PAGE, host, cookie: "woocommerce_cart_hash=deadbeef" })).toBe("bypass");
      expect(selectedAction({ ...ANON_PAGE, host, path: "/wp-admin/" })).toBe("none");
      expect(selectedAction({ ...ANON_PAGE, host, path: "/style.css" })).toBe("none");
    }
    expect(selectedAction({ ...ANON_PAGE, host: "example-shop-production.example.com" })).toBe("cache");
  });

  it("CACHES NOTHING on the agency's own zone — apex, www, the fallback origin and the cell origin", () => {
    // Caching the fallback origin or a cell origin would be a genuinely bad failure mode: those
    // hosts are how Cloudflare reaches the cell, so a cached copy there poisons every custom
    // hostname riding on it.
    for (const host of [
      "example.com",
      "www.example.com",
      "host.example.com",
      "cell-australia-southeast2-origin.example.com",
      "sftp.example.com",
      "staging-example-shop.example.com",
      "pma-example-shop.example.com",
      // A decorated form of an in-zone host still fails closed — that is why the clause is
      // `contains ".<zone>"` rather than `ends_with`.
      "host.example.com.",
    ]) {
      expect(selectedAction({ ...ANON_PAGE, host })).toBe("none");
      expect(selectedAction({ ...ANON_PAGE, host, cookie: "wordpress_logged_in_x=admin" })).toBe("none");
    }
  });

  it("CACHES NOTHING on a branded media host (served by the media Worker from R2, not our WordPress origin)", () => {
    expect(selectedAction({ ...ANON_PAGE, host: "media.customer.example.org", path: "/example-shop/2026/07/" })).toBe("none");
    expect(selectedAction({ ...ANON_PAGE, host: "media.customer.example.org", path: "/example-shop/a.jpg" })).toBe("none");
    // The exclusion is the literal `media.` label, so a customer domain merely CONTAINING "media"
    // is unaffected.
    expect(selectedAction({ ...ANON_PAGE, host: "mediacompany.com.au" })).toBe("cache");
    expect(selectedAction({ ...ANON_PAGE, host: "social-media.example.net" })).toBe("cache");
  });
});

describe("edge-cache drift check", () => {
  it("jsonValuesEqual ignores object key order but not array order or types", () => {
    expect(jsonValuesEqual({ a: 1, b: { c: [1, 2] } }, { b: { c: [1, 2] }, a: 1 })).toBe(true);
    expect(jsonValuesEqual([1, 2], [2, 1])).toBe(false);
    expect(jsonValuesEqual({ a: 1 }, { a: "1" })).toBe(false);
    expect(jsonValuesEqual({ a: 1 }, { a: 1, b: undefined })).toBe(false);
    expect(jsonValuesEqual(null, {})).toBe(false);
    expect(jsonValuesEqual(undefined, { cache: true })).toBe(false);
  });

  it("edgeCacheRuleDrifted compares action, expression, enabled and action_parameters", () => {
    const built = buildEdgeCacheRules({ hostSuffix: "-production.example.com", edgeTtlSeconds: 600 });
    if (!built.ok) throw new Error(built.reason);
    const desired = built.rules.cache;
    // The bypass rule: a live copy "fixed" to cache:true is drift back to cache:false.
    expect(edgeCacheRuleDrifted({ ...built.rules.bypass }, built.rules.bypass)).toBe(false);
    expect(edgeCacheRuleDrifted({ ...built.rules.bypass, action_parameters: { cache: true } }, built.rules.bypass)).toBe(true);
    expect(edgeCacheRuleDrifted({ ...desired }, desired)).toBe(false);
    expect(edgeCacheRuleDrifted({ ...desired, enabled: false }, desired)).toBe(true);
    expect(edgeCacheRuleDrifted({ ...desired, expression: "true" }, desired)).toBe(true);
    expect(edgeCacheRuleDrifted({ ...desired, action: "set_config" }, desired)).toBe(true);
    expect(edgeCacheRuleDrifted({ ...desired, action_parameters: { cache: false } }, desired)).toBe(true);
    expect(edgeCacheRuleDrifted({ ...desired, action_parameters: undefined }, desired)).toBe(true);
  });
});

// ── tracking-parameter Transform Rules builder (Worker copy — TWIN of the orchestrator's) ────
// The pinned strings below are the orchestrator's edge-cache-rule.test.ts pins (hub#747), with the
// example zone in place of the platform's own. A change made on only one side of the twin fails here.

describe("buildTrackingParamRules: the Worker builds the THREE tracking-parameter rules", () => {
  const TRACKING_INPUT = { hostSuffix: "-production.example.com", excludedHosts: [] as string[], enabled: true };

  const EXPECTED_HOST_CLAUSE =
    '(ends_with(http.host, "-production.example.com") or (not http.host contains ".example.com" ' +
    'and http.host ne "example.com" and not starts_with(http.host, "media.")))';

  // The cache rule's request side (the same pin as buildEdgeCacheRules above).
  const EXPECTED_CACHE_EXPRESSION = [
    '(http.request.method in {"GET" "HEAD"})',
    `and ${EXPECTED_HOST_CLAUSE}`,
    'and (http.request.uri.path.extension in {"" "php" "html"})',
    'and not starts_with(http.request.uri.path, "/wp-admin")',
    'and not starts_with(http.request.uri.path, "/wp-login.php")',
    'and not starts_with(http.request.uri.path, "/wp-json")',
    'and not starts_with(http.request.uri.path, "/xmlrpc.php")',
    'and not starts_with(http.request.uri.path, "/wp-cron.php")',
    'and not starts_with(http.request.uri.path, "/cart")',
    'and not starts_with(http.request.uri.path, "/checkout")',
    'and not starts_with(http.request.uri.path, "/my-account")',
    'and not starts_with(http.request.uri.path, "/wc-api")',
    'and not http.request.uri.query contains "preview="',
    'and not http.request.uri.query contains "add-to-cart"',
    'and not http.request.uri.query contains "wc-ajax"',
    'and not http.cookie contains "wordpress_logged_in_"',
    'and not http.cookie contains "wp-postpass_"',
    'and not http.cookie contains "comment_author_"',
    'and not http.cookie contains "wp_woocommerce_session_"',
    'and not http.cookie contains "woocommerce_cart_hash"',
    'and not http.cookie contains "woocommerce_recently_viewed"',
    'and not http.cookie contains "store_notice"',
  ].join(" ");

  const EXPECTED_TRACKING_NAMES = (
    "utm_source utm_medium utm_campaign utm_term utm_content utm_id utm_source_platform utm_creative_format " +
    "utm_marketing_tactic utm_device utm_dmodel utm_nooverride _hsenc _hsmi hsa_acc hsa_cam hsa_grp hsa_ad hsa_src " +
    "hsa_net hsa_ver hsa_tgt hsa_kw hsa_mt gad_source gad_campaignid fbclid srsltid gclid gbraid wbraid _gl mc_cid mc_eid"
  ).split(" ");

  const EXPECTED_QUOTED_NAMES = EXPECTED_TRACKING_NAMES.map((name) => `"${name}"`).join(", ");

  function expectedParameterMatch(field: string): string {
    return (
      `(${field} contains "utm_" or ${field} contains "hsa_" or ${field} contains "gad_" ` +
      `or ${field} contains "_hsenc=" or ${field} contains "_hsmi=" or ${field} contains "fbclid=" ` +
      `or ${field} contains "srsltid=" or ${field} contains "gclid=" or ${field} contains "gbraid=" ` +
      `or ${field} contains "wbraid=" or ${field} contains "_gl=" or ${field} contains "mc_cid=" ` +
      `or ${field} contains "mc_eid=")`
    );
  }

  const EXPECTED_STRIP_EXPRESSION = `${EXPECTED_CACHE_EXPRESSION} and ${expectedParameterMatch("http.request.uri.query")}`;

  const EXPECTED_BOT_EXPRESSION = [
    '(http.request.method in {"GET" "HEAD"})',
    `and ${EXPECTED_HOST_CLAUSE}`,
    'and (http.request.uri.path.extension in {"" "php" "html"})',
    'and not starts_with(http.request.uri.path, "/wp-admin")',
    'and not starts_with(http.request.uri.path, "/wp-login.php")',
    'and not starts_with(http.request.uri.path, "/wp-json")',
    'and not starts_with(http.request.uri.path, "/xmlrpc.php")',
    'and not starts_with(http.request.uri.path, "/wp-cron.php")',
    'and not starts_with(http.request.uri.path, "/cart")',
    'and not starts_with(http.request.uri.path, "/checkout")',
    'and not starts_with(http.request.uri.path, "/my-account")',
    'and not starts_with(http.request.uri.path, "/wc-api")',
    'and cf.verified_bot_category ne ""',
    'and http.request.uri.query contains "add-to-cart"',
  ].join(" ");

  const EXPECTED_RESTORE_EXPRESSION = [
    EXPECTED_CACHE_EXPRESSION,
    `and ${expectedParameterMatch("raw.http.request.uri.query")}`,
    'and http.request.uri.query eq ""',
    "and http.response.code in {301 302 303 307 308}",
    'and any(http.response.headers.names[*] eq "location")',
    'and not any(http.response.headers["location"][*] contains "?")',
    'and not raw.http.request.uri.query contains "add-to-cart"',
  ].join(" ");

  function buildOk(input: { hostSuffix: string; excludedHosts: readonly string[]; enabled: boolean }): TrackingParamRuleSet {
    const built = buildTrackingParamRules(input);
    if (!built.ok) {
      throw new Error(`expected rules, got refusal: ${built.reason}`);
    }
    return built.rules;
  }

  /** The remove_query_args(...) text of a request rule. */
  function queryRewriteExpression(rule: TrackingParamRule): string {
    const parameters = rule.action_parameters as { uri?: { query?: { expression?: string } } };
    return parameters.uri?.query?.expression ?? "";
  }

  function hostsOfLength(count: number, zone: string): string[] {
    const hosts: string[] = [];
    for (let index = 0; index < count; index += 1) {
      hosts.push(`site-${String(index).padStart(2, "0")}.${zone}`);
    }
    return hosts;
  }

  it("TRACKING_QUERY_PARAMETERS: exactly the 34 decided names, in order, and the three prefixes", () => {
    expect([...TRACKING_QUERY_PARAMETERS]).toEqual(EXPECTED_TRACKING_NAMES);
    expect(TRACKING_QUERY_PARAMETERS.length).toBe(34);
    expect([...TRACKING_QUERY_PARAMETER_PREFIXES]).toEqual(["utm_", "hsa_", "gad_"]);
  });

  it("trackingParameterTests: 13 tests, and every listed name is matched by one of them", () => {
    const tests = trackingParameterTests("q");
    expect(tests.length).toBe(13);
    for (const name of TRACKING_QUERY_PARAMETERS) {
      const query = `${name}=x`;
      const covered = tests.some((testText) => {
        const needle = /contains "([^"]+)"$/.exec(testText)?.[1];
        expect(needle, testText).toBeDefined();
        return query.includes(needle as string);
      });
      expect(covered, `${name} is not covered by any match test`).toBe(true);
    }
  });

  it("builds the exact THREE rule bodies", () => {
    const rules = buildOk(TRACKING_INPUT);
    expect(rules.strip).toEqual({
      phase: "http_request_transform",
      description: "doubleyoup: strip tracking parameters",
      expression: EXPECTED_STRIP_EXPRESSION,
      action: "rewrite",
      action_parameters: { uri: { query: { expression: `remove_query_args(http.request.uri.query, ${EXPECTED_QUOTED_NAMES})` } } },
      enabled: true,
    });
    expect(rules.botAddToCart).toEqual({
      phase: "http_request_transform",
      description: "doubleyoup: strip add-to-cart for verified bots",
      expression: EXPECTED_BOT_EXPRESSION,
      action: "rewrite",
      action_parameters: {
        uri: { query: { expression: `remove_query_args(http.request.uri.query, "add-to-cart", ${EXPECTED_QUOTED_NAMES})` } },
      },
      enabled: true,
    });
    expect(rules.restoreRedirect).toEqual({
      phase: "http_response_headers_transform",
      description: "doubleyoup: strip tracking parameters (restore redirect)",
      expression: EXPECTED_RESTORE_EXPRESSION,
      action: "rewrite",
      action_parameters: {
        headers: {
          location: { operation: "set", expression: 'concat(http.response.headers["location"][0], "?", raw.http.request.uri.query)' },
        },
      },
      enabled: true,
    });
  });

  it("path, cookie and method clauses on the strip and restore rules; the bot rule has path + method, no cookies", () => {
    const rules = buildOk(TRACKING_INPUT);
    for (const rule of [rules.strip, rules.restoreRedirect]) {
      expect(rule.expression.startsWith('(http.request.method in {"GET" "HEAD"})')).toBe(true);
      expect(rule.expression).toContain('not starts_with(http.request.uri.path, "/wp-admin")');
      expect(rule.expression).toContain('not starts_with(http.request.uri.path, "/checkout")');
      expect(rule.expression).toContain('not http.cookie contains "wordpress_logged_in_"');
      expect(rule.expression).toContain('not http.request.uri.query contains "preview="');
    }
    expect(rules.botAddToCart.expression.startsWith('(http.request.method in {"GET" "HEAD"})')).toBe(true);
    expect(rules.botAddToCart.expression).toContain('not starts_with(http.request.uri.path, "/cart")');
    expect(rules.botAddToCart.expression).not.toContain("http.cookie");
  });

  it("add-to-cart is the ONLY extra name, and only under cf.verified_bot_category ne \"\"; the bot rule ignores the opt-out list", () => {
    const rules = buildOk({ ...TRACKING_INPUT, excludedHosts: ["shop.example.org"] });
    // The bot rule removes exactly one name more than the strip rule: add-to-cart.
    const stripNames = queryRewriteExpression(rules.strip);
    const botNames = queryRewriteExpression(rules.botAddToCart);
    expect(botNames).toBe(stripNames.replace("http.request.uri.query, ", 'http.request.uri.query, "add-to-cart", '));
    expect(stripNames).not.toContain("add-to-cart");
    expect(rules.botAddToCart.expression).toContain('and cf.verified_bot_category ne ""');
    expect(rules.botAddToCart.expression.endsWith('and http.request.uri.query contains "add-to-cart"')).toBe(true);
    expect(rules.strip.expression).not.toContain("cf.verified_bot_category");
    expect(rules.restoreRedirect.expression).not.toContain("cf.verified_bot_category");
    expect(rules.botAddToCart.expression).not.toContain("shop.example.org");
    expect(rules.strip.expression).toContain("shop.example.org");
  });

  it("the restore rule never matches a query carrying add-to-cart, and the strip rule never fires on one", () => {
    const rules = buildOk(TRACKING_INPUT);
    expect(rules.restoreRedirect.expression.endsWith('and not raw.http.request.uri.query contains "add-to-cart"')).toBe(true);
    expect(rules.strip.expression).toContain('and not http.request.uri.query contains "add-to-cart"');
  });

  it("excluded hosts: none (no clause), one in the zone, one foreign, 50 (sorted + deduped), 51 refused", () => {
    const none = buildOk(TRACKING_INPUT);
    expect(none.strip.expression).not.toContain("not http.host in");

    const inZone = buildOk({ ...TRACKING_INPUT, excludedHosts: ["shop.example.com"] });
    expect(inZone.strip.expression).toBe(
      `${EXPECTED_CACHE_EXPRESSION} and not http.host in {"shop.example.com"} and ${expectedParameterMatch("http.request.uri.query")}`,
    );

    const foreign = buildOk({ ...TRACKING_INPUT, excludedHosts: ["shop.example.org"] });
    expect(foreign.strip.expression).toBe(
      `${EXPECTED_CACHE_EXPRESSION} and not http.host in {"shop.example.org"} and ${expectedParameterMatch("http.request.uri.query")}`,
    );
    expect(foreign.restoreRedirect.expression).toContain('and not http.host in {"shop.example.org"} and ');

    const fifty = hostsOfLength(TRACKING_EXCLUDED_HOSTS_MAX, "example.org").reverse();
    const built = buildOk({ ...TRACKING_INPUT, excludedHosts: [...fifty, fifty[0] as string] });
    const sortedQuoted = [...fifty].sort().map((host) => `"${host}"`).join(" ");
    expect(built.strip.expression).toContain(`not http.host in {${sortedQuoted}}`);

    const fiftyOne = buildTrackingParamRules({ ...TRACKING_INPUT, excludedHosts: hostsOfLength(51, "example.org") });
    expect(fiftyOne.ok).toBe(false);
  });

  it("excluded hosts: a host that is not a lowercase DNS name is refused", () => {
    for (const badHost of ["Shop.example.org", "localhost", 'x" or true or "', "shop.example.org ", ""]) {
      const built = buildTrackingParamRules({ ...TRACKING_INPUT, excludedHosts: [badHost] });
      expect(built.ok, JSON.stringify(badHost)).toBe(false);
    }
  });

  it("excluded hosts: the character limit refuses a long list; the limit keeps all three rules within 4096 for a 63-char zone", () => {
    const zone = `${"z".repeat(59)}.com`;
    expect(zone.length).toBe(63);
    const hostSuffix = `-production.${zone}`;
    // Hosts that use the char budget fully: one long host per entry, the last one trimmed to fit.
    const hosts: string[] = [];
    let label = 0;
    while (trackingExcludedHostsChars(hosts) < TRACKING_EXCLUDED_HOSTS_MAX_CHARS && hosts.length < TRACKING_EXCLUDED_HOSTS_MAX) {
      const remaining = TRACKING_EXCLUDED_HOSTS_MAX_CHARS - trackingExcludedHostsChars(hosts) - 3;
      const suffix = `${label}.example.org`;
      const prefixLength = Math.min(60, remaining - suffix.length);
      if (prefixLength < 1) {
        break;
      }
      hosts.push(`${"h".repeat(prefixLength)}${suffix}`);
      label += 1;
    }
    expect(trackingExcludedHostsChars(hosts)).toBeLessThanOrEqual(TRACKING_EXCLUDED_HOSTS_MAX_CHARS);
    expect(trackingExcludedHostsChars(hosts)).toBeGreaterThanOrEqual(TRACKING_EXCLUDED_HOSTS_MAX_CHARS - 20);
    const full = buildOk({ hostSuffix, excludedHosts: hosts, enabled: true });
    for (const rule of [full.strip, full.botAddToCart, full.restoreRedirect]) {
      expect(rule.expression.length, rule.description).toBeLessThanOrEqual(TRACKING_EXPRESSION_MAX_LENGTH);
    }

    const overflow = buildTrackingParamRules({
      hostSuffix,
      excludedHosts: [...hosts.slice(0, -1), `${"h".repeat(63)}.${"x".repeat(40)}.example.org`],
      enabled: true,
    });
    expect(overflow.ok).toBe(false);
    if (!overflow.ok) {
      expect(overflow.reason).toMatch(/characters/);
    }
  });

  it("an expression over 4096 characters is refused (a very long zone plus a list under the character limit)", () => {
    // The orchestrator proves this through its proof-script host narrowing, which the Worker does not
    // carry; a 236-character zone gets the strip rule over the limit with hosts the char limit allows.
    const longZone = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(40)}.com`;
    const hosts: string[] = [];
    for (let index = 0; index < 23; index += 1) {
      hosts.push(`${"h".repeat(55)}${String(index).padStart(2, "0")}.example.org`);
    }
    expect(trackingExcludedHostsChars(hosts)).toBeLessThanOrEqual(TRACKING_EXCLUDED_HOSTS_MAX_CHARS);
    const built = buildTrackingParamRules({ hostSuffix: `-production.${longZone}`, excludedHosts: hosts, enabled: true });
    expect(built.ok).toBe(false);
    if (!built.ok) {
      expect(built.reason).toMatch(/4096/);
    }
  });

  it("a bad host suffix is refused; enabled:false keeps the rules off", () => {
    expect(buildTrackingParamRules({ ...TRACKING_INPUT, hostSuffix: "example.com" }).ok).toBe(false);
    const off = buildOk({ ...TRACKING_INPUT, enabled: false });
    expect(off.strip.enabled).toBe(false);
    expect(off.botAddToCart.enabled).toBe(false);
    expect(off.restoreRedirect.enabled).toBe(false);
  });

  it("trackingPhaseRuleBudget: free 10, pro 25, business 50, enterprise 300; unknown counts as free", () => {
    expect(trackingPhaseRuleBudget("free")).toBe(10);
    expect(trackingPhaseRuleBudget("pro")).toBe(25);
    expect(trackingPhaseRuleBudget("business")).toBe(50);
    expect(trackingPhaseRuleBudget("enterprise")).toBe(300);
    expect(trackingPhaseRuleBudget("something-new")).toBe(10);
    expect(trackingPhaseRuleBudget(null)).toBe(10);
  });

  it("trackingPhaseBudgetRefusal: our missing rules plus the other enabled rules must fit", () => {
    const desiredRules = trackingParamRulesWriteOrder(buildOk(TRACKING_INPUT));
    const others = (count: number, enabled = true): ListedPhaseRule[] =>
      Array.from({ length: count }, (_, index) => ({ description: `other ${index}`, enabled }));
    const phase = "http_request_transform";
    // Two of ours are missing: 8 others fit on free, 9 do not.
    expect(trackingPhaseBudgetRefusal({ phase, plan: "free", listedRules: others(8), desiredRules })).toBeNull();
    expect(trackingPhaseBudgetRefusal({ phase, plan: "free", listedRules: others(9), desiredRules })).not.toBeNull();
    // Disabled other rules do not count.
    expect(trackingPhaseBudgetRefusal({ phase, plan: "free", listedRules: others(20, false), desiredRules })).toBeNull();
    // Pro has room for 23 others.
    expect(trackingPhaseBudgetRefusal({ phase, plan: "pro", listedRules: others(23), desiredRules })).toBeNull();
    expect(trackingPhaseBudgetRefusal({ phase, plan: "pro", listedRules: others(24), desiredRules })).not.toBeNull();
    // Ours already present count once, not twice.
    const ours: ListedPhaseRule[] = [
      { description: "doubleyoup: strip tracking parameters", enabled: true },
      { description: "doubleyoup: strip add-to-cart for verified bots", enabled: true },
    ];
    expect(trackingPhaseBudgetRefusal({ phase, plan: "free", listedRules: [...ours, ...others(8)], desiredRules })).toBeNull();
    // Switching off never needs room.
    const offRules = trackingParamRulesWriteOrder(buildOk({ ...TRACKING_INPUT, enabled: false }));
    expect(trackingPhaseBudgetRefusal({ phase, plan: "free", listedRules: others(50), desiredRules: offRules })).toBeNull();
  });

  class FakeZone implements TrackingParamZoneAccess {
    public writes: TrackingParamRule[] = [];
    constructor(
      private readonly listed: Record<string, ListedPhaseRule[]>,
      private readonly plan: string | null = "free",
    ) {}
    async readPlan(): Promise<string | null> {
      return this.plan;
    }
    async listPhaseRules(phase: string): Promise<ListedPhaseRule[]> {
      return this.listed[phase] ?? [];
    }
    async upsertRule(rule: TrackingParamRule): Promise<{ ruleId: string; created: boolean; updated: boolean }> {
      this.writes.push(rule);
      const exists = (this.listed[rule.phase] ?? []).some((listedRule) => listedRule.description === rule.description);
      return { ruleId: `id-${this.writes.length}`, created: !exists, updated: false };
    }
  }

  it("applyTrackingParamRules: writes restore, bot, strip in that order; switch-off runs in reverse", async () => {
    const zone = new FakeZone({});
    const outcome = await applyTrackingParamRules(buildOk(TRACKING_INPUT), { onlyIfPresent: false }, zone);
    expect(outcome.kind).toBe("applied");
    expect(zone.writes.map((rule) => rule.description)).toEqual([...TRACKING_RULE_DESCRIPTIONS]);
    expect([...TRACKING_RULE_DESCRIPTIONS]).toEqual([
      "doubleyoup: strip tracking parameters (restore redirect)",
      "doubleyoup: strip add-to-cart for verified bots",
      "doubleyoup: strip tracking parameters",
    ]);

    const present = new FakeZone({
      http_request_transform: [
        { description: "doubleyoup: strip tracking parameters", enabled: true },
        { description: "doubleyoup: strip add-to-cart for verified bots", enabled: true },
      ],
      http_response_headers_transform: [{ description: "doubleyoup: strip tracking parameters (restore redirect)", enabled: true }],
    });
    const off = buildOk({ ...TRACKING_INPUT, enabled: false });
    await applyTrackingParamRules(off, { onlyIfPresent: false }, present);
    expect(present.writes.map((rule) => rule.description)).toEqual([...TRACKING_RULE_DESCRIPTIONS].reverse());
    expect(present.writes.every((rule) => rule.enabled === false)).toBe(true);
    expect(trackingParamRulesSwitchOffOrder(off)).toEqual([...trackingParamRulesWriteOrder(off)].reverse());
  });

  it("applyTrackingParamRules: onlyIfPresent on a zone without our rules writes nothing", async () => {
    const zone = new FakeZone({ http_request_transform: [{ description: "someone else's rule", enabled: true }] });
    const outcome = await applyTrackingParamRules(buildOk(TRACKING_INPUT), { onlyIfPresent: true }, zone);
    expect(outcome).toEqual({ kind: "not-present" });
    expect(zone.writes.length).toBe(0);
  });

  it("applyTrackingParamRules: onlyIfPresent keeps rules the operator switched off switched off", async () => {
    const zone = new FakeZone({
      http_request_transform: [
        { description: "doubleyoup: strip tracking parameters", enabled: false },
        { description: "doubleyoup: strip add-to-cart for verified bots", enabled: false },
      ],
      http_response_headers_transform: [{ description: "doubleyoup: strip tracking parameters (restore redirect)", enabled: false }],
    });
    const outcome = await applyTrackingParamRules(buildOk(TRACKING_INPUT), { onlyIfPresent: true }, zone);
    expect(outcome.kind).toBe("applied");
    expect(zone.writes.length).toBe(3);
    expect(zone.writes.every((rule) => rule.enabled === false)).toBe(true);
    expect(zone.writes[0]?.description).toBe("doubleyoup: strip tracking parameters");
  });

  it("applyTrackingParamRules: a budget refusal happens before any write", async () => {
    const crowded = Array.from({ length: 10 }, (_, index) => ({ description: `other ${index}`, enabled: true }));
    const zone = new FakeZone({ http_response_headers_transform: crowded });
    const outcome = await applyTrackingParamRules(buildOk(TRACKING_INPUT), { onlyIfPresent: false }, zone);
    expect(outcome.kind).toBe("refused");
    expect(zone.writes.length).toBe(0);
  });

  it("applyTrackingParamRules: switching off a zone without our rules creates nothing", async () => {
    const zone = new FakeZone({});
    const outcome = await applyTrackingParamRules(buildOk({ ...TRACKING_INPUT, enabled: false }), { onlyIfPresent: false }, zone);
    expect(outcome.kind).toBe("applied");
    expect(zone.writes.length).toBe(0);
  });

  it("trackingRuleDrifted: an echoed equal rule is not drift; a changed expression or switch is", () => {
    const desired = buildOk(TRACKING_INPUT).strip;
    const echoed = {
      id: "r1",
      description: desired.description,
      expression: desired.expression,
      action: desired.action,
      action_parameters: desired.action_parameters,
      enabled: true,
    };
    expect(trackingRuleDrifted(echoed, desired)).toBe(false);
    expect(trackingRuleDrifted({ ...echoed, enabled: false }, desired)).toBe(true);
    expect(trackingRuleDrifted({ ...echoed, expression: "true" }, desired)).toBe(true);
    expect(trackingRuleDrifted({ ...echoed, action_parameters: { uri: { query: { value: "" } } } }, desired)).toBe(true);
  });
});

// ── gcp-instance-set-metadata: the placeholder substitution (the op's security boundary) ─────
// Pure-function pins on substituteMetadataPlaceholders + mergeMetadataItems. The substitution is
// NOT a template engine: a fixed allowlist, a single left-to-right scan, plain string slicing, and
// every substituted value charset-checked — so an unknown token, a half token, a missing secret or
// an unsafe value is a hard refusal, and a detail never carries a value (only names / offsets).
describe("substituteMetadataPlaceholders: fixed allowlist, fail-closed", () => {
  // Only the S3_* fields matter here; the rest of Env is irrelevant to the function under test.
  function s3Env(overrides: Partial<Env> = {}): Env {
    return {
      S3_ACCESS_KEY_ID: "AKIAFIXTUREEXAMPLE00",
      S3_SECRET_ACCESS_KEY: "fixture+secret/base64=",
      S3_BUCKET: "agency-backups",
      S3_REGION: "auto",
      S3_ENDPOINT: "https://acct123.r2.example.test/",
      ...overrides,
    } as unknown as Env;
  }

  it("exposes exactly the six backup placeholders — the five Tier-2 values plus Tier-1's own bucket", () => {
    expect([...METADATA_PLACEHOLDER_NAMES]).toEqual([
      "@@DY_T2_S3_ACCESS_KEY_ID@@",
      "@@DY_T2_S3_SECRET_ACCESS_KEY@@",
      "@@DY_T2_S3_ENDPOINT@@",
      "@@DY_T2_S3_BUCKET@@",
      "@@DY_T2_S3_REGION@@",
      // hub#64: restic REQUIRES delete (its per-run lock object, and forget/prune retention, are
      // both implemented by deleting), so Tier-1 cannot share Tier-2's deliberately locked bucket.
      "@@DY_T1_S3_BUCKET@@",
    ]);
    expect(METADATA_PLACEHOLDER_NAMES).toHaveLength(6);
  });

  it("hub#64: S3_BACKUP_BUCKET UNSET falls back to S3_BUCKET, so both tiers keep sharing one bucket", () => {
    // The fallback is load-bearing: every agency that does nothing must keep exactly the behaviour
    // it has today. Both placeholders therefore resolve to the same value.
    expect(substituteMetadataPlaceholders("T1='@@DY_T1_S3_BUCKET@@' T2='@@DY_T2_S3_BUCKET@@'", s3Env())).toEqual({
      ok: true,
      value: "T1='agency-backups' T2='agency-backups'",
      substituted: ["@@DY_T1_S3_BUCKET@@", "@@DY_T2_S3_BUCKET@@"],
      // EQUAL reported values are what the fallback looks like from the control plane, and the only
      // way to see it without an SSH session: the orchestrator says so in the provisioning summary.
      placeholderValues: { "@@DY_T1_S3_BUCKET@@": "agency-backups", "@@DY_T2_S3_BUCKET@@": "agency-backups" },
    });
    // An EMPTY string is "unset" too — an empty bucket name would produce a node that looks
    // provisioned and never backs up, which is the failure the whole op exists to end.
    expect(substituteMetadataPlaceholders("T1='@@DY_T1_S3_BUCKET@@'", s3Env({ S3_BACKUP_BUCKET: "" }))).toEqual({
      ok: true,
      value: "T1='agency-backups'",
      substituted: ["@@DY_T1_S3_BUCKET@@"],
      placeholderValues: { "@@DY_T1_S3_BUCKET@@": "agency-backups" },
    });
  });

  it("hub#64: S3_BACKUP_BUCKET SET is used for Tier-1 only — Tier-2 still gets S3_BUCKET", () => {
    const verdict = substituteMetadataPlaceholders(
      "T1='@@DY_T1_S3_BUCKET@@' T2='@@DY_T2_S3_BUCKET@@' E='@@DY_T2_S3_ENDPOINT@@' A='@@DY_T2_S3_ACCESS_KEY_ID@@'",
      s3Env({ S3_BACKUP_BUCKET: "agency-backups-tier1" }),
    );
    expect(verdict).toEqual({
      ok: true,
      // The two buckets differ; the credential and the endpoint are shared, which is the whole
      // design — one object-store credential, two buckets with opposite retention policies.
      value:
        "T1='agency-backups-tier1' T2='agency-backups' E='https://acct123.r2.example.test' A='AKIAFIXTUREEXAMPLE00'",
      substituted: ["@@DY_T1_S3_BUCKET@@", "@@DY_T2_S3_BUCKET@@", "@@DY_T2_S3_ENDPOINT@@", "@@DY_T2_S3_ACCESS_KEY_ID@@"],
      // The two buckets DIFFER, which is how a set S3_BACKUP_BUCKET reads from the control plane.
      // The access key id was substituted but is NOT reported — it is half of a credential.
      placeholderValues: {
        "@@DY_T1_S3_BUCKET@@": "agency-backups-tier1",
        "@@DY_T2_S3_BUCKET@@": "agency-backups",
        "@@DY_T2_S3_ENDPOINT@@": "https://acct123.r2.example.test",
      },
    });
  });

  // ── which resolved VALUES may be reported (hub#64) ─────────────────────────────────────
  // The allowlist is the boundary. A placeholder it does not name must be ABSENT from the reported
  // map — not masked, not truncated — and the DEFAULT for any name must be "not reported", so that a
  // seventh placeholder added to METADATA_PLACEHOLDER_NAMES cannot start echoing a secret by itself.

  it("PLACEHOLDER_VALUES_SAFE_TO_ECHO is exactly the four NON-SECRET names — neither credential half is on it", () => {
    expect([...PLACEHOLDER_VALUES_SAFE_TO_ECHO]).toEqual([
      "@@DY_T1_S3_BUCKET@@",
      "@@DY_T2_S3_BUCKET@@",
      "@@DY_T2_S3_ENDPOINT@@",
      "@@DY_T2_S3_REGION@@",
    ]);
    // Stated as an absence, deliberately: an access key id is half of a credential, not a label.
    expect(PLACEHOLDER_VALUES_SAFE_TO_ECHO).not.toContain("@@DY_T2_S3_ACCESS_KEY_ID@@");
    expect(PLACEHOLDER_VALUES_SAFE_TO_ECHO).not.toContain("@@DY_T2_S3_SECRET_ACCESS_KEY@@");
  });

  it("every placeholder NOT on the echo allowlist is ABSENT from placeholderValues — so a new one is silent by default", () => {
    // Swept over METADATA_PLACEHOLDER_NAMES rather than written out, so a SEVENTH placeholder added
    // later is covered by this test the day it is added: unless it is also put on the echo
    // allowlist, its value must not appear. That is the "a hypothetical new secret placeholder is
    // not echoed by default" property, as a test rather than a reading of the code.
    for (const placeholder of METADATA_PLACEHOLDER_NAMES) {
      const verdict = substituteMetadataPlaceholders(`X='${placeholder}'`, s3Env({ S3_BACKUP_BUCKET: "agency-backups-tier1" }));
      expect(verdict.ok).toBe(true);
      if (!verdict.ok) continue;

      const mayEcho = (PLACEHOLDER_VALUES_SAFE_TO_ECHO as readonly string[]).includes(placeholder);
      expect(Object.keys(verdict.placeholderValues), placeholder).toEqual(mayEcho ? [placeholder] : []);
    }
  });

  it("a script carrying ALL SIX placeholders reports the four non-secret values and NEITHER credential, by key or by value", () => {
    const script =
      "A='@@DY_T2_S3_ACCESS_KEY_ID@@' S='@@DY_T2_S3_SECRET_ACCESS_KEY@@' E='@@DY_T2_S3_ENDPOINT@@' " +
      "B='@@DY_T2_S3_BUCKET@@' R='@@DY_T2_S3_REGION@@' T1='@@DY_T1_S3_BUCKET@@'";
    const verdict = substituteMetadataPlaceholders(script, s3Env({ S3_BACKUP_BUCKET: "agency-backups-tier1" }));
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) return;

    expect(verdict.placeholderValues).toEqual({
      "@@DY_T2_S3_ENDPOINT@@": "https://acct123.r2.example.test",
      "@@DY_T2_S3_BUCKET@@": "agency-backups",
      "@@DY_T2_S3_REGION@@": "auto",
      "@@DY_T1_S3_BUCKET@@": "agency-backups-tier1",
    });
    // Absence by KEY and by VALUE: the credential is in `value` (it has to be — that is the point of
    // the substitution) and must not have leaked into the reported map by any route.
    const reportedText = JSON.stringify(verdict.placeholderValues);
    expect(reportedText).not.toContain("AKIAFIXTUREEXAMPLE00");
    expect(reportedText).not.toContain("fixture+secret/base64=");
    expect(verdict.value).toContain("AKIAFIXTUREEXAMPLE00");
  });

  // ── the two bucket placeholders must hold a BUCKET NAME, not a URL (hub#64) ─────────────

  it("hub#64: an endpoint URL in S3_BACKUP_BUCKET is REFUSED naming that variable and saying it looks like a URL", () => {
    // The real mistake, 2026-10-06: the agency's S3 API URL was pasted into S3_BACKUP_BUCKET. Every
    // character of it is inside BOOT_SAFE_VALUE_RE, so only a shape check catches it — and without
    // one the node would have been published with
    // DY_T1_S3_BUCKET='https://<acct>.r2.cloudflarestorage.com'.
    const url = "https://043e3bdaf4a6849a2d745269084c0e5f.r2.cloudflarestorage.com";
    const verdict = substituteMetadataPlaceholders("T1='@@DY_T1_S3_BUCKET@@'", s3Env({ S3_BACKUP_BUCKET: url }));
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.detail).toMatch(/^S3_BACKUP_BUCKET looks like an endpoint URL, not a bucket name/);
    expect(verdict.detail).toMatch(/Cloudflare's R2 dashboard labels the endpoint-plus-bucket URL "the S3 API"/);
    expect(verdict.detail).toMatch(/leave the URL in S3_ENDPOINT/);
    // The offending value is named by VARIABLE, never echoed — the same discipline as every other
    // guard here, even though a bucket name is not a credential.
    expect(verdict.detail).not.toContain(url);
    expect(verdict.detail).not.toContain("043e3bdaf4a6849a2d745269084c0e5f");
  });

  it("hub#64: a URL in S3_BUCKET is refused under S3_BUCKET's own name — Tier-2's bucket gets the same check", () => {
    const verdict = substituteMetadataPlaceholders("T2='@@DY_T2_S3_BUCKET@@'", s3Env({ S3_BUCKET: "https://acct123.r2.example.test" }));
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.detail).toMatch(/^S3_BUCKET looks like an endpoint URL, not a bucket name/);
    expect(verdict.detail).not.toContain("acct123");
  });

  it("hub#64: a bucket value that is not a URL but is not a bucket name either is refused by SHAPE, naming the variable only", () => {
    const notBucketNames: Array<[string, RegExp]> = [
      ["ab", /^S3_BACKUP_BUCKET is not a valid S3\/R2 bucket name — it must be 3 to 63 characters/],
      ["a".repeat(64), /^S3_BACKUP_BUCKET is not a valid S3\/R2 bucket name — it must be 3 to 63 characters/],
      ["Agency-Backups", /it must be 3 to 63 characters of lowercase letters/], // uppercase
      ["-agency-backups", /beginning and ending with a letter or digit/],
      ["agency-backups-", /beginning and ending with a letter or digit/],
      [".agency.backups", /beginning and ending with a letter or digit/],
      ["agency..backups", /may not contain two adjacent dots/],
      ["192.168.5.4", /may not be formatted as an IPv4 address/],
    ];
    for (const [value, expected] of notBucketNames) {
      const verdict = substituteMetadataPlaceholders("T1='@@DY_T1_S3_BUCKET@@'", s3Env({ S3_BACKUP_BUCKET: value }));
      expect(verdict.ok, value).toBe(false);
      if (verdict.ok) continue;
      expect(verdict.detail, value).toMatch(expected);
      expect(verdict.detail, value).not.toContain(value);
    }
  });

  it("hub#64: real bucket names PASS — dotted, hyphenated, digits, and the minimum length", () => {
    const realBucketNames = ["example-agency", "example-agency-backups-tier1", "doubleyoup-agency-backups", "my.bucket.name", "a1b", "123bucket"];
    for (const value of realBucketNames) {
      const verdict = substituteMetadataPlaceholders("T1='@@DY_T1_S3_BUCKET@@'", s3Env({ S3_BACKUP_BUCKET: value }));
      expect(verdict.ok, value).toBe(true);
      if (!verdict.ok) continue;
      expect(verdict.value).toBe(`T1='${value}'`);
      expect(verdict.placeholderValues["@@DY_T1_S3_BUCKET@@"]).toBe(value);
    }
  });

  it("hub#64: an S3_ENDPOINT carrying a PATH is refused — the node joins it to the bucket name", () => {
    // The opposite-direction mistake: an endpoint SHOULD be a URL, but `https://host/<bucket>` makes
    // the bucket appear twice in the repository path file.sh composes.
    const verdict = substituteMetadataPlaceholders("E='@@DY_T2_S3_ENDPOINT@@'", s3Env({ S3_ENDPOINT: "https://acct123.r2.example.test/example-agency" }));
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.detail).toMatch(/^S3_ENDPOINT is not a bare endpoint URL/);
    expect(verdict.detail).toMatch(/scheme:\/\/host with an optional port and NOTHING after it/);
    expect(verdict.detail).not.toContain("example-agency");
    // A bare host, a host with a port, and the trailing-slash form all still pass.
    for (const endpoint of ["https://acct123.r2.example.test", "https://acct123.r2.example.test/", "http://minio.internal:9000"]) {
      expect(substituteMetadataPlaceholders("E='@@DY_T2_S3_ENDPOINT@@'", s3Env({ S3_ENDPOINT: endpoint })).ok, endpoint).toBe(true);
    }
  });

  it("hub#64: an unsafe S3_BACKUP_BUCKET is refused under ITS OWN name, never S3_BUCKET's", () => {
    // The charset guard must name the variable the operator has to fix. Reporting a bad
    // S3_BACKUP_BUCKET as "S3_BUCKET" would send them to the wrong secret.
    const verdict = substituteMetadataPlaceholders("T1='@@DY_T1_S3_BUCKET@@'", s3Env({ S3_BACKUP_BUCKET: "bucket with a space" }));
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.detail).toMatch(/^S3_BACKUP_BUCKET holds a character outside/);
    expect(verdict.detail).not.toContain("bucket with a space");
  });

  it("substitutes every allowlisted placeholder from the Worker's S3_* values (endpoint trailing slash stripped), reporting each NAME once", () => {
    const script =
      "A='@@DY_T2_S3_ACCESS_KEY_ID@@' S='@@DY_T2_S3_SECRET_ACCESS_KEY@@' E='@@DY_T2_S3_ENDPOINT@@' " +
      "B='@@DY_T2_S3_BUCKET@@' R='@@DY_T2_S3_REGION@@' B2='@@DY_T2_S3_BUCKET@@'";
    expect(substituteMetadataPlaceholders(script, s3Env())).toEqual({
      ok: true,
      value:
        "A='AKIAFIXTUREEXAMPLE00' S='fixture+secret/base64=' E='https://acct123.r2.example.test' " +
        "B='agency-backups' R='auto' B2='agency-backups'",
      substituted: [
        "@@DY_T2_S3_ACCESS_KEY_ID@@",
        "@@DY_T2_S3_SECRET_ACCESS_KEY@@",
        "@@DY_T2_S3_ENDPOINT@@",
        "@@DY_T2_S3_BUCKET@@",
        "@@DY_T2_S3_REGION@@",
      ],
      // Both credentials were substituted into the value; NEITHER is reported.
      placeholderValues: {
        "@@DY_T2_S3_ENDPOINT@@": "https://acct123.r2.example.test",
        "@@DY_T2_S3_BUCKET@@": "agency-backups",
        "@@DY_T2_S3_REGION@@": "auto",
      },
    });
  });

  it("a value with NO placeholder is returned untouched and reads no S3_* variable at all", () => {
    const script = "#!/bin/bash\necho 'no placeholders here, even an email like a@b.c is fine'\n";
    expect(substituteMetadataPlaceholders(script, {} as unknown as Env)).toEqual({
      ok: true,
      value: script,
      substituted: [],
      placeholderValues: {},
    });
  });

  it("an UNKNOWN @@TOKEN@@ is refused by name — nothing else about the value is echoed", () => {
    const verdict = substituteMetadataPlaceholders("X='@@DY_T2_S3_BUCKET@@'\nY='@@FOO@@'\nsentinel-must-not-echo\n", s3Env());
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.detail).toMatch(/^the placeholder @@FOO@@ is not on this Worker's allowlist \(@@DY_T2_S3_ACCESS_KEY_ID@@, /);
    expect(verdict.detail).not.toContain("sentinel-must-not-echo");
    expect(verdict.detail).not.toContain("agency-backups");
  });

  it("a half-formed or run-together sigil is refused by OFFSET only (no surrounding text), including a bare trailing @@", () => {
    // Two placeholders run together: the first substitutes, the leftover "DY_T2_S3_REGION@@" ends in a
    // bare sigil that starts no placeholder.
    const runTogether = substituteMetadataPlaceholders("@@DY_T2_S3_BUCKET@@DY_T2_S3_REGION@@", s3Env());
    expect(runTogether.ok).toBe(false);
    if (!runTogether.ok) {
      expect(runTogether.detail).toMatch(/^a "@@" at offset 34 does not start an allowlisted placeholder/);
    }
    const halfToken = substituteMetadataPlaceholders("echo '@@DY_T2_S3_BUCKET' secret-text", s3Env());
    expect(halfToken.ok).toBe(false);
    if (!halfToken.ok) {
      expect(halfToken.detail).toMatch(/^a "@@" at offset 6 does not start an allowlisted placeholder/);
      expect(halfToken.detail).not.toContain("secret-text");
    }
    // Case matters: the allowlist is exact.
    expect(substituteMetadataPlaceholders("@@dy_t2_s3_bucket@@", s3Env()).ok).toBe(false);
    // The orchestrator's own render marker must never reach a node unrendered.
    expect(substituteMetadataPlaceholders("# @@DY_INJECTED_VALUES@@\n", s3Env()).ok).toBe(false);
  });

  it("a MISSING required secret fails naming the variable(s) — never an empty substitution", () => {
    const one = substituteMetadataPlaceholders("B='@@DY_T2_S3_BUCKET@@'", s3Env({ S3_SECRET_ACCESS_KEY: undefined }));
    expect(one).toEqual({
      ok: false,
      detail:
        "S3_SECRET_ACCESS_KEY is not configured on this Worker — a @@DY_T2_S3_*@@ placeholder needs the agency's " +
        "object-store credential; refusing to write a boot script with an empty one.",
    });
    const all = substituteMetadataPlaceholders("B='@@DY_T2_S3_BUCKET@@'", {} as unknown as Env);
    expect(all.ok).toBe(false);
    if (!all.ok) expect(all.detail).toMatch(/^S3_ACCESS_KEY_ID \/ S3_SECRET_ACCESS_KEY \/ S3_BUCKET are not configured/);
    const empty = substituteMetadataPlaceholders("B='@@DY_T2_S3_BUCKET@@'", s3Env({ S3_ACCESS_KEY_ID: "" }));
    expect(empty.ok).toBe(false);
    if (!empty.ok) expect(empty.detail).toMatch(/^S3_ACCESS_KEY_ID is not configured/);
  });

  it("S3_ENDPOINT unset yields '' (native AWS per the backup runner) and S3_REGION unset yields us-east-1 (the Worker's own presign default)", () => {
    expect(
      substituteMetadataPlaceholders("E='@@DY_T2_S3_ENDPOINT@@' R='@@DY_T2_S3_REGION@@'", s3Env({ S3_ENDPOINT: undefined, S3_REGION: undefined })),
    ).toEqual({
      ok: true,
      value: "E='' R='us-east-1'",
      substituted: ["@@DY_T2_S3_ENDPOINT@@", "@@DY_T2_S3_REGION@@"],
      // "" is a MEANING here (native AWS S3), not a missing value, so it is reported as it stands.
      placeholderValues: { "@@DY_T2_S3_ENDPOINT@@": "", "@@DY_T2_S3_REGION@@": "us-east-1" },
    });
  });

  it("an S3_* value outside the boot-safe charset is refused naming the ENV VAR only (never the value) — and all of them are checked whenever any placeholder is present", () => {
    const unsafeCases: Array<[Partial<Env>, string]> = [
      [{ S3_BUCKET: "agency@@backups" }, "S3_BUCKET"], // a value may never carry the sigil
      [{ S3_SECRET_ACCESS_KEY: "line1\nline2" }, "S3_SECRET_ACCESS_KEY"], // newline = a second script line
      [{ S3_SECRET_ACCESS_KEY: "it's" }, "S3_SECRET_ACCESS_KEY"], // breaks out of a single-quoted word
      [{ S3_ACCESS_KEY_ID: "$HOME" }, "S3_ACCESS_KEY_ID"], // shell expansion
      [{ S3_ENDPOINT: "https://x.example.test/`id`" }, "S3_ENDPOINT"], // command substitution
      [{ S3_REGION: "a".repeat(513) }, "S3_REGION"], // over the length cap
    ];
    for (const [overrides, envName] of unsafeCases) {
      // Only the BUCKET placeholder is referenced; the unsafe value is elsewhere — still refused.
      const verdict = substituteMetadataPlaceholders("B='@@DY_T2_S3_BUCKET@@'", s3Env(overrides));
      expect(verdict.ok, JSON.stringify(Object.keys(overrides))).toBe(false);
      if (verdict.ok) continue;
      expect(verdict.detail).toMatch(new RegExp(`^${envName} holds a character outside`));
      for (const value of Object.values(overrides)) {
        expect(verdict.detail).not.toContain(String(value));
      }
    }
  });
});

describe("mergeMetadataItems: unrelated keys survive, in place", () => {
  it("replaces a named key in place, keeps every other key verbatim, and appends new keys in request order", () => {
    const existing = [
      { key: "enable-oslogin", value: "TRUE" },
      { key: "startup-script", value: "old" },
      { key: "dy-cell-bundle", value: "20260916-9c25cfd" },
    ];
    expect(
      mergeMetadataItems(existing, [
        { key: "dy-backup-epoch", value: "2026-10-05" },
        { key: "startup-script", value: "new" },
      ]),
    ).toEqual([
      { key: "enable-oslogin", value: "TRUE" },
      { key: "startup-script", value: "new" },
      { key: "dy-cell-bundle", value: "20260916-9c25cfd" },
      { key: "dy-backup-epoch", value: "2026-10-05" },
    ]);
  });

  it("an instance with no items yet gets exactly the updates; an existing empty-valued key is kept as ''", () => {
    expect(mergeMetadataItems([], [{ key: "startup-script", value: "new" }])).toEqual([{ key: "startup-script", value: "new" }]);
    expect(mergeMetadataItems([{ key: "serial-port-enable" }], [{ key: "startup-script", value: "new" }])).toEqual([
      { key: "serial-port-enable", value: "" },
      { key: "startup-script", value: "new" },
    ]);
  });
});
