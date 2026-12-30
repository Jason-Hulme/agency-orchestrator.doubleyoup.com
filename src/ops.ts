// Direction-B OP REGISTRY (agency Worker side): `op` -> { validateParams, actuate }.
//
// index.ts::handleActuate is op-agnostic. After a job verifies (dispatch-verify.ts) and
// its nonce is consumed (nonce-store.ts), it looks the op up here, hands the PARSED
// params to `validateParams`, and — only on ok — runs `actuate` with the typed result.
// Adding an op = one entry here + the op name in dispatch-verify.ts::DISPATCH_OPS (the
// record type below is keyed on that tuple, so the compiler enforces the pairing) + the
// twin validator in the app (which refuses to sign what this side would reject).
//
// The Cloudflare ops here are IDEMPOTENT on purpose: the nonce is burned before actuation, so
// a transient failure needs a re-signed job, which is only safe when re-running converges. The
// `wp-cli` op is the exception — a wp-cli command is not idempotent in general — so it is used
// only for READ-ONLY commands in the Direction-B proof; a non-idempotent wp-cli use needs the
// F1 dispatcher contract first (see the F1 note in actuate.ts::actuateWpCli). `db-export` IS
// idempotent: the orchestrator fixes the object key before retrying, so a re-run overwrites the
// same object (see actuate.ts::actuateDbExport). `db-import` is NON-idempotent — it replaces the
// site's DB — so the orchestrator runs it exactly once under F1 and never auto-retries (see
// actuate.ts::actuateDbImport). `gcp-instance-create` is likewise NON-idempotent — a second create
// of the same name is a 409 and a lost response may already have created the VM — so it too runs
// exactly once under F1 (see actuate.ts::actuateGcpInstanceCreate). The cell-infra ops
// `gcp-network-create` / `gcp-firewall-create` / `gcp-address-create` / `gcp-router-nat-create` ARE
// idempotent — each treats Google's 409 alreadyExists as success so a half-built cell resumes on
// re-run (planning/34). `cache-rule-upsert` is idempotent too: it finds the one "edge page cache"
// rule by its stable description and PATCHes it only on drift, so a re-run converges.
// `waf-rule-upsert` is idempotent for the same reason, over FIVE rules: each edge-defense rule is
// found by its exact description and PATCHed only on drift, and (when the job includes it) only the
// Managed Ruleset execute rule this op owns is created or switched on/off — so a re-run converges,
// including after a PARTIAL apply (a write that failed part-way), which it resumes rather than
// duplicates. `waf-edge-sync` (hub#44 phase 2) is idempotent the same way: every run carries the zone's
// whole desired state, each rule is found by its exact description and written only on drift, and a
// clause already in a chunk stays there, so a re-run of the same state writes nothing.
//
// ALL FIVE TEARDOWN ops — `gcp-instance-delete` / `gcp-address-delete` / `gcp-firewall-delete` /
// `gcp-router-delete` / `gcp-network-delete` — are IDEMPOTENT, the mirror of that: Google's 404
// notFound means the resource is already gone, which each reports as success ("already-absent"), so
// a re-run of a partly-torn-down cell RESUMES rather than failing on what it already removed
// (planning/34 teardown). Note the contrast with gcp-instance-delete's CREATE twin — deleting a VM
// converges, creating one does not.
//
// The two in-place UPDATE ops (planning/47) split the same way: `gcp-instance-set-metadata` IS
// idempotent (a re-run re-reads the fingerprint and writes the same merged values), while
// `gcp-instance-restart` is NOT — every run reboots the node again, and on the NFS file node every
// reboot interrupts every site — so it runs exactly once under F1 (see actuate.ts for both).
//
// The planning/49 ephemeral-compute ops are ALL idempotent. `gcp-instance-get`, `gcp-subnet-get`,
// `gcp-subnets-list`, `cloudrun-service-get` and `cloudrun-probe-invoke` are reads (the probe only opens
// TCP connections). `gcp-subnet-create` treats Google's 409 alreadyExists as success (for a hub#93
// site subnet only after a read-back finds that site's range and description). `gcp-subnet-delete`,
// `cloudrun-service-delete` and `workers-route-delete` treat an absent resource as "already-absent".
// `cloudrun-service-upsert` READS the service first and then creates or patches ONE named service, and
// `workers-route-upsert` creates an absent route and leaves a correct one alone, so a re-run converges.
// `gcp-project-quota-get` (hub#93) is a read of the project's SUBNETWORKS quota. `edge-gate-deploy`
// (planning/49 Phase 3, actuate-edge-gate.ts) leaves a matching gate unchanged and otherwise uploads the same
// embedded script with the same bindings, so a re-run converges.
//
// Two hub#58 ops (planning/51, actuate-hub58.ts) are idempotent too. `cf-tunnel-get` is a read.
// `gcp-disk-snapshot-create` derives ONE snapshot name from its params and reports a snapshot of the
// same boot disk under that name as "already-existed", so a re-run (or a caller polling for READY)
// converges on one snapshot. The third, `gcp-instance-remove-service-account`, is NOT: its first call
// stops a running VM, so it runs exactly once under F1, like gcp-instance-restart.
//
// The three hub#43 ops (actuate-r2-media.ts): `r2-media-state` is a read and `r2-site-key-revoke` deletes
// one named key (an absent key is "already-absent"), so both converge. `r2-site-key-install` is NOT
// idempotent: every run mints a NEW key, so it runs exactly once under F1 and a lost answer is settled
// by r2-media-state, never by a resend.
// The six hub#222 media soft-delete ops (actuate-media.ts, params in dispatch-params-media.ts):
//   `media-bucket-protect` is idempotent: it reads the bucket's lifecycle and lock rules, keeps every rule with
//     another id, and writes only when its own two rules (`doubleyoup-trash-expire`: delete trash/ after 31 days;
//     `doubleyoup-trash-lock`: lock trash/ for 30 days) are missing or drifted. A re-run writes nothing. It refuses,
//     before any write, a bucket that has a custom domain or an enabled r2.dev URL (hub#950).
//   `media-site-credential-install` is idempotent: the site credential is HMAC-SHA256(MEDIA_SITE_SECRET, bucket),
//     derived, not minted, so a re-run posts the same wp-config constants to the file node again.
//   `media-site-key-revoke` converges like r2-site-key-revoke (it calls it): a 404 is "already-absent".
//   `media-trash-list` is a read (one page; the cursor pages on).
//   `media-restore` is idempotent: a target that already holds the trash object's bytes is "already-restored";
//     a target with OTHER bytes is refused (code 409), never overwritten.
//   `media-bulk-credential` is NOT idempotent (each run mints a new R2 temporary credential), but repeating it
//     only mints another short-lived credential of the same scope; the old one expires on its own. It is the one
//     op whose answer carries a credential, by design: a bulk offload engine needs it.
//   `media-backup-read-credential` (agency-orchestrator#67) is NOT idempotent for the same reason, and repeating it
//     only mints another object-read-only credential of the same allowlisted scope. Its answer carries a credential
//     by design: the platform backup runner needs it.
//   `media-backup-drive-token` (agency-orchestrator#90) is NOT idempotent: each run mints a new Google Drive access
//     token from the agency's own GCP_SERVICE_ACCOUNT_KEY. Repeating it only mints another token of the same fixed
//     scope; the old one expires on its own within the hour. Its answer carries a token by design: the backup runner
//     uploads with it. Never store the answer in a replay record, a durable job, a log or telemetry.
//   The three agency-orchestrator#274 ops (actuate-media-backup.ts, params in dispatch-params-media-backup.ts):
//   `media-backup-drive-read-token` is NOT idempotent (each run mints a new drive.readonly token), but repeating it
//     only mints another read-only token. Its answer carries the token by design.
//   `media-backup-upload-session` is NOT idempotent: each run starts another session for another new file (the folders
//     converge: an existing marked folder is reused). Its answer carries the session URL, a write capability for that
//     one new file: never store it in a replay record, a durable job, a log or telemetry.
//   `media-backup-delete` converges: a target that is already gone is "gone" after the deleter's own read, and a retry
//     names the same or fewer targets. Its answer carries no secret.
//   `media-backup-full-archive-read` (agency-orchestrator#133) is a read: it lists the site's Tier-2 prefix and presigns
//     a GET of the newest full archive. Repeating it only presigns another short-lived GET of the same (or a newer) key.
//     Its answer carries a presigned URL that reads the archive until it expires: treat it like a credential.
//   `media-restore-write-credential` (agency-orchestrator#242) is NOT idempotent: each run issues a restore token with
//     a new expiry. Repeating it only issues another token of the same bucket and mode; the old one expires on its
//     own within the hour. Its answer carries a token by design: the restore runner writes with it. Never store the
//     answer in a replay record, a durable job, a log or telemetry.
// agency-orchestrator#169 (actuate-r2-bucket-rules.ts): `r2-bucket-rules-read` is a read (GET only), so it is idempotent.
// agency-orchestrator#181 (actuate-backup-lock.ts): `backup-bucket-lock` is idempotent: the create answers "already
//   exists" on a repeat, and the lock write is a read-modify-write of one owned rule that answers `unchanged` once set.
// planning/47 decision G (actuate-p47.ts): `cf-tunnel-token-get` is a read, so it is idempotent, and so
// are the review's two reads, `gcp-instance-metadata-diff` (it writes nothing) and `cf-tunnel-connections-get`.
// hub#340 (actuate-startup-script-pin.ts): `gcp-instance-startup-script-pin` is idempotent: it reads and compares on
// every run, writes at most once, and answers `unchanged` once the new script is in place.
// agency-orchestrator#208 (actuate-disks.ts): `gcp-instance-disks-get` and `gcp-disk-quota-get` are reads.
// `gcp-disk-resize` is idempotent: it reads the disk first and answers `unchanged` once it has the asked size.
// hub#1253 (actuate-gateway-address-move.ts): `gcp-gateway-address-move` is idempotent: it reads the reserved address
// and both instances first, writes only the steps that are not yet in place (detach, attach, stop), and answers
// `already-done` once the address is on the new gateway and the old one is stopped.
// The three hub#46 custom-hostname ops (actuate-custom-hostname.ts) are idempotent too: the upsert creates
// only an ABSENT (or dead, `deleted`) hostname and otherwise reports the one there is, so a re-run after a
// lost answer finds the hostname it created; `custom-hostname-get` is a read; `custom-hostname-delete`
// treats an absent hostname as "already-absent".
// The four hub#133 branded-media ops (actuate-branded-media.ts) are idempotent: `worker-route-upsert`
// creates only an ABSENT route and reports one to the media Worker as "unchanged"; `media-hostmap-upsert`
// is a KV PUT of the same value; both deletes treat an absent route or key as "already-absent". A stale
// routeId falls through to one list of the agency zone's routes, so a replacement route is found, never
// reported as "already-absent".
// The eleven hub#476 self-hosted server ops (actuate-host.ts, planning/58 §6.1) are idempotent except one:
// `host-ssh-check`, `host-vm-get` and `host-vm-list` are reads; `host-bootstrap`/`host-repair` in mode "poll" only
// read the run's state and in mode "start" start at most one run per cell; `host-network-ensure` converges;
// `host-vm-create` is idempotent by name (the host-agent compares the spec); `host-vm-delete` treats an absent VM as
// "already-absent"; `host-vm-snapshot` reports an existing snapshot of that name; `host-vm-set-boot-script` answers
// changed:false when the VM already holds the values. `host-vm-restart` is NOT: every run reboots the node, so it
// runs exactly once under F1, like gcp-instance-restart.
// The six hub#622 self-hosted session ops (actuate-host-session.ts, planning/62 §9.1) are all idempotent:
// `host-container-get` is a read; `host-container-upsert` is idempotent by name (the host-agent compares the
// specLabel and image, and only starts a stopped container); `host-container-delete` treats an absent container as
// "already-absent"; `host-session-gate-deploy` leaves a matching gate unchanged; `host-session-route-upsert` creates
// an absent route and leaves a correct one alone; `host-session-route-delete` treats an absent route as
// "already-absent".
// The three hub#817 Cloud Run Playwright-run ops (planning/65 §12.5) are all idempotent: `cloudrun-pwt-get` is a
// read; `cloudrun-pwt-upsert` answers created:false for a managed service with the same dy-spec and replaces one
// with another dy-spec; `cloudrun-pwt-delete` treats an absent service as "already-absent".
// `software-inventory-get` (app#236 Zero Wire, actuate-software-inventory.ts) is a read: one fixed GET of a
// node's inventory report, directly or through its cell's relay.

import type { Env } from "./env.js";
import { actuateZoneCacheStats, type ZoneCacheStatsResult } from "./actuate-zone-cache-stats.js";
import { validateZoneCacheStatsParams, type ZoneCacheStatsParams } from "./dispatch-params-zone-cache-stats.js";
import { actuateCfGraphqlRead, type CfGraphqlReadResult } from "./actuate-cf-graphql-read.js";
import { validateCfGraphqlReadParams, type CfGraphqlReadParams } from "./dispatch-params-cf-graphql-read.js";
import {
  validateIpLockCellIpsSetParams,
  validateIpLockEgressListSetParams,
  validateIpLockStateParams,
  validateWafCellIpAuditParams,
  type IpLockCellIpsSetParams,
  type IpLockEgressListSetParams,
  type IpLockStateParams,
  type WafCellIpAuditParams,
} from "./dispatch-params-ip-lock.js";
import {
  actuateIpLockCellIpsSet,
  actuateIpLockEgressListSet,
  actuateIpLockState,
  actuateWafCellIpAudit,
  readComputeRouterNatIps,
  type IpLockOpResult,
} from "./actuate-ip-lock.js";
import {
  validateAgentCliEventKeyInstallParams,
  validateAgentCliRemoveParams,
  type AgentCliEventKeyInstallParams,
  type AgentCliRemoveParams,
} from "./dispatch-params-agent-cli.js";
import { actuateAgentCliEventKeyInstall, actuateAgentCliRemove, type AgentCliOpResult } from "./actuate-agent-cli.js";
import { validateSoftwareInventoryGetParams, type SoftwareInventoryGetParams } from "./dispatch-params-software-inventory.js";
import { actuateSoftwareInventoryGet, type SoftwareInventoryGetResult } from "./actuate-software-inventory.js";
import type { DispatchOp } from "./dispatch-verify.js";
import {
  validateMediaBackupDeleteParams,
  validateMediaBackupDriveReadTokenParams,
  validateMediaBackupUploadSessionParams,
  type MediaBackupDeleteParams,
  type MediaBackupDriveReadTokenParams,
  type MediaBackupUploadSessionParams,
} from "./dispatch-params-media-backup.js";
import { actuateMediaBackupDelete, actuateMediaBackupDriveReadToken, actuateMediaBackupUploadSession } from "./actuate-media-backup.js";
import {
  type CustomHostnameDeleteParams,
  type CustomHostnameGetParams,
  type CustomHostnameUpsertParams,
  validateCustomHostnameDeleteParams,
  validateCustomHostnameGetParams,
  validateCustomHostnameUpsertParams,
} from "./dispatch-params-custom-hostname.js";
import { actuateCustomHostnameDelete, actuateCustomHostnameGet, actuateCustomHostnameUpsert } from "./actuate-custom-hostname.js";
import {
  type MediaHostmapDeleteParams,
  type MediaHostmapUpsertParams,
  type MediaWorkerRouteParams,
  validateMediaHostmapDeleteParams,
  validateMediaHostmapUpsertParams,
  validateMediaWorkerRouteDeleteParams,
  validateMediaWorkerRouteUpsertParams,
} from "./dispatch-params-branded-media.js";
import {
  actuateMediaHostmapDelete,
  actuateMediaHostmapUpsert,
  actuateMediaWorkerRouteDelete,
  actuateMediaWorkerRouteUpsert,
} from "./actuate-branded-media.js";
import {
  type ParamsVerdict,
  type ProvisionR2Params,
  type DnsRecordUpsertParams,
  type DnsRecordGetParams,
  type CachePurgeParams,
  type CacheRuleUpsertParams,
  type TrackingParamRuleUpsertParams,
  type WafRuleUpsertParams,
  type WafEdgeSyncParams,
  type CfTunnelCreateParams,
  type CfTunnelConfigParams,
  type CfTunnelDeleteParams,
  type DnsRecordDeleteParams,
  type WpCliParams,
  type DbExportParams,
  type DbImportParams,
  type GcpInstanceCreateParams,
  type GcpNetworkCreateParams,
  type GcpFirewallCreateParams,
  type GcpAddressCreateParams,
  type GcpRouterNatCreateParams,
  type GcpFirewallGetParams,
  type GcpRouterGetParams,
  type GcpInstancesListParams,
  type GcpInstanceDeleteParams,
  type GcpAddressDeleteParams,
  type GcpFirewallDeleteParams,
  type GcpRouterDeleteParams,
  type GcpNetworkDeleteParams,
  type GcpInstanceSetMetadataParams,
  type GcpInstanceRestartParams,
  type ProvisionSshKeysParams,
  type GcpInstanceGetParams,
  type GcpSubnetCreateParams,
  type GcpSubnetGetParams,
  type GcpSubnetDeleteParams,
  type CloudRunServiceUpsertParams,
  type CloudRunServiceGetParams,
  type CloudRunServiceDeleteParams,
  type CloudRunProbeInvokeParams,
  type GcpSubnetsListParams,
  type WorkersRouteUpsertParams,
  type WorkersRouteDeleteParams,
  type EdgeGateDeployParams,
  type GcpProjectQuotaGetParams,
  validateProvisionR2Params,
  validateDnsRecordUpsertParams,
  validateDnsRecordGetParams,
  validateCachePurgeParams,
  validateCacheRuleUpsertParams,
  validateTrackingParamRuleUpsertParams,
  validateWafRuleUpsertParams,
  validateWafEdgeSyncParams,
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
  validateGcpSubnetsListParams,
  validateWorkersRouteUpsertParams,
  validateWorkersRouteDeleteParams,
  validateEdgeGateDeployParams,
  validateGcpProjectQuotaGetParams,
} from "./dispatch-params.js";
import {
  type ActuateResult,
  actuateProvisionR2,
  actuateDnsRecordUpsert,
  actuateDnsRecordGet,
  actuateCachePurge,
  actuateCacheRuleUpsert,
  actuateTrackingParamRuleUpsert,
  actuateWafRuleUpsert,
  actuateWafEdgeSync,
  actuateCfTunnelCreate,
  actuateCfTunnelConfig,
  actuateCfTunnelDelete,
  actuateDnsRecordDelete,
  actuateWpCli,
  actuateDbExport,
  actuateDbImport,
  actuateGcpInstanceCreate,
  actuateGcpNetworkCreate,
  actuateGcpFirewallCreate,
  actuateGcpAddressCreate,
  actuateGcpRouterNatCreate,
  readComputeFirewall,
  readComputeRouter,
  readComputeInstancesList,
  actuateGcpInstanceDelete,
  actuateGcpAddressDelete,
  actuateGcpFirewallDelete,
  actuateGcpRouterDelete,
  actuateGcpNetworkDelete,
  actuateGcpInstanceSetMetadata,
  actuateGcpInstanceRestart,
  actuateProvisionSshKeys,
  readComputeInstanceAddress,
  actuateGcpSubnetCreate,
  readComputeSubnet,
  actuateGcpSubnetDelete,
  actuateCloudRunServiceUpsert,
  readCloudRunService,
  actuateCloudRunServiceDelete,
  actuateCloudRunPwtUpsert,
  readCloudRunPwt,
  actuateCloudRunPwtDelete,
  actuateCloudRunProbeInvoke,
  readComputeSubnetsList,
  actuateWorkersRouteUpsert,
  actuateWorkersRouteDelete,
  readComputeProjectSubnetQuota,
} from "./actuate.js";
import {
  type CfTunnelGetParams,
  type R2MediaBucketsParams,
  type R2MediaStateParams,
  type R2SiteKeyInstallParams,
  type R2SiteKeyRevokeParams,
  type GcpDiskSnapshotCreateParams,
  type GcpInstanceRemoveServiceAccountParams,
  validateCfTunnelGetParams,
  validateR2MediaBucketsParams,
  validateR2MediaStateParams,
  validateR2SiteKeyInstallParams,
  validateR2SiteKeyRevokeParams,
  type CfTunnelTokenGetParams,
  type CfTunnelConnectionsGetParams,
  type GcpInstanceMetadataDiffParams,
  validateCfTunnelTokenGetParams,
  validateCfTunnelConnectionsGetParams,
  validateGcpInstanceMetadataDiffParams,
  validateGcpDiskSnapshotCreateParams,
  validateGcpInstanceRemoveServiceAccountParams,
  type GcpInstanceStartupScriptPinParams,
  validateGcpInstanceStartupScriptPinParams,
  type GcpInstanceDisksGetParams,
  type GcpDiskQuotaGetParams,
  type GcpDiskResizeParams,
  type GcpGatewayAddressMoveParams,
  validateGcpInstanceDisksGetParams,
  validateGcpDiskQuotaGetParams,
  validateGcpDiskResizeParams,
  validateGcpGatewayAddressMoveParams,
} from "./dispatch-params.js";
import { actuateGcpDiskResize, readGcpDiskQuota, readGcpInstanceDisks } from "./actuate-disks.js";
import { actuateGcpGatewayAddressMove } from "./actuate-gateway-address-move.js";
import { actuateCfTunnelGet, actuateGcpDiskSnapshotCreate, actuateGcpInstanceRemoveServiceAccount } from "./actuate-hub58.js";
import { actuateR2SiteKeyInstall, actuateR2SiteKeyRevoke, readR2MediaBuckets, readR2MediaState } from "./actuate-r2-media.js";
import {
  actuateMediaBackupDriveToken,
  actuateMediaBackupFullArchiveRead,
  actuateMediaBackupReadCredential,
  actuateMediaBucketProtect,
  actuateMediaBulkCredential,
  actuateMediaRestore,
  actuateMediaRestoreWriteCredential,
  actuateMediaSiteCredentialInstall,
  actuateMediaSiteKeyRevoke,
  readMediaTrashList,
} from "./actuate-media.js";
import {
  validateMediaBackupDriveTokenParams,
  validateMediaBackupFullArchiveReadParams,
  validateMediaBackupReadCredentialParams,
  validateMediaBucketProtectParams,
  validateMediaBulkCredentialParams,
  validateMediaRestoreParams,
  validateMediaRestoreWriteCredentialParams,
  validateMediaSiteCredentialInstallParams,
  validateMediaSiteKeyRevokeParams,
  validateMediaTrashListParams,
  type MediaBackupDriveTokenParams,
  type MediaBackupFullArchiveReadParams,
  type MediaBackupReadCredentialParams,
  type MediaBucketProtectParams,
  type MediaBulkCredentialParams,
  type MediaRestoreParams,
  type MediaRestoreWriteCredentialParams,
  type MediaSiteCredentialInstallParams,
  type MediaSiteKeyRevokeParams,
  type MediaTrashListParams,
} from "./dispatch-params-media.js";
import { readR2BucketRules } from "./actuate-r2-bucket-rules.js";
import { validateR2BucketRulesReadParams, type R2BucketRulesReadParams } from "./dispatch-params-r2-bucket-rules.js";
import { actuateBackupBucketLock } from "./actuate-backup-lock.js";
import { validateBackupBucketLockParams, type BackupBucketLockParams } from "./dispatch-params-backup-lock.js";
import { actuateCfTunnelConnectionsGet, actuateCfTunnelTokenGet, actuateGcpInstanceMetadataDiff } from "./actuate-p47.js";
import { actuateEdgeGateDeploy } from "./actuate-edge-gate.js";
import { actuateGcpInstanceStartupScriptPin } from "./actuate-startup-script-pin.js";
import {
  type HostBootstrapParams,
  type HostNetworkEnsureParams,
  type HostSshCheckParams,
  type HostVmCreateParams,
  type HostVmDeleteParams,
  type HostVmGetParams,
  type HostVmListParams,
  type HostVmRestartParams,
  type HostVmSetBootScriptParams,
  type HostVmSnapshotParams,
  validateHostBootstrapParams,
  validateHostNetworkEnsureParams,
  validateHostSshCheckParams,
  validateHostVmCreateParams,
  validateHostVmDeleteParams,
  validateHostVmGetParams,
  validateHostVmListParams,
  validateHostVmRestartParams,
  validateHostVmSetBootScriptParams,
  validateHostVmSnapshotParams,
} from "./dispatch-params-host.js";
import {
  type HostOpResult,
  actuateHostInstall,
  actuateHostNetworkEnsure,
  actuateHostSshCheck,
  actuateHostVmCreate,
  actuateHostVmDelete,
  actuateHostVmGet,
  actuateHostVmList,
  actuateHostVmRestart,
  actuateHostVmSetBootScript,
  actuateHostVmSnapshot,
} from "./actuate-host.js";
import {
  type HostContainerDeleteParams,
  type HostContainerGetParams,
  type HostContainerUpsertParams,
  type HostSessionGateDeployParams,
  type HostSessionRouteDeleteParams,
  type HostSessionRouteUpsertParams,
  validateHostContainerDeleteParams,
  validateHostContainerGetParams,
  validateHostContainerUpsertParams,
  validateHostSessionGateDeployParams,
  validateHostSessionRouteDeleteParams,
  validateHostSessionRouteUpsertParams,
} from "./dispatch-params-host-session.js";
import {
  validateCloudRunPwtUpsertParams,
  validateCloudRunPwtGetParams,
  validateCloudRunPwtDeleteParams,
  type CloudRunPwtUpsertParams,
  type CloudRunPwtGetParams,
  type CloudRunPwtDeleteParams,
} from "./dispatch-params-cloudrun-pwt.js";
import {
  type HostSessionOpResult,
  actuateHostContainerDelete,
  actuateHostContainerGet,
  actuateHostContainerUpsert,
  actuateHostSessionGateDeploy,
  actuateHostSessionRouteDelete,
  actuateHostSessionRouteUpsert,
} from "./actuate-host-session.js";

/**
 * agency-orchestrator#129: what an actuator may need from the request that carried the job.
 * agent-cli-event-key-install reads it (this Worker's own origin, for the gateway's event URL), and
 * waf-edge-sync reads it for the agent lock's Worker zone (doubleyoup#926).
 */
export interface ActuateContext {
  /** This Worker's public origin as the platform reached it, `https://<host>`. */
  workerOrigin: string;
  /**
   * agency-orchestrator#274: when the Worker received the request (ms since epoch). The media backup ops count their
   * wall-time limit from here, so the signature check and the nonce consume before the op count too.
   */
  receivedAtMs?: number;
}

/** A fully-typed op definition: validate/actuate agree on the params type P. */
interface OpDefinition<P> {
  validateParams(raw: unknown): ParamsVerdict<P>;
  actuate(params: P, env: Env, context?: ActuateContext): Promise<ActuateResult | HostOpResult | HostSessionOpResult | ZoneCacheStatsResult | CfGraphqlReadResult | IpLockOpResult | AgentCliOpResult | SoftwareInventoryGetResult>;
}

/**
 * The type-erased entry the registry stores. `actuate` here MUST only ever be called with
 * the `params` returned by the SAME entry's `validateParams` (handleActuate does exactly
 * that) — defineOp is what makes the erased cast below sound.
 */
export interface RegisteredOp {
  validateParams(raw: unknown): ParamsVerdict<unknown>;
  actuate(params: unknown, env: Env, context?: ActuateContext): Promise<ActuateResult | HostOpResult | HostSessionOpResult | ZoneCacheStatsResult | CfGraphqlReadResult | IpLockOpResult | AgentCliOpResult | SoftwareInventoryGetResult>;
}

function defineOp<P>(definition: OpDefinition<P>): RegisteredOp {
  return {
    validateParams: definition.validateParams,
    // Sound because handleActuate only passes this entry's own validated params (see above).
    actuate: (params, env, context) => definition.actuate(params as P, env, context),
  };
}

export const DISPATCH_OP_REGISTRY: Record<DispatchOp, RegisteredOp> = {
  "provision-r2": defineOp<ProvisionR2Params>({
    validateParams: validateProvisionR2Params,
    actuate: (params, env) => actuateProvisionR2(params.bucketName, env),
  }),
  "dns-record-upsert": defineOp<DnsRecordUpsertParams>({
    validateParams: validateDnsRecordUpsertParams,
    actuate: (params, env) => actuateDnsRecordUpsert(params, env),
  }),
  // doubleyoup#277: read-only — the app's preview diff before an upsert and its check after it.
  "dns-record-get": defineOp<DnsRecordGetParams>({
    validateParams: validateDnsRecordGetParams,
    actuate: (params, env) => actuateDnsRecordGet(params, env),
  }),
  "zone-cache-stats": defineOp<ZoneCacheStatsParams>({
    validateParams: validateZoneCacheStatsParams,
    actuate: actuateZoneCacheStats,
  }),
  "cf-graphql-read": defineOp<CfGraphqlReadParams>({
    validateParams: validateCfGraphqlReadParams,
    actuate: actuateCfGraphqlRead,
  }),
  "cache-purge": defineOp<CachePurgeParams>({
    validateParams: validateCachePurgeParams,
    actuate: (params, env) => actuateCachePurge(params, env),
  }),
  "cache-rule-upsert": defineOp<CacheRuleUpsertParams>({
    validateParams: validateCacheRuleUpsertParams,
    actuate: (params, env) => actuateCacheRuleUpsert(params, env),
  }),
  "tracking-param-rule-upsert": defineOp<TrackingParamRuleUpsertParams>({
    validateParams: validateTrackingParamRuleUpsertParams,
    actuate: (params, env) => actuateTrackingParamRuleUpsert(params, env),
  }),
  "waf-rule-upsert": defineOp<WafRuleUpsertParams>({
    validateParams: validateWafRuleUpsertParams,
    actuate: (params, env) => actuateWafRuleUpsert(params, env),
  }),
  "waf-edge-sync": defineOp<WafEdgeSyncParams>({
    validateParams: validateWafEdgeSyncParams,
    // doubleyoup#926: the context gives the agent lock this Worker's own zone (cf.worker.upstream_zone).
    actuate: (params, env, context) => actuateWafEdgeSync(params, env, undefined, context),
  }),
  "custom-hostname-upsert": defineOp<CustomHostnameUpsertParams>({
    validateParams: validateCustomHostnameUpsertParams,
    actuate: (params, env) => actuateCustomHostnameUpsert(params, env),
  }),
  "custom-hostname-get": defineOp<CustomHostnameGetParams>({
    validateParams: validateCustomHostnameGetParams,
    actuate: (params, env) => actuateCustomHostnameGet(params, env),
  }),
  "custom-hostname-delete": defineOp<CustomHostnameDeleteParams>({
    validateParams: validateCustomHostnameDeleteParams,
    actuate: (params, env) => actuateCustomHostnameDelete(params, env),
  }),
  "worker-route-upsert": defineOp<MediaWorkerRouteParams>({
    validateParams: validateMediaWorkerRouteUpsertParams,
    actuate: (params, env) => actuateMediaWorkerRouteUpsert(params, env),
  }),
  "worker-route-delete": defineOp<MediaWorkerRouteParams>({
    validateParams: validateMediaWorkerRouteDeleteParams,
    actuate: (params, env) => actuateMediaWorkerRouteDelete(params, env),
  }),
  "media-hostmap-upsert": defineOp<MediaHostmapUpsertParams>({
    validateParams: validateMediaHostmapUpsertParams,
    actuate: (params, env) => actuateMediaHostmapUpsert(params, env),
  }),
  "media-hostmap-delete": defineOp<MediaHostmapDeleteParams>({
    validateParams: validateMediaHostmapDeleteParams,
    actuate: (params, env) => actuateMediaHostmapDelete(params, env),
  }),
  "cf-tunnel-create": defineOp<CfTunnelCreateParams>({
    validateParams: validateCfTunnelCreateParams,
    actuate: (params, env) => actuateCfTunnelCreate(params, env),
  }),
  "cf-tunnel-config": defineOp<CfTunnelConfigParams>({
    validateParams: validateCfTunnelConfigParams,
    actuate: (params, env) => actuateCfTunnelConfig(params, env),
  }),
  "cf-tunnel-delete": defineOp<CfTunnelDeleteParams>({
    validateParams: validateCfTunnelDeleteParams,
    actuate: (params, env) => actuateCfTunnelDelete(params, env),
  }),
  "dns-record-delete": defineOp<DnsRecordDeleteParams>({
    validateParams: validateDnsRecordDeleteParams,
    actuate: (params, env) => actuateDnsRecordDelete(params, env),
  }),
  "wp-cli": defineOp<WpCliParams>({
    validateParams: validateWpCliParams,
    actuate: (params, env) => actuateWpCli(params, env),
  }),
  "db-export": defineOp<DbExportParams>({
    validateParams: validateDbExportParams,
    actuate: (params, env) => actuateDbExport(params, env),
  }),
  "db-import": defineOp<DbImportParams>({
    validateParams: validateDbImportParams,
    actuate: (params, env) => actuateDbImport(params, env),
  }),
  "gcp-instance-create": defineOp<GcpInstanceCreateParams>({
    validateParams: validateGcpInstanceCreateParams,
    actuate: (params, env) => actuateGcpInstanceCreate(params, env),
  }),
  "gcp-network-create": defineOp<GcpNetworkCreateParams>({
    validateParams: validateGcpNetworkCreateParams,
    actuate: (params, env) => actuateGcpNetworkCreate(params, env),
  }),
  "gcp-firewall-create": defineOp<GcpFirewallCreateParams>({
    validateParams: validateGcpFirewallCreateParams,
    actuate: (params, env) => actuateGcpFirewallCreate(params, env),
  }),
  "gcp-address-create": defineOp<GcpAddressCreateParams>({
    validateParams: validateGcpAddressCreateParams,
    actuate: (params, env) => actuateGcpAddressCreate(params, env),
  }),
  "gcp-router-nat-create": defineOp<GcpRouterNatCreateParams>({
    validateParams: validateGcpRouterNatCreateParams,
    actuate: (params, env) => actuateGcpRouterNatCreate(params, env),
  }),
  "gcp-firewall-get": defineOp<GcpFirewallGetParams>({
    validateParams: validateGcpFirewallGetParams,
    actuate: (params, env) => readComputeFirewall(params, env),
  }),
  "gcp-router-get": defineOp<GcpRouterGetParams>({
    validateParams: validateGcpRouterGetParams,
    actuate: (params, env) => readComputeRouter(params, env),
  }),
  // hub#837: the egress IPs of a cell's Cloud NAT, for the cell list of the IP lock. Same params as gcp-router-get.
  "gcp-router-nat-ips-get": defineOp<GcpRouterGetParams>({
    validateParams: validateGcpRouterGetParams,
    actuate: (params, env) => readComputeRouterNatIps(params, env),
  }),
  // hub#837: replace the IP lock's cell list (refuses an older version) and read the lock's state.
  "ip-lock-cell-ips-set": defineOp<IpLockCellIpsSetParams>({
    validateParams: validateIpLockCellIpsSetParams,
    actuate: (params, env) => actuateIpLockCellIpsSet(params, env),
  }),
  "ip-lock-state": defineOp<IpLockStateParams>({
    validateParams: validateIpLockStateParams,
    actuate: (params, env) => actuateIpLockState(params, env),
  }),
  // agency-orchestrator#220: the account IP list of the cell egress IPs (refuses an older version), and the
  // read-only audit of the agency's own rules for a retired cell IP.
  "ip-lock-egress-list-set": defineOp<IpLockEgressListSetParams>({
    validateParams: validateIpLockEgressListSetParams,
    actuate: (params, env) => actuateIpLockEgressListSet(params, env),
  }),
  "waf-cell-ip-audit": defineOp<WafCellIpAuditParams>({
    validateParams: validateWafCellIpAuditParams,
    actuate: (params, env) => actuateWafCellIpAudit(params, env),
  }),
  "gcp-instances-list": defineOp<GcpInstancesListParams>({
    validateParams: validateGcpInstancesListParams,
    actuate: (params, env) => readComputeInstancesList(params, env),
  }),
  "gcp-instance-delete": defineOp<GcpInstanceDeleteParams>({
    validateParams: validateGcpInstanceDeleteParams,
    actuate: (params, env) => actuateGcpInstanceDelete(params, env),
  }),
  "gcp-address-delete": defineOp<GcpAddressDeleteParams>({
    validateParams: validateGcpAddressDeleteParams,
    actuate: (params, env) => actuateGcpAddressDelete(params, env),
  }),
  "gcp-firewall-delete": defineOp<GcpFirewallDeleteParams>({
    validateParams: validateGcpFirewallDeleteParams,
    actuate: (params, env) => actuateGcpFirewallDelete(params, env),
  }),
  "gcp-router-delete": defineOp<GcpRouterDeleteParams>({
    validateParams: validateGcpRouterDeleteParams,
    actuate: (params, env) => actuateGcpRouterDelete(params, env),
  }),
  "gcp-network-delete": defineOp<GcpNetworkDeleteParams>({
    validateParams: validateGcpNetworkDeleteParams,
    actuate: (params, env) => actuateGcpNetworkDelete(params, env),
  }),
  "gcp-instance-set-metadata": defineOp<GcpInstanceSetMetadataParams>({
    validateParams: validateGcpInstanceSetMetadataParams,
    actuate: (params, env) => actuateGcpInstanceSetMetadata(params, env),
  }),
  "gcp-instance-restart": defineOp<GcpInstanceRestartParams>({
    validateParams: validateGcpInstanceRestartParams,
    actuate: (params, env) => actuateGcpInstanceRestart(params, env),
  }),
  "provision-ssh-keys": defineOp<ProvisionSshKeysParams>({
    validateParams: validateProvisionSshKeysParams,
    actuate: (params) => actuateProvisionSshKeys(params),
  }),
  // agency-orchestrator#129 (planning/64 §6.2, §9): per-person saved Claude Code / Codex files on the gateway.
  "agent-cli-remove": defineOp<AgentCliRemoveParams>({
    validateParams: validateAgentCliRemoveParams,
    actuate: (params, env) => actuateAgentCliRemove(params, env),
  }),
  "agent-cli-event-key-install": defineOp<AgentCliEventKeyInstallParams>({
    validateParams: validateAgentCliEventKeyInstallParams,
    actuate: (params, env, context) => actuateAgentCliEventKeyInstall(params, env, context),
  }),
  "gcp-instance-get": defineOp<GcpInstanceGetParams>({
    validateParams: validateGcpInstanceGetParams,
    actuate: (params, env) => readComputeInstanceAddress(params, env),
  }),
  "software-inventory-get": defineOp<SoftwareInventoryGetParams>({
    validateParams: validateSoftwareInventoryGetParams,
    actuate: (params, env) => actuateSoftwareInventoryGet(params, env),
  }),
  "gcp-subnet-create": defineOp<GcpSubnetCreateParams>({
    validateParams: validateGcpSubnetCreateParams,
    actuate: (params, env) => actuateGcpSubnetCreate(params, env),
  }),
  "gcp-subnet-get": defineOp<GcpSubnetGetParams>({
    validateParams: validateGcpSubnetGetParams,
    actuate: (params, env) => readComputeSubnet(params, env),
  }),
  "gcp-subnet-delete": defineOp<GcpSubnetDeleteParams>({
    validateParams: validateGcpSubnetDeleteParams,
    actuate: (params, env) => actuateGcpSubnetDelete(params, env),
  }),
  "cloudrun-service-upsert": defineOp<CloudRunServiceUpsertParams>({
    validateParams: validateCloudRunServiceUpsertParams,
    actuate: (params, env) => actuateCloudRunServiceUpsert(params, env),
  }),
  "cloudrun-service-get": defineOp<CloudRunServiceGetParams>({
    validateParams: validateCloudRunServiceGetParams,
    actuate: (params, env) => readCloudRunService(params, env),
  }),
  "cloudrun-service-delete": defineOp<CloudRunServiceDeleteParams>({
    validateParams: validateCloudRunServiceDeleteParams,
    actuate: (params, env) => actuateCloudRunServiceDelete(params, env),
  }),
  // hub#817 / planning/65 §12.5 (params in dispatch-params-cloudrun-pwt.ts): a Playwright run on a GCP cell.
  "cloudrun-pwt-upsert": defineOp<CloudRunPwtUpsertParams>({
    validateParams: validateCloudRunPwtUpsertParams,
    actuate: (params, env) => actuateCloudRunPwtUpsert(params, env),
  }),
  "cloudrun-pwt-get": defineOp<CloudRunPwtGetParams>({
    validateParams: validateCloudRunPwtGetParams,
    actuate: (params, env) => readCloudRunPwt(params, env),
  }),
  "cloudrun-pwt-delete": defineOp<CloudRunPwtDeleteParams>({
    validateParams: validateCloudRunPwtDeleteParams,
    actuate: (params, env) => actuateCloudRunPwtDelete(params, env),
  }),
  "cloudrun-probe-invoke": defineOp<CloudRunProbeInvokeParams>({
    validateParams: validateCloudRunProbeInvokeParams,
    actuate: (params, env) => actuateCloudRunProbeInvoke(params, env),
  }),
  "gcp-subnets-list": defineOp<GcpSubnetsListParams>({
    validateParams: validateGcpSubnetsListParams,
    actuate: (params, env) => readComputeSubnetsList(params, env),
  }),
  "workers-route-upsert": defineOp<WorkersRouteUpsertParams>({
    validateParams: validateWorkersRouteUpsertParams,
    actuate: (params, env) => actuateWorkersRouteUpsert(params, env),
  }),
  "workers-route-delete": defineOp<WorkersRouteDeleteParams>({
    validateParams: validateWorkersRouteDeleteParams,
    actuate: (params, env) => actuateWorkersRouteDelete(params, env),
  }),
  "edge-gate-deploy": defineOp<EdgeGateDeployParams>({
    validateParams: validateEdgeGateDeployParams,
    actuate: (params, env) => actuateEdgeGateDeploy(params, env),
  }),
  "gcp-project-quota-get": defineOp<GcpProjectQuotaGetParams>({
    validateParams: validateGcpProjectQuotaGetParams,
    actuate: (params, env) => readComputeProjectSubnetQuota(params, env),
  }),
  "cf-tunnel-get": defineOp<CfTunnelGetParams>({
    validateParams: validateCfTunnelGetParams,
    actuate: (params, env) => actuateCfTunnelGet(params, env),
  }),
  "gcp-disk-snapshot-create": defineOp<GcpDiskSnapshotCreateParams>({
    validateParams: validateGcpDiskSnapshotCreateParams,
    actuate: (params, env) => actuateGcpDiskSnapshotCreate(params, env),
  }),
  "gcp-instance-remove-service-account": defineOp<GcpInstanceRemoveServiceAccountParams>({
    validateParams: validateGcpInstanceRemoveServiceAccountParams,
    actuate: (params, env) => actuateGcpInstanceRemoveServiceAccount(params, env),
  }),
  "r2-media-buckets": defineOp<R2MediaBucketsParams>({
    validateParams: validateR2MediaBucketsParams,
    actuate: (params, env) => readR2MediaBuckets(params, env),
  }),
  "r2-media-state": defineOp<R2MediaStateParams>({
    validateParams: validateR2MediaStateParams,
    actuate: (params, env) => readR2MediaState(params, env),
  }),
  "r2-site-key-install": defineOp<R2SiteKeyInstallParams>({
    validateParams: validateR2SiteKeyInstallParams,
    actuate: (params, env) => actuateR2SiteKeyInstall(params, env),
  }),
  "r2-site-key-revoke": defineOp<R2SiteKeyRevokeParams>({
    validateParams: validateR2SiteKeyRevokeParams,
    actuate: (params, env) => actuateR2SiteKeyRevoke(params, env),
  }),
  "cf-tunnel-token-get": defineOp<CfTunnelTokenGetParams>({
    validateParams: validateCfTunnelTokenGetParams,
    actuate: (params, env) => actuateCfTunnelTokenGet(params, env),
  }),
  "gcp-instance-metadata-diff": defineOp<GcpInstanceMetadataDiffParams>({
    validateParams: validateGcpInstanceMetadataDiffParams,
    actuate: (params, env) => actuateGcpInstanceMetadataDiff(params, env),
  }),
  "cf-tunnel-connections-get": defineOp<CfTunnelConnectionsGetParams>({
    validateParams: validateCfTunnelConnectionsGetParams,
    actuate: (params, env) => actuateCfTunnelConnectionsGet(params, env),
  }),
  "gcp-instance-startup-script-pin": defineOp<GcpInstanceStartupScriptPinParams>({
    validateParams: validateGcpInstanceStartupScriptPinParams,
    actuate: (params, env) => actuateGcpInstanceStartupScriptPin(params, env),
  }),
  "gcp-instance-disks-get": defineOp<GcpInstanceDisksGetParams>({
    validateParams: validateGcpInstanceDisksGetParams,
    actuate: (params, env) => readGcpInstanceDisks(params, env),
  }),
  "gcp-disk-quota-get": defineOp<GcpDiskQuotaGetParams>({
    validateParams: validateGcpDiskQuotaGetParams,
    actuate: (params, env) => readGcpDiskQuota(params, env),
  }),
  "gcp-disk-resize": defineOp<GcpDiskResizeParams>({
    validateParams: validateGcpDiskResizeParams,
    actuate: (params, env) => actuateGcpDiskResize(params, env),
  }),
  "gcp-gateway-address-move": defineOp<GcpGatewayAddressMoveParams>({
    validateParams: validateGcpGatewayAddressMoveParams,
    actuate: (params, env) => actuateGcpGatewayAddressMove(params, env),
  }),
  "media-bucket-protect": defineOp<MediaBucketProtectParams>({
    validateParams: validateMediaBucketProtectParams,
    actuate: (params, env) => actuateMediaBucketProtect(params, env),
  }),
  "media-site-credential-install": defineOp<MediaSiteCredentialInstallParams>({
    validateParams: validateMediaSiteCredentialInstallParams,
    actuate: (params, env) => actuateMediaSiteCredentialInstall(params, env),
  }),
  "media-site-key-revoke": defineOp<MediaSiteKeyRevokeParams>({
    validateParams: validateMediaSiteKeyRevokeParams,
    actuate: (params, env) => actuateMediaSiteKeyRevoke(params, env),
  }),
  "media-trash-list": defineOp<MediaTrashListParams>({
    validateParams: validateMediaTrashListParams,
    actuate: (params, env) => readMediaTrashList(params, env),
  }),
  "media-restore": defineOp<MediaRestoreParams>({
    validateParams: validateMediaRestoreParams,
    actuate: (params, env) => actuateMediaRestore(params, env),
  }),
  "media-bulk-credential": defineOp<MediaBulkCredentialParams>({
    validateParams: validateMediaBulkCredentialParams,
    actuate: (params, env) => actuateMediaBulkCredential(params, env),
  }),
  "media-backup-read-credential": defineOp<MediaBackupReadCredentialParams>({
    validateParams: validateMediaBackupReadCredentialParams,
    actuate: (params, env) => actuateMediaBackupReadCredential(params, env),
  }),
  "media-backup-drive-token": defineOp<MediaBackupDriveTokenParams>({
    validateParams: validateMediaBackupDriveTokenParams,
    actuate: (params, env) => actuateMediaBackupDriveToken(params, env),
  }),
  "media-backup-drive-read-token": defineOp<MediaBackupDriveReadTokenParams>({
    validateParams: validateMediaBackupDriveReadTokenParams,
    actuate: (params, env, context) => actuateMediaBackupDriveReadToken(params, env, context),
  }),
  "media-backup-upload-session": defineOp<MediaBackupUploadSessionParams>({
    validateParams: validateMediaBackupUploadSessionParams,
    actuate: (params, env, context) => actuateMediaBackupUploadSession(params, env, context),
  }),
  "media-backup-delete": defineOp<MediaBackupDeleteParams>({
    validateParams: validateMediaBackupDeleteParams,
    actuate: (params, env, context) => actuateMediaBackupDelete(params, env, context),
  }),
  "media-backup-full-archive-read": defineOp<MediaBackupFullArchiveReadParams>({
    validateParams: validateMediaBackupFullArchiveReadParams,
    actuate: (params, env) => actuateMediaBackupFullArchiveRead(params, env),
  }),
  "media-restore-write-credential": defineOp<MediaRestoreWriteCredentialParams>({
    validateParams: validateMediaRestoreWriteCredentialParams,
    actuate: (params, env) => actuateMediaRestoreWriteCredential(params, env),
  }),
  "r2-bucket-rules-read": defineOp<R2BucketRulesReadParams>({
    validateParams: validateR2BucketRulesReadParams,
    actuate: (params, env) => readR2BucketRules(params, env),
  }),
  "backup-bucket-lock": defineOp<BackupBucketLockParams>({
    validateParams: validateBackupBucketLockParams,
    actuate: (params, env) => actuateBackupBucketLock(params, env),
  }),
  // hub#476 / planning/58 §6 (actuate-host.ts, params in dispatch-params-host.ts): self-hosted servers.
  "host-ssh-check": defineOp<HostSshCheckParams>({
    validateParams: validateHostSshCheckParams,
    actuate: (params, env) => actuateHostSshCheck(params, env),
  }),
  "host-bootstrap": defineOp<HostBootstrapParams>({
    validateParams: validateHostBootstrapParams,
    actuate: (params, env) => actuateHostInstall("host-bootstrap", params, env),
  }),
  "host-repair": defineOp<HostBootstrapParams>({
    validateParams: validateHostBootstrapParams,
    actuate: (params, env) => actuateHostInstall("host-repair", params, env),
  }),
  "host-network-ensure": defineOp<HostNetworkEnsureParams>({
    validateParams: validateHostNetworkEnsureParams,
    actuate: (params, env) => actuateHostNetworkEnsure(params, env),
  }),
  "host-vm-create": defineOp<HostVmCreateParams>({
    validateParams: validateHostVmCreateParams,
    actuate: (params, env) => actuateHostVmCreate(params, env),
  }),
  "host-vm-get": defineOp<HostVmGetParams>({
    validateParams: validateHostVmGetParams,
    actuate: (params, env) => actuateHostVmGet(params, env),
  }),
  "host-vm-list": defineOp<HostVmListParams>({
    validateParams: validateHostVmListParams,
    actuate: (params, env) => actuateHostVmList(params, env),
  }),
  "host-vm-delete": defineOp<HostVmDeleteParams>({
    validateParams: validateHostVmDeleteParams,
    actuate: (params, env) => actuateHostVmDelete(params, env),
  }),
  "host-vm-restart": defineOp<HostVmRestartParams>({
    validateParams: validateHostVmRestartParams,
    actuate: (params, env) => actuateHostVmRestart(params, env),
  }),
  "host-vm-snapshot": defineOp<HostVmSnapshotParams>({
    validateParams: validateHostVmSnapshotParams,
    actuate: (params, env) => actuateHostVmSnapshot(params, env),
  }),
  "host-vm-set-boot-script": defineOp<HostVmSetBootScriptParams>({
    validateParams: validateHostVmSetBootScriptParams,
    actuate: (params, env) => actuateHostVmSetBootScript(params, env),
  }),
  // hub#622 / planning/62 §9 (actuate-host-session.ts, params in dispatch-params-host-session.ts): the session tier.
  "host-container-upsert": defineOp<HostContainerUpsertParams>({
    validateParams: validateHostContainerUpsertParams,
    actuate: (params, env) => actuateHostContainerUpsert(params, env),
  }),
  "host-container-get": defineOp<HostContainerGetParams>({
    validateParams: validateHostContainerGetParams,
    actuate: (params, env) => actuateHostContainerGet(params, env),
  }),
  "host-container-delete": defineOp<HostContainerDeleteParams>({
    validateParams: validateHostContainerDeleteParams,
    actuate: (params, env) => actuateHostContainerDelete(params, env),
  }),
  "host-session-gate-deploy": defineOp<HostSessionGateDeployParams>({
    validateParams: validateHostSessionGateDeployParams,
    actuate: (params, env) => actuateHostSessionGateDeploy(params, env),
  }),
  "host-session-route-upsert": defineOp<HostSessionRouteUpsertParams>({
    validateParams: validateHostSessionRouteUpsertParams,
    actuate: (params, env) => actuateHostSessionRouteUpsert(params, env),
  }),
  "host-session-route-delete": defineOp<HostSessionRouteDeleteParams>({
    validateParams: validateHostSessionRouteDeleteParams,
    actuate: (params, env) => actuateHostSessionRouteDelete(params, env),
  }),
};

/**
 * JSON.parse the signed `params` string, fail-closed. Called ONLY after the signature has
 * verified (the string's exact bytes are what was signed). A malformed string yields
 * ok:false so the caller answers 400 and actuates nothing — never a thrown 500.
 */
export function parseDispatchParams(paramsString: string): ParamsVerdict<unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(paramsString);
  } catch {
    return { ok: false, reason: "params is not valid JSON" };
  }
  return { ok: true, params: parsed };
}
