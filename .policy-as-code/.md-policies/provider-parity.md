# provider-parity: a change for one cell provider must not change another

**Status:** judgement policy with one mechanical part. An agent reads this file during review. The CI job
`md-policies` (`.github/workflows/md-policies.yml`, `scripts/md-policies.mjs`) checks the twin table below on
each PR and fails on a gap.

## Why

A cell runs on one provider: `gcp` (the agency's own Google Cloud project) or `self_hosted` (the agency's own
Ubuntu server, hub `planning/58-self-hosted-cells.md`). AWS and Azure can follow. Design: planning/58 decision A6
(`Cell.provider`, default `gcp`) and the `CellProvider` interface of hub#643 / orchestrator#259.

This Worker is where both providers actuate: the `gcp-*` ops call Google Cloud with the agency's own key, and the
`host-*` ops reach the agency's server over SSH or through its host-agent. The goals:

1. A change for one provider cannot change what another provider does without a red check.
2. A new provider is one adapter and one resolver line, and the build fails at each place that does not handle it.

## The rules

1. **Handle each provider, or refuse.** A change that reads the cell's provider, or that adds or changes a
   `gcp-*` or `host-*` op, handles each provider value, or refuses a value it does not handle with a clear
   error. No silent default to `gcp`. In this Worker the job names its op, so the op family is the provider
   choice: a `gcp-*` op must not take a self-hosted target, and a `host-*` op must not fall back to a GCP call.
   **This Worker does not enforce the first half.** Its GCP project grammar (`GCP_PROJECT_ID_RE` in
   `src/dispatch-params.ts`) accepts a self-hosted project name such as `selfhosted-<cellId>`, and no other
   check here rejects it. The separation is enforced upstream: app binds each job to the cell's own registry
   row, and the orchestrator picks the op family from that row (`actuatorFamilyFor`, `isSelfHostedProjectOf`
   in orchestrator `src/self-hosted.ts`). So a review must not assume that the Worker blocks a `gcp-*` op
   aimed at a self-hosted cell: a change that adds a `gcp-*` caller needs its own provider check upstream.
2. **A new `gcp-*` op needs its `host-*` twin** in the same epic, or a written reason why the self-hosted
   provider does not need one. The twin table below holds both. **This rule is checked in CI.**
3. **Provider code goes in an adapter.** In the orchestrator that is `src/providers/` (after orchestrator#259).
   In this Worker an op family has its own files: `gcp-*` in `actuate.ts` and the GCP validators,
   `host-*` in `actuate-host.ts`, `dispatch-params-host.ts` and `dispatch-params-host-session.ts`. A new
   provider gets its own op family and files. It does not add provider comparisons inside another family's
   files or inside the shared files (`ops.ts`, `dispatch-verify.ts`, `index.ts`).
4. **A cell fact comes from the cell record.** A project, zone, region, host, IP, bucket, tunnel or account is a
   job param that app binds to the cell's own registry row, or the agency's own Worker variable or secret. It is
   never written in code. This is the repo's "do not hard-code an agency or a cell" rule (CLAUDE.md), stated for
   each provider: a self-hosted server's address, host key and SSH key come from the job and from
   `SELF_HOSTED_<N>_*`, never from a constant.
5. **Guest scripts pick by the node's provider.** A script that runs on a cell node of each provider (infra
   `cell-agent/`) does not call a provider CLI directly. It calls a helper that picks by the node's provider.
   This Worker holds no guest script. The rule applies here only when a change adds one (for example a boot
   script that an op renders): it must work on both providers or refuse.

## What to ask in review

- Does this change touch a `gcp-*` op, a `host-*` op, or a value that differs by provider? Then what does the
  other provider get: the same behaviour through its own op, a clear refusal, or nothing at all? "Nothing at
  all" is the defect.
- Does a new param carry a cell fact? Then app must bind it to the cell's row, and the Worker validates its
  grammar. A default value for a missing param is a hidden provider choice.
- Does a fix for one provider edit a file of the other provider's family? Then say why in the PR.

## The twin table (checked in CI)

Each `gcp-*` op that `src/ops.ts` registers has exactly one row. The second column names the `host-*` op or ops
that do the same work on a self-hosted cell, each registered in `src/ops.ts`, or `none`. A `none` row needs the
written reason in the third column. The check fails when a registered `gcp-*` op has no row, when a row names an
op that is not registered, or when a `none` row has no reason. The check cannot judge a reason: the review does.

Sources: planning/58 §6.4 (the VM and network map), planning/62 (the self-hosted session tier), planning/65.

Other GCP-only ops have no `gcp-` prefix: `cloudrun-*`, `edge-gate-deploy` and `workers-route-*` (planning/49).
Their self-hosted twins are `host-container-*` and `host-session-*` (planning/62 §7, planning/65). The table
does not cover them, because rule 2 names the `gcp-*` prefix. Rule 1 still applies to them in review.

<!-- provider-parity twin table: start -->
| GCP op | Self-hosted twin | Reason or note |
|---|---|---|
| `gcp-instance-create` | `host-vm-create` | planning/58 §6.4 |
| `gcp-instance-get` | `host-vm-get` | planning/58 §6.4 |
| `gcp-instances-list` | `host-vm-list` | planning/58 §6.4 |
| `gcp-instance-delete` | `host-vm-delete` | planning/58 §6.4 |
| `gcp-instance-restart` | `host-vm-restart` | planning/58 §6.4 |
| `gcp-instance-set-metadata` | `host-vm-set-boot-script` | planning/58 §6.4 |
| `gcp-instance-metadata-diff` | `host-vm-get` | planning/58 §6.4: the diff is `host-vm-get` and the caller's own compare |
| `gcp-disk-snapshot-create` | `host-vm-snapshot` | planning/58 §6.4 |
| `gcp-network-create` | `host-network-ensure` | planning/58 §6.4 (`present`) |
| `gcp-firewall-create` | `host-network-ensure` | planning/58 §6.4 (`present`) |
| `gcp-address-create` | `host-network-ensure` | planning/58 §6.4 (`present`) |
| `gcp-router-nat-create` | `host-network-ensure` | planning/58 §6.4 (`present`) |
| `gcp-network-delete` | `host-network-ensure` | planning/58 §6.4 (`absent`) |
| `gcp-firewall-delete` | `host-network-ensure` | planning/58 §6.4 (`absent`) |
| `gcp-address-delete` | `host-network-ensure` | planning/58 §6.4 (`absent`) |
| `gcp-router-delete` | `host-network-ensure` | planning/58 §6.4 (`absent`) |
| `gcp-subnet-create` | `host-container-upsert` | The per-site Run subnet (planning/49, hub#93). On a self-hosted cell the per-site session network is a Docker bridge that the host-agent makes with the container (planning/62 §5.1, §6.2). |
| `gcp-subnet-get` | `host-container-get` | As `gcp-subnet-create`. |
| `gcp-subnet-delete` | `host-container-delete` | As `gcp-subnet-create`. |
| `gcp-firewall-get` | none | A read-back of one GCP firewall rule for the cell provision saga. The self-hosted cell network has one idempotent op, `host-network-ensure` (planning/58 §6.3), so it needs no separate read. |
| `gcp-router-get` | none | As `gcp-firewall-get`, for the Cloud Router. |
| `gcp-subnets-list` | none | hub#93: the cell teardown lists every per-site Run subnet, orphans included. A self-hosted cell has no GCP subnets: the host-agent's root helper owns its session bridges (planning/62 §6.2). |
| `gcp-project-quota-get` | none | hub#93: the SUBNETWORKS quota of a GCP project, read before a Run slot. A self-hosted session network needs no GCP quota (planning/62 §4.5); the orchestrator takes a separate self-hosted branch. |
| `gcp-router-nat-ips-get` | none | hub#837: the IP lock reads a GCP cell's Cloud NAT egress IPs. A self-hosted cell has no Cloud NAT: its VMs leave through the host (planning/58 §5). The IP lock does not cover self-hosted cells yet; a self-hosted IP lock needs its own design. |
| `gcp-instance-remove-service-account` | none | hub#58 finding 4: takes a VM's GCP service account off, so a startup-script write needs no `iam.serviceAccounts.actAs`. A self-hosted VM has no GCP service account. |
| `gcp-instance-startup-script-pin` | none | hub#340: the guarded boot pin of a release. The orchestrator pin job refuses a self-hosted cell with a clear error; a self-hosted boot script is written with `host-vm-set-boot-script` and its `expectedFingerprint` guard. |
| `gcp-instance-disks-get` | none | hub#785: reads the Compute persistent disks attached to a GCP node (name, type, size, users) for the disk grow action. A self-hosted VM has no Compute disk: the host-agent makes and holds its disks on the agency's own server (planning/58 §6.3). The self-hosted provider has no disk grow in hub#785, so nothing calls a read for it. |
| `gcp-disk-quota-get` | none | hub#785: the regional Compute disk quota (`SSD_TOTAL_GB`, `DISKS_TOTAL_GB`) of the agency's GCP project, read before a disk grow. A self-hosted cell has no GCP quota: the limit of its disks is the free space on the agency's own server. |
| `gcp-disk-resize` | none | hub#785: grows one Compute persistent disk of a GCP node after a quota recheck. A self-hosted VM has no Compute disk, and a grow of its disk on the agency's server is another mechanism through the host-agent, which hub#785 does not build (coordinator plan of 2026-12-16). Until a `host-*` grow op exists, the caller must refuse a disk grow for a self-hosted cell with a clear error (rule 1). The guest step of hub#785 (infra `dy-disk-grow`) is the same on both providers, so a later `host-*` op needs only the host step. |
| `gcp-gateway-address-move` | none | hub#1253: moves the reserved external address of a cell's GCP gateway VM to its replacement and stops the old VM (the gateway rebuild). A self-hosted cell's `gatewayIp` is the agency's own server address, not a reserved GCP address, so it has no gateway VM to replace; the orchestrator's `cell-gateway-replace` refuses a self-hosted cell before any write (planning/gateway-rebuild-cutover.md §1). |
<!-- provider-parity twin table: end -->

## Not mechanically checkable, and why

Rules 1, 3, 4 and 5 depend on what a code path does for each provider at run time. A matcher sees a `gcp-*` call
but not whether a self-hosted cell can reach it, and a rule that guessed would flag every correct refusal. Hence
the review. Rule 2 is a fact about the op registry, so CI checks it.
