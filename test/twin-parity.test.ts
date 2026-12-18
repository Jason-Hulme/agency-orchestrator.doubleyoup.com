import { describe, expect, it } from "vitest";
import * as worker from "../src/dispatch-params.js";
import * as app from "./fixtures/app-planning49-block.test.js";
import appSource from "./fixtures/app-planning49-block.test.ts?raw";
import workerSource from "../src/dispatch-params.ts?raw";

const BLOCK_START = "// ── planning/49: the agency-side ephemeral-compute ops";
const APP_BLOCK_SHA256 = "d50788d97087aeb76ccf6577442df854c2c2108724391cacfb437a70003d7c0d";
const WORKER_BLOCK_SHA256 = "e6d8c709c7bcb8398101c221d4fb5405f5bdd8df31a496e6649606034b72df07";
const cell = { project: "agency-example", region: "europe-west1" };
const site = { ...cell, siteSlug: "docs-example", slot: 3 };
const network = "dy-cell-europe-west1";
const probeSubnet = `${network}-run`;
const siteSubnet = `${network}-run-s003`;

type Validator = (raw: unknown) => worker.ParamsVerdict<unknown>;

function expectParity(workerValidator: Validator, appValidator: Validator, input: unknown, accepted: boolean) {
  const workerVerdict = workerValidator(structuredClone(input));
  const appVerdict = appValidator(structuredClone(input));
  expect(workerVerdict.ok, JSON.stringify(input)).toBe(accepted);
  expect(appVerdict.ok, JSON.stringify(input)).toBe(accepted);
  // Refusal wording is deliberately per-repo; successful normalization is part of the contract.
  if (workerVerdict.ok && appVerdict.ok) {
    expect(workerVerdict.params).toEqual(appVerdict.params);
  }
}

async function sha256(source: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(source));
  let hex = "";
  for (const byte of new Uint8Array(digest)) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function sessionParams(prefix: (typeof worker.CLOUD_RUN_SESSION_SERVICE_PREFIXES)[number]) {
  return {
    ...cell,
    serviceName: `${prefix}-${site.siteSlug}`,
    image: `${worker.SESSION_IMAGE_REPO}/${worker.SESSION_IMAGE_NAMES[prefix]}@sha256:${"a".repeat(64)}`,
    runServiceAccount: `dy-run@${cell.project}.iam.gserviceaccount.com`,
    network,
    subnet: siteSubnet,
    slot: site.slot,
    cpu: "1",
    memory: "2Gi",
    maxInstances: 1,
  };
}

function volume(path: string, name: string, readOnly = false) {
  return { name, server: "10.20.0.4", path, mountPath: `/m/${name}`, readOnly };
}

describe("planning/49 per-repo pins and accepted-shape parity (hub#1177)", () => {
  it("pins the app reference and Worker independently, rather than claiming identical bytes", async () => {
    const appStart = appSource.indexOf(BLOCK_START);
    const workerStart = workerSource.indexOf(BLOCK_START);
    const workerEnd = workerSource.indexOf("\n// ── shared", workerStart);
    expect(appStart).toBeGreaterThan(-1);
    expect(workerStart).toBeGreaterThan(-1);
    expect(workerEnd).toBeGreaterThan(workerStart);
    expect(await sha256(appSource.slice(appStart))).toBe(APP_BLOCK_SHA256);
    expect(await sha256(workerSource.slice(workerStart, workerEnd))).toBe(WORKER_BLOCK_SHA256);
  });

  it("accepts the current and legacy sessions firewall shapes, and refuses a third shape", () => {
    const current = app.cellSessionsFirewallRuleFor(cell.project, cell.region);
    const legacy = app.legacyCellSessionsFirewallRuleFor(cell.project, cell.region);
    expect(worker.cellSessionsFirewallRuleFor(cell.project, cell.region)).toEqual(current);
    for (const rule of [current, legacy]) {
      expect(worker.sessionsFirewallRuleShapeReason(rule)).toBeNull();
      expect(app.sessionsFirewallRuleShapeReason(rule)).toBeNull();
      const mutations: Partial<worker.GcpFirewallCreateParams>[] = [
        { allowed: [{ protocol: "tcp", ports: ["3306", "2049", "22000-32768"] }, { protocol: "udp", ports: ["2049"] }] },
        { allowed: [...rule.allowed].reverse() },
        { allowed: [{ protocol: "tcp", ports: ["2049", "3306"] }, { protocol: "udp", ports: ["2049"] }] },
        { allowed: [{ protocol: "all" }] },
        { sourceRanges: ["0.0.0.0/0"] },
        { sourceRanges: [...rule.sourceRanges, "10.0.0.0/8"] },
        { targetTags: ["another-cell"] },
        { networkName: "another-network" },
        { ruleName: "dy-cell-invalid-region-name-sessions-to-nodes" },
      ];
      for (const mutation of mutations) {
        const input = { ...rule, ...mutation };
        expect(worker.sessionsFirewallRuleShapeReason(input)).not.toBeNull();
        expect(app.sessionsFirewallRuleShapeReason(input)).not.toBeNull();
      }
    }
  });

  it("keeps instance reads and all subnet forms aligned", () => {
    const instance = { project: cell.project, zone: `${cell.region}-b`, name: "dy-file-example-1" };
    expectParity(worker.validateGcpInstanceGetParams, app.validateGcpInstanceGetParams, instance, true);
    for (const name of ["", "UPPERCASE", "node/other", 4]) {
      expectParity(worker.validateGcpInstanceGetParams, app.validateGcpInstanceGetParams, { ...instance, name }, false);
    }
    const validators: [Validator, Validator][] = [
      [worker.validateGcpSubnetCreateParams, app.validateGcpSubnetCreateParams],
      [worker.validateGcpSubnetGetParams, app.validateGcpSubnetGetParams],
      [worker.validateGcpSubnetDeleteParams, app.validateGcpSubnetDeleteParams],
    ];
    for (const [workerValidator, appValidator] of validators) {
      for (const slot of [0, 3, 127]) {
        expectParity(workerValidator, appValidator, { ...site, slot, extra: "discarded" }, true);
      }
      expectParity(workerValidator, appValidator, { ...site, network: "registry-vpc", subnet: "registry-run-s003" }, true);
      for (const mutation of [
        { slot: -1 }, { slot: 128 }, { slot: 1.5 }, { slot: "3" },
        { siteSlug: "UPPERCASE" }, { siteSlug: "x".repeat(47) }, { siteSlug: "-docs" },
        { network: "registry-vpc" }, { subnet: siteSubnet },
        { network: "registry-vpc", subnet: "registry-run-s004" },
        { networkName: network }, { ipCidr: "10.20.131.0/24" },
      ]) {
        expectParity(workerValidator, appValidator, { ...site, ...mutation }, false);
      }
    }
    const probeRef = { ...cell, subnetName: probeSubnet };
    const probeCreate = { ...probeRef, networkName: network, ipCidr: "10.20.4.0/24" };
    expectParity(worker.validateGcpSubnetCreateParams, app.validateGcpSubnetCreateParams, probeCreate, true);
    expectParity(worker.validateGcpSubnetGetParams, app.validateGcpSubnetGetParams, probeRef, true);
    expectParity(worker.validateGcpSubnetDeleteParams, app.validateGcpSubnetDeleteParams, probeRef, true);
    for (const ipCidr of ["10.20.4.0/26", "10.20.4.0/27", "8.8.8.0/24"]) {
      expectParity(worker.validateGcpSubnetCreateParams, app.validateGcpSubnetCreateParams,
        { ...probeCreate, ipCidr }, ipCidr.endsWith("/26"));
    }
    expectParity(worker.validateGcpSubnetsListParams, app.validateGcpSubnetsListParams, cell, true);
    expectParity(worker.validateGcpSubnetsListParams, app.validateGcpSubnetsListParams,
      { ...cell, network: "registry-vpc", subnetPrefix: "registry-run-s" }, true);
    expectParity(worker.validateGcpSubnetsListParams, app.validateGcpSubnetsListParams,
      { ...cell, network: "registry-vpc" }, false);
    expectParity(worker.validateGcpProjectQuotaGetParams, app.validateGcpProjectQuotaGetParams,
      { project: cell.project, metric: "ignored" }, true);
  });

  it("keeps every session purpose's accepted mounts and normalized params aligned", () => {
    expect(worker.CLOUD_RUN_SESSION_SERVICE_PREFIXES).toEqual(app.CLOUD_RUN_SESSION_SERVICE_PREFIXES);
    for (const prefix of worker.CLOUD_RUN_SESSION_SERVICE_PREFIXES) {
      const params = sessionParams(prefix);
      const paths = app.siteSessionNfsPathsFor(prefix, site.siteSlug);
      const readOnlyPaths = app.siteSessionReadOnlyNfsPathsFor(prefix, site.siteSlug);
      // App adds the optional term staging export inside its validator; Worker lists it directly.
      if (prefix === "term") {
        const stagingPath = app.terminalSessionStagingConfigNfsPathFor(site.siteSlug);
        expect(worker.siteSessionNfsPathsFor(prefix, site.siteSlug)).toEqual([...paths, stagingPath]);
        expect(worker.siteSessionReadOnlyNfsPathsFor(prefix, site.siteSlug)).toEqual([...readOnlyPaths, stagingPath]);
      } else {
        expect(worker.siteSessionNfsPathsFor(prefix, site.siteSlug)).toEqual(paths);
        expect(worker.siteSessionReadOnlyNfsPathsFor(prefix, site.siteSlug)).toEqual(readOnlyPaths);
      }
      // PMA's staging export is conditional on a matching env pair, not needed for its live-only spec.
      let mountedPaths = paths;
      if (prefix === "pma") {
        mountedPaths = paths.slice(0, 1);
      }
      const nfsVolumes = mountedPaths.map((path, index) => volume(path, `v${index}`, readOnlyPaths.includes(path)));
      const input = { ...params, nfsVolumes, extra: "discarded" };
      expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams, input, true);
      for (const mutation of [
        { maxInstances: 2 }, { slot: 128 }, { subnet: probeSubnet },
        { image: params.image + "\n" }, { runServiceAccount: `other@${cell.project}.iam.gserviceaccount.com` },
        { nfsVolumes: [volume("/srv/dy-storage/platform/another-site", "wrong", true)] },
        { nfsVolumes: nfsVolumes.map((entry) => ({ ...entry, server: "file-node" })) },
      ]) {
        expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams,
          { ...input, ...mutation }, false);
      }
      for (const validatorName of ["validateCloudRunServiceGetParams", "validateCloudRunServiceDeleteParams"] as const) {
        expectParity(worker[validatorName], app[validatorName], { ...cell, serviceName: params.serviceName }, true);
      }
      const route = { ...cell, zone: "example.com", host: `${params.serviceName}.example.com` };
      for (const validatorName of ["validateWorkersRouteUpsertParams", "validateWorkersRouteDeleteParams"] as const) {
        expectParity(worker[validatorName], app[validatorName], route, true);
        expectParity(worker[validatorName], app[validatorName], { ...route, host: "*.example.com" }, false);
      }
    }
  });

  it("allows the optional terminal staging config exactly once and read-only in both repos", () => {
    const params = sessionParams("term");
    const stagingPath = app.terminalSessionStagingConfigNfsPathFor(site.siteSlug);
    const liveVolumes = app.siteSessionNfsPathsFor("term", site.siteSlug).map((path, index) => volume(path, `v${index}`));
    const stagingVolume = volume(stagingPath, "staging", true);
    for (const readOnly of [true, false, undefined]) {
      expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams,
        { ...params, nfsVolumes: [...liveVolumes, { ...stagingVolume, readOnly }] }, readOnly === true);
    }
    expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams,
      { ...params, nfsVolumes: [...liveVolumes, stagingVolume, { ...stagingVolume, name: "again", mountPath: "/m/again" }] }, false);
  });

  it("keeps PMA's optional staging server entry aligned", () => {
    const params = sessionParams("pma");
    const paths = app.siteSessionNfsPathsFor("pma", site.siteSlug);
    const nfsVolumes = paths.map((path, index) => volume(path, `v${index}`, true));
    const env = [
      { name: "DY_STAGING_WPCONFIG_REAL", value: "/platform/docs-example-staging/wp-config-real.php" },
      { name: "DY_STAGING_DB_NAME", value: "docs_example_staging" },
    ];
    const input = { ...params, nfsVolumes, env };
    expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams, input, true);
    for (const mutation of [
      { env: undefined },
      { env: env.slice(0, 1) },
      { env: [env[0], { ...env[1], value: "another_site_staging" }] },
      { nfsVolumes: nfsVolumes.slice(0, 1) },
      { nfsVolumes: nfsVolumes.map((entry) => ({ ...entry, readOnly: false })) },
    ]) {
      expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams,
        { ...input, ...mutation }, false);
    }
  });

  it("keeps probe-only invocation and edge-gate deployment shapes aligned", () => {
    const ref = { ...cell, serviceName: worker.CLOUD_RUN_PROBE_SERVICE_NAME };
    const probe = {
      ...sessionParams("term"),
      ...ref,
      image: worker.CLOUD_RUN_PROBE_IMAGE,
      subnet: probeSubnet,
      slot: undefined,
      probe: { tcpTargets: [{ ip: "10.20.0.4", port: "2049" }, { ip: "10.20.0.5", port: "3306" }] },
    };
    expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams, probe, true);
    for (const mutation of [
      { slot: 3 },
      { image: sessionParams("term").image },
      { nfsVolumes: [volume("/srv/dy-storage/sites/docs-example", "sites")] },
      { probe: { tcpTargets: [{ ip: "8.8.8.8", port: "2049" }] } },
    ]) {
      expectParity(worker.validateCloudRunServiceUpsertParams, app.validateCloudRunServiceUpsertParams,
        { ...probe, ...mutation }, false);
    }
    expectParity(worker.validateCloudRunProbeInvokeParams, app.validateCloudRunProbeInvokeParams, ref, true);
    expectParity(worker.validateCloudRunProbeInvokeParams, app.validateCloudRunProbeInvokeParams,
      { ...ref, serviceName: "term-docs-example" }, false);
    const gate = { ...cell, zone: "example.com", sessionSecret: "a".repeat(64), keyVersion: 1 };
    expectParity(worker.validateEdgeGateDeployParams, app.validateEdgeGateDeployParams, gate, true);
    for (const mutation of [{ keyVersion: 0 }, { keyVersion: 10000 }, { sessionSecret: "short" }, { zone: "*" }]) {
      expectParity(worker.validateEdgeGateDeployParams, app.validateEdgeGateDeployParams, { ...gate, ...mutation }, false);
    }
  });

  it("documents the reserved-slug gate as Worker-local, not byte or raw-validator parity", () => {
    // App reserves these at its naming/binding layer. The Worker also refuses them without trusting app.
    for (const siteSlug of ["sg-docs", "docs-staging", "docs-dev1", "docs-dev2", "docs-dev3"]) {
      expect(app.isSiteSlug(siteSlug)).toBe(true);
      expect(worker.isSiteSlug(siteSlug)).toBe(false);
      for (const validatorName of ["validateGcpSubnetCreateParams", "validateGcpSubnetGetParams", "validateGcpSubnetDeleteParams"] as const) {
        expect(app[validatorName]({ ...site, siteSlug }).ok).toBe(true);
        expect(worker[validatorName]({ ...site, siteSlug }).ok).toBe(false);
      }
      for (const validatorName of ["validateCloudRunServiceGetParams", "validateCloudRunServiceDeleteParams"] as const) {
        const ref = { ...cell, serviceName: `term-${siteSlug}` };
        expect(app[validatorName](ref).ok).toBe(true);
        expect(worker[validatorName](ref).ok).toBe(false);
      }
      const params = { ...sessionParams("term"), serviceName: `term-${siteSlug}` };
      expect(app.validateCloudRunServiceUpsertParams(params).ok).toBe(true);
      expect(worker.validateCloudRunServiceUpsertParams(params).ok).toBe(false);
      const route = { ...cell, zone: "example.com", host: `term-${siteSlug}.example.com` };
      expect(app.validateWorkersRouteUpsertParams(route).ok).toBe(true);
      expect(worker.validateWorkersRouteUpsertParams(route).ok).toBe(false);
    }
  });

  it("refuses non-object and missing params in every exported validator", () => {
    const validators = [
      "validateGcpInstanceGetParams", "validateGcpSubnetCreateParams", "validateGcpSubnetGetParams",
      "validateGcpSubnetDeleteParams", "validateGcpSubnetsListParams", "validateGcpProjectQuotaGetParams",
      "validateCloudRunServiceUpsertParams", "validateCloudRunServiceGetParams", "validateCloudRunServiceDeleteParams",
      "validateCloudRunProbeInvokeParams", "validateWorkersRouteUpsertParams", "validateWorkersRouteDeleteParams",
      "validateEdgeGateDeployParams",
    ] as const;
    for (const name of validators) {
      for (const input of [null, [], "params", {}]) {
        expectParity(worker[name], app[name], input, false);
      }
    }
  });
});
