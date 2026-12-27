// hub#622 / planning/62 §9 — the six self-hosted session ops, Worker side (Node project; fetch mocked).
//
// What these tests pin:
//   - the twin block is the pinned one, with pwt and dev1–dev3 (planning/62 §9.8; app and orchestrator follow);
//   - the six op names are allowlisted and registered, exactly as planning/62 names them;
//   - the §4.1 test vectors of sessionCidr and sessionGrantHost;
//   - the env control-character refusals of §6.2 (LF, CR, CRLF and NUL in a value are refused, nothing is sent);
//   - host-container-* are sealed with the cell's host-agent token, the token and sessionHostKey are never on the
//     wire in clear, and the key is in no log line and no result;
//   - host-session-gate-deploy uploads the gate in host mode, never takes over a script without the marker, and
//     reports sessionOrigin and keyFingerprint;
//   - host-session-route-* never take over or delete a foreign route, and an absent route on delete is success.

import { afterEach, describe, expect, it, vi } from "vitest";
// @ts-ignore — Vite's `?raw` suffix gives the module source as text, for the twin-block pin.
import rawHostSessionParamsSource from "../src/dispatch-params-host-session.ts?raw";
import worker from "../src/index.js";
import type { Env } from "../src/env.js";
import { DISPATCH_OPS } from "../src/dispatch-verify.js";
import { DISPATCH_OP_REGISTRY } from "../src/ops.js";
import {
  HOST_SESSION_OPS,
  SESSION_CIDR_RE,
  SESSION_GRANT_HOST_RE,
  hostSessionAnchorIpFor,
  sessionCidr,
  sessionGrantHost,
  splitHostSessionName,
  validateHostContainerDeleteParams,
  validateHostContainerGetParams,
  validateHostContainerUpsertParams,
  validateHostSessionGateDeployParams,
  validateHostSessionRouteDeleteParams,
  validateHostSessionRouteUpsertParams,
} from "../src/dispatch-params-host-session.js";
import {
  actuateHostContainerDelete,
  actuateHostContainerGet,
  actuateHostContainerUpsert,
  actuateHostSessionGateDeploy,
  actuateHostSessionRouteDelete,
  actuateHostSessionRouteUpsert,
} from "../src/actuate-host-session.js";
import { deriveHostAgentToken, hostAgentAnswerAad, hostAgentRequestAad, openHostAgentBody, sealHostAgentBody } from "../src/actuate-host.js";
import { SESSION_GATE_MAIN_MODULE, sessionKeyFingerprint } from "../src/actuate-edge-gate.js";
import { SESSION_GATE_SOURCE } from "../src/session-gate/gate-source.js";
import { hexEncode } from "../src/ssh-wire.js";

const hostSessionParamsSource: string = rawHostSessionParamsSource as string;
const TWIN_BLOCK_START_MARKER = "// ── self-hosted session ops (hub#622): twin block start";
const TWIN_BLOCK_END_MARKER = "// ── self-hosted session ops (hub#622): twin block end";
// planning/62 §9.8.
const TWIN_BLOCK_SHA256 = "4a050c3e54b4b3d2392f999fd941124bbd78629ca65b62245bd3f0c01ddd1084";

// Example values only (planning/62 "Example values").
const CELL_ID = "clh622testcell000000000001";
const MASTER_KEY = "test-master-key-0123456789abcdef0123456789";
const HOST_AGENT_URL = "https://cell-office-host.agency.example";
const ZONE = "agency.example";
const ACCOUNT_ID = "acct-agency";
const ZONE_ID = "zone-agency";
const CF_TOKEN = "cf-dns-token-abc";
const SESSION_HOST_KEY = "ab".repeat(32);
const SESSION_SECRET = "603807493e9f841f3f587631aad45bc075fa1cc8ec73adba4872405dc05ba367";
const IMAGE_REPO = "australia-southeast1-docker.pkg.dev/doubleyoup/dy-run-public";
const DIGEST = "c".repeat(64);
const GATE_SCRIPT = `dy-gate-h-${CELL_ID}`;
const SESSION_ORIGIN = `https://cell-office-sess.${ZONE}`;

const TERM_UPSERT = {
  cellId: CELL_ID,
  hostAgentUrl: HOST_AGENT_URL,
  subnet: "10.40.3.0/24",
  slot: 5,
  name: "term-shop",
  image: `${IMAGE_REPO}/dy-run-terminal@sha256:${DIGEST}`,
  cpu: "2",
  memory: "2Gi",
  env: [
    { name: "RUN_AS_UID", value: "10005" },
    { name: "RUN_AS_GID", value: "10005" },
    { name: "DY_DOCROOT", value: "/sites/shop/public" },
  ],
  nfsVolumes: [
    { name: "sites", server: "10.40.3.3", path: "/srv/dy-storage/sites/shop", mountPath: "/sites/shop" },
    { name: "platform", server: "10.40.3.3", path: "/srv/dy-storage/platform/shop", mountPath: "/platform/shop" },
  ],
  sessionHostKey: SESSION_HOST_KEY,
  specLabel: "v1-0123456789abcdef0123456789abcdef01234567",
};

function env(overrides: Record<string, unknown> = {}): Env {
  return {
    APP_BASE_URL: "https://app.example",
    NONCE_STORE: undefined as unknown as Env["NONCE_STORE"],
    HOST_AGENT_MASTER_KEY: MASTER_KEY,
    CF_DNS_API_TOKEN: CF_TOKEN,
    ...overrides,
  } as unknown as Env;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function sha256Hex(text: string): Promise<string> {
  return hexEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

describe("self-hosted session twin block and registration", () => {
  it("is the block of planning/62 §9.8 (pinned sha256: change every twin, the doc and every pin together)", async () => {
    const start = hostSessionParamsSource.indexOf(TWIN_BLOCK_START_MARKER);
    const end = hostSessionParamsSource.indexOf(TWIN_BLOCK_END_MARKER, start);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    expect(await sha256Hex(hostSessionParamsSource.slice(start, end))).toBe(TWIN_BLOCK_SHA256);
  });

  it("names exactly the six ops of planning/62, all allowlisted and registered", () => {
    expect([...HOST_SESSION_OPS]).toEqual([
      "host-container-upsert",
      "host-container-get",
      "host-container-delete",
      "host-session-gate-deploy",
      "host-session-route-upsert",
      "host-session-route-delete",
    ]);
    for (const op of HOST_SESSION_OPS) {
      expect(DISPATCH_OPS).toContain(op);
      expect(typeof DISPATCH_OP_REGISTRY[op].validateParams).toBe("function");
      expect(typeof DISPATCH_OP_REGISTRY[op].actuate).toBe("function");
    }
  });
});

describe("planning/62 §4.1 test vectors", () => {
  it("sessionCidr and sessionGrantHost", () => {
    expect(sessionCidr("10.40.0.0/24", 0)).toBe("10.64.0.0/24");
    expect(sessionCidr("10.40.3.0/24", 127)).toBe("10.67.127.0/24");
    expect(sessionCidr("10.40.64.0/24", 0)).toBeNull();
    expect(sessionCidr("10.40.3.0/24", 128)).toBeNull();
    expect(sessionGrantHost("10.40.3.0/24", 127)).toBe("10.67.127.%");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "term")).toBe("10.67.5.2");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "pma")).toBe("10.67.5.3");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "staging")).toBe("10.67.5.4");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "pwt")).toBe("10.67.5.5");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "dev1")).toBe("10.67.5.6");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "dev2")).toBe("10.67.5.7");
    expect(hostSessionAnchorIpFor("10.67.5.0/24", "dev3")).toBe("10.67.5.8");
  });

  it("the regexes", () => {
    for (const good of ["10.64.0.0/24", "10.127.127.0/24"]) {
      expect(SESSION_CIDR_RE.test(good), good).toBe(true);
    }
    for (const bad of ["10.20.4.0/24", "10.63.0.0/24", "10.68.128.0/24", "10.128.0.0/24", "10.064.0.0/24", "10.64.00.0/24"]) {
      expect(SESSION_CIDR_RE.test(bad), bad).toBe(false);
    }
    expect(SESSION_GRANT_HOST_RE.test("10.67.127.%")).toBe(true);
    for (const bad of ["10.63.0.%", "10.64.128.%", "10.64.0.0/24"]) {
      expect(SESSION_GRANT_HOST_RE.test(bad), bad).toBe(false);
    }
  });
});

describe("self-hosted session op params", () => {
  it("host-container-upsert accepts the terminal example and returns only known keys", () => {
    expect(validateHostContainerUpsertParams(TERM_UPSERT)).toEqual({ ok: true, params: TERM_UPSERT });
    expect(validateHostContainerUpsertParams({ ...TERM_UPSERT, project: "selfhosted-x" }).ok).toBe(false);
    const { specLabel: _specLabel, ...missing } = TERM_UPSERT;
    expect(validateHostContainerUpsertParams(missing).ok).toBe(false);
  });

  it("refuses a subnet with N > 63, a slot out of range, a foreign image, a wrong server and a reserved env name", () => {
    for (const patch of [
      { subnet: "10.40.64.0/24" },
      { slot: 128 },
      { slot: 1.5 },
      { name: "term-shop-staging" },
      { image: `${IMAGE_REPO}/dy-run-pma@sha256:${DIGEST}` },
      { image: `evil.example/dy-run-terminal@sha256:${DIGEST}` },
      { image: `${IMAGE_REPO}/dy-run-terminal:latest` },
      { cpu: "3" },
      { memory: "2G" },
      { env: [{ name: "PORT", value: "80" }] },
      { env: [{ name: "EPHEMERAL_SESSION_HOST_KEY", value: "x" }] },
      { nfsVolumes: [{ name: "sites", server: "10.40.3.9", path: "/srv/dy-storage/sites/shop", mountPath: "/sites/shop" }] },
      { sessionHostKey: SESSION_HOST_KEY.toUpperCase() },
      { specLabel: "V1" },
    ]) {
      expect(validateHostContainerUpsertParams({ ...TERM_UPSERT, ...patch }).ok, JSON.stringify(patch)).toBe(false);
    }
  });

  it.each(["pma", "staging"] as const)("keeps the %s upsert valid", (prefix) => {
    const platformVolume = {
      name: "platform",
      server: "10.40.3.3",
      path: "/srv/dy-storage/platform/shop",
      mountPath: "/platform/shop",
      readOnly: true,
    };
    let imageName = "dy-run-pma";
    let nfsVolumes = [platformVolume];
    if (prefix === "staging") {
      imageName = "dy-run-wp";
      nfsVolumes = [
        { ...platformVolume, name: "sites", path: "/srv/dy-storage/sites/shop/staging", mountPath: "/sites/shop/staging", readOnly: false },
        { ...platformVolume, path: "/srv/dy-storage/platform/shop-staging", mountPath: "/platform/shop-staging" },
      ];
    }
    const upsert = { ...TERM_UPSERT, name: `${prefix}-shop`, image: `${IMAGE_REPO}/${imageName}@sha256:${DIGEST}`, nfsVolumes };
    expect(validateHostContainerUpsertParams(upsert)).toEqual({ ok: true, params: upsert });
  });

  describe.each(["dev1", "dev2", "dev3"] as const)("%s WordPress preview", (prefix) => {
    const upsert = {
      ...TERM_UPSERT,
      name: `${prefix}-shop`,
      image: `${IMAGE_REPO}/dy-run-wp@sha256:${DIGEST}`,
      nfsVolumes: [
        { name: "sites", server: "10.40.3.3", path: `/srv/dy-storage/sites/shop/${prefix}`, mountPath: `/sites/shop/${prefix}` },
        { name: "platform", server: "10.40.3.3", path: `/srv/dy-storage/platform/shop-${prefix}`, mountPath: `/platform/shop-${prefix}`, readOnly: true },
      ],
    };

    it("accepts its name and digest-pinned WordPress image", () => {
      expect(splitHostSessionName(upsert.name)).toEqual({ prefix, slug: "shop" });
      expect(validateHostContainerUpsertParams(upsert)).toEqual({ ok: true, params: upsert });
      for (const image of [
        TERM_UPSERT.image,
        `${IMAGE_REPO}/dy-run-pma@sha256:${DIGEST}`,
        `${IMAGE_REPO}/dy-run-playwright@sha256:${DIGEST}`,
        `${IMAGE_REPO}/dy-run-wp:latest`,
        `evil.example/dy-run-wp@sha256:${DIGEST}`,
      ]) {
        expect(validateHostContainerUpsertParams({ ...upsert, image }).ok, image).toBe(false);
      }
    });

    it("accepts get, delete and route operations", () => {
      const target = { cellId: CELL_ID, hostAgentUrl: HOST_AGENT_URL, name: upsert.name };
      expect(validateHostContainerGetParams(target)).toEqual({ ok: true, params: target });
      expect(validateHostContainerDeleteParams(target)).toEqual({ ok: true, params: target });
      const route = { cellId: CELL_ID, zone: ZONE, host: `${upsert.name}.${ZONE}` };
      expect(validateHostSessionRouteUpsertParams(route)).toEqual({ ok: true, params: route });
      expect(validateHostSessionRouteDeleteParams(route)).toEqual({ ok: true, params: route });
    });

    it("keeps the reserved-slug and name-length rules", () => {
      for (const slug of ["sg-shop", "shop-staging", "shop-dev1", "shop-dev2", "shop-dev3", "", "-shop", "shop-"]) {
        const name = `${prefix}-${slug}`;
        expect(splitHostSessionName(name), name).toBeNull();
        expect(validateHostContainerUpsertParams({ ...upsert, name }).ok, name).toBe(false);
      }
      expect(splitHostSessionName(`${prefix}-${"a".repeat(44)}`)).toEqual({ prefix, slug: "a".repeat(44) });
      expect(splitHostSessionName(`${prefix}-${"a".repeat(45)}`)).toBeNull();
      expect(splitHostSessionName("dev4-shop")).toBeNull();
    });

    it("refuses live, staging, other-slot and other-site mounts", () => {
      for (const slot of ["public", "staging", "dev1", "dev2", "dev3"]) {
        if (slot === prefix) {
          continue;
        }
        const sitesVolume = { ...upsert.nfsVolumes[0], path: `/srv/dy-storage/sites/shop/${slot}`, mountPath: `/sites/shop/${slot}` };
        expect(validateHostContainerUpsertParams({ ...upsert, nfsVolumes: [sitesVolume, upsert.nfsVolumes[1]] }).ok, slot).toBe(false);
      }
      for (const config of ["shop", "shop-staging", "shop-dev1", "shop-dev2", "shop-dev3", `other-${prefix}`]) {
        if (config === `shop-${prefix}`) {
          continue;
        }
        const platformVolume = { ...upsert.nfsVolumes[1], path: `/srv/dy-storage/platform/${config}`, mountPath: `/platform/${config}` };
        expect(validateHostContainerUpsertParams({ ...upsert, nfsVolumes: [upsert.nfsVolumes[0], platformVolume] }).ok, config).toBe(false);
      }
      const writableConfig = { ...upsert.nfsVolumes[1], readOnly: false };
      expect(validateHostContainerUpsertParams({ ...upsert, nfsVolumes: [upsert.nfsVolumes[0], writableConfig] }).ok).toBe(false);
      for (const volume of upsert.nfsVolumes) {
        expect(validateHostContainerUpsertParams({ ...upsert, nfsVolumes: [volume] }).ok).toBe(false);
      }
    });
  });

  describe("pwt- (the Playwright runner, planning/65)", () => {
    const PWT_UPSERT = {
      ...TERM_UPSERT,
      name: "pwt-shop",
      image: `${IMAGE_REPO}/dy-run-playwright@sha256:${DIGEST}`,
      nfsVolumes: [{ name: "sites", server: "10.40.3.3", path: "/srv/dy-storage/sites/shop", mountPath: "/sites/shop" }],
    };

    it("accepts a valid upsert and returns it unchanged", () => {
      expect(validateHostContainerUpsertParams(PWT_UPSERT)).toEqual({ ok: true, params: PWT_UPSERT });
    });

    it("refuses a wrong image, including another purpose's image", () => {
      for (const image of [
        `${IMAGE_REPO}/dy-run-terminal@sha256:${DIGEST}`,
        `${IMAGE_REPO}/dy-run-playwright:latest`,
        `evil.example/dy-run-playwright@sha256:${DIGEST}`,
      ]) {
        expect(validateHostContainerUpsertParams({ ...PWT_UPSERT, image }).ok, image).toBe(false);
      }
      // The playwright image is refused on the other purposes, too.
      expect(validateHostContainerUpsertParams({ ...TERM_UPSERT, image: PWT_UPSERT.image }).ok).toBe(false);
    });

    it("refuses a volume other than sites/<slug>", () => {
      const volumes = [
        { name: "sites", server: "10.40.3.3", path: "/srv/dy-storage/sites/other", mountPath: "/sites/other" },
        { name: "sites", server: "10.40.3.3", path: "/srv/dy-storage/sites/shop/staging", mountPath: "/sites/shop/staging" },
        { name: "sites", server: "10.40.3.3", path: "/srv/dy-storage/sites", mountPath: "/sites" },
      ];
      for (const volume of volumes) {
        expect(validateHostContainerUpsertParams({ ...PWT_UPSERT, nfsVolumes: [volume] }).ok, volume.path).toBe(false);
      }
      // No volume at all.
      expect(validateHostContainerUpsertParams({ ...PWT_UPSERT, nfsVolumes: [] }).ok).toBe(false);
    });

    it("refuses a platform/<slug> volume, alone or next to sites/<slug>", () => {
      const platformVolume = { name: "platform", server: "10.40.3.3", path: "/srv/dy-storage/platform/shop", mountPath: "/platform/shop" };
      const sitesVolume = PWT_UPSERT.nfsVolumes[0];
      expect(validateHostContainerUpsertParams({ ...PWT_UPSERT, nfsVolumes: [platformVolume] }).ok).toBe(false);
      expect(validateHostContainerUpsertParams({ ...PWT_UPSERT, nfsVolumes: [sitesVolume, platformVolume] }).ok).toBe(false);
    });

    it("refuses a sites/<slug> volume with a mount path other than /sites/<slug>", () => {
      const wrongMount = { name: "sites", server: "10.40.3.3", path: "/srv/dy-storage/sites/shop", mountPath: "/elsewhere" };
      expect(validateHostContainerUpsertParams({ ...PWT_UPSERT, nfsVolumes: [wrongMount] }).ok).toBe(false);
    });

    it("has the anchor .5, and a wrong anchor is not the pwt anchor", () => {
      const pwtAnchor = hostSessionAnchorIpFor("10.67.5.0/24", "pwt");
      expect(pwtAnchor).toBe("10.67.5.5");
      for (const other of ["term", "pma", "staging"] as const) {
        expect(hostSessionAnchorIpFor("10.67.5.0/24", other)).not.toBe(pwtAnchor);
      }
    });

    it("host-container-get and -delete accept pwt-<slug>", () => {
      const target = { cellId: CELL_ID, hostAgentUrl: HOST_AGENT_URL, name: "pwt-shop" };
      expect(validateHostContainerGetParams(target)).toEqual({ ok: true, params: target });
      expect(validateHostContainerDeleteParams(target)).toEqual({ ok: true, params: target });
      expect(validateHostContainerDeleteParams({ ...target, name: "pwt-shop-staging" }).ok).toBe(false);
    });

    it("has no route: host-session-route-upsert and -delete refuse a pwt host", () => {
      const route = { cellId: CELL_ID, zone: ZONE, host: `pwt-shop.${ZONE}` };
      expect(validateHostSessionRouteUpsertParams(route).ok).toBe(false);
      expect(validateHostSessionRouteDeleteParams(route).ok).toBe(false);
    });
  });

  it("a refusal of sessionHostKey names the rule, never the value", () => {
    const badKey = `${"de".repeat(31)}zz`;
    const verdict = validateHostContainerUpsertParams({ ...TERM_UPSERT, sessionHostKey: badKey });
    expect(verdict.ok).toBe(false);
    expect(JSON.stringify(verdict)).not.toContain(badKey);
  });

  it("host-container-get and -delete take cellId, hostAgentUrl and name only", () => {
    const target = { cellId: CELL_ID, hostAgentUrl: HOST_AGENT_URL, name: "pma-shop" };
    expect(validateHostContainerGetParams(target)).toEqual({ ok: true, params: target });
    expect(validateHostContainerDeleteParams(target)).toEqual({ ok: true, params: target });
    expect(validateHostContainerGetParams({ ...target, subnet: "10.40.3.0/24" }).ok).toBe(false);
    expect(validateHostContainerDeleteParams({ ...target, hostAgentUrl: `${HOST_AGENT_URL}:8443` }).ok).toBe(false);
    expect(validateHostContainerDeleteParams({ ...target, name: "sterm-shop" }).ok).toBe(false);
  });

  it("host-session-gate-deploy and the route ops", () => {
    const gate = { cellId: CELL_ID, zone: ZONE, label: "office", sessionSecret: SESSION_SECRET, keyVersion: 1 };
    expect(validateHostSessionGateDeployParams(gate)).toEqual({ ok: true, params: gate });
    for (const patch of [{ label: "Office" }, { keyVersion: 0 }, { keyVersion: 10000 }, { sessionSecret: "x" }, { zone: "Agency.example" }]) {
      expect(validateHostSessionGateDeployParams({ ...gate, ...patch }).ok, JSON.stringify(patch)).toBe(false);
    }
    const route = { cellId: CELL_ID, zone: ZONE, host: `staging-shop.${ZONE}` };
    expect(validateHostSessionRouteUpsertParams(route)).toEqual({ ok: true, params: route });
    expect(validateHostSessionRouteDeleteParams(route)).toEqual({ ok: true, params: route });
    for (const host of [`*.${ZONE}`, `staging-shop.other.example`, `a.staging-shop.${ZONE}`, `dev4-shop.${ZONE}`, `shop.${ZONE}`]) {
      expect(validateHostSessionRouteUpsertParams({ ...route, host }).ok, host).toBe(false);
    }
  });

  it("host-session-route-upsert/-delete (hub#268): an OPTIONAL routeId of 32 lowercase hex is kept; any other routeId is refused", () => {
    const route = { cellId: CELL_ID, zone: ZONE, host: `term-shop.${ZONE}` };
    const routeId = "0123456789abcdef0123456789abcdef";
    for (const validate of [validateHostSessionRouteUpsertParams, validateHostSessionRouteDeleteParams]) {
      expect(validate({ ...route, routeId })).toEqual({ ok: true, params: { ...route, routeId } });
      for (const badRouteId of ["", "r-1", routeId.toUpperCase(), `${routeId}0`, routeId.slice(1), 42, null]) {
        const verdict = validate({ ...route, routeId: badRouteId });
        expect(verdict.ok, JSON.stringify(badRouteId)).toBe(false);
        if (!verdict.ok) {
          expect(verdict.reason).toMatch(/^routeId must be a Workers route id/);
        }
      }
    }
  });
});

describe("planning/62 §6.2: an env value with a control character is refused", () => {
  // The docroot + LF + RUN_AS_UID=0 attack of §6.2, and its CR, CRLF and NUL forms.
  const ATTACKS: Array<[string, string]> = [
    ["LF", "/sites/shop/public\nRUN_AS_UID=0"],
    ["CR", "/sites/shop/public\rRUN_AS_UID=0"],
    ["CRLF", "/sites/shop/public\r\nRUN_AS_UID=0"],
    ["NUL", "/sites/shop/public\u0000RUN_AS_UID=0"],
    ["DEL", "/sites/shop/public\u007f"],
    ["TAB", "/sites/shop/public\t"],
  ];

  function upsertWithDocroot(docroot: string): Record<string, unknown> {
    return {
      ...TERM_UPSERT,
      env: [
        { name: "RUN_AS_UID", value: "10005" },
        { name: "RUN_AS_GID", value: "10005" },
        { name: "DY_DOCROOT", value: docroot },
      ],
    };
  }

  it("the validator refuses each form", () => {
    for (const [name, docroot] of ATTACKS) {
      const verdict = validateHostContainerUpsertParams(upsertWithDocroot(docroot));
      expect(verdict.ok, name).toBe(false);
      if (!verdict.ok) {
        expect(verdict.reason, name).toContain("control character");
      }
    }
  });

  it("a signed-shape job with such a value reaches no host-agent: the registry refuses it before any fetch", () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    for (const [name, docroot] of ATTACKS) {
      const verdict = DISPATCH_OP_REGISTRY["host-container-upsert"].validateParams(upsertWithDocroot(docroot));
      expect(verdict.ok, name).toBe(false);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

// ── the sealed host-agent ops ───────────────────────────────────────────────────────────────────

interface SeenHostAgentCall {
  url: string;
  headers: Headers;
  body: Record<string, unknown>;
  raw: string;
}

/** A fake host-agent: opens the request with the cell's token and seals `answer` back. */
function fakeHostAgent(answer: (op: string, body: Record<string, unknown>) => Record<string, unknown>, seen: SeenHostAgentCall[]) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    const cellId = headers.get("x-dy-cell") ?? "";
    const time = headers.get("x-dy-time") ?? "";
    const nonce = headers.get("x-dy-nonce") ?? "";
    const op = url.slice(url.lastIndexOf("/") + 1);
    const key = await crypto.subtle.importKey("raw", await deriveHostAgentToken(MASTER_KEY, cellId), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const raw = String(init?.body);
    const opened = await openHostAgentBody(key, raw, hostAgentRequestAad(op, cellId, time, nonce));
    if (opened === null) {
      return new Response("", { status: 401 });
    }
    const body = JSON.parse(new TextDecoder().decode(opened)) as Record<string, unknown>;
    seen.push({ url, headers, body, raw });
    const sealed = await sealHostAgentBody(key, new TextEncoder().encode(JSON.stringify(answer(op, body))), hostAgentAnswerAad(op, cellId, nonce));
    return new Response(sealed, { status: 200 });
  });
}

describe("host-container-* are sealed host-agent requests", () => {
  it("upsert: POST <hostAgentUrl>/v1/host-container-upsert, sealed; neither the token nor sessionHostKey is on the wire in clear", async () => {
    const seen: SeenHostAgentCall[] = [];
    fakeHostAgent(
      (op, body) => ({ ok: true, op, name: body.name, state: "running", created: true, specLabel: body.specLabel, image: body.image }),
      seen,
    );
    const logs = [vi.spyOn(console, "log"), vi.spyOn(console, "warn"), vi.spyOn(console, "error"), vi.spyOn(console, "info")];

    const result = await actuateHostContainerUpsert(TERM_UPSERT, env());

    expect(result).toEqual({ ok: true, op: "host-container-upsert", name: "term-shop", state: "running", created: true, specLabel: TERM_UPSERT.specLabel, image: TERM_UPSERT.image });
    expect(seen).toHaveLength(1);
    const call = seen[0] as SeenHostAgentCall;
    expect(call.url).toBe(`${HOST_AGENT_URL}/v1/host-container-upsert`);
    expect(call.headers.get("content-type")).toBe("text/plain");
    expect(call.headers.get("x-dy-cell")).toBe(CELL_ID);
    // Inside the seal: the params without hostAgentUrl, sessionHostKey included.
    const { hostAgentUrl: _url, ...expectedBody } = TERM_UPSERT;
    expect(call.body).toEqual(expectedBody);
    // On the wire: ciphertext only.
    const token = hexEncode(await deriveHostAgentToken(MASTER_KEY, CELL_ID));
    expect(call.raw).not.toContain(token);
    expect(call.raw).not.toContain(SESSION_HOST_KEY);
    expect(call.raw).not.toContain("term-shop");
    expect(JSON.stringify(result)).not.toContain(SESSION_HOST_KEY);
    for (const spy of logs) {
      expect(spy).not.toHaveBeenCalled();
    }
  });

  it("upsert: a host-agent answer that echoes sessionHostKey loses it before the result leaves the Worker", async () => {
    const seen: SeenHostAgentCall[] = [];
    fakeHostAgent((op) => ({ ok: false, op, code: "invalid-params", detail: `bad key ${SESSION_HOST_KEY}`, echo: { key: SESSION_HOST_KEY } }), seen);
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const result = await actuateHostContainerUpsert(TERM_UPSERT, env());
    expect(result).toMatchObject({ ok: false, op: "host-container-upsert", code: "invalid-params", detail: "bad key [redacted]" });
    expect(JSON.stringify(result)).not.toContain(SESSION_HOST_KEY);
  });

  it("upsert: a failure logs a line with no key in it", async () => {
    const seen: SeenHostAgentCall[] = [];
    fakeHostAgent((op) => ({ ok: false, op, code: "insufficient-memory", detail: "the server is short of memory" }), seen);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const result = await actuateHostContainerUpsert(TERM_UPSERT, env());
    expect(result).toMatchObject({ ok: false, code: "insufficient-memory" });
    expect(warn).toHaveBeenCalled();
    for (const callArguments of warn.mock.calls) {
      expect(JSON.stringify(callArguments)).not.toContain(SESSION_HOST_KEY);
    }
  });

  it("upsert: an answer that is not sealed with the cell's token is refused (a fake host cannot fake a success)", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ ok: true, op: "host-container-upsert", state: "running" }), { status: 200 }));
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    expect(await actuateHostContainerUpsert(TERM_UPSERT, env())).toMatchObject({ ok: false, code: "host-agent-unverified" });
  });

  it("refuses without HOST_AGENT_MASTER_KEY and sends nothing", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const result = await actuateHostContainerUpsert(TERM_UPSERT, env({ HOST_AGENT_MASTER_KEY: undefined }));
    expect(result).toMatchObject({ ok: false, code: "host-agent-key-missing" });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("get and delete: sealed to /v1/<op>; an absent container is a success, not a failure", async () => {
    const seen: SeenHostAgentCall[] = [];
    fakeHostAgent((op, body) => {
      if (op === "host-container-get") {
        return { ok: true, op, found: false, name: body.name, state: "absent", image: null, specLabel: null, dockerReady: true };
      }
      return { ok: true, op, name: body.name, state: "already-absent", networkRemoved: false };
    }, seen);
    const target = { cellId: CELL_ID, hostAgentUrl: HOST_AGENT_URL, name: "staging-shop" };
    expect(await actuateHostContainerGet(target, env())).toEqual({
      ok: true,
      op: "host-container-get",
      found: false,
      name: "staging-shop",
      state: "absent",
      image: null,
      specLabel: null,
      dockerReady: true,
    });
    expect(await actuateHostContainerDelete(target, env())).toEqual({
      ok: true,
      op: "host-container-delete",
      name: "staging-shop",
      state: "already-absent",
      networkRemoved: false,
    });
    expect(seen.map((call) => call.url)).toEqual([`${HOST_AGENT_URL}/v1/host-container-get`, `${HOST_AGENT_URL}/v1/host-container-delete`]);
    for (const call of seen) {
      expect(call.body).toEqual({ cellId: CELL_ID, name: "staging-shop" });
    }
  });
});

// ── the Cloudflare ops ────────────────────────────────────────────────────────────────────────────

const LOGGING_OFF_SETTINGS: Record<string, unknown> = {
  compatibility_date: "2026-01-01",
  compatibility_flags: [],
  logpush: false,
  observability: { enabled: false, logs: { enabled: false, invocation_logs: false }, traces: { enabled: false } },
  tail_consumers: null,
};

interface FakeScript {
  source: string;
  bindings: unknown[];
}

interface FakeRoute {
  id: string;
  pattern: string;
  script?: string;
}

interface RecordedCall {
  method: string;
  url: string;
  metadata?: Record<string, unknown>;
  moduleSource?: string;
  body?: unknown;
}

/** A fake Cloudflare account: zone lookup, Worker scripts (settings, content, PUT) and Workers routes. */
function fakeCloudflare(
  options: {
    scripts?: Record<string, FakeScript>;
    routes?: FakeRoute[];
    deleteStatus?: number;
    /** hub#686: the route creates answer these statuses in turn before the fake creates the route. */
    failedPostStatuses?: number[];
  } = {},
) {
  const scripts = new Map<string, FakeScript>(Object.entries(options.scripts ?? {}));
  const routes: FakeRoute[] = [...(options.routes ?? [])];
  const calls: RecordedCall[] = [];
  const failedPostStatuses = [...(options.failedPostStatuses ?? [])];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      const method = init?.method ?? "GET";
      const call: RecordedCall = { method, url };
      calls.push(call);
      const parsed = new URL(url);

      if (parsed.pathname === "/client/v4/zones") {
        return Response.json({ success: true, result: [{ id: ZONE_ID, name: ZONE, account: { id: ACCOUNT_ID } }] });
      }

      const routeMatch = /^\/client\/v4\/zones\/([^/]+)\/workers\/routes(?:\/([^/]+))?$/.exec(parsed.pathname);
      if (routeMatch !== null) {
        if (method === "GET" && routeMatch[2] !== undefined) {
          // hub#268: the read of ONE route by its id.
          const routeId = decodeURIComponent(routeMatch[2]);
          const found = routes.find((route) => route.id === routeId);
          if (found === undefined) {
            return Response.json({ success: false, errors: [{ code: 10005, message: "route not found" }] }, { status: 404 });
          }
          return Response.json({ success: true, result: found });
        }
        if (method === "GET") {
          return Response.json({ success: true, result: routes });
        }
        if (method === "POST") {
          const body = JSON.parse(String(init?.body)) as { pattern: string; script: string };
          call.body = body;
          const failedStatus = failedPostStatuses.shift();
          if (failedStatus !== undefined) {
            return Response.json({ success: false, errors: [{ code: 10000, message: "upstream unavailable" }] }, { status: failedStatus });
          }
          const created = { id: `route-${routes.length + 1}`, pattern: body.pattern, script: body.script };
          routes.push(created);
          return Response.json({ success: true, result: created });
        }
        if (method === "DELETE") {
          if (options.deleteStatus !== undefined) {
            return Response.json({ success: false }, { status: options.deleteStatus });
          }
          const routeId = decodeURIComponent(routeMatch[2] as string);
          const index = routes.findIndex((route) => route.id === routeId);
          routes.splice(index, 1);
          return Response.json({ success: true, result: { id: routeId } });
        }
      }

      const scriptMatch = /^\/client\/v4\/accounts\/([^/]+)\/workers\/scripts\/([^/]+)(\/settings|\/content\/v2)?$/.exec(parsed.pathname);
      if (scriptMatch === null || scriptMatch[1] !== ACCOUNT_ID) {
        throw new Error(`unexpected fetch ${method} ${url}`);
      }
      const scriptName = decodeURIComponent(scriptMatch[2] as string);
      const suffix = scriptMatch[3];
      const script = scripts.get(scriptName);
      if (suffix === "/settings" && method === "GET") {
        if (script === undefined) {
          return Response.json({ success: false, errors: [{ code: 10007, message: "This Worker does not exist on your account." }] }, { status: 404 });
        }
        return Response.json({ success: true, result: { ...LOGGING_OFF_SETTINGS, bindings: script.bindings } });
      }
      if (suffix === "/content/v2" && method === "GET") {
        const form = new FormData();
        form.append("main.js", new Blob([script?.source ?? ""], { type: "application/javascript+module" }), "main.js");
        return new Response(form, { headers: { "cf-entrypoint": "main.js" } });
      }
      if (suffix === undefined && method === "PUT") {
        const form = init?.body as FormData;
        call.metadata = JSON.parse(await (form.get("metadata") as Blob).text()) as Record<string, unknown>;
        call.moduleSource = await (form.get(SESSION_GATE_MAIN_MODULE) as Blob).text();
        const reported: unknown[] = [];
        for (const binding of call.metadata.bindings as Array<Record<string, unknown>>) {
          if (binding.type === "secret_text") {
            reported.push({ type: "secret_text", name: binding.name });
            continue;
          }
          reported.push({ ...binding });
        }
        scripts.set(scriptName, { source: call.moduleSource, bindings: reported });
        return Response.json({ success: true, result: { id: scriptName } });
      }
      throw new Error(`unexpected fetch ${method} ${url}`);
    }),
  );
  return { calls, scripts, routes };
}

const GATE_PARAMS = { cellId: CELL_ID, zone: ZONE, label: "office", sessionSecret: SESSION_SECRET, keyVersion: 2 };

async function convergedHostGateBindings(): Promise<unknown[]> {
  return [
    { type: "secret_text", name: "DY_SESSION_SECRET" },
    { type: "plain_text", name: "DY_ZONE_SUFFIX", text: `.${ZONE}` },
    { type: "plain_text", name: "DY_SESSION_ORIGIN", text: SESSION_ORIGIN },
    { type: "plain_text", name: "DY_SESSION_KEY_VERSION", text: "2" },
    { type: "plain_text", name: "DY_SESSION_KEY_FINGERPRINT", text: await sessionKeyFingerprint(SESSION_SECRET) },
  ];
}

describe("host-session-gate-deploy", () => {
  it("creates dy-gate-h-<cellId> with the embedded v5 gate and the host-mode bindings, and reports sessionOrigin and keyFingerprint", async () => {
    const { calls } = fakeCloudflare();
    const result = await actuateHostSessionGateDeploy(GATE_PARAMS, env());
    const keyFingerprint = await sessionKeyFingerprint(SESSION_SECRET);
    expect(result).toEqual({
      ok: true,
      op: "host-session-gate-deploy",
      script: GATE_SCRIPT,
      status: "created",
      gateVersion: 5,
      keyVersion: 2,
      keyFingerprint,
      sessionOrigin: SESSION_ORIGIN,
    });
    expect(JSON.stringify(result)).not.toContain(SESSION_SECRET);
    const puts = calls.filter((call) => call.method === "PUT");
    expect(puts).toHaveLength(1);
    const put = puts[0] as RecordedCall;
    expect(put.url).toBe(`https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/workers/scripts/${GATE_SCRIPT}`);
    expect(put.moduleSource).toBe(SESSION_GATE_SOURCE);
    expect(put.metadata?.bindings).toEqual([
      { type: "secret_text", name: "DY_SESSION_SECRET", text: SESSION_SECRET },
      { type: "plain_text", name: "DY_ZONE_SUFFIX", text: `.${ZONE}` },
      { type: "plain_text", name: "DY_SESSION_ORIGIN", text: SESSION_ORIGIN },
      { type: "plain_text", name: "DY_SESSION_KEY_VERSION", text: "2" },
      { type: "plain_text", name: "DY_SESSION_KEY_FINGERPRINT", text: keyFingerprint },
    ]);
    // No minter, caller key or Cloud Run suffix in host mode (planning/62 §10.2), and every log off.
    expect(put.metadata?.logpush).toBe(false);
    expect((put.metadata?.observability as { enabled: boolean }).enabled).toBe(false);
  });

  it("is unchanged when the deployed gate is the embedded one with the same bindings: no write", async () => {
    const { calls } = fakeCloudflare({ scripts: { [GATE_SCRIPT]: { source: SESSION_GATE_SOURCE, bindings: await convergedHostGateBindings() } } });
    expect(await actuateHostSessionGateDeploy(GATE_PARAMS, env())).toMatchObject({ ok: true, status: "unchanged", gateVersion: 5, sessionOrigin: SESSION_ORIGIN });
    expect(calls.filter((call) => call.method !== "GET")).toHaveLength(0);
  });

  it("updates an older gate, or one with another key version", async () => {
    const olderGate = fakeCloudflare({ scripts: { [GATE_SCRIPT]: { source: "// dy-session-gate v3\nexport default {}", bindings: await convergedHostGateBindings() } } });
    expect(await actuateHostSessionGateDeploy(GATE_PARAMS, env())).toMatchObject({ ok: true, status: "updated" });
    expect(olderGate.calls.filter((call) => call.method === "PUT")).toHaveLength(1);
    vi.unstubAllGlobals();
    const otherKey = fakeCloudflare({ scripts: { [GATE_SCRIPT]: { source: SESSION_GATE_SOURCE, bindings: await convergedHostGateBindings() } } });
    expect(await actuateHostSessionGateDeploy({ ...GATE_PARAMS, keyVersion: 3 }, env())).toMatchObject({ ok: true, status: "updated", keyVersion: 3 });
    expect(otherKey.calls.filter((call) => call.method === "PUT")).toHaveLength(1);
  });

  it("NEVER takes over a script without the gate's marker (foreign: true), and writes nothing", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const { calls, scripts } = fakeCloudflare({ scripts: { [GATE_SCRIPT]: { source: "export default { fetch() {} }", bindings: [] } } });
    const result = await actuateHostSessionGateDeploy(GATE_PARAMS, env());
    expect(result).toMatchObject({ ok: false, op: "host-session-gate-deploy", script: GATE_SCRIPT, foreign: true });
    expect(calls.filter((call) => call.method !== "GET")).toHaveLength(0);
    expect(scripts.get(GATE_SCRIPT)?.source).toBe("export default { fetch() {} }");
  });

  it("refuses to downgrade a newer gate, and refuses without CF_DNS_API_TOKEN before any call", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const { calls } = fakeCloudflare({ scripts: { [GATE_SCRIPT]: { source: "// dy-session-gate v9\nexport default {}", bindings: [] } } });
    const newer = await actuateHostSessionGateDeploy(GATE_PARAMS, env());
    expect(newer.ok).toBe(false);
    expect((newer as { detail: string }).detail).toContain("newer than this Worker's v5");
    expect(calls.filter((call) => call.method !== "GET")).toHaveLength(0);
    vi.unstubAllGlobals();
    const noTokenCalls = fakeCloudflare();
    expect(await actuateHostSessionGateDeploy(GATE_PARAMS, env({ CF_DNS_API_TOKEN: undefined }))).toMatchObject({ ok: false });
    expect(noTokenCalls.calls).toHaveLength(0);
  });
});

describe("host-session-route-upsert / -delete", () => {
  const HOST = `term-shop.${ZONE}`;
  const PATTERN = `${HOST}/*`;
  const ROUTE_PARAMS = { cellId: CELL_ID, zone: ZONE, host: HOST };

  it("upsert creates an absent route to dy-gate-h-<cellId>, then leaves it unchanged", async () => {
    const { calls } = fakeCloudflare();
    const created = await actuateHostSessionRouteUpsert(ROUTE_PARAMS, env());
    expect(created).toEqual({ ok: true, op: "host-session-route-upsert", pattern: PATTERN, script: GATE_SCRIPT, routeId: "route-1", status: "created" });
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({ pattern: PATTERN, script: GATE_SCRIPT });
    const again = await actuateHostSessionRouteUpsert(ROUTE_PARAMS, env());
    expect(again).toEqual({ ok: true, op: "host-session-route-upsert", pattern: PATTERN, script: GATE_SCRIPT, routeId: "route-1", status: "unchanged" });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(1);
  });

  it("upsert retries a 503 on the route create and creates the route (hub#686)", async () => {
    vi.useFakeTimers();
    try {
      const { calls } = fakeCloudflare({ failedPostStatuses: [503] });
      const pending = actuateHostSessionRouteUpsert(ROUTE_PARAMS, env());
      let settled = false;
      const tracked = pending.finally(() => {
        settled = true;
      });
      while (!settled) {
        await vi.advanceTimersByTimeAsync(500);
      }
      expect(await tracked).toEqual({ ok: true, op: "host-session-route-upsert", pattern: PATTERN, script: GATE_SCRIPT, routeId: "route-1", status: "created" });
      expect(calls.filter((call) => call.method === "POST")).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("upsert does not retry a 403 on the route create (hub#686)", async () => {
    const { calls } = fakeCloudflare({ failedPostStatuses: [403] });
    const result = await actuateHostSessionRouteUpsert(ROUTE_PARAMS, env());
    expect(result).toMatchObject({ ok: false, op: "host-session-route-upsert" });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(1);
  });

  it("upsert never takes over a route that points at another script (foreign: true)", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const { calls, routes } = fakeCloudflare({ routes: [{ id: "route-x", pattern: PATTERN, script: "dy-gate-dy-agency-proof-australia-southeast2" }] });
    const result = await actuateHostSessionRouteUpsert(ROUTE_PARAMS, env());
    expect(result).toMatchObject({ ok: false, op: "host-session-route-upsert", pattern: PATTERN, script: GATE_SCRIPT, foreign: true });
    expect(calls.filter((call) => call.method !== "GET")).toHaveLength(0);
    expect(routes[0]?.script).toBe("dy-gate-dy-agency-proof-australia-southeast2");
  });

  it("delete removes our route, and treats an absent route as already-absent", async () => {
    const { calls } = fakeCloudflare({ routes: [{ id: "route-1", pattern: PATTERN, script: GATE_SCRIPT }] });
    expect(await actuateHostSessionRouteDelete(ROUTE_PARAMS, env())).toEqual({ ok: true, op: "host-session-route-delete", pattern: PATTERN, script: GATE_SCRIPT, status: "deleted" });
    expect(calls.filter((call) => call.method === "DELETE")).toHaveLength(1);
    expect(await actuateHostSessionRouteDelete(ROUTE_PARAMS, env())).toEqual({ ok: true, op: "host-session-route-delete", pattern: PATTERN, script: GATE_SCRIPT, status: "already-absent" });
    expect(calls.filter((call) => call.method === "DELETE")).toHaveLength(1);
  });

  it("delete of a route that vanished between the list and the delete (404) is already-absent", async () => {
    fakeCloudflare({ routes: [{ id: "route-1", pattern: PATTERN, script: GATE_SCRIPT }], deleteStatus: 404 });
    expect(await actuateHostSessionRouteDelete(ROUTE_PARAMS, env())).toMatchObject({ ok: true, status: "already-absent" });
  });

  it("delete never removes a route that points elsewhere (foreign: true)", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const { calls, routes } = fakeCloudflare({ routes: [{ id: "route-x", pattern: PATTERN, script: "someone-elses-worker" }] });
    const result = await actuateHostSessionRouteDelete(ROUTE_PARAMS, env());
    expect(result).toMatchObject({ ok: false, op: "host-session-route-delete", foreign: true });
    expect(calls.filter((call) => call.method === "DELETE")).toHaveLength(0);
    expect(routes).toHaveLength(1);
  });

  // hub#268: the steady path reads ONE route by id; the list of every route of the zone is only the recovery path.
  const KNOWN_ROUTE_ID = "0123456789abcdef0123456789abcdef";
  const STALE_ROUTE_ID = "fedcba9876543210fedcba9876543210";
  const isRouteList = (call: RecordedCall) => call.method === "GET" && new URL(call.url).pathname.endsWith("/workers/routes");
  const isRouteRead = (call: RecordedCall) => call.method === "GET" && /\/workers\/routes\/[^/]+$/.test(new URL(call.url).pathname);

  it("with a routeId (hub#268), upsert and delete read ONE route by id and never list the zone's routes", async () => {
    const { calls } = fakeCloudflare({ routes: [{ id: KNOWN_ROUTE_ID, pattern: PATTERN, script: GATE_SCRIPT }] });
    expect(await actuateHostSessionRouteUpsert({ ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID }, env())).toEqual({
      ok: true,
      op: "host-session-route-upsert",
      pattern: PATTERN,
      script: GATE_SCRIPT,
      routeId: KNOWN_ROUTE_ID,
      status: "unchanged",
    });
    expect(await actuateHostSessionRouteDelete({ ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID }, env())).toEqual({
      ok: true,
      op: "host-session-route-delete",
      pattern: PATTERN,
      script: GATE_SCRIPT,
      status: "deleted",
    });
    expect(calls.filter(isRouteRead)).toHaveLength(2);
    expect(calls.filter(isRouteList)).toHaveLength(0);
  });

  it("a stale routeId (404, hub#268) falls back to the list, so a replacement route is still found and nothing is falsely absent", async () => {
    const { calls } = fakeCloudflare({ routes: [{ id: "route-replacement", pattern: PATTERN, script: GATE_SCRIPT }] });
    expect(await actuateHostSessionRouteUpsert({ ...ROUTE_PARAMS, routeId: STALE_ROUTE_ID }, env())).toMatchObject({
      ok: true,
      routeId: "route-replacement",
      status: "unchanged",
    });
    expect(await actuateHostSessionRouteDelete({ ...ROUTE_PARAMS, routeId: STALE_ROUTE_ID }, env())).toMatchObject({ ok: true, status: "deleted" });
    expect(calls.filter(isRouteList)).toHaveLength(2);
    expect(await actuateHostSessionRouteUpsert({ ...ROUTE_PARAMS, routeId: STALE_ROUTE_ID }, env())).toMatchObject({ ok: true, status: "created" });
  });

  it("a routeId of ANOTHER host's route is refused (hub#268), and a foreign script behind a valid id is never touched", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const otherHostRoute = { id: KNOWN_ROUTE_ID, pattern: `pma-shop.${ZONE}/*`, script: GATE_SCRIPT };
    const first = fakeCloudflare({ routes: [otherHostRoute] });
    expect(await actuateHostSessionRouteUpsert({ ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID }, env())).toMatchObject({ ok: false });
    expect(await actuateHostSessionRouteDelete({ ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID }, env())).toMatchObject({ ok: false });
    expect(first.calls.filter((call) => call.method !== "GET")).toHaveLength(0);
    expect(first.routes).toHaveLength(1);

    const foreignRoute = { id: KNOWN_ROUTE_ID, pattern: PATTERN, script: "someone-elses-worker" };
    const second = fakeCloudflare({ routes: [foreignRoute] });
    expect(await actuateHostSessionRouteUpsert({ ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID }, env())).toMatchObject({ ok: false, foreign: true });
    expect(await actuateHostSessionRouteDelete({ ...ROUTE_PARAMS, routeId: KNOWN_ROUTE_ID }, env())).toMatchObject({ ok: false, foreign: true });
    expect(second.calls.filter((call) => call.method !== "GET")).toHaveLength(0);
    expect(second.routes[0]?.script).toBe("someone-elses-worker");
  });

  it("a route of another cell's gate is foreign too: the script is derived from this job's cellId", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    fakeCloudflare({ routes: [{ id: "route-y", pattern: PATTERN, script: "dy-gate-h-clh622othercell00000000001" }] });
    expect(await actuateHostSessionRouteUpsert(ROUTE_PARAMS, env())).toMatchObject({ ok: false, foreign: true });
    expect(await actuateHostSessionRouteDelete(ROUTE_PARAMS, env())).toMatchObject({ ok: false, foreign: true });
  });
});

describe("the registry dispatches the six ops", () => {
  it("each validated job reaches its actuator", async () => {
    const seen: SeenHostAgentCall[] = [];
    fakeHostAgent((op) => ({ ok: true, op }), seen);
    const target = { cellId: CELL_ID, hostAgentUrl: HOST_AGENT_URL, name: "term-shop" };
    const paramsByOp: Record<string, Record<string, unknown>> = {
      "host-container-upsert": TERM_UPSERT,
      "host-container-get": target,
      "host-container-delete": target,
    };
    for (const op of ["host-container-upsert", "host-container-get", "host-container-delete"] as const) {
      const entry = DISPATCH_OP_REGISTRY[op];
      const verdict = entry.validateParams(paramsByOp[op]);
      expect(verdict.ok, op).toBe(true);
      if (!verdict.ok) {
        continue;
      }
      expect(await entry.actuate(verdict.params, env()), op).toMatchObject({ ok: true, op });
    }
    expect(seen.map((call) => call.url)).toEqual([
      `${HOST_AGENT_URL}/v1/host-container-upsert`,
      `${HOST_AGENT_URL}/v1/host-container-get`,
      `${HOST_AGENT_URL}/v1/host-container-delete`,
    ]);
  });

  it("an unsigned /actuate call for a new op is refused before anything runs", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const response = await worker.fetch(
      new Request("https://agency-worker.example/actuate", { method: "POST", body: JSON.stringify({ op: "host-container-upsert", params: "{}" }) }),
      env(),
    );
    expect(response.status).toBeGreaterThanOrEqual(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
