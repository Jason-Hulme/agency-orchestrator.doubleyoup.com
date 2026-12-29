import { defineConfig } from "vitest/config";
import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { fileURLToPath } from "node:url";

// Absolute path to the Node-only stub for the "cloudflare:workers" built-in (see below).
const cloudflareWorkersStub = fileURLToPath(
  new URL("./test/stubs/cloudflare-workers.ts", import.meta.url),
);
// hub#476: the same for "cloudflare:sockets" (src/ssh-client.ts). No Node test opens a socket.
const cloudflareSocketsStub = fileURLToPath(
  new URL("./test/stubs/cloudflare-sockets.ts", import.meta.url),
);

// Two projects, run in one `vitest` invocation:
//
//  • "node"    — the pre-existing pure-unit + validator/app-client/routing tests. They mock
//                `fetch` with vi.spyOn and never touch the Durable Object, so they stay on
//                the fast Node runtime exactly as before. Because they import the Worker
//                entry (which now transitively imports the workerd built-in
//                "cloudflare:workers"), the Node project aliases that module to a stub — the
//                DO is never instantiated here.
//
//  • "workers" — the NEW tests that must run under the REAL workerd runtime: the NonceStore
//                Durable Object (SQLite storage), the /actuate replay end-to-end, and edge
//                ed25519 crypto. Bindings + the DO SQLite migration come from wrangler.toml.
export default defineConfig({
  test: {
    projects: [
      {
        resolve: {
          alias: {
            "cloudflare:workers": cloudflareWorkersStub,
            "cloudflare:sockets": cloudflareSocketsStub,
          },
        },
        test: {
          name: "node",
          environment: "node",
          include: [
            "test/validators.test.ts",
            "test/app-client.test.ts",
            "test/index.test.ts",
            "test/onboarding-auth.test.ts",
            "test/dispatch.test.ts",
            "test/twin-parity.test.ts",
            "test/sigv4-presign.test.ts",
            "test/hub58-ops.test.ts",
            "test/hub43-r2-media.test.ts",
            "test/boot-metadata.test.ts",
            "test/startup-script-pin.test.ts",
            "test/custom-hostname-ops.test.ts",
            "test/zone-cache-stats.test.ts",
            "test/branded-media-ops.test.ts",
            "test/session-gate.test.ts",
            "test/session-gate-minter.test.ts",
            "test/edge-gate-deploy.test.ts",
            "test/waf-edge-sync.test.ts",
            "test/media-soft-delete.test.ts",
            "test/host-ops.test.ts",
            "test/host-session-ops.test.ts",
            "test/cloudrun-pwt-ops.test.ts",
            "test/enroll-host-installer.test.ts",
            "test/provision-ssh-keys.test.ts",
            "test/ip-lock.test.ts",
            "test/caller-rate-limit.test.ts",
            "test/cf-graphql-read.test.ts",
            "test/agent-cli-events.test.ts",
            "test/agent-cli-gateway-pair.test.ts",
            "test/session-mcp-relay.test.ts",
            "test/r2-bucket-rules-read.test.ts",
            "test/backup-bucket-lock.test.ts",
            "test/media-store-identity.test.ts",
            "test/software-inventory.test.ts",
            "test/disk-ops.test.ts",
            "test/gateway-address-move.test.ts",
            "test/md-policies.test.ts",
            "test/cell-egress.test.ts",
          ],
        },
      },
      {
        plugins: [cloudflareTest({ wrangler: { configPath: "./wrangler.toml" } })],
        test: {
          name: "workers",
          include: ["test/**/*.worker.test.ts"],
          // hub#476: a real OpenSSH server in Docker for test/host-ssh.worker.test.ts (skipped without Docker).
          globalSetup: ["./test/host-sshd.global-setup.mjs"],
        },
      },
    ],
  },
});
