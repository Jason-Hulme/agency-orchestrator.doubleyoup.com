// The md-policies mechanical checks (scripts/md-policies.mjs) run inside `npm test`, so a PR that adds a gcp-* op
// with no provider-parity twin row fails the harness suite and not only the GitHub job `md-policies`.
// The script exits 1 on a gap and prints each failure, so the test fails with those lines in its output.
// @ts-nocheck: this one test spawns a Node script, and the Worker tsconfig has no Node types (the other tests stay Worker-native).

import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const mdPoliciesScriptPath = fileURLToPath(new URL("../scripts/md-policies.mjs", import.meta.url));

describe("md-policies mechanical checks", () => {
  it("every provider-parity twin row matches the op registry in src/ops.ts", () => {
    const result = spawnSync(process.execPath, [mdPoliciesScriptPath], { encoding: "utf8" });
    const output = `${result.stdout}${result.stderr}`;
    expect(result.status, output).toBe(0);
    expect(output).toContain("md-policies: every mechanical check passed.");
  });
});
