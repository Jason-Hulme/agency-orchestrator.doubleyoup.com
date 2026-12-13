// The mechanical parts of the md-policies (.policy-as-code/.md-policies/README.md).
//
//   npm run md-policies
//
// The CI job `md-policies` (.github/workflows/md-policies.yml) runs this on each PR. It exits 1 when a check
// fails, and prints each failure on its own line.
//
// provider-parity (agency-orchestrator#193): rule 2 of provider-parity.md says a new `gcp-*` op needs its `host-*`
// twin, or a written reason why the self-hosted provider does not need one. The twin table in that file holds the
// answer for each op. This check compares the table with the op registry in src/ops.ts:
//   - each registered `gcp-*` op has exactly one row,
//   - each row names a registered `gcp-*` op,
//   - each twin a row names is a registered `host-*` op,
//   - a row with no twin (`none`) carries a written reason.
// It reads both files as text and imports nothing from src/, so it runs with no `npm ci`.
//
// Node only; the Worker never runs this file.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const opsPath = fileURLToPath(new URL("../src/ops.ts", import.meta.url));
const providerParityPath = fileURLToPath(new URL("../.policy-as-code/.md-policies/provider-parity.md", import.meta.url));

const TABLE_START_MARKER = "<!-- provider-parity twin table: start -->";
const TABLE_END_MARKER = "<!-- provider-parity twin table: end -->";

// An op registration in src/ops.ts: `  "gcp-instance-create": defineOp<...>({`.
const REGISTERED_OP_PATTERN = /^\s*"([a-z0-9-]+)":\s*defineOp\b/gm;

// One op name in backticks, as the table writes it.
const OP_NAME_IN_CELL_PATTERN = /^`([a-z0-9-]+)`$/;

/** Every op name that src/ops.ts registers. */
function readRegisteredOps(opsSource) {
  const registeredOps = new Set();
  for (const match of opsSource.matchAll(REGISTERED_OP_PATTERN)) {
    registeredOps.add(match[1]);
  }
  return registeredOps;
}

/** The text of one table row split into its trimmed cells, without the outer pipes. */
function splitTableRow(line) {
  const trimmedLine = line.trim();
  const innerText = trimmedLine.slice(1, trimmedLine.length - 1);
  return innerText.split("|").map((cell) => cell.trim());
}

/** The op name in a `backticked` cell, or null when the cell is not exactly one backticked name. */
function opNameInCell(cell) {
  const match = OP_NAME_IN_CELL_PATTERN.exec(cell);
  if (match === null) {
    return null;
  }
  return match[1];
}

/**
 * The rows of the twin table between the two markers. Each row: { lineNumber, gcpCell, twinCell, reason }.
 * The header row and the separator row are skipped.
 */
function readTwinTableRows(policyText, failures) {
  const lines = policyText.split("\n");
  const startIndex = lines.findIndex((line) => line.trim() === TABLE_START_MARKER);
  const endIndex = lines.findIndex((line) => line.trim() === TABLE_END_MARKER);
  if (startIndex === -1 || endIndex === -1 || endIndex < startIndex) {
    failures.push(`provider-parity.md: the twin table markers are missing or out of order (${TABLE_START_MARKER} ... ${TABLE_END_MARKER}).`);
    return [];
  }

  const rows = [];
  let headerRowsToSkip = 2;
  for (let index = startIndex + 1; index < endIndex; index += 1) {
    const line = lines[index];
    if (line.trim() === "") {
      continue;
    }
    const lineNumber = index + 1;
    if (!line.trim().startsWith("|") || !line.trim().endsWith("|")) {
      failures.push(`provider-parity.md:${lineNumber}: a line inside the twin table is not a table row.`);
      continue;
    }
    if (headerRowsToSkip > 0) {
      headerRowsToSkip -= 1;
      continue;
    }
    const cells = splitTableRow(line);
    if (cells.length !== 3) {
      failures.push(`provider-parity.md:${lineNumber}: a twin table row needs 3 cells (GCP op, twin, reason), not ${cells.length}.`);
      continue;
    }
    rows.push({ lineNumber, gcpCell: cells[0], twinCell: cells[1], reason: cells[2] });
  }
  return rows;
}

/** The twin cell's op names: `none` gives an empty list; otherwise one or more comma-separated backticked names. */
function readTwinNames(twinCell, lineNumber, failures) {
  if (twinCell === "none") {
    return [];
  }
  const twinNames = [];
  for (const part of twinCell.split(",")) {
    const twinName = opNameInCell(part.trim());
    if (twinName === null) {
      failures.push(`provider-parity.md:${lineNumber}: the twin cell "${twinCell}" must be \`none\` or backticked op names.`);
      return [];
    }
    twinNames.push(twinName);
  }
  return twinNames;
}

function checkProviderParityTwins(failures) {
  const registeredOps = readRegisteredOps(readFileSync(opsPath, "utf8"));
  const rows = readTwinTableRows(readFileSync(providerParityPath, "utf8"), failures);

  const rowLineByGcpOp = new Map();
  for (const row of rows) {
    const gcpOp = opNameInCell(row.gcpCell);
    if (gcpOp === null || !gcpOp.startsWith("gcp-")) {
      failures.push(`provider-parity.md:${row.lineNumber}: the first cell "${row.gcpCell}" must be one backticked gcp-* op name.`);
      continue;
    }
    if (rowLineByGcpOp.has(gcpOp)) {
      failures.push(`provider-parity.md:${row.lineNumber}: ${gcpOp} has a second row (the first is line ${rowLineByGcpOp.get(gcpOp)}).`);
      continue;
    }
    rowLineByGcpOp.set(gcpOp, row.lineNumber);

    if (!registeredOps.has(gcpOp)) {
      failures.push(`provider-parity.md:${row.lineNumber}: ${gcpOp} is not registered in src/ops.ts. Remove its row, or fix the name.`);
    }

    const twinNames = readTwinNames(row.twinCell, row.lineNumber, failures);
    for (const twinName of twinNames) {
      if (!twinName.startsWith("host-")) {
        failures.push(`provider-parity.md:${row.lineNumber}: the twin ${twinName} of ${gcpOp} is not a host-* op.`);
        continue;
      }
      if (!registeredOps.has(twinName)) {
        failures.push(`provider-parity.md:${row.lineNumber}: the twin ${twinName} of ${gcpOp} is not registered in src/ops.ts.`);
      }
    }

    // A `none` row is the written reason of rule 2, so it cannot be blank. The review judges the reason itself.
    if (row.twinCell === "none" && row.reason === "") {
      failures.push(`provider-parity.md:${row.lineNumber}: ${gcpOp} has no host-* twin, so its row needs the written reason why the self-hosted provider does not need one.`);
    }
  }

  const registeredGcpOps = [...registeredOps].filter((opName) => opName.startsWith("gcp-")).sort();
  for (const gcpOp of registeredGcpOps) {
    if (rowLineByGcpOp.has(gcpOp)) {
      continue;
    }
    failures.push(
      `provider-parity: ${gcpOp} is registered in src/ops.ts but has no row in the twin table of ` +
        `.policy-as-code/.md-policies/provider-parity.md. Add its host-* twin, or \`none\` with the written reason ` +
        `why the self-hosted provider does not need one (rule 2).`,
    );
  }

  if (registeredGcpOps.length === 0) {
    failures.push("provider-parity: found no gcp-* op in src/ops.ts. The registry's shape changed, so this check reads nothing; update REGISTERED_OP_PATTERN.");
    return;
  }
  console.log(`provider-parity: ${registeredGcpOps.length} gcp-* ops in src/ops.ts, ${rows.length} twin table rows.`);
}

const failures = [];
checkProviderParityTwins(failures);

if (failures.length > 0) {
  for (const failure of failures) {
    console.error(failure);
  }
  console.error(`md-policies: ${failures.length} failure(s).`);
  process.exit(1);
}
console.log("md-policies: every mechanical check passed.");
