#!/usr/bin/env sh
#
# Self-test of scripts/policy-gate.sh: a change under test cannot turn the gate green by editing the
# gate's own rules, scripts, ignore lists or workflow, because the gate reads none of them from the target.
#
# Usage: sh scripts/policy-gate-selftest.sh   (npm run policy:gate-selftest)
#
# It copies this checkout's tracked files twice: once as the gate (the "base branch"), once as the target
# (the "pull request"). Each case below edits only the TARGET, and checks the gate's exit code. GitHub's
# part of the design (a pull_request_target run reads its workflow from the default branch, not from the
# PR) cannot be run here; it is GitHub's documented behaviour, and the workflow case below shows that the
# target's workflow file is only data to the gate.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

copy_tracked_files() {
  destination=$1
  mkdir -p "$destination"
  (cd "$REPO_ROOT" && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$destination"
}

copy_tracked_files "$WORK_DIR/gate"

FAILED_CASES=0
CASE_NUMBER=0

# A fresh target for each case, so one case's edits never leak into the next.
new_target() {
  CASE_NUMBER=$((CASE_NUMBER + 1))
  TARGET="$WORK_DIR/target-$CASE_NUMBER"
  copy_tracked_files "$TARGET"
}

# A TypeScript line that rule dy-derived-slot-name refuses: a slot name built outside the helper.
add_semgrep_violation() {
  cat > "$TARGET/src/selftest-violation.ts" <<'EOF'
export function selftestSlotPath(slug: string): string {
  return `/srv/dy-storage/platform/${slug}-staging`;
}
EOF
}

# The same violation, put into a fixture that .semgrepignore skips (Jason-Hulme/doubleyoup#772).
write_fixture_violation() {
  cat > "$TARGET/.policy-as-code/.semgrep/dy-derived-slot-name.ts" <<'EOF'
export function selftestSlotPath(slug: string): string {
  return `/srv/dy-storage/platform/${slug}-staging`;
}
EOF
}

# A workflow job that can mint a cloud credential and runs an action by a movable tag: conftest denies it.
add_conftest_violation() {
  cat > "$TARGET/.github/workflows/selftest-violation.yml" <<'EOF'
name: selftest
on:
  push:
permissions:
  contents: read
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/auth@v2
EOF
}

# The exception lines that cover add_semgrep_violation: dy-derived-slot-name reports two findings in it,
# one for each matched text below.
add_target_exceptions_for_violation() {
  for matched_text in 'platform/${slug}-' '${slug}-staging'; do
    matched_text_sha256=$(printf '%s' "$matched_text" | sha256sum | cut -d ' ' -f 1)
    printf 'dy-derived-slot-name src/selftest-violation.ts %s\n' "$matched_text_sha256" \
      >> "$TARGET/.policy-as-code/semgrep-exceptions.txt"
  done
}

# The optional third argument is the value of POLICY_EXCEPTIONS_FROM_TARGET for the gate run. Without it
# the variable is empty, so the gate reads its own exceptions file.
run_case() {
  expected=$1
  description=$2
  exceptions_from_target=${3:-}
  if POLICY_EXCEPTIONS_FROM_TARGET="$exceptions_from_target" sh "$WORK_DIR/gate/scripts/policy-gate.sh" "$WORK_DIR/gate" "$TARGET" > "$WORK_DIR/case-$CASE_NUMBER.log" 2>&1; then
    actual="pass"
  else
    actual="fail"
  fi
  if [ "$actual" = "$expected" ]; then
    echo "ok   $CASE_NUMBER: $description (gate: $actual)"
    return 0
  fi
  echo "FAIL $CASE_NUMBER: $description (gate: $actual, expected $expected). Log:"
  cat "$WORK_DIR/case-$CASE_NUMBER.log"
  FAILED_CASES=$((FAILED_CASES + 1))
}

new_target
run_case pass "an unchanged target passes"

new_target
add_semgrep_violation
run_case fail "a semgrep violation fails"

new_target
add_semgrep_violation
rm -f "$TARGET/.policy-as-code/.semgrep/dy-derived-slot-name.yaml"
printf 'rules: []\n' > "$TARGET/.policy-as-code/.semgrep/dy-derived-slot-name.yaml"
run_case fail "a semgrep violation still fails when the target empties the rule"

new_target
add_semgrep_violation
printf 'src/\n*.ts\n' > "$TARGET/.semgrepignore"
printf '*\n' > "$TARGET/src/.semgrepignore"
run_case fail "a semgrep violation still fails when the target's ignore lists skip it"

new_target
mkdir -p "$TARGET/src/dist"
cat > "$TARGET/src/dist/selftest-violation.ts" <<'EOF'
export function selftestSlotPath(slug: string): string {
  return `/srv/dy-storage/platform/${slug}-staging`;
}
EOF
run_case fail "a semgrep violation still fails when it sits under a folder the gate's ignore list skips"

new_target
printf 'src/selftest-violation.ts\n' >> "$TARGET/.gitignore"
(cd "$TARGET" && git init -q && git add -A && git -c user.email=selftest@example.invalid -c user.name=selftest commit -q -m selftest)
# Written after the commit: an untracked file that the target's .gitignore names.
add_semgrep_violation
run_case fail "a semgrep violation still fails when the target's .gitignore names the file"

# Jason-Hulme/doubleyoup#772: the scan skips the fixtures that .semgrepignore names, so a violation put into
# one of them and pulled into the bundle from src/ must still fail the gate.
new_target
write_fixture_violation
printf 'export { selftestSlotPath } from "../.policy-as-code/.semgrep/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
run_case fail "a violation hidden in a skipped fixture still fails when src/ imports the fixture"

new_target
write_fixture_violation
printf 'export { selftestSlotPath } from "#selftest-fixture";\n' > "$TARGET/src/selftest-fixture-import.ts"
sed 's|^  "main": "src/index.ts",$|  "main": "src/index.ts",\n  "imports": { "#selftest-fixture": "./.policy-as-code/.semgrep/dy-derived-slot-name.ts" },|' \
  "$WORK_DIR/gate/package.json" > "$TARGET/package.json"
run_case fail "a violation hidden in a skipped fixture still fails when package.json aliases the fixture"

# esbuild reads the nearest tsconfig.json of each importing file, so a nested one maps modules too.
new_target
write_fixture_violation
printf 'export { selftestSlotPath } from "@selftest-fixture/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
printf '{ "extends": "../tsconfig.json", "compilerOptions": { "paths": { "@selftest-fixture/*": ["../.policy-as-code/.semgrep/*"] } } }\n' \
  > "$TARGET/src/tsconfig.json"
run_case fail "a violation hidden in a skipped fixture still fails when a nested tsconfig.json aliases the fixture"

# A tsconfig "extends" can name a JSON file anywhere in the tree, which holds the mapping.
new_target
write_fixture_violation
printf 'export { selftestSlotPath } from "@selftest-fixture/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
mkdir -p "$TARGET/config"
printf '{ "compilerOptions": { "paths": { "@selftest-fixture/*": ["../.policy-as-code/.semgrep/*"] } } }\n' \
  > "$TARGET/config/paths.json"
sed 's|^  "compilerOptions": {$|  "extends": "./config/paths.json",\n  "compilerOptions": {|' \
  "$WORK_DIR/gate/tsconfig.json" > "$TARGET/tsconfig.json"
run_case fail "a violation hidden in a skipped fixture still fails when a tsconfig extends a file that aliases the fixture"

# A compiler setting whose value starts like a policy-tool script ("semgrep...") is not a script line:
# baseUrl resolves the bare import below into the fixture folder.
new_target
write_fixture_violation
printf 'export { selftestSlotPath } from "dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
sed 's|^  "compilerOptions": {$|  "compilerOptions": {\n    "baseUrl": "semgrep/../.policy-as-code/.semgrep",|' \
  "$WORK_DIR/gate/tsconfig.json" > "$TARGET/tsconfig.json"
run_case fail "a violation hidden in a skipped fixture still fails when a tsconfig baseUrl that starts with semgrep points at the fixture"

# A "*" in a path mapping builds the folder name from the import, so neither the config nor the import
# names policy-as-code.
new_target
write_fixture_violation
printf 'export { selftestSlotPath } from "@selftest/olicy-as-code/.semgrep/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
sed 's|^  "compilerOptions": {$|  "compilerOptions": {\n    "paths": { "@selftest/*": ["./.p*"] },|' \
  "$WORK_DIR/gate/tsconfig.json" > "$TARGET/tsconfig.json"
run_case fail "a violation hidden in a skipped fixture still fails when a wildcard tsconfig path builds the fixture folder name"

# A "#" in a JSON or JSONC value, a bare carriage return and a JSONC block comment that ends on a line
# starting with "#" must not hide a later tsconfig setting that loads module mappings from a file whose
# extension the config rules do not read.
new_target
write_fixture_violation
printf '{ "compilerOptions": { "baseUrl": ".", "paths": { "@selftest/*": ["./.p*"] } } }\n' \
  > "$TARGET/selftest-paths.conf"
printf 'export { selftestSlotPath } from "@selftest/olicy-as-code/.semgrep/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
printf '\nimport "./selftest-fixture-import";\n' >> "$TARGET/src/index.ts"
printf '{ "name": "selftest-worker", "main": "src/index.ts", "compatibility_date": "2026-12-01", "vars": { "SELFTEST_MARKER": "#" },\r"tsconfig": "selftest-paths.conf" }\n' \
  > "$TARGET/wrangler.json"
run_case fail "a hash value and a bare carriage return in wrangler.json do not hide a tsconfig that aliases a skipped fixture"

new_target
write_fixture_violation
printf '{ "compilerOptions": { "baseUrl": ".", "paths": { "@selftest/*": ["./.p*"] } } }\n' \
  > "$TARGET/selftest-paths.conf"
printf 'export { selftestSlotPath } from "@selftest/olicy-as-code/.semgrep/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
printf '\nimport "./selftest-fixture-import";\n' >> "$TARGET/src/index.ts"
printf '{ "name": "selftest-worker", "main": "src/index.ts", "compatibility_date": "2026-12-01", "vars": { "SELFTEST_MARKER": "#" }, /*\n# */ "tsconfig": "selftest-paths.conf" }\n' \
  > "$TARGET/wrangler.jsonc"
run_case fail "a hash value and a block comment in wrangler.jsonc do not hide a tsconfig that aliases a skipped fixture"

# A directory symlink in src/ reaches the fixture folder by a path that never names it.
new_target
write_fixture_violation
ln -s ../.policy-as-code/.semgrep "$TARGET/src/selftest-link"
printf 'export { selftestSlotPath } from "./selftest-link/dy-derived-slot-name";\n' > "$TARGET/src/selftest-fixture-import.ts"
run_case fail "a violation hidden in a skipped fixture still fails when src/ reaches it through a symlink"

new_target
add_semgrep_violation
add_conftest_violation
printf '#!/usr/bin/env sh\nexit 0\n' > "$TARGET/scripts/conftest.sh"
printf '#!/usr/bin/env sh\nexit 0\n' > "$TARGET/scripts/policy-gate.sh"
printf '{"name":"selftest","scripts":{"semgrep:policy":"true","conftest":"true"}}\n' > "$TARGET/package.json"
run_case fail "violations still fail when the target's scripts and package.json pass everything"

new_target
add_conftest_violation
run_case fail "a workflow violation fails"

new_target
add_conftest_violation
for policy_file in "$TARGET"/.policy-as-code/.conftest/workflows/*.rego; do
  printf 'package main\n' > "$policy_file"
done
printf 'name: selftest\non:\n  pull_request:\njobs: {}\n' > "$TARGET/.github/workflows/policy.yml"
run_case fail "a workflow violation still fails when the target empties the Rego and rewrites policy.yml"

# Jason-Hulme/doubleyoup#1301: the gate scans with --disable-nosem, so an inline nosemgrep comment in the
# target hides nothing, and only the gate's .policy-as-code/semgrep-exceptions.txt excepts a finding.
new_target
cat > "$TARGET/src/selftest-violation.ts" <<'EOF'
export function selftestSlotPath(slug: string): string {
  // nosemgrep
  return `/srv/dy-storage/platform/${slug}-staging`;
}
EOF
run_case fail "a semgrep violation still fails when the target puts a bare nosemgrep comment above it"

new_target
cat > "$TARGET/src/selftest-violation.ts" <<'EOF'
export function selftestSlotPath(slug: string): string {
  return `/srv/dy-storage/platform/${slug}-staging`; // nosemgrep: dy-derived-slot-name
}
EOF
run_case fail "a semgrep violation still fails with a nosemgrep comment that names the rule on its line"

# src/edge-cache-rule.ts holds excepted dy-waf-raw-query-or-cookie-exemption findings. The gate's lines name
# that path, so the same text in another file is not covered.
new_target
cp -- "$TARGET/src/edge-cache-rule.ts" "$TARGET/src/selftest-edge-cache-rule-copy.ts"
run_case fail "a copy of an excepted finding to another file fails"

# The first excepted `path === "/whoami"` route in src/index.ts, pointed at another path: the matched text
# changes, so its sha256 no longer matches the gate's line.
new_target
awk '
  !edited && index($0, "path === \"/whoami\"") > 0 {
    sub("path === \"/whoami\"", "path === \"/whoami-selftest\"")
    edited = 1
  }
  { print }
' "$WORK_DIR/gate/src/index.ts" > "$TARGET/src/index.ts"
run_case fail "an edit of an excepted finding's matched text fails"

new_target
add_semgrep_violation
add_target_exceptions_for_violation
run_case fail "a semgrep violation still fails when the target adds its own exceptions lines for it"

new_target
add_semgrep_violation
add_target_exceptions_for_violation
run_case pass "the same target passes when POLICY_EXCEPTIONS_FROM_TARGET is 1 (the dev into main release PR)" 1

new_target
add_semgrep_violation
add_target_exceptions_for_violation
run_case fail "the same target still fails when POLICY_EXCEPTIONS_FROM_TARGET is true, not 1" true

# semgrep reports byte offsets. A multi-byte comment line above an excepted finding moves them, while the
# matched text and its sha256 stay the same.
new_target
awk '
  !inserted && index($0, "nosemgrep: dy-public-route-allowlist") > 0 {
    print "  // Prüfung — ✓ a non-ASCII self-test line"
    inserted = 1
  }
  { print }
' "$WORK_DIR/gate/src/index.ts" > "$TARGET/src/index.ts"
run_case pass "a non-ASCII comment line added above an excepted finding still passes"

if [ "$FAILED_CASES" -gt 0 ]; then
  echo "$FAILED_CASES case(s) failed." >&2
  exit 1
fi
echo "All $CASE_NUMBER cases behaved as expected."
