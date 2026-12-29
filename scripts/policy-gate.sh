#!/usr/bin/env sh
#
# The policy gate: the base branch's rules, scripts and ignore list, run against the code under test.
#
# Usage:
#   scripts/policy-gate.sh <gate-root> <target-root>
#
#   <gate-root>    a checkout of the BASE branch. Every rule, Rego policy, script and the .semgrepignore
#                  come from here.
#   <target-root>  a checkout of the code under test (the PR head). It is read as DATA only: semgrep and
#                  conftest read its files, and nothing in it is executed (no npm script, no shell script,
#                  no Rego). A PR therefore cannot change what "passing" means for its own check.
#
# The script CHANGES <target-root>: it replaces every .semgrepignore there with the gate's, so a PR cannot
# hide a file from the scan by adding an ignore file. It refuses to run when the two roots are the same
# folder, so a local run never edits your working tree. Use a scratch copy:
#   git worktree add /tmp/policy-target HEAD && sh scripts/policy-gate.sh . /tmp/policy-target
#
# The target scan ignores inline nosemgrep comments (--disable-nosem): a reviewed exception is a line in the
# GATE's .policy-as-code/semgrep-exceptions.txt (Jason-Hulme/doubleyoup#1301). Only when the environment
# variable POLICY_EXCEPTIONS_FROM_TARGET is exactly 1 does the gate read the TARGET's exceptions file
# instead; policy.yml sets it for a same-repo dev into main release PR only, and the gate then prints each
# line that the target has and the gate lacks.
#
# scripts/policy-gate-selftest.sh shows the property: a target that edits the rules, the ignore list, the
# scripts, the exceptions file or the workflow still fails on a violation.
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <gate-root> <target-root>" >&2
  exit 2
fi

GATE_ROOT=$(CDPATH='' cd -- "$1" && pwd -P)
TARGET_ROOT=$(CDPATH='' cd -- "$2" && pwd -P)

if [ "$GATE_ROOT" = "$TARGET_ROOT" ]; then
  echo "The gate root and the target root are the same folder ($GATE_ROOT). The gate edits the target's .semgrepignore files, so give it a separate checkout of the code under test." >&2
  exit 2
fi

for tool in semgrep conftest python3; do
  if ! command -v "$tool" > /dev/null 2>&1; then
    echo "$tool is not on PATH." >&2
    exit 127
  fi
done

GATE_SEMGREP_RULES="$GATE_ROOT/.policy-as-code/.semgrep"
GATE_EXCEPTIONS_FILE="$GATE_ROOT/.policy-as-code/semgrep-exceptions.txt"
TARGET_EXCEPTIONS_FILE="$TARGET_ROOT/.policy-as-code/semgrep-exceptions.txt"

# Track the worst exit code instead of stopping at the first failure, so one failing step does not
# hide the state of the others.
WORST_STATUS=0

echo "--- semgrep rule tests (gate rules)"
semgrep test "$GATE_SEMGREP_RULES" || WORST_STATUS=1

# A folder entry in the ignore list (node_modules/, dist/, ...) skips every file under a folder of that
# name at any depth. Those folders hold only installed or built files, never tracked ones, so a file in
# the target under such a folder is a file the scan would silently skip: fail on it
# (agency-orchestrator#80). The target is a fresh checkout and nothing is installed or built in it, so
# every file in it is tracked; `find` works without a .git folder, which the self-test's copies lack.
echo "--- no file under a folder that the gate's ignore list skips"
while IFS= read -r ignore_line; do
  case "$ignore_line" in
    ''|'#'*) continue ;;
    */) ;;
    *) continue ;;
  esac
  ignored_folder_name=${ignore_line%/}
  # .git/ holds git's own data, never a tracked file.
  if [ "$ignored_folder_name" = ".git" ]; then
    continue
  fi
  hidden_files=$(find "$TARGET_ROOT" -path "$TARGET_ROOT/.git" -prune -o -type d -name "$ignored_folder_name" -exec find {} -type f \; | head -n 5)
  if [ -n "$hidden_files" ]; then
    echo "Files under an ignored folder ($ignore_line), which semgrep would not scan:" >&2
    echo "$hidden_files" >&2
    WORST_STATUS=1
  fi
done < "$GATE_ROOT/.semgrepignore"

# A symlink or a Yarn PnP manifest (.pnp.cjs, .pnp.loader.mjs, ...) maps a scanned path or a package name
# to any file, so `import "./link/x"` in src/ can reach a fixture that the scan skips without naming it
# (Jason-Hulme/doubleyoup#772). The repo tracks neither, so the gate refuses both.
echo "--- no symlink and no Yarn PnP manifest in the target"
linked_files=$(find "$TARGET_ROOT" -path "$TARGET_ROOT/.git" -prune -o \( -type l -o -name '.pnp.*' \) -print | head -n 5)
if [ -n "$linked_files" ]; then
  echo "Symlinks or Yarn PnP manifests, which can map a scanned path to a file the scan skips:" >&2
  echo "$linked_files" >&2
  WORST_STATUS=1
fi

# The scan reads the GATE's ignore list only. semgrep reads every .semgrepignore under the project root
# (nested ones too), so each one in the target is removed, then the gate's is put at the target's root.
echo "--- semgrep scan (gate rules and gate ignore list, against the target)"
find "$TARGET_ROOT" -name .semgrepignore -exec rm -f -- {} +
cp -- "$GATE_ROOT/.semgrepignore" "$TARGET_ROOT/.semgrepignore"
# --timeout 0 and --max-target-bytes 0: a per-file timeout, or a file over semgrep's 1 MB default, skips
# that file and still exits 0, which would let a violation through a gate that looks green.
# --no-git-ignore: in a git folder, semgrep also skips the untracked files that the target's own
# .gitignore names, and a PR can edit that file. The gate's .semgrepignore is the only ignore list
# (agency-orchestrator#80).
# --disable-nosem: an inline nosemgrep comment is text in the code under test, so a PR could hide its own
# finding with one (Jason-Hulme/doubleyoup#1301). Every finding is reported, and
# semgrep-findings-check.py passes only those that the exceptions file names.
# No --strict: the scan of this repo's own code reports a parse error today (a partial parse of a test
# file), so the findings check prints each semgrep error as a warning instead of failing on it.
SEMGREP_REPORT=$(mktemp)
trap 'rm -f -- "$SEMGREP_REPORT"' EXIT
semgrep_status=0
(cd "$TARGET_ROOT" && semgrep scan --config "$GATE_SEMGREP_RULES" --error --disable-nosem --metrics=off --timeout 0 --max-target-bytes 0 --no-git-ignore --json-output="$SEMGREP_REPORT") || semgrep_status=$?
# With --error, exit 1 means "findings": the excepted ones are always there, so the findings check below
# decides. Any other non-zero exit is a semgrep failure (a bad rule, a crash).
if [ "$semgrep_status" -ne 0 ] && [ "$semgrep_status" -ne 1 ]; then
  echo "The semgrep run of the target exited $semgrep_status: it could not check every file (see the errors above)." >&2
  WORST_STATUS=1
fi

# The exception lines of a file: comments, blank lines and extra spaces removed.
exception_lines() {
  if [ ! -f "$1" ]; then
    return 0
  fi
  sed -e 's/#.*//' -e 's/[[:space:]][[:space:]]*/ /g' -e 's/^ //' -e 's/ $//' -- "$1" | grep -v '^$' || true
}

# The default source is the gate's file. Only the exact value 1 reads the target's file: policy.yml sets it
# for a same-repo dev into main PR, whose exception lines each passed a policy review on dev already.
EXCEPTIONS_FILE="$GATE_EXCEPTIONS_FILE"
if [ "${POLICY_EXCEPTIONS_FROM_TARGET:-0}" = "1" ]; then
  EXCEPTIONS_FILE="$TARGET_EXCEPTIONS_FILE"
  echo "--- exceptions new in this release (in the target's exceptions file, not in the gate's)"
  if [ -f "$TARGET_EXCEPTIONS_FILE" ]; then
    GATE_EXCEPTION_LINES=$(mktemp)
    trap 'rm -f -- "$SEMGREP_REPORT" "$GATE_EXCEPTION_LINES"' EXIT
    exception_lines "$GATE_EXCEPTIONS_FILE" > "$GATE_EXCEPTION_LINES"
    # Counted, not a set: one line covers one finding, so a second copy of a gate line is new too.
    exception_lines "$TARGET_EXCEPTIONS_FILE" | awk '
      FILENAME == ARGV[1] { gate_count[$0]++; next }
      { if (gate_count[$0] > 0) { gate_count[$0]-- } else { print } }
    ' "$GATE_EXCEPTION_LINES" -
  fi
fi
if [ -f "$EXCEPTIONS_FILE" ]; then
  python3 "$GATE_ROOT/.policy-as-code/semgrep-findings-check.py" "$EXCEPTIONS_FILE" "$TARGET_ROOT" "$SEMGREP_REPORT" || WORST_STATUS=1
else
  echo "The exceptions file $EXCEPTIONS_FILE is missing, so the semgrep result is unknown." >&2
  WORST_STATUS=1
fi

# conftest reads a conftest.toml from its working directory, so it runs from the gate root.
echo "--- conftest policy unit tests (gate policies)"
(cd "$GATE_ROOT" && sh scripts/conftest.sh verify) || WORST_STATUS=1

echo "--- conftest policies (gate policies, against the target's workflows and actions)"
(cd "$GATE_ROOT" && POLICY_TARGET_ROOT="$TARGET_ROOT" sh scripts/conftest.sh) || WORST_STATUS=1

exit "$WORST_STATUS"
