#!/usr/bin/env sh
#
# Conftest (OPA/Rego) policy checks for agency-orchestrator.doubleyoup.com's structured config.
#
# Semgrep reads source code; conftest reads config documents. The split is deliberate: a rule
# belongs here when its target is a workflow, and in .policy-as-code/.semgrep when its target is
# TypeScript.
#
# Each target set gets its own policy directory and its own invocation, because every policy uses
# `package main` and would otherwise be applied to every document. This repo has one target set
# today (the GitHub workflows); a second one gets its own `run_policy_dir` line here, not a
# second glob in the existing call.
#
# Usage:
#   scripts/conftest.sh                 check every target (the default)
#   scripts/conftest.sh verify          run the Rego unit tests instead
#   scripts/conftest.sh test --no-color plain output
#
# POLICY_TARGET_ROOT=<folder> reads the targets from another checkout. The policies always come from this
# script's own repo. scripts/policy-gate.sh uses it to check a PR's files with the base branch's policies.
#
# conftest exits non-zero on a `deny`. A `warn` is advisory and does not fail the run unless you
# pass --fail-on-warn.
#
# Install conftest with (CI pins the same version and checks the tarball's sha256):
#   V=0.69.0
#   curl -sSL -O "https://github.com/open-policy-agent/conftest/releases/download/v${V}/conftest_${V}_Linux_x86_64.tar.gz"
#   tar -xzf "conftest_${V}_Linux_x86_64.tar.gz" conftest && install -m 0755 conftest ~/.local/bin/conftest
set -eu

# Run from the repo root so every policy and target path below is repo-relative.
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR/.."

if ! command -v conftest > /dev/null 2>&1; then
  echo "conftest is not on PATH. See the install command in this script's header." >&2
  exit 127
fi

POLICY_ROOT=.policy-as-code/.conftest
TARGET_ROOT=${POLICY_TARGET_ROOT:-.}

MODE="test"
if [ "$#" -gt 0 ]; then
  case "$1" in
    test|verify)
      MODE=$1
      shift
      ;;
  esac
fi

# Track the worst exit code instead of stopping at the first failure, so one bad document does
# not hide the state of the others.
WORST_STATUS=0

run_policy_dir() {
  policy_dir=$1
  shift

  if [ "$MODE" = "verify" ]; then
    echo "--- verify $policy_dir"
    conftest verify --policy "$policy_dir" "$@" || WORST_STATUS=$?
    return 0
  fi

  echo "--- test $policy_dir"
  conftest test --policy "$policy_dir" "$@" || WORST_STATUS=$?
}

if [ "$MODE" = "verify" ]; then
  run_policy_dir "$POLICY_ROOT/workflows" "$@"
else
  # EVERY workflow, not one named file. The policy exists to catch a job that declares no
  # `permissions:`, interpolates a github.event value into a `run:` script, or runs an action
  # that is not pinned to a commit SHA — and a workflow nobody remembered to list here is
  # exactly the one that would carry it. Found by name so a new workflow is covered the day it is
  # added.
  #
  # GitHub runs both `.yml` and `.yaml` files in the workflows folder (not its subfolders), so both are
  # collected. Every local composite action is collected too (hub#495 rule gap A2): it runs with the
  # token of the job that calls it, so its steps need the same checks. A step can call a local action at
  # ANY path (`uses: ./tools/deploy`), not only .github/actions/<name>/, so every action.yml and
  # action.yaml in the tree is collected (agency-orchestrator#80). .git and node_modules are skipped.
  workflow_find() {
    (
      cd "$TARGET_ROOT" || exit 1
      if [ -d .github/workflows ]; then
        find .github/workflows -mindepth 1 -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) "$@"
      fi
      find . \( -name .git -o -name node_modules \) -prune -o -type f \( -name action.yml -o -name action.yaml \) "$@"
    )
  }

  # The names are read one per line with globbing off, and each one is passed to conftest as its own
  # quoted argument, so a name can neither expand nor split into other paths (agency-orchestrator#80).
  # A path with whitespace is refused first: a newline inside a name would split it into two paths
  # that do not exist, and the file would drop out of the check without a word.
  set -f
  if [ -n "$(workflow_find -path '*[[:space:]]*' -print)" ]; then
    echo "Refusing to run: a workflow or action file name under $TARGET_ROOT holds whitespace, which would split it into other paths." >&2
    exit 1
  fi
  workflow_list=$(workflow_find -print | LC_ALL=C sort -u)

  workflow_file_count=0
  saved_ifs=$IFS
  IFS='
'
  for relative_path in $workflow_list; do
    # The caller's own arguments stay first in "$@"; each file goes after them.
    set -- "$@" "$TARGET_ROOT/${relative_path#./}"
    workflow_file_count=$((workflow_file_count + 1))
  done
  IFS=$saved_ifs
  set +f

  if [ "$workflow_file_count" -eq 0 ]; then
    echo "No workflow files found in $TARGET_ROOT/.github/workflows." >&2
    exit 1
  fi

  run_policy_dir "$POLICY_ROOT/workflows" "$@"
fi

exit "$WORST_STATUS"
