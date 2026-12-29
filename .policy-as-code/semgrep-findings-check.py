#!/usr/bin/env python3
"""Decide the policy gate's semgrep result from the JSON report of the target's scan.

Usage: semgrep-findings-check.py <exceptions-file> <target-root> <semgrep-json-report>

The gate scans the target with --disable-nosem, so an inline `nosemgrep` comment in the code under test
cannot hide a finding (Jason-Hulme/doubleyoup#1301, the docker design of hub#565 lead 2). A reviewed
exception lives in the GATE's exceptions file instead, which comes from the base branch. Each line there
holds:

    <rule id> <repo-relative path> <sha256 of the matched text>

and covers exactly one finding of that rule, in that file, with exactly that matched text. A PR that
copies an excepted line to another file, adds a second copy, or edits the matched text gets a finding
that no exception covers, and the gate fails.

An error in the report (a file semgrep could not parse fully) is printed as a warning and does not fail
the check. The scan of this repo's own base code reports a parse error today, so the gate runs semgrep
without --strict; see scripts/policy-gate.sh.

On a finding with no exception it prints the exception line that would cover it, for the policy review.
"""

import collections
import hashlib
import json
import os
import sys


def read_exceptions(exceptions_path):
    """Returns a Counter of (rule id, path, sha256) keys: each entry covers one finding."""
    exceptions = collections.Counter()
    with open(exceptions_path, encoding="utf-8") as exceptions_file:
        for line_number, raw_line in enumerate(exceptions_file, start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            if len(fields) != 3:
                print(
                    f"{exceptions_path}:{line_number}: an exception needs three fields "
                    f"(rule id, path, sha256), got: {raw_line.strip()}",
                    file=sys.stderr,
                )
                sys.exit(1)
            exceptions[tuple(fields)] += 1
    return exceptions


def short_rule_id(check_id):
    # semgrep prefixes the rule id with the config folder path (for example
    # "policy-as-code..semgrep.dy-public-route-allowlist"). The rule ids have no dot, so the last part is
    # the id itself, whatever folder the gate was checked out to.
    return check_id.rsplit(".", 1)[-1]


def matched_text_hash(target_root, finding):
    # semgrep's start and end offsets count bytes of the file, so the slice is taken from the raw bytes.
    finding_path = os.path.join(target_root, finding["path"])
    with open(finding_path, "rb") as finding_file:
        content = finding_file.read()
    start_offset = finding["start"]["offset"]
    end_offset = finding["end"]["offset"]
    return hashlib.sha256(content[start_offset:end_offset]).hexdigest()


def print_error_warnings(report):
    for error in report.get("errors", []):
        error_path = error.get("path", "(no path)")
        error_type = error.get("type", "error")
        if isinstance(error_type, list) and error_type:
            error_type = error_type[0]
        error_message = str(error.get("message", "")).strip().splitlines()
        first_message_line = error_message[0] if error_message else ""
        print(
            f"warning: semgrep error, the rules did not check this file fully: {error_path}: {error_type}: {first_message_line}",
            file=sys.stderr,
        )


def main():
    if len(sys.argv) != 4:
        print("usage: semgrep-findings-check.py <exceptions-file> <target-root> <semgrep-json-report>", file=sys.stderr)
        return 2
    exceptions_path, target_root, report_path = sys.argv[1:]

    exceptions = read_exceptions(exceptions_path)

    try:
        with open(report_path, encoding="utf-8") as report_file:
            report = json.load(report_file)
    except (OSError, ValueError) as error:
        print(f"The semgrep report {report_path} is missing or not JSON ({error}), so the scan result is unknown.", file=sys.stderr)
        return 1

    print_error_warnings(report)

    failed = False
    unused_exceptions = collections.Counter(exceptions)
    for finding in report.get("results", []):
        rule_id = short_rule_id(finding["check_id"])
        finding_path = finding["path"]
        line_number = finding["start"]["line"]
        exception_key = (rule_id, finding_path, matched_text_hash(target_root, finding))
        if unused_exceptions[exception_key] > 0:
            unused_exceptions[exception_key] -= 1
            print(f"excepted (gate exceptions file): {rule_id} at {finding_path}:{line_number}")
            continue
        failed = True
        print(f"finding: {rule_id} at {finding_path}:{line_number}", file=sys.stderr)
        print("  an inline nosemgrep comment does not skip it. A reviewed exception in the gate's exceptions file would read:", file=sys.stderr)
        print(f"  {' '.join(exception_key)}", file=sys.stderr)

    for exception_key, remaining in unused_exceptions.items():
        if remaining > 0:
            print(f"note: exception not used ({remaining}x): {' '.join(exception_key)}")

    if failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
