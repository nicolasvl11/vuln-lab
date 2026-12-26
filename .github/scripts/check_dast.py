#!/usr/bin/env python3
"""Checks a DAST run against what the given VULN_MODE should produce.

Usage: check_dast.py <vulnerable|secure> <report.json> <console-status.log>

The JSON report lists findings only, so a probe that crashed looks the same as a
clean one. The status log (stderr of a console-format run) has one line per probe:
[FOUND], [ok], [skipped] or [error].
"""
import json
import re
import sys

EXPECTED_PROBES = {
    "DAST-SQLI", "DAST-CMD", "DAST-PATH", "DAST-IDOR",
    "DAST-XSS", "DAST-DESER", "DAST-MISCONFIG", "DAST-JWT",
}
STATUS_LINE = re.compile(r"^\s*\[(\w+)\]\s+(DAST-[A-Z]+)")


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[1] not in ("vulnerable", "secure"):
        print(__doc__, file=sys.stderr)
        return 2
    mode, report_path, log_path = sys.argv[1:]

    with open(report_path, encoding="utf-8") as f:
        found = {finding["rule_id"] for finding in json.load(f)["findings"]}
    with open(log_path, encoding="utf-8") as f:
        statuses = {m[2]: m[1] for m in map(STATUS_LINE.match, f) if m}

    expected_found = EXPECTED_PROBES if mode == "vulnerable" else set()
    expected_status = "FOUND" if mode == "vulnerable" else "ok"

    problems = [f"{p}: missing from the JSON report" for p in sorted(expected_found - found)]
    problems += [f"{p}: unexpected finding in the JSON report" for p in sorted(found - expected_found)]
    for probe in sorted(EXPECTED_PROBES | statuses.keys()):
        status = statuses.get(probe, "not run")
        if probe not in EXPECTED_PROBES or status != expected_status:
            problems.append(f"{probe}: status is '{status}', expected '{expected_status}'")

    if problems:
        print(f"DAST check failed in {mode} mode:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"DAST check passed in {mode} mode: "
          f"{len(statuses)} probes ran, {len(found)} reported a finding.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
