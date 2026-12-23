#!/usr/bin/env python3
"""Fail when a passing test printed a skip marker.

Rust's test harness has no runtime "skipped" result, so a test that returns early because a
tool is missing reports success. Tests skip through `require_or_skip` (tests/support/require.rs),
which prints a line starting with `[SKIP] `; the older live-PostgreSQL sites print a line
starting with `SKIPPING `, and other older sites `SKIPPED` or `Skipping `. These are the same
markers tests/no_silent_skip_lint.rs looks for in the test sources. This script reads a nextest
JUnit report written with `store-success-output = true` (the `ci` profile in
.config/nextest.toml) and exits 1 if any passing test case printed such a line on stdout or
stderr.

It only finds tests that print a marker. A test that returns early without printing one is not
detected here; the source lint in tests/no_silent_skip_lint.rs covers the known probe sites.

Usage: check_no_silent_skips.py <junit.xml> [<junit2.xml> ...] [--min-testcases N]
Exit status: 0 clean, 1 a passing test printed a skip marker or the report is too small,
2 a report is missing or unreadable.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET

# A marker counts only at the start of a line, so unrelated log text that merely contains the
# word does not fail the run.
SKIP_LINE = re.compile(r"^[ \t]*(\[SKIP\] |SKIPP(ING|ED)\b|Skipping )", re.MULTILINE)
DEFAULT_MIN_TESTCASES = 1


def testcase_outcome(case: ET.Element) -> str:
    if case.find("failure") is not None or case.find("error") is not None:
        return "failed"
    if case.find("skipped") is not None:
        return "skipped"
    return "passed"


def captured_output(case: ET.Element) -> str:
    parts = []
    for tag in ("system-out", "system-err"):
        for node in case.iter(tag):
            if node.text:
                parts.append(node.text)
    return "\n".join(parts)


def scan(path: str) -> tuple[int, int, list[tuple[str, str]]]:
    """Returns (testcases, passed, [(test name, first marker line)])."""
    root = ET.parse(path).getroot()
    total = 0
    passed = 0
    offenders: list[tuple[str, str]] = []
    for case in root.iter("testcase"):
        total += 1
        if testcase_outcome(case) != "passed":
            continue
        passed += 1
        match = SKIP_LINE.search(captured_output(case))
        if match:
            line_end = match.string.find("\n", match.start())
            line = match.string[match.start() : line_end if line_end >= 0 else None].strip()
            name = f"{case.get('classname', '')} {case.get('name', '')}".strip()
            offenders.append((name, line))
    return total, passed, offenders


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("junit", nargs="+", help="one or more nextest JUnit reports")
    parser.add_argument(
        "--min-testcases",
        type=int,
        default=DEFAULT_MIN_TESTCASES,
        help="fail when the reports hold fewer combined test cases than this",
    )
    args = parser.parse_args(argv)
    total = 0
    passed = 0
    offenders: list[tuple[str, str]] = []
    for path in args.junit:
        try:
            file_total, file_passed, file_offenders = scan(path)
        except (OSError, ET.ParseError) as exc:
            print(f"ERROR: cannot read JUnit report {path}: {exc}", file=sys.stderr)
            return 2
        total += file_total
        passed += file_passed
        offenders.extend(file_offenders)
    if total < args.min_testcases:
        subject = args.junit[0] if len(args.junit) == 1 else f"{len(args.junit)} JUnit reports"
        print(
            f"ERROR: {subject} holds {total} test cases, fewer than --min-testcases "
            f"{args.min_testcases}; the run or the report is incomplete",
            file=sys.stderr,
        )
        return 1
    if offenders:
        for name, line in offenders:
            print(f"ERROR: passing test {name} printed a skip marker: {line}", file=sys.stderr)
        print(
            f"ERROR: {len(offenders)} passing test(s) skipped their subject. Install the missing "
            "tool in this job, or mark the test #[ignore = \"reason\"] and run it in the job "
            "that has the tool.",
            file=sys.stderr,
        )
        return 1
    suffix = f" across {len(args.junit)} reports" if len(args.junit) > 1 else ""
    print(f"OK: {total} test cases, {passed} passed, none printed a skip marker{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
