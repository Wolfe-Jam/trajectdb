#!/usr/bin/env python3
"""Unit tests for scripts/ci/check_no_silent_skips.py (standard library only)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_no_silent_skips.py")


def testcase(name: str, *, out: str = "", err: str = "", outcome: str = "passed") -> str:
    body = ""
    if outcome == "failed":
        body += '<failure type="test failure">assertion failed</failure>'
    elif outcome == "skipped":
        body += "<skipped/>"
    if out:
        body += f"<system-out><![CDATA[{out}]]></system-out>"
    if err:
        body += f"<system-err><![CDATA[{err}]]></system-err>"
    return f'<testcase name="{name}" classname="suite_platform">{body}</testcase>'


def report(*cases: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<testsuites name="nextest-run"><testsuite name="suite_platform" tests="{len(cases)}">'
        + "".join(cases)
        + "</testsuite></testsuites>\n"
    )


class CheckNoSilentSkipsTest(unittest.TestCase):
    def run_check(self, xml: str | None, *extra: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "junit.xml")
            if xml is not None:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(xml)
            return subprocess.run(
                [sys.executable, SCRIPT, path, *extra],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_clean_report_passes(self) -> None:
        result = self.run_check(
            report(
                testcase("a::ok", out="running query\nrows=3\n"),
                testcase("b::ok", err="warning: slow query\n"),
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK: 2 test cases, 2 passed", result.stdout)

    def test_passed_test_with_skip_helper_line_fails(self) -> None:
        result = self.run_check(
            report(
                testcase("a::ok"),
                testcase("b::duckdb", err="[SKIP] duckdb: python3 duckdb module is missing\n"),
            )
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("passing test suite_platform b::duckdb printed a skip marker", result.stderr)
        self.assertIn("[SKIP] duckdb", result.stderr)

    def test_passed_test_with_live_pg_skip_line_fails(self) -> None:
        result = self.run_check(
            report(testcase("c::pg", out="setup\nSKIPPING test_x: local postgres unavailable\n"))
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("SKIPPING test_x", result.stderr)

    def test_passed_test_with_skipped_or_skipping_line_fails(self) -> None:
        for name, err, expected in (
            ("i::root", "SKIPPED test_y: running as root\n", "SKIPPED test_y"),
            ("j::docs", "  SKIPPED: the Go examples need go\n", "SKIPPED: the Go examples"),
            ("k::tool", "Skipping the swift driver: swiftc not found\n", "Skipping the swift"),
        ):
            with self.subTest(name=name):
                result = self.run_check(report(testcase("a::ok"), testcase(name, err=err)))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(
                    f"passing test suite_platform {name} printed a skip marker", result.stderr
                )
                self.assertIn(expected, result.stderr)

    def test_words_that_only_start_with_a_marker_pass(self) -> None:
        result = self.run_check(report(testcase("l::ok", out="SKIPPEDNESS is not a marker\n")))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failed_and_ignored_tests_are_not_reported(self) -> None:
        result = self.run_check(
            report(
                testcase("d::failed", err="[SKIP] uv: not found\n", outcome="failed"),
                testcase("e::ignored", outcome="skipped"),
                testcase("f::ok"),
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3 test cases, 1 passed", result.stdout)

    def test_marker_must_start_a_line(self) -> None:
        result = self.run_check(
            report(testcase("g::ok", out="compaction: Skipping empty tile; see [SKIP] docs\n"))
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_too_few_testcases_fails(self) -> None:
        result = self.run_check(report(testcase("h::ok")), "--min-testcases", "5")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("fewer than --min-testcases 5", result.stderr)

    def test_missing_or_broken_report_is_an_error(self) -> None:
        self.assertEqual(self.run_check(None).returncode, 2)
        self.assertEqual(self.run_check("<testsuites><testsuite>").returncode, 2)

    def test_multiple_shard_reports_are_aggregated_and_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shard1 = os.path.join(tmp, "shard1.xml")
            shard2 = os.path.join(tmp, "shard2.xml")
            with open(shard1, "w", encoding="utf-8") as handle:
                handle.write(report(testcase("s1::a"), testcase("s1::b")))
            with open(shard2, "w", encoding="utf-8") as handle:
                handle.write(report(testcase("s2::c"), testcase("s2::d"), testcase("s2::e")))

            ok = subprocess.run(
                [sys.executable, SCRIPT, shard1, shard2, "--min-testcases", "5"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("OK: 5 test cases, 5 passed, none printed a skip marker across 2 reports", ok.stdout)

            too_small = subprocess.run(
                [sys.executable, SCRIPT, shard1, shard2, "--min-testcases", "6"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(too_small.returncode, 1, too_small.stdout)
            self.assertIn("fewer than --min-testcases 6", too_small.stderr)

            bad_shard = os.path.join(tmp, "shard3.xml")
            with open(bad_shard, "w", encoding="utf-8") as handle:
                handle.write(
                    report(testcase("s3::skip", err="[SKIP] duckdb: missing\n"))
                )
            failed = subprocess.run(
                [sys.executable, SCRIPT, shard1, shard2, bad_shard, "--min-testcases", "5"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(failed.returncode, 1, failed.stdout)
            self.assertIn("s3::skip printed a skip marker", failed.stderr)

            missing = subprocess.run(
                [sys.executable, SCRIPT, shard1, os.path.join(tmp, "missing.xml")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing.returncode, 2, missing.stdout)


if __name__ == "__main__":
    unittest.main()
