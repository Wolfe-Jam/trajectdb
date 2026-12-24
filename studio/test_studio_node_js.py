#!/usr/bin/env python3
"""Run Studio's Node-only JavaScript regression tests with the other studio unittests (TRA-353).

The sdk-e2e job in hosted CI runs Studio's Python tests with
`python3 -m unittest discover -s studio -p 'test_*.py'`. That command does not run
studio/tests_js/*.mjs files, so one runs there only when a test like this one starts it.
The scripts listed here need just the `node` binary: no browser and no npm packages. Browser
tests such as test_studio_json_bigint.mjs need Chrome and are not listed; the studio-browser job in
.github/workflows/ci.yml runs that one.

Without `node` the test fails when the CI environment variable is set and is skipped otherwise.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import unittest
from pathlib import Path

STUDIO = Path(__file__).resolve().parent
NODE_ONLY_TESTS = (
    "test_studio_int64_precision.mjs",
    "test_studio_duplicate_columns_json.mjs",
    "test_studio_bigint_marker_strings.mjs",
)


class TestStudioNodeOnlyJs(unittest.TestCase):
    def test_node_only_regressions_pass(self) -> None:
        node = shutil.which("node")
        if node is None:
            if os.environ.get("CI"):
                self.fail("node is required in CI to run the studio/tests_js regressions")
            self.skipTest("node not found on PATH")
        for name in NODE_ONLY_TESTS:
            script = STUDIO / "tests_js" / name
            with self.subTest(script=name):
                self.assertTrue(script.is_file(), f"missing {script}")
                proc = subprocess.run(
                    [node, str(script)],
                    cwd=STUDIO.parent,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"{name} exited {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
                )
                self.assertIn(f"{name}: PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
