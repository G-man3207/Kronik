"""scripts/unittest-ran.sh fails unless a unittest discovery ran a test and
skipped none (#1956).

A skipped test exits 0, and before Python 3.12 so does a discovery that finds
no test (`Ran 0 tests`, `OK`), so a moved test directory or a skip would
leave `ci.sh sdks` green without running the SDKs' Python tests. The
discoveries here are real; a stand-in python3 prints what Python 3.11
prints for one that finds nothing, or a summary and then a crash.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PASSING = """\
import unittest
class Counter(unittest.TestCase):
    def test_counts(self): pass
    def test_resets(self): pass
"""


def python3(ran, status=0):
    """A stand-in python3 that prints the summary of a run of `ran` tests that
    passed, as unittest does, and exits with `status`."""
    summary = "\n" + "-" * 70 + f"\nRan {ran} tests in 0.000s\n\nOK\n"
    return f"#!{sys.executable}\nimport sys\nsys.stderr.write({summary!r})\nsys.exit({status})\n"


class UnittestRan(unittest.TestCase):
    def run_script(self, tests, python=None):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "tests").mkdir()
            if tests:
                (Path(directory) / "tests/test_counter.py").write_text(tests)
            env = dict(os.environ)
            if python:
                (Path(directory) / "python3").write_text(python)
                (Path(directory) / "python3").chmod(0o755)
                env["PATH"] = f"{directory}:{env['PATH']}"
            return subprocess.run(["bash", str(ROOT / "scripts/unittest-ran.sh"), "-s", "tests"],
                                  cwd=directory, env=env, capture_output=True, text=True, timeout=60)

    def test_a_discovery_that_ran_its_tests_passes(self):
        run = self.run_script(PASSING)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("Ran 2 tests", run.stdout)

    def test_a_discovery_that_found_no_test_fails(self):
        run = self.run_script("")
        self.assertNotEqual(run.returncode, 0)
        run = self.run_script("", python=python3(0))
        self.assertIn("Ran 0 tests", run.stdout)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("-s tests", run.stderr)

    def test_a_skipped_test_fails(self):
        run = self.run_script(PASSING + "    @unittest.skip('no host')\n    def test_hosts(self): pass\n")
        self.assertIn("OK (skipped=1)", run.stdout)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("-s tests", run.stderr)

    def test_a_failed_test_fails(self):
        run = self.run_script(PASSING + "    def test_fails(self): self.fail('boom')\n")
        self.assertIn("FAILED (failures=1)", run.stdout)
        self.assertNotEqual(run.returncode, 0)
        run = self.run_script("", python=python3(2, status=134))
        self.assertIn("Ran 2 tests", run.stdout)
        self.assertNotEqual(run.returncode, 0)


if __name__ == "__main__":
    unittest.main()
