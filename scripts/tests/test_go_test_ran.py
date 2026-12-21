"""scripts/go-test-ran.sh fails unless the Go tests it expects passed (#1956).

`go test -run` with a filter that matches nothing exits 0 with a warning, a
skipped test exits 0, and `go test ./...` exits 0 for a package without test
files, so a renamed, moved or skipped SDK test would leave `ci.sh sdks` green
without running it. The go here is a stand-in for one package with the tests
it is given: it matches `-run` as Go does, prints what `go test` prints, with
`-v` too, and records its arguments.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GO = f"#!{sys.executable}\n" + r"""
import os, re, sys
with open(os.environ["ARGS"], "w") as record:
    record.write("\n".join(sys.argv[1:]))
names = os.environ["TESTS"].split()
if not names:
    print("?   \tkronik.dev/sdk\t[no test files]")
    sys.exit(0)
args = sys.argv[2:]
verbose = "-v" in args
pattern = args[args.index("-run") + 1] if "-run" in args else ""
ran = [name for name in names if re.search(pattern, name)]
failed = False
for name in ran:
    result, log = "PASS", ""
    if name in os.environ["FAIL"].split():
        result, log, failed = "FAIL", "status 500", True
    elif name in os.environ["SKIP"].split():
        result, log = "SKIP", "no host"
    if verbose:
        print(f"=== RUN   {name}")
        if log:
            print(f"    sdk_test.go:12: {log}")
        print(f"--- {result}: {name} (0.00s)")
    elif result == "FAIL":
        print(f"--- FAIL: {name} (0.00s)\n    sdk_test.go:12: {log}")
if failed:
    print("FAIL\nFAIL\tkronik.dev/sdk\t0.004s\nFAIL")
    sys.exit(1)
if verbose:
    if not ran:
        print("testing: warning: no tests to run")
    print("PASS")
print("ok  \tkronik.dev/sdk\t0.004s" + ("" if ran else " [no tests to run]"))
"""
SDK = "TestABlobBodyLargerThanAnIntFails TestBlobsInAnActor TestBlobsInAnActorUnderAQuota TestBlobHoldsAndMessages"
HOST = "TestBlobsInAnActor|TestBlobHoldsAndMessages"


class GoTestRan(unittest.TestCase):
    def run_script(self, *args, tests=SDK, skip="", fail=""):
        with tempfile.TemporaryDirectory() as directory:
            go = Path(directory) / "go"
            go.write_text(GO)
            go.chmod(0o755)
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                   "ARGS": str(Path(directory) / "args"), "TESTS": tests, "SKIP": skip, "FAIL": fail}
            run = subprocess.run(["bash", str(ROOT / "scripts/go-test-ran.sh"), *args],
                                 env=env, capture_output=True, text=True, timeout=60)
            record = Path(directory) / "args"
            return run, record.read_text().split("\n") if record.exists() else None

    def test_named_tests_run_verbose_and_anchored_and_pass(self):
        run, args = self.run_script("-run", HOST, "-tags", "kronikhost", ".")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(args, ["test", "-v", "-count=1", "-run", f"^({HOST})$", "-tags", "kronikhost", "."])
        self.assertIn("--- PASS: TestBlobHoldsAndMessages (0.00s)", run.stdout)
        self.assertNotIn("TestBlobsInAnActorUnderAQuota", run.stdout)

    def test_an_unmatched_filter_fails_and_names_the_test(self):
        run, _ = self.run_script("-run", "TestABlobBodyLargerThanAnIntFailz", ".")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("TestABlobBodyLargerThanAnIntFailz", run.stderr)
        run, _ = self.run_script("-run", "TestBlobsInAnActor|TestARenamedHostTest", "-tags", "kronikhost", ".")
        self.assertIn("--- PASS: TestBlobsInAnActor (0.00s)", run.stdout)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("TestARenamedHostTest", run.stderr)

    def test_a_skipped_test_fails(self):
        run, _ = self.run_script("-run", HOST, ".", skip="TestBlobHoldsAndMessages")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("TestBlobHoldsAndMessages", run.stderr)
        run, _ = self.run_script("./...", tests="TestEachCounterCountsItsIncrements TestTheHostAnswers",
                                 skip="TestTheHostAnswers")
        self.assertIn("--- PASS: TestEachCounterCountsItsIncrements (0.00s)", run.stdout)
        self.assertNotEqual(run.returncode, 0)

    def test_a_failed_run_fails_although_a_test_passed(self):
        run, _ = self.run_script("./...", tests="TestEachCounterCountsItsIncrements TestTheHostAnswers",
                                 fail="TestTheHostAnswers")
        self.assertIn("--- PASS: TestEachCounterCountsItsIncrements (0.00s)", run.stdout)
        self.assertNotEqual(run.returncode, 0)

    def test_a_run_of_every_test_needs_one_that_passed(self):
        run, args = self.run_script("./...", tests="TestEachCounterCountsItsIncrements")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(args, ["test", "-v", "-count=1", "./..."])
        run, _ = self.run_script("./...", tests="")
        self.assertNotEqual(run.returncode, 0)


if __name__ == "__main__":
    unittest.main()
