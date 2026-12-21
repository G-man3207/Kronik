"""scripts/cargo-test-ran.sh fails when its test-name filter ran no test (#1919).

`cargo test` with a filter that matches nothing exits 0, so a renamed or
ignored root test would leave `ci.sh foreign` green without running it. The
cargo here is a stand-in that filters its test names by substring, as libtest
does, and records its arguments.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CARGO = f"""#!{sys.executable}
import os, sys
names = ["sys::tests::a_launcher_mounts_its_root", "supervisor::tests::a_new_actor_reclaims_its_cgroup"]
with open(os.environ["ARGS"], "w") as record:
    record.write("\\n".join(sys.argv[1:]))
ran = names if len(sys.argv) == 3 else [name for name in names if sys.argv[-1] in name]
print(f"running {{len(ran)}} tests")
for name in ran:
    print(f"test {{name}} ... {{os.environ['RESULT']}}")
print(f"test result: ok. {{len(ran)}} passed; 0 failed; {{len(names) - len(ran)}} filtered out")
sys.exit(int(os.environ["STATUS"]))
"""


class CargoTestRan(unittest.TestCase):
    def run_script(self, *args, result="ok", status=0):
        with tempfile.TemporaryDirectory() as directory:
            cargo = Path(directory) / "cargo"
            cargo.write_text(CARGO)
            cargo.chmod(0o755)
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                   "ARGS": str(Path(directory) / "args"), "RESULT": result, "STATUS": str(status)}
            run = subprocess.run(["bash", str(ROOT / "scripts/cargo-test-ran.sh"), *args],
                                 env=env, capture_output=True, text=True, timeout=60, check=False)
            record = Path(directory) / "args"
            return run, record.read_text().split("\n") if record.exists() else None

    def test_an_unfiltered_run_needs_a_passing_test(self):
        run, args = self.run_script()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(args, ["test", "--locked"])
        run, _ = self.run_script(result="ignored")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("no test ran", run.stderr)

    def test_a_filter_that_ran_a_test_passes_and_reaches_cargo_test(self):
        run, args = self.run_script("sys::tests", "-p", "kronik-foreign", "--lib")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(args, ["test", "--locked", "-p", "kronik-foreign", "--lib", "sys::tests"])
        self.assertIn("test sys::tests::a_launcher_mounts_its_root ... ok", run.stdout)
        run, args = self.run_script("supervisor::tests::a_new_actor_reclaims_its_cgroup",
                                    "-p", "kronik-foreign", "--lib", "--", "--test-threads=1")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(args, ["test", "--locked", "-p", "kronik-foreign", "--lib", "--",
                                "--test-threads=1", "supervisor::tests::a_new_actor_reclaims_its_cgroup"])

    def test_a_deliberately_wrong_filter_fails_and_names_the_test(self):
        run, _ = self.run_script("sys::tests::a_launcher_that_was_renamed", "-p", "kronik-foreign", "--lib")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("sys::tests::a_launcher_that_was_renamed", run.stderr)

    def test_an_ignored_test_did_not_run(self):
        run, _ = self.run_script("sys::tests", "-p", "kronik-foreign", "--lib", result="ignored")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("sys::tests", run.stderr)

    def test_a_failed_run_fails_although_a_test_passed(self):
        run, _ = self.run_script("sys::tests", "-p", "kronik-foreign", "--lib", status=101)
        self.assertIn("test sys::tests::a_launcher_mounts_its_root ... ok", run.stdout)
        self.assertNotEqual(run.returncode, 0)


if __name__ == "__main__":
    unittest.main()
