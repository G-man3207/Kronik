import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CARGO = f"""#!{sys.executable}
import os, sys
if "--no-run" in sys.argv:
    sys.exit(0)
assert os.environ["KRONIK_TEST_S3"] == "require"
binary = sys.argv[sys.argv.index("--test") + 1]
results = os.environ["BLOBS"].split() if binary == "blobs" else ["ok"]
print(f"running {{len(results)}} tests")
for i, result in enumerate(results):
    print(f"test {{binary}}_{{i}}_s3 ... {{result}}")
failed = results.count("FAILED")
print(f"test result: {{'FAILED' if failed else 'ok'}}. {{results.count('ok')}} passed; "
      f"{{failed}} failed; {{results.count('ignored')}} ignored; 0 measured; 4 filtered out")
sys.exit(101 if failed else 0)
"""


class S3Step(unittest.TestCase):
    def step(self, blobs="ok ok", *, docker=True, required=True):
        with tempfile.TemporaryDirectory() as directory:
            scripts = Path(directory) / "scripts"
            scripts.mkdir()
            shutil.copy(ROOT / "scripts/ci.sh", scripts)
            for name, body in (("cargo", CARGO), ("docker", f"#!/bin/sh\nexit {int(not docker)}\n"),
                               ("s3.sh", '#!/bin/sh\nexec "$@"\n')):
                (scripts / name).write_text(body)
                (scripts / name).chmod(0o755)
            env = dict(os.environ, PATH=f"{scripts}{os.pathsep}{os.environ['PATH']}", TMPDIR=directory,
                       KRONIK_TEST_S3="require" if required else "", BLOBS=blobs)
            return subprocess.run([scripts / "ci.sh", "s3"], env=env, capture_output=True,
                                  text=True, timeout=30, check=False)

    def test_all_selected_tests_pass_with_unrelated_tests_filtered_out(self):
        run = self.step(required=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("2 passed", run.stdout)

    def test_other_passes_cannot_cover_for_ignored_or_absent_tests(self):
        for results in ("ok ignored", ""):
            with self.subTest(results=results):
                run = self.step(results)
                self.assertNotEqual(run.returncode, 0, run.stdout)
                self.assertIn("kronik-ship --test blobs", run.stderr)

    def test_a_failed_test_fails_the_step(self):
        run = self.step("ok FAILED")
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertIn("1 failed", run.stdout)

    def test_unavailable_docker_only_skips_when_optional(self):
        local = self.step(docker=False, required=False)
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertIn("skipped:", local.stdout)
        required = self.step(docker=False)
        self.assertNotEqual(required.returncode, 0, required.stdout)
        self.assertIn("KRONIK_TEST_S3=require", required.stderr)


if __name__ == "__main__":
    unittest.main()
