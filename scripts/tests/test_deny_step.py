import runpy
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DENY = runpy.run_path(str(ROOT / "scripts/check-deny.py"))
TEXT = (ROOT / "deny.toml").read_text()


class DenyStep(unittest.TestCase):
    def test_every_lockfile_covers_its_build_target(self):
        shared, hosts = DENY["shared_policy"](TEXT)
        projects = DENY["projects"](hosts)
        tracked = subprocess.check_output(["git", "ls-files", "*/Cargo.lock"], cwd=ROOT, text=True)
        self.assertEqual(set(projects), {Path(lock).parent for lock in tracked.splitlines()})
        for project, build in projects.items():
            with self.subTest(project=project):
                targets = tomllib.loads(DENY["project_policy"](shared, project, build))["graph"]["targets"]
                if project == Path("examples") or project.is_relative_to("tests/guests"):
                    self.assertIn("wasm32-wasip2", targets)
                if project.parent == Path("examples"):
                    toolchain = tomllib.loads((ROOT / project / "rust-toolchain.toml").read_text())
                    self.assertLessEqual(set(toolchain["toolchain"]["targets"]), set(targets))

    def test_host_exceptions_cannot_mask_an_example_dependency(self):
        host = tomllib.loads(TEXT)
        shared, hosts = DENY["shared_policy"](TEXT)
        host["advisories"].pop("ignore")
        host["bans"].pop("skip")
        for project, targets in DENY["projects"](hosts).items():
            with self.subTest(project=project):
                policy = tomllib.loads(DENY["project_policy"](shared, project, targets))
                if project == Path("tests/guests/test-actor"):
                    skip, = policy["bans"].pop("skip")
                    self.assertEqual(skip["crate"], "wit-bindgen@=0.57.1")
                    self.assertTrue(skip["reason"].strip())
                host["graph"]["targets"] = targets
                self.assertEqual(policy, host)

    def test_a_broad_or_unexplained_exception_is_rejected(self):
        skip = tomllib.loads(TEXT)["bans"]["skip"][0]
        for old, new in ((skip["crate"], "base64@=0.22"), (skip["reason"], "")):
            with self.subTest(old=old), self.assertRaisesRegex(SystemExit, "duplicate skip"):
                DENY["shared_policy"](TEXT.replace(old, new))


if __name__ == "__main__":
    unittest.main()
