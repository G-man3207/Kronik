"""What a demo deletes before it starts (#2072, ADR 0209).

Each demo makes its work directory with demo_workdir of scripts/lib.sh. It
deletes an existing directory only if a demo made it or if the operator sets
KRONIK_DEMO_RESET=1. It always refuses /, a directory right below it, $HOME,
the checkout and a directory that holds one of them.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

LIB = Path(__file__).resolve().parents[2] / "scripts/lib.sh"


class DemoWorkdir(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home"
        self.checkout = self.home / "src/kronik"
        self.checkout.mkdir(parents=True)
        (self.checkout / "README.md").write_text("mine\n")
        self.shims = self.root / "shims"
        self.shims.mkdir()
        for command in ("rm", "rmdir", "umount", "mkdir", "touch"):
            shim = self.shims / command
            shim.write_text(f'#!/bin/sh\necho "{command} $*" >>"{self.root}/called"\nexit 1\n')
            shim.chmod(0o755)

    def workdir(self, path, reset=False, shimmed=False):
        path_variable = os.environ["PATH"]
        env = {"PATH": f"{self.shims}:{path_variable}" if shimmed else path_variable, "HOME": str(self.home)}
        if reset:
            env["KRONIK_DEMO_RESET"] = "1"
        return subprocess.run(["bash", "-c", 'set -euo pipefail; . "$0"; demo_workdir "$1"', str(LIB), str(path)],
                              cwd=self.checkout, env=env, capture_output=True, text=True)

    def test_a_new_directory_is_made_and_marked_as_the_demos(self):
        work = self.root / "work"
        result = self.workdir(work)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(p.name for p in work.iterdir()), [".kronik-demo"])
        self.assertNotIn("removing", result.stderr)

    def test_a_directory_that_a_demo_made_is_emptied_after_naming_it(self):
        work = self.root / "work"
        self.assertEqual(self.workdir(work).returncode, 0)
        (work / "serve.log").write_text("earlier run\n")
        result = self.workdir(work)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"removing {work}", result.stderr)
        self.assertEqual(sorted(p.name for p in work.iterdir()), [".kronik-demo"])

    def test_another_directory_is_kept_unless_the_operator_resets_it(self):
        for existing in ("project", "empty"):
            with self.subTest(existing=existing):
                other = self.root / existing
                other.mkdir()
                if existing == "project":
                    (other / "notes.txt").write_text("keep me\n")
                kept = sorted(p.name for p in other.iterdir())
                refused = self.workdir(other)
                self.assertEqual(refused.returncode, 2)
                self.assertIn(f"refusing to delete {other}", refused.stderr)
                self.assertIn("KRONIK_DEMO_RESET=1", refused.stderr)
                self.assertEqual(sorted(p.name for p in other.iterdir()), kept)
                reset = self.workdir(other, reset=True)
                self.assertEqual(reset.returncode, 0, reset.stderr)
                self.assertIn(f"removing {other}", reset.stderr)
                self.assertEqual(sorted(p.name for p in other.iterdir()), [".kronik-demo"])

    def test_dangerous_paths_are_refused_even_with_a_reset(self):
        dangerous = ["/", "/var", "/var/..", self.home, self.home / "src", self.checkout, self.checkout / "..",
                     self.checkout / "demo/../.."]
        link = self.root / "link-to-home"
        link.symlink_to(self.home)
        dangerous.append(link)
        for path in dangerous:
            with self.subTest(path=str(path)):
                result = self.workdir(path, reset=True, shimmed=True)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("refusing work directory", result.stderr)
                self.assertFalse((self.root / "called").exists())
        self.assertEqual((self.checkout / "README.md").read_text(), "mine\n")

    def test_a_directory_inside_the_checkout_or_home_is_a_valid_work_directory(self):
        for work in (self.checkout / "target/demo", self.home / "demo"):
            with self.subTest(work=str(work)):
                result = self.workdir(work)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((work / ".kronik-demo").is_file())


if __name__ == "__main__":
    unittest.main()
