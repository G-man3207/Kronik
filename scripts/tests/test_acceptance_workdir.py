import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = ("e2e-init.sh", "e2e-m1.sh", "acceptance-m1.sh", "e2e-webhook-relay.sh")


class AcceptanceWorkdir(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "users/home"
        self.home.mkdir(parents=True)
        self.checkout = self.root / "src/kronik"
        scripts = self.checkout / "scripts"
        scripts.mkdir(parents=True)
        for name in (*SCRIPTS, "lib.sh"):
            shutil.copy(Path(__file__).resolve().parents[1] / name, scripts)
        self.tools = self.root / "filesystem-only"
        self.tools.mkdir()
        for command in ("dirname", "realpath", "mkdir", "touch", "rm"):
            executable = shutil.which(command)
            assert executable is not None, command
            (self.tools / command).symlink_to(executable)

    def start(self, script, work):
        env = {"PATH": str(self.tools), "HOME": str(self.home), "KRONIK_BIN": "/bin/false",
               "KRONIK_DEMO_RESET": "1"}
        return subprocess.run(["/bin/bash", f"scripts/{script}", str(work)], cwd=self.checkout,
                              env=env, capture_output=True, text=True, timeout=5, check=False)

    def test_unrelated_results_survive_every_entry_point(self):
        work = self.root / "other results"
        work.mkdir()
        notes = work / "notes.txt"
        notes.write_text("keep me\n")
        (work / ".kronik-demo").touch()
        for script in SCRIPTS:
            with self.subTest(script=script):
                result = self.start(script, work)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("refusing to delete", result.stderr)
                self.assertEqual(notes.read_text(), "keep me\n")

    def test_only_the_same_script_can_reset_a_previous_run(self):
        for script in SCRIPTS:
            with self.subTest(script=script):
                work = self.root / "runs" / script
                marker = work / f".kronik-{script}"
                first = self.start(script, work)
                self.assertTrue(marker.is_file(), first.stderr)
                stale = work / "old result"
                stale.touch()
                other = next(name for name in SCRIPTS if name != script)
                self.assertEqual(self.start(other, work).returncode, 2)
                self.assertTrue(stale.exists())
                again = self.start(script, work)
                self.assertFalse(stale.exists(), again.stderr)
                self.assertTrue(marker.is_file(), again.stderr)

    def test_a_link_to_a_marker_does_not_confer_ownership(self):
        work = self.root / "project"
        work.mkdir()
        notes = work / "notes.txt"
        notes.touch()
        (work / ".kronik-e2e-init.sh").symlink_to(notes)
        self.assertEqual(self.start("e2e-init.sh", work).returncode, 2)
        self.assertTrue(notes.exists())

    def test_home_checkout_and_their_parents_are_protected_even_if_marked(self):
        for top in (self.home, self.checkout):
            link = self.root / top.name
            link.symlink_to(top)
            for path in (top, link, top.parent, link / ".."):
                with self.subTest(path=path):
                    marker = path / ".kronik-e2e-m1.sh"
                    marker.touch()
                    result = self.start("e2e-m1.sh", path)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("refusing work directory", result.stderr)
                    self.assertTrue(marker.is_file())
