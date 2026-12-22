"""Binary selection and crash injection for the daemon drills."""
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    from kronikd import Daemon, Violation, artifact, stop_process


class CrashInjection(unittest.TestCase):
    def start(self, code):
        daemon = Daemon(sys.executable, "", "", 0, os.devnull)
        self.addCleanup(daemon.log.close)
        daemon.proc = subprocess.Popen([sys.executable, "-c", code])
        self.addCleanup(stop_process, daemon.proc)
        return daemon

    def test_a_clean_exit_is_not_a_crash(self):
        daemon = self.start("pass")
        self.assertEqual(daemon.proc.wait(), 0)
        with self.assertRaisesRegex(Violation, "status 0 before SIGKILL"):
            daemon.kill9()

    def test_another_signal_between_poll_and_wait_is_not_a_pass(self):
        daemon = self.start("import signal; signal.pause()")
        with (
            mock.patch.object(daemon.proc, "send_signal", lambda _: os.kill(daemon.proc.pid, signal.SIGTERM)),
            self.assertRaisesRegex(Violation, f"SIGKILL.*status {-signal.SIGTERM}"),
        ):
            daemon.kill9()

    def test_a_sigkill_counts_only_once(self):
        daemon = self.start("import signal; signal.pause()")
        daemon.kill9()
        self.assertEqual(daemon.proc.returncode, -signal.SIGKILL)
        with self.assertRaisesRegex(Violation, f"status {-signal.SIGKILL} before SIGKILL"):
            daemon.kill9()


class Artifact(unittest.TestCase):
    def elsewhere(self):
        """Runs from a directory that is not the repository; restored afterwards."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)

    def test_it_is_the_repositorys_build_wherever_the_script_runs(self):
        self.elsewhere()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(artifact("KRONIK_BIN", "debug", "kronik"), SCRIPTS.parent / "target/debug/kronik")
            self.assertEqual(artifact("KRONIK_KEYHELPER", "debug", "kronik-keyhelper"),
                             SCRIPTS.parent / "target/debug/kronik-keyhelper")
            self.assertEqual(artifact("KRONIK_BIN", "x86_64-unknown-linux-musl", "release", "kronik"),
                             SCRIPTS.parent / "target/x86_64-unknown-linux-musl/release/kronik")

    def test_cargos_own_target_directory_replaces_target(self):
        with mock.patch.dict(os.environ, {"CARGO_TARGET_DIR": "/elsewhere/target"}, clear=True):
            self.assertEqual(artifact("KRONIK_BIN", "release", "kronik"), Path("/elsewhere/target/release/kronik"))

    def test_the_named_variable_wins_and_stays_relative_to_the_caller(self):
        environment = {"KRONIK_BIN": "/opt/kronik/bin/kronik", "KRONIK_KEYHELPER": "build/kronik-keyhelper",
                       "CARGO_TARGET_DIR": "/elsewhere/target"}
        with mock.patch.dict(os.environ, environment, clear=True):
            self.assertEqual(artifact("KRONIK_BIN", "debug", "kronik"), Path("/opt/kronik/bin/kronik"))
            self.assertEqual(artifact("KRONIK_KEYHELPER", "debug", "kronik-keyhelper"),
                             Path("build/kronik-keyhelper"))


if __name__ == "__main__":
    unittest.main()
