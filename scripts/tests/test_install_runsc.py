"""Exercise the shared gVisor installer against a private, checksum-pinned archive."""
import hashlib
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
shell_source = runpy.run_path(str(SCRIPTS / "e2e-release-signatures.py"))["shell_source"]
RELEASE = "20260101.1"
RUNSC = f"#!/bin/sh\necho 'runsc version release-{RELEASE}'\necho 'spec: 1.2.1'\n"


def executable(path, text):
    path.write_text(text)
    path.chmod(0o755)


class InstallRunsc(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.tools = root / "tools"
        self.tools.mkdir()
        for name in ("bzip2", "curl", "head", "mktemp", "rm", "sha512sum", "tar"):
            tool = shutil.which(name)
            assert tool is not None, name
            (self.tools / name).symlink_to(tool)
        executable(self.tools / "id", "#!/bin/sh\necho 0\n")
        executable(self.tools / "uname", "#!/bin/sh\necho x86_64\n")
        self.destination = root / "bin"
        self.runsc = self.destination / "runsc"
        helpers = self.destination / "gvisor-bin"
        helpers.mkdir(parents=True)
        self.sentry = helpers / "gvisor_sentry"
        executable(self.runsc, RUNSC)
        for name in ("checkpointgofer", "gvisor-proc-umounter", "gvisor-sentry-prewarmer",
                     "gvisor_sentry", "runsc-fd-parking", "runsc-metric-server"):
            executable(helpers / name, "#!/bin/sh\nexit 0\n")
        self.archive = root / "x86_64/gvisor.tar.bz2"
        self.archive.parent.mkdir()
        with tarfile.open(self.archive, "w:bz2") as archive:
            archive.add(self.runsc, "runsc")
            archive.add(helpers, "gvisor-bin")
        script = shell_source((SCRIPTS / "install-runsc.sh").read_text(), {
            "RUNSC_DIR": str(self.destination), "RUNSC_URL": root.as_uri(), "RUNSC_RELEASE": RELEASE,
        })
        self.script = re.sub(r"[0-9a-f]{128}", hashlib.sha512(self.archive.read_bytes()).hexdigest(), script)

    def install(self, answer="yes"):
        result = subprocess.run(["/bin/sh"], input=self.script, text=True, capture_output=True, check=False,
                                env={"PATH": str(self.tools), "KRONIK_INSTALL_RUNSC": answer}, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_matching_runsc_on_path_does_not_prevent_installation(self):
        self.runsc.rename(self.tools / "runsc")
        self.install()
        self.assertEqual(self.runsc.read_text(), RUNSC)

    def test_only_a_complete_installation_skips_the_download(self):
        self.sentry.unlink()
        self.assertIn("Skipping runsc", self.install("no"))
        self.assertFalse(self.sentry.exists())
        self.install()
        self.assertTrue(self.sentry.stat().st_mode & 0o111)
        self.sentry.chmod(0o644)
        self.install()
        self.assertTrue(self.sentry.stat().st_mode & 0o111)
        self.archive.unlink()
        self.assertIn("already installed", self.install())

    def test_a_failed_version_command_or_a_different_release_needs_repair(self):
        for broken in (RUNSC + "exit 1\n", RUNSC.replace(RELEASE, RELEASE + "0")):
            with self.subTest(broken=broken):
                self.runsc.write_text(broken)
                self.install()
                self.assertEqual(self.runsc.read_text(), RUNSC)
