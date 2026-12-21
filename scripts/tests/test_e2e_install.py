"""scripts/e2e-install.sh checks the installer of any architecture (#1113).

Its container runs on the host's architecture, so the mirrors that the
installer must refuse are bad for every architecture. Docker is a stand-in
here that records what the container would see; the Release workflow runs the
real drill.
"""
from pathlib import Path
import os
import socket
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ARCHIVES = [f"kronik-{arch}-unknown-linux-musl.tar.gz" for arch in ("x86_64", "aarch64")]
DOCKER = """#!/bin/sh
[ "$1" = run ] || exit 0
for argument in "$@"; do
    case "$argument" in
        */bad:/bad:ro) cp -r "${argument%:/bad:ro}" "$SEEN/bad" ;;
        */unsigned:/unsigned:ro) cp -r "${argument%:/unsigned:ro}" "$SEEN/unsigned" ;;
    esac
done
"""


class E2eInstall(unittest.TestCase):
    def drill(self, directory, without=None):
        release, seen = directory / "release", directory / "seen"
        for path in (release, seen, directory / "bin", directory / "tmp"):
            path.mkdir()
        (release / "install.sh").write_text("exit 1\n")
        for name in ARCHIVES:
            (release / name).write_text(name)
            (release / f"{name}.sigstore.json").write_text("{}")
        if without:
            (release / without).unlink()
        docker = directory / "bin/docker"
        docker.write_text(DOCKER)
        docker.chmod(0o755)
        env = {**os.environ, "PATH": f"{directory / 'bin'}:{os.environ['PATH']}",
               "SEEN": str(seen), "TMPDIR": str(directory / "tmp")}
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        return subprocess.run(["bash", str(ROOT / "scripts/e2e-install.sh"), str(release), str(port)],
                              env=env, capture_output=True, text=True, timeout=60), seen

    def test_the_mirrors_it_refuses_are_bad_for_every_architecture(self):
        with tempfile.TemporaryDirectory() as directory:
            result, seen = self.drill(Path(directory))
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ARCHIVES:
                self.assertNotEqual((seen / "bad" / name).read_text(), name)
                self.assertTrue((seen / "bad" / f"{name}.sigstore.json").exists())
                self.assertEqual((seen / "unsigned" / name).read_text(), name)
                self.assertFalse((seen / "unsigned" / f"{name}.sigstore.json").exists())

    def test_an_archive_of_either_architecture_without_its_bundle_is_not_a_release(self):
        for name in ARCHIVES:
            with tempfile.TemporaryDirectory() as directory:
                result, seen = self.drill(Path(directory), without=f"{name}.sigstore.json")
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("actually attested release", result.stderr)
                self.assertEqual(list(seen.iterdir()), [])


class InstalledRelease(unittest.TestCase):
    NOTICES = ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.expected = Path(tmp.name) / "expected"
        self.bin = Path(tmp.name) / ".local/bin"
        self.notices = self.bin / "kronik-licenses"
        self.expected.mkdir()
        self.notices.mkdir(parents=True)
        for directory in (self.expected, self.bin):
            (directory / "kronik").write_text(
                '#!/bin/sh\n[ "$1" = --version ] || exit 1\necho "kronik test"\nexit "$VERSION_STATUS"\n')
        (self.bin / "kronik").chmod(0o755)
        for file in self.NOTICES:
            (self.expected / file).write_text(file)
            (self.notices / file).write_text(file)

    def check(self, status=0):
        return subprocess.run([ROOT / "scripts/check-installed-release.sh", self.expected, self.bin],
                              env={**os.environ, "VERSION_STATUS": str(status)}, capture_output=True, text=True)

    def test_version_failure_after_printing_is_not_masked(self):
        result = self.check(status=42)
        self.assertIn("kronik test", result.stdout)
        self.assertEqual(result.returncode, 42, result.stderr)

    def test_a_different_working_binary_fails(self):
        binary = self.bin / "kronik"
        binary.write_text(binary.read_text() + "\n")
        self.assertNotEqual(self.check().returncode, 0)

    def test_a_non_executable_binary_fails(self):
        (self.bin / "kronik").chmod(0o644)
        self.assertNotEqual(self.check().returncode, 0)

    def test_each_notice_must_be_present_and_match_the_archive(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in self.NOTICES:
            with self.subTest(file=name):
                file = self.notices / name
                file.unlink()
                self.assertNotEqual(self.check().returncode, 0)
                file.write_text("")
                self.assertNotEqual(self.check().returncode, 0)
                file.write_text("wrong notice")
                self.assertNotEqual(self.check().returncode, 0)
                file.write_text(file.name)


if __name__ == "__main__":
    unittest.main()
