"""Exercise the release scripts with a private Zig archive and Cargo plugins."""
import hashlib
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
shell_source = runpy.run_path(str(SCRIPTS / "e2e-release-signatures.py"))["shell_source"]
CARGO = r"""#!/bin/bash
set -eu
case "$1" in
    metadata) echo '{"packages":[{"name":"kronik","version":"1.0.0"}]}' ;;
    install)
        tool=${!#}
        while [ "$1" != --root ]; do shift; done
        [ ! -e "$2/bin/$tool" ] || exit 31
        mkdir -p "$2/bin"
        cp "$HOME/bin/$tool" "$2/bin/$tool" ;;
    *) exec "cargo-$1" "$@" ;;
esac
"""


def executable(path, text):
    path.write_text(text)
    path.chmod(0o755)


class ReleaseTools(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.tools = self.root / "release tools"
        self.tools.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        if sys.platform == "darwin":
            executable(self.bin / "sha256sum", '#!/bin/sh\nexec shasum -a 256 "$@"\n')
        executable(self.bin / "cargo", CARGO)
        executable(self.bin / "rustup", '#!/bin/sh\n[ "$1 $2" = "target add" ]\n')
        executable(self.bin / "cargo-zigbuild", '''#!/bin/sh
if [ "$1" = --version ]; then echo 'cargo-zigbuild 2.0.0'; exit; fi
[ "$1" = zigbuild ] && echo "$0" >> "$HOME/used"
''')
        executable(self.bin / "cargo-cyclonedx", '''#!/bin/sh
[ "$1" = cyclonedx ] || exit 1
if [ "$2" = --version ]; then echo 'cargo-cyclonedx-cyclonedx 3.0.0'; exit; fi
echo "$0" >> "$HOME/used"
exit 42
''')
        host = "x86_64"
        self.host("Linux", host)
        executable(self.root / "zig", "#!/bin/sh\necho 1.0.0\n")
        archive = self.root / "zig.tar.xz"
        with tarfile.open(archive, "w:xz") as tar:
            tar.add(self.root / "zig", f"zig-{host}-linux-1.0.0/zig")
        executable(self.bin / "curl", '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\ncp "$HOME/zig.tar.xz" "$2"\n')
        scripts = self.root / "scripts"
        scripts.mkdir()
        executable(scripts / "ci.sh", (SCRIPTS / "ci.sh").read_text())
        executable(scripts / "install-zig.sh", shell_source((SCRIPTS / "install-zig.sh").read_text(), {
            "zig_version": "1.0.0", "zigbuild_version": "2.0.0",
            f"zig_sha256_{host}": hashlib.sha256(archive.read_bytes()).hexdigest(),
        }))
        executable(scripts / "release.sh", shell_source((SCRIPTS / "release.sh").read_text(), {
            "cyclonedx_version": "3.0.0",
        }))

    def host(self, system, machine):
        executable(self.bin / "uname", f'''#!/bin/sh
case "$1" in
    -s) echo {system} ;;
    -m) echo {machine} ;;
    *) exit 1 ;;
esac
''')

    def script(self, name, *args, **environment):
        env = {"HOME": str(self.root), "PATH": f"{self.bin}:/usr/bin:/bin", "CARGO_HOME": str(self.root),
               "KRONIK_RELEASE_TOOLS": str(self.tools), "SOURCE_DATE_EPOCH": "1", **environment}
        return subprocess.run([f"scripts/{name}", *args], cwd=self.root, env=env,
                              capture_output=True, text=True, timeout=10, check=False)

    def test_linux_runs_musl_with_the_pinned_plugin(self):
        result = self.script("ci.sh", "musl", KRONIK_TEST_MUSL="require")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "used").read_text().splitlines(),
                         [str(self.root / "target/tools/bin/cargo-zigbuild")])

    def test_macos_skips_musl_but_refuses_release_and_tool_installation(self):
        for machine in ("arm64", "x86_64"):
            with self.subTest(machine=machine):
                self.host("Darwin", machine)
                ci = self.script("ci.sh", "musl")
                self.assertEqual(ci.returncode, 0, ci.stderr)
                self.assertIn("skipped:", ci.stdout)
                self.assertIn("Linux", ci.stdout)
                required = self.script("ci.sh", "musl", KRONIK_TEST_MUSL="require")
                for result in (required, self.script("release.sh"), self.script("install-zig.sh", self.tools)):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Linux", result.stderr)
                self.assertFalse((self.root / "target").exists())
                self.assertEqual(list(self.tools.iterdir()), [])

    def test_matching_plugins_on_path_do_not_replace_the_proof_inputs(self):
        expected = [str(self.tools / "bin" / name) for name in ("cargo-zigbuild", "cargo-cyclonedx")]
        for build in (1, 2):
            result = self.script("release.sh")
            self.assertEqual(result.returncode, 42, result.stderr)
            self.assertEqual((self.root / "used").read_text().splitlines(), expected * build)

    def test_bad_install_stops_before_compilation(self):
        executable(self.bin / "cargo-cyclonedx", "#!/bin/sh\necho 'cargo-cyclonedx-cyclonedx 3.0.0'\nexit 1\n")
        result = self.script("release.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected cargo-cyclonedx 3.0.0", result.stderr)
        self.assertFalse((self.root / "used").exists())
