"""Exercise the release scripts with a private Zig archive and Cargo plugins."""
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest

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
        install -D "$HOME/bin/$tool" "$2/bin/$tool" ;;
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
        host = os.uname().machine
        executable(self.root / "zig", "#!/bin/sh\necho 1.0.0\n")
        archive = self.root / "zig.tar.xz"
        with tarfile.open(archive, "w:xz") as tar:
            tar.add(self.root / "zig", f"zig-{host}-linux-1.0.0/zig")
        executable(self.bin / "curl", '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\ncp "$HOME/zig.tar.xz" "$2"\n')
        scripts = self.root / "scripts"
        scripts.mkdir()
        executable(scripts / "install-zig.sh", shell_source((SCRIPTS / "install-zig.sh").read_text(), {
            "zig_version": "1.0.0", "zigbuild_version": "2.0.0",
            f"zig_sha256_{host}": hashlib.sha256(archive.read_bytes()).hexdigest(),
        }))
        executable(scripts / "release.sh", shell_source((SCRIPTS / "release.sh").read_text(), {
            "cyclonedx_version": "3.0.0",
        }))

    def release(self):
        env = {"HOME": str(self.root), "PATH": f"{self.bin}:/usr/bin:/bin", "CARGO_HOME": str(self.root),
               "KRONIK_RELEASE_TOOLS": str(self.tools), "SOURCE_DATE_EPOCH": "1"}
        return subprocess.run(["scripts/release.sh"], cwd=self.root, env=env, capture_output=True, text=True, timeout=10)

    def test_matching_plugins_on_path_do_not_replace_the_proof_inputs(self):
        expected = [str(self.tools / "bin" / name) for name in ("cargo-zigbuild", "cargo-cyclonedx")]
        for build in (1, 2):
            result = self.release()
            self.assertEqual(result.returncode, 42, result.stderr)
            self.assertEqual((self.root / "used").read_text().splitlines(), expected * build)

    def test_bad_install_stops_before_compilation(self):
        executable(self.bin / "cargo-cyclonedx", "#!/bin/sh\necho 'cargo-cyclonedx-cyclonedx 3.0.0'\nexit 1\n")
        result = self.release()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected cargo-cyclonedx 3.0.0", result.stderr)
        self.assertFalse((self.root / "used").exists())
