"""scripts/build-foreign-examples.sh builds and packs the foreign examples
with the committed lock files (#1958).

Its builds passed `--locked`, but its two runs of the `oci_pack` packer, for
the staged images and for foreign-pg, did not. Without `--locked` cargo
rewrites a Cargo.lock that no longer matches the manifests instead of
failing, so the foreign step went on with dependencies that the commit does
not pin, where the other cargo commands of scripts/ci.sh fail.

The test runs a copy of the script in a directory of its own, with stand-ins
for cargo, which records each call and writes what the script reads next,
and for docker, whose exported Postgres image is an empty tree.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
NAMES = ("foreign-echo", "fake-payments", "foreign-pg")
DIGEST = "sha256:" + "0" * 64
CARGO = f"""#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["CARGO_CALLS"], "a") as calls:
    calls.write(json.dumps(args) + "\\n")
if args[0] == "build":
    out = pathlib.Path(os.environ["CARGO_TARGET_DIR"], args[args.index("--target") + 1], "release")
    out.mkdir(parents=True, exist_ok=True)
    (out / pathlib.Path.cwd().name).write_text("")
else:
    print("{DIGEST}")
"""
DOCKER = """#!/bin/sh
case "$1" in
create) echo postgres ;;
export) tar -c -C "$PG_ROOT" . ;;
esac
"""


class BuildForeignExamples(unittest.TestCase):
    def test_every_build_and_pack_passes_locked_to_cargo(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        repo = base / "repo"
        script = repo / "scripts/build-foreign-examples.sh"
        script.parent.mkdir(parents=True)
        shutil.copy(ROOT / "scripts/build-foreign-examples.sh", script)
        for name in NAMES:
            (repo / "examples" / name).mkdir(parents=True)
        (base / "postgres/usr/local/bin").mkdir(parents=True)
        (base / "cargo-home").mkdir()
        commands = base / "bin"
        commands.mkdir()
        for name, text in (("cargo", CARGO), ("docker", DOCKER)):
            (commands / name).write_text(text)
            (commands / name).chmod(0o755)
        calls = base / "calls"
        env = dict(os.environ, PATH=f"{commands}{os.pathsep}{os.environ['PATH']}",
                   CARGO_HOME=str(base / "cargo-home"), CARGO_CALLS=str(calls),
                   PG_ROOT=str(base / "postgres"))
        run = subprocess.run([shutil.which("bash"), str(script)], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stdout)
        for name in NAMES:
            self.assertIn(f"{name} oci-layout:{repo}/examples/dist/{name}.oci@{DIGEST}\n", run.stdout)
        for args in map(json.loads, calls.read_text().splitlines()):
            cargo_options = args[:args.index("--")] if "--" in args else args
            self.assertIn("--locked", cargo_options, args)


if __name__ == "__main__":
    unittest.main()
