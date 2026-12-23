"""scripts/build-foreign-examples.sh builds and packs the foreign examples
with the committed lock files (#1958).

Its builds passed `--locked`, but its two runs of the `oci_pack` packer, for
the staged images and for foreign-pg, did not. Without `--locked` cargo
rewrites a Cargo.lock that no longer matches the manifests instead of
failing, so the foreign step went on with dependencies that the commit does
not pin, where the other cargo commands of scripts/ci.sh fail.

The test runs a copy of the script in a directory of its own, with stand-ins
for cargo, which records each call and writes what the script reads next,
and for docker, whose exported Postgres image contains a test ELF header.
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
RUSTC = """#!/bin/sh
echo "$RUST_HOST"
"""
CARGO = f"""#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["CARGO_CALLS"], "a") as calls:
    calls.write(json.dumps(args) + "\\n")
if args[0] == "build":
    target = args[args.index("--target") + 1]
    out = pathlib.Path(os.environ["CARGO_TARGET_DIR"], target, "release")
    out.mkdir(parents=True, exist_ok=True)
    binary = pathlib.Path(os.environ["BINARIES"], target)
    (out / pathlib.Path.cwd().name).write_bytes(binary.read_bytes())
else:
    print("{DIGEST}")
"""
DOCKER = """#!/bin/sh
echo "$@" >> "$DOCKER_CALLS"
case "$1" in
create) echo postgres ;;
export) tar -c -C "$PG_ROOT" . ;;
esac
"""


def elf(machine):
    return b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little") + bytes(44)


class BuildForeignExamples(unittest.TestCase):
    def build(self, host, postgres_machine, *, arm_machine=183):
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
        (base / "postgres/usr/local/bin/postgres").write_bytes(elf(postgres_machine))
        (base / "x86_64-unknown-linux-musl").write_bytes(elf(62))
        (base / "aarch64-unknown-linux-musl").write_bytes(elf(arm_machine))
        (base / "cargo-home").mkdir()
        commands = base / "bin"
        commands.mkdir()
        for name, text in (("rustc", RUSTC), ("cargo", CARGO), ("docker", DOCKER)):
            (commands / name).write_text(text)
            (commands / name).chmod(0o755)
        self.repo = repo
        self.cargo = base / "cargo-calls"
        self.docker = base / "docker-calls"
        env = dict(os.environ, PATH=f"{commands}{os.pathsep}{os.environ['PATH']}",
                   CARGO_HOME=str(base / "cargo-home"), CARGO_CALLS=str(self.cargo),
                   DOCKER_CALLS=str(self.docker), PG_ROOT=str(base / "postgres"),
                   BINARIES=str(base), RUST_HOST=host)
        return subprocess.run(["bash", str(script)], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=60)

    def test_locked_builds_packer_and_postgres_share_the_host_architecture(self):
        for arch, platform, machine in (("x86_64", "linux/amd64", 62), ("aarch64", "linux/arm64", 183)):
            with self.subTest(arch=arch):
                host = f"{arch}-unknown-linux-gnu"
                run = self.build(host, machine)
                self.assertEqual(run.returncode, 0, run.stdout)
                for name in NAMES:
                    self.assertIn(f"{name} oci-layout:{self.repo}/examples/dist/{name}.oci@{DIGEST}\n",
                                  run.stdout)
                for args in map(json.loads, self.cargo.read_text().splitlines()):
                    options = args[:args.index("--")] if "--" in args else args
                    self.assertIn("--locked", options, args)
                    target = f"{arch}-unknown-linux-musl" if args[0] == "build" else host
                    self.assertEqual(options[options.index("--target") + 1], target)
                calls = self.docker.read_text().splitlines()
                for command in ("pull", "create"):
                    call, = (line.split() for line in calls if line.startswith(command + " "))
                    self.assertEqual(call[call.index("--platform") + 1], platform)

    def test_mismatched_executable_is_not_packed(self):
        for arm, postgres, name in ((62, 183, "foreign-echo"), (183, 62, "postgres")):
            with self.subTest(name=name):
                run = self.build("aarch64-unknown-linux-gnu", postgres, arm_machine=arm)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(f"/{name} is not a 64-bit little-endian ELF for linux/arm64", run.stdout)
                self.assertNotIn("foreign-pg oci-layout:", run.stdout)

    def test_unsupported_host_fails_before_building(self):
        run = self.build("riscv64gc-unknown-linux-gnu", 62)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("not supported on riscv64gc-unknown-linux-gnu", run.stdout)
        self.assertFalse(self.cargo.exists())
        self.assertFalse(self.docker.exists())


if __name__ == "__main__":
    unittest.main()
