import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ("fake-payments", "foreign-echo", "foreign-probe", "github-flow")
CARGO = f"""#!{sys.executable}
import os, shutil, sys, tempfile
from pathlib import Path

args = sys.argv[1:]
if args[0] == "build":
    release = Path(os.environ["CARGO_TARGET_DIR"]) / "release"
    release.mkdir(parents=True, exist_ok=True)
    shutil.copy("scripts/kronik", release)
if args[0] == "test":
    manifest = Path(args[args.index("--manifest-path") + 1] if "--manifest-path" in args else "Cargo.toml")
    project = manifest.resolve().parent
    assert "--locked" in args
    if project.name == "github-flow":
        assert Path(os.environ["KRONIK_BIN"]) == Path(os.environ["CARGO_TARGET_DIR"]) / "release/kronik"
        assert (project / "vendor/kronik-sdk").is_dir()
        tempfile.mkdtemp(prefix="kronik-test-host")
    if project.name == os.environ["EMPTY"]:
        print("running 0 tests")
    else:
        print("test every_key_counts_on_its_own ... ok")
"""


class ExamplesStep(unittest.TestCase):
    def test_passing_examples_cannot_cover_for_an_empty_crate(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        repo = Path(temporary.name)
        scripts = repo / "scripts"
        scripts.mkdir()
        shutil.copy(ROOT / "deny.toml", repo)
        for name in ("ci.sh", "cargo-test-ran.sh", "check-deny.py"):
            shutil.copy(ROOT / "scripts" / name, scripts)
        for name, body in (("cargo", CARGO), ("build-examples.sh", "#!/bin/sh\nexit 0\n"),
                           ("kronik", "#!/bin/sh\nmkdir -p counter/vendor/kronik-sdk\n")):
            (scripts / name).write_text(body)
            (scripts / name).chmod(0o755)
        for name in EXAMPLES:
            (repo / "examples" / name).mkdir(parents=True)
        actor = Path("examples/github-flow")
        for name in ("src", "tests"):
            shutil.copytree(ROOT / actor / name, repo / actor / name)
        for name in ("Cargo.toml", "rust-toolchain.toml"):
            shutil.copy(ROOT / actor / name, repo / actor)
        scratch = repo / "scratch"
        scratch.mkdir()
        env = dict(os.environ, PATH=f"{scripts}{os.pathsep}{os.environ['PATH']}",
                   CARGO_TARGET_DIR=str(repo / "build output"), TMPDIR=str(scratch))
        for empty in ("", *EXAMPLES):
            with self.subTest(empty=empty):
                run = subprocess.run([scripts / "ci.sh", "examples"], env=dict(env, EMPTY=empty),
                                     capture_output=True, text=True, timeout=30, check=False)
                if empty:
                    self.assertNotEqual(run.returncode, 0, run.stdout)
                    self.assertIn("no test", run.stderr)
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(list(scratch.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
