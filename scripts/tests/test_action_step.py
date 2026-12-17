"""`scripts/ci.sh action` fails, rather than passes with its checks skipped,
when they cannot run (#1957).

The action tests' YAML structure checks need PyYAML, their check of the
`run:` blocks needs shellcheck, and the history checks of the action and
scripts tests need the full Git history. Without one of them those tests
were skipped, unittest exits 0 after a skip, and the step passed. The step
now checks for the three before it starts, and runs both of its discoveries
through scripts/unittest-ran.sh, which fails on a skipped test.

Each test runs the step from a copy of ci.sh in a repository of its own,
with stand-ins for actionlint and the release-signature check. PYTHONPATH
gives python3 a yaml module or one that cannot be imported, PATH gives the
step a shellcheck or none, and `git clone --depth 1` makes a real shallow
clone.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PASSING = "import unittest\nclass Check(unittest.TestCase):\n    def test_passes(self): pass\n"
SKIPPED = PASSING + "    @unittest.skip('no tool')\n    def test_skips(self): pass\n"
SIGNATURES = "release signatures checked"


def write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


class ActionStep(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(HOME=str(self.tmp), GIT_CONFIG_NOSYSTEM="1")

    def git(self, cwd, *args):
        subprocess.run(["git", "-c", "user.name=Kronik Maintainers",
                        "-c", "user.email=maintainers@users.noreply.github.com",
                        "-c", "commit.gpgsign=false", *args],
                       cwd=cwd, env=self.env, check=True, capture_output=True, timeout=60)

    def step(self, action_tests=PASSING, script_tests=PASSING, yaml=True, shellcheck=True, shallow=False):
        """Runs `ci.sh action` in a new repository whose action/tests and
        scripts/tests hold one module each, `action_tests` and `script_tests`."""
        base = Path(tempfile.mkdtemp(dir=self.tmp))
        repo = base / "repo"
        actionlint = write(base / "tools/actionlint", "#!/bin/sh\n", 0o755)
        for name in ("ci.sh", "unittest-ran.sh"):
            write(repo / "scripts" / name, (ROOT / "scripts" / name).read_text(), 0o755)
        write(repo / "scripts/install-actionlint.sh", f"#!/bin/sh\necho '{actionlint}'\n", 0o755)
        write(repo / "scripts/e2e-release-signatures.py", f"print({SIGNATURES!r})\n")
        write(repo / "action/tests/test_action.py", action_tests)
        write(repo / "scripts/tests/test_scripts.py", script_tests)
        self.git(repo, "init", "-q")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", "first")
        self.git(repo, "commit", "-q", "--allow-empty", "-m", "second")
        if shallow:
            self.git(base, "clone", "-q", "--depth", "1", repo.as_uri(), "shallow")
            repo = base / "shallow"
        module = "" if yaml else "raise ImportError('No module named yaml')\n"
        env = dict(self.env, PYTHONPATH=str(write(base / "python/yaml.py", module).parent))
        commands = base / "bin"
        if shellcheck:
            write(commands / "shellcheck", "#!/bin/sh\n", 0o755)
            env["PATH"] = f"{commands}{os.pathsep}{env['PATH']}"
        else:
            commands.mkdir()
            for name, target in (("python3", sys.executable), ("git", shutil.which("git")),
                                 ("dirname", shutil.which("dirname"))):
                (commands / name).symlink_to(target)
            env["PATH"] = str(commands)
        return subprocess.run([shutil.which("bash"), str(repo / "scripts/ci.sh"), "action"],
                              env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              timeout=120)

    def assert_refused(self, run, needed):
        """The step failed, named what it needs, and ran no test."""
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertIn(needed, run.stdout)
        self.assertNotIn("Ran ", run.stdout)

    def test_the_step_runs_its_checks_with_pyyaml_shellcheck_and_the_history(self):
        run = self.step()
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertEqual(run.stdout.count("Ran 1 test in "), 2, run.stdout)
        self.assertIn(SIGNATURES, run.stdout)

    def test_without_pyyaml_the_step_fails_before_its_checks(self):
        self.assert_refused(self.step(yaml=False), "PyYAML")

    def test_without_shellcheck_the_step_fails_before_its_checks(self):
        self.assert_refused(self.step(shellcheck=False), "shellcheck")

    def test_in_a_shallow_clone_the_step_fails_before_its_checks(self):
        self.assert_refused(self.step(shallow=True), "git fetch --unshallow")

    def test_a_skipped_test_fails_the_step(self):
        for discovery in ("action_tests", "script_tests"):
            with self.subTest(skipped=discovery):
                run = self.step(**{discovery: SKIPPED})
                self.assertIn("OK (skipped=1)", run.stdout)
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn(SIGNATURES, run.stdout)


if __name__ == "__main__":
    unittest.main()
