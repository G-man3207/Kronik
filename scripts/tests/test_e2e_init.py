import os
import subprocess
import tempfile
import unittest
from pathlib import Path

DRILL = Path(__file__).resolve().parents[1] / "e2e-init.sh"
KRONIK = """#!/bin/sh
set -eu
case "$*" in
    'init --lang ts shop-ts') mkdir shop-ts ;;
    '--json build')
        echo '{"wasm":"dist/shop-ts.wasm","cached":true,"code_hash":"b3:abc","bytes":1,"imports":["state"]}' ;;
    '--json init --lang python shop-py')
        mkdir -p shop-py/tests
        printf '%s' "$PY_TEST" >shop-py/tests/test_actor.py
        echo '{"kind":"shop-py","lang":"python","files":["pyproject.toml"],"next":["cd shop-py",
            "install-sdk-tools.sh  # once: the pinned toolchains","python3 -m unittest discover -s tests"]}' ;;
    build) mkdir dist; echo built >"dist/${PWD##*/}.wasm" ;;
    *) exit 1 ;;
esac
"""
NPM = """#!/bin/sh
if [ "$1" = test ]; then
    echo "$TAP"
    exit "$STATUS"
fi
"""
PASSED = "ok 1 - every key counts on its own"
PY_TEST = "import unittest\nclass Actor(unittest.TestCase):\n    def test_counts(self): pass\n"


class InitDrill(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.work = self.root / "generated projects"
        for name, script in (("kronik", KRONIK), ("npm", NPM)):
            path = self.root / name
            path.write_text(script)
            path.chmod(0o755)

    def drill(self, languages, tap=PASSED, status=0, tests=PY_TEST):
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}", KRONIK_BIN=str(self.root / "kronik"),
                   E2E_INIT_LANGS=languages, TAP=tap, STATUS=str(status), PY_TEST=tests)
        return subprocess.run([DRILL, self.work], env=env, text=True, capture_output=True, timeout=10, check=False)

    def test_invalid_selection_preserves_previous_results(self):
        self.work.mkdir()
        (self.work / ".kronik-e2e-init.sh").touch()
        previous = self.work / "previous"
        previous.touch()
        for languages in ("", " \t\n ", "golang", "ts,rust", "ts bogus", "ts\nbogus", "*"):
            with self.subTest(languages=languages):
                run = self.drill(languages)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertIn("E2E_INIT_LANGS", run.stderr)
                self.assertNotIn("PASS:", run.stdout)
                self.assertTrue(previous.exists())

    def test_each_selected_project_runs_and_builds(self):
        run = self.drill(" ts\t\npython  ")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("PASS:", run.stdout)
        for project in ("shop-ts", "shop-py"):
            self.assertTrue((self.work / project / "dist" / f"{project}.wasm").exists())

    def test_typescript_requires_the_test_not_just_the_file_to_pass(self):
        for tap, status in (("ok 1 - test/actor.test.ts", 0), (PASSED + " # SKIP", 0),
                            (PASSED + " # TODO", 0), (PASSED, 1)):
            with self.subTest(tap=tap, status=status):
                run = self.drill("ts", tap=tap, status=status)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("TypeScript actor test", run.stderr)
                self.assertNotIn("PASS:", run.stdout)

    def test_a_passing_project_does_not_cover_for_missing_or_skipped_tests(self):
        for tests in ("", PY_TEST.replace("class Actor", "@unittest.skip('ignored')\nclass Actor")):
            with self.subTest(tests=tests):
                run = self.drill("ts python", tests=tests)
                self.assertIn(PASSED, run.stdout)
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn("PASS:", run.stdout)
