"""Every end-to-end script is run by something that repeats (#921, #1107,
#1108).

A script that nothing runs rots without anyone noticing. Each scripts/e2e-*
and scripts/cluster-* is run by a workflow, by a shell script of scripts/
(ci.sh or a wrapper that a workflow runs) or by scripts/cluster-docker.py, or
it has a row in CONTRIBUTING.md's "Acceptance scripts run by hand". A comment
that names a script does not run it.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


def unrun(scripts, runners, contributing):
    """The names in `scripts` that no text of `runners` (by file name) runs and
    no row of CONTRIBUTING.md lists."""
    commands = {name: "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
                for name, text in runners.items()}
    return [script for script in scripts
            if f"| `scripts/{script}` |" not in contributing
            and not any(re.search(rf"(?<![\w.-]){re.escape(script)}(?![\w.-])", text)
                        for name, text in commands.items() if name != script)]


class E2eScriptsRun(unittest.TestCase):
    def test_every_e2e_script_runs_somewhere_that_repeats(self):
        scripts = sorted(path.name for pattern in ("e2e-*", "cluster-*")
                         for path in (ROOT / "scripts").glob(pattern))
        runners = {path.name: path.read_text() for path in
                   [*(ROOT / ".github/workflows").glob("*.yml"), *(ROOT / "scripts").glob("*.sh"),
                    ROOT / "scripts/cluster-docker.py"]}
        self.assertEqual(unrun(scripts, runners, (ROOT / "CONTRIBUTING.md").read_text()), [])

    def test_a_comment_another_name_and_the_script_itself_run_nothing(self):
        for runner, text in {"nightly.yml": "      # - scripts/e2e-x.py (M1)\n",
                             "ci.sh": "python3 scripts/e2e-x.py.bak scripts/more-e2e-x.py\n",
                             "e2e-x.py": "usage: e2e-x.py\n"}.items():
            self.assertEqual(unrun(["e2e-x.py"], {runner: text}, "`scripts/e2e-x.py`"), ["e2e-x.py"], text)

    def test_a_command_or_a_row_is_enough(self):
        self.assertEqual(unrun(["e2e-x.py"], {"nightly.yml": "run: sudo python3 scripts/e2e-x.py --dir d\n"}, ""), [])
        self.assertEqual(unrun(["e2e-x.py"], {}, "| `scripts/e2e-x.py` | M1 |\n"), [])


if __name__ == "__main__":
    unittest.main()
