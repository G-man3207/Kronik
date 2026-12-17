"""The foreign step runs every unit test of kronik-foreign as root (#1943).

The unprivileged `test` step skips kronik-foreign's root tests. While the
foreign step picked them by name, the ones outside its filters (in
`manager::tests`, `layout::tests` and `oci::tests`) never ran as root. Run
whole under `KRONIK_FOREIGN_TESTS=require`, a root test in any module runs, and
one that cannot fails instead of skipping.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WHOLE = "KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-foreign --lib"


def runs_whole(script):
    """Whether step_foreign in `script` runs kronik-foreign's unit tests under
    require with nothing that narrows them, such as a test-name filter."""
    step = re.search(r"^step_foreign\(\) \{$(.*?)^\}$", script, re.M | re.S)
    commands = re.sub(r"\\\n[ \t]*", " ", step.group(1) if step else "")
    return any(line.split() == WHOLE.split() for line in commands.splitlines())


def step(name, command):
    return f"{name}() {{\n    {command}\n}}\n"


class ForeignStep(unittest.TestCase):
    def test_the_foreign_step_runs_every_unit_test_of_kronik_foreign(self):
        self.assertTrue(runs_whole((ROOT / "scripts/ci.sh").read_text()))

    def test_a_filter_no_require_a_comment_or_another_step_is_not_a_whole_run(self):
        self.assertTrue(runs_whole(step("step_foreign", WHOLE.replace(" -p", " \\\n        -p"))))
        for script in [
            step("step_foreign", f"{WHOLE} sys::tests"),
            step("step_foreign", "KRONIK_FOREIGN_TESTS=require scripts/cargo-test-ran.sh sys::tests"
                                 " -p kronik-foreign --lib"),
            step("step_foreign", WHOLE.removeprefix("KRONIK_FOREIGN_TESTS=require ")),
            step("step_foreign", f"# {WHOLE}"),
            step("step_test", WHOLE),
        ]:
            self.assertFalse(runs_whole(script), script)


if __name__ == "__main__":
    unittest.main()
