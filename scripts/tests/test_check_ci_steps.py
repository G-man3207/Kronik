"""The check that ci.yml runs every default step of scripts/ci.sh once, in order per job."""
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = runpy.run_path(str(ROOT / "scripts/check-ci-steps.py"))
SCRIPT = 'if [ "$#" -eq 0 ]; then\n    set -- fmt clippy test musl action\nfi\n'
SMALL = 'if [ "$#" -eq 0 ]; then\n    set -- fmt test action\nfi\n'


def workflow(**jobs):
    """A workflow whose jobs run `scripts/ci.sh` with the given steps, one line each."""
    text = "name: CI\non:\n  workflow_dispatch:\nenv:\n  KRONIK_TEST_MUSL: require\njobs:\n"
    for name, runs in jobs.items():
        text += f"  {name}:\n    steps:\n"
        for steps in runs:
            text += f"      - run: scripts/ci.sh {steps}\n"
    return text


class CheckCiSteps(unittest.TestCase):
    def test_every_step_once_over_parallel_jobs_passes(self):
        CHECK["check"](SCRIPT, workflow(lint=["fmt", "clippy"], test=["test"], musl=["musl"],
                                        action=["action"]))

    def test_a_missing_step_a_repeated_one_and_an_unknown_one_fail(self):
        cases = {
            "missing": workflow(lint=["fmt clippy"], test=["test"], action=["action"]),
            "repeated": workflow(lint=["fmt clippy"], test=["test musl"], musl=["musl"], action=["action"]),
            "unknown": workflow(lint=["fmt clippy"], test=["test"], musl=["musl"], action=["action lint"]),
        }
        for case, text in cases.items():
            with self.assertRaises(ValueError, msg=case):
                CHECK["check"](SCRIPT, text)

    def test_a_job_runs_its_steps_in_the_scripts_order(self):
        with self.assertRaises(ValueError):
            CHECK["check"](SCRIPT, workflow(lint=["clippy fmt"], test=["test"], musl=["musl"],
                                            action=["action"]))

    def test_musl_must_not_skip_in_ci(self):
        with self.assertRaisesRegex(ValueError, "KRONIK_TEST_MUSL=require"):
            CHECK["check"]("set -- musl\n", "run: scripts/ci.sh musl\n")

    def test_a_step_that_skips_needs_its_require_variable(self):
        script = 'if [ "$#" -eq 0 ]; then\n    set -- test s3 foreign\nfi\n'
        def text(s3_env, foreign_cmd):
            return ("name: CI\njobs:\n"
                    "  test:\n    steps:\n      - run: scripts/ci.sh test\n"
                    f"  s3:\n    steps:\n      - env:\n{s3_env}        run: scripts/ci.sh s3\n"
                    f"  foreign:\n    steps:\n      - run: {foreign_cmd}\n")
        CHECK["check"](script, text("          KRONIK_TEST_S3: require\n",
                                    "sudo -E env KRONIK_FOREIGN_TESTS=require scripts/ci.sh foreign"))
        for case, (s3_env, foreign_cmd) in {
            "s3 without require": ("          OTHER: 1\n",
                                   "KRONIK_FOREIGN_TESTS=require scripts/ci.sh foreign"),
            "s3 with another value": ("          KRONIK_TEST_S3: skip\n",
                                      "KRONIK_FOREIGN_TESTS=require scripts/ci.sh foreign"),
            "foreign without require": ("          KRONIK_TEST_S3: require\n",
                                        "scripts/ci.sh foreign"),
            "foreign's require only in a comment": (
                "          KRONIK_TEST_S3: require\n",
                "scripts/ci.sh foreign\n      # KRONIK_FOREIGN_TESTS=require fails a skip."),
        }.items():
            with self.assertRaises(ValueError, msg=case):
                CHECK["check"](script, text(s3_env, foreign_cmd))

    def test_the_require_variable_must_reach_the_step_that_runs_the_check(self):
        script = 'if [ "$#" -eq 0 ]; then\n    set -- test s3\nfi\n'
        def text(s3_job, top=""):
            return (f"name: CI\n{top}jobs:\n"
                    "  test:\n    steps:\n      - run: scripts/ci.sh test\n"
                    f"  s3:\n{s3_job}")
        guarded = "      - name: s3\n        run: scripts/ci.sh s3\n"
        for case, (job, top) in {
            "the step's env": (("    steps:\n      - name: s3\n        env:\n"
                                "          KRONIK_TEST_S3: require\n        run: scripts/ci.sh s3\n"), ""),
            "the step's run": (("    steps:\n      - run: |\n          export KRONIK_TEST_S3=require\n"
                                "          scripts/ci.sh s3\n"), ""),
            "the job's env": ("    env:\n      KRONIK_TEST_S3: require\n    steps:\n" + guarded, ""),
            "the workflow's env": ("    steps:\n" + guarded, "env:\n  KRONIK_TEST_S3: require\n"),
        }.items():
            with self.subTest(case):
                CHECK["check"](script, text(job, top))
        for case, (job, top) in {
            "a sibling step's env": ("    steps:\n      - env:\n          KRONIK_TEST_S3: require\n"
                                     "        run: echo required\n" + guarded, ""),
            "a sibling step's run": ("    steps:\n      - run: KRONIK_TEST_S3=require echo required\n"
                                     + guarded, ""),
            "a later sibling's env": ("    steps:\n" + guarded + "      - env:\n"
                                      "          KRONIK_TEST_S3: require\n        run: echo late\n", ""),
            "the step's env overrides the job's": (
                ("    env:\n      KRONIK_TEST_S3: require\n    steps:\n      - env:\n"
                 "          KRONIK_TEST_S3: skip\n        run: scripts/ci.sh s3\n"), ""),
            "the job's env overrides the workflow's": (
                "    env:\n      KRONIK_TEST_S3: skip\n    steps:\n" + guarded,
                "env:\n  KRONIK_TEST_S3: require\n"),
        }.items():
            with self.subTest(case), self.assertRaisesRegex(ValueError, "s3 without KRONIK_TEST_S3=require"):
                CHECK["check"](script, text(job, top))

    def test_only_a_command_in_run_counts(self):
        for item in (
            "run: echo scripts/ci.sh test",
            "run: 'echo scripts/ci.sh test'",
            "run: echo 'scripts/ci.sh test'",
            "name: scripts/ci.sh test\n        run: echo preparing",
            "env:\n          EXAMPLE: scripts/ci.sh test\n        run: echo preparing",
            "run: echo preparing # scripts/ci.sh test",
            "run: |\n          # scripts/ci.sh test\n          echo preparing",
            "run: env LABEL=ci echo scripts/ci.sh test",
            "run: sudo -E env PATH=x echo scripts/ci.sh test",
        ):
            with self.subTest(item), self.assertRaisesRegex(ValueError, r"missing: \['test'\]"):
                CHECK["check"]("set -- test\n", f"jobs:\n  tests:\n    steps:\n      - {item}\n")

    def test_require_must_reach_the_command_in_the_run_block(self):
        for run in (
            "KRONIK_TEST_S3=require echo preparing\n  scripts/ci.sh s3",
            "scripts/ci.sh s3 # KRONIK_TEST_S3=require",
            "echo KRONIK_TEST_S3=require; scripts/ci.sh s3",
            "scripts/ci.sh s3\n  export KRONIK_TEST_S3=require",
            "KRONIK_TEST_S3=require-later scripts/ci.sh s3",
            "KRONIK_TEST_S3=require\n  scripts/ci.sh s3",
            "export KRONIK_TEST_S3=require\n  unset KRONIK_TEST_S3\n  export KRONIK_TEST_S3\n  scripts/ci.sh s3",
            "export KRONIK_TEST_S3=require\n  KRONIK_TEST_S3=skip\n  scripts/ci.sh s3",
            "export KRONIK_TEST_S3=require; KRONIK_TEST_S3=skip scripts/ci.sh s3",
        ):
            with self.subTest(run), self.assertRaisesRegex(ValueError, "s3 without KRONIK_TEST_S3=require"):
                CHECK["check"]("set -- s3\n", f"run: |\n  {run}\n")
        for run in (
            "KRONIK_TEST_S3='require' scripts/ci.sh s3",
            "env KRONIK_TEST_S3=require ./scripts/ci.sh s3",
            "export KRONIK_TEST_S3=require; echo preparing && scripts/ci.sh s3",
            "KRONIK_TEST_S3=require; export KRONIK_TEST_S3; sudo -E scripts/ci.sh s3",
            "sudo -E env \"PATH=$PATH\" KRONIK_TEST_S3=require \\\n    scripts/ci.sh s3 || status=$?",
        ):
            with self.subTest(run):
                CHECK["check"]("set -- s3\n", f"run: |\n  {run}\n")

    def test_local_assignments_do_not_carry_over_between_ci_calls(self):
        run = "run: |\n  KRONIK_TEST_S3=require scripts/ci.sh fmt\n  scripts/ci.sh s3\n"
        with self.assertRaisesRegex(ValueError, "s3 without KRONIK_TEST_S3=require"):
            CHECK["check"]("set -- fmt s3\n", run)
        CHECK["check"]("set -- fmt s3\n", "run: 'scripts/ci.sh fmt; KRONIK_TEST_S3=require scripts/ci.sh s3'\n")

    def test_env_requires_an_exact_value(self):
        for value in ("require-later", "'require-later'", "skip # KRONIK_TEST_S3: require"):
            with self.subTest(value), self.assertRaisesRegex(ValueError, "s3 without KRONIK_TEST_S3=require"):
                CHECK["check"]("set -- s3\n", f"env:\n  KRONIK_TEST_S3: {value}\nrun: scripts/ci.sh s3\n")
        CHECK["check"]("set -- s3\n", "env:\n  KRONIK_TEST_S3: 'require' # mandatory\nrun: scripts/ci.sh s3\n")

    def test_identity_needs_libfaketime_required(self):
        script = 'if [ "$#" -eq 0 ]; then\n    set -- test identity\nfi\n'
        def text(identity):
            return ("name: CI\njobs:\n"
                    "  test:\n    steps:\n      - run: scripts/ci.sh test\n"
                    f"  identity:\n    steps:\n{identity}")
        CHECK["check"](script, text("      - env:\n          KRONIK_TEST_FAKETIME: require\n"
                                    "        run: scripts/ci.sh identity\n"))
        with self.assertRaisesRegex(ValueError, "identity without KRONIK_TEST_FAKETIME=require"):
            CHECK["check"](script, text("      - run: scripts/ci.sh identity\n"))

    def test_a_call_may_span_continued_lines_and_end_in_a_comment(self):
        CHECK["check"](SMALL, "run: scripts/ci.sh fmt test\\\n    action # selected checks\n")

    def test_a_sudo_call_and_a_shell_failure_handler_are_calls(self):
        CHECK["check"](SMALL, "run: scripts/ci.sh fmt test\n"
                              "  sudo -E env PATH=x scripts/ci.sh action || status=$?\n")

    def test_a_bare_call_runs_the_defaults_and_comment_lines_are_not_calls(self):
        CHECK["check"](SMALL, "# scripts/ci.sh unknown\nrun: scripts/ci.sh # all defaults\n")

    def test_hyphenated_step_names_are_whole_steps(self):
        script = "set -- foreign foreign-extra other-job\n"
        run = "run: KRONIK_FOREIGN_TESTS=require scripts/ci.sh "
        CHECK["check"](script, run + "foreign foreign-extra other-job\n")
        with self.assertRaisesRegex(ValueError, "missing"):
            CHECK["check"](script, run + "foreign other-job\n")
        with self.assertRaisesRegex(ValueError, "unknown"):
            CHECK["check"](script, run + "foreign foreign-extr other-job\n")

    def test_a_workflow_without_calls_misses_every_step(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            CHECK["check"](SMALL, "# no CI calls")

    def test_a_script_without_a_default_list_fails(self):
        with self.assertRaisesRegex(ValueError, "no default"):
            CHECK["check"]("# no defaults", "run: scripts/ci.sh fmt")

    def test_jobs_may_run_their_steps_in_any_job_order(self):
        CHECK["check"](SMALL, "on:\n  workflow_dispatch:\njobs:\n"
                              "  first:\n    steps:\n      - run: scripts/ci.sh action\n\n"
                              "  second:  # the other job\n    steps:\n"
                              "      - run: scripts/ci.sh fmt\n      - run: scripts/ci.sh test\n")

    def test_the_repository_runs_every_step_and_musl_in_a_job_of_its_own(self):
        script = (ROOT / "scripts/ci.sh").read_text()
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        CHECK["check"](script, text)
        jobs = CHECK["jobs"](text)
        for job in ("musl", "s3"):
            self.assertEqual([args for args, _ in CHECK["job_calls"](jobs[job], {})], [[job]])


if __name__ == "__main__":
    unittest.main()
