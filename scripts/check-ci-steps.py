#!/usr/bin/env python3
"""Check that the workflow runs every default ci.sh step exactly once.

The steps may be spread over parallel jobs. Each job runs its steps in the
order ci.sh lists them, since a later step of a job can use what an earlier
one built. A step that skips with a message where its environment is missing
(foreign without root and runsc, s3 without docker, identity's todo-ts
without libfaketime) must run with its variable set to `require`, so that CI
never passes by skipping. The workflow step that runs it sets the variable in
its `run:` commands, or the innermost `env:` that names the variable (the
step's, its job's or the workflow's) sets it: a step's `env:` does not reach
the other steps of its job. The workflow is read as text, so the check needs
no YAML library.
"""

import pathlib
import re
import shlex
import sys


def keys(text):
    """The value of each key of the block mapping in `text`, by key: the rest
    of the key's line and the lines under it. The mapping ends at a line
    indented less than its first key."""
    found = {}
    indent = name = None
    for line in text.splitlines():
        if line.strip() == "" or line.lstrip().startswith("#"):
            if name is not None:
                found[name] += line + "\n"
            continue
        width = len(line) - len(line.lstrip())
        if indent is None:
            indent = width
        if width < indent:
            break
        header = re.match(r"([A-Za-z0-9_-]+):(?=\s|$)(.*)", line[width:])
        if width == indent and header:
            name = header.group(1)
            if name in found:
                raise ValueError(f"workflow defines {name} twice")
            found[name] = header.group(2) + "\n"
        elif name is not None:
            found[name] += line + "\n"
    return found


def jobs(workflow):
    """The text of each job under the top-level `jobs:` key, by job id. A text
    without that key is one job, named ``workflow``."""
    top = keys(workflow)
    return keys(top["jobs"]) if "jobs" in top else {"workflow": workflow}


def job_steps(job):
    """The text of each item of a job's `steps:` list, its `-` made a space so
    that the item reads as a mapping. A job without that key is one step."""
    listed = keys(job).get("steps")
    if listed is None:
        return [job]
    found = []
    indent = None
    for line in listed.splitlines():
        item = re.match(r"[ \t]*-(?=\s|$)", line)
        if item and indent in (None, item.end() - 1):
            indent = item.end() - 1
            found.append(line[:indent] + " " + line[item.end():] + "\n")
        elif found:
            found[-1] += line + "\n"
    return found


def calls(text, steps):
    """The ci.sh steps that the commands in `text` run, in order."""
    runs = []
    for line in re.sub(r"\\\n[ \t]*", " ", text).splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = re.search(r"\bscripts/ci\.sh\b(.*)", line)
        if match is None:
            continue
        lexer = shlex.shlex(match.group(1), posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split = True
        args = []
        for arg in lexer:
            if arg and arg[0] in ";&|()<>":
                break
            args.append(arg)
        runs.extend(args or steps)
    return runs


REQUIRED = {"foreign": "KRONIK_FOREIGN_TESTS", "s3": "KRONIK_TEST_S3",
            "identity": "KRONIK_TEST_FAKETIME"}


def requires(run, envs, variable):
    """Whether a step sets `variable` to `require` in its `run:` commands, or
    the first of `envs`, innermost first, that names it sets it to `require`.
    A comment that names it does not count."""
    def code(text):
        return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    setting = rf"\b{variable}(?:=|:[ \t]*)[\"']?require\b"
    if re.search(setting, code(run)):
        return True
    for env in envs:
        if re.search(rf"\b{variable}[ \t]*:", code(env)):
            return re.search(setting, code(env)) is not None
    return False


def check(script, workflow):
    match = re.search(r"^\s*set -- ([a-z0-9 -]+)$", script, re.M)
    if match is None:
        raise ValueError("scripts/ci.sh has no default step inventory")
    steps = match.group(1).split()
    where = {}
    defaults = keys(workflow).get("env", "")
    for job, text in jobs(workflow).items():
        runs = []
        env = keys(text).get("env", "")
        for item in job_steps(text):
            fields = keys(item)
            envs = (fields.get("env", ""), env, defaults)
            for step in calls(item, steps):
                variable = REQUIRED.get(step)
                if variable and not requires(fields.get("run", ""), envs, variable):
                    raise ValueError(f"job {job} runs {step} without {variable}=require in that step")
                runs.append(step)
        unknown = sorted(set(runs) - set(steps))
        if unknown:
            raise ValueError(f"workflow calls unknown ci.sh steps: {unknown}")
        if runs != sorted(runs, key=steps.index):
            raise ValueError(f"job {job} runs {runs}, not in the order of ci.sh's {steps}")
        for step in runs:
            where.setdefault(step, []).append(job)
    twice = {step: names for step, names in where.items() if len(names) > 1}
    if twice:
        raise ValueError(f"workflow runs ci.sh steps more than once: {twice}")
    missing = [step for step in steps if step not in where]
    if missing:
        raise ValueError(f"workflow does not run every ci.sh step {steps}; missing: {missing}")


if __name__ == "__main__":
    root = pathlib.Path(__file__).resolve().parent.parent
    try:
        check((root / "scripts/ci.sh").read_text(),
              (root / ".github/workflows/ci.yml").read_text())
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
