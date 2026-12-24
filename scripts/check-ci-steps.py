#!/usr/bin/env python3
"""Check that the workflow runs every default ci.sh step exactly once.

The steps may be spread over parallel jobs. Each job runs its steps in the
order ci.sh lists them, since a later step of a job can use what an earlier
one built. A step that skips with a message where its environment is missing
(musl off Linux, foreign without root and runsc, s3 without docker, identity's
todo-ts without libfaketime) must run with its variable set to `require`, so
that CI never passes by skipping. Check literal commands in `run:` with their own
assignments, preceding exports and inherited `env:` values. The workflow is
read as text, so the check needs no YAML library.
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


REQUIRED = {"musl": "KRONIK_TEST_MUSL", "foreign": "KRONIK_FOREIGN_TESTS",
            "s3": "KRONIK_TEST_S3", "identity": "KRONIK_TEST_FAKETIME"}


def environment(fields):
    """The guarded variables declared in this workflow, job or step's env mapping."""
    return {name: bool(re.fullmatch(r"""\s*(?:require|'require'|"require")(?:\s+#.*)*\s*""", value))
            for name, value in keys(fields.get("env", "")).items() if name in REQUIRED.values()}


def commands(run):
    """Literal commands in a run block, excluding comments and failure handlers."""
    for line in re.sub(r"\\\n[ \t]*", " ", run).splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        words: list[str] = []
        for word in lexer:
            if word in (";", "&&"):
                if words:
                    yield words
                    words = []
            elif word.startswith(("#", "&", "|", "(", ")", "<", ">")):
                break
            else:
                words.append(word)
        if words:
            yield words


def assignments(words, index, values):
    while index < len(words) and re.match(r"[A-Za-z_][A-Za-z_0-9]*=", words[index]):
        name, value = words[index].split("=", 1)
        values[name] = value == "require"
        index += 1
    return index


def calls(run, env):
    """Yield each ci.sh argument list and the requirements in force at that call."""
    exported = set(env)
    for words in commands(run):
        if words[0] == "export":
            for word in words[1:]:
                name, assigned, value = word.partition("=")
                exported.add(name)
                if assigned:
                    env[name] = value == "require"
            continue
        if words[0] == "unset":
            for name in words[1:]:
                exported.discard(name)
                env.pop(name, None)
            continue

        local: dict[str, bool] = {}
        index = assignments(words, 0, local)
        if index == len(words):
            env.update(local)
            continue

        preserve = True
        if words[index] == "sudo":
            index += 1
            preserve = index < len(words) and words[index] in ("-E", "--preserve-env")
            if preserve:
                index += 1
            else:
                local.clear()
            index = assignments(words, index, local)
        if index < len(words) and words[index] == "env":
            index = assignments(words, index + 1, local)
        if index < len(words) and words[index] in ("scripts/ci.sh", "./scripts/ci.sh"):
            if preserve:
                for name in exported:
                    local.setdefault(name, env.get(name, False))
            yield words[index + 1:], local


def job_calls(text, defaults):
    env = defaults | environment(keys(text))
    for item in job_steps(text):
        fields = keys(item)
        run = fields.get("run", "")
        quoted = re.fullmatch(r"""[ \t]*(['"])(.*)\1(?:\s+#.*)*\s*""", run)
        if quoted:
            run = quoted.group(2)
        yield from calls(run, env | environment(fields))


def check(script, workflow):
    match = re.search(r"^\s*set -- ([a-z0-9 -]+)$", script, re.MULTILINE)
    if match is None:
        raise ValueError("scripts/ci.sh has no default step inventory")
    steps = match.group(1).split()
    where: dict[str, list[str]] = {}
    defaults = environment(keys(workflow))
    for job, text in jobs(workflow).items():
        runs = []
        for args, required in job_calls(text, defaults):
            for step in args or steps:
                variable = REQUIRED.get(step)
                if variable and not required.get(variable):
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
