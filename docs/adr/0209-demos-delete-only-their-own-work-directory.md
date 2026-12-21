# 0209. A demo deletes only a work directory that a demo made

- **Status:** Proposed. Ships with the fix for #2072 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

The demos under `demo/` take a work directory as their first argument. Before
the fix, each one deleted that directory with `rm -rf` before it started,
whatever the directory held. A typo, a reused directory or `/` could destroy
unrelated files. The demos' external fixture modes already refused an
existing directory.

## Decision

Every demo (`billing.sh`, the `payments-platform-*.sh` demos,
`verify-change.sh`, `vps-otel.sh` and `vps-restore.sh`) makes its work
directory with `demo_workdir` of `scripts/lib.sh`:

- It refuses `/`, a directory right below it, `$HOME`, the checkout and any
  directory that holds one of them, after resolving `..` and symbolic links.
  `KRONIK_DEMO_RESET=1` does not lift this.
- A directory that does not exist is created with an empty `.kronik-demo`
  file in it.
- An existing path is deleted only if it holds `.kronik-demo` or if
  `KRONIK_DEMO_RESET=1` is set. Otherwise the demo exits with status 2 and
  says how to proceed. Before it deletes the path, the demo prints it and
  unmounts the network namespace that gVisor mounted under `run/` in an
  earlier foreign run.

## Alternatives

Recognizing a demo's directory by what it holds (`kronik.toml`,
`serve.log`, `api.sock`) would also match a data directory that an operator
set up. A command-line flag would not fit the demos' interface: their
positional arguments are WORKDIR and PORT, and they read their options from
environment variables (`KRONIK_BIN`, `GUESTS`, `KRONIK_DEMO_*`). Refusing every
existing directory would make rerunning a demo in its default directory, the
common case, a manual step. Accepting an existing empty directory would make
an exception for a directory that the demo did not make.

## Consequences

A directory left by a demo from before the fix has no `.kronik-demo`. The
first run after the fix refuses it, and the operator removes it or sets
`KRONIK_DEMO_RESET=1`. `KRONIK_DEMO_RESET=1` still deletes any other
existing path that passes the checks, a project directory included: the
operator made that choice explicitly. `scripts/tests/test_demo_workdir.py`
covers each case.

## Amendment (2026-12-21): acceptance work directories

The four acceptance scripts in #2234 (`scripts/README.md`) share the
demos' path checks but not their marker or reset switch.
CI runs these scripts in succession. A rerun may replace its own results,
not a demo's or another script's. The directory and the script's regular
marker file must belong to the running user; a symbolic link is not a
marker. Create the final directory exclusively so a path that appeared
during setup cannot be marked as ours.
