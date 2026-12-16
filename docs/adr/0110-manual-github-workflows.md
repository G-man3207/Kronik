# 0110. Hosted workflows start only by hand

- **Status:** Accepted
- **Date:** 2026-11-09

## Context

`.github/workflows/ci.yml` started on every push to `main` and every pull
request. `.github/workflows/nightly.yml` also started from a daily cron. Those
runs use GitHub-hosted runners, and hosted-runner minutes are finite. Starting
the full suite on every push, and the long checks every night, spends that
allowance whether or not anyone needs the run. The nightly jobs are allowed
hours each, and one night starts all of them.

The checks themselves are unchanged. `scripts/ci.sh` is still the local run of
the CI steps. The nightly commands (`scripts/chaos.py`, `scripts/dst.sh`,
`scripts/release.sh`) still exist and still match the Definition of done
volumes in [ADR 0004](0004-deterministic-simulation.md): 200 seeds in an
ordinary CI run, 10,000 seeds and a million-step run in the long workflow, and
a 1,000-cycle crash test. What changes is only when GitHub starts them.

The Release workflow was already `workflow_dispatch` only
([ADR 0100](0100-signed-reproducible-releases.md)). The synthetic M10 workflow
(`.github/workflows/kronik.yml`) is not a general build. It starts only when
`examples/github-flow/proof/change.json` changes, on a real pull request or a
real push from a distinct App bot. A dispatch cannot stand in for those events,
and no manifest is committed, so that workflow does not spend minutes by being
installed.

## Decision

`ci.yml`, `nightly.yml` and `release.yml` start only from `workflow_dispatch`.
No `push`, `pull_request` or `schedule` trigger. A hosted run happens only when
someone starts it from the Actions tab or with `gh workflow run`.

One manual nightly run still starts every job in that workflow. Run the same
commands locally when a hosted run is not needed.

Keep the workflow's `scripts/ci.sh` invocations literal so `check-ci-steps.py`
can compare them with the local defaults without running shell code. Join
continued lines and stop at shell operators: a failure handler is not a
step. A job that could skip a check must set its `KRONIK_*` variable to
`require`, including `KRONIK_TEST_FAKETIME` for the `todo-ts` replay.

Do not convert `.github/workflows/kronik.yml` to `workflow_dispatch`. Its jobs
require a real pull request and a real bot push; a manual run would not be the
proof, and the workflow must not grow a dispatch path that pretends to be one.

## Alternatives

- **Keep the triggers and disable the workflows in the GitHub UI.** The
  allowance is safe only until someone re-enables them. The repository would
  still say that a push starts CI.
- **Path filters or a cheaper runner.** A push would still start work, and the
  nightly cron would still spend minutes every day.
- **Make the proof workflow manual too.** That would either no-op (its jobs
  refuse a dispatch) or weaken the rule that a dispatch is not an approval.

## Consequences

- A pull request is not checked on GitHub unless someone starts CI on that
  ref. `scripts/ci.sh` is the check to run before pushing. A local
  pre-commit hook runs formatting, hygiene and cargo-deny
  ([ADR 0163](0163-commit-hook-and-duplicate-crates.md)). It does not start
  a hosted run, and `git commit --no-verify` skips it.
- The WASI 0.3 gate job no longer reports every night. It still runs when the
  nightly workflow is started, and its unit tests still run in `scripts/ci.sh
  action`. The job and its unit tests were later removed when the gate became
  a manual check ([ADR 0070](0070-wasi-http-outgoing-handler.md#amendment-2026-11-26-m22-the-gate-is-checked-by-hand)).
- Revisit this if hosted minutes stop being the constraint, or if a required
  status check has to follow every pull request again. Restoring a push or
  pull-request trigger on `ci.yml` must ignore
  `examples/github-flow/proof/change.json`, which remains the proof workflow's
  only path.

## Amendment 2026-11-29: what runs before a change reaches main

No hosted check starts on a pull request or a push; the reason above still
holds (#884). Two practices stand in for it:

- A pull request's description lists the `scripts/ci.sh` steps that were run
  and their results.
- Before each release, a maintainer starts `ci.yml` on the commit to be
  tagged, and the release waits until it passes. The wiki's Project status
  page records the date and commit of the last green hosted run.

A pre-push hook that runs `clippy` was not chosen: it costs minutes on every
push, and like the pre-commit hook it does not run in a linked worktree. A
hosted check on every pull request was not chosen either, because it spends the
minutes this decision saves.
