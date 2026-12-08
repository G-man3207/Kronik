# 0184. An isolated sample is not promoted

- **Status:** Proposed. Ships with the fix for #1351; a maintainer's
  acceptance is the ruling it awaits.
- **Date:** 2026-12-08

## Context

`summary.verified_through_lsn` is the last main LSN whose root inputs ran
through the fork's code ([m3-fork §5.1](../design/m3-fork.md#51-summary)).
Promote records it on the deployment, and the switch counts the root inputs
in `(verified_through_lsn, lsn]` as unverified.

Continuous replay runs every root input, so with `both` or `continuous` the
whole window is verified. Isolated replay alone, with `--sample` below 100%,
runs a stratified sample ([§6](../design/m3-fork.md#6-sampling)). The diff
still reported the window's end, so a promote of such a proposal counted the
roots the sample skipped as verified. The sample is not a prefix of the
window, so no LSN inside it separates the roots that ran from the ones that
did not.

## Decision

1. A diff whose isolated replay ran without continuous replay, and replayed
   fewer root inputs than the window holds, reports the fork point as
   `verified_through_lsn`: no root input of the window counts as verified.
   The proposal, its approval records and a plain fork's replay carry that
   value too.
2. `kronik promote` refuses a proposal replayed in isolated mode alone with
   a sample below 100%, with `BAD_REQUEST`, before catch-up and on a dry run
   too. Proposing again with `--mode both` (the default), `--mode
   continuous` or `--sample 100%` gives a promotable proposal.
3. `both` and `continuous` are unchanged, with or without a sample.

## Alternatives

- **Promote and count every root in the window as unverified.** The
  deployment would say so honestly, but the switch counts the unverified
  roots under its gate, while new turns wait. Counting a whole window there
  (an hour of traffic by default) instead of the few seconds catch-up
  leaves would stretch the pause, and the deployment would still put code
  in force that most of the window never ran.
- **The longest replayed prefix as `verified_through_lsn`.** Honest, but
  with stratified sampling the first skipped root is almost always the
  window's first, so it is the fork point in practice, and it would still
  need the refusal or the count above.
- **Refuse isolated sampling at propose.** A sampled isolated diff is a
  cheap look at a large window; it only cannot stand for the window at the
  switch.

## Consequences

A deployment no longer claims a sampled isolated replay verified the roots
it skipped. An operator who sets `[replay] default_mode = "isolated"` and a
`sample` below 100% can propose and review, and promotes after proposing
again with `both`, `continuous` or a full sample. The refusal reads the
proposal's options, so a sample below 100% that happened to take every root
(one per stratum) is refused too: catch-up samples the grown window with the
same share and would skip roots again.
