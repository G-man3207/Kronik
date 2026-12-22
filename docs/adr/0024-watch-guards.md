# 0024. Watch after promote: guards from the log

- **Status:** Accepted
- **Date:** 2026-10-27

## Context

M11: "`kronik watch <deployment> --for 10m` compares the error rate and
latency after the deployment's `effective_lsn` with a window before it.
The rules are `[[guard]]` in the policy, with action `alert` or
`rollback`. On a breach a `GuardTriggered` record with the metrics is
written, and a rollback runs if it is allowed; a deployment with a schema
change alerts instead." Everything is history (I5), and the watch adds no
concept (I13).

The process-wide metrics (`kronik_turn_duration_seconds`) are write-only by
design and are not in the log; the log had no wall latency of a turn.

## Decision

- **Metrics from the log only.** Error rate from turn outcomes; latency
  from a new, additive `TurnRecord.duration_us` (field 23) the node writes.
  Windows are by logical time around the deployment and filtered by
  `config_epoch`, so the same log gives the same metrics.
- **Guards in the policy file.** `[[guard]]` next to `[[rule]]`, the same
  CEL engine and limits, the variable `guard` instead of `diff`. An
  erroring guard fires as `alert`. Without guards, two defaults apply:
  error rate up (rollback) and p99 up (alert), each after 10 turns.
- **A daemon job per watch**, persisted under `<data>/watches/` and
  resumed after a restart, like proposal jobs (ADR 0022) but resumable,
  because it is cheap to recompute from the log.
- **Record kind 17 `GuardTriggered`**, informational, written once per
  guard and watch with both windows, the LSN the metrics observed through
  and the outcome.
- **Rollback first, then the record.** The record holds the outcome and
  the rollback's epoch, which are known only after the attempt. A crash in
  between is closed at resume: a rollback deployment whose audit names the
  watch is recorded, not repeated.
- **Schema changes alert.** The rollback path's own check decides
  (`ROLLBACK_SCHEMA_CHANGED`); the record says `ROLLBACK_REFUSED_SCHEMA`.

## Alternatives

- **Gateway status codes and response times.** Not in the log; a watch
  could not be checked or resumed from history.
- **`fuel_used` as latency.** Deterministic but not what an operator calls
  latency; a slow external call costs no fuel.
- **Write `GuardTriggered` before the rollback.** It would need a second
  record when the rollback fails, or claim an epoch that did not exist yet.
- **A separate guards file or record.** A second policy concept; the
  rules file is already versioned by `Policy` records.

## Amendment (2026-10-27): a watch never undoes a later deployment

A guard's rollback could revert a newer deployment, and the statistics
could roll back healthy code.

- **Only the latest deployment of its kinds is watched**, and the window
  after it ends at the first later `Deployment` that touches one of them.
  The watch then ends `superseded` and acts no more: the code it judged no
  longer runs.
- **The rollback pins the watched code.** Its `CodeSwitch` pins the
  watched deployment's `KindVersion`s, checked under the deploy lock with
  the switch, so the plan read outside the lock holds and only the watched
  kinds go back. A failed pin ends the watch `superseded`. The switch
  also checks the watched deployment's epoch, not only its code
  (amendment below, #1934).
- **A rollback without its record is recorded at resume** for the guard
  its audit reason names, without evaluating again.
- **Statistics.** No evaluation before the first turn after the
  deployment. An erroring guard no longer fires: it alerts once and is
  evaluated again. A guard naming `diff` is refused. `REJECTED` turns are
  client errors, not failures; a committed HTTP 5xx is a failure. Turns
  without a duration are not latency samples. The default rollback needs
  20 turns and 3 failures, the latency alert a measured p99 before.
- **Control.** `kronik watches stop`; `--for` at most 24 hours; a `guard`
  key, even `guard = []`, replaces the defaults, and `policy show` prints
  the guards in force.

## Amendment 2026-12-16: the rollback pins the watched deployment (#1934)

The pins compared code hashes only. A later deployment of a watched kind
that put the same code back (another build, then the watched one again)
could land between the watch's read of the log and its switch. It passed
the pins, and the watch rolled it back: an older watch undid a newer
deployment, which the amendment above rules out.

The watch's switch (`Node::switch_code_from_guard`) now also checks, under
the deploy lock with the pins, that the watched deployment is still the
last one of each of its kinds: the epoch that the state's `kinds` table
holds for the kind, which every `Deployment` and rebase switch naming the
kind sets. Any other epoch is `PROPOSAL_STALE`: nothing is rolled back and
the watch ends `superseded`, as its read of the log would have ended it. A
later deployment that names only other kinds changes no watched kind's
epoch and leaves the watch running. Promote and `kronik rollback` are
unchanged: their pins still compare code.

## Amendment 2026-12-21: refuse a partial deployment watch (#2235)

A deployment takes effect on every shard, but the watch reads the log
of shard 0 alone ([ADR 0171](0171-shards-a-node-per-led-shard.md)).
An idle shard can hide a regression elsewhere. A busy one can trigger a
rollback that the combined error rate would not justify.

With more than one shard, refuse a start or dry run with `NOT_IMPLEMENTED`
before auditing a start. Fail unfinished watches at startup with the same
error, clearing partial metrics but keeping any recorded guard outcomes.
Leave finished watches as history. Standalone and one-shard watches still
have the whole log.

A warning would not prevent an automatic rollback. Supporting such a watch
requires both windows across all shards, including evidence of which
committed positions they cover. A missing shard is not an empty window.

## Amendment 2026-12-21: maintain exact latency ranks during the scan (#2264)

Sorting all measured turns again at each evaluation made even an idle
watch hold up `stop`. An approximate histogram could change which side
of a guard threshold a deployment falls on.

Count occurrences by duration in one ordered map per window. For each of
p50 and p99 keep the duration and the counts strictly below it and at or
below it. With `n` measurements the one-based ranks are `ceil(n / 2)` and
`n - floor(n / 100)`. Each insertion advances a rank by zero or one and
adds at most one measurement below the current duration. So if the rank
leaves the current group of equal durations, it moves to the previous or
next distinct duration, never farther.

The scan updates both ranks before taking the lock shared with `stop`.
An update costs logarithmic time in the number of distinct durations;
reading either percentile takes constant time. The map uses more space
than a vector when every duration is distinct, but repeated measurements
of the same duration share a count.

## Amendment 2026-12-22: a missing baseline is not an idle one (#2449)

Retention can remove turns before a deployment without removing the
deployment. Counting only surviving turns could either hide a regression
or roll back an improvement. The configured history length is not proof
of coverage: it can change, and compaction can lag behind it.

Start at LSN 1 unless a segment or snapshot bounds the skipped prefix's
logical time strictly below the start of the baseline. Equality is not
enough: turns can share a millisecond. Check the next unread LSN against
the log listing used for each read. A running watch need not pin turns
it has already counted, but a restart must prove coverage again.

Refuse an incomplete comparison, including a dry run. Recover committed
rollbacks before failing a resumed watch: the deployment survives
compaction, and a retained guard record or saved outcome must not be
duplicated. If only the deployment establishes the rollback, record that
fact without invented measurements.
