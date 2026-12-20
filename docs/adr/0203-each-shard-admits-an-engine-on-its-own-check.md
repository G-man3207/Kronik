# 0203. Each shard admits an engine on its own check

- **Status:** Proposed. Ships with the per-shard engine admission (#2001) and
  awaits a maintainer's acceptance.
- **Date:** 2026-12-19

## Context

The build brief's M19 says that a shard never runs two engine versions at
the same time, and that the switch for each shard is written as an
`EngineUpgrade` record. M6 gave a single node its gate: `kronik upgrade
check` replays recent history with the new binary and writes a report, and
the start appends `EngineUpgrade` only with a passing report for the exact
pair of engines (docs/design/m6-storage.md §7).

In a cluster of several shards that gate covered shard 0 alone. The check
replayed the member's copy of shard 0, and only shard 0's node read the
report. A member with another binary ran the turns of every other shard it
led without a check and without a record, and a member on the old binary
ran them again after it.

A shard's log is also not a history of its own. Its actors receive messages
and calls from actors of other shards, whose turns are in those shards'
logs, and its calls to other shards are answered there. The identity replay
of M3 starts from root inputs and runs their consequences: on such a log it
does not run the turns that other shards caused, and reports them as
missing. So even shard 0's check read a busy cluster as a behavior change.

## Decision

1. **A report is of one shard and of one log.** The check writes it into
   the shard's own data directory: `<data>/upgrade/<engine>.json` for shard
   0, `<data>/shards/<s>/upgrade/<engine>.json` above it. The report keeps
   its schema, `kronik.upgrade-check/v1`, and gains `shard` and
   `checked_through_hash`, the BLAKE3 of the kind and the encoding of the
   record at `checked_through_lsn`. A report is still local to its member
   and is not replicated.
2. **Every shard's node has the gate.** When the engine that the shard's
   state names differs from the binary's, the node starts only with a
   report for that pair of engines and that shard, which passed, and whose
   record at `checked_through_lsn` is the one the log holds there. It then
   appends `EngineUpgrade` to the shard's own log, after the log is replayed
   and before an open turn runs again or anything is served. Otherwise the
   start fails with `ENGINE_VERSION_MISMATCH`. A report of another shard, of
   another log, or of entries that the log has replaced since allows
   nothing, in whatever directory it lies. A report also allows one change
   of engines: when the log holds an `EngineUpgrade` after
   `checked_through_lsn`, the report is refused. A report stays on the
   member's disk, and without this rule the report of a change from A to B
   allowed that change again after the shard had gone back to A, with
   history between the two that no check had replayed.
3. **A refusal costs the member that shard, not the others.** Shard 0's
   refusal stops the member, as a single node's does. Above shard 0 the
   member gives the shard's leadership up, stays out of its group for five
   seconds so that a member whose engine is the shard's can be elected, and
   follows it again. It asks again each time it leads the shard, because
   the check can run next to the daemon and may have written the report by
   then, and logs the refusal once a minute.
4. **A shard's check replays the shard's own log.** An input that an actor
   of another shard sent (a message, a call or a compensation) starts from
   its recording, as a root input does, and counts with the root inputs. A
   call to an actor of another shard gets the recorded result of the same
   request; a request that the recorded turn did not make is refused, so
   the turn differs from its recording. A message to another shard is
   compared in its sender's record and is not delivered, and production's
   `OutboxDelivered` is applied at its place. Which shard an actor is on
   comes from the cluster's hash, the member's shard count and the pinned
   actors of its membership book. The replay is the continuous one only:
   the isolated mode pairs turns by their root input's tree, and a tree
   that leaves a shard and comes back is not one tree in that shard's log.
5. **`kronik upgrade check` on a member checks every shard.** It replays
   each shard whose log the member holds and writes one report for each. It
   exits 0 only when no shard has a verified difference, and a shard whose
   check cannot run fails the command. A shard above 0 that has no log on
   the member yet is named (`shards_without_log`) and gets no report. A
   single node, and a cluster made with `--shards 1`, are checked as
   before, in both modes.
6. **A member checks a shard it follows from its snapshots (#2123).** The
   check starts from a snapshot that the floors allow: none from before
   the earliest erasure (docs/design/m8-privacy.md §6.6) and none between
   the base and the switch of the newest `StateRebase` (ADR 0017). The
   floors are in the shard's `state.db`, which only the shard's leader
   writes, and a follower deletes the one its last leadership left at an
   erasure. On a member without that file, the floors are those that a
   start from the member's newest snapshot would have: that snapshot's
   `state.db`, and the switches in the log after it. An erasure in the log
   after the newest snapshot is after every snapshot the member holds, and
   rules them all out, also when that snapshot's own state names an
   earlier erasure. A `state.db` that is there and cannot be read still
   stops the check (#2063).

## Alternatives

- **One report for the member, with a list of shards.** A shard's node would
  read a file outside its directory, and one shard's check would rewrite the
  evidence of the others. A report for each shard lets each shard switch on
  its own evidence.
- **Bind a report to its shard number only.** A report copied from another
  cluster, or edited to name another shard, would pass. The record's hash
  ties it to the bytes that were replayed.
- **Replay the cluster as a whole.** That needs M18's consistent cut and its
  order of delivery between shards, which are not built. An engine change
  asks less: that each recorded turn comes out the same from its recorded
  input, and the recordings at a shard's edges give that.
- **Count the turns that cross shards as unverifiable.** Most turns of a
  busy cluster would go unverified, or the check would never pass.
- **Decide once for the cluster, in shard 0's log.** A check verifies one
  binary against one copy of a log. Clearing a cluster with one record is a
  decision for `kronik upgrade roll` (#2003), which this does not build.
- **Refuse at the member's start for every shard.** The engine of a shard
  can change while the member follows it, so the question has an answer
  only when the member is about to run the shard's turns.
- **Stop campaigning for a refused shard until the member restarts.** It
  would end the elections that a refusing member wins. But during a change
  of engines most members refuse a shard that has switched, and they can
  be the ones with its newest entries. On three machines, with this rule
  tried, the member on the new engine was stopped, and the two others were
  elected in turn, refused the shard and stopped campaigning. The member
  that came back was two entries behind and could not be elected, and the
  shard had no leader until one of the others restarted. A member that
  refuses the engine therefore stays electable: while it leads, the member
  that was behind receives the entries it lacks, and the pause lets it
  win. It also takes a report without a restart.
- **Take a follower's floors from its earliest erasure, as a leader's
  `state.db` has them.** With an earlier erasure in its snapshot, that
  floor allows the snapshots between the two erasures, and they hold the
  rows of the later one. A leader deletes those once it has a snapshot
  after the erasure; a follower keeps them until it has fetched that one.
- **Ask the shard's leader for the floors.** The check runs offline,
  beside a daemon or without one, and must not depend on the cluster.
- **Refuse the check of a shard the member has not led.** Every member that
  joined after the cluster's first start would block an engine change.

## Consequences

- A member that follows a shard checks it from its newest snapshot and the
  log after it. While the log holds an erasure newer than every snapshot
  the member holds, its check replays that shard's log from the first
  record; once retention has deleted that, the check fails as outside
  retention until the member has fetched the leader's snapshot after the
  erasure. Verified by `kronik-sched`'s unit tests of the floors and by
  `kronik-fork/tests/upgrade.rs` and `rebase.rs`, with a data directory
  whose `state.db` is gone as a follower's is.
- A shard that has switched can be led only by members on the new engine,
  until every member runs it. A member on the old engine that is handed such
  a shard refuses it, and the shard has no turns until another member leads
  it. `kronik node drain` (ADR 0201) keeps shards away from a member before
  its binary changes. Going back is the same gate the other way: the old
  binary's own check of every shard, made after the change.
- While only members that refuse a shard are up, they are elected and give
  it up in turn, each after five seconds out of its group. That costs
  terms and elections, not turns, and ends when a member that can run the
  shard is elected.
- Shard 0 is the member's own node, so a member on the old engine that is
  elected to a switched shard 0 stops, and its service starts it again.
  Changing the member that leads shard 0 last keeps shard 0 on the old
  engine while members that would refuse it remain.
- The check replays through `checked_through_lsn`, and the old engine may
  run turns between the check and the switch. They are not replayed, on a
  shard as on a single node; `EngineUpgrade.checked_through_lsn` records
  where the evidence ends.
- Members do not tell each other their engines, so a leader can hand a shard
  to a member that will refuse it. Since ADR 0212 a member that has refused
  the shard declines the hand-over. `kronik upgrade roll`, its health checks
  and its rollback are #2003 (ADR 0212); `kronik cluster status` does not
  show a shard that its leader refuses.
- A report stops being this log's when the record at `checked_through_lsn`
  changes or goes: an erasure or `kronik privacy reseal` that rewrites it,
  retention that deletes it, or a follower's tail that a new leader
  replaced. The start says so and asks for the check again.
- Without the isolated mode, a shard's check of a window with an erasure
  counts more turns as unverifiable than a single node's would (ADR 0109).
- The single node's report gains two fields. A report written before them
  names no log and is refused; the binary that starts is the one that wrote
  the report, so only a report made by hand is affected.
- Verified by `kronik-fork/tests/upgrade_shards.rs` (the replay across two
  shards, and each refusal of the gate), `kronik/tests/cluster_upgrade.rs`
  (the real binary on a member of two shards) and the unit tests of
  `kronik_sched::upgrade`. `scripts/cluster-engine.py` changes the binary
  of every member of a real cluster by the operations guide's steps, under
  load with messages and calls between shards. On three machines and 16
  shards (2026-12-19) it passed from one engine to another and back: every
  member's check passed for every shard, the members on the other engine
  refused exactly the shards that had switched, no acknowledged request
  was lost or ran twice, and every member's copy of every shard's log had
  one `EngineUpgrade` between the turns of the two engines. On the way
  back the refusals were of the reports left from the first change. The
  script needs two binaries, so it does not run in
  `scripts/cluster-docker.py`'s containers or in a workflow.
