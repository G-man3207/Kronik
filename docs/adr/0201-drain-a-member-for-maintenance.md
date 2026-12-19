# 0201. Drain a member for maintenance

- **Status:** Proposed. Ships with `kronik node drain` (#1999) and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-19

## Context

The build brief's M17 has `kronik node drain <node>` move all leadership
away before maintenance. `kronik cluster leave` (ADR 0171, point 8) cannot
stand in for it: it retires the member's id for good. Stopping a member that
leads costs each of its shards an election timeout. Handing its shards over
once does not last: each leader returns a shard to its preferred leader
within seconds. Nor can the drained state live in the member's process,
because losing shard 0 restarts it (ADR 0169).

The brief names no command that ends a drain, and M19's `kronik upgrade
roll` is to drain a member, switch it, check it and go on to the next.

## Decision

1. **A drain is a record on shard 0.** `ClusterMember` gains `optional bool
   drained`: true from the drain on, false once it has ended, absent in a
   member that was never drained. The leader of shard 0 writes it with the
   command's audit, as it does the other membership records, and the audit
   export has `node.drain` and `node.drain.end`. So it outlives restarts and
   leaders. `removed` takes precedence.
2. **A drained member votes and replicates, but is given no shard.** It keeps
   its id, disk and certificate and counts in every quorum. Once a second it
   hands each shard it leads to a voter that is active, has every committed
   entry and neither is drained nor leaves. Appends in flight do not hold
   the handover up ([ADR 0168](0168-raft-of-our-own-on-kroniks-log.md),
   amendment of 2026-12-19). The shards that prefer the drained member
   are shared among the `m` voters that stay: shard `s` of `n` voters prefers
   the `(s / n) mod m`-th of them. The others keep their shards, so a drain
   moves only those it has to. Shard 0 goes last, because its loss restarts
   the member and would cut off the others without a handover. A member that
   was away can lead a shard before it has read the drain from shard 0, and
   hand it to the drained one. That one declines, and the shard stays where it
   is.
3. **Availability comes first.** If other members fail, a drained voter can
   still win an election. It hands the shard over again once another voter is
   ready, and keeps it until then. A member that leaves for good prefers a
   voter that is not drained, but a drained one is better than none: it does
   not decline a shard from such a member.
4. **The drain ends with `kronik node drain <node> --end`**, not with a
   restart or a health check. The member is eligible again from that record
   on: the shards that prefer it return one a second from each leader, and
   shard 0 stays where it is.
5. **The command asks the members.** It runs on any member and reads every
   member's `/status` with its own member's certificate. Each shard the
   drained member leads needs another voter that answers, follows it, has
   what it had committed and is not drained. Otherwise the command fails with
   `UNAVAILABLE`, names the shards and what is wrong with each other member,
   and writes nothing. It does the same, for `--end` too, when shard 0 has no
   leader to record the change. `--dry-run` makes the same checks. After the
   record the command asks once a second, and succeeds after two rounds in a
   row in which no member saw the drained one lead, all had read the drain and
   every shard had a leader. The second round rules out a transfer that a
   leader had begun before it read the drain, which lasts one election timeout
   at most. After three minutes the command gives up; the drain stays.

## Alternatives

- **End the drain when the member restarts, or after a time.** Handing over
  shard 0 is itself a restart, maintenance can take several, and only the
  operator knows when it is over.
- **`kronik node undrain`.** The brief prescribes none. A flag keeps the two
  halves of one procedure in one command.
- **Make the member a learner.** It could not lead, but a cluster of three
  would have two voters, and every shard would have to promote it again.
- **Keep a drained voter from standing for election.** With another member
  down it can be the only one left that has every committed entry, and the
  shard would then have no leader.
- **An operation of the JSON API.** The leader of shard 0 serves it and
  restarts during its own drain. `status` and `leave` use the cluster port
  for the same reason.

## Consequences

- A member of an earlier version ignores the field and would give shards
  back. The command refuses while a member that answers does not report
  `drained`, so every member needs this version before the first drain.
- A drain moves leadership, not the quorum. Stopping the member still needs
  a majority of the other voters on every shard; the operations guide checks
  that first.
- Unit tests in `kronik-cluster` cover the destinations, three connected
  members and the record; `crates/kronik/tests/cluster_drain.rs` drains the
  leader of shard 0 and another shard under counter traffic, and
  `scripts/cluster-drain.py` does so on three hosts.
- Placement on fewer members than all (M17) changes which voters a shard
  has. The rules above read the voters from each shard, not from the cluster.
