# 0206. Balance shard leadership by committed log records

- **Status:** Proposed. Ships with #2002 and awaits a maintainer's acceptance
  of the load measure, the comparison and the thresholds.
- **Date:** 2026-12-19

## Context

The build brief's M17 asks that a new node gets shards automatically until
the load differs by at most 20 percent between the nodes. It names no
measure, comparison or window.

A shard's leader runs its turns (ADR 0171), so a member's work follows the
shards it leads. Each shard prefers the `s mod n`-th of its voters (ADR 0171,
with a stand-in for a drained voter, ADR 0201). That gives the members equal
numbers of shards, not equal work: with four voters, every shard that is 1
modulo 4 prefers the same member. Shard counts and actor assignments are
fixed, shard 0 stays where it is, and a leadership that moves interrupts the
shard's turns in flight, which the next leader resumes.

Every member replicates every shard, as a voter or a learner (ADRs 0171 and
0202), and so sees each shard's commit index advance. An idle shard commits
nothing: over 45 seconds no commit index of an idle three-member cluster
moved.

## Decision

1. **Measure.** A shard's load is the number of log records it committed in
   the last 60 seconds: the advance of its commit index on a member's own
   replica, which the member's upkeep samples once a second. A member's load
   is the sum over the shards it leads, shard 0 included. Each member works
   this out for every member from its own replicas. Nothing is sent or
   stored for it.
2. **Comparison.** Two members are apart by the difference of their loads as
   a share of the higher one. The brief's bound is 20 %. The rules below act
   above 10 %, so that the measure can vary without crossing the bound.
3. **A busy shard keeps its leader** rather than move to its preferred one
   when the preferred member, with it, would carry more than the leader does
   now. Busy is one record a second or more. Any other shard moves as
   before, so a cluster without work has the placement of ADR 0171, and so
   has one whose work stopped a window ago.
4. **The most loaded member gives one busy shard away** in an upkeep, never
   shard 0: to the least loaded voter of that shard that can lead it
   (active, with every committed entry, staying and not drained), when that
   voter carries more than 10 % less than the member and, with the shard,
   still at least 5 % less than the member does now. Of its busy shards,
   with their preferred leader or not, it picks the one that leaves the
   higher of the two loads lowest. The 5 % is the margin between this rule
   and point 3 on the receiving member, whose figures are of the same
   window a second apart: without it one could undo the other. This move
   comes before a busy shard's move to its preferred leader, and a member
   gives the same shard away at most once a window.
5. **Or in exchange**, when its shards are too coarse for that. The voter may
   then carry up to 5 % more than the member does, if it leads a smaller busy
   shard that point 4 hands back in its own upkeep: the difference of the
   two is at least 5 % of the member's load, and after both moves each of
   them is at least 5 % below what the member carries now. Two members that
   each lead a heavy and a light shard reach this; two equal shards are not
   exchanged.
6. **A member starts its figures again when it first leads a shard**, and
   gives none away until they cover a window. Before that its replicas were
   catching up, and what they fetched is not load. Point 3 applies from the
   start: the figures of a window that is not full yet are low for every
   shard alike.
7. **Settled** is when no rule moves a shard: no member is over 10 % above
   the least loaded voter it could hand a shard to, or neither a shard nor
   an exchange of two fits between them. The second happens when one shard
   carries most of a member's load. No placement of whole shards helps that.
8. **Drains and leaves** are unchanged (ADR 0201): they hand a shard over
   whatever it carries. A drained member counts as carrying nothing and is
   given nothing.
9. **Observation.** Each member exports its figures as the gauge
   `kronik_cluster_member_load`, by member, and logs each move of points 4
   and 5 with the two loads. Under the root service only the member that leads
   shard 0 serves `/metrics`. `kronik cluster status` is unchanged. An
   operator reproduces a member's load from it alone: read
   `local.commit_index` of every shard twice, 60 seconds apart, and sum the
   advances by `leader_member_id`.

## Alternatives

- **CPU time or turns per shard.** Only a shard's leader has them, so the
  others would need a new message or a record in shard 0's log to compare.
  Every replica already sees commits, and each turn costs its leader the
  records it writes, syncs and replicates.
- **A plan in shard 0's log**, written by its leader. One member decides and
  the plan is visible, but it is a format change and a second source for
  what the voters and the member book already say. Members that decide
  from their own replicas need neither. Point 4's margin covers what their
  views differ by.
- **An exchange that the two members agree on first.** Needs a message
  between them. The first member can see in its own figures that the
  second one's rule will hand the smaller shard back.
- **Placing by load alone**, without preferred leaders. An idle cluster has
  no load to place by, and the drain's stand-ins rely on the preference.
- **Every member that is above another gives.** Faster, but two members
  can hand shards to the same third in one second and overshoot.
- **Acting only above 20 %.** A placement at the bound would read as over it
  whenever the measure varies.

## Consequences

Where a busy cluster's shards are led now depends on its traffic, not on
their numbers alone, and a leadership can move while the traffic changes and
a window after it stops. After a drain's end a busy shard returns only while
its preferred member carries less. `scripts/cluster-drain.py` and
`scripts/cluster-engine.py` accept that, and still require that a member
that leads nothing gets a shard that prefers it. The scripts' last reads ask
again when a shard that moves answers 503.

The measure counts records, not their cost: a shard of few expensive turns
looks lighter than it is. A member that leads its first shard while another
of its replicas still catches up counts what that one fetches for a window;
the moves it then makes are ordinary handovers. A cluster that restarts
under load keeps each busy shard where its election put it, unless the
preferred member carries less, until its members' figures cover a window.

Members decide each on its own figures. Two of them can hand a shard to the
same member in one second, which then carries the most and gives one back
by point 4. A member that just joined does that once its figures cover a
window, so for up to a minute after a join the members can be further apart
than the bound.

The unit tests of `kronik-cluster` cover the measure, each rule, and a model
of M17's criterion: three members whose busy shards would all prefer one of
four voters, a fourth that joins, and a planned leave. One test runs three
members with real groups and two busy shards. `scripts/cluster-balance.py`
checks a real cluster the same way, with the script's own measure from
`cluster status` next to every member's gauge, and the `nightly` workflow's
`cluster` job runs it against members in containers.

Revisit the measure when M32 measures a cluster under load, or when a
workload shows that records are a poor stand-in for a shard's cost.
