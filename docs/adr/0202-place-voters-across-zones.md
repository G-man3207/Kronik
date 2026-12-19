# 0202. Place voters across failure zones

- **Status:** Proposed. Ships with #1998 and awaits a maintainer's acceptance
  of the placement and fallback policy.
- **Date:** 2026-12-19

## Context

Moving a leader does not change which failures can take away a majority.
The build brief's M17 calls for three voting replicas per shard in separate
zones. Every member already replicates every shard (ADR 0171), and shard 0
records member ids and labels. Shard counts and actor assignments are fixed.

## Decision

1. `cluster init` and `cluster join` take an optional `--zone`. Keep it as
   `zone` in the member's labels for the life of its id. Count distinct zones
   of members not marked removed. A drain changes leadership, not votes
   (ADR 0201). Reachability is not a membership decision.
2. Below three zones, keep the all-member voting policy, including unlabeled
   members. With labels, warn that three-zone protection is absent. This
   allows a cluster to start with one member and grow, and to keep working
   if a departure takes away the third zone.
3. Otherwise sort zones by name and members within a zone by id. Number
   slots from zero. Shard `s` takes slots `3s`, `3s + 1` and `3s + 2`.
   With `n` zones, slot `i` uses zone `i mod n` and member
   `floor(i / n) mod m` of its `m` members. Three consecutive slots use
   three different zones, and each visit to a zone advances one member.
   Replicas not selected, including unlabeled ones, remain learners.
4. Use the existing Raft changes, one voter at a time, waiting for each
   configuration to commit. Promote selected learners after catch-up
   (ADRs 0189 and 0194) before dropping surplus votes. Require a ready
   majority in the resulting configuration. A leader never demotes itself:
   transfer to a caught-up voter first, even on shard 0. Remove departed
   members rather than keeping them as learners.
5. A shard 0 learner may miss its own removal when replication to it stops.
   It can also learn that the record committed from the `/remove` reply or
   the leader's member book. This starts handover only. `leave` still needs
   a committed configuration without the id from **every** shard's leader.

## Alternatives

- Refusing fewer than three zones prevents bootstrap. Choosing three voters
  regardless of labels could put a majority in one zone without warning.
- Choosing by observed health would let leaders disagree during a partition.
  A different algorithm could reduce movement on joins; this one needs no
  stored plan, load measurements or coordinator beyond the existing book.

## Consequences

Every member needs a build that supports the policy. There is no storage
saving or load-based balancing. A join or leave can move many votes and
restart the former leader of shard 0. Extra votes are possible during a
transition; an unavailable replacement can delay convergence. A label is an
operator's assertion, not a check of physical isolation.

`cluster status` warns about unconfirmed local placement without changing
the JSON schema. Check the voters and their labels on each shard's leader
once the configuration index has committed. `cluster_drain` does this on
four real members in three labeled zones, removes a member under counter
traffic and checks the surviving votes and acknowledged history.
