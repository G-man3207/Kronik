# 0182. Scope of a cluster member's engine check

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

The single-node upgrade check replays recent traffic with the candidate
engine. A matching, passing report permits the start to append an
`EngineUpgrade` to the same log. In M16 that log becomes shard 0's log
([ADR 0169](0169-a-leader-runs-the-whole-node.md)). Other shards have their
own logs, actor state and leadership terms ([ADR 0171](0171-shards-a-node-per-led-shard.md)).

## Decision

Keep shard 0's check as the member's only engine check in M16. It speaks
only for shard 0: on an engine mismatch the member that starts shard 0's
node must have the candidate's passing report in its own data directory.
It is not a gate on joining the cluster or starting other shards. Treat an
engine change on a cluster with multiple shards as unsupported, not as a
single-node upgrade repeated on every member.

## Alternatives

- Using shard 0's report to admit every shard would approve turns the
  candidate never replayed. A report's LSN is meaningful only in its log.
- Replaying each directory independently is not distributed replay: a
  turn can depend on a message from another shard or call an actor whose
  state is elsewhere. A supported upgrade needs evidence covering those
  turns as well as a gate before any unchecked shard executes.

## Consequences

`kronik upgrade check` warns on a multi-shard member, even with `--json`
or `--dry-run`; its verdict and report remain for shard 0 alone. Repeating
the check on more members does not widen coverage. A single-shard cluster
has no unchecked shard, but the report is still member-local. Revisit this
limit with distributed replay (M18) and coordinated upgrades (M19).
