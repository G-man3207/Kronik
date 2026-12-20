# 0219. One diff for a cluster window

- **Status:** Proposed. Ships with the one-member comparison (#2204) and awaits a maintainer's acceptance.
- **Date:** 2026-12-20

## Context

A window ([ADR 0217](0217-cluster-replay-windows.md)) has one log per
shard. LSNs are local, but a root can send to another shard, call it and
act on its reply. A policy must see the whole change, including when
shard 0 was idle.

## Decision

Compare a tree across all its shards before counting changes. Its external
input belongs to one shard; pending work from before the cut adds no root.
For an unchanged call request, a different reply is a changed input to
the caller. Attribute the return path to the differing callee, following
nested calls to the first change. Compare replies without their turn IDs:
a fork always has different IDs. Count inter-shard sends by producing
turn and operation ordinal, not deliveries or retries.

Order isolated results by production anchor (shard, LSN), continuous
results by shard, and turns within a shard in execution order. Finish the
counts, percentiles, examples, hash and policy once. Sample across the
whole window. If isolated replay alone skipped a root, no shard advances
its verified position ([ADR 0184](0184-an-isolated-sample-is-not-promoted.md)).

Use the additive v1 convention of [ADR 0012](0012-system-proposal-diff.md):
`base.cluster.windows` names every shard in order. The existing scalar
positions describe shard 0. Keep `base.shards` exclusive to partial
coverage, including saved proposals. The two markers are mutually
exclusive. The compatibility fixture is `diff-cluster.json`.

## Alternatives

Merging summaries loses cross-shard causes and raw observations before
ranking and sampling. Reusing `base.shards` would trigger existing
partial-coverage rules on complete windows.

## Consequences

A policy can test partial coverage without migration. A reader checking
whole-cluster progress must use the vector, not the legacy scalar. This
comparison creates no proposal: promotion needs catch-up on every shard.
