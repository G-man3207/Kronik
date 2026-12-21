# 0220. Promote only from a reviewed cluster cut

- **Status:** Proposed. Ships with #2205 and awaits maintainer acceptance of the catch-up and deployment evidence format.
- **Date:** 2026-12-20

## Context

A cluster's shard 0 can stay idle while another shard processes the traffic
that changes a policy decision. Neither a scalar LSN nor a list of member
names identifies the history an operator approved. The [build brief's
M18](https://github.com/G-man3207/Kronik/wiki/Build-Brief#v04-cluster)
requires cluster replay without a second production dispatch or a second
configuration switch.

## Decision

Embed the [saved window](0217-cluster-replay-windows.md) in the atomic
proposal record alongside its coverage and sampled `(shard, LSN)` pairs.
Capture an explicit time as a time, never as the LSN of the last turn on
shard 0. Read committed heads from the serving leaders and wait for those
fixed positions locally. The job, not its client connection, owns the
[member assignments](0218-distributed-cluster-replay.md). The private v2
request binds the original operation and sampling fraction as well as the
principal. Keep the same scope and privacy checks on every worker.

On promotion, reopen and validate the reviewed interval first. Extend its
end towards all heads and rebuild from the **same start**. A message can
cross the old end, an open call can close, and a sample of the extended
interval can change. Wait for a closed end, measure the logical root gap
on each shard and bound the whole catch-up by the configured timeout.
Use [one diff](0219-one-diff-for-a-cluster-window.md) for all policy rules.
An approval must name a logged hash. It cannot cover a stricter decision,
a new changed target or the loss of a sampled root. Never promote from a
legacy partial proposal, even with an approval. A dry run performs the
same checks without publishing evidence or a deployment.

Check the configuration epoch and kind pins again under the deploy lock.
The promotion carries an additive `Deployment.verified_shards` vector in
shard order. When applying the same epoch each shard's leader records its
own verified LSN and counts the intervening root commits under its turn
commit barrier. Keep the existing configuration barrier. Ordinary
deployments, one-shard proposals and old log records need no vector.

## Alternatives

Advancing each store independently loses cross-cut dependencies. Keeping
worker overlays alive would bind promotion to one placement and make
recovery depend on remote sessions. Counting the gap before publishing the
configuration misses concurrent commits. Stopping every shard for the
whole replay would instead block production on historical work.

## Consequences

Rebuilding costs more than appending an independent suffix, but the result
is reproducible after reopening. The catch-up tests compare state hashes
and canonical diffs with a fresh replay through the same end. Cluster forks
have no live interactive overlay. The single-shard path and the refusal of
multi-shard rollback by replay are unchanged.
