# 0233. Restore every shard from off-host storage

- **Status:** Proposed. Ships with #2000 pending maintainer acceptance of the cluster format and bootstrap procedure.
- **Date:** 2026-12-23

## Context

After loss of every member disk, a majority and a follower's snapshots are
of no use. Shard 0 alone cannot reconstruct an actor on another shard.
Even the newest committed prefixes on all shards need not agree. The
[decision on #2000](https://github.com/G-man3207/Kronik/issues/2000#issuecomment-7884621372)
requires asynchronous shipping, a new cluster and a consistent cut. I4,
I14 and I17 of the [brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief#invariants)
still apply.

## Decision

For multiple shards use a new store prefix. A versioned `cluster.json`
identifies the installation, fixed shard count and actors pinned to shard 0.
Each leader ships its committed main log, snapshots, components and blob
roots into its shard's own term directory. A new leader starts a fresh
publication: segment boundaries and snapshot indexes are replica-local
(ADR 0179). Publish a shard head last. Select the newest published term,
never a union of two terms. Check the inventory in the store, not just a
local upload cursor. Shard 0 ships the shared encrypted keystore. Keep the
master key independently. The single-shard layout does not change.

On empty storage stage every shard before publishing any recovered state.
Verify continuity, snapshot contents, component hashes, blob dependencies,
keys and erasures as for one node. Close the shipped LSN vector under the
[replay dependencies](0217-cluster-replay-windows.md). Match the sender,
destination and message ID in the retained histories, not wall clocks.
Rewind a receive without its send, an acknowledgement without delivery,
and both sides of an unfinished synchronous call. A reply requires its
callee; a timeout alone is not a reply. Repeat to a fixed point including
configuration epochs. Refuse missing evidence, cuts outside retention or
before an erasure, and snapshots newer than the cut as starting state.
Report shipped and restored positions separately.

Keep the sender's pending outbox. The receiver deduplicates on message ID.
Keep the causal roots of work pending at the cut on the new cluster, also
on restart and join. A descendant can run even on a different shard. If
it reaches an unsafe effect with no surviving result, record and return
`outcome-unknown` rather than sending. There is no evidence in the backup
that distinguishes an unattempted POST from one accepted after the last
upload. This policy may withhold the first attempt too. Fresh unrelated
inputs are not recovery work. Safe and keyed retries keep their usual
semantics and keys.

Fence the original installation. Restore the placement, not the voters:
`cluster init` with the original shard count creates a fresh cluster ID,
CA, member credentials and one-voter groups over the recovered prefixes.
Do not start a recovered shard 0 as a standalone node. Add new members by
normal joins (ADR 0194). Ship the new installation to a different prefix.

## Alternatives

A global LSN does not exist. Independent heads admit effects without causes;
periodic barriers on shard 0 would discard more history. Requiring an
off-host witness before every unsafe request would make an unavailable
bucket stop production work. Reusing an old vote after rollback is unsafe.

## Consequences

Recovery can lose acknowledged turns. Measure lag per shard; an inventory
check is not a restore drill. Leadership changes cost a fresh upload.
Verify the cut, retained histories, pending effects with an external request
counter, and refusal of a copy missing a shard. Never use an operator retry
of an uncertain request without first reconciling with the target.

## Amendment (2026-12-23): growth of the active segment (#2671)

Within a term, appending to the active segment preserves its published
bytes. The next upload can replace the object before `head.json` advances.
When the inventory still matches, use the head's `shipped_lsn` as the
publication boundary, not the length of the object. This works for existing
backups without a second copy of the active segment.

Check the entire segment. A cluster leader uploads only complete records,
so reject a damaged tail or an erasure beyond the head. Stage the original
bytes through the head and collect dependencies only from that prefix.
The staged log must still end exactly at the published LSN. Compute the
consistent cut from these prefixes, not from any unpublished records.
