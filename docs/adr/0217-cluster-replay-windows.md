# 0217. Consistent replay windows across shards

- **Status:** Proposed. Ships with the window selector (#2200) and awaits a maintainer's acceptance.
- **Date:** 2026-12-20

## Context

A member holds one main history per shard. Neither LSNs nor clocks order
records on different shards. Even a snapshot of every shard at the same
configuration epoch can include a message's effect but not its cause. A
fork needs *two* cuts: the state to start from and the last production
records against which it can verify a replay. Rereading the heads on restart
would change that comparison.

## Decision

For more than one shard, use a vector in shard-number order for each cut.
An entry is the last included LSN of that shard, or zero for its empty
prefix. Sample every local Raft commit index before reading. Neither a
leader's uncommitted tail nor a follower's applied position is the bound.
Missing membership, a missing group or log, a gap or a short read is an
error. Use the fixed shard count, hash and actors pinned to shard 0 at
cluster formation (ADR 0171), including for messages already in a mailbox.

### Choosing the bounds

Select the end first. With no `replay --to` use the sampled heads. For an
explicit `--to` or `--at`:

- A timestamp bounds each shard's longest prefix whose logical time has not
  passed it. Use the running high-water mark of turn begins and completions,
  not leader wall time. Include ties and intervening untimed records. An
  idle shard can thus contribute its whole committed prefix.
- A numeric LSN bounds shard 0 only. Use its logical high-water mark there
  (zero before any turn) as the timestamp for every other shard. Never
  look up that number in a different log. A numeric anchor outside retained
  committed history is an error.

For `--window`, subtract the duration in milliseconds, saturating at zero,
from the newest **root** logical time anywhere through the closed end. Take
on each shard the prefix before the first turn or begin at or after that
threshold, no later than its end. Thus zero duration includes the newest
ties; an idle shard 0 cannot hide traffic elsewhere. A shard with no such
turn contributes its end. A send before the window can still deliver in it.
The replay interval is `(start, end]` on each shard.

### Closing a cut

Read the retained histories through the sampled bounds. Record the following
requirements between **positions**, not timestamps:

- A receive requires the committed send or released compensation identified
  by sender shard, destination shard and message id. `OutboxDelivered`
  requires the receive, not just the send. A copied configuration barrier
  requires all its listed positions. Use the latest common configuration
  epoch at the cut; rewind past later copies and use the configurations in
  the resulting prefixes, never the member's current configuration.
- A `TurnBegin` requires its completion: a fork does not restore a guest
  stack. A call's id comes from the caller's causal key and effect ordinal.
  The callee requires the caller's turn; a caller with a recorded answer
  requires the matching callee commit, checking its recorded source when
  available. Thus a cut after the callee commits but before the caller
  finishes rewinds before **both**, including the begin. A timeout alone
  does not prove a callee committed.
- After a remote call times out, the failed caller holds its compensation.
  The send position is the caller's `Committed` [call receipt](0225-cross-shard-call-receipts.md),
  not the failed turn or the callee's commit. If the caller's sampled head
  precedes that receipt, rewind the receiver before the compensation.
  A failed or unrun call never releases it.

Whenever a prerequisite is outside a candidate, move the dependent shard
back to just before the dependent record. An open turn or a missing producer
beyond a sampled head cannot be included. Recheck affected shards, including
the common epoch, to a fixed point. Each move strictly decreases a finite
prefix and excludes only positions that cannot be kept. This also handles
chains and cycles. Close both boundaries, independently, and reject a start
after its end on any shard. Return and save each vector and whether it was
shortened, including a duration clamped to retention. Never silently slide
an explicit point past retention or drop a shard to make the cut possible.

Reconstruct the store at each boundary. An outstanding mailbox row is
pending unless the target's delivery table at the retained base or a
retained turn proves consumption through that cut. In that case the sender
is missing an acknowledgement: expose the id separately, not as work to
send again. Refuse ambiguous compacted receipt history. A recorded arrival
is **not** an extra root as it is in a one-shard upgrade check (ADR 0203).
Ordering the fork's own deliveries is separate (ADR 0216).

### Saving and reopening

`cluster-window.json` is an atomic, synced file in the fork directory.
It holds the schema, cluster id, hash of the sorted pin map, privacy mode,
the two vectors and shortening flags, and a BLAKE3 history digest. Hash the
serialization with an empty digest followed in shard order by each fork
state hash and the fixed-width record hashes through its end. This binds the
state, configuration and comparison interval without persisting payloads,
leader identities, paths or segment offsets. It is an integrity check, not
an authorization mechanism.

On reopen require the same topology, privacy mode and exact closed vectors,
not another time search. Check local retention against current committed
logical time. Use a retained snapshot continued by the log, or the log from
its beginning, respecting the rebase and erasure floors. Require the keys
for live versions, the erasure history for erased ones, and verified bytes
of live blobs. Rebuild and compare the digest before returning any index.
New commits or leadership changes do not lengthen a saved replay. Loss of
evidence, including a base that can no longer establish the saved state,
fails the operation. This file does not pin history or act as a backup.

## Alternatives

Independent latest heads, equal numeric LSNs and configuration barriers
alone all admit receives without sends. Advancing a sender to include a
missing send could run past the requested end or the local commit index.
Taking a live cluster-wide write lock would not solve historical cuts.

## Consequences

Planning scans metadata in retained committed logs; it needs no live leader
or network calls. A lagging group or overlapping turns can move a boundary
back on several shards. The selector does not execute distributed replay,
change proposal coverage, or change the native and one-shard fork formats.
Existing saved forks continue to use their original reader.

## Amendment (2026-12-21): cached ingress replies (#2261)

A snapshot expires `ingress_keys` at its logical time without a log record.
A log-only cursor can still hold those replies. Replay executes recorded
inputs directly and never asks the gateway to deduplicate a retry. The
gateway's current TTL cannot tell us which replies a past snapshot kept.

Window v2 omits only `ingress_keys` from the state hash at the start and
from the continuous worker's final state check. Every record in the window,
including HTTP requests and replies, still counts. Snapshot and restore
integrity hashes still include the cache. A v1 window must verify with its
original full hash before catch-up can extend it as v2. If its cache can
no longer be reconstructed, take a new window rather than accepting
unverified history.
