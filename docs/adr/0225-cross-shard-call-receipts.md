# 0225. Reconcile cross-shard calls at the caller

- **Status:** Proposed. Ships with #2260 pending maintainer acceptance of the storage cost.
- **Date:** 2026-12-21

## Context

A timeout is not evidence that the callee did not commit. The callee's
leader alone can decide that, but only the caller's log can release a
held compensation and resolve the orphan. `OutboxDelivered` proves that
a message was taken, not that its turn succeeded.

## Decision

Reconcile by call message ID over the cluster port, independently of
actor execution on the caller. If no outcome is saved, queue the check
behind earlier work for the callee. Before answering that the call did
not run, commit a fence there that also excludes late arrivals. Keep the
ID, position and decision of an incoming remote call past expiry of the
answer and its blob pins (ADR 0157). Keep the latest compensation or
resend decision under the same ID. No answer payload crosses on a check.

The caller records the decision and the callee's position in a v1
`CallReceipt` (kind 54). A replay cut containing it must include the
position it cites. The local receipt position governs orphan expiry;
the reported turn ID belongs to the shard that actually ran the turn.
Recheck unresolved compensations with backoff, including dead letters
whose resend can succeed while the caller is offline.

## Alternatives

A lookup without a fence races delayed requests. Sending an outcome only
with the outbox acknowledgement misses later resends. A reverse outbox
would require its own durable delivery and acknowledgement protocol.

## Consequences

The segment format is unchanged. Older readers reject kind 54. An older
leader cannot answer a probe and the caller keeps the work pending.
`MessageInput` field 10 identifies remote calls in new turns. As for
[message receipts](0223-cross-shard-delivery-receipts.md), a shard cannot
bound how long the other leader is offline. Snapshots grow by one small
decision per remote call and one per compensation. Upgrading cannot
reconstruct evidence already discarded by an earlier release.
