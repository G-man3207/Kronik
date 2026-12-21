# 0223. Keep cross-shard delivery receipts past history

- **Status:** Proposed. Ships with #2259 pending maintainer acceptance of the storage cost.
- **Date:** 2026-12-21

## Context

The [outbox](../design/m16-cluster.md) can resend a message until the
sender commits `OutboxDelivered`. The receiver can compact past the turn
before then. A lost acknowledgement or a batch answer over 64 MiB can
leave the sender's mailbox intact until its next start.

## Decision

Keep a message's receipt unless its consuming turn removed a mailbox row
in the same transaction. That deletion proves there is no local row left
to retry. The rule covers actor messages and compensations, including on
replay. A saved call outcome still follows ADR 0157.

The receiver keeps the message ID and LSN, not a reply or blob pin. Index
only expirable rows by LSN for compaction. Treat existing message receipts
of unknown origin as remote. The local deletion flag is not part of the
state hash, so opening an older snapshot preserves its hash.

## Alternatives

A longer retention window cannot cover an offline sender. A durable
acknowledgement watermark could bound storage, but would require another
protocol between shards and recovery of that watermark on failover.

## Consequences

State and snapshots grow by one receipt per cross-shard message. Upgrades
also keep pre-existing local receipts that cannot be distinguished from
remote ones. An upgrade cannot restore receipts already pruned.
