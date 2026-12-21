# 0224. The sender's mailbox is the queue between shards

- **Status:** Proposed
- **Date:** 2026-12-21

## Context

A message to another shard stays in the sender's mailbox until the sender
records its delivery (ADR 0171). Limiting each batch to the cluster port's
budget did not limit the copies waiting for a slow shard, including at a
restart (#2262).

## Decision

A send leaves one wakeup per destination shard, not a second copy of the
message. The outbox reads the next batch from the mailbox only after the
previous one has an answer. It keeps the ids for a retry, not the bodies.
Startup reads the destinations of remote messages and wakes each outbox once.

Each outbox remembers the release record and ordinal it reached. A held
compensation follows the sends of the record that released it, but keeps
the original sending record for erasure. A permanent refusal stays in the
mailbox behind the cursor. A new leader starts at the beginning: as before,
the receiving shard deduplicates messages whose answers were lost.

## Alternatives

A bounded queue of full messages would either stall sending actors or need
a second path to recover the overflow in order. The mailbox already has it.

## Consequences

A stalled destination holds at most one batch and one pending wakeup. The
backlog costs space in the store, not a queue of bodies in the scheduler.
Each outbox scans headers for other destinations too, in bounded pages;
only matching rows need their bodies read. No new log or wire format is
needed.
