# 0216. Delivery and execution in a cluster fork

- **Status:** Proposed. [#2199](https://github.com/G-man3207/Kronik/issues/2199)
  asks the maintainers whether the sender orders delivery into the fork's
  queue and the receiver orders execution of matched turns.
- **Date:** 2026-12-20

## Context

The [build brief's M18](https://github.com/G-man3207/Kronik/wiki/Build-Brief#v04-cluster)
orders messages between shards by logical time, sender shard and sender LSN.
[Replay](https://github.com/G-man3207/Kronik/wiki/Build-Brief#forks-replay-and-behavior-diff)
also requires matched turns to run in production order. The orders can
disagree: each sender has its own [outbox](0171-shards-a-node-per-led-shard.md),
not a shared queue.

Suppose two shards send `set A` and `set B` to the same actor. A sorts
first by the sender's key, but B arrives first. The actor commits B then A
and ends with A. Running the actor in sender order would leave B and show
a change even with identical code. Using network arrival order in the fork
would make the result depend on where the replay ran (I1).

## Decision

1. **Replay the send, not the recorded arrival.** Start from a consistent
   cut, one LSN per shard, with no receive inside it without its send. A
   send still in flight at the cut belongs to the fork's starting state;
   a receive already committed there must not run again, even if its
   acknowledgement was lost. After the cut only a committed fork send
   supplies its message. A recording can locate a turn, not supply a
   message the proposed code no longer sends.
2. **Order delivery into the fork queue.** Among causally ready sends, use
   `(sender logical time, sender shard, sender LSN, outgoing ordinal)`. The
   LSN is in the sender's log, the fork's for a replayed send and main's
   for an inherited send. The ordinal distinguishes sends from one turn.
   Equal times are normal ([ADR 0006](0006-logical-time.md)). Readiness
   follows from the cut and replayed parents, never from which worker
   answered first. Before releasing a message, the scheduler must know
   that no other ready sender can precede it.
3. **Run matched turns in receiver order.** Match by causal key. When the
   fork sends to the same actor, use its recorded receive position among
   that actor's turns, with the fork's payload. In the example, queue A
   before B but execute B before A. If B's sender omitted B, report the
   missing turn and proceed. A new or redirected send has no position at its
   destination: schedule it after its parent, breaking ties by the delivery
   key, without reversing matched turns. Never compare bare LSNs across
   shards or run a child before its cause (I15).
4. **Keep calls synchronous.** A call can commit at the callee before the
   caller commits. Run the callee in the fork, not through the live cluster
   or from the upgrade check's [recorded reply](0203-each-shard-admits-an-engine-on-its-own-check.md).
   Keep [M3's timeout, erasure and compensation rules](../design/m3-fork.md#35-the-deterministic-scheduler-and-matching).
   Do not wait for the caller's commit to dispatch its call.

## Alternatives

- **Sort all executions by sender key.** This fails the identity example.
- **Replay each shard's recorded arrivals independently.** A removed send
  would still run and a changed reply would never reach its caller.
- **Order only by receiver LSN.** A fork-only send has no such LSN.

## Consequences

The scheduler must distinguish a delayed sender from one that has finished
without sending. If it cannot establish the required order, it must fail
verification rather than publish a partial diff. This decision changes
neither live delivery nor the single-shard scheduler.

Test both replay modes with the reversed deliveries above, equal times,
several sends from one turn and a lost acknowledgement. With unchanged
code the diff must be empty and continuous replay must end with A. Removing
A must leave B; changing A's payload must change the final value. Replay
the same fork with one and three members and compare the diff bytes.
