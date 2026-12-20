# 0216. Delivery and execution in a cluster fork

- **Status:** Accepted (2026-12-20). The maintainers ruled in
  [#2199](https://github.com/G-man3207/Kronik/issues/2199) that the sender
  orders delivery into the fork's queue and the receiver orders execution
  of matched turns, and amended decision 3 with the position of a new send
  at its destination. Implemented on one member for sends (#2201) and
  calls and compensations (#2202).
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
   missing turn and proceed. A new or redirected send to another shard has
   no recorded position at its destination. Its turn keeps its causal
   parent's logical time, as
   [a new turn does on one shard](../design/m3-fork.md#35-the-deterministic-scheduler-and-matching),
   and runs after the destination's recorded turns with an equal or lower
   logical time and before the first one with a later time. New turns that
   share such a position run in the delivery order of decision 2, a child
   after its cause. Matched turns keep their order. Never compare bare LSNs
   across shards or run a child before its cause (I15).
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
- **Run a new send as soon as its parent has committed.** Which recorded
  turns of the destination have run by then depends on the workers (I1),
  and a later matched turn can reuse a lower recorded time than the new
  turn's (I15).

## Consequences

The scheduler must distinguish a delayed sender from one that has finished
without sending. If it cannot establish the required order, it must fail
verification rather than publish a partial diff. This decision changes
neither live delivery nor the single-shard scheduler.

For example, shard 2 sends a new `set A` to shard 0 and then asks shard 1
to send a new `set B` there. Both writes have the same logical time and
position. A is already in the queue when the relay makes B ready. The
receiver runs A then B and ends with B. Sorting the queue again by sender
would let shard 1 overtake shard 2 even though B was not ready with A.

Test both replay modes with the reversed deliveries above, equal times,
several sends from one turn and a lost acknowledgement. With unchanged
code the diff must be empty and continuous replay must end with A. Removing
A must leave B; changing A's payload must change the final value. A send
that only the proposed code makes must run at its position by logical time
whichever worker finishes first. Replay the same fork with one and three
members and compare the diff bytes.

At the same position and logical time, a fork-only timer fires **before**
a new send. This keeps the timer at M3's boundary before the next root,
independent of how many shards introduce sends. A timer or message cannot
run before the turn that created it. As on one shard, isolated replay
fires only matched timers.

On one member, a recorded receive holds its place until its sender has
finished or been omitted. Only the fork's committed message fills it. A
tree inherited at the cut starts with its still-pending work, not the
original root. In isolated mode all shards roll back together after each
tree; in continuous mode the next root sees the fork's writes. The gate
does not dispatch live effects. A synchronous caller stays suspended
while earlier work and its callee run on the destination. A nested call
can return to a different actor on the caller's shard. A timeout instead
leaves the callee queued only if it ran or was closed in the history.
The destination resolves the caller's hold or orphan, not a second copy
of it in the destination's store.
