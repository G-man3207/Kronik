# 0222. Order synchronous calls by the callee's commit

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

A caller can stay open while its callee processes another input. Replaying
both turns together at the caller's final record lets that input run before
a write it saw in production (#2224). Moving both to the caller's begin
instead reverses inputs that committed while the call was waiting.

## Decision

For [replay](../design/m3-fork.md#35-the-deterministic-scheduler-and-matching)
on a single node or within a cluster shard, index the first matched
synchronous commit below each caller, including nested local calls.
Start the caller there. A running chain yields to the ordered
queue before a later matched call or commit. Keep the caller's own position
for its writes and consequences. A recorded timeout still releases its
callee independently.

A cross-shard delivery reserves the start of the receiving turn on its
own shard, including any synchronous local calls. No LSN is compared with
one from another shard.

An isolated tree starts before the caller's begin. Merge intervening
production records outside that tree before a matched callee reads state.
For windowed checks and proposals, take the earliest start among qualifying
roots, not the start of the first one to finish.

On a live node a callee can already have committed when its caller has
no final record (#2460). End the comparison before that callee, including
any earlier call that crosses the new end. Omitting just the callee would
compare later inputs without the writes they saw. An asynchronous send
needs no such cut: keep it in the fork's mailbox until its delivery is
recorded, unless only the fork sent it.

A rollback by replay takes the same cut in every round (#2668). Its turns
become main's state, so an input replayed without the callee's write would
lose its own write on main. Refuse the switch unless the round under the
pause reaches main's head: a turn that an error or a restart left open is
not running, so the drain does not wait for it. The base snapshot names
callers that began before the first record the replay reads.

## Alternatives

Serving production's reply would hide a change to the callee. Running the
whole tree at the first call would publish the caller's writes too early
and misorder later calls.

## Consequences

The scheduler polls only one turn at a time. Overlapping callers can retain
unfinished work, but a guest that has finished running releases its Wasm
instance before waiting to commit. Neither the log nor the diff format
changes.
