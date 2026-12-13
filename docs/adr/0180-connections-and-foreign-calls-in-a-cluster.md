# 0180. Connections and foreign calls in a cluster of several shards

- **Status:** Accepted (2026-12-05). The maintainers accepted every numbered
  point as shipped (#1096).
- **Date:** 2026-12-02, amended 2026-12-09 (#1415)

## Context

Shard 0's gateway served WebSocket and SSE connections (M24) to shard 0's
actors only, and the nodes of shards above 0 ran without foreign actors, so an
actor could neither accept a connection nor call `foreign://` where its
`kind/key` hashed to another shard (ADR 0171, point 10; #1075).
[m24-connections](../design/m24-connections.md) §17 records what M24 kept open
for this: the connection lives on the gateway, its frames carry seqs both ways,
and a connection outlives a change of its shard's leader.

What must hold is M24's: each input of a connection runs once and in order,
with exactly one close, the last (§4.1, §4.8); no buffered frame goes out before
its turn's record is durable, and then once and in seq order (§4.3); a
`send-now` goes out at most once (I17).

## Decision

1. **One hub.** The hub of shard 0's node, the gateway, holds every
   connection of the cluster, with `[connections]`'s caps. The open's turn, the
   row in `connections` and every input are the owner's shard's. A node of
   another shard has an *edge*, which reaches the hub through the cluster port
   (`/connections`) or, where the member leads shard 0, directly. The hub names
   its process with a random *session*.
2. **Inputs.** A connection's inputs for another shard wait in a queue of
   their own on the gateway, in the order the hub admitted them, and go to the
   shard's leader (`/run/<s>`): frames in batches, sent until they are
   answered; the close alone, after them. The shard's node answers an input
   that it ran before as delivered (an open by its row, a frame by
   `frames_in`, a close by `closed_lsn`), and a frame whose predecessor has
   not run as unavailable, so each runs once and in order whatever is lost,
   doubled or crashed. A frame that the shard refuses for another reason, or
   whose turn fails there without a record (it can have performed effects),
   closes the connection with the cause `unavailable`. A close whose turn
   fails there without a record and without an open `TurnBegin` is followed
   by the shard's own host close `unavailable` (1013), admitted from its row:
   the hub let the connection go when it sent the close, and a node in step
   never catches up on it (#1550).
3. **An open goes once.** It is not deduplicated at ingress (M24 §4.2), so one
   that may have run is not sent again: its client gets the error. If its turn
   accepts after all, nobody holds the connection, and it closes as
   `abandoned`, or as `restart` when the node was out of step meanwhile. One
   that did not get there is sent again while its client waits: no leader
   took it, or the shard refused it before queueing its turn with an error
   worth another try, as when its request body's blob could not be brought
   there (#1415). An accept's answer waits until the hub has settled it, with
   no deadline. A refusal or a failed open is answered once its record is
   committed, after one try to deliver it, so the actor's next input does not
   wait for the hub; the gateway drops the opening row when the answer comes
   (#1431). The hub counts an open once, whatever is delivered again.
4. **Frames to clients.** A committed turn's operations go to the hub with the
   LSN of their record, and the turn ends once they are there; the hub takes a
   record once per connection. The log is the outbox: when a delivery fails,
   and when a node starts, the node is out of step with the gateway. Getting in
   step, it asks the hub what it has of each open connection, reads what is
   missing from its own records, sends it, and only then lets newer turns
   deliver. What it sends is unsealed, as the live turn handed it over before
   sealing: a value of a subject erased since is the erasure's tombstone, and
   a value that does not open fails the catch-up rather than going out empty
   (#1548). Erased since means what each try of the live delivery checks: an
   erasure this node knows of that the record's LSN predates, so a value in
   clear, and one whose key still opens it while the erasure has not deleted
   the keys yet, goes as the tombstone too (#1670). A node in step with
   connections open asks for the session once a second.
5. **`send-now`** is an RPC that is sent once. Not reached within the effect
   timeout: recorded `TIMEOUT`, the guest gets `closed`. Its answer lost:
   `OUTCOME_UNKNOWN`, which keeps the seq, as a crash does. The hub refuses a
   seq below what it has queued: one that a leader sent before it lost the
   shard, and that arrives after its successor's frames, or one that waited for
   room in the queue after its caller had given up.
6. **A lost gateway.** The edge sees another session, and the node closes the
   connections that the hub does not hold, as a node's start closes those its
   last process held: the host's cause `restart`, the frames written unknown,
   `restart_after_lsn` its applied LSN. An open names its gateway's session
   and waits until the node is in step with that gateway, so in each actor
   the old connections close before the new ones open. A connection whose
   close is on its way to the shard counts as held.
7. **The API** lists every shard's connections, in id order, and shows and
   closes one wherever its owner is; the counts of its frames come from the
   hub.
8. **Foreign actors** are named services, not actors with a key: their
   sandboxes run on the member that leads shard 0, as before, and the nodes of
   other shards send their calls there (`/foreign`). `FOREIGN_UNAVAILABLE` when
   the call did not get there, `outcome unknown` when its answer was lost, as
   for a sandbox that does not answer. The call carries its effect timeout,
   after which the serving member ends it too.

## Alternatives

- **A hub on every member.** A follower's gateway would accept connections
  itself, and a shard's leader would keep connections of its own member
  without a hop. Every node would then deliver to every hub and the caps would
  be per member; clients reach the leader of shard 0 today, and a hop to it is
  the price. `ConnectionInput.gateway` stays free for it.
- **An outbox table for frames.** It would be derived state of what the log
  already says, with a record per delivery to empty it.
- **Deliver without waiting.** A turn would not wait for a round trip to the
  gateway, but a slow gateway would queue frames without bound, and a test
  host could not tell when a turn's frames are out.
- **A close cause `gateway-lost`**, which M24 §17 names. A client and an actor
  cannot tell it from a restart of the process that held the connection, and a
  new value changes the record's format.
- **Foreign actors placed by a hash of their name.** Each would have its
  sandbox, its `/data` and its checkpoints on the member that leads some shard,
  and lose them when that moves, which happens far more often than a change of
  shard 0's leader. Forks, checkpoints and `foreign add` are shard 0's node's.

## Consequences

- A connection and an actor's foreign calls work on every shard. A change of
  the leader of the owner's shard delays its frames; a change of the leader of
  shard 0 closes every connection, whose clients connect again.
- A frame each way costs a round trip to the owner's leader, and a turn that
  sends waits for its own; frames of one connection go in batches.
- A client must reach the leader of shard 0: a follower's gateway forwards
  plain requests, not upgrades or streams (unchanged).
- A foreign actor's `/data` is the member's that ran it (unchanged): after a
  change of shard 0's leader it starts on the new one's. A checkpoint is taken
  at a cut of shard 0's turns, which are drained for it, and once the calls of
  other shards' actors in flight have ended; their turns are in no fork of
  shard 0 (M18).
- `[connections]`'s caps are the cluster's, so opens and frames that wait for a
  shard without a leader count against them, as those of a slow actor do.
- A frame the hub did not get before the owner's retention removed its record
  is lost to its client, whose connection has then been out of reach for the
  whole window.
- Upgrade every member: a shard led by a member of an earlier version takes
  frames without the checks of point 2, and answers nothing to the gateway.
- Verified by `crates/kronik-sched/tests/shard_connections.rs` and
  `kronik-api`'s `tests/shards.rs`; by the simulation
  (`crates/kronik-sim/tests/shard_connections.rs`: rooms on three shards under
  crashes of each, failing fsyncs and lost, doubled and delayed calls); and on
  three members by `scripts/cluster-connections.py`.

## Amendment (2026-12-09): a client's close behind a refused frame (#1408)

Point 2's close with the cause `unavailable` also replaces a client's close
that is already on its way to the shard when the shard refuses a frame
before it, or its turn fails there without a record. The client's close
came first at the gateway, but in the connection's input order the refused
frame does, and the frames after it do not run. As a `client` close it
would tell the actor that every frame its client sent ran. The close keeps
the hub's counts (`frames_written`, `frames_received`) and gets 1013 and an
empty reason, as a host close does. An actor's, an operator's or another
host close stays as it is: none of them says that every frame ran.
