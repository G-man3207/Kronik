# 0173. Inputs for another shard wait for their turns

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-01)
- **Date:** 2026-12-01, amended 2026-12-06 (#1170), 2026-12-07 (#1237),
  2026-12-09 (#1415, #1427) and 2026-12-19 (#2029)

## Context

A shard's node sends inputs for another shard's actors to that shard's
leader over the cluster port (`/run/<s>`): a call, an outbox's batch of
messages, a root input with a reply. The leader answers once each input's
turn has committed. The caller waited at most the transport's 10 s for that
answer, then treated the request as `UNAVAILABLE` and sent the inputs again
(#1081). The leader deduplicates calls and outbox messages, but every
resend queued behind whatever had reached the callee since. A call whose
turn was due after 12 s, with more turns queued behind it, was answered
only once the resend's place in the queue came up, after all of those turns.
An outbox batch longer than 10 s went again while it still ran. Within one
shard, the same call waits for the turn itself.

Since ADR 0172, the leader's lease bounds every request to a shard's
leader: one that stops leading or answering is given up within an election
timeout. The 10 s no longer had to detect a dead leader. It still caught one
failure, though: a connection that dies without a word while the Raft path
to the same member works, as when a stateful middlebox drops its entry. The
lease does not see that, because Raft travels on connections of its own.

## Decision

1. `/run/<s>` has no answer timeout. Each input waits for what it waits for
   on its own shard: a call for the callee's turn until the caller's effect
   timeout, which bounds the whole remote call as it bounds a local one; an
   outbox batch until each message's turn has committed; a root input until
   its turn has run or its caller stops waiting. `call_leader` takes the
   bound as an `Option`, and `/run/<s>` passes `None`.
2. A request without an answer timeout is pinged instead. It is sent on a
   connection of its own (`transport::call_within`), and that connection
   is pinged every 5 s while the answer is outstanding (HTTP/2 PING). A
   ping without its answer within 5 s fails the request. A connection that
   stops carrying anything is given up within 10 s, as the answer timeout
   did, while a live one is waited on for as long as its answer takes.
   Requests that have an answer timeout keep only that. They include
   `/gateway/<s>`, `/api/<s>`, `/pace`, `/barrier`, the fetches of code,
   keystore and secrets, and Raft's frames. On a slow link, a ping's answer
   can queue behind megabytes of their data.

A call or outbox message can be retried after a lost `/run/<s>` answer
or the leader's own `INTERNAL`: the leader deduplicates it, and answers a
resend from the call's saved outcome or the message's delivery. An
operator's root input (`kronik send`) has no recorded outcome indexed by
message id. Retry it when the turn was not queued and the refusal is
`NOT_LEADER`: the link refused the batch before dispatch (no leader was
known, the endpoint did not run that shard, or no connection to the leader
could be made), or the leader answered that it does not run that actor's
shard. A refusal before the turn was queued that is not `NOT_LEADER` — the
node had already stopped (`UNAVAILABLE`), or a lookup failed before enqueue
(`INTERNAL`) — is returned as that error. The turn did not run, so the
answer does not say it may have. A lost or malformed reply, or `INTERNAL`
from a turn that was queued, does not establish that the turn did not run.
In that case return the error, say that the message may have run, and
point the operator to the actor's history. A new `send` is a new root,
not a retry of the old one (amended 2026-12-06, #1170, and 2026-12-07,
for #1237).

Every failure of `/run/<s>` before the shard's node takes the inputs, such as
blobs they reference that cannot be brought to the shard's store, is a
refusal before their turns were queued and is answered as one: each input of
the batch gets `UNAVAILABLE` with `not_queued`, from the member that leads the
shard and when the sender's own member leads it (amended 2026-12-09, #1415).

A leader that loses the shard before an input's turn began did not run it.
Neither did a leader whose node failed, as its member gives the shard up. Each
such input is answered `NOT_LEADER` with `not_queued`, so an operator's
message is sent again to the shard's next leader and runs there once. This
holds as soon as the shard's log stops, before the member halts the node
(`Node::halt`), and wherever the input is: in its actor's queue, with a worker
that waits for a code switch, the configuration barrier, a turn permit or room
in the blob store, or with a worker that is dropped with the node's other
tasks. A turn has begun once the log can have a record of it: when its guest
starts, or when the record of an input that cannot run goes to the log. Such a
turn keeps the answer that it may have run. The migration that an actor needs
first is a turn of its own, and the input behind it has not begun. Nor has a
turn that met a full blob store before its `TurnBegin`, while it waits for
room: it left no record.

Until its member removes it, the stopped node refuses an operator's message
before it queues it, with the `UNAVAILABLE` described above. A message that it
had queued and sent back is tried again past that refusal. The answer reaches
the sender when the sender's own member led the shard. A sender on another
member gives the request up as soon as it hears from the shard's next leader
(ADR 0172), which can be before the deposed leader's answer arrives: that is a
lost answer, and the message may have run (amended 2026-12-09, #1427, and
2026-12-19, #2029).

A ping can wait behind a large batch that is still uploading, but only
behind what the kernel's send buffer holds. The old 10 s bound covered the
whole upload, so it was the stricter of the two.

## Alternatives

- **The caller's call deadline as the answer timeout.** A call is already
  cut off at its effect timeout from the outside. Passing the deadline down
  would only repeat that bound, and an outbox batch has no deadline to pass.
- **A longer fixed answer timeout.** Any fixed value is a guess: a deeper
  queue outlasts it and brings back the resends, and a longer one leaves a
  dead connection unnoticed for that long.
- **TCP keepalive.** Tokio turns it on but cannot set its timing, so
  setting the timing needs a new dependency (socket2). With the system's
  default timing, a dead connection goes unnoticed for over 2 h. HTTP/2 pings on the connection that carries
  the request need nothing new. ADR 0172 rejected pings as the way to tell a
  dead or deposed leader, which they cannot do. Here they only tell whether
  the connection lives, and the lease still covers the leader.

## Consequences

A call to another shard's actor is answered when its turn commits, however
long it queued, up to the caller's effect timeout, as on the caller's own
shard. An outbox batch is sent once per leader and per live connection. A
leader that is heard from and answers pings but never finishes a turn holds
an outbox until its turn ends or its leadership does. That is the same wait
a local message has. The kronik-cluster transport tests cover an answer
that takes longer than 10 s and a connection that goes silent.
`scripts/cluster-slow-call.py` runs the call on a real cluster. On three
VMs with 16 shards, with two 6 s turns ahead of the call and two behind it,
the call's turn was due after 11.5 s. Before this change the call was
answered after 23.9 s in each of three runs, behind the turns queued after
it. With the change it was answered after 11.7 to 12.0 s in each of eight
runs. In every run the call and a message sent alongside it each ran once.
With the change, four runs of `scripts/cluster-partition.py` had a
longest client wait of 1.3 to 1.7 s, and every forward arrived exactly
once, as under ADR 0172.
