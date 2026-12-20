# 0172. A forward lasts while its leader is heard from

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-01)
- **Date:** 2026-12-01, amended 2026-12-04 (a follower's fetch runs beside
  its group) and 2026-12-20 (a connection that does not open is raced from a
  new socket)

## Context

Members forward requests to the leader of a shard: a follower's gateway to
the leader of shard 0 (HTTP/1, `relay`), and shard 0's gateway, API and
nodes to the leader of another shard over the cluster port (`/gateway/<s>`,
`/api/<s>`, `/run/<s>`, `/pace`, `/barrier`). On three VMs, a 40 s
partition of the leader of shard 0 left one gateway request without an
answer within its client's 10 s timeout (#1077). A partition test that
traced every hop by the request's `Idempotency-Key` showed the path: a
follower had forwarded the request to the leader's gateway just before the
cut; the leader forwarded it on to another shard's leader, lost shard 0 by
check-quorum 1.3 s later and restarted; its connection's close never
crossed the partition, and the follower's forward had no answer timeout,
so it waited for an answer that could not come. The cluster port's calls
had the same shape with a bound of 3 s to connect, 3 s for TLS and 10 s for
the answer. A dropped path gives no error, and a leader that was cut off or
deposed answers nothing the other side hears, so no network timeout both
tolerates a long turn and gives up quickly on a dead leader.

The Raft group knows sooner: a follower that has not heard from its leader
within an election timeout (ten ticks, one second) knows that leader may
be gone, and a leader without a quorum for that long steps down.

## Decision

1. A member sends a request for a shard only to a leader its group has
   heard from within an election timeout (`Raft::live_leader`,
   `GroupStatus::live_leader`, `Member::leader_of`); otherwise it answers
   `NOT_LEADER` at once.
2. Every forward runs while the group still has that member as its live
   leader (`Member::while_leads`) and ends with `NOT_LEADER` once it does
   not: within an election timeout of the last message from the leader,
   whatever the connection does. The forward's connection ends with it.
3. A gateway whose node stops answers what it holds then: `NOT_LEADER`
   when the node's log lost its leadership (`Node::held_error`), so a
   leader that steps down answers its requests as it goes. A member that
   lost shard 0 runs on for 500 ms so those answers reach their clients
   before it restarts.
4. Since the leader's lease bounds a forward, its network timeout only has
   to cover the answer: a request forwarded to another shard's gateway
   waits up to that gateway's timeout and 5 s, as long as the member's own
   gateway would. Before, the cluster port's 10 s cut off a turn that
   queued or ran longer and answered `NOT_LEADER` for a leader that was
   still working on it.

A request answered `NOT_LEADER` after it was forwarded may have been
carried out; its client sends it again with the same `Idempotency-Key`, as
the error's documentation already says.

## Alternatives

- **Shorter network timeouts.** A timeout short enough to give up on a dead
  leader within a second also cuts off a turn that legitimately takes
  longer, and an answer timeout does not cover the connect and TLS steps.
- **TCP keepalive or HTTP/2 pings on forwarding connections.** They detect
  a dead path in seconds at best, add traffic per connection, and say
  nothing about a leader that is reachable but deposed.
- **Retrying inside the member.** A member cannot tell whether a lost
  forward was carried out; the client's `Idempotency-Key` can.

## Consequences

The same partition test (`scripts/cluster-partition.py`), run five times
with the fixed build, had a longest client wait of 1.1 to 1.5 s, against
10 s before; every forward arrived exactly once. Two 8 s turns queued on
one actor answered in 16 s whether the actor's shard was led by the member
that took the request or by another. `NOT_LEADER` covers more cases, and
clients see it a few times during an election instead of a timeout. A
follower that hears nothing from a leader that is still working for an
election timeout, for example behind a large catch-up frame on a slow link,
gives up its forwards to it as well; it would start a pre-vote at the same
point, and the client's retry with the same key is safe. A leader that is
heard from but slow is still waited for: its gateway's own timeout bounds
that. A follower's fetch of a deployment's code, keystore or secrets from
the leader before it writes an append still uses the transport's timeouts
and holds its group's driver meanwhile; it is rare and tracked in #1079
(closed by ADR 0174: amendment 2026-12-04).

## Amendment (2026-12-04): a follower's fetch is bounded like a forward

The last sentence of the consequences no longer holds.
[ADR 0174](0174-a-follower-fetches-beside-its-group.md) closed #1079: a
follower's fetch of what an append's entries need (ADR 0170, ADR 0175)
runs on a task of its own, beside its group's driver, which goes on
ticking and answering heartbeats meanwhile. The fetch lasts while its
sender is the leader that the replica hears from in the append's term
(`live_leader`, point 1 of this ADR), as a forward does, and is dropped
with its append once that leader is no longer heard from.

## Amendment (2026-12-20): a connection that does not open is raced from a new socket

On three VPSs, one forward of the partition test waited 3.05 s, over the
test's 3 s bound, for `NOT_LEADER` from the new leader of shard 0 for
shard 8, whose leader had not changed (#2125). The bound of this ADR did not
apply: the leader was heard from all along, over the Raft link's
connection. The forward's own connection never opened, and the transport
gave up at its 3 s connect timeout.

The members ran in containers whose connections their host translates to
its Tailscale address, keeping the source port. Tailscale's daemon listens
on one port of that address for its peer API, and a connection that the
translation puts on that port does not open: packet captures on both hosts
showed every SYN of it reach the leader and its SYN-ACK leave, and a reset
with the client's address come back within 0.6 ms, before a round trip,
never having reached the client's host. A retransmitted SYN keeps its port,
so it fails the same way, and the connect timed out after the first SYN and
two retransmissions. On a member that sent its connection from that port
with `curl --local-port`, it failed every time, and the next port up opened
in 20 ms. About one connection in 28,000 gets that port. A member opens one
for each call to another member and each hop of a follower's gateway to the
leader's, about 2,000 in a run of the test, and one run in four to six had a
client wait of 3 s, on the cluster port or on such a hop.

Decision: the bound holds for a leader that is no longer heard from. For a
request to a leader that is heard from, opening the connection stays bounded
by its 3 s timeout, but a TCP handshake that has had no answer for a second,
the kernel's first SYN retransmission timeout, is raced by another one from
a new socket, and so another source port, and again each second until one
finishes or the 3 s pass (`transport::connect_tcp`). The first to finish
decides: a refused connection is still refused at once. The cluster port's
client and a follower's hop to the leader's gateway both open connections
this way. A path that drops every packet of one connection costs a second.

With its ephemeral ports set to that port and the next, a member's
`kronik cluster join --dry-run` failed after 3.01 s ten times out of ten
before the change and opened after 1.01 s ten times out of ten after it.
With every member's ephemeral ports narrowed to 2,500 around its host's
peer API port, which makes the collision about eleven times as likely,
three partition runs before the change had one wait of 3.05 s. Four runs
after it met the collision six times, five of them on a follower's hop to
the leader's gateway, whose forwards were answered 200 after 1.06 s. They
kept every forward exactly once and had longest waits of 1.09 to 1.79 s.
