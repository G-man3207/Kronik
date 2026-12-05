# 0172. A forward lasts while its leader is heard from

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-01)
- **Date:** 2026-12-01, amended 2026-12-04 (a follower's fetch runs beside
  its group)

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
