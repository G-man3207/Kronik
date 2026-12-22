# 0218. Distribute independent parts of a cluster fork

- **Status:** Proposed. Ships with #2203 and awaits maintainer acceptance of the placement and retry rules.
- **Date:** 2026-12-20

## Context

[M18](https://github.com/G-man3207/Kronik/wiki/Build-Brief#v04-cluster)
requires parallel execution on members, not just remote reads. A worker's
speed must not decide when a caller resumes, which write wins, or which
history a proposal compares (I1, I7, I15). The proposed code can add an
edge that never appeared in production.

## Decision

`ClusterReplay::distributed` takes an ordered pool of one to eight distinct
members. Every job reopens the same [saved window](0217-cluster-replay-windows.md)
against its own committed histories, checks the engine and uses the same
fork name, code at the cut, proposed components and schema versions. It uses
the recorded-only fork gate, never a live outbox or a live call.

- **Isolated:** assign whole trees in round-robin order, including inherited
  work. Each member advances its production cursors to the same point as on
  one member. All shards roll back together. Merge by the original root order.
- **Continuous:** co-locate shards connected by recorded receive dependencies
  or messages pending at the cut. Place independent groups round-robin. The
  [one-member scheduler](0216-delivery-and-execution-in-a-cluster-fork.md)
  orders deliveries, calls, replies, timeouts and compensations inside each
  group. If a fork-only send or call needs a shard on another worker, stop
  before crossing that boundary. Discard the round, join those groups and
  start a fresh attempt at the original cuts. Each such round strictly
  reduces the number of groups. A worker or storage failure is not a request
  to regroup.

One member-port request (`POST /fork/replay`) per assigned member may be in
flight, with at most 64 MiB in either direction. The authenticated sender
must be the current leader of shard 0 in the request's term. The worker
checks the intended recipient and the original principal, not a bearer token
in the job. Keep the same privacy mode, erasure floors, secret identities
and blob capabilities. Workers hold local leases and use private scratch
space for fork blobs. There is no durable worker session to resume.

Bind each reply to the digest of the complete request including a fresh
attempt, member and assignment. Reject a missing, repeated or unexpected
assignment, a changed prerequisite, lost authority or leadership. A retry
starts with a new attempt on the saved history. Never combine attempts.

A continuous worker returns turns and the positions of store changes that
are not turns: acknowledgements, call resolutions and erasures. Apply those
in order to the same initial store on the coordinator, without running any
guest again. Check consecutive LSNs and the worker's final state hash. Return
results only after every requested mode and shard has succeeded.

## Alternatives

Running recorded arrivals independently on every member gives the wrong
answer when the fork changes the send. Forwarding each call over the network
would require a distributed receive-order barrier and suspended guest stacks
on multiple members. Transferring database files would also transfer data
outside the replay interval and make cleanup harder.

## Consequences

A fully connected continuous workload can use just one worker. Independent
trees still run in parallel. Each member needs the evidence to reopen the
whole window. A job that cannot fit a transfer fails visibly; it is not
silently shortened. These are replay-engine and private transport changes,
not a change to `propose`, promotion, or the saved window format.

Compare both modes with one-member execution under different placements,
delays, in-flight work, changed code and failed attempts. Exercise the
member port on a real cluster as well as deterministic simulated links.

## Amendment (2026-12-22): a member cannot confirm the leader (#2491)

A worker that misses shard 0's heartbeats for an election timeout must
refuse the assignment, even if the coordinator still leads in the same
term. Its 409 is not proof that the coordinator stepped down. Check the
original authority, leader and term again. If still current, `replay` and
`propose` discard the dispatch and try it once more after one second, with
a fresh attempt ID for every participant and the same window. A second
refusal is `UNAVAILABLE`. Promotion uses its existing [catch-up
retry](0220-cluster-proposals.md) instead, bounded by `catch_up_timeout`.
Neither a change of term nor a permission failure permits a retry.
