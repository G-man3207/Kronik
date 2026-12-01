# 0169. A leader runs the whole node; a lost leadership is a restart

- **Status:** Accepted (decided under the maintainers' delegation of the
  cluster track, 2026-11-30)
- **Date:** 2026-11-30

## Context

The node (`kronik_sched::Node`) and everything around it (gateway, API,
exports, forks, proposals, the admin UI) assume one log and one writer.
M16's shards, outboxes, epoch barriers and cluster-wide rate limits each
need that assumption opened up. A replicated log does not: it needs a
writer that commits at a majority and a way to move the writer.

The node already has a tested path from any failure to a correct state:
exit, start again, replay the log, re-run every turn with a `TurnBegin` and
no turn record (1,000 `kill -9` cycles in the nightly workflow).

## Decision

1. **Shard 0 first.** The cluster starts with shard 0, whose log is the
   single node's log. Its leader runs the whole node with a replicated log
   writer. The cluster's own records (`ClusterMeta`, `ClusterConfig`) are
   entries of shard 0's log too: its leader is the only member that changes
   anything, so a separate metadata group would add a second election
   without deciding anything shard 0 does not. Shards above 0, and the
   metadata group they need, follow on top of this.
2. **Becoming leader.** A replica that wins shard 0 writes its
   `ClusterTerm`, waits until it commits and only then starts the node,
   which replays and re-runs open turns as at any start.
3. **Losing leadership.** A leader that loses shard 0 fails what it holds
   (those appends are in doubt, as after a failed fsync) and exits with an
   error. Its service manager starts it again, and it comes back as a
   follower. No in-process path from leader back to follower exists.
4. **Followers.** A follower replicates and forwards gateway requests to
   the leader, answering `NOT_LEADER` when there is none. It runs no node,
   so it serves no API; `kronik cluster status` answers on the cluster
   port. A new leader replays its log from its last snapshot, as any start
   does, rather than keeping a follower's `state.db` current.

## Alternatives

- **Stop the node in-process.** Every task the node spawned would need to
  end and release its files before the follower's replica opens them; the
  node has dozens of tasks, and a missed one writes to a log another leader
  owns. A restart ends all of them by construction.
- **All 256 shards at once.** Each shard's node, routing, outboxes and the
  epoch barrier together, without a working replicated log underneath to
  test them on.

## Consequences

A leadership change costs the old leader a restart (a few seconds), and the
new leader a start (replay from its applied index plus re-runs). With
pre-vote and check-quorum a healthy leader loses leadership only to a
partition or a transfer. Until shards above 0 exist, one member runs every
turn: the cluster adds durability and failover, not throughput. The
cluster status seam that [ADR 0162](0162-member-seams-wait-for-a-member-runtime.md)
removed comes back with its producer: `Api::with_cluster`, which the
leader's `serve` installs, answers `GET /v1/cluster/status` with the
member's view in the published member shape. Revisit when
shards land: a member then leads some shards and follows others, and losing
one shard must not restart the rest.
