# 0179. A follower copies its leader's snapshots

- **Status:** Proposed. It ships on `main` and awaits a maintainer's ruling,
  chiefly on snapshots that followers fetch (point 2) and on `cluster init`
  refusing several shards on a compacted log (point 8).
- **Date:** 2026-12-02

## Context

A member caught up from the leader's log only, so one that joined, or came
back, after the leader's retention deleted what it needed could not catch up.
Followers kept every record they ever received, and the shards above 0 took no
snapshots and ran no retention at all, on any member (ADR 0171, point 10).
#1072 asked for snapshot install over the cluster port, "as `kronik restore`
installs one", and for snapshots and retention on every shard's leader, with
followers trimming behind the commit index.

Every replica's log holds the same entries, but not in the same segments: each
member closes its segments on its own. A snapshot's `state.db` names log
positions, so a leader's snapshot is not a follower's as it is.

## Decision

1. **Every shard's leader runs the storage loop.** A node of a shard above 0
   gets `[retention]` with the shard's directory as its data directory:
   snapshots, retention, the chain of kept snapshots, and the blob collector
   after a pass. What belongs to the whole node stays with shard 0: the
   keystore's retention, the upgrade gate and the source directory's owner.
2. **Followers ask.** Every 15 s a member asks the leader of each shard it
   follows for `/snapshots/<s>`: where the leader's log starts (index, term
   and membership), the snapshots to choose from and, on shard 0, the member
   book. It then fetches the snapshots it lacks file by file (`/snapshot`,
   4 MiB at a time), checks each file's size and BLAKE3 against the manifest
   as `kronik restore` does, and fetches the code and the blobs that the
   snapshot's state needs. It fetches one at a time, and none that would
   take the disk below `[log] disk_reserve`. Raft has no new message. A
   leader whose log
   starts after what a follower needs sends it one empty append a heartbeat,
   at its base, and goes on from there once the follower holds it.
3. **Positions are the follower's own.** A fetched snapshot waits until the
   follower has committed as far. It is then adopted: the rows of `state.db`
   that name log positions (the index of turns, the open turns and the
   segments) are rewritten from the follower's log, and the manifest with
   them. A snapshot from before its log's first record is deleted.
4. **Install.** A follower that has not committed the leader's base first
   holds a snapshot at or after it, and on shard 0 copies the keystore, the
   secrets, the tokens and the member book. Its log then starts again after
   the base: entries that did not commit are cut, the group's state names
   the base, and the segments are replaced, in that order, so that a crash
   in between is finished by the next open. Ordinary appends follow. A
   replica takes a base only if its log does not hold that entry: a majority
   without it does, so nothing it cuts can have committed through it.
5. **Trim.** A follower keeps the snapshots it chose (point 6), deletes the
   others, and, once it holds one that its log would go on after, deletes
   the closed segments before the leader's first, a few at a time, so that
   it goes on answering, never past its commit index nor, on shard 0, past
   what its saved member book covers. A fetch that failed does not hold this
   up: a full disk would keep the next one out too. The leader
   itself compacts its group to its first segment. On shard 0 the follower
   first copies the leader's coverage watermark (`secret-coverage.json`, ADR
   0164), without which a node on a compacted log could not certify its
   secret inventory; the records it vouches for, and the generation of the
   secret store, are the same on both.
6. **What is copied.** Of the snapshots in the leader's window, a follower
   keeps the base and one per thinning step (a seventh of `history`, at
   least `snapshot_interval`), not one per `snapshot_interval`, and it goes
   on from those it holds. The base is usually one of them; where
   `snapshots_kept` covers the window, it is another snapshot at each
   interval, which costs one copy. A new leader replays at most one step
   more than the old one would have.
7. **One owner of a shard's files.** A node holds its shard's files as long
   as the member leads the shard, and the copying holds them otherwise and
   only while the leader it asked leads. A node that takes a shard over
   first adopts the snapshots that were fetched.
8. **`cluster init --shards N`** with N above 1 refuses a node whose
   retention has deleted the start of its log: the actors to keep on shard 0
   and the configuration to copy to the other shards are read from it. Until
   now it made a cluster that lost the older ones.

## Alternatives

- **Identical segments on every replica.** The leader would mark where a
  segment ends in the log or in each append, and a snapshot would be valid
  everywhere as it is. It changes the log writer, the wire format and the
  compatibility of both, for something that a follower can work out.
- **A Raft `InstallSnapshot` that the leader pushes.** The leader would read
  and send gigabytes, beside its turns, at its own pace per follower. A
  follower that asks repeats what failed, and an interrupted fetch is not
  the leader's concern.
- **Followers that take snapshots themselves.** They would have to apply the
  log, which is what a leader's node does (ADR 0169).
- **Followers that trim without snapshots.** A new leader would replay from
  a state that its log no longer reaches.

## Consequences

- Members hold about as much of the log as their leader, and a copy of the
  window's snapshots for every shard. The copies cost disk and network, one
  snapshot per thinning step and shard, at most one per `snapshot_interval`.
- A member that was away past retention catches up without help, as does one
  that joins a cluster whose logs were compacted. `GET /v1/cluster/status`
  shows `backfilling` on the leader of shard 0 meanwhile.
- A follower deletes a subject's blobs when it takes a snapshot that knows
  the erasure, as it does for the record (ADR 0175), and drops the snapshots
  from before it with the leader.
- Blobs that only a follower holds and nothing references any more are
  collected when it leads the shard.
- A sender's message whose delivery to another shard could not be recorded
  for longer than the receiver's retention could be delivered twice: the
  receiver's record of it is gone, as for any message id past retention.
- Upgrade every member. A leader of an earlier version answers 404 to
  `/snapshots`, and its followers then neither trim nor install.
- Verified by the unit tests of the log, the Raft core, the groups, the
  member, the snapshots and the transfer; by the simulation
  (`crates/kronik-sim/tests/cluster.rs`: retention, trims and installs under
  crashes, partitions and leader changes); and on three members with 16
  shards by `scripts/cluster-retention.py`: a member away past retention of
  every shard catches up, and carries the shards when each other member
  fails.
