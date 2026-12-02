# 0181. Privacy mode and erasure in a cluster of several shards

- **Status:** Proposed. It ships on `main` and awaits a maintainer's ruling,
  chiefly on keys being granted by shard 0's leader (point 2) and on a member
  deleting its own state before it writes an erasure (point 6).
- **Date:** 2026-12-02

## Context

A cluster of more than one shard refused privacy mode and erasure (ADR 0171,
point 10). The nodes of the shards above 0 have no keystore, and an `Erasure`
was shard 0's alone. #1070 asked for a keystore that every shard's node seals
with, consistent with the epoch its turns run under; an erasure that takes
effect on every shard at one epoch, with the scrub of state and the snapshot
that follows it; and that what an erasure destroys stays destroyed on every
member (I7), also while a member that was away catches up.

Three things hold on one node and not between shards:

- A key is durable before the record sealed under it, because one process
  writes both. Between members, a record of shard 5 may be on a majority
  while the key it needs is on no member but one.
- The erasure's fence (`erase_lock`, ADR 0123) puts every record of a turn
  before the `Erasure` record, under an erased key, or after it, knowing of
  it. There is no fence across members.
- The scrub runs on the node that applies the record. A member that follows a
  shard, or that led it once, runs no node, and its files may hold what the
  erasure deletes.

## Decision

1. **One keystore, shard 0's.** Every member keeps the copy that ADR 0170
   gives it: a follower of shard 0 copies the leader's keystore before it
   writes the leader's entries. The nodes of the shards above 0 that the
   member leads seal and unseal with that copy, which is in memory and is
   replaced as a whole (`KeystoreSlot`); on the member that leads shard 0 it
   is shard 0's own store. A copy is known by the store it was made from and
   its revision, not by the revision alone: two leaders' stores can be
   different and have the same revision. A member without a copy, as in a
   cluster that has had no key, seals nothing: its nodes wait for a grant.
2. **Keys are granted.** A node above shard 0 seals only under keys that
   shard 0's leader has granted it since it began to lead the shard. The
   leader makes the subject's first key, writes `ClusterMeta{keys}` with the
   keystore's revision, and answers once that entry has committed: a majority
   of the members then has the key, and no later leader of shard 0 lacks it.
   The asking node seals once its member has committed the entry too. One
   entry serves every grant that waits for it, and none is written when the
   keystore has not changed since the last, so a subject costs a shard one
   request in each term of its leader. A turn's record waits for the grant,
   outside the erasure's fence. Privacy mode `off` asks nothing.
3. **A grant knows the erasures.** The asking shard names its configuration
   epoch. The leader of shard 0 refuses the grant while an erasure of the
   subject is newer than that epoch, or is in progress, and the shard asks
   again once it has copied it. So a value is sealed under a key newer than
   an erasure only on a shard that knows of the erasure, where the fence and
   the provenance of ADR 0123 hold as on one node.
4. **`PrivacyMode` and `Erasure` are copied as every epoch is** (ADR 0171,
   point 5): the barrier commits once every shard has the record, and turns
   start again under it. The copying node takes the erasure's fence
   exclusively, so each of its turns' records is before the copy, sealed in
   the old mode or under an erased key, or after it. It does not wait for its
   running turns. The tombstones, the deletions and the snapshot that follow
   are the node's own, as on shard 0; the barrier does not wait for the
   snapshot, and a member takes two of them at a time, since every shard it
   leads copies the erasure at one time. An erasure is checked on every shard
   before anything is erased: `ERASURE_BLOCKED` from any of them, or a shard
   that has no leader (`UNAVAILABLE`), leaves every key and value as it was.
5. **Values that travel.** An input for another shard carries the epoch of
   the newest erasure its sender had when it left: what predates it was
   replaced by a tombstone there. The receiver treats it as born at that
   epoch, so a value of a subject erased since fails its turn with
   `SUBJECT_ERASED` (ADR 0123) whichever of the two shards copied the erasure
   first. An input or an answer that is sealed under a key the receiving
   member's copy lacks waits until the member has shard 0's log as far as the
   sender had.
6. **Members that run no node of the shard.** Before a follower writes an
   `Erasure`, it deletes its copies of the subject's blobs (ADR 0175) and now
   also the shard's `state.db` and actor databases that a node here left when
   the member led the shard; a member that takes a snapshot because it was
   away past retention does the same first. A leader may lose its shard
   between writing the `Erasure` and applying it, and as a follower it writes
   no entry that its log has: so a cluster's node marks its state, durably,
   before it writes an `Erasure`, and a marked state is deleted when the node
   has stopped and when the member starts. State that a node's start builds
   anew is marked before its snapshot is installed, and stays marked if the
   replay ran an erasure: what it has deleted may come back with a power loss.
   A node that starts there begins with a snapshot and the log. Snapshots
   older than the erasure go as on a single node: the leader takes the one
   that follows the erasure, and its followers copy that and delete what the
   leader no longer lists (ADR 0179).
7. **A new leader of a shard above 0** starts its node only after shard 0's
   leader has confirmed, through an entry that commits in its present term,
   that the member's copy has every key granted so far. The log it replays,
   which no other leader of the shard adds to any more, then has no key that
   the copy lacks. While shard 0 has no leader the start waits.
8. **`kronik privacy status` and `reseal`** ask every shard. A pending
   erasure is one that is pending on some shard, or whose epoch is newer than
   the barrier; the status is `UNAVAILABLE` while a shard cannot be asked. A
   reseal runs on every shard, holding shard 0's deploy lock, so no shard
   copies an erasure meanwhile.

## Alternatives

- **A keystore per shard.** Erasing a subject would be as many deletions as
  there are shards, each durable on its own majority, and the copies that
  restore, backups and shipping keep would be as many. One store keeps "the
  keys are gone" one fact.
- **The keystore in the replicated log.** A log keeps what is written to it,
  and I7 needs keys to go.
- **Keys made by the node that seals.** A key would have to reach shard 0's
  store and a majority of its members before the record does, which is the
  grant, and two shards that make a subject's first key at the same time
  would have to agree on one.
- **Deterministic keys, derived from the master key.** Nothing to replicate,
  and nothing to destroy.
- **Draining every shard's turns for an erasure.** A turn may run for
  minutes, and a deploy does not wait either. The fence and the provenance
  already cover a turn that runs across an erasure.
- **Keeping a follower's old `state.db` and scrubbing it there.** It is
  behind the log, so it would have to be brought up to the erasure first by
  running a replay, which is what a node's start does anyway.

## Consequences

- The first value of a subject on a shard costs a round trip to shard 0's
  leader, and its commit if the key is new. While shard 0 has no leader, a
  turn that needs a key waits; subjects whose keys the shard has are not
  affected. A shard whose leader changes meanwhile starts once shard 0 has
  one.
- `kronik privacy mode` and `erase` wait for the barrier, at most 10 s while
  a shard has no leader, as every configuration change does. An erase whose
  answer is lost with shard 0's leader either has its record on the new
  leader, and goes on there, or never happened: run it again.
- A shard whose state changes between the check and its copy so that it can
  no longer delete the subject's rows (`ERASURE_BLOCKED`) holds the barrier,
  and the cluster's later configuration changes with it, until the row that
  references them goes. The shard's leader logs it as an error every time it
  tries.
- After an erasure, the next node of each shard on the member that led it
  rebuilds the shard's state from the snapshot and the log, as any other
  member's does.
- `kronik privacy erase` and `status` ask the shards one after another: with
  256 shards on three members, about 2 s to ask and up to 5 s to erase.
- What a member wrote in clear while privacy mode was `off` stays in its own
  copy of the log and the blobs after a reseal on the leader (ADR 0175);
  `kronik privacy reseal` on a shard's new leader reseals its copy. An erased
  subject's blob in clear that a leader had not deleted when it lost the shard
  stays on that member until it leads the shard again.
- A blob whose writer opened before its shard copied `PrivacyMode(on)` is
  stored as it was opened, in clear. `kronik privacy reseal` seals the
  leader's copy.
- The log gains `ClusterMeta{keys}` (an additive change, with a fixture) and
  `state.db` a column, `erasures.epoch`, added when an older file is opened.
  The cluster port's messages changed. Upgrade every member before privacy
  mode is turned on.
- Verified by the unit tests of the stores, the members and the shards
  (`crates/kronik-sched/tests/shard_privacy.rs`); by the simulation
  (`crates/kronik-sim/tests/shards.rs`: subjects' values on every shard and
  between them, erased under crashes of the shards' leaders between their
  copies, lost calls and leader changes: no value of an erased subject is in
  a state, a message or under a key made since, and none of another is
  lost); and on three members by `scripts/cluster-privacy.py`: 48 actors, an
  erasure while a member is away, and erasures with `kill -9` of the leader of
  shard 0 or of another member in the middle (12 with 16 shards, 16 with 256):
  no value in a file of any member, and no row or key of an erased subject
  left on any.
