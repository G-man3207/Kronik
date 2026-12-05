# 0175. Blobs and API tokens reach a majority before their entries commit

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-02)
- **Date:** 2026-12-02

## Context

Two stores beside the log were each member's own (#1073):

- **Blobs** (M25/M26). The node of shard 0 keeps blobs in its member's
  `blobs/`: apps' blobs, large HTTP bodies and large effect responses. The
  log's records refer to them by identity. ADR 0170 fetches code, keys and
  secrets before a follower writes, not blobs. After a failover of shard 0,
  the new leader lacked every blob the log referred to and read them as
  `BLOB_MISSING`. The nodes of shards above 0 had no blob store at all.
- **API tokens** (M5). `keys/tokens.db` holds the tokens' names, scopes and
  BLAKE3 hashes, never a token. Tokens made through the leader of shard 0
  were not on the other members, so after a failover the remote API
  refused them, and a revocation was forgotten: a revoked token would work
  again on a member whose copy predated the revocation.

A token change follows its audit record: `token.create` and `token.revoke`
are written to the log first, and the store changes once that record has
committed (`Api::intent`). A follower that copied the store when it writes
that record would always copy it without the change.

## Decision

1. **Blobs on followers.** Before a follower writes a leader's entries, it
   fetches every blob they reference (`kronik_proto::blobs::refs`) that
   its copy of the shard's store lacks, from that leader: `/blob/<name>`
   on the cluster port answers the file as stored, plain or sealed, in
   chunks of 4 MiB. The follower checks it as `kronik restore` checks a
   downloaded blob (header, length, frames, body digest, and a plain
   blob's identity) and names it in its store. The fetch runs beside the
   group while the leader is heard from (ADR 0174). A blob the leader does
   not have either (collected or erased since, or lost) is left out: the
   follower then reads it as the leader does, `BLOB_MISSING`. A follower
   decodes only the records whose bytes hold a reference's text (`b3:`,
   `b3s`).
2. **Erasure.** A follower writes no node's index, so before it writes an
   `Erasure` it deletes its copies of the subject's blobs through the key
   version, found by their headers (I7), and it does not fetch them for
   the entries that follow. A sealed copy is unreadable already: the
   keystore that the follower copies (ADR 0170) has lost the keys.
3. **Shards above 0 get a blob store** (`shards/<s>/blobs`), and their
   followers fetch as in 1. An input or a call's answer that crosses
   shards carries references into the sender's store: the receiving node
   brings each blob into its own before it runs the input, or before the
   caller records the answer, from this member's other stores or else from
   the member that sent it, and holds it with a lease until the records
   that reference it commit (ADR 0120). A transfer that fails answers the
   input `UNAVAILABLE`, and the sender tries again as when a leader moves.
   Their collector runs with the log's first record as its floor, which
   retention moves since
   [ADR 0179](0179-a-follower-copies-its-leaders-snapshots.md) (#1072).
4. **Tokens.** After each change of the token store, and before the
   request that made it is answered, the leader of shard 0 writes
   `ClusterMeta{tokens: ClusterTokens{revision}}` on shard 0 and waits
   until it commits; the revision is the store's tokens plus its
   revocations. Before a follower writes any `ClusterMeta` entry of shard
   0, it copies the leader's token store (`/tokens`, a serialized image of
   `keys/tokens.db`) over its own; a member that joins copies it with the
   cluster's first records. A change whose entry does not commit (the
   leader lost shard 0) is answered `UNAVAILABLE`, and the client tries
   again on the new leader. The API's `token create` and `token revoke` and
   the fleet's token changes wait this way (`TokenStore::settle`).

## Alternatives

- **Blobs in the log.** The log would grow by every blob, every shipped
  segment would carry them, and retention and erasure would have to rewrite
  history that is never rewritten.
- **The leader pushes blobs before it appends.** A second path beside
  ADR 0170's fetch, with its own bounds and retries; fetching before write
  reuses the path that already ends with the leader's lease.
- **Fetch blobs after a failover, on demand.** The old leader may be the
  member that failed (ADR 0170).
- **Token changes as log records.** The log would carry the tokens'
  verifiers, and it is shipped to buckets and exported to audit sinks. That
  changes what the log may hold, which this ADR left to a maintainer: not
  wanted (2026-12-05, #1096). The fetch keeps the store where it is.
- **Copy the token store when its audit record is written.** The change
  follows the record, so the copy would lack it.
- **Stamp the store's revision on heartbeats and sync in the background.**
  Raft's election restriction covers the log only: a member without the
  change could win an election, and a revoked token would work again.

## Consequences

- A turn that writes a blob commits once a majority has a copy: its commit
  latency includes copying the blob to a follower. A follower's disk holds
  the blobs of every shard it follows.
- A token change costs one entry on shard 0 and a copy of `tokens.db` per
  follower; so does every other `ClusterMeta` entry (a barrier, a member):
  the store is small and these entries are rare.
- Followers' copies of a subject's blobs written while privacy mode was
  `off` stay plain after `kronik privacy reseal`, which reseals the
  leader's store; the follower's copy of the log keeps such values too
  until retention. `privacy reseal` on the new leader after a failover
  reseals them.
- Shards above 0 collected only loose blobs until they ran retention
  (#1072, ADR 0179).
- Verified by unit tests (the follower's fetch and check, erasure of
  copies, transfers between stores, the token store's copy and its
  `settle`) and on three VMs by `scripts/cluster-failover.py`: a blob and
  a token made through the leader of shard 0, the leader killed, the blob
  read and the token used through the new leader, and a token revoked
  before the failover refused after it.
