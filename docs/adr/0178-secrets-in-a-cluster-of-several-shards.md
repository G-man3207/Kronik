# 0178. Secrets in a cluster of several shards

- **Status:** Accepted (2026-12-05). The maintainers accepted every numbered
  point as shipped (#1096).
- **Date:** 2026-12-02

## Context

A cluster of more than one shard refused secrets (ADR 0171, point 10). The
nodes of the shards above 0 have no secret store, no records of the secrets
and no clients of the secret backends. #1069 asked for them: the records are
configuration of shard 0, copied by the configuration barrier as grants are;
the values are the member's copy of shard 0's store (ADR 0170); and a turn
reveals and scrubs with the secrets in force at its epoch.

A `SecretLink` is already a configuration epoch. A `SecretVersion` is not:
on one node a new version is in force as soon as its record commits, between
two effects of the same turn. On several shards that is not enough, because
two shards would use different versions for as long as the copy takes.

## Decision

1. **A built-in version is an epoch.** In a cluster of several shards, the
   `ACTIVE` record of a `kronik secret set` or `secret delete` (and of one
   that a start finishes after a crash, unless a newer version is active)
   takes the next configuration epoch, under the deploy lock, as a link
   does. `SecretVersion` gains `epoch` (field 14, 0 for none), set on these
   records only. The request answers once the epoch's barrier has committed
   (ADR 0171, point 6). On one node, and with `--shards 1`, nothing changes
   and the field is 0.
2. **Copies.** Shard 0's barrier copies `SecretLink` and `SecretVersion`
   epochs to the other shards as it copies the rest. Before the first, the
   copying shard writes the secret format's floor, and before an `ACTIVE`
   record its reservation, so a shard's log obeys the rules of §5.1 of the
   M23 design unchanged. The copies are not changes: a shard above 0 makes
   no audit line of them. Versions of external backends, and built-in
   versions from before the cluster had several shards, are not epochs and
   stay on shard 0.
3. **Built-in values.** A turn on a shard above 0 uses the version that its
   epoch's configuration names, if the configuration has the name under the
   built-in store. The value is read from the member's copy of shard 0's
   store (`keys/secrets.db`; shard 0's own store on the member that leads
   shard 0) and checked against the hash in the record. A deleted version is
   no secret.
4. **Everything else is asked of shard 0's leader** (`/secret` on the cluster
   port, bound to that leader as every request to a shard's leader is): the
   versions of external backends, which only shard 0's node fetches and
   numbers (one allocator, M23 §5.1); versions that are not epochs; and a
   built-in version that the member's copy does not have, since a copy may
   be behind a majority. The leader answers a query for a turn's secret with
   the newest built-in version whose epoch is not above the turn's; a name
   unlinked and not used since has none under its new generation, and gives
   its newest version, as on one node. A leader that moves is asked again
   until `[secrets] fetch_timeout`, and then the effect fails as it does when
   a backend does not answer (`SECRET_UNAVAILABLE`). `[secrets.backends]` is
   shard 0's alone.
5. **Scrubbing.** A turn scrubs with the values it revealed or sent, before
   its record, its messages, its calls and its response leave the node, so a
   message reaches the other shard scrubbed. A turn run again scrubs with
   the versions its records name: the member's copy of the store, or shard
   0's leader, as above. The API of shard 0 scrubs what it reads of another
   shard, and its events, with shard 0's secrets, as before (ADR 0176).
6. **Shard 0's own turns** still use the newest version, as a single node's
   do, for the turns that are in progress when a version is written. No turn
   starts there before the barrier either.

## Alternatives

- **A secret store per shard.** Each value would be sealed and stored once
  per shard, `secret restore` and `secret delete` would have to reach them
  all, and versions would have an allocator per shard.
- **Every value asked of shard 0's leader.** Simpler, but each built-in
  secret of each turn would cost a request to one member, and shard 0
  without a leader would stop the turns of every shard. The copy is there
  already.
- **Every value from the member's copy.** The copy has no values of external
  backends for use (ADR 0142 keeps them for scrubbing only), and it may lack
  a version: a follower copies it before it writes the record, but the
  version's value is needed on every member, not on a majority.
- **External versions as epochs.** The refresher and a first use would each
  stop new turns on every shard until a barrier, in order to pin a version
  that the backend may have dropped by then.
- **`epoch` on every `SecretVersion`.** A change of what the record means on
  one node, where there is no barrier.

## Consequences

- `secret set` and `secret delete` wait for the barrier, at most 10 s while
  a shard has no leader, as a grant does. The cluster's other configuration
  changes wait for them.
- The values that shard 0's leader answers cross the network inside the
  cluster port's mutually authenticated TLS 1.3. Every member already holds
  the master key and every sealed built-in value.
- While shard 0 has no leader, turns on other shards that need an external
  secret fail after `fetch_timeout`.
- A delete removes the value before its epoch. A turn on a shard above 0 that
  is in progress under the old epoch then gets `SECRET_UNAVAILABLE`, where a
  turn on shard 0 gets `SECRET_NOT_FOUND`.
- An external version can change between two effects of one turn, on any
  shard, as on one node.
- The log format stays v1 (an additive field, with a fixture). An older
  version ignores the field and would miss the epoch, so every member of a
  cluster of several shards is upgraded before its first secret is set. A
  cluster that an unreleased build made from a node with linked secrets did
  not copy their links, and has to be made again.
- Verified by the unit tests of the store, the records and the shards
  (`crates/kronik-sched/src/secrets/shard/tests.rs`); by the simulation
  (`crates/kronik-sim/tests/shards.rs`: a built-in secret set and deleted and
  an external one rotated under crashes, lost calls and leader changes; every
  turn above shard 0 used the version in force at its epoch, and no shard's
  log has a value); and on three members with 16 shards by
  `scripts/cluster-secrets.py`: MACs of 48 actors on every shard through a
  rotation, `kill -9` of the leader of shard 0, a `secret set` on the new
  leader and a deletion, and no value in a file of any member. By hand on the
  same members, the same actors with a secret linked to OpenBao: rotated,
  through a failover, and with the backend stopped.

## Amendment (2026-12-07): epoch 0 is not an epoch in the leader's answer

Point 4's "newest built-in version whose epoch is not above the turn's" does
not include a row whose `epoch` is 0. That field means no epoch: a version
from before the cluster had several shards, or a reserved version a start
finishes behind a newer active one (point 1). The leader answers with the
newest active built-in version whose epoch is greater than 0 and not above
the turn's. When none is in range, a pre-cluster version is the answer while
no newer active row is visible at that epoch. An epoch-0 deletion is not "no
secret" while an older epoch-qualified version is in range.

## Amendment (2026-12-10): a finish behind a newer version is marked

The amendment above could not tell a version from before the cluster had
several shards from a reserved version that a start finished behind a newer
active one: both are `ACTIVE` with epoch 0. Once the newer version has an
epoch above the asking turn's, the leader gave that turn the finish, which
was never in force, or "no secret" for a finished deletion (#1468).

`SecretVersion` gains `superseded` (field 15): a start sets it on the
`ACTIVE` record of a reserved built-in version that it finishes behind a
newer active version, which has no epoch (point 1). It is false on every
other record, and valid only on an active built-in version whose epoch is 0.
When no version of an epoch in range is active, the leader answers with the
newest active built-in version whose epoch is 0 and that is not superseded.
The log format stays v1: the field is additive, with a fixture. A finish
recorded before this field is not marked and is still taken for a version
from before the shards.

## Amendment (2026-12-10): a committed delete is finished without a restart

Point 1 has a start finish a reserved version. A `secret delete` that
committed in `secrets.db` and then failed its directory sync answered
`SECRET_UNAVAILABLE` and left its record reserved until the next start.
Meanwhile shard 0 no longer read the version the log still had in force, and
the other shards, with no epoch for the deletion, kept serving it (#1469).

The secret cycle now finishes such a deletion before it certifies the
inventory, as a start does: when the reserved deletion is the newest version
of its name and the store's deletion floor covers it, the cycle syncs the
directory again and records the deletion `ACTIVE`, as the next epoch on
several shards. Until then the inventory is not certified, so a read that
scrubs answers `SECRET_UNAVAILABLE`. A reserved deletion behind a newer
version is still left to the next start.

## Amendment (2026-12-13): a committed delete behind a later version

The amendment above published a committed delete only while it was the
newest version of its name, and the inventory refused a certificate only
while the name's unsettled write in `secrets.db` was that delete's. A later
write of the name undid both (#1671). A `secret set` that failed after the
delete left a newer `FAILED` version, so the cycle never published the
deletion, and its write took the delete's place, so the inventory was
certified with the deleted version still in force. Shard 0 answered
`SECRET_VERSION_GONE` for it, and a shard whose copy of the store still had
it kept serving it, until a restart. A newer `ACTIVE` version that is no
built-in write, such as the external version of a link, left the deletion
reserved and every certification refused until a restart.

A version that is `FAILED` or still `RESERVED` is not in force (point 1). The
cycle now publishes a committed delete that no newer active version passed
as the active version, as the next epoch on several shards. One behind a
newer active version it finishes as a start does: `ACTIVE`, superseded, and
no epoch. Until a committed delete is published, or an active deletion
covers it, the inventory is not certified, whatever write of the name came
after it. A reserved deletion that the store's deletion floor does not cover
never landed: the cycle does not publish it, a certification does not wait
for it, and the next start records it `FAILED`. This replaces the last
sentence of the amendment above.

## Amendment (2026-12-13): after an unlink, the version from before the link

Point 4 has the leader answer a turn with the newest built-in version whose
epoch is not above the turn's. After `secret unlink`, until a `secret set`
or `secret delete` of the name has an epoch the turn has, that version is one
of the generation before the link. The leader looked it up under the
unlink's new generation instead, and took that generation's newest version,
whatever its epoch. A set after the unlink, at an epoch the asking shard had
not copied, became that turn's value, and a delete after the unlink told it
that there was no secret (#1672).

The leader now answers with the version in force at the turn's epoch, read
in the scope that version was recorded under: before a version of the new
generation is in range, the one from before the link, which is the newest
version whose epoch is not above the turn's. It no longer records a first
use under the new generation for that answer. A turn that ran with such a
version names it when it runs again, and the leader gives that version
again in the same scope, as the member's copy of the store does. A deletion
after the unlink removes the value before its epoch, as every deletion does
(Consequences): a turn still at an earlier epoch gets `SECRET_VERSION_GONE`
for that version, as for a deletion in the same generation, and not "no
secret". This replaces point 4's "and gives its newest version, as on one
node". Shard 0's own turns are unchanged (point 6).

## Amendment (2026-12-14): observing a built-in value after an unlink

Point 6 gives shard 0's turns the newest built-in version. An unlink changes
the link generation, not that version. A read or refresh on shard 0 used to
record the same value again under the new generation, without an epoch. A
shard behind the set could then receive the value as if it predated the
cluster (#1865).

On several shards, shard 0 now holds the built-in value under its existing
version and checks its hash against that version, even across an unlink.
External versions still belong to their link generation. In histories from
earlier builds, only versions numbered before the name's first built-in
epoch can predate the shards. Later epoch-0 duplicates remain available by
number for replay, but not as the fallback for a turn behind the first set.
