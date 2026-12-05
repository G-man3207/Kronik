# 0170. A follower fetches what its entries need before it writes them

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-11-30)
- **Date:** 2026-11-30, amended 2026-12-04 (blobs and API tokens are
  covered)

## Context

The log is the truth (I4), but some of what its entries refer to is kept
beside it on purpose. A `Deployment` names its code by hash, and the code is
in `code/`. Sealed values need the privacy keystore, which is outside the
log so that an erasure can destroy keys and stay destroyed (I7). Secret
values are in `keys/secrets.db`, encrypted under the master key; the log
holds only their versions.

A follower that becomes leader starts the node, which replays the log and
re-runs open turns. If a committed entry needs code, a key or a secret value
the new leader lacks, the start fails (`STORAGE_CORRUPT` for a key it cannot
open) or the turn waits for ever: a failover would lose availability or
data that a majority had acknowledged.

## Decision

Before a follower writes a leader's entries, it makes sure it holds what
they need, fetched from that leader over the cluster's mutually
authenticated transport:

1. **Code.** For each `Deployment`, the follower fetches `code/<hash>.wasm`
   it lacks (`/code/<hash>`) and checks the hash.
2. **Keystore.** The leader stamps its keystore revision on every append
   with entries. When the follower has not installed that revision from
   that leader, it fetches the leader's keystore backup (`/keystore`) and
   installs it the way `kronik restore` installs one. A full copy also
   carries erasures: a key the leader destroyed is gone from the copy.
3. **Secrets.** When the entries contain a `SecretVersion` or `SecretLink`,
   the follower fetches a consistent copy of the leader's secret store
   (`/secrets`, the copy a snapshot takes) and replaces its own.

If a fetch fails, the follower writes nothing and the append fails; the
leader retries, so an entry reaches a majority only with what it needs on
that majority. Every member shares the master key (it is sent at join), so
the copies need no re-encryption.

## Alternatives

- **Put the stores in the log.** It would make a destroyed key part of the
  history that is never deleted, which is what keeping the keystore outside
  the log prevents, and it would grow the log by the code of every deploy.
- **Fetch on demand after failover.** The old leader may be the member that
  failed, and then nothing can serve the fetch.
- **Fetch after writing.** An entry could commit on a majority that cannot
  run it, and a failover then would depend on the old leader.

## Consequences

A follower's append costs a fetch whenever code, keys or secrets change:
rare compared with turns, and the keystore copy is small. Whole-store copies
are simple and carry deletions, but grow with the stores; revisit with
incremental copies if a keystore or secret store reaches megabytes. Blobs
and API tokens are not covered yet (design doc §9; they are since ADR 0175:
amendment 2026-12-04).

## Amendment (2026-12-04): blobs and API tokens

Blobs and API tokens are covered since
[ADR 0175](0175-blobs-and-tokens-reach-a-majority.md) (#1073), and the
design's §9 no longer lists them:

- **Blobs.** Before a follower writes a leader's entries, it also fetches
  every blob they reference that its copy of the shard's store lacks
  (`/blob/<name>`), checked as `kronik restore` checks one. Shards above 0
  have blob stores of their own, fetched the same way.
- **Tokens.** Before a follower writes a `ClusterMeta` entry of shard 0, it
  copies the leader's token store (`/tokens`). The leader writes such an
  entry after each change of the token store and answers the request that
  made the change once it has committed.

The fetches of this ADR run beside the group's driver and last while their
leader is heard from, since
[ADR 0174](0174-a-follower-fetches-beside-its-group.md).
