# 0198. Check the keystore once a second, not before every cached key

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

A sealer caches unwrapped subject keys under the keystore's revision
([M8 §2](../design/m8-privacy.md#2-keystore)). It checked that revision before
every cached key it used: the custody of `keys/keystore.db` against the held
directory, the master check, `data_version` and the semantic revision, three
statements compiled anew each time, all under the keystore's connection
lock. Every sealed turn input and effect paid for it, and it serialised turns
that needed no I/O (#1915).

## Decision

The daemon's sealers, the node's and those of a cluster member's shard
nodes, take the node's clock (`Sealer::with_clock`) and check custody and
revision at most once per `RECHECK`, one second. In between they answer from
the cache.

- A commit through the keystore in this process is seen at once. SQLite's
  commit hook counts the commits of every handle of the store, and a sealer
  checks again when the count has moved since its last check.
- A shard node's sealer whose slot holds another keystore checks at once.
- A replaced file, or a commit by another process, is seen within `RECHECK`.
- A failed check still clears the cache and fails closed.
- A sealer without a clock checks before every cached key, as before.

The statements of the check are prepared once per connection.

## Alternatives

- Checking only on a cache miss or put: a replaced file or another
  process's commit would go unseen for as long as the keys stay cached.
- Checking every n-th lookup: that bounds the lookups, not the time, so a
  quiet node could answer from a replaced file for hours.
- `Instant::now` in the sealer: daemon code reads time from `Env::clock`
  (ADR 0004).

## Consequences

The keystore is written through the node, so erasure, rotation and new keys
are seen at once. What waits up to a second is a change the daemon does not
make: another process writing `keys/keystore.db`, which is not a supported
update path, or the file being replaced. Within that second the cache
answers with the keys it holds, as it would have just before the change.

SQLite calls the commit hook just before the commit completes. The daemon
opens one connection per keystore, and a check waits for the connection a
commit holds, so a check that sees the new count reads the committed
revision. With a second connection to the file, which only tests open, a
check could see the count of a commit that has not completed and read the
revision before it; that sealer sees the commit within `RECHECK`.

`crates/kronik-privacy/src/keystore/revision_tests/recheck.rs` counts the
checks: a thousand opens of one value check once and read the key once, an
erasure through another handle of the store reaches a clocked sealer at
once, a replaced file is refused once `RECHECK` has passed, and a shard
node's sealer reads a new keystore copy at once. Revisit the interval if an
operator workflow needs to change `keys/keystore.db` beside a running daemon.
