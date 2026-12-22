# 0153. Integrity hash off the apply lock

- **Status:** Accepted
- **Date:** 2026-11-17

## Context

`GET /v1/integrity` compared a restored node with its source by hashing live
state and then every retained log record. `Store::state_hash` held the apply
lock across the table scans and, when a turn savepoint was open, across a
copy of each actor database. The log hash started at LSN 1 on every request.
Snapshot hashing had already moved off that lock. This caller had not.

The hash values are the check a restore is compared against. They must stay
the hash of the applied state and of the encoded records still in the log.

## Decision

- A file-backed state hash copies `state.db` and each actor database while
  the apply epoch is even and unchanged, then hashes the copies. It does not
  take the apply lock. The epoch is odd for the whole hold, so a copy that
  overlaps an apply is discarded and retried. An open turn's savepoint is
  not in the copy: opening it keeps committed WAL frames only.
- The copies live under `sql/` with the `.hash-copy-` prefix, mode `0600`,
  and are deleted when the hash returns. A crash leftover is swept at start,
  with the copies `committed_hash` already left.
- An in-memory store has no file to copy. It hashes the live connections and
  retries if the epoch moves. It still does not take the apply lock.
- The log hash is the same BLAKE3 over encoded records. The process keeps
  the hasher and prefix marks, and reads only records after the last hashed
  LSN. A `through` behind the tip resumes from the newest mark at or before
  that LSN. Retention moving the log start drops the cache.

## Alternatives

- **Hold the apply lock for each database copy, as snapshots do.** A large
  actor database would still freeze turns for the copy.
- **Replay from the newest snapshot onto a private store.** Correct, and it
  also avoids the lock, but every integrity request would replay the log
  since the snapshot, including when no snapshot exists.
- **Persist the log hash in a segment footer.** That is a format change for
  a value the next process can rebuild once. The pause this removes is the
  one on every request, not the one on process start.

## Consequences

- An integrity request no longer freezes turns for the size of the state.
  The first request in a process still reads the retained log once; later
  requests read only the suffix, or nothing.
- The state hash and the log hash of a node restored to the same applied
  LSN are unchanged.
- Revisit this if integrity must be cheap on the first request after start,
  or if the in-memory path is served under load: hashing live connections
  can still stall an apply that needs those connections.

## Amendment (2026-12-03): a checkpoint during the copy

A checkpoint takes no apply lock, so the epoch does not show it: the one after
an erasure, the one of a retention pass, and the one of idle actors
([ADR 0005](0005-sql-state.md), amendment of the same date). One that emptied
the WAL between the copy of a database file and the copy of its WAL left its
pages in neither, and the request answered with the hash of an older state. The
copy now reads the WAL's header before and after it, and is made again when
they differ: a WAL that begins again has new salts, and an emptied one has no
header. The epoch still says that no record was applied meanwhile. The private
copy that `kronik upgrade check` reads beside a running daemon is made the same
way.

## Amendment (2026-12-08): a reseal drops the log hash

A reseal rewrites closed segments in place, so the encoded records behind the
last hashed LSN change while the log start and the tip do not move. The cached
hasher then answered with the hash of the bytes before the rewrite, and the
process disagreed with a fresh mix of the log and with a restarted node
(#1359). The node counts the segments a reseal has rewritten, and the cache
keeps the count it was mixed under: a different count drops the cache, as a
moved log start does, and the next request reads the log from its first
record. A reseal that rewrites nothing leaves the count, and the cache resumes.

## Amendment (2026-12-22): the integrity copy leaves room for the log

The node admits one integrity copy at a time. It checks the space above
`[log] disk_reserve` on the staging file system before creating the staging
directory, before each file and again every 8 MiB of a large file. The
node's once-a-second reading can predate an entire copy. Each copy stops
at the size it checked, even if a WAL grows. The hash reads the copies
read-only with exclusive locking so SQLite needs neither a shared-memory
file nor a checkpoint that could grow a copied database. Other writers can
still consume space between readings.

Only a changed WAL header retries a database copy. A moving apply or SQL
cut still retries the whole set. An I/O error ends the request immediately;
it and an exhausted retry budget answer `UNAVAILABLE`, not a finding of
corruption (#2467).
