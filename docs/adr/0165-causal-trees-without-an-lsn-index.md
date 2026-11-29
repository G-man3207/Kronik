# 0165. Causal trees without an LSN index

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

`trees` maps each turn to the root of its causal tree: a `WITHOUT ROWID`
table keyed `(root, lsn)`, one row per retained turn, read by root
(`StateDb::tree`). Retention deletes the rows below the log's first LSN in
the same transaction as the other index rows (m6-storage §5).

#162 found that the hourly pass ran those deletes under the store lock even
when nothing was due, and that `DELETE FROM trees WHERE lsn < ?` scanned the
table. It added a guard (a pass that deletes no segment, has no ingress key
past TTL and has no delivery below the floor runs no deletes) and an index,
`trees_lsn`, so that the delete would search.

The between-release gate for v0.6.0 then failed on `snapshot_ms`: +43.9 %
and +44.0 % against v0.5.0 in two paired runs of
`scripts/benchmark-single-node.py` on one rig (#981). The bytes a snapshot
copies grew by the same ratio, at an unchanged 3.6 ms per MB. An index on
`lsn` of a table keyed `(root, lsn)` stores both columns again: 15.2 MB next
to the table's 14.9 MB at 324,513 turns, and every snapshot copies it.

The index does not make the delete faster either. `root` is a random hash,
so the rows of a time range are scattered over the whole table, and deleting
them dirties most of its pages either way; through the index, each row also
costs a random descent of the table. Under the daemon's pragmas, the delete
took 203.5 ms with the index and 73.1 ms without it for 5 % of 324,513 rows,
and 2103.4 ms against 594.9 ms for 5 % of 3,000,000 rows. At 0.6 % (an hour
of the default seven-day window) the two were within 10 %.

## Decision

`state.db` has no `trees_lsn`. `StateDb::open` drops it where a development
build created it; no release had it.

`StateDb::compact` deletes from `trees` only when its `DELETE FROM segments
WHERE last_lsn < first` removes a row, that is, after a segment went. A pass
that runs for an expired ingress key or a delivery below the floor alone does
not scan `trees`. A segment's row goes in the compaction's own transaction,
so after a crash between deleting a segment and compacting, the next
compaction still deletes those trees rows. The other guards and indexes of
#162 and #196 stay.

## Alternatives

- Keep the index and accept the gate's failure. Every snapshot of a node
  with a long history would copy the extra bytes for a delete that the index
  does not speed up.
- Order `trees` by LSN (a rowid table) and index the root. The delete would
  then remove a contiguous range, but the index on the root is as large and
  as scattered, so the size and the work stay.
- Store the root as 16 bytes instead of 32 hex characters, or as the root
  turn's LSN, so that both orders shrink or follow time. That changes the
  format of `state.db` and of its snapshots, and needs a migration of every
  existing table: a change of its own if the history index's size matters.

## Consequences

- Snapshots copy what v0.5.0 copied for the same history.
- A compaction after a segment went scans `trees` under the store lock. That
  is what the delete costs with or without the index, and the hourly snapshot
  reads the whole of `state.db` anyway.
- A row that a crash leaves below the first LSN stays until a compaction
  commits, as before. It joins no `turn_index` row, so `tree` does not
  return it, and `trees` is outside the state hash.
- Verified by `compaction_deletes_trees_only_when_a_segment_went` and
  `open_adds_compaction_indexes` (`crates/kronik-store/src/db.rs`) and by
  `retention_deletes_old_segments_a_snapshot_covers`,
  `a_noop_hourly_retention_does_not_scan_trees_under_the_store_lock` and
  `hourly_retention_deletes_an_ingress_key_past_ttl_without_a_segment`
  (`crates/kronik-sched/tests/snapshots.rs`), and by the between-release gate
  against v0.5.0 (`docs/perf.md`).
