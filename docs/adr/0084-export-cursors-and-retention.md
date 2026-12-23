# 0084. Export cursors, and the audit export holds retention

- **Status:** Accepted
- **Date:** 2026-10-27
- **Updated:** 2026-12-04 (the shipper holds retention too; the retained
  secret inventory shipped in v0.5.0)

## Context

The exporters follow the log from a position of their own. Historically,
retention (`Node::compact`) deleted eligible segments without consulting
export readers, and `LogReader::read` started at the first retained segment.
The cursor and retention hold must therefore preserve replay requests and
make any skipped source range explicit.

- **Audit:** a sink that is down for longer than the history window would
  lose records without anyone noticing, and the export could not be
  complete.
- **Traces:** losing spans is acceptable; losing audit lines is not.
- **Reseal** rewrites segments in place, but only their sealable values.

## Decision

- **One cursor file.** `<data>/export.json` holds per-stream cursor entries,
  committed by temp file, sync, rename and directory sync. Optional
  `control` version 1 carries the applied 128-bit generation and a durable
  pending replay: its earliest cut and old acknowledged-through position.
  Acknowledgement merges newer requests rather than overwriting them.
  The first checkpoint for a new generation is exactly at its cut; pending
  replay clears only when that same generation reaches its replay head.
  Changes queued while a replacement runs share the next one (ADR 0208).
- **Owned rewind.** `Stream::rewind` runs in an owned `Env` task, so caller
  cancellation cannot lose a request. Audit intent precedes the effect;
  failure records an event and stable error code. New requests wake retry
  loops. Webhook retry keys bind generation; S3 replay gets a new create-only slot.
- **The audit export holds retention, but never production.**
  - `Node::compact` takes a floor set through `RetentionHold`. It is restored
    before the exporter spawns and updated only after durable checkpoints.
    A segment holding records past the floor is kept.
  - The hold is released when free disk falls below `[audit] hold_release`
    (default 2 × `[log] disk_reserve`), before the reserve starts refusing
    root inputs: a sink down for days must not stop the node (I10). Free
    disk is measured for it with or without a reserve.
  - `[audit] max_hold` (default `0s`, no time cap) can also cap the hold.
  - Past either limit, retention deletes as before. The exporter derives
    `audit.gap` from authoritative retained source positions even while a
    remote batch is retrying. Gap notices deduplicate across checkpoint
    failure and restart, and the skipped range itself is durably saved
    before preparing later records. The append uses `check_alive` and
    `kronik_export_gaps_total{stream="audit"}` counts it; the node serves.
  - Lag shows in `kronik export status`, `kronik_export_lag_records` and
    `kronik doctor`, which warns once the hold is older than
    `[retention] history`.
- **Traces do not hold retention.** Past retention, they skip to the first
  segment and count a gap.
- **Reseal.** Neither export carries a sealable value, and `record_hash` is
  over the canonical form (each sealable replaced by its subject tag,
  ADR 0083), so a reseal changes nothing either exports.
- **First start.** `[audit] from = "start"` (default) exports from the first
  retained record; `"now"` starts at the applied LSN.
- **Rewind.** `kronik export rewind <stream> --to LSN --reason R [--dry-run]`
  requests durable replay. The audit hold follows the durable earliest
  pending cut; an older in-flight acknowledgement cannot cancel it.
- **Trace resume state.** A small `kronik.trace-state/v1` reference holds
  `format`, `slot`, `generation`, `end`, `lsn` and `hash`. Two fixed files
  (`trace-state.0`, `trace-state.1`) plus `trace-state.tmp` hold checksummed
  snapshot/delta frames. The hash chain binds the header, offsets, prior
  hash, length and payload. Dirty keys alone append; compaction starts once
  appended bytes reach the larger of the snapshot size and 64 KiB.
  Original kept-entry sequence and next-sequence values are preserved.
  Each load forces a fresh snapshot rather than resyncing a possibly
  failed inode; pending retries retain the identical reference.
  Legacy null/open-pair/`{open,kept}` state migrates strictly once, before
  audit cursor writes. Corrupt selected modern metadata stalls the trace
  factory rather than discarding causal state.
  Payload limits share the log's 128 MiB `MAX_RECORD`; the selected prefix
  is at most `24 + 2 * (40 + 128 MiB)` bytes. Serialization is bounded
  before allocation; excess is `trace_state_limit`, never truncation.
  The open/kept entry-count limits are not a blanket heap bound.
- **Storage failures.** Ordinary open/write failures retry. Any sync
  failure or EIO latches that writer as `storage_sync`: no later filesystem
  attempts or cursor acknowledgements. Repair/quarantine storage, create
  a new writer and safely rewind. Restart alone is not proof of repaired
  durability.
- **Exports off.** With both cursor exporters off, unreadable `export.json`
  is tolerated without modifying it. Configuration observations remain
  source-audited even when the cache is unavailable.
- **Restore.** Before removing the marker, startup durably clamps or
  initializes both trace and audit cursors, even if absent or configured
  from `"now"`. It drops lost-tail resume state, resets the lost-tail
  audit-configuration hash, preserves/clamps pending replay, and assigns
  a new applied generation. Marker removal is followed by parent-directory
  sync, after the durable cursor writes, with exports on or off.

## Alternatives

- **No hold, as `ship` does.** Simple, but an outage longer than the
  history window breaks completeness silently.
- **An unbounded hold** (this ADR's first draft). Below the disk reserve the
  node refuses new work, so an outside sink could stop production.
- **A hold capped by default (e.g. 30 days).** Bounds disk use, but turns a
  long outage into a gap that is recorded yet permanent. The default leans
  to completeness, and the cap is one setting (open question in m28-otel
  §12).
- **A cursor in `state.db`.** It would be rebuilt from the log on a
  `state.db` loss and is not part of the replicated state. The export
  position belongs to this node's exporter, like `ship.json`.

## Consequences

- A sink that stays down makes the log grow until the release point; then
  the hold gives way and the gap is itself an audited, exported record. The
  hole is never silent, and production never waits on the sink.
- Current control/checkpoint evidence is the complete 102-test exporter
  run plus seven actual binary audit tests, including crash-point restore,
  lost audit-configuration cache and fresh from-now initialization.
- `kronik-ship` could later use the same hold for unshipped segments. That
  is out of scope here and listed as a follow-up. It does since the
  amendment below.
- A real local S3 binary run exercises readback, intentional rewind,
  restart and an unsupported conditional-create stall without cursor
  advance. Its new numbered namespace is append-only; no proof assumes
  arbitrary external deletion plus stale-listing safety.
- Earlier daemon/API/OTLP privacy evidence remains scoped to its observed
  cases; complete retained external/deleted-version coverage was left to
  M23, which shipped it in v0.5.0 (amendment 2026-12-04 on the retained
  secret inventory).

## Amendment 2026-12-04: the shipper holds retention too (#1118)

"Alternatives" rejects "No hold, as `ship` does" for the export. Shipping had
the same hole: with a bucket out of reach for longer than `[retention] history`
retention deleted segments that the bucket never got, and a node lost while it
caught up left a bucket with a gap in its log.

- **A second hold.** `Node::ship_hold` is a `RetentionHold` beside the
  export's. A pass keeps a segment that either holds, and each gives way on its
  own.
- **The floor** is the last LSN before the first closed segment that
  `ship.json` does not list: what is durable in the bucket, without a hole.
  `kronik serve` sets it before the first round. A round that fails after some
  segments still moves it, so a bucket that takes segments and refuses a
  snapshot does not make the log grow. An unreadable `ship.json` stalls the
  shipper and holds the whole log.
- **The age** is the time since the start of the last round that left nothing
  to ship: what the node held then is in the bucket. It is
  `kronik_ship_behind_seconds` and `ship.behind_ms` of `/v1/health`, and
  `kronik doctor`'s `ship_lag` check warns above 10 minutes (60 rounds, so that
  a large snapshot does not). It starts at 0 with the daemon.
- **It gives way** below `[ship] hold_release` free disk (default 2 ×
  `[log] disk_reserve`), with a warning for each segment that the bucket lacks.
  As for the export it must be above the reserve (I10). A multiple counts the
  default reserve when the reserve is `"0B"`, where the export refuses the
  configuration: shipping exists without the key, and a node that ships with
  `"0B"` must still start.
- **No `max_hold`.** A bucket that is given up is turned off with
  `[ship] enabled = false`; a time cap would only bring the hole back.
- The hold covers the log. Snapshots are pruned as before: the newest ones and
  the log from the bucket's newest snapshot on are what a restore needs. Blobs
  that held records reference stay, because the collector's floor is the log's
  first LSN.
- **Verified** by `crates/kronik-ship/tests/ship.rs` (a bucket out of reach,
  then back; a round that fails after its segments; a start before the first
  round), `crates/kronik-sched/tests/snapshots.rs` (the two holds, disk running
  low) and `crates/kronik/tests/ops.rs` (the real binary).

## Amendment 2026-12-04: the retained secret inventory is complete

"Consequences" said that complete retained external/deleted-version coverage
was M23 work. v0.5.0 shipped it: the node certifies an inventory of every
secret version that its retained data can hold, deleted built-in versions and
the encrypted scrub-only copies of external ones included
([ADR 0142](0142-scrub-only-copies-of-external-secret-versions.md)), and a
restart certifies it from the coverage watermark
([ADR 0108](0108-durable-secret-coverage-watermark.md)); see the amendment of
2026-12-04 to [ADR 0082](0082-what-leaves-the-node.md). The rule here is
unchanged: while the inventory is not certified, an exporter stalls without
moving its cursor, and its hold keeps the log it has not sent until the hold
gives way.

## Amendment 2026-12-23: share the listing, not the capture (#2621)

An event page or export batch needs the oldest retained LSN and the
segment containing its cursor. Listing and sorting the directory under
the deploy lock for every page made both costs grow with retention.

Share an immutable list on the node, not in a process-wide cache keyed by
path. It covers the applied head segment at capture. A later segment or
reseal requires a fresh listing. A head alone cannot certify the prefix:
if the oldest file is gone, refresh even at the same head. Only a fresh
listing can establish a new gap. This relies on oldest-first retention;
deleting arbitrary segments would require a different check.

Resolve the original owned root and log directory on first use and keep
the log directory open. The prefix probe compares the named directories
with their pinned identities, so replacing a directory cannot silently
substitute a different source. An ownership failure is not a gap.

Capture the configuration epoch and applied position together under the
deploy lock, release it before I/O, and check the original execution and
epoch again before returning. Each reader still validates its own head
and holds only the files of the page it is reading. See the [performance
checks](../perf.md#event-pages-and-exports-share-the-segment-listing-issue-2621).
