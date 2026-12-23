# M6 storage: snapshots, shipping, restore, retention, upgrades

Status: design for M6's storage half (the brief's "Snapshots, shipping to
S3-compatible storage, `restore`, retention and compaction", the startup
target, `demo/vps-restore.sh` and `kronik upgrade check`).
`demo/vps-restore.sh` runs on one machine unless it is given two with
`--hosts`; only a run on two is one of the destroyed-VPS criterion (§8). The
operations half (config file, `serve --init`, systemd, TLS/ACME, doctor, metrics,
logs, install) is covered by the operations guide. Builds on ADR 0005
(per-actor SQL files), m1-core (log, store, startup) and m3-fork (replay).

## 1. Crates

| Crate | M6 adds |
| --- | --- |
| `kronik-log` | segment listing with ranges, the roll inside the writer (the footer is fsynced before the next file is created), deleting closed segments |
| `kronik-store` | the apply lock, `Store::snapshot`, snapshot install, the `segments` table, compaction of `turn_index`/`trees` |
| `kronik-sched` | the snapshot schedule and the controlled-shutdown snapshot, startup from a snapshot, retention, `EngineUpgrade` at startup |
| `kronik-ship` (new) | `object_store` (S3) + zstd: the shipper and `restore` |
| `kronik-fork` | production cursors from the nearest snapshot; the retention bound; `upgrade check` |
| `kronik-api` | `/v1/snapshots`, `/v1/integrity` |
| `kronik` | `snapshot create/list`, `restore`, `upgrade check` |

## 2. Snapshots

A **snapshot** is a consistent copy of a branch's materialized state at one
LSN `L` (I4: derived, rebuildable from the log):

```text
snapshots/main/<L>/state.db          compact copy of branches/main/state.db
snapshots/main/<L>/sql/<file>        VACUUM INTO copy of every actor database
snapshots/main/<L>/secrets.db        backup of keys/secrets.db (encrypted under the master key)
snapshots/main/<L>/blobs.idx         the blobs the state roots, one per line (M26 §7; only when there are any)
snapshots/main/<L>/manifest.json     written last: the snapshot exists iff it does
```

`manifest.json`:

```json
{"format": 1, "id": "main-0000000000012345", "branch": "main", "lsn": 12345,
 "engine_version": "kronik-…+wasmtime-…", "created_wall_ms": 1761400000000,
 "logical_time_ms": 1761399999123,
 "segments": ["00000000000000012001.seg", "…"],
 "files": [{"path": "state.db", "size": 123, "blake3": "…"}, …],
 "state_hash": "b3:…", "blobs": {"count": 0, "bytes": 0}}
```

`blobs` (M25 slice B11, M26 §7): how many blobs `blobs.idx` lists and their
bytes; a manifest without it (v0.4) reads as none.

- `segments`: the closed and active segments a start from the snapshot
  reads, when it was taken: those holding LSNs after `L`, and from the one
  holding the `TurnBegin` of a turn open at `L` on (§5, "Open turns").
- `state_hash`: §8, so a restore can be checked against it.
- `logical_time_ms` is the high-water mark in the copied `state.db`.
  The snapshot and its retention pass use that mark to expire saved
  ingress responses (§5).
- **Consistency.** Under the same lock as an apply batch, the snapshot
  pins a WAL reader at `L = applied_lsn` and registers its SQL actors.
  Each actor database is copied once, by the snapshot or just before the
  first later batch that changes it, whichever comes first (ADR 0005).
  The state backup, actor copies and hashing take no apply lock. Every
  database therefore reflects `L` even as applies continue. The private
  online backup of `state.db` and the actor databases are compacted with
  `VACUUM INTO` (live rows only; M8). The private backup is removed
  before publication. `secrets.db` uses SQLite's online backup API.
  The temporary directory is renamed into place, then the manifest is
  written and fsynced. A snapshot already at `L`, which a new cut replaces when
  it still holds rows an erasure deletes (m8-privacy.md §14), is first
  renamed to `.old-<L>`, out of the snapshot names, and deleted once the
  new manifest is durable. After a failure or a crash before then, the
  sweep of partial snapshots puts it back, at once or at the next start,
  so `L` keeps a snapshot (#1663).
- **History.** After the manifest, a `SnapshotMarker {snapshot_id, lsn,
  manifest_hash, engine_version}` record is appended to the branch's log,
  so the log says which snapshots existed (I5 for operations).
- **When.** Every `retention.snapshot_interval` (60 min) of wall time,
  measured by `Env::clock`; on controlled shutdown (`SIGTERM`/`SIGINT`, after
  the gateway stops accepting and before exit); and on `kronik snapshot
  create` (`POST /v1/snapshots`, scope `operate`). The interval and the
  shutdown snapshots are not taken when nothing was applied since the
  newest snapshot but its own marker, so an idle node writes no copy of
  the state and appends no marker. A newest snapshot whose actor files
  still hold rows an erasure deletes, or that cannot be checked, does not
  count: they replace it (#1661, m8-privacy.md §14). Both first run again
  the deletes of deferred erasures that failed when their turn ended,
  whether or not they take a snapshot (#1662, m8-privacy.md §6).
- **Kept.** The newest `retention.snapshots_kept` (48); the window's
  **base**, the newest snapshot whose state is older than the start of
  the history window (§5: its `logical_time_ms` is strictly before the
  cutoff), from which every fork point in the window can start; and,
  between the base and the newest `snapshots_kept`, one snapshot per seventh
  of `history` (a day with the defaults; at least `snapshot_interval`
  apart). As the window moves, the base moves to the next of them, so the
  log reaches back at most that step (and an interval) further than
  `history`. Before a snapshot is old enough to be the base (a young node
  for its first `history`, or for up to one `history` after an upgrade from
  0.4.1 or older), the oldest usable one is kept in its place and nothing
  is deleted. With the defaults that is 48 hourly
  snapshots and about six more. A snapshot at or before a rebase switch's
  base is kept until a snapshot after the switch exists (ADR 0017). After an
  erasure deleted the snapshots before it (m8 §6.6) and none after it is
  old enough yet, the oldest one after it is the base: a fork point before
  the erasure that the log alone cannot reach is outside retention anyway.
  The newest `snapshots_kept` are of the snapshots the log continues and,
  once one after an erasure exists, of those after it (#1941): a snapshot
  the log no longer continues is deleted, and so is one from before an
  erasure that the erasure's job left, however few remain. Until one after
  the erasure exists, those before it stay, as that job keeps them: a start
  can still install one and replay the erasure. v0.6.5 and older counted
  every snapshot, so those stayed while they were among the newest
  `snapshots_kept`. Before 0.5 this kept the newest `snapshots_kept` and
  the oldest snapshot the log continued, while compaction deleted by the
  newest snapshot, so up to all but the newest `snapshots_kept` intervals
  of the window could not be forked (#66).
- `kronik snapshot list` (`GET /v1/snapshots`): `{"snapshots": [{"id",
  "lsn", "created_wall_ms", "engine_version", "bytes", "shipped"}]}`.

## 3. Starting from a snapshot

**Startup.** As today, `state.db` is reopened and the log is applied from
its `applied_lsn + 1`. New: when `branches/main/state.db` is missing (a
restore, a lost disk) or the log no longer holds the records after
`applied_lsn` (compacted), the newest snapshot whose LSN is within the log
(first retained LSN - 1 ≤ L ≤ last LSN) is installed (copied into
`branches/main/`), then the log is applied from `L + 1`. A snapshot past
the log's last record is skipped (#1630). If none is in range, startup
reports `STORAGE_CORRUPT` and names the gap.

When choosing a snapshot, startup and `kronik upgrade check` scan the
active segment with the same checks as log recovery (#1760). A torn
tail ends the usable log at the preceding record. If recovery would
recreate a torn header, the log ends one LSN before that segment's
start. With no segments, only a snapshot at LSN 0 is in range. A read
error or a record that passes its CRC but fails to decode stops the
install before any database is replaced.

Only startup repairs a torn header. The separate replay in
`kronik upgrade check` can still report an invalid header until the
current binary has recovered the log.

The install stages `state.db` and the actor databases, fsyncs each file and
its directory, and only then replaces the live tree. A failure before that
directory fsync leaves the previous `state.db`. When the snapshot has
`secrets.db` and `keys/secrets.db` does not, that file is written with the
same fsync-then-rename sequence before the start continues.

*Which `applied_lsn`.* The start replays from the lowest applied LSN of
`state.db` and of every actor database (`Store::replay_from`), because the
files commit independently. An actor database's applied LSN is where its
**last change** was (idempotence for `apply`, and the point the log is
needed from), not "complete through n": an actor that has not changed for
longer than `history` says an LSN that retention has long deleted. So the
question above is asked of the lowest of them (`plan_state`, which
`prepare_state`, the start, and `kronik upgrade check` all call). The check
may run beside the old daemon, which holds actor databases exclusively. It
reads those applied LSNs from a private copy of the file and its WAL, without
taking the lock, waiting, or writing the data directory. A database it still
cannot read is not treated as current: the check fails rather than reporting
a pass the start would refuse. Nor is `state.db`'s own applied LSN taken as 0
when it cannot be read: the check and the start stop (#1946). Only a
`state.db` with no table but `meta`, which a crash leaves before the schema in
its unsynced WAL reaches the disk, reads 0: it holds nothing, and the store
completes it. An installed snapshot carries its cut
to every database it installs: a
snapshot is a consistent cut, complete through its LSN for each of them
(`install` stamps the copies; the snapshot's own files are untouched, its
manifest hashes them). `install` refuses a snapshot whose actor file is
still behind an erasure and still holds that subject: stamping it would
skip the turns in between (#1277).
No stored shape changes: the stamp is the row `stamp_applied` already
writes for a rebase switch.

**Replay cursors** (m3-fork §3.3) start from the nearest snapshot at or
below the LSN they need instead of LSN 1: the snapshot's databases are
loaded into memory (SQLite backup from file into an in-memory connection,
per actor database into the cursor's in-memory pool), then records after
`L` are applied. The production index reads the log from `L + 1`;
configuration and kinds at the fork point come from the snapshot's
`state.db` (`config_records`, `deployments`) plus the records after `L`.
Fork state likewise starts from the nearest snapshot at or below the fork
point plus main's records up to it.

**The brief's `kv_versions`** (production's state at any LSN in the window)
is served by these cursors: state at LSN `x` = nearest snapshot ≤ `x` +
records up to `x`; the base (§2) is at or before every LSN in the window,
so every one has a snapshot. No per-key version table is kept. The records a
cursor applies are at most `snapshot_interval` of them for an `x` within the
newest `snapshots_kept` intervals (48 h with the defaults), and at most a
seventh of `history` (a day) plus an interval for an older `x`. §9 measures
the start, not a cursor.

## 4. Shipping (`kronik-ship`)

Optional (`[ship] enabled`, `url = "s3://bucket/prefix"`, `endpoint` for
S3-compatible servers). Credentials and region come from the
standard environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`AWS_SESSION_TOKEN`, `AWS_REGION`, default `us-east-1`); an `http://`
endpoint is allowed (a local S3 server). Uploads use `object_store`'s S3 client,
each object compressed with zstd (level 3):

```text
<prefix>/main/segments/<start-lsn>.seg.zst
<prefix>/main/snapshots/<L>/manifest.json            (uncompressed, uploaded last)
<prefix>/main/snapshots/<L>/<file>.zst
<prefix>/code/<blake3>.wasm.zst                      components (restore needs them)
<prefix>/blobs/<2 hex>/<name>                        blobs, the files as stored (M25, ADR 0122)
```

Blobs (M25 slice B12, ADR 0122): a round uploads the blobs a segment or
snapshot references before it (multipart above 8 MiB), records them in
`<data>/ship-blobs.db`, and deletes the objects of blobs gone locally last,
after the remote segments and snapshots gone locally; a restore downloads
and checks the snapshot's `blobs.idx` and the restored records' blobs
before anything moves into place.

- **The shipper** (a task of `kronik serve`, real environment only): every
  10 s it lists `code/` and uploads new components before segments and
  snapshots (files first, manifest last). Each component must be recorded
  in `ship.json` after its upload and before its first reference ships.
  A deploy can race the listing, so the round also checks each segment's
  deployment records (including rebase switches) and each new snapshot's
  deployments against `ship.json`, uploading any missing code first.
  A listing, read or upload error stops the round (#2257). A `file://`
  target syncs each object and its directory before the upload returns,
  as an S3 put is durable when it returns (#1373). It reads a closed
  segment only when `ship.json` does not list it, or a reseal mark names it, and the active
  segment only when its length differs from the size last uploaded
  ([ADR 0122](../adr/0122-shipping-and-restoring-blobs.md) §3). On a cluster,
  the round reads the majority commit index after listing the snapshots.
  It ships only the prefix through that index. A segment that has rolled
  locally but still has uncommitted records stays active in `ship.json`;
  the saved length counts only uploaded bytes. The next round therefore
  sees a newly committed suffix even without another append. The read,
  the record scan and the zstd compression run on the blocking pool, so a
  round does not hold a runtime worker across the retained log. A snapshot
  file is compressed as it is read, in zstd's 128 KiB input chunks, and goes
  up in 8 MiB parts of the compressed stream (a multipart upload above one
  part), so a round holds neither the whole file nor its compressed form
  (#1379). The shipper checks the uncompressed byte count and BLAKE3 of
  each file as it reads it. A mismatch or a change to the listed manifest
  stops the round before publishing that manifest, recording its LSN in
  `ship.json` or pruning the bucket (#2608). A snapshot is current only
  when the recorded digest of its manifest matches, even at the same LSN.
  A replacement is published under `.replacement/` before the old manifest
  is removed. The shipper publishes the normal files and manifest again,
  then removes obsolete objects before recording the new digest (#2609).
  A segment removed after the listing can be skipped on an initial upload.
  If skipping it could disconnect the next upload from an existing log,
  the round stops and retries from a fresh listing. The active segment is uploaded again
  whenever it grew since the last round (the object is replaced; a torn
  tail at its end is cut off on open like a local one), so an idle node's
  last records leave within one round without rolling the log: data loss
  on total machine loss is at most one round (10 s) plus the upload. A
  failed round is retried at the next; uploads never block turns. Remote
  segments and snapshots are deleted with the local ones by retention
  (§5). The round lists snapshots before it reads the log, so a snapshot
  taken after the read cannot displace the bucket's last usable one.
  Before pruning, a kept snapshot must have its manifest in the bucket
  and cover at least the LSN before the first retained segment (#2256).
  When a single-shard log has no segment left in common with the backup,
  the shipper pins the old segment range in `main/segment-window.json`
  before uploading the new one. It checks the active segment again even
  on a retry, verifies the retained segment listing and switches the range
  in one PUT only after the log reaches a covering snapshot. It removes
  the window after pruning the old segments
  ([ADR 0235](../adr/0235-publish-a-compacted-log.md)).
  The shipper deletes expired snapshots, then segments oldest first, so
  an interruption leaves a continuous log. This includes a partial upload
  of an active segment that expired locally before it shipped as closed.
  The shipper deletes a snapshot's manifest first so restore cannot
  select a half-deleted snapshot. It removes the entire snapshot, including
  `sql/<2 hex>/*.db.zst`, before dropping the LSN from `ship.json`. After
  uploads and pruning, the round also removes files left by earlier rounds
  under a 20-digit snapshot LSN with no manifest, provided the node no
  longer keeps that snapshot (#1728). Both deletions require a complete
  local listing (#1870). The round stops if it cannot read the directory,
  an entry or a manifest, or if a manifest is invalid or names another LSN.
  A missing branch directory counts as empty only when `ship.json` tracks
  no snapshots. The blob collector also requires a complete listing before
  it sweeps. A `file://` delete syncs the containing directory before
  `ship.json` forgets the name, just as an S3 delete has completed when it
  returns (#1633). A power loss cannot bring back an object no later round
  deletes.
- **The hold (ADR 0084, amended 2026-12-04).** Retention keeps a closed
  segment until the bucket has it: the shipper sets the node's `ship_hold`
  from `ship.json` before its first round, moves it after every round to what
  is durable (also when the round failed), and refreshes its age when a round
  left nothing to ship. It gives way below `[ship] hold_release` free
  disk (default 2 × `[log] disk_reserve`). The age is
  `kronik_ship_behind_seconds`, `ship.behind_ms` of `/v1/health` and the
  `ship_lag` check of `kronik doctor`.
- The master key is never shipped. `secrets.db` travels inside snapshots,
  encrypted under it, with the scrub-only copies of recorded external
  secret versions (ADR 0142); the operator restores the key from their own
  backup (`keys.master_key_file`). The privacy keystore backup joins in M8.
  A built-in secret's value has no other way to the bucket, so a node that
  ships takes a snapshot after each `secret set` (#979). A node restored
  without a version's value is repaired with `kronik secret restore` and
  the exact value (ADR 0177).

## 5. Retention and compaction

- **The window**: `retention.history` (7 d) back from the newest record's
  logical time. Forks, replay and proposals may only start within it: a
  fork point outside it is `BAD_REQUEST` ("outside retention") at fork
  create and propose, and `PROPOSAL_STALE` at promote (m3-fork §8).
  As built, that check runs on fork create, propose, replay and promote,
  before any write; a point the log no longer covers is refused at create
  as well. A point with no turn at or before it uses the earliest later
  turn: that turn older than the cutoff is outside retention; no later
  turn, or one still inside the window, is allowed. A dry-run promote
  returns `PROPOSAL_STALE` without changing the proposal.
  `GET /v1/integrity` reports the window (`retention_history_ms`,
  `newest_logical_time_ms`, `retention_cutoff_ms`; all zero when the node
  has no storage config).
- **Segments.** `state.db` keeps `segments (start, last_lsn,
  last_time_ms)` from the applier; `last_time_ms` is the turn-time
  high-water mark at the segment's last record. That mark says nothing
  about records after the segment's last turn: a configuration record
  (the first `Deployment` of a young node) has no logical time and gets an
  older turn's mark, or 0. Such a record is at most as old as the next
  turn, so as built a closed segment is deleted (locally, then remotely
  when shipped) only when its `last_lsn` is at most the LSN of the window's
  base (§2) and the first later segment with a higher `last_time_ms` (the
  one holding the next turn) is older than the window too. Without a later
  turn the segment is kept, and without a base nothing is deleted. A segment
  that holds an LSN inside the window is never deleted, and the base the
  log then starts from is at or before every LSN in the window, so a fork,
  a replay or a cursor can start at any of them. Compaction runs after each
  snapshot.
- **Open turns.** The start re-runs a turn whose `TurnBegin` has no turn
  record, and reads that `TurnBegin` from the log at the position
  `open_turns` holds (its effect results are copied into `open_effects`).
  A snapshot taken while a turn is open holds that row, so a segment that
  holds the `TurnBegin` of a turn open in the live state or in any snapshot
  is not deleted, nor any later one: a snapshot does not cover a segment it
  still needs. That keeps the log the one copy of the turn's input. The
  alternative, a copy of each open `TurnBegin` in `state.db`, would be a
  second copy of turn inputs that reseal and erasure must also cover, and
  it would not help a snapshot an older release took; the cost here is
  that a turn open for longer than `history` holds back retention until it
  ends and no kept snapshot holds it open. A start that still misses the
  segment (a directory an older release compacted) is `STORAGE_CORRUPT`
  naming the turn's execution id, not a bare I/O error (#35).
- **Order of a pass.** Decide which segments go; raise the applied LSN of
  every actor database below the horizon to the applied LSN, under the
  apply lock (in batches of 64 databases, never the whole pass: turns wait
  for a batch) and checkpoint it, so that the raise is in the database file
  and not only in its WAL (`synchronous=NORMAL` syncs a WAL when it is
  checkpointed); only then delete. An error stops the pass before any
  delete. Under the apply lock every database is complete through what is
  applied (a record's SQL is applied before `state.db` takes it), which is
  what makes the raise true; only databases idle for longer than `history`
  are written, one row each. A crash before the delete loses nothing; a crash
  after a delete leaves a log that every database reaches. A delete is done
  once the log directory is fsynced: when the directory does not open or
  its fsync fails, the pass stops there and the log's first LSN does not
  move. The index rows follow the directory listing, which may then lack a
  name that is not durable yet: when `segments` still has a segment the
  listing lacks, the pass fsyncs the directory before it deletes the rows
  (#1558). A database a turn
  has open (its savepoint would roll the stamp back) is retried briefly and
  then stops the pass, as does a missing file. So does a database whose
  deferred erasure failed: `state.db` has the erasure and the file still has
  the rows, and a stamp would skip the erasure. The pass runs that delete
  again first, outside the apply lock (#1452).
- **A window cut short.** A proposal's `--window` can reach back before
  what the log and snapshots still hold, or before the history window. The
  fork then starts at the oldest point it may take: the oldest usable
  snapshot, or the first turn inside the history window when the window's
  base is older than that, and the proposal says so: `warnings` in its
  JSON, a `Warning:` line in the CLI, and `base.window_cut` (`window_ms`,
  `kept_from_lsn`, the fork point it starts from) in the diff (additive in
  `kronik.diff/v1`).
- **Index compaction.** Rows of `turn_index` and `trees` for deleted LSNs
  are deleted; `history` and `trace` end at the oldest retained LSN.
  Dead letters keep their input (they don't need the segment).
  Ingress keys expire when their logical time is strictly below the
  high-water mark minus `[gateway] idempotency_ttl`. The log has no
  record of that deletion. Replay can restore the keys and their saved
  bodies' blob pins, so startup runs expiry at the replayed mark before
  the node serves (#1563).

  Each snapshot expires the keys and their pins under the apply lock
  immediately before pinning the `state.db` view. If expiry fails,
  the snapshot fails and the previous snapshot stays in place. The
  retention pass after publication uses the copied mark for ingress
  expiry even if more turns have committed. Independent compaction
  passes use the live mark (#1762).

  Local message receipts and saved call outcomes (`deliveries`) below
  the history floor are deleted in the same pass, except a row an open
  turn began before (ADR 0120, ADR 0157). Receipts for messages from
  another shard stay: its sender can still retry (#2259). Compaction
  also deletes orphans resolved below the floor: both turns are gone and
  nothing acts on them again. An unresolved orphan stays whatever its age.
  A snapshot copied before its pass compacted still has those orphans, as
  does a state.db a crash left between a segment's delete and the
  compaction, so startup deletes the orphans resolved below the log's
  first LSN after the replay, as it expires ingress keys (#2054).
  The deletes use `ingress_keys_time`, the partial index
  `deliveries_expirable` and `orphans_resolved`, so they search rather than
  scan under the store lock. A pass that deletes no segment, has no ingress
  key past TTL, and has no expirable delivery below the floor does not run
  them. `DELETE FROM trees WHERE lsn < ?`
  scans, and runs only in a compaction that removes a `segments` row, that
  is, after a segment went: `trees` is ordered by its random root, so an
  index on the LSN would be as large as the table and no faster (ADR 0165).
- Reseal for privacy mode rides on compaction in M8.

## 6. Restore

`kronik restore --from s3://bucket/prefix [--endpoint URL] [--data-dir
DIR]` (offline: the daemon must not run on `DIR`; an existing `state.db`
is refused unless `--force`):

1. Download every published segment of the branch into the staged log for
   `DIR/branches/main/log/`. During single-shard catch-up, version 1 of
   `segment-window.json` selects an inclusive range of segment starts.
   Both endpoints must exist. Without it, use all segments as before.
   The remote keeps the retention window, so
   history within it comes back. Measure the highest record LSN in those
   segments, or 0 if there are none
   ([ADR 0146](../adr/0146-restore-installs-the-newest-snapshot-its-log-reaches.md)).
   Take the segments in LSN order. If one does not start right after the
   last record of the one before it, report the LSN it starts at and the
   one expected, and stop (#1989).
   A segment is held whole while its records are checked, so one that
   decodes to more than 4 GiB is refused as damaged before it is written
   (#1631). A segment closes at `[log] segment_max_mb` and the batch that
   crossed it, far below that with the default of 64 MiB, and
   `kronik audit verify` reads a segment up to the same size.
2. List `<prefix>/main/snapshots/`. As in pruning, ignore directories
   whose names are not LSNs padded to 20 decimal digits. For each LSN
   above the log's last LSN, record it in `snapshots_skipped` without
   fetching the manifest or any other file in that directory (#1816).

   Read the remaining manifests newest first. If a manifest is absent,
   look for a complete copy under that LSN's `.replacement/` and use its
   files instead. Skip the LSN if neither manifest exists. Any other
   read or parse failure stops the restore. Check the reported size and
   count bytes as they arrive, refusing a manifest over 256 MiB before
   parsing it (#1729). If its `lsn` differs from the directory's LSN,
   stop with `STORAGE_CORRUPT` (#1815).

   Keep the newest covered manifest at LSN `L` and any older one needed
   for a [rebase](m13-rebase.md#6-recovery-snapshots-shipping-and-restore-retention).
   If the log ends before the oldest snapshot, report both LSNs and stop.
   The log must start no later than `L + 1`. Download each selected
   snapshot's files from its directory into the staged tree for
   `DIR/snapshots/main/`.
   Decode each object into its file as it arrives, check its size and
   BLAKE3 against the manifest, and refuse it as damaged as soon as it
   exceeds the listed size (#1631, #1379).
3. Download every component the snapshot's deployments and the segments'
   deployments name into `DIR/code/`. Restore decodes each component into
   a new staged file and computes its BLAKE3 hash as it writes. If the
   output exceeds 64 MiB, restore stops and reports a damaged object.
   Otherwise it checks the hash against the component's name (#1729).
4. Install the snapshot (§3: `state.db`, `sql/`, `keys/secrets.db`; a
   snapshot without `secrets.db` removes the directory's, with its WAL).
5. Print the snapshot LSN, the first and last LSN in the restored log, the
   skipped snapshots (if any) and the state hash at `L`; `kronik serve`
   then applies the log from `L + 1`. The last LSN and the skipped
   snapshots are `log_last_lsn` and `snapshots_skipped` in the JSON. A
   skipped snapshot is evidence of an incomplete bucket, which may hold less
   than the source acknowledged: a second restore of the same bucket does
   not close the gap, a fresh backup path does (the
   [operations guide](../guides/operations.md#shipping-to-object-storage)
   has the steps).

Each staged file is fsynced before it is renamed into place, and the
destination directory is fsynced after. The previous `state.db` is not
removed until the new file's bytes and its directory entry are durable. A
failure before those fsyncs leaves that previous file, not a short
replacement. The restore marker (`branches/<branch>/restored.json`) is
durable before the new `state.db` is the name a reader opens. The
branch's snapshot directory (`snapshots/<branch>/`) is replaced as a whole,
as `log/` and `sql/` are: a `--force` restore leaves no snapshot it did not
download, so the next start cannot install one the restored log does not
reach (#1630). A live
directory (`log/`, `sql/`, `snapshots/<branch>/`, `blobs/`) is renamed aside into
`.restore/previous` before the staged one takes its name, never deleted
first: a failure renames it back, and so does the next restore after a kill,
before it deletes `.restore` (#1372). An I/O error is `ShipError::Io` before
the staged log takes its name (nothing was replaced), `Replaced` after it,
and `KeptAside` when a tree could not be renamed back, and the CLI's hint
follows the variant (#1532).

`kronik restore` needs the master key file in place (or `--master-key-file`)
only for the secrets to be usable; restore itself does not decrypt.

Run as root against the data directory of the nonroot installation (a
directory that another user owns), `restore` is split at a change of identity.
As root it does only what needs root: it reads the master key and, for an
`s3://` remote, the credentials (held in memory), and decrypts the keystore
backup to check it against the key. Nothing is written, and the only things
read in the directory are the key file and the envelope of a KMS source, by
name. Then it gives up root for good, and the owner of the
directory does the rest: the downloads into `DIR/.restore` (removed when the
restore ends, and by the next restore if it was killed), the check of the
directory's own stores against the key, and the install. A `file://` remote is
read by the owner, so it must be readable by that user. The credentials of an
`s3://` remote cannot be refreshed after the change, so temporary ones must
last as long as the restore takes. The operations guide has the steps.

## 7. Upgrades (`kronik upgrade check`)

The new binary checks itself against the data directory before it replaces
the old one (the old daemon keeps running; the check does not write the
data directory). An actor database the daemon holds is read from a private
copy of that file and its WAL, which is deleted after the applied LSN is
read:

1. `kronik upgrade check --window 6h [--data-dir DIR]` opens the log,
   snapshots and code read-only, picks the fork point 6 h of logical time
   back from the newest root input (from `segments.last_time_ms` and a
   short read of the log tail, not by decoding the retained span), and
   runs an identity replay (both modes) of `(fork point, HEAD]` with the
   same code hashes and this binary's engine. Fuel is not compared
   (`fuel_threshold` infinite).
   Each matched turn uses its recorded code hash and configuration epoch:
   production deployments, grants, revocations and limits inside the window
   are history to reproduce, not engine differences. This upgrade-only
   policy must not replace ordinary forks' fixed fork-point/candidate
   configuration and code overrides.
2. A diff with no verified difference writes `DIR/upgrade/<to-engine>.json`
   with `{from_engine, to_engine, window, fork_lsn, checked_through_lsn,
   diff_hash, report_hash}` and exits 0. Differences of turns that met
   erased data (their recorded input, a state value they read, or an input
   or state that erased data shaped) are unverifiable, not a behavior change
   (ADR 0109). A verified difference exits with `ENGINE_UPGRADE_DIVERGED`,
   writes the diff next to it and prints a summary.
3. For each batch, both normal apply and startup catch-up use the newest
   `TurnBegin`, `TurnRecord` or `EngineUpgrade` to set `meta.engine_version`
   in `state.db`. If that record's version is empty, the batch leaves the
   stored version unchanged, even if an earlier record named an engine.
   When the new binary starts and the recorded version differs from its
   own, it requires a passing report for exactly that pair and appends
   `EngineUpgrade {epoch (the current one: not a configuration change),
   from_engine_version, to_engine_version, effective_lsn: 0,
   check_report_hash (BLAKE3 of the report file), checked_through_lsn,
   audit}` after the log is replayed and before open turns re-run or
   anything is served. The record's audit reason names the report relative
   to the data directory (`engine upgrade checked by the upgrade report
   upgrade/<to-engine>.json`), never by its path on this machine: the log
   is append-only and every audit export carries the reason. Without a
   report it refuses to start with `ENGINE_VERSION_MISMATCH` and the exact
   `upgrade check` command.
   (`kronik_fork::upgrade::check` and `kronik_sched::upgrade` hold the two
   halves; the report's fuel threshold is a finite 10^12, since JSON has no
   infinity.)
4. The report also names what it is of: `shard` (0 on a single node) and
   `checked_through_hash`, the BLAKE3 of the kind and the encoding of the
   record at `checked_through_lsn`. The start reads that record again and
   refuses a report of another shard or of another log, and one after
   whose `checked_through_lsn` the log holds an `EngineUpgrade`: a report
   allows one change of engines. In a cluster of
   several shards every shard has a report and a gate of its own, and its
   check replays the shard's own log
   ([ADR 0203](../adr/0203-each-shard-admits-an-engine-on-its-own-check.md),
   [M16 §8](m16-cluster.md#8-shards) item 15).

## 8. State hash and integrity

`GET /v1/integrity` (scope `read`): `{"applied_lsn", "state_hash",
"log_first_lsn", "log_hash", "through_lsn", "retention_history_ms",
"newest_logical_time_ms", "retention_cutoff_ms"}`; `?through=<lsn>` hashes
the log only through that LSN (M28: a restored node's first start appends
its `restore` audit event after the source's last record). The three retention
fields are 0 when the node has no storage config. `keys_missing` names the
subjects whose sealed values have no key in the keystore, for a caller with
`pii:read` only; `keys_missing_count` gives every caller how many (#1518).

- `state_hash` = BLAKE3 over, in key order: `actors` (kind, key, schema
  version), `kv` (kind, key, k, value, subject), `timers`, `mailbox`,
  `dead_letters` (lsn, input, error), `orphans`, `kinds`, and each actor
  database's canonical SQL hash (ADR 0005). Positions and other derived
  index columns are excluded, so a restored node built from a snapshot plus
  segments hashes the same as the original. Each `state.db` table's hashed
  columns start with its full primary key. Ordering by that key gives the
  same row order as sorting on every hashed column, without sorting message
  bodies. An actor database hashes its committed rows.
  `GET /v1/integrity` hashes a private copy of those
  databases and does not hold the apply lock across the copy or the hash
  (ADR 0153); a turn's open savepoint is not in the copy. The copy is named
  `.hash-copy-` under `sql/` and deleted after; one a crash left is swept
  at start. The store captures `applied_lsn` with the state it hashes.
  A commit after the copy cannot advance that LSN or the default log
  bound. An in-memory store retries both the LSN and the hash if an
  apply overlaps the hash.
- `log_hash` = BLAKE3 over the encoded records `log_first_lsn..=through_lsn`
  (`applied_lsn` unless `through` is given). The handler keeps that hasher
  and resumes from the last LSN it hashed, instead of reading the log from
  LSN 1 on every request. A `through` behind the tip uses a saved prefix.
  A reseal that rewrites a closed segment changes the encoded records under
  an unchanged tip, so the handler drops the hasher and mixes the log again
  from `log_first_lsn` (#1359); a reseal that rewrites nothing keeps it.
  The hash is of the bytes on disk, so a restored node at the same LSN
  still matches.
- `demo/vps-restore.sh` loses a node that ships and restores it from the
  bucket alone. Before the loss it keeps, away from the source, the source's
  master key and its reference: the state hash, the log hash, the counter,
  the newest page of the actor's history and the views of two turns
  (`GET /v1/turns/{id}`) whose requests carried the two versions of a
  secret. The second version is stored after the snapshot the script asks
  for, so the bucket has its value only in the snapshot the node takes by
  itself (#979). The source's daemon is then killed and its directory
  deleted. The restored node must have the same state hash and the same log
  hash through the source's applied LSN, hold exactly one record after that
  LSN, its `restore` audit event, and answer the same counter, history and
  turns, with `[secret:drill-token]` where the requests had the secret's
  values. `scripts/tests/test_vps_restore.py` checks what that comparison
  refuses.
  Without `--hosts` the source and the restored node are two directories of
  one machine: the format and the flow, not a pass of the destroyed-VPS
  criterion. With `--hosts SOURCE RESTORED` they are two machines that the
  script reaches by SSH, and the bucket is one that both reach. The script
  does not delete a machine: the source's loss is its killed daemon and its
  deleted directory, of which nothing is read afterwards. It passed that way
  on 2026-12-19 with a release build of b51fc83a (v0.7.0-dev), on two VPSs
  and a bucket on a third machine (#2006). Accepting the criterion is the
  maintainers' decision.

## 9. Startup target

"Start with 1 GB of log after the latest snapshot: under 30 seconds."
Measured by `crates/kronik-sched/examples/startup_speed.rs`: write a
snapshot, then about 1 GB of counter turn records after it, delete
`state.db`, start the node and time until it serves (`docs/perf.md`).
The applier reads segments sequentially and applies in batches; the
measurement decides the batch size and whether reading and applying
overlap.

## 10. Tests

- Snapshot consistency under concurrent turns (state hash of the snapshot
  = state hash of a store rebuilt from the log up to `L`); snapshot list,
  pruning to `snapshots_kept`, the shutdown snapshot.
- Startup without `state.db` from the newest snapshot plus the log; a
  compacted log without a usable snapshot is `STORAGE_CORRUPT`.
- An actor database that has not changed since before the log start:
  the restart after a compaction works; a directory an older binary
  compacted is repaired by the start (install stamps), and `kronik upgrade
  check` says so (or refuses with the start's words); the order of a pass is
  pinned by hooks (a crash after the raise deletes nothing, a crash after a
  delete leaves a log every database reaches).
- Replay from a snapshot: identity and +2 diffs equal those from LSN 1.
- Retention: old segments deleted only when covered by the window's base;
  forks outside the window refused; history/trace end at the window; a
  fork at the oldest point of the window works after the base has moved
  (and the plan keeps a base for every point over weeks of hourly
  snapshots); a snapshot taken while a turn is open stays a start point
  through retention.
- Shipping and restore against an S3 server in Docker (`scripts/s3.sh`:
  moto's, with a unique container name and a random port, removed
  afterwards; MinIO until its images stopped being distributed): restored
  state hash and log hash equal the source's; the idle-roll bound.
- `upgrade check`: an identity replay passes; a deliberately different
  engine behaviour (a test hook) diverges with `ENGINE_UPGRADE_DIVERGED`;
  startup with a changed engine needs the report and writes
  `EngineUpgrade`.
- DST: snapshots taken at random points survive crashes (a crash during a
  snapshot leaves no manifest and no harm).
