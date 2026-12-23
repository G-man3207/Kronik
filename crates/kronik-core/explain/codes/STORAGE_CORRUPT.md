Kronik found data on disk that it cannot trust, such as a log record whose checksum fails, a record with the enum value 0 or an unknown enum value, or a cluster member's `members-lsn` that fails its check. Kronik never applies such a record or reads it as a default value. Open checks the active segment only. An entry there that is incomplete, fails its checksum, or breaks LSN order, at or below the applied LSN, stops the start with this code and truncates nothing: that record was written and acknowledged before it was applied. The same kind of entry above that LSN is truncated from the first bad byte, including one in the middle of the segment with bytes after it; it is not only a torn last record. A bad closed segment is reported with this code when that segment is read, not at open. An entry that passes its checksum but does not decode is this code wherever it sits, and the file is left as it is. A segment file longer than its header whose header does not check is the same, even when that segment's start LSN is past the applied LSN: the file can hold records that were fsynced and not yet applied, so the start stops and changes nothing. A file that is not longer than a header cannot hold a record: it is a torn create, or a header-sized file whose check failed, and it is rewritten. When its start LSN is at or below the applied LSN, it is this code instead, and the file is left as it is.

On a cluster member, the applied LSN for this check comes from the affected shard's local `state.db`. If the replica cannot read that marker, it refuses to repair the segment. Keep the database and its WAL with the log; do not reset the marker to zero.

If `kronik integrity` reports "log has no record at lsn N", the retained log did not reach the LSN being checked. Even if every record it read was intact, a hash of that shorter log would not verify the requested history.

An error naming `Deployment.epoch` means the deployment has a missing or zero configuration epoch. Epochs start at 1, including for the deployment inside a rollback via replay (`RebaseSwitch`).

A proposal, fork or `kronik upgrade check` reports this code if replay finds corrupt state, even in a nested actor call. For example, references to the same blob must agree on its size, subject and key version.

`kronik blobs gc` stops before deleting any blobs if a fork's `blobs.roots` is malformed or a snapshot's declared `blobs.idx` is missing or fails verification. Do not remove the file or replace it with an empty one: it may be the only record that keeps a blob alive.

`kronik upgrade check` reports "corrupt recorded turn code hash" if a turn that ran code lacks a 32-byte code hash. A delivery that failed with `ACTOR_NOT_FOUND` because the kind was not deployed ran no code. Its empty hash is valid.

An error naming `sqlite3changeset_next` during SQL apply means SQLite could not finish reading a turn's changeset. The actor database rolls back the turn and keeps its previous applied LSN. SQLite result code 11 means the changeset is malformed. Code 7 means SQLite ran out of memory.

Typical causes: disk or file system errors, or files in the data directory that something other than Kronik changed.

To fix it, stop the daemon and keep the data directory as it is; do not delete or edit log segments. If shipping to object storage is enabled (M6), restore into a fresh data directory:

    kronik restore --from s3://bucket/kronik

`kronik restore` checks snapshot manifests only through the last LSN in the bucket's log. If a manifest declares a different LSN from its directory, restore stops before replacing any files. Recover the matching manifest and snapshot files from an intact backup before trying again.

A multi-shard backup contains only complete log records. `kronik restore` checks the entire active segment even when it extends past the last published shard head. Do not truncate a damaged tail: it could hide an erasure. Recover an intact copy or let the leader finish shipping and repeat `restore --dry-run`.

The message "state is at lsn N, but the log starts at M (compacted)" is a different case and does not mean corruption: an actor database that has not changed for longer than `[retention] history` is behind the log that retention kept. Releases up to v0.4.0 can stop at the start for this; the fix raises those databases before it deletes log, and repairs such a directory at the next start from the newest snapshot the retained log reaches. `kronik upgrade check` reports it before the restart, including for an actor database a running daemon holds: that applied LSN is read without taking the daemon's lock. If the database cannot be read, the check does not pass. See "A start that stops at the log's start" in the operations guide.

The start and `kronik upgrade check` also stop with this code when they cannot read the applied LSN in `state.db`: its `meta` row is missing or damaged, or the file is not a readable SQLite database. Neither takes it as LSN 0, which would replay the whole log over the existing state, or install a snapshot over it. Keep the data directory as it is and restore into a fresh one, as above. A `state.db` that a crash left before its schema was complete is not reported: it holds nothing, and the start rebuilds it.

When startup needs a snapshot, it checks the log's end before replacing any database. A torn active header that recovery can recreate leaves the log ending just before that segment. If no snapshot fits the retained log, or the active segment cannot be read or decoded, startup and `kronik upgrade check` report the problem. Keep the existing databases and restore a matching log and snapshot into a fresh directory.

The message "state.db has applied lsn N, but the log ends at M" means the log lost records that were acknowledged. Releases up to v0.4.1 could cause it themselves: a turn could write a record over 128 MiB, which their start then cut off as if it were a torn write. Do not delete segments; restore from a shipped copy taken before the crash into a new data directory. The message "the open turn ... began ... in log segment ..., which is gone" means retention of a release before v0.5 deleted the log of a turn that was still open, so the turn cannot run again; restore a snapshot taken after the turn ended, or a copy of that segment.

A rebuild omits an erased subject's SQL changeset, because its key is gone. A foreign key that fails only because that parent row is missing is applied without the erased row, and checked again when that subject's erasure is applied. While another omitted subject's erasure is still later in the log, the missing parent can be that subject's row, and the erasure is applied. If the violation is still there at the last of them, the start stops with this code and does not apply that erasure. The erased subjects' plaintext is not written into the rebuilt database. Restoring a copy that has to replay the same erasure stops the same way: keep the data directory as it is.

See also: `segment`, `snapshot`, `TURN_TOO_LARGE`.
