A committed record refers to a blob whose bytes are not in the blob store.
Kronik writes and syncs a blob before any record refers to it and keeps it
while a record within retention refers to it, so this is never expected. It
can follow a restore that was told to go on without some blobs
(`--allow-missing-blobs`), or files removed from the data directory by hand.

`kronik restore` also reports this code when a referenced blob is missing
from the bucket or fails verification. It skips the download if the object
is larger than the reference allows or the file length would overflow.
Replace the damaged object from a good backup before retrying.

A turn that needed the blob before its first effect is not recorded; an HTTP
client gets `500 BLOB_MISSING`. Nothing else is affected. A turn that already
made effects, also one a crash left open, is closed as failed with this code
instead of running again, with every effect in its log: a call whose callee
committed stays an orphan, and its compensation is delivered. Restore the
blob store from the backup the data directory came from.

In a cluster (M16) each member has its own copy of the blobs of the shards it
follows, and a follower fetches a blob from the shard's leader before it
writes a record that refers to it (ADR 0175). A blob that the leader does not
have either is left out, and the follower logs
`the leader has no copy of a blob its entries reference`. Once that member
leads the shard, it reads the blob as the old leader did: with this code, or
as erased (`SUBJECT_ERASED`) when its subject was. A follower has no backup to
restore. A member that fetched the blob before the leader lost it may still
have the file, under `blobs/objects` in its data directory for shard 0 and
under `shards/<shard>/blobs/objects` for another shard. Copy it to the same
path on the members that lack it, readable by the daemon's user: the next read
finds it, without a restart.

From a replay (a proposal, `kronik replay`, a preview) or `kronik upgrade
check`, it means a replayed turn needed the blob: nothing was compared, and the
check writes no report. It is not a behavior difference.

See also: `blob`.
