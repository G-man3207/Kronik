A sealed value (privacy mode on, a value tagged with a subject) needs its subject's key from the privacy keystore, `keys/keystore.db`, and the keystore does not hold it. The subject was not erased either, so the value is not a tombstone: it is data that nobody can read on this node.

Where it shows:

- `kronik restore` checks every sealed value in the restored state and log against the keystore it would install (the bucket's newest keystore backup, with the log's later erasures applied again). If one has no key, the restore fails before it writes, and names the subjects.
- `kronik integrity` lists such subjects on a running node, for example one restored with `--allow-missing-keys` or `--without-keystore`, and exits 1. A token without `pii:read` gets only how many (`keys_missing_count`).
- `kronik blobs get` of a sealed blob whose key the keystore lacks fails with this code, and `kronik blobs inspect --verify` reports it in `verify_error`. Neither message names the subject; `inspect` shows it in `subject` to a token with `pii:read`.
- A proposal, fork or `kronik upgrade check` stops with this code if a root turn or any actor it calls needs the missing key.

Typical causes:

- The keystore backup in the bucket is older than the subject's first sealed value: the shipper uploads one within a minute of a keystore change, so restoring right after a new subject appeared can come too early.
- The backup with the largest name, which the restore opens, is not the newest one. The shipper names each backup above every one already in the bucket, but that of an earlier release named them by its clock alone: after its clock had jumped ahead and stepped back, it could upload a later backup under a smaller name. The refusal then names the backups with smaller names. Copy the backup it opened out of the bucket, remove it there and restore again: the restore opens the next largest name.
- The restore ran with `--allow-missing-keys` (some keys) or `--without-keystore` (every key).
- `keys/keystore.db` was deleted or replaced on this node.

To fix it, let the source node ship again (or wait a minute while it runs) and restore again, or restore from another bucket that has a newer backup. If the source is gone, `kronik restore --from <url> --allow-missing-keys` installs the newest backup anyway: the listed subjects' sealed values stay unreadable, every other subject's stay readable. `--without-keystore` is not the way out here: it installs no backup and drops every subject's key.

See also: `MASTER_KEY_MISSING`, `SUBJECT_ERASED`.
