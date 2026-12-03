# 0177. Restoring the value of a recorded built-in secret version

- **Status:** Proposed. It ships on `main` and awaits a maintainer's ruling on
  its answers to the questions of #980, chiefly that attempts are recorded
  but neither counted nor throttled (point 3).
- **Date:** 2026-12-02, amended 2026-12-03 (the test on a cluster)

## Context

The log records each built-in secret version's name, number and keyed hash,
never its value; the value is in `keys/secrets.db`, and reaches a bucket only
inside a snapshot (ADR 0142 §6 and its amendment). A node can lack the value
of a version its log records: a node restored from a bucket whose newest
snapshot predates the version (#979 narrowed this to about a shipping round
after the change), or a `keys/secrets.db` that lost the row. The node then
cannot certify its scrub inventory, and every read that scrubs answers 503
`SECRET_UNAVAILABLE` for good. `secret set` and `secret delete` do not help.

The operator usually still has the value, and the recorded hash,
`version_hash(name, version, value)` under a key derived from the master key,
checks a supplied value exactly. An exact value is the version's own value,
not a substitute, so a repair keeps the rule behind `SECRET_VERSION_GONE`.
#980 asked how to offer that repair.

## Decision

1. **Command and API.** `kronik secret restore <NAME> --version <N> --reason
   <REASON> [--dry-run]`, the value on stdin as for `secret set`;
   `POST /v1/secrets/{name}/restore` with `version`, the value as `text` or
   `base64`, `reason` and `dry_run`; admin scope. It answers the version as
   the log records it and `inventory_complete`. A reason and a dry run, as
   for every mutation (I12).
2. **What qualifies.** An `ACTIVE`, non-deleted `SecretVersion` with that
   number and a version hash; otherwise `SECRET_NOT_FOUND`. It must be a
   built-in (`file`) version; one from an external backend answers
   `SECRET_EXTERNAL`. And `keys/secrets.db` must have no row at the version's
   source version, deleted or not; otherwise `BAD_REQUEST`, before the value
   is looked at. A row that is present but does not decrypt is not replaced:
   it can be an erased legacy row.
3. **Check, and the oracle.** The value must give the recorded hash, with the
   function and key the inventory's certification uses; otherwise
   `BAD_REQUEST`. A refusal tells the caller that a candidate is not the
   value, so the check runs only for a version the node lacks, never against
   a value it holds, and needs the admin scope. A dry run checks that the
   version qualifies and does not check the value, since it records nothing.
   Each refusal is recorded as an audit event, `secret.restore.failed` with
   its `code`. Attempts are
   neither counted nor throttled: a guess has to match a 128-bit keyed hash
   exactly, the check exists only while the node is missing the value, an
   admin can replace the secret anyway, and every guess is in the audit log.
4. **The write.** `SecretStore::restore_at` writes the row as `secret set`
   would have, at the version's source version, through the store's
   mutation interval. A version that a recorded deletion covers comes back
   deleted, a value for scrubbing only, and the store takes that deletion's
   floor if it lacked it: the row is as the source store held it. Then the
   node clears what it remembered of the failed fetches of the version,
   settles the write against the name's newest row, and rebuilds the
   inventory as after a mutation; the reads come back without a restart.
5. **Recording.** No `SecretVersion` is written: the version's identity is
   already in the log, and another record would take a version number. The
   record is an audit event `secret.restore` with the name as target, the
   version in its details, and the caller's token and reason. While the
   inventory is not certified, which is the state the command repairs, an
   operator's free text cannot be checked against it (#268). Refusing the
   repair then would leave the node broken, so the reason is withheld, as
   `secret set` withholds its own in that state; it is scrubbed against the
   inventory and the candidate value otherwise. The event is written after
   the write and the rebuild, so its reason is kept when the inventory is
   complete again and withheld while another version is missing. A crash
   between the write and the event leaves the value without its event; the
   value is the one the log records.
6. **Clusters.** The API runs on the leader of shard 0 (ADR 0169). A
   follower copies the leader's secret store when it writes a
   `secret.restore` event, as it does for a `SecretVersion` (ADR 0170 §3), so
   the value reaches every member's copy before the event commits.
7. **External versions.** Not covered. A linked secret's version that its
   provider no longer serves and of which the node has no scrub-only copy
   (ADR 0142) stays as before; the same check could write such a copy, in a
   later decision.

## Alternatives

- **A `SecretVersion` or a new record kind for the repair:** a format change,
  and a second identity for a version the log already names.
- **A fixed reason and no `--reason`, as `kronik restore`:** #980 asked
  about one, since the operator's reason cannot be checked in the state the
  command repairs. But `kronik restore` is offline; an API mutation takes a
  reason and a dry run (I12), and withholding the reason, as `secret set`
  does, records the attempt without breaking that.
- **A dry run that checks the value:** a test of candidates that leaves no
  record.
- **Accepting any value, or the current one:** a substitute, which the rule
  behind `SECRET_VERSION_GONE` forbids.
- **An offline command, as `kronik restore`:** it would need the log and the
  keys outside the daemon, and a restart to rebuild; the daemon has both and
  rebuilds at once.
- **Counting or throttling refusals:** state to keep and tune for an admin
  operation whose every use is already in the audit log.

## Consequences

- An operator with the value repairs a node in this state without a restart,
  one missing version at a time; `inventory_complete` and the daemon log's
  `failed_version` name the next one.
- An admin token can test candidates against a version the node lacks, each
  test leaving a `secret.restore.failed` event. Revisit with a limit if that
  proves too weak.
- Verified by the unit test of `kronik-privacy`
  (`a_restore_fills_only_a_missing_row_and_keeps_deletions`), the scheduler
  tests `a_restore_puts_back_a_lost_version_and_the_inventory_completes` and
  `a_restored_version_under_a_recorded_deletion_stays_deleted`, and the daemon
  test `a_restored_node_lacking_a_secret_version_is_repaired_with_its_value`
  (`crates/kronik/tests/master_key.rs`): a node restored from a bucket whose
  snapshot predates a version answers 503, refuses a wrong value, and after
  the right one computes the version's HMAC and answers the reads that
  scrub. By hand on three members with one shard, each member's
  `keys/secrets.db` without the version's row: the leader answered
  `SECRET_UNAVAILABLE`, a restore made both followers copy its store at the
  `secret.restore` event, and after the leader stopped, the new leader
  answered the reads that scrub. Since 2026-12-03 the same is a test of three
  members of the real binary on one machine,
  `a_restored_secret_version_reaches_every_member`
  (`crates/kronik/tests/cluster_secrets.rs`, #1109).
