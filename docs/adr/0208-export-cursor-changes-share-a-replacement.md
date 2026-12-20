# 0208. Export cursor changes share a manifest replacement

- **Status:** Proposed. Ships with the fix for #2065 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

`<data>/export.json` holds the cursor of every export stream of a data
directory (ADR 0084). Each save, acknowledgement, rewind request and
stabilization replaced the whole manifest, with a fresh temporary file, a
file fsync, a rename and a directory fsync, under one lock that every
stream shared. A follower saves after every batch. A webhook's batch is
one record, and it saves twice for each one: its pending page before the
first POST and its cursor after the acknowledgement. A data directory may
have 64 webhooks as well as its OTel and audit streams. With W streams at
R records per second, that was about 2·W·R replacements and 4·W·R fsyncs
per second, one at a time (#2065).

Four things still have to hold. A change returns only once a durable
manifest holds it: the webhook's page must be durable before it is sent,
and the audit export releases retention only behind a durable cursor
(`Sink::committed`). A failed replacement publishes nothing. A rewind
request merges with acknowledgements and is not lost. Every replacement
is written to a fresh inode.

## Decision

Changes are committed in groups.

- A change (`save`, `advance`, `request_rewind`, `stabilize`) is queued,
  and its caller then waits for the writer lock. If a previous round took
  the change, the caller gets that round's answer. Otherwise it takes
  every queued change as a round of its own.
- A round applies its changes in the order they arrived, over the
  published entries. Each change sees the changes to its stream that came
  before it in the round. Validation and the rewind merge are the same as
  before. A change that fails validation is answered at once and stages
  nothing.
- One replacement writes the published entries with the staged ones in
  their place. On success the staged entries are published and every
  change is answered. On failure nothing is published, and every change
  of the round fails with the error's kind. A round that staged nothing
  and has no stabilization writes nothing.
- A change whose caller stopped waiting before a round took it is not
  applied. A writer that stops during its round answers its changes with
  `Interrupted`, and the manifest is indeterminate as before, until
  `stabilize` selects the cached entries again.
- The file's format does not change.

Rounds run one at a time, and each takes every change queued while the
previous one ran. The replacement rate is therefore bounded by the time a
replacement takes, not by the number of streams. W streams that each save
R times at once take about R replacements rather than W·R:
`concurrent_streams_share_manifest_replacements` saves 25 records on each
of 8 streams with at most 26 replacements, each with one file fsync and
one directory fsync.

## Alternatives

- **A file per stream.** Streams would no longer share a lock or rewrite
  each other's entries, but each change would still cost a replacement,
  2·W·R fsyncs a second for webhooks. It changes the format, the
  compatibility fixtures and restore.
- **Saving at most every T seconds or N batches.** A change would return
  before it is durable. The webhook's page would be sent before it was
  saved, and the audit hold would move behind a cursor that a crash can
  take back. Records after the last save would be delivered again after a
  crash, and every save of a lone stream would wait up to T.
- **An append-only change log.** A new format, with compaction to design.

## Consequences

- A lone stream still replaces the manifest once per change. A webhook
  still syncs twice per record, because its page and its acknowledgement
  each need to be durable.
- A round fails as a whole. An I/O failure, or a manifest larger than the
  log's 128 MiB record budget, fails every change in the round, other
  streams' too, and they retry as after any failed save. Before, only the
  change that made the manifest too large failed. If a stream's state can
  come close to the budget, retry each stream's change alone after such a
  failure.
- `crates/kronik-otel/tests/cursor.rs` covers the bound, the validation of
  one change in a shared round, and the failure and stabilization cases
  that ADR 0084 already had.
