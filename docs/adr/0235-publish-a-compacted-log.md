# 0235. Publish a compacted log without losing the previous backup

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Below the disk threshold, retention can pass the last uploaded record
([ADR 0084](0084-export-cursors-and-retention.md)). A single-shard bucket
can then hold a usable log through LSN 33 while the first local segment
starts at 75. Uploading just that segment made the previous backup fail
restore, before the shipper deleted anything (#2669).

## Decision

When the last remote segment starts before the first retained one and
there is no overlap, publish `main/segment-window.json` before the first
new segment. Version 1 names the first and last **segment starts** of the
published log, inclusive. Use the bucket listing, not just `ship.json`:
a PUT can succeed before the node records it.

Upload to the usual keys. Once the bucket lists the retained segments and
their log reaches a published snapshot covering the expired prefix, replace
the window in one PUT. Only then prune the old snapshots and segments.
Remove the window after the last expired segment is gone. A retry keeps
the existing window until it can publish again, even if retention advanced
again in the meantime.

Restore requires both endpoints and checks continuity throughout the
window ([ADR 0146](0146-restore-installs-the-newest-snapshot-its-log-reaches.md)).
Without a window it checks every segment as before. Multi-shard backups
keep their own publication rules ([ADR 0233](0233-off-host-cluster-recovery.md)).

## Alternatives

Choosing either side of a gap on restore would hide genuine loss. A second
copy of the log would require copying every retained segment again to
return to the normal layout.

## Consequences

Completed backups keep their layout. While the window exists, older restore
binaries may refuse the gap. Directory and S3 tests interrupt segment and
snapshot uploads and pruning, start both recovery points and remove each
published segment in turn to check refusal.
