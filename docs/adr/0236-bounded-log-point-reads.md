# 0236. Reuse verified frame boundaries for log point reads

- **Status:** Proposed. Ships pending maintainer review of the in-memory index and its invalidation policy.
- **Date:** 2026-12-24

## Context

Reading one LSN used to allocate and read a whole segment, normally up to
64 MiB (#2705). Frames have variable lengths. The [footer](0011-segment-footer-index.md)
indexes actor turns, not every LSN, and the active segment has none. A
finite read must still reject a damaged prefix. A clean miss is `None`
for `lookup` and corruption for `read`.

## Decision

Keep the next LSN and byte offset after each frame that crosses a 32 KiB
boundary. The node shares the writer's positions with its reader. Build
them while encoding a batch and publish after fsync, including the footer
on roll. Recovery collects them while rebuilding the active turn index.
Standalone readers learn positions from successful frame walks. Keep up
to eight segments per shared index, protecting the newest from eviction.
No payloads or open segment files are retained.

On Linux, tie positions to the open file's device, inode, size, change and
modification times and an inotify watch. A same-size rewrite can leave both
timestamps unchanged within a clock tick. A pending notification invalidates
the positions. Only the single writer can extend a verified prefix, across
its own write at the expected end. If tracking is unavailable, including
in the simulator, walk the prefix in bounded chunks instead.

Always check the namespace and start LSN on the same handle used to read
the frame. Resume at the nearest verified boundary at or before the LSN.
Use the bounded reader's length, LSN, kind, CRC and decoding checks. For a
closed segment, check any unverified footer or immediate successor before
calling the consumer, as the image scan did.

## Alternatives

Searching for an envelope can find a valid-looking frame inside a payload.
A persistent side index would need to survive crashes, retention and reseal
without trusting stale offsets. Neither is needed for the live writer.

## Consequences

The format is unchanged. The index costs at most one pair per 32 KiB and
one watch per tracked segment. An unindexed suffix still needs a first
sequential validation; a replaced segment starts over. Revisit persistence
if cold historical lookups dominate. The [benchmark](../perf.md#log-point-reads-issue-2705)
checks the I/O and allocations after append, recovery and roll.
