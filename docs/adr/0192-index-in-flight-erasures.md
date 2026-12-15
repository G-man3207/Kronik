# 0192. Index the erasures a running turn can predate

- **Status:** Proposed
- **Date:** 2026-12-15

## Context

ADR 0123 requires a turn to notice an erasure that began while it ran,
including one whose record is not applied yet. Checking every subject ever
erased under one mutex made the cost of each input and turn grow with the
entire erasure history. At start, matching every keystore entry against
all recorded erasures was quadratic (#1877).

## Decision

Build the subject map from the records first. Look up each keystore entry
in that map: only a missing record or an older key version needs recovery.
Keep the newest record LSN and epoch, the newest marked generation and the
pending subjects by generation. Birth uses the generation just before the
oldest pending erasure, or the current clock if none is pending. Undo
restores the previous mark and its indexes, not the clock.

A running turn always carries a generation. Index only the subjects erased
since start, once per subject at its latest generation. The records loaded
at start have generation zero: no running turn can predate them. Recovery
shares generation one. For `privacy status`, look up the erasures after
the oldest running turn once. For a queued input from the log or another
shard, a pending erasure still counts regardless of its LSN or epoch.

## Alternatives

A clock alone cannot tell a refused erasure from a pending one. Indexing
all recorded subjects by generation, LSN and epoch would add startup work
and memory for ranges the scheduler never enumerates.

## Consequences

Loading the marks takes expected linear time. The commit check takes
constant time and finding the oldest pending generation depends only on
pending erasures. Live erasures pay for maintaining the ordered index.
Queue checks borrow the marks for one job at a time instead of copying
all subjects. The erasure fence, tombstones and durable formats do not
change.
