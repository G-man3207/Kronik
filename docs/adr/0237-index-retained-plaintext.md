# 0237. Count retained plaintext by subject and segment

- **Status:** Proposed. Ships pending maintainer review of the derived index and its rebuild cost.
- **Date:** 2026-12-24

## Context

[Erasure](../design/m8-privacy.md#6-erasure) reports how many plain values
remain in the log. Status counts erased subjects, not values, and includes
plaintext left in state even after its segment is gone. Both requests read
and decoded unrelated history on every shard (#2702).

## Decision

In `state.db`, keep a count for each (subject, segment) with tagged
plaintext. Walk each newly applied record with the reseal visitor, including
legacy SQL subject repair, and count the old extra ingress string too.
Commit the counts and their high-water mark with `applied_lsn`, including
bulk replay. Delete a segment's counts when compacting it or fixing its
resealed image, including a journaled fix after a crash.

At startup prune segments below retention. If the mark is missing or
behind, rebuild from the retained, applied prefix before replay. Installing
a snapshot clears the mark: segment boundaries and resealed images belong
to the local log, not to the snapshot's source.

For status, probe the [subject indexes](0157-erasure-scans-matching-rows.md)
for each erased subject. Decode only that subject's saved responses,
queued inputs and dead letters when necessary. Index the plain request
and response of an open effect separately: their subjects can differ.
Keep the existing checks for work in memory, blobs and pending fixes.

## Alternatives

A single running total per subject would need another scan to subtract a
retired segment. Caching a status response would need invalidation across
both durable and in-flight work and would still scan on a cold request.

## Consequences

The log format is unchanged. The index stores subject ids and counts, not
payloads. An upgrade or snapshot install can cost one sequential pass.
A dry run sums only the subject's segments. Status work depends on erased
subjects and their matching state rows, not unrelated records.

`status_and_dry_run_read_no_log_segments` checks segment reads with and
without 2,048 unrelated records. `privacy_probes_have_a_fixed_instruction_budget_with_unrelated_rows`
limits SQLite work with 4,096 unrelated rows per table. Revisit the state
probes if many matching tombstones make them expensive.
