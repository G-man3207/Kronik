# 0229. Bound log appends through commit

- **Status:** Proposed
- **Date:** 2026-12-22

## Context

A delayed writer could encode a whole backlog in one buffer alongside the
original records (#2562). The segment roll threshold is checked *between*
writes. A full fork catch-up could therefore also leave an unusually large
active segment to read at startup.

## Decision

Limit one group to 64 requests and 8 MiB including envelopes, one eighth
of the default segment target. A legal record too large for a group goes
alone. Stop at the first request that does not fit; do not skip ahead to
smaller ones. A replicated configuration still goes alone.

Share the existing 64-slot admission limit across all producers, including
barriers. One semaphore covers two groups' worth of bytes (16 MiB), with a
minimum charge of 1/64 of that budget per request. A larger record takes
the entire budget. Acquire before final authorization (ADR 0107) and keep
the charge through fsync and, for a leader, majority commit. Bulk appends
validate the whole input first but keep at most 64 outstanding replies.

## Alternatives

A bounded channel alone frees space at dequeue, even if a leader still
holds the records for a majority. A record count alone could admit dozens
of 128 MiB records. Waiting for each record individually loses group commit.

## Consequences

A backlog can take more fsyncs, but each group needs just one buffer of
its encoded size. The limits cover writer admission, not caller-owned
inputs, the applier or the replication cache. Neither log bytes nor the
acknowledgement point change. The log tests hold and fail fsyncs, check
group sizes and ordering, and compare every record kind's v1 envelope.
