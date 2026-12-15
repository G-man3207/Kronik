# 0190. A follower's erasure follows its log

- **Status:** Proposed. Ships with the fix for #1829 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-14

## Context

A leader's probe can carry an `Erasure` beyond a gap in the follower's
log. Fetching the prerequisites of that append is not a promise to write
it. A follower that deleted the subject's files at fetch time could refuse
that append, become leader and have no copy of a blob it had committed.
The log holds the reference, not the bytes.

## Decision

Change the order of the follower's deletes in ADR 0175 point 2 and ADR
0181 point 6. Keep the prerequisite fetch before Raft steps the append.
Only for **new entries that Raft writes**, fsync the log, discard stale
state and delete the subject's blobs through the erased key version, then
acknowledge the write. A failure stops the group without an ack. On open,
after torn-tail recovery and before the group runs, repeat the deletes for
erasures still present. A held snapshot covers erasures compacted out of
the log. A follower checks the filter again before naming a download.

Fsync is not commitment. Track erasures by shard and log index. If a new
leader would replace an erasure, fetch the affected references from the
retained prefix, held snapshots and replacement entries. Stage checked
files alongside the other fetches, while the driver can answer heartbeats.
Only when Raft takes the cut, publish and sync them **before** truncating,
keeping earlier and snapshot erasures in force. A crash before the cut
leaves the old erasure for recovery to repeat. A crash after it leaves the
files the retained entries need. A snapshot replacing the log has only
the snapshots' references to repair.

## Alternatives

Deleting before the write loses bytes on refusal or a failed write.
Waiting for the leader to announce commitment leaves bytes on a follower
that wrote the erasure but never hears that announcement (I7). Clearing
the filter alone does not fetch a prefix the leader need never resend.

## Consequences

Recovery reads the retained log. A cut across an erasure also reads the
retained references and needs temporary space for the downloads. As with
an ordinary append, a blob already collected on the leader cannot be
copied; transport and integrity failures leave the append for retry.
There is no new durable file format or wire message.
