# 0194. Retire a voter whose disk was lost

- **Status:** Proposed. Ships with the fix for #1869 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-15

## Context

Raft (ADR 0168) relies on a voter keeping its log, term and vote across a
restart. If A and C commit a turn while B lags, an empty C could help B
win without that turn. It could also vote twice in a term. Sending the log
again after the next heartbeat does not close either window.

## Decision

Restart an id only on its intact, current disk. For loss or rollback,
fence the process and every copy of the old disk. On shard 0's leader,
`cluster leave --lost <MEMBER_ID>` records a normal audited removal and
waits for each shard's leader to confirm the committed configuration. Only
the leader's own CLI can ask this of its daemon. Refuse a recently active
peer; silence alone does not prove that a process is fenced.

`join` refuses an address still in use, even for a learner: another shard
may already count it as a voter. Removed ids stay in the book. A replacement
at the same address gets a fresh id and certificate and starts as a learner
on every shard. In addition to the lag bound, require a match through the
shard's latest configuration before promotion. Old messages name the old
id, not the new process.

## Alternatives

A complete rollback can look like an ordinary restart. A check on the same
disk cannot distinguish them. Reusing the id after checking a leader's
commit index would not restore a forgotten vote. Automatically evicting an
address on `join` would let a join token displace a running voter.

## Consequences

Each shard needs a surviving majority. Losing it stops progress rather
than inventing a vote. An interrupted join that reserved an address but
left no usable identity also needs retirement before retrying. No log or
Raft state format changes. The seeded Raft simulation loses a voter's disk
and stops the leader before catch-up. The binary test covers refusal,
retirement, audit, address reuse and promotion.
