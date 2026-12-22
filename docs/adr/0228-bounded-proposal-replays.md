# 0228. Bound the cache of completed proposal replays

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Finishing a [proposal job](0022-proposal-jobs.md) released its workers but
kept the replay window, including a snapshot image, isolated trees and a
continuous store, even on denial. Sequential proposals could hold any
number of copies of the same history (#2454).

## Decision

Cache up to four completed local replays, including rollbacks by replay.
Keep a small set of recent changes ready for review without scanning the
proposal history. Admit in completion order, oldest out first. A real
promote that needs to rebuild also takes a slot. Reads and dry runs do
not. An initial denial keeps no replay. Eviction stops [sandbox copies](0019-foreign-checkpoints-and-copies.md)
before the same fork can start new ones.

An operator message makes a fork stateful: main's log cannot reconstruct
that message. Do not evict such a fork, a plain fork or a [preview](0025-preview-forks.md).
A first send to an evicted continuous proposal rebuilds the verified
window before applying the message.

## Alternatives

Always replaying at promote would charge even the usual propose followed
by promote for a second replay. Limiting workers bounds concurrent work,
not the windows left behind. A byte budget would have to account for
SQLite and shared snapshot pages as well as Rust allocations.

## Consequences

The limit counts cached windows, not bytes or interactive sessions.
Eviction leaves the saved proposal, diff, samples and approvals alone.
[Promotion](../design/m3-fork.md#11-as-built-m3-implementation-notes)
uses the restart path: replay the verified window, then catch up and
check policy and approval. A sandbox checkpoint may have aged out or a
live answer may change, just as on restart. The tests check ownership
of the old records, snapshot and store, and compare the same proposal's
sampled diff with and without its cached replay.
