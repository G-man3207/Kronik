# 0205. Bound a trace by the turns nearest it

- **Status:** Proposed. Ships with the fix for #2052 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

`GET /v1/turns/{id}/trace`, behind `kronik trace`, MCP `trace_turn` and
the admin UI's turn view, showed the turn's ancestors and at most 1000
descendants. To find them it read and decoded every turn of the causal
tree that `state.db`'s `trees (root, lsn)` lists, and cut the descendants
afterwards; the ancestors had no bound at all (#2052). A timer's causal
key is a child of the turn that scheduled it, so an actor that reschedules
a timer keeps one tree: a 1 s timer makes a tree of about 600 000 turns
in the 7-day window, and opening any of its turns read all of them.

A turn's causal key names its root and the path of (actor, ordinal) that
led to it, but `state.db` indexes a tree by root and LSN only. Which turn
is a parent or a descendant is known only from the records themselves.

## Decision

A trace of a main turn reads at most 2000 other turns of its tree: those
nearest the turn in log order, 1000 on each side when both sides have
more, and the whole side the other cannot fill otherwise. When that leaves
turns of the tree out, it also reads the two oldest turns of the root
input's actor in the tree (the first step of the turn's causal path names
that actor), which hold the root input after the migrate turn that may
run first. Two queries walk `trees` from the turn's LSN, newest first
below it and oldest first above it, and a third the root actor's first
rows. The ancestors and descendants are built from the turns read as
before.

The answer keeps `truncated` and adds `truncated_by`, the bounds that cut
it: `descendants` when more than 1000 descendants were found (as before),
and `turns` when the tree had more turns than the trace read. A tree within
the bounds reads every turn and answers as before, without
`truncated_by`. `kronik trace` and the admin UI name each bound.

A fork's trace is unchanged: it reads the fork's own tree
([ADR 0200](0200-index-a-forks-turns.md)), whose size the replay window
bounds.

## Alternatives

- Read the tree newest first with a limit: an older turn of a large tree
  then reads none of its own neighbours.
- Walk the ancestor chain parent by parent through `turn_index`: the
  parent's actor is known, but not which of its turns in the tree is the
  parent, so each step reads candidates; a chain of turns of one actor
  (the rescheduling timer) reads many per step.
- Index each turn's causal key or parent in `state.db`: an exact walk in
  both directions, at the cost of a larger `state.db`, its snapshots and
  state hash, and a backfill of every existing store.

## Consequences

A trace costs at most 2003 record reads and three bounded queries, about
the cost of a 2000-turn tree, however large its tree. Of a larger tree it
shows the part around the turn: the ancestors up to where the chain leaves
the turns read, the root input, and the descendants among the turns read.
A parent far from its child in the log, other than the root input, is
missing then, and `truncated_by` says so.

`crates/kronik-api/tests/positional_reads.rs` counts the reads of a trace
in a tree of 4001 turns and checks that a tree within the bounds reads
every turn once. Revisit if traces of large trees need their whole
ancestor chain: that needs the causal-key index above.
