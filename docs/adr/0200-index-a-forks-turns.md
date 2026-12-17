# 0200. Index a fork's turns beside its files

- **Status:** Proposed. Ships with the fix for #1950 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-17

## Context

`GET /v1/turns/{fork}:{lsn}` and its trace, behind `kronik trace` and MCP
`trace_turn`, found a fork turn's causal tree by reading the fork's whole
log: every segment read, CRC-checked and decoded, every turn of the fork
kept or dropped, for one tree. A turn alone read its whole segment, and an
isolated turn (`<fork>:r<root>.<n>`) read and parsed all of
`isolated.jsonl` (#1950). Production's traces read only the tree's records,
at the positions `state.db` keeps ([M3 §9](../design/m3-fork.md)). A fork
has no `state.db`: its continuous store lives in memory, and after a
restart its log is all that is left of it.

## Decision

A fork keeps an index beside each of the two files its turns are read from.

- `log/turns.db`, in the fork log's directory, is a SQLite table of the
  log's turns, with each one's LSN, segment, offset and causal root, and
  the end of the log it describes: the LSN after its last record, and the
  segment holding that record with the segment's length. After each append,
  `write_log` adds the records with the positions the log's writer hands
  over before the append returns, when they continue what the index holds
  or start the log at its first LSN. Otherwise the index stays behind its
  log. A new replay removes the log's directory, and the index goes with
  it.
- A read uses the index only while the segment it names has the length it
  recorded. An append after the index was last brought up to date grows
  that segment, or closes it with a footer, so a log appended past its
  index (a crash between the append and the index, an append under way) is
  scanned, as before. So is a log whose record at an indexed position is
  not the LSN or the root the index has.
- `isolated.idx` (JSON) holds the length of `isolated.jsonl` and the byte
  range of each isolated tree's lines in it: one entry per tree the diff
  names, which its item and sample limits bound, so a read takes it whole.
  It is removed, durably, before the file is replaced, and written after
  it, so a crash between the two leaves none. A read uses it only for a
  file of the length it recorded, and reads the whole file otherwise.
- The reads go through the `Env` file system. A fork turn's tree is read
  with a `PositionReader`, its turn's segment first (#1947), so each
  segment it touches is opened once.

A failure to update an index once its file is written does not fail the
operation. The index is then behind or missing, and the reads scan.

## Alternatives

- A flat index file read whole on every request: smaller than the log, but
  still every turn's entry for one tree.
- Building the index at the first read of a fork that has none: a write on
  a read path, racing the writer for the same file. A fork written before
  the index is scanned until a replay rewrites its log, as the first
  promote after a restart does.
- `state.db` or the segment footer: `state.db` holds what main's log
  applies, and the footer indexes actors rather than causal roots, and only
  in closed segments.
- One file per isolated tree: many files per fork, replaced one at a time
  rather than together.

## Consequences

A fork turn reads its own record, and a trace its tree's records, opening
each of their segments once, however long the fork's log; an isolated trace
reads its tree's lines. Each append to a fork log also commits a SQLite
transaction. The indexes hold positions and causal root ids, as `state.db`
does for main, and no turn values. A fork's directory has two more files,
which go with it.

`crates/kronik-fork/src/proposal/turn_index.rs` counts the calls of a fork
turn, a trace and an isolated trace at 1,000 and 10,000 turns, and checks
that a log appended past its index, an index with a gap, a new log and an
`isolated.jsonl` replaced without its index are read as before. Revisit if
a fork log's segments are ever rewritten in place, as a reseal rewrites
main's: records would move under an index whose newest segment kept its
length, and each read that found another record there would scan.
