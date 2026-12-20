# 0213. A NULL in a primary key fails the statement that writes it

- **Status:** Proposed. Ships with the fix for #1282 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

SQLite allows NULL in a primary-key column of a rowid table unless the key
is the rowid (`INTEGER PRIMARY KEY`, without `DESC`). A `WITHOUT ROWID`
table enforces NOT NULL on its key. A turn's SQL is recorded by the session
extension (ADR 0005), which records no change of a row with a NULL in a
primary-key column ([sessionintro §1.3](https://sqlite.org/sessionintro.html)).
The end of a turn rolls its savepoint back and applies only the changeset.

So a guest that inserted `(NULL, 'x')` into `notes(id TEXT PRIMARY KEY,
body TEXT)` got success and saw the row for the rest of the turn, and the row
was gone afterwards. An update that set a key column to NULL lost the row
the same way. #1282 expected such a row to reach the changeset, where the
secret scrub, the subject lookup and the `--no-pii` rewrite matched its key
with `=`. The maintainer's note on the issue showed that the session never
records it, so those paths never see a NULL key part, and binding `IS NULL`
would change nothing.

## Decision

A guest statement that leaves a NULL in a primary-key column fails with
`constraint`. The message is `NOT NULL constraint failed: <table>.<column>`,
as SQLite's own, followed by Kronik's reason. The statement changes nothing,
and the turn goes on, as with any failed statement.

The update hook already watches every row a statement writes (ADR 0005 §3,
the rowid limit). It now also notes the rowid of each row a guest statement
inserts or updates, including writes by triggers and foreign-key actions.
After the statement, the host reads the key columns that may hold NULL, of
those rows only, by rowid. If the table's columns take all three names of
the rowid, it reads the first row of the table that has a NULL key part
instead. A table qualifies when its key has an index of its own (`origin =
'pk'` in `pragma_index_list`) and a key column is not declared NOT NULL. The
list is cached per turn and dropped after DDL.

Host writes (applies, scrub, erasure) are not checked: they come from
changesets, which cannot hold such a row, or only replace values.

## Alternatives

- **Bind `IS NULL` in the scrub, the subject lookup and the rewrite**, as
  #1282 proposed: the session records no such row, so nothing reaches those
  paths and the row is still lost.
- **A recorder other than the session module**, which would record the row:
  a different design for every turn, for a key that SQLite itself documents
  as a legacy bug.
- **Refusing a nullable key at `CREATE TABLE`**: it would refuse existing
  schemas such as `id TEXT PRIMARY KEY` that never store NULL, and a
  migration that cannot be replayed.
- **Checking every table with such a key after each statement**: a key
  column after the first has no index of its own, so the check would scan
  the table on every write.

## Consequences

A write that was silently lost now fails at the statement, where the guest
can handle it. A guest that relied on the lost write sees an error instead.
Its turns before the change replay the same: the changesets in the log are
unchanged, and replay applies them without guest statements. Keys that are
the rowid, `WITHOUT ROWID` tables and tables without a key behave as before.
A guest statement costs one rowid lookup for each row it writes to such a
table. `a_null_in_a_primary_key_fails_the_statement_that_writes_it` pins the
behavior for an insert, an update, a composite key, `INTEGER PRIMARY KEY
DESC`, a table that shadows every rowid name, a trigger and an `ON DELETE SET
NULL` action. It also checks that a seen secret in such a statement stays out
of the changeset.
