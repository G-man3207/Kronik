# 0158. A SQL secret is scanned once, then only in rows the turn wrote

- **Status:** Accepted
- **Date:** 2026-11-18, amended 2026-12-07 (a replaced database reloads scan memory), 2026-12-10 (a marker that contains another secret; scrub leaves `_subject`) and 2026-12-20 (a read per value finds the columns to scan)

## Context

If a committed turn used SQL and remembered any secret, `SqlActor::scrub`
ran `UPDATE ... instr(column, secret) > 0` for every user table, every
column, and every secret, including blob cells. `instr` cannot use an
index. This ran before the turn record was built, while the actor's
SQLite mutex was held, even when the secret never appeared in SQL. The
client waited. The cost was not bounded by the rows the turn wrote.

That scan is what keeps a secret out of the changeset and the actor
database. A fix must not put the secret back into the log or the actor
database. Issue #198. Not #37, which made the blob scan exist.

## Decision

- A turn that used a secret and did not write SQL does not run `instr`.
- The first write that presents a secret value (its name and the BLAKE3
  of the bytes) scans every user cell once, inside the turn, so the
  replacement is in that turn's changeset. The actor database remembers
  the value. A discarded turn does not: the memory is confirmed only when
  that changeset is applied.
- A later turn replaces the secret only in the rows it wrote, by primary
  key or rowid. It does not scan unchanged tables.
- Values shorter than 4 bytes are still skipped. A blob cell stays a
  blob. The marker is still `[secret:<name>]`.

## Alternatives

- **Scan on every turn, but only tables the turn wrote.** An unchanged
  table can already hold the secret. Skipping it on the first sighting
  leaves the value in the actor database.
- **Scrub historical cells outside the turn, directly in the file.** A
  rebuild applies the log and would put the secret back. The replacement
  has to be in a changeset.
- **A new log record for the one-time scan.** That is a format change for
  a cost one turn can already record.

## Consequences

SQL end of a later turn that updates one row does not grow with the
table. The first write that sees a secret still scans; that cost is once
per value per actor, including across a restart.

A value written after that scan, by a turn that did not use the secret,
stays until a turn that uses the secret writes that cell. The old image
of a row the scan rewrites can still hold the secret, as it did when
every turn scanned: the changeset has to name the row it replaces.
Revisit this if a turn that does not reveal a secret must not be able to
leave that secret in a cell the next revealing turn does not write.

## Amendment (2026-12-07): a replaced database reloads scan memory

A rebase switch or a snapshot restore replaces the actor file under the
pooled connection. The connection then reloads which secrets were scanned
from that file's `_kronik_scrubbed` table, and drops a scan whose changeset
was not applied. The set from the database just discarded is not that
memory. Issue #1284.

## Amendment (2026-12-07): a marker that contains the secret

`[secret:<name>]` contains the bytes `secret`, and it contains the name.
`replace` of a value that is a substring of that marker leaves the value in
the cell, and a second pass rewrites the marker forever. When the marker
would, the SQL cell is set to `[~]` (text, or a blob of those bytes). That
token is shorter than any value this scrub replaces, so it cannot contain
the value. The ordinary marker is unchanged when it does not. Issue #1281.

## Amendment (2026-12-10): a marker that contains another secret

The secrets of one scrub are replaced one after another. A later marker can
contain an earlier value (`[secret:password]` contains `pass`, and every
ordinary marker contains `secr`), and nothing scans the cell again: the
value was back in the changeset and the actor database, and remembered as
scanned. The wipe now applies when the marker contains any value of the
call, the secret's own included, whether that value is scanned for or was
already seen. A marker next to the cell's other bytes can still spell a
value that contains `[` or `]`; when a value of the call does, a cell that
still holds any value of the call after the replacements is set to `[~]`
too. The ordinary marker is unchanged when the cell holds none of them.
Issue #1454.

## Amendment (2026-12-10): scrub leaves `_subject`

Scrub replaced the secret in every column, `_subject` included, though the
guest may not write that column and pseudonymization leaves it. A stored
subject that contains the value, such as `user:alice@example.com` for a
secret `alice@example.com`, was rewritten on the first sighting's scan or in
a written row, and the per-subject split then failed the turn with
`subjects/move-detected`. The whole turn was discarded, the other cells with
it, and every later turn that revealed the value failed the same way. Scrub
now skips a `_subject` column in any ASCII case: erasure and the split find
the row by that value. The other cells of the row are still scrubbed. A
subject identifier that contains a secret stays in the subject column and in
the changeset, as the changeset's subject already does. Issue #1455.

## Amendment (2026-12-20): a read per value finds the columns to scan

The scan of a first sighting ran two `UPDATE` statements per column and
value, one for text cells and one for blob cells, and each read the whole
table: 16 reads of a table of 8 columns for one secret. It now reads each
table once per value to find the columns that hold the value in a text cell
or a blob cell, and runs only the statements of those columns and cell
types. A statement over cells that hold no value changes no row, and the
statements before it in its column changed none either, so the replaced
bytes and the changeset, its rows in the same order, are those of every
statement. A table whose probe would pass SQLite's limits, about 1 000
columns or a statement over 1 MiB, runs every statement.

One `UPDATE` per table that tests every column was not taken. The session
orders a table's rows by their first change, so it would record the same
changes in another order, and the identity replay of `kronik upgrade check`
compares a turn's changeset bytes. A foreign key action can write a column
after the read; when the schema has an action other than `NO ACTION` or
`RESTRICT`, a statement that changed a row makes the table's later columns
run every statement. Issue #2051.
