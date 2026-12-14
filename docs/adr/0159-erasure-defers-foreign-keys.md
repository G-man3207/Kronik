# 0159. Erasure defers foreign keys and refuses another subject's reference

- **Status:** Accepted
- **Date:** 2026-11-19, amended 2026-12-03 (points 4 to 7), 2026-12-07,
  2026-12-10 and 2026-12-14 (point 1)

## Context

`privacy erase` deletes every table with a `_subject` column in name order,
with `PRAGMA foreign_keys = ON`. A parent whose name sorts before its child
is deleted first. SQLite rejects that delete. The subject's keys are already
destroyed and the `Erasure` record is already in the log, so the next start
replays the record, maps the constraint to `STORAGE_CORRUPT`, and stops.
The rows the erasure was supposed to delete are still in the actor database.
Issue #241.

Turning foreign keys off would let the deletes run, and would also leave a
row of another subject dangling when it references a deleted parent. An
`ON DELETE CASCADE` or `SET NULL` would change that other subject's row.
Neither is an erasure of the subject.

## Decision

1. Inside the erasure savepoint, foreign-key checks are deferred until every
   delete of this subject has run. The savepoint is released only if the
   check passes. A failed statement still rolls the savepoint back.
   `defer_foreign_keys` is off when that savepoint ends, including when an
   outer savepoint is still open. SQLite clears the pragma only when the
   transaction ends, not when an inner savepoint is released.
   An `ON DELETE SET NULL` or `SET DEFAULT` action is not deferred: it
   fails at once on a NOT NULL child that the erasure has not deleted yet.
   A table's delete that fails a constraint runs again after the other
   tables' deletes, so a child of the same subject is gone by then, whatever
   the tables are called (#1451). A failure that no table order avoids,
   such as a cycle of those actions, is a constraint (point 3).

   An action that *succeeds* can also hide the child from its own delete
   if the foreign key includes `_subject` (#1859). A child retagged with
   NULL or a surviving default can even pass `foreign_key_check`. While
   compiling the erasure deletes, the SQL authorizer returns `SQLITE_IGNORE`
   for the assignment to `_subject` in SQLite's implicit updates. The
   original tag still selects the child for deletion, even when the default
   has no parent. Foreign keys stay on, and the check in point 2 still
   protects other subjects' rows.
2. Before the keys are destroyed, and before an `Erasure` record is
   appended, the same actors the apply would open are checked. If a row that
   is not the subject's references a row the erasure would delete, the call
   fails with `ERASURE_BLOCKED`. A dry run fails the same way.
3. That constraint is not a corrupt log. Apply of a record that still hits
   it returns the constraint, not `STORAGE_CORRUPT`.

The rest was added with issue #1120. A turn that committed such a reference
between the check and the apply, or that ran across the erasure, or whose
open savepoint hid the reference, still got a record into the log that no
start could apply, and then the node did not start again.

4. **The check is made again where no turn can commit.** An erasure already
   takes the erasure fence ([ADR 0123](0123-erasure-stops-plaintext-in-flight.md)
   point 3) exclusively, from before the key deletion until its record is
   applied, and a turn holds it shared from before its record is sealed until
   the record is applied. Behind the fence the erasure waits until every
   record in the log is applied, makes the check, and only then deletes the
   keys. A reference committed after the first check fails the call with
   `ERASURE_BLOCKED`, with nothing written. The first check stays: it answers
   a dry run and, in a cluster, every other shard, without holding a turn.
5. **The check counts a running turn.** An actor's deletes run on its
   committed rows, after the turn's savepoint is rolled back, and the check
   reads the rows through that savepoint. A reference that the turn inserted
   blocks, as before. So does one that it may hide: a deleted row, a changed
   key or a changed `_subject`, of the subject's row in a referenced table or
   of another's row in a referencing one, or a migration that drops or
   renames. Which row is referenced is not compared. The message says to
   erase again when the turn has ended.
6. **A turn that ran across an erasure and whose SQL no longer applies
   fails.** An erasure does not wait for running turns. Once such a turn's
   record is sealed, and while it holds the fence, its SQL is tried in a
   savepoint that is rolled back. If it fails (its row references one that
   went, or it changes one), the turn's record keeps its input, effects and
   compensations and drops what the turn wrote, sent and scheduled, with the
   error `SUBJECT_ERASED`. A turn that no erasure met is not tried.
7. **Such a turn is unverifiable in a replay**, as one that met an erased
   value is ([ADR 0109](0109-erased-input-is-unverifiable.md)): the replay
   runs it without the rows its guest read.

## Alternatives

- **Delete child tables first.** Name order is not a foreign-key order, and
  a self-reference or a cycle has no such order. Deferring the check covers
  those without a schema walk at delete time. An action is not deferred, so
  a delete it fails runs again after the others instead (point 1).
- **Turn foreign keys off for the erasure.** The other subject's referencing
  row would dangle, or a cascade would delete it. Erasure must not do either.
- **Append the record and skip the failed delete on restart.** The keys are
  already gone and the rows remain. The node would start, and the erasure
  would not have happened.
- **Keep the record pending and retry the deletes until the reference is
  gone** (#1120). The keys would be gone and the rows not, for as long as the
  operator takes, and the node would have to run turns on rows whose erasure
  is in the log. A shard that copies another shard's erasure has no other
  choice (ADR 0181).
- **Wait for running turns before the check.** A turn can wait minutes for an
  effect, and the fence would hold every actor's turns meanwhile. ADR 0123
  rejected it.
- **Run a turn that failed by point 6 again.** The rows it read are gone, and
  its effects have happened.

## Consequences

A parent and child of the same subject erase together, and a restart
applies that record. A reference from another subject fails the call with
the rows and the keys still in place.

The closing chosen for a turn that commits such a reference after the check
is to hold the SQL writers from the check through the apply (points 4 to 6),
not to keep a pending record. The erasure fence does it, so it holds every
actor's turns, not only those with the subject's rows, for the check too; the
check opens the actors that the apply opens anyway.

An erasure can now fail with `ERASURE_BLOCKED` because of a turn that runs,
and succeed when it is run again. A shard that copies an erasure makes the
same check, so such a turn holds the copy, and the barrier, until it ends
(ADR 0181). A turn that fails because a subject was erased under it is a
failed turn like any other: an HTTP client gets `TURN_FAILED`, and a message
or a timer becomes a dead letter.

Tests: `a_reference_committed_after_the_check_blocks_the_erasure`,
`a_turn_that_references_an_erased_row_fails` and
`a_reference_an_open_turn_deletes_still_blocks_the_erasure` in `kronik-sched`
(each restarts the node afterwards),
`an_open_turn_that_may_hide_a_reference_blocks_the_erasure`,
`trying_a_turns_sql_changes_nothing`,
`a_same_subject_set_null_child_erases_in_any_table_order` and the
`erasure_set_` tests in `kronik-store`, and
`a_turn_failed_by_an_erasure_is_unverifiable` in `kronik-fork`.
