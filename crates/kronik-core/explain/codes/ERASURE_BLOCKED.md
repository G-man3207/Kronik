`kronik privacy erase` would delete a row of the subject that another subject's row, or a row with no subject, still references. Deleting it would either fail the foreign-key check or, if the reference cascades or sets itself to null, change that other row. Nothing was written: the subject's keys are still there, and no `Erasure` record was appended.

A turn that is running can block an erasure too: one that has inserted such a reference, or that has deleted or changed rows which take part in one, or that drops or renames a part of the schema. It is not recorded yet and may still fail, and the erasure would delete the rows as they are without it. Run the erasure again when the turn has ended. A dry run can succeed and the erasure fail, because the check is made again right before the keys are deleted.

Find the referencing row (the error names the actor and the tables), delete it or point it at a row that stays, and run the erasure again. A parent and a child that both belong to the subject are deleted together, whatever their tables are called, also when the child's `ON DELETE SET NULL` or `SET DEFAULT` would fail: the child goes first. This code is only the other subject's reference. In a cluster of several shards (M16), every shard is checked before anything is erased, and the error names the shard (ADR 0181).

See also: `SUBJECT_ERASED`.
