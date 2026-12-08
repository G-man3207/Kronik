The data belongs to a subject that was erased with `kronik privacy erase`. Erasure deletes the subject's key, so its sealed values are unreadable everywhere: in the log, state, snapshots and shipped copies. Diffs and history show such values as `[erased]`. The subject's blobs go the same way (M26): their files are deleted at once, `kronik blobs get` answers this code, and in a turn the blob functions answer `erased`, which the SDKs raise as this code. That answer does not count against the bytes the turn may create or move.

A turn fails with this code when its input, or a result it recorded, belongs to an erased subject. So does one that ran while the subject was erased and whose SQL depends on a row that went: what it wrote, sent and scheduled is dropped, and its effects and compensations stay.

An HTTP response that holds a tombstoned header, an inline tombstone, or a blob of the erased subject is this code, not a body with the value left out. A call whose answer is that response fails with this code; the callee's turn still stands.

In a cluster of several shards (M16), each shard learns of an erasure when it copies its record, so a value may be on its way from a shard that does not know of it yet. What an actor sends to an actor of another shard is stamped with the newest erasure that the sender's shard knew of when it left. A value of a subject that was erased since fails the turn it arrives in with this code, whichever of the two shards copied the erasure first (ADR 0181).

This is permanent by design. Do not retry: the data cannot be recovered, and code that needs it must handle its absence.

See also: `subject`, `sealed-value`, `privacy-mode`.
