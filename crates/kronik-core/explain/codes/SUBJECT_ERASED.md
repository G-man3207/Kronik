The data belongs to a subject that was erased with `kronik privacy erase`. Erasure deletes the subject's key, so its sealed values are unreadable everywhere: in the log, state, snapshots and shipped copies. Diffs and history show such values as `[erased]`. The subject's blobs go the same way (M26): their files are deleted at once, `kronik blobs get` answers this code, and in a turn the blob functions answer `erased`, which the SDKs raise as this code.

A turn fails with this code when its input, or a result it recorded, belongs to an erased subject. So does one that ran while the subject was erased and whose SQL depends on a row that went: what it wrote, sent and scheduled is dropped, and its effects and compensations stay.

This is permanent by design. Do not retry: the data cannot be recovered, and code that needs it must handle its absence.

See also: `subject`, `sealed-value`, `privacy-mode`.
