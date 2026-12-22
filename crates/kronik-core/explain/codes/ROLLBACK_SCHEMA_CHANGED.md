`kronik rollback <epoch> --reason '...'` would lower the schema version of at least one actor type. This can happen if a promotion raised the version while the rollback waited. No actor type is rolled back, even if no actor has run `migrate` yet.

On a single node or a one-shard cluster, you can undo the newest deployment by replay. This creates a proposal, not an immediate switch. It replays the inputs since the deployment through the old code on full data, so creation needs both `propose` and `pii:read`. The CLI also needs `read` to show the diff.

    kronik rollback 4 --by-replay --reason "undo the schema change"

Use the returned proposal ID below. Review the diff, especially the external effects that cannot be undone. Approval (scope `approve`) is always required, even if policy says `allow`. Only promotion (scope `promote`) switches main to the old code and the state it would have produced.

    kronik diff show r-470545e1b8f2
    kronik approve r-470545e1b8f2 --diff-hash b3:... --reason "reviewed the rollback diff"
    kronik promote r-470545e1b8f2 --reason "undo the schema change"

Replace `b3:...` with the full hash of the diff you reviewed. If it changed, review the new diff before approving.

With more than one shard, Kronik refuses `--by-replay` with `NOT_IMPLEMENTED`. If replay is unavailable, propose a corrected version that keeps or raises the current schema version and promote it after review:

    kronik propose ./dist/billing.wasm --window 1h --reason "fix the invoice total"

See also: `deployment`, `proposal`, `APPROVAL_REQUIRED`.
