`kronik rollback <deployment> --reason '...'` would lower the schema version of at least one actor type. This can happen if a promotion raised the version while the rollback waited. No actor type is rolled back, even if no actor has run `migrate` yet.

To fix it, fix forward: propose a corrected version that keeps or raises the current schema version, and promote it after review:

    kronik propose ./dist/billing.wasm --window 1h --reason "fix the invoice total"

See also: `deployment`, `proposal`.
