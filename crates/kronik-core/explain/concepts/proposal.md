A proposal is the result of `kronik propose`: a fork, a replay of real root inputs through the new code, a behavior diff and a policy outcome. It carries `verified_through_lsn`, the last LSN in main whose root inputs have run through its code. The policy lets it through, requires an approval (`kronik approve`) or denies it. `kronik promote` first runs catch-up on the traffic since the proposal, evaluates the policy again on the whole diff, and then switches the code.

With several shards, read `cluster.windows` for the fork point, end and verified LSN on each shard. The scalar LSNs are shard 0's only. A saved proposal that warns it replayed only shard 0 still has partial coverage: propose again.

Approve only the diff you reviewed. Use its full **Diff hash** in place of `b3:...`. If catch-up changed it (`APPROVAL_DIFF_MISMATCH`), review the new diff before approving it.

    kronik propose ./dist/billing.wasm --window 1h --reason "Apply EU VAT"
    kronik diff show p-7h3k
    kronik approve p-7h3k --diff-hash b3:... --reason "reviewed the VAT change"
    kronik promote p-7h3k --reason "..."

See also: `behavior-diff`, `grounding`, `fork`.
