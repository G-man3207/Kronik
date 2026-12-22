The engine is the identity of the runtime that executes turns: `kronik-<version>+wasmtime-<version>`, which `kronik --version` prints and every turn record carries. Wasmtime and Kronik changes are not assumed to replay identically, so each release has its own engine.

On a single node, a data directory written by another engine starts only after `kronik upgrade check` with the new binary passed on it: the check replays the last window of logical time with the new engine and compares the result. Without a passing check, `kronik serve` stops with `ENGINE_VERSION_MISMATCH` before it serves anything; a start after one records an `engine upgrade` in the log. Going back to an older binary needs that binary's own check, and works only while the log holds no record the older binary does not know.

    kronik upgrade check --window 6h --config /etc/kronik/kronik.toml

On a cluster member, the check replays this member's copy of every shard and writes one report for each. A shard's node starts on another engine's history only with the passing report of that shard, and records its own `engine upgrade`; a member without it does not run that shard. The reports are local, not replicated, and each is of one shard and one log. `kronik upgrade roll --binary <PATH> --reason "upgrade the cluster engine"` changes a cluster's members in turn, the leader of shard 0 last: it drains each one, runs this check on it with the new binary, switches it and checks its health before the next, and rolls back the members it switched when a step fails.

See also: `snapshot`, `ENGINE_VERSION_MISMATCH`, `ENGINE_UPGRADE_DIVERGED`.
