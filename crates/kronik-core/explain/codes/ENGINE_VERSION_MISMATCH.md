The engine version, Kronik plus Wasmtime, is part of replay identity and is written in every `TurnBegin` and turn record. This binary's engine version does not match the one that the work at hand was recorded or verified with.

Typical causes:

- Re-executing or replaying turns that were recorded with another engine version.
- Running a new binary against a data directory before `kronik upgrade check` has verified the switch and recorded it as an `EngineUpgrade` record.

To fix it, run a binary with the recorded engine version (`kronik --version` prints a binary's Kronik and Wasmtime versions), or verify the new binary first:

    kronik upgrade check --window 6h

On a cluster member the check replays this member's copy of every shard, and each shard needs its own passing report. A member logs this code with a shard's number when it leads a shard above 0 without that report: it does not run the shard, and takes the report without a restart once the check has written it. The report is local to the member, and is of one shard and one log.

See also: `engine`, `ENGINE_UPGRADE_DIVERGED`.
