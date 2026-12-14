No turn record has this id on the requested branch and shard. On a single node or shard 0, the turn id is `<branch>:<lsn>`, for example `main:1482331`. On other shards, keep the shard in the id when opening a turn or its trace, for example `main:1:1482331` on shard 1. Each shard has its own log. An LSN can also hold another kind of record.

If the turn's LSN is below the first LSN the log still holds, retention has deleted that segment. The message says the turn is outside retention and names `log_first_lsn`.

To fix it, take the turn id from the actor's history, from a dead letter or from the `Kronik-Turn-Id` header:

    kronik history billing/acme

See also: `turn-id`, `lsn`.
