The foreign actor's sandbox is not running or does not answer. Kronik starts, monitors and restarts foreign actors with backoff, so this is often temporary.

Typical causes:

- The program in the sandbox crashed or is still starting.
- The image or its configuration is wrong, so the sandbox keeps failing to start.
- `foreign add`: the registry (or the layout directory) did not answer within `[foreign] pull_timeout`. Check that it is reachable, or raise `pull_timeout`, and add the actor again.
- Another daemon holds `[foreign] run_dir`, so this one runs no foreign actors.
- An explicit microVM actor has missing or unverifiable pinned tools, a root image that cannot be formatted, insufficient disk reserve, or an existing data drive that is not a private, fully allocated 1 GiB regular file. Inspect the retained formatter/startup diagnostics; do not truncate or replace existing data to make admission pass.

In a cluster of several shards (M16), every foreign actor's sandbox runs on the member that leads shard 0, and calls from actors of the other shards are sent there (ADR 0180). Such a call gets this code when it did not get there: shard 0 has no leader, or its leader cannot be reached. When another member takes shard 0 over, it starts the sandboxes with the `/data` it has itself, so every member that can lead shard 0 needs `runsc`. A call whose answer was lost after it was sent fails with a network error without this code, as when the sandbox stops answering: it may have been carried out.

To fix it, check the foreign actor's state and its logs:

    kronik foreign list
    kronik foreign logs payments

See also: `foreign-actor`.
