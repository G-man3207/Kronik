The foreign actor's sandbox is not running or does not answer. Kronik starts, monitors and restarts foreign actors with backoff, so this is often temporary.

Typical causes:

- The program in the sandbox crashed or is still starting.
- The image or its configuration is wrong, so the sandbox keeps failing to start.
- `foreign add`: the registry (or the layout directory) did not answer within `[foreign] pull_timeout`. Check that it is reachable, or raise `pull_timeout`, and add the actor again.
- Another daemon holds `[foreign] run_dir`, so this one runs no foreign actors.
- A fork's copy of a `sandbox` actor (M14) could not be brought to the fork point: one of main's calls sent to it on the way got no answer (a connection or I/O error, a response larger than production could have read for that call, or none within 30 s). An answer may be as large as the calling actor type's `effect_response_bytes` as of the call, within what one turn records. The replay or proposal fails and every copy it started is stopped; the error names the call's LSN. Run it again once the copy starts and answers.
- A start, whatever the isolation, would take the free space on the file system of `<data_dir>/foreign` below `[log] disk_reserve`, and the error names `disk_reserve`. A start that fetches a lost or damaged image layer again counts, as `foreign add` does, the compressed size of the layers the blob store lacks, and stores none of them. A start that unpacks the image into the actor's bundle counts the bytes it writes there, which can be far more than the compressed layers, so an image that `foreign add` accepted can still fail here; the partial bundle is removed. The actor stays in backoff with the error in `kronik foreign list`. Free disk space on that file system, or lower `[log] disk_reserve`; the next start tries again. This is not the microVM disk check below, which counts a microVM's root image and data drive.
- An explicit microVM actor has missing or unverifiable pinned tools, a root image that cannot be formatted, insufficient disk reserve, or an existing data drive that is not a private, fully allocated 1 GiB regular file. Inspect the retained formatter/startup diagnostics; do not truncate or replace existing data to make admission pass.

In a cluster of several shards (M16), every foreign actor's sandbox runs on the member that leads shard 0, and calls from actors of the other shards are sent there (ADR 0180). Such a call gets this code when it did not get there: shard 0 has no leader, or its leader cannot be reached. When another member takes shard 0 over, it starts the sandboxes with the `/data` it has itself, so every member that can lead shard 0 needs `runsc`. A call whose answer was lost after it was sent fails with a network error without this code, as when the sandbox stops answering: it may have been carried out.

To fix it, check the foreign actor's state and its logs:

    kronik foreign list
    kronik foreign logs payments

See also: `foreign-actor`.
