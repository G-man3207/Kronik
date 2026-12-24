The request could not be understood: invalid JSON, a missing or mistyped field, an invalid actor key or path segment, or a manifest from `describe` that breaks the naming rules. Kronik uses this generic code for malformed input that no more specific code covers, so that a client can tell a request it must fix from a failure on the server.

MCP rejects unknown tool arguments before running the tool. Check the names in `inputSchema` from `tools/list`: use `dry_run`, not `dryRun`, and `by_replay`, not `byReplay`.

The gateway also answers with this code when a request body does not arrive in time. A body that it holds in memory must arrive within 30 s. A body that it reads as it arrives, or that a cluster follower reads to forward to the leader, may send nothing for at most 30 s.

`kronik policy set` and `kronik policy test` accept at most 64 KiB of UTF-8 TOML, including comments and whitespace, and at most 64 rules and guards combined. If the recorded policy exceeds either limit, replace it with a smaller file using `kronik policy set <rules.toml> --reason "..."`.

`kronik watch` needs both windows, including on a dry run. If retention left a gap, try a shorter `--for` or a newer deployment. Keep enough `[retention] history` for both windows so a restart can rebuild them.

`kronik blobs get --json` needs `-o FILE` so that only JSON goes to stdout. Omit both options to stream the blob's bytes to stdout instead.

The CLI and `kronik mcp` report this code if they need the file named by `KRONIK_CONFIG` and it is missing or invalid. Check the path and the setting named in the message. An explicit socket skips the file for socket lookup, but `propose` and `replay` still read it for their replay defaults.

`kronik serve` also stops at start with this code when a `kronik.toml` setting is invalid. For `[gateway] idempotency_header`, use an HTTP header name such as `"Idempotency-Key"` without spaces or a colon. Check `[secrets]` for a zero `refresh` or a backend Kronik cannot use.

It stops with this code too when another user could have written the API tokens it would accept: the data directory, its `keys` directory or `keys/tokens.db` belongs to another user, or the file is a link, has a second hard link, or has any permission for the group or others. The message names the path, its owner and its mode. Find out who could write there before you correct it, because the file may hold a token of theirs; the section "Who owns the data directory" of `docs/guides/security.md` says how. `kronik serve --init --root` refuses the same token store and anything else in the data directory that belongs to another user, and `kronik doctor` reports the directory's owner as `data_dir`.

`kronik serve --init` refuses with this code, before it changes anything, a directory that the service could not use under its unit: the directory of `server.api_socket` or `[foreign] run_dir` outside `/run` that does not exist, or one below `/run` that exists and does not belong to the group `kronik`, which systemd would give to the service and delete when it stops. Create the directory, or choose one below `/run` that nothing else uses or one inside the data directory, and run `serve --init` again.

`kronik doctor` reports this code for a malformed `[ship] endpoint`. Use an HTTP or HTTPS URL with brackets around an IPv6 address, such as `https://[::1]` or `http://[::1]:9000`. A valid endpoint that cannot be reached gives `UNAVAILABLE`.

If `kronik fleet enroll` cannot read or create the local client key, check `<data_dir>/keys/fleet/client.key` as seen by the service. Neither this path nor `ca_file` may contain a symbolic link, even in a parent directory. Use the real path and check private ownership and permissions. A dry run checks the CA and plan, not access to the client key.

`kronik cluster join` refuses an address that still belongs to a member. For a lost or rolled-back disk, fence that member and run `kronik cluster leave --lost <MEMBER_ID> --reason <REASON>` on shard 0's leader first. Do not restart the old disk. Join from an empty directory for a fresh id.

For `kronik restore --branch`, give a single directory name or omit `--branch` to restore `main`. Restore refuses empty names, `.` and `..`, and names containing `/` or a NUL byte.

If `kronik restore` reports that a shard's published position predates an erasure, its active segment reached the bucket before the new shard head. Do not remove the erasure or edit the head. Let the leader finish shipping or use a complete backup that includes the erasure. Check it with `restore --dry-run`.

The message names the field or value that is wrong. Fix it and send the request again, or start the daemon again; the same input always gives the same error.
