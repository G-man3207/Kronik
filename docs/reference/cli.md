# CLI reference

The `kronik` binary runs the daemon (`kronik serve`) and the client commands
that talk to it. Client commands call the JSON API on the daemon's Unix
socket (`/v1`, see [M1 core design](../design/m1-core.md) §4 and
[M2 effects design](../design/m2-effects.md) §8). `kronik explain`,
`kronik doctor`, `kronik keys wrap`, `kronik restore` and
`kronik upgrade check` work without a daemon.

Commands have the brief's form `kronik <noun> <verb>`, such as
`kronik actors list` and `kronik secret set`; the golden path's verbs
(`deploy`, `send`, `grant`, `revoke`) stand on their own. Human output is
short, in English, and ends with the exact next commands under `Next`.
Keep the POSIX shell quoting when copying a command. For example, an actor
listed as `counter/a;b` appears in `Next` as `kronik history 'counter/a;b'`.
Placeholders such as `<key>` and `"..."` are yours to fill in. The examples
on this page come from a daemon whose gateway listens on `127.0.0.1:8080`,
except where a sample names another address.

## Global options

| Option | Meaning |
| --- | --- |
| `--socket <PATH>` | The daemon's Unix API socket. Overrides `$KRONIK_URL` and `$KRONIK_API_SOCKET`. Not with `--url`. |
| `--url <URL>` | A remote API (M10): `https://host:port`, the daemon's `server.api_listen` with TLS on. The port is required: 443 or 80 is usually the gateway, which would record the token with the request. Default: `$KRONIK_URL`. Plain `http://` is accepted only to `localhost` or a loopback address; anything else is refused before a connection is made, so a token never crosses a network in the clear. `localhost` is never looked up: the CLI dials `[::1]`, then `127.0.0.1` (RFC 6761), and over plain HTTP it dials only loopback addresses. The scheme is lower case. An error about the URL names only its scheme, host and port, never user info, a path or a query. |
| `--token <TOKEN>` | The ordinary API bearer. Default: `$KRONIK_TOKEN`, preferred because flags appear in shell history and process listings. A blank explicit bearer is refused. Within `fleet`, use `--api-token` for this bearer; `fleet enroll --token` is the distinct one-time enrollment credential. `kronik mcp` also accepts the ordinary bearer. |
| `--json` | Print the API response or local result on stdout, usually one object. [`events tail`](#kronik-events-tail) writes one object per line (NDJSON). Exit 1 can still return a command result, even one containing `error`. See [JSON output](json.md) for the schemas and exit conditions, and [openapi.json](openapi.json) for the API. |

They can go before or after the command: `kronik --json actors list` and
`kronik actors list --json` are the same. `kronik serve` takes none of
them and refuses them; it has `--api-socket`. `init`, `build`, `doctor`,
`keys wrap`, `restore` and `upgrade` do not talk to the API: they refuse
`--url` and `--token` (exit 2) rather than ignore them. `kronik mcp` takes `--socket`
and `--token` and refuses `--url`, and `$KRONIK_URL` without `--socket`
(see [kronik mcp](#kronik-mcp)). `cluster init`, `cluster token`,
`cluster join` and `cluster leave` refuse `--json` (exit 2): their result
is a line of text, and a failure is the error text. `cluster status` and
`node drain` take `--json`; like the other `cluster` commands they ask the
members over the cluster port and refuse `--url` and `--token`.

The CLI uses `--url` or `--socket` first. With neither flag, it uses
`$KRONIK_URL` if nonblank, otherwise `$KRONIK_API_SOCKET`, then
`server.api_socket` from the configuration (default `/run/kronik/api.sock`).
For the socket and the `[replay]` defaults of `propose` and `replay`, the
CLI reads `$KRONIK_CONFIG` if set, otherwise `/etc/kronik/kronik.toml` if
it exists. A missing or invalid file named by `$KRONIK_CONFIG` gives
`BAD_REQUEST`, not a fallback to another installation. An explicit endpoint
skips the file for socket lookup, but `propose` and `replay` still read it.

Over TLS the CLI trusts the system's root certificates; for a private
CA, point `SSL_CERT_FILE` at its bundle. A certificate the CLI does not
trust, or one for another name, fails with `UNAVAILABLE` ("TLS to … failed")
before anything is sent ([ADR 0021](../adr/0021-remote-cli.md)). Plain
HTTP to a loopback port authenticates nothing: on a host shared with other
users, one of them can bind that port while the daemon is down and collect
the tokens sent to it; prefer the socket or TLS there.

Every request has timeouts: the connection must be made within 30
seconds, and the daemon may stay silent for at most one hour (the longest
a sync replay or a promote's catch-up may take), so a dead connection fails
with `UNAVAILABLE` instead of hanging. [kronik proposal
wait](#kronik-proposal-wait) bounds every poll by its `--timeout`.

When you pass `--socket`, the CLI reminds you to add it to the `kronik`
commands under `Next`, for example `(each with --socket '/run/staging api.sock')`.
Include that flag when you repeat a dry run without `--dry-run`: otherwise
`$KRONIK_URL` can send the change to a different daemon. Setting
`$KRONIK_API_SOCKET` does not override `$KRONIK_URL`.

When a command was given `--url`, the commands under `Next` are printed
without it, followed by one reminder line: `(each with --url <url>, or
export KRONIK_URL=<url>)`. An error whose hint names a command gets the
same reminder after it: `(the hint's command with --url <url>, or export
KRONIK_URL=<url>)` (not with `--json`).

```text
$ export KRONIK_URL=https://kronik.example.com:7443 KRONIK_TOKEN=<token>
$ kronik actors list
```

A token (`--token` or `$KRONIK_TOKEN`) is sent as `Authorization: Bearer
<token>` with every request (M5): the command acts as that token, with its
scopes, and the history records `token:<name>` with each change (see
[kronik token create](#kronik-token-create)). The remote API needs one;
without one, the socket's caller has every scope and is recorded as
`unix:uid=<n>`. A value with spaces, control characters or non-ASCII bytes
is refused before anything is sent. Prefer `$KRONIK_TOKEN` (or a CI secret
in the environment) to `--token`.

Every mutation (`deploy`, `send`, `dead-letters resend`, `grant`, `revoke`,
`limits set`, `secret set`, `secret delete`, `secret link`, `secret unlink`,
`secret refresh`, `secret restore`, `fork create`, `fork deploy`,
`fork delete`, `propose`,
`approve`, `promote`, `rollback`, `watch`, `watches stop`, `policy set`,
`preview create`, `preview delete`, `foreign add`, `foreign remove`,
`stubs set`, `privacy mode`, `privacy erase`, `privacy reseal`, `keys wrap`,
`keys rewrap`, `token create`, `token revoke`, `snapshot create`,
`export rewind`, `fleet enroll`, `fleet revoke`,
`events webhooks replay`, `connections close`,
`blobs gc`, `cluster init`, `cluster join`, `cluster leave`,
`node drain`, `upgrade roll`) requires `--reason`,
which the history records with the change, and supports `--dry-run`, which
checks the request and writes nothing (I12). `replay` writes only in its
fork, and `send --fork` only in the fork; both require `--reason` and have
no dry run. A missing or blank reason fails with `REASON_REQUIRED` before
anything is sent. `restore` and `upgrade check` are offline: they write no
log record, so they take no `--reason`. Both support `--dry-run`, which
prints the plan or the result and writes nothing. `cluster init`, `cluster
join`, `cluster leave` and `node drain` check the reason before they write or
send anything, and refuse one over 4096 bytes with `BAD_REQUEST`; the record
that adds, removes or drains the member keeps it, with `unix:uid=<n>` of the
user who ran the command, and their dry runs print the plan. `upgrade roll`
checks its reason the same way, and the drains it records keep it. The leader of
shard 0 refuses a join, leave or drain whose audit has a blank or over-long
reason, or a token id other than `unix:uid=<n>`, and records nothing for it
([ADR 0171](../adr/0171-shards-a-node-per-led-shard.md#amendment-2026-12-08-reason-and-dry-run-of-the-membership-commands)).

## Exit codes and errors

| Exit code | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | An error or an unsuccessful [command result](json.md), such as a turn that did not commit or an upgrade that rolled back. |
| 2 | Invalid arguments (printed by the argument parser). |

With `--json`, check the command's result schema before treating a complete
object as a standalone [`Error`](json.md#error). For example, a failed
[`upgrade roll`](#failed-rollout) has both `outcome` and `error`. Keep the
result: it tells you whether rollback succeeded and which members are drained.
For [`events tail`](#partial-event-stream), check each line separately.

A standalone error prints its code, message, hint and documentation command
on stderr, or with `--json` on stdout as one object (see `docs/errors.md`):

```text
$ kronik actors inspect counter/zzz
error: ACTOR_NOT_FOUND: actor counter/zzz has no turns
hint:  Check the kind and key with `kronik actors list`.
docs:  kronik explain ACTOR_NOT_FOUND

$ kronik --json actors inspect counter/zzz
{"error":{"code":"ACTOR_NOT_FOUND","docs":"kronik explain ACTOR_NOT_FOUND","hint":"Check the kind and key with `kronik actors list`.","message":"actor counter/zzz has no turns"}}
```

If a client command cannot write or flush stdout, it exits 1 and reports
the output error on stderr, even with `--json`. Discard any partial output.
The error does not undo a change the daemon accepted. Check the resulting
state or history before repeating a mutation.

When no daemon listens on the socket, client commands fail with
`UNAVAILABLE` and say how to start one:

```text
$ kronik actors list
error: UNAVAILABLE: no Kronik daemon is listening on /run/kronik/api.sock
hint:  Start the daemon with `kronik serve --api-socket /run/kronik/api.sock`, or pass its socket with `--socket <path>`.
docs:  kronik explain UNAVAILABLE
```

If the connection breaks or the daemon times out after the CLI starts
sending a mutation (`POST`, `PUT` or `DELETE`), the CLI reports
`UNAVAILABLE` and says the request outcome is unknown. Do not retry
automatically. Check the state or history on the same daemon first.
For example, after `secret set` or `secret delete`, check `kronik secret
history <NAME>`: repeating `secret set` can create another version.

The CLI validates ordinary JSON responses before printing the API's
original object unchanged with `--json`. If a proxy sends HTML with status
200, the JSON is incomplete, or a required receipt is missing, the CLI
exits nonzero and prints one `UNAVAILABLE` error instead, without quoting the
response. A missing receipt does not mean the operation failed. For `send`
and `dead-letters resend` the turn outcome is unknown: check `kronik history
<kind/key>` before sending again. The CLI does not retry the message.

For an HTTP error status without a Kronik error object, the `UNAVAILABLE`
message includes the start of the response:

```text
$ kronik --url https://kronik.example.com actors list
error: UNAVAILABLE: the API answered HTTP 502 without a Kronik error: <html><body>Bad Gateway</body></html>
hint:  Something between the CLI and the daemon (a proxy or a load balancer) answered; check that the URL is the daemon's server.api_listen.
docs:  kronik explain UNAVAILABLE
```

## kronik serve

Runs the daemon: it recovers from the log in the data directory, serves the
gateway (HTTP), the JSON API (Unix socket, mode 0660, and optionally TCP)
and `/metrics` and `/healthz`, and stops on SIGTERM or Ctrl-C. It reads the
configuration file `/etc/kronik/kronik.toml` when that exists, or the file
named by `--config` (`$KRONIK_CONFIG`); an unknown key or an invalid value
stops it with the file and the line. The flags override the file, and
without a file the defaults below apply.

| Option | Key in the file | Default |
| --- | --- | --- |
| `--config <PATH>` | | `/etc/kronik/kronik.toml` if it exists; `$KRONIK_CONFIG`. With `--init`: not under `/home`, `/root`, `/run/user`, `/tmp` or `/var/tmp`. The unit names the path, and its sandbox (`ProtectHome=true`, `PrivateTmp=true`; the same in the nonroot unit) hides those directories, so the service cannot read the file and does not start; `--init` prints a warning. `/etc/kronik/kronik.toml` is the documented location |
| `--data-dir <DIR>` | `server.data_dir` | `/var/lib/kronik`; `$KRONIK_DATA_DIR` |
| `--http-listen <ADDR>` | `server.http_listen` | `127.0.0.1:8080`; `$KRONIK_HTTP_LISTEN` |
| `--api-socket <PATH>` | `server.api_socket` | `/run/kronik/api.sock`; `$KRONIK_API_SOCKET` |
| `--api-listen <ADDR>` | `server.api_listen` | off; `$KRONIK_API_LISTEN` (the JSON API and MCP over TCP, every request with a bearer token) |
| `--admin-listen <ADDR>` | `server.admin_listen` | `127.0.0.1:9464`; `$KRONIK_ADMIN_LISTEN`. With TLS: `/ui/`, same-origin `/v1`, `/metrics` and `/healthz` on the gateway certificate. Plain HTTP: `/metrics` and `/healthz` only |
| `--gateway-timeout-ms <MS>` | `gateway.timeout` | 30 seconds |
| `--master-key-file <PATH>` | `keys.master_key_file` | For the file source: `<data dir>/keys/master.key`; `$KRONIK_MASTER_KEY_FILE`. `$KRONIK_MASTER_KEY`, when set, is the key itself (64 hex characters) and no file is read or created. File flags and the variable conflict; KMS sources refuse both. Configure KMS with `[keys] source` and its provider table, not this flag |
| `--disk-reserve <SIZE>` | `log.disk_reserve` | `512MiB`; `$KRONIK_DISK_RESERVE`. Below this much free space new inputs and changes are refused; `0B` turns it off |
| `--otel-endpoint <URL>` | `otel.endpoint` | off; `$KRONIK_OTEL_ENDPOINT` (an OTLP/HTTP collector for spans and metrics, M28) |
| `--concurrency <N>` | | 8 per CPU the daemon may use, at least 8 and at most 64 ([ADR 0140](../adr/0140-default-concurrency-follows-the-cpus.md)): 16 on 2 CPUs, 64 from 8. The `kronik is serving` log line shows it |
| `--rootless` | | off. Run as the nonroot service (M21, [ADR 0060](../adr/0060-non-root-daemon-user-namespace.md)): bind the listeners and take the data directory's lock, empty every capability set, serve the API through a capability-free acceptor that reads the callers' true uids, and enter the pinned Kronik user namespace. The unit that `serve --init --rootless` writes passes it. It stops with `ROOTLESS_UNAVAILABLE` as root, with differing real, effective and saved user ids, and in a user namespace whose uid map is not the host's (a rootless container, a nested user namespace). Without it, `serve` starts as before M21, as root or as an ordinary user. With `--init`: install the nonroot service, which is the default since 0.7.0; the flag names it explicitly |
| `--log-format text\|json` | | `text`; `$KRONIK_LOG_FORMAT` (`json`: one JSON object per line) |

`kronik serve --help` lists every option.

```text
$ kronik serve --data-dir /var/lib/kronik
```

**The API over TCP (M5).** With `--api-listen`, the JSON API and the MCP
endpoint `/mcp` also listen on TCP, where every request needs
`Authorization: Bearer <token>`; without one, or with an unknown or revoked
token, the answer is 401 `UNAUTHENTICATED`. Tokens come from
[`kronik token create`](#kronik-token-create) and live as hashes in
`<data dir>/keys/tokens.db` (mode 0600); `serve` does not start when others
could have written that file
([why](../guides/security.md#who-owns-the-data-directory)). With `[tls]` in
the file the TCP API uses the gateway's certificate; without TLS only a
loopback address is accepted, so that tokens never cross a network in the
clear:

```text
$ kronik serve --api-listen 0.0.0.0:7443
2026-10-25T05:51:41.350726Z ERROR kronik: kronik serve stopped error="server.api_listen = \"0.0.0.0:7443\" is not a loopback address and [tls] is off: bearer tokens would cross the network in the clear; turn TLS on or listen on 127.0.0.1"
```

**Request bodies.** On the Unix socket, the TCP API and the TLS admin
listener, a request body may be up to 64 MiB. A larger one is refused with
413 `PAYLOAD_TOO_LARGE`, at once when its `Content-Length` says so, and so
is a GET or HEAD with a body, which the routes that stream their answer
(events and blob content) leave unread instead. Each listener holds at most
256 MiB of request bodies at once, across its connections; a body that does
not fit is refused with 503 `UNAVAILABLE` before it is buffered. Retry it
once other large requests, such as deployments, have finished
([ADR 0199](../adr/0199-request-body-budget.md)).

**Metrics and health (M6).** With TLS, the admin address serves the embedded
`/ui/`, the same-origin public `/v1` router, `/metrics` and `/healthz`, using
the gateway certificate. Plain HTTP serves only `/metrics` and `/healthz`. A
bind failure is fatal when OIDC is configured; otherwise the daemon warns and
continues without this listener. `GET /healthz` answers 200 with
`{"applied_lsn","status":"ok"}` while the node runs (plus `"low_disk":true`
below `[log] disk_reserve`, and `"blobs_low_disk":true` below
`[blobs] disk_reserve`), and 503 after a storage failure. `GET /metrics`
gives the Prometheus text format, with label values scrubbed for secrets,
or 503 `SECRET_UNAVAILABLE` while the secret inventory is not certified.

```text
$ curl -s http://127.0.0.1:9464/healthz
{"applied_lsn":1,"status":"ok"}
```

| Metric | Type | What it counts |
| --- | --- | --- |
| `kronik_build_info` | gauge | Always 1; the labels name the Kronik version and the engine. |
| `kronik_applied_lsn` | gauge | The last log sequence number applied to the materialized state. |
| `kronik_disk_free_bytes` | gauge | Free bytes on the log's file system (when [log] disk_reserve is set). |
| `kronik_disk_below_reserve` | gauge | 1 while the log's file system is below [log] disk_reserve: new inputs and changes are refused. |
| `kronik_key_source_up` | gauge | 1 when the daemon loaded its master key through its key source ([keys] source); 0 without a secret store. |
| `kronik_secret_recovery_stalled` | gauge | Re-runs of open turns waiting for a recorded secret value or for an unavailable prerequisite. |
| `kronik_retention_open_turn_segments` | gauge | Closed log segments that the last retention pass kept only for an open turn, by source (live: open in the running state; snapshot: held open by a kept snapshot). |
| `kronik_secret_fetch_total` | counter | Requests to external secret backends, by backend and result (ok, unavailable, denied, not_found, version_gone, invalid, cancelled). |
| `kronik_secret_fetch_seconds` | histogram | Time an external secret backend took to answer, or until the request gave up, by backend. |
| `kronik_secret_stale` | gauge | 1 while effects use a secret's cached value past [secrets] refresh because its backend does not answer, by secret name. |
| `kronik_secret_versions_total` | counter | Secret versions this node recorded, by backend (file for the built-in store). |
| `kronik_turns_total` | counter | Turns recorded, by actor kind and outcome. |
| `kronik_turn_duration_seconds` | histogram | Time from the start of a turn to its record, by actor kind. |
| `kronik_log_records_appended_total` | counter | Records written to the log. |
| `kronik_log_fsync_duration_seconds` | histogram | Time to fsync a group commit of the log. |
| `kronik_effects_total` | counter | Effect results recorded, by effect kind and status. |
| `kronik_blob_written_bytes_total` | counter | Bytes of new blobs, by source (guest, upload, effect). |
| `kronik_blob_read_bytes_total` | counter | Blob bytes read, by reader (guest, effect, gateway, ship, api). |
| `kronik_blob_store_below_reserve` | gauge | 1 while the blob store is below [blobs] disk_reserve: no new blobs are written. |
| `kronik_blob_turn_retries_total` | counter | Runs of turns again because their blob writes met [blobs] disk_reserve. |
| `kronik_blob_missing_total` | counter | Reads of a committed blob whose bytes are not in the blob store (BLOB_MISSING). |
| `kronik_blob_objects` | gauge | Blob files in main's blob store, as of the collector's last pass. |
| `kronik_blob_bytes` | gauge | Bytes of the blob files in main's blob store, as of the collector's last pass. |
| `kronik_blob_gc_runs_total` | counter | Passes of the blob collector. |
| `kronik_blob_gc_deleted_total` | counter | Blob files the collector deleted because nothing kept them. |
| `kronik_blob_gc_freed_bytes_total` | counter | Bytes of the blob files the collector deleted. |
| `kronik_blob_gc_duration_seconds` | histogram | Time a pass of the blob collector took. |
| `kronik_blob_gc_candidates` | gauge | Blob files without a root that the collector's next pass deletes if they still have none. |
| `kronik_blob_ship_pending` | gauge | Blobs the index keeps that the shipper has not uploaded, as of its last round. |
| `kronik_ship_behind_seconds` | gauge | Time since the start of the last shipping round that left nothing to ship, or since the daemon started (with [ship] enabled). |
| `kronik_blob_leases` | gauge | Leases on blobs held in this daemon's memory (turns, uploads, streams, downloads, replays), as of the collector's last pass. |
| `kronik_gateway_requests_total` | counter | HTTP requests answered by the gateway, by status code. |
| `kronik_gateway_request_duration_seconds` | histogram | Time to answer an HTTP request at the gateway, by status code. |
| `kronik_replay_runs_total` | counter | Replays run for forks and proposals, by mode. |
| `kronik_fork_crypto_computations_total` | counter | Unmatched crypto effects a fork computed on the host, by algorithm. The key is not a label. |
| `kronik_guard_triggered_total` | counter | Guards of `kronik watch` that fired, by action and outcome. |
| `kronik_export_records_total` | counter | Log records an export stream delivered (or skipped), by stream. |
| `kronik_export_lag_records` | gauge | Committed records an export stream has not delivered yet, by stream. |
| `kronik_export_errors_total` | counter | Failed export attempts (retried), by stream. |
| `kronik_export_dropped_total` | counter | Records in batches the sink refused for good and the export skipped, by stream. |
| `kronik_export_gaps_total` | counter | Log ranges retention deleted before an export stream read them, by stream. |
| `kronik_connections_open` | gauge | Long-lived connections open on this node, by actor kind and protocol (websocket, sse). |
| `kronik_connections_opened_total` | counter | Connection opens, by actor kind, protocol and result (accepted, refused, failed, limit). |
| `kronik_connections_closed_total` | counter | Connections closed, by actor kind, protocol and cause (client, actor, or the host's reason). |
| `kronik_connection_frames_total` | counter | Frames, by actor kind, protocol and direction (in, out). |
| `kronik_connection_frame_bytes_total` | counter | Frame payload bytes, by actor kind, protocol and direction (in, out). |
| `kronik_connection_frames_dropped_total` | counter | Outgoing frames never written: their connection was closed, closing or not live, by actor kind and protocol. |
| `kronik_connection_send_now_total` | counter | connection.send-now effects by actor kind and result: ok, closed, timeout, denied or outcome_unknown. |
| `kronik_connection_queued_bytes` | gauge | Bytes all outgoing connection queues hold. |
| `kronik_foreign_cpu_seconds` | gauge | CPU time a started foreign actor's sandbox has used since it started, by isolation and name. |
| `kronik_foreign_memory_bytes` | gauge | Memory of a started foreign actor's sandbox, by isolation and name. |
| `kronik_foreign_pids` | gauge | Processes and threads of a started foreign actor's sandbox, by isolation and name. |
| `kronik_cluster_member_load` | gauge | Log records that the shards a cluster member leads committed in the last 60 seconds, by member, as this member's replicas saw them. |

`kronik serve --init [--root | --rootless] [--config <PATH>] [--domain <NAME>]... [--acme-email <EMAIL>] [--master-key-file <PATH>] [--dry-run] [--json]`
sets a host up, as root (M6, M21). By default, since 0.7.0, it installs the
nonroot service (M21, [ADR 0062](../adr/0062-non-root-systemd-units.md)):
it writes the configuration file, creates the `kronik` group and user with their
subordinate id ranges, the data directory (mode 0700, owned by `kronik`) and the
master key (mode 0600, root-only; the unit passes it to the daemon as a systemd
credential), installs and starts `kronik.service` and the one-shot
`kronik-userns.service` that pins the daemon's user namespace, and then checks
the running service's identity, capabilities and namespace. The unit starts the
daemon as `kronik serve --rootless`. The API socket is open to the group
`kronik`, and the audit trail records true host caller uids. `--rootless` names
this service explicitly. A host that lacks what the nonroot service needs
(systemd 255 or newer, cgroup v2, user namespaces) stops with an error that
names `--root`; it never gets the root service by itself. `--root` installs the
root service of v0.1 to v0.4 instead, the default before 0.7.0: it writes the
configuration file, creates the `kronik` group, the data directory (mode 0700)
and the master key (mode 0600), and installs and starts `kronik.service`, the
unit of v0.4.1 with the file `--config` names in its `ExecStart` and
`ExecStopPost` (the default `/etc/kronik/kronik.toml` renders the unit
unchanged; a host that v0.4.1 set up is left as it is; v0.4.0's unit differs in
one comment line, which a rerun rewrites). An existing installation of the other
kind is refused with `ROOTLESS_UNAVAILABLE`, before anything changes, so a root
installation is rerun with `--root`; the operations guide says how to move
one. With `--root`, a data directory that another user owns is given to root,
with a warning, and `--init` stops with `BAD_REQUEST` while anything directly
in it belongs to another user
([why](../guides/security.md#who-owns-the-data-directory)). With `--domain`
the file asks for a TLS certificate
by ACME for those names (`--acme-email` receives the CA's notices); without it
the gateway serves plain HTTP on port 80. `--master-key-file` selects the key
file for both the key step and the nonroot unit's credential; the root service
reads `[keys] master_key_file` from the configuration, so with `--root` the
flag must name the file the configuration already names (otherwise the key
step and the daemon would use two different keys, and `--init` refuses it).
For either service, `--init` resolves a relative `--config` against the
current working directory and uses the absolute path in the plan, the unit
and the checks after startup.
Both units name the directories that the configuration puts outside their
own (`/run/kronik`, `/var/log/kronik` and the data directory): another data
directory with `ReadWritePaths=`, and the directory of `server.api_socket`
and `[foreign] run_dir` with `RuntimeDirectory=` below `/run` and
`ReadWritePaths=` elsewhere. `--init` stops with `BAD_REQUEST`, before it
changes anything, at such a directory outside `/run` that does not exist, and
at one below `/run` that exists and does not belong to the group `kronik`
([ADR 0210](../adr/0210-init-makes-configured-directories-writable.md)).
The units quote a path with a space and write `%` as `%%`, and `$` as `$$`
in a command's arguments, so systemd reads the binary's, the
configuration's and these directories' paths as they are. systemd does not
start a unit with a quote, a backslash or a control character in such a
path, or with a space in the nonroot unit's master key file path; `--init`
stops with `BAD_REQUEST` at those, before it changes anything.
Each step checks the host
first, so running it again changes nothing, and `--dry-run` prints the plan, as
`{dry_run, mode, steps}` with `--json`. A configuration that either unit's
sandbox hides (the `--config` row above) is written and installed as asked, but
first a warning on stderr, also with `--dry-run` and `--json`, names it and the
hidden directory. A run that installs ends by running
`kronik doctor` against the running service: a failed check fails the install,
and the warnings it printed are repeated at the end of the output, with their
hints (`warnings`, a list of `{check, message, hint}`, in the JSON). A warning is
not a failure, and nothing in the install proves that sandboxes work: the first
foreign actor you add is the real proof.

## kronik doctor

`kronik doctor [--config <PATH>] [--rootless]`

Checks what this host can run (M6): the configuration file, the kernel,
gVisor's `runsc`, KVM, cgroups, whether it runs as root, and for foreign
actors `runc`, network namespaces, the run directory, `CAP_SETUID` and a
sandbox. It also checks the data directory's owner and free disk, clock
synchronization, the TLS certificate, shipping, the master key's source
and whether the open-file limit leaves room for `[connections] max_open`.
From a daemon that answers on the API socket it checks export streams,
secret backends, whether an open turn keeps the log past `[retention] history`
and whether shipping has fallen behind.
Each check passes, warns or fails. A failure
includes a catalog code and a hint; a pass or a warning may omit a hint.
The checks of what only foreign actors need warn rather than fail, unless
the configuration asks for what is missing (`platform = "kvm"`); the
[operations guide](../guides/operations.md#kronik-doctor) lists them all.
Where a microVM tool bundle is installed and the root service runs, `microvm`
warns when the daemon has no delegated cgroup leaf and prints the drop-in
that adds it.
With `--rootless` (M21) it also checks what the nonroot service needs
(`userns`, `uid_view`, `subid`, `pin` and `delegate`) and runs the network
namespace and sandbox checks under the service's identity: as root it first
becomes the `kronik` user, with the unit's supplementary groups (the
user's memberships and the unit's `SupplementaryGroups=`, for example the
group of `/dev/kvm`), and when it cannot, those two checks say that they
are not proven instead of counting a root smoke as proof for the service.
`sudo kronik doctor --rootless` checks `key_source` before that change of
user. A key loaded as root or reported by the running daemon does not
prove that `kronik` can read the [KMS credentials](../guides/operations.md#kms-sources)
on startup.
The exit code is 1 when a check fails, so a provisioning script can stop on
it; `--json` gives the report as data.

On this host there is no configuration file and no daemon. The four checks
that need the daemon (`export`, `secrets`, `retention` and `ship_lag`) say
`not checked` and count as passes.

```text
$ kronik doctor
  pass  config  no configuration file: the defaults apply
                hint: kronik serve --init writes /etc/kronik/kronik.toml
  pass  kernel  Linux 6.12.122+deb13-cloud-amd64
  pass  runsc   /usr/local/bin/runsc release-20261019.0
  warn  kvm     /dev/kvm: No such file or directory (os error 2); gVisor's platform systrap only, and no isolation microvm (KVM_UNAVAILABLE)
                hint: fine for most hosts: foreign actors use gVisor with systrap without KVM; only isolation microvm needs it
  pass  cgroup  cgroup v2 with cpu, memory and pids
  pass  root    running as root, as the daemon does in v0.1
  pass  runc    /usr/sbin/runc: isolation trusted is available
  pass  netns   network namespaces with only lo can be created
  pass  run_dir /run/kronik is usable for sandbox state
  pass  caps    this process has CAP_SETUID, which runsc needs
  pass  sandbox runsc --platform=systrap runs a sandbox
  pass  data_dir /var/lib/kronik belongs to root
  pass  disk    135.9 GiB free for /var/lib/kronik
  pass  clock   synchronized by NTP
  pass  tls     TLS is off: the gateway serves plain HTTP
  pass  ship    shipping is off
  pass  export  no daemon on /run/kronik/api.sock: not checked
  pass  key_source file: not initialized yet
  pass  secrets no daemon on /run/kronik/api.sock: not checked
  pass  retention no daemon on /run/kronik/api.sock: not checked
  pass  ship_lag no daemon on /run/kronik/api.sock: not checked
  pass  connections room for [connections] max_open = 4096 under 524288 open files
21 passed, 1 warnings, 0 failed
```

## kronik restore

`kronik restore --from <URL> [--endpoint <URL>] [--data-dir <DIR>] [--config <PATH>] [--master-key-file <PATH>] [--allow-missing-keys | --without-keystore] [--allow-missing-blobs] [--branch main] [--force] [--dry-run]`

Restores a data directory from object storage (M6). Offline: the daemon
must not be running on the directory, and the command does not talk to
one. A `cluster.json` selects [cluster recovery](../guides/operations.md#recovering-a-cluster).
Use the root of the cluster backup, not an individual shard. Both a dry run
and a restore require the independent key and verify the whole set. The
`cluster` report gives the old `cluster_id`, `uncertain_roots` count and
one row per shard: `shard`, `shipped_lsn`, `age_ms`, `restored_lsn` and
the number of records `trimmed`. A missing shard or unverifiable cut
fails the command. Cluster recovery requires empty storage, `main`, and
no overrides to force replacement or allow missing dependencies.

`--branch` defaults to `main`. Give a single directory name, not a path,
`.` or `..`. Restore rejects an invalid name with `BAD_REQUEST` before
opening the bucket or changing the data directory, even with `--force`
or `--dry-run`.

For a single shard, the command downloads the newest snapshot the bucket's log reaches, every
remote segment and the deployed components, checks the snapshot against
its manifest, and installs it. `kronik serve` then applies the log from
the snapshot's LSN.

A bucket can hold a snapshot newer than its newest segment: a shipping
round reads the segments, the node then applies records and takes the
snapshot it uploads in that round, and the source can be lost before the
next round uploads the segments holding them. Restore measures the log
first and reports its end as `Log last LSN` (`log_last_lsn`). It lists
snapshot directories beyond that LSN under `Skipped` (`snapshots_skipped`
in the JSON) without fetching their manifests or files. A skipped
snapshot means that the bucket is incomplete. The
[operations guide](../guides/operations.md#shipping-to-object-storage) says
what to do. When no snapshot in the bucket is
reached, restore exits non-zero and writes nothing: the bucket has lost
segment objects, and another snapshot does not bring them back. It does the
same when a segment does not start right after the one before it, and names
the LSN it starts at and the one expected. The restored directory is always
one `kronik serve` starts.

For a single shard, `--dry-run` checks that the bucket can be listed and writes nothing: a
`file://` directory that does not exist is refused, not created. It reads no
manifest, so it does not choose a snapshot; the restore chooses one by the
rule above.

It writes no log record, so it takes no `--reason`. The master key is never
in the bucket. Put it in place before restoring, where `kronik serve` will
look for it: `--master-key-file` (or `KRONIK_MASTER_KEY_FILE`), else
`[keys] master_key_file` in the configuration file, else
`<data-dir>/keys/master.key`; or set `KRONIK_MASTER_KEY`. Restore uses it
to install the bucket's newest privacy keystore backup, applies the
erasures the log records after it, and checks that the keystore holds the
key of every sealed value in the restored state and log. Everything is
downloaded, checked and written in `<data-dir>/.restore` first, so a check
that fails leaves the directory as it was:
- a backup in the bucket and the key missing or another one:
  `MASTER_KEY_MISSING` or `MASTER_KEY_MISMATCH`;
- a keystore backup larger than 4 GiB, or a KMS source's wrapped master
  key larger than 1 MiB, in an S3 bucket as in a `file://` one: `BAD_REQUEST`,
  before the object is read;
- a sealed value whose key no backup provides (or sealed values and no
  backup at all): `KEYSTORE_INCOMPLETE`;
- a blob that the snapshot's state or a restored record references and the
  bucket's `blobs/` lacks, or that fails its check (its header, size, body
  digest, frames and identity; a subject's blob with its key from the
  installed keystore): `BLOB_MISSING`, naming it. `--allow-missing-blobs`
  installs anyway and lists them (`blobs.missing` in the JSON); the node
  then reads them as `BLOB_MISSING`. A blob of an erased subject is not
  downloaded;
- a damaged bucket copy: an object whose zstd frame does not decode, a
  snapshot file that does not match the manifest or decodes to more than
  the size it gives, a manifest that names a path that is not a plain
  relative path below the snapshot, a component whose content does not
  match its name, a segment object whose name is not the log's
  `<20 digits>.seg.zst`, a segment that decodes to more than 4 GiB, or a
  segment that does not decode, among them a segment below the highest one
  with bytes after its last record: `STORAGE_CORRUPT`. The data directory
  was not touched, so a node that served it before can be started again.

A snapshot file is written into `.restore` as its object decodes, and never
past the size its manifest gives, so a `state.db` larger than memory
restores. A segment is held in memory while its records are checked: a
segment closes at `[log] segment_max_mb` and the batch that crossed it, far
below the 4 GiB cap with the default of 64 MiB.

Run as root against a nonroot installation (a data directory owned by the
`kronik` user, M21), restore first does what only root can do, since only
root may read a root-only key source: it reads the master key, the credentials
of an S3 remote and the keystore backup. Then it gives up root, for good, and
finishes as the directory's owner: the downloads, the checks of the
directory's own stores and the install. The key material stays in protected
memory across the drop; as root it writes nothing and reads in the directory
only the key file and the envelope of a KMS source, by name, and no file in
the directory is owned by root. The remote is read by the owner after that, so a
`file://` target must be readable by the `kronik` user; the credentials of an
S3 remote are read once, by root and before the drop (a token file may be
root-only), and cannot be refreshed, so temporary credentials must last as
long as the restore takes (a restore that
outlives them stops with the provider's answer and installs nothing). The
owner checks the directory's stores on copies in `$TMPDIR`, so a `TMPDIR`
that only root can write fails the restore after the root phase, with nothing
installed. `--dry-run` as root asks the remote as root: it opens a
`file://` target by descriptor, as the root phase does, without following a
link or creating the directory, so it cannot tell whether the owner can read
it; the real run says so before it writes anything. Against a root-owned directory, or as the owning user, it
works as before. It refuses
a directory owned by anyone else, and a missing directory when a Kronik user
namespace is pinned.

Then the result is moved into place with renames. Each staged file is
fsynced before it is renamed, and the destination directory is fsynced
after, so a power loss after restore returns keeps the bytes. The previous
`state.db` is not removed until the new file's bytes and its directory
entry are durable. A failure before those fsyncs leaves that previous
file, not a short replacement. The secret store is the snapshot's: a
snapshot without one removes the directory's `keys/secrets.db`. The
branch's snapshots are the ones restore downloaded: `--force` removes every
snapshot the directory held before (#1630). The
`keys/` directory and the restore marker are durable before the new
`state.db` is the name a reader opens. An interrupt after the log has
moved and before that replacement leaves the previous `state.db` beside
the new log: do not start the daemon on that directory; run the restore
again with `--force`. A directory that had no `state.db`, interrupted
before the new file is in place, still has none: run it again without
`--force`. An I/O error's hint says whether the restore had replaced
anything: before the new log takes its name, the directory can be started
as it was; after it, do not start it; and when a tree it moved aside could
not be put back, that tree is in `<data-dir>/.restore/previous`, which the
next restore puts back first.

Restoring `main` sets aside existing local forks, previews, proposals and
diffs in a new private `<data-dir>/pre-restore-forks-<number>/`. The command
prints its path on stderr, including with `--json`. They are not loaded
against the recovered history. To leave the previous installation untouched,
restore into an empty `--data-dir` instead of using `--force`.

When the source node is gone and its newest backup lacks a subject's key
(it ships within a minute of a new subject's first value),
`--allow-missing-keys` installs that backup anyway: only the listed
subjects' sealed values stay unreadable, and the JSON's `keys_missing`
names them. `--without-keystore` installs no backup at all, which drops
**every** subject's key: every sealed value stays unreadable, and a
forced restore removes the keystore (`keys/keystore.db`, with its WAL)
that the directory had. After either, `kronik integrity` lists the
subjects (a token without `pii:read` gets only how many) and exits 1. The JSON's `keystore` says `installed`,
`none_in_bucket` or `skipped`. `none_in_bucket` means that `keystore/`
listed and held no backup: a listing that fails (a permission, I/O or
store error) fails the restore with that error, in every mode, and nothing
is written.

`--from` is `s3://bucket/prefix` or `file:///path`. Credentials and region
come from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`AWS_SESSION_TOKEN` and `AWS_REGION` (default `us-east-1`). `--endpoint` is
an S3-compatible server. The data directory is `--data-dir`,
else `server.data_dir` in the configuration file, else `/var/lib/kronik`.
An existing `state.db` is refused unless `--force`. `--dry-run` checks the
URL and that the bucket answers, prints the plan, and writes nothing to
the data directory. It does not download the snapshot, so it does not name
the snapshot's LSN.

```text
$ kronik restore --from s3://my-bucket/kronik --endpoint http://127.0.0.1:9000 --data-dir /var/lib/kronik
Restored snapshot main-00000000000000000012 at lsn 12 into /var/lib/kronik
  State hash    b3:9f2c1a0e4b7d8c6a5e3f1d0c9b8a7061524332415069788a7b6c5d4e3f2a1b0
  Segments      2
  Log first LSN 1
  Log last LSN  12
  Components    1
  Keystore      installed with the master key, which serve will use too
Next     kronik serve --data-dir /var/lib/kronik
```

## kronik upgrade check

`kronik upgrade check [--window 6h] [--data-dir <DIR>] [--config <PATH>] [--master-key-file <PATH>] [--workers <N>] [--dry-run]`

Checks this binary against a data directory before it replaces the one
that is running (M6). Offline and read-only apart from the report: the
old daemon may keep running.

**On a [cluster member](../guides/operations.md#cluster-members)** of a
cluster of several shards, `kronik upgrade check` replays this member's
copy of every shard and writes one report for each: shard 0's as below, and
`<data-dir>/shards/<shard>/upgrade/<engine>.json` for the others
([ADR 0203](../adr/0203-each-shard-admits-an-engine-on-its-own-check.md)).
The text has one line for each shard, and `--json` has `shards`, with each
shard's report, beside the fields of shard 0; `passed` and `code` are of
all the shards. The command exits 0 only when no shard has a verified
difference, and the error names the shards that have one. A shard that has
no log on this member yet is listed (`shards_without_log`) and gets no
report. A shard's replay is of its own log: an input that an actor of
another shard sent starts from its recording and counts among the root
inputs, and a call to another shard gets its recorded answer. The reports
are local, not replicated, and each is of one shard and one log.
[`kronik upgrade roll`](#kronik-upgrade-roll) runs this check on each member
in turn.

When run as root against a nonroot installation, the check reads the key
as root and then drops to the directory's owner, who checks the directory's
stores against the key and opens its keystore, so the report is not owned
by root. It replays the last `--window` of logical
time (default `6h`) with this binary's engine and the same code hashes.
Fuel is not compared. Sealed values open with the directory's privacy
keystore and the same `[keys]` configuration as `serve`. Select the matching
configuration with `--config` (or `KRONIK_CONFIG`). File/env sources use
`--master-key-file`, `[keys] master_key_file`, `KRONIK_MASTER_KEY`, or
`<data-dir>/keys/master.key` as configured; a KMS source needs its matching
`master.wrapped`, provider key and credentials. Missing/mismatched material
is refused; KMS never falls back to an environment seed or raw key file.

A message that failed with `ACTOR_NOT_FOUND` because its kind was not
deployed counts as a turn. The check compares that failure even if the
kind was deployed later. It does not resend the dead letter.

A diff with no verified difference writes `<data-dir>/upgrade/<engine>.json`
and exits 0; differences of turns that met erased data do not count as
changes. A diff with a verified difference writes that report and
the diff next to it
(`<data-dir>/upgrade/<engine>.diff.json`) and exits 1 with
`ENGINE_UPGRADE_DIVERGED`. `--dry-run` runs the check and prints the
result, and writes neither file. A bad window or a data directory with no
log is `BAD_REQUEST`. A replayed turn that reads a blob whose file is not in
the blob store compares nothing: the check writes no report and exits 1 with
`BLOB_MISSING`, naming the blob. A damaged log or state is
`STORAGE_CORRUPT`, and a replay that lacks a recorded prerequisite answers
with that prerequisite's code. `--json` prints the report, and the diff
path when one was written, even when the command exits 1.

`--workers` (default: one per CPU, at most 16) replays that many root
inputs at once. The check's Wasm instance pool has room for 8 instances
per worker, at least 16, and at least `serve`'s default `--concurrency` on
the machine, because a replayed `call` keeps its caller's instance while
the callee runs. A replay that still finds the pool full compares nothing:
the check writes no report and exits 1 with `UNAVAILABLE` (`replay could
not run: ...`). Run it again, with fewer `--workers` if it persists. Before
v0.5.0 the pool had one instance per worker, so a check with one worker
reported any call in its window as `ENGINE_UPGRADE_DIVERGED`.

A turn whose recorded input was **erased** (`kronik privacy erase`, M8)
is unverifiable, not divergent, and so is every turn the erased data
reached: one whose input or state it shaped, one that read a state value
or SQL rows the erasure removed before production's own erasure did, and
a production turn missing below an unverifiable one (ADR 0109). The
replay serves their effects from the recording, reports `N turns
unverifiable: erased` (the report's `unverifiable` field, also in
`--json`), and passes when nothing else differs. Any other difference
still exits 1, so a check that fails after an erasure has found a real
change or a recording that cannot be read.
Reports written by older binaries lack the field; the report schema stays
`kronik.upgrade-check/v1`.

The check also asks the question `kronik serve` asks of the data directory
before it opens anything: whether the log that retention kept reaches
`state.db` and every actor database (an actor database says where that
actor's last change was, so an idle SQL actor can be behind a log that was
compacted past it). When a snapshot repairs that, the check passes and prints
a note on stderr, also with `--json`, that the first start installs that
snapshot. When none does, it exits 1 with `STORAGE_CORRUPT` and the message
`kronik serve` would stop with. An actor database a running daemon holds is
read without taking that lock or waiting for it, and counts in the same way.
If it cannot be read, the check does not pass: it exits 1 with
`STORAGE_CORRUPT` rather than treating the database as current.

A Wasmtime patch also changes the recorded engine identity: 50.0.0 to
50.0.1 still requires this check, with no verified difference in both
replay modes. On a single node the new daemon refuses the old directory
until the exact pair has a passing report, then writes one `EngineUpgrade`
before serving. On a cluster every shard's node does so with the report of
its own shard, when its member comes to lead it, and a member without that
report does not run the shard. The report names its shard and the record
it replayed through (`shard`, `checked_through_hash`), and the start
refuses one of another shard or another log. A report allows one change of
engines: the start refuses it once the log holds an engine change after
that record, so going back needs the old binary's own check.
Do not rewrite recorded engine metadata or relabel precompiled caches.

Right under the verdict, the check counts the turns it could not verify
because they met erased data (`unverifiable` in `--json`, always present). The
check passes when they are the only differences
([ADR 0109](../adr/0109-erased-input-is-unverifiable.md)): a passing check did
not verify them, so look at the diff when the count is not 0.

Historical v0.3.0 output, with the line v0.5.0 adds (the recorded versions
and hashes are unchanged):

```text
$ kronik upgrade check --window 6h --data-dir /var/lib/kronik
Upgrade check passed: kronik-0.1.0-dev+wasmtime-50.0.0 -> kronik-0.3.0+wasmtime-50.0.0, window 6h, fork lsn 7 through 95
  Unverifiable  0 turns (none met erased data)
  Root inputs   62
  Turns         63
  Diff          b3:6aff290d69f92f2a99a3236ce9d5a5285bbd527b1321dca03e212ffddc5adf6c
  Report        /var/lib/kronik/upgrade/kronik-0.3.0+wasmtime-50.0.0.json
Next     kronik serve --data-dir /var/lib/kronik
```

## kronik upgrade roll

`kronik upgrade roll --binary <PATH> --reason <REASON> [--window 6h] [--config <PATH>] [--dry-run]`

Changes every member of a cluster to the binary at `--binary`, one member at
a time (M19; [ADR 0212](../adr/0212-roll-an-engine-change-member-by-member.md)).
Run it as root on a member whose daemon runs. Copy the new binary to the
same path on every member's host first: the roll copies no binary.

The roll runs the host's part of each step with `sh` on this member's host
and with `ssh -o BatchMode=yes -- <host>` on the others. `<host>` is the host
of the address that the member advertises (`kronik cluster status`), so ssh
from this host to each other one must log in as root without a password and
know the host's key. Give it another user, port or key in ssh's own
configuration. Every member must run as `kronik.service`, which `kronik serve
--init` installs, from the binary that runs the roll, at the same path on
every host, and with its configuration at `--config`'s path. A relative
`--config` is taken from the directory the roll runs in, and every host is
given its absolute path.

Before it changes anything, the roll asks every member and every host. It
refuses with `UNAVAILABLE` when a member does not answer, or a shard has no
leader or a voter behind its leader, and it asks again for five seconds
first. It refuses with `BAD_REQUEST` when a member is drained or advertises
an address that a join refuses (see
[`kronik cluster init`](#kronik-cluster-init)), when a service runs another
binary than this one or a daemon another engine than its binary's, when the
binaries at `--binary` are not all of one engine, or
when the members that do not run that engine run more than one other. A
member that runs the new engine already is skipped, so a roll that stopped
can be run again. When every member runs it, the roll has nothing to do and
succeeds. A host that does not answer, has no binary at `--binary` or has
no running `kronik.service` is `BAD_REQUEST` and names the member.

The members go in the order of their ids, the leader of shard 0 last. For
each member, the roll:

1. drains it, as [`kronik node drain`](#kronik-node-drain) does, with the
   roll's reason;
2. runs `<PATH> --json upgrade check --window <WINDOW> --config <CONFIG>` on
   its host ([`kronik upgrade check`](#kronik-upgrade-check)), which must
   exit 0 and pass for every shard. The reports stay on that host;
3. switches it: copies its binary to `<binary>.before-roll`, stops
   `kronik.service`, installs `--binary` in its place, and starts the
   service;
4. checks its health while it is drained;
5. ends its drain;
6. checks its health again.

A health check passes when, five seconds in a row, every member answers,
the member's daemon runs the new engine, every member knows whether it is
drained, a drained member leads no shard, and every shard has a leader with
every voter caught up. It fails after three minutes, saying what was wrong
last. The next member begins only once the member before it is healthy with
its drain ended.

When a step fails, no other member is switched, and the roll rolls back with
the binary it kept at `<binary>.before-roll`. If a member that the roll
switched had its drain ended, every member still on the old engine first
runs that binary's own check, so that it can lead the shards that switched
engines. The member that failed has its drain ended if the roll had not
switched it. Then each member that the roll switched, the last first, is
drained, checked with the kept binary, switched back, found healthy, and has
its drain ended. The command then exits 1 with the code of the failure that
stopped it, for example `ENGINE_UPGRADE_DIVERGED` from a check, and the hint
says that the roll was rolled back. When a step of the rollback fails too,
the rollback stops there. The error names both failures. The hint and
`members[].engine` in JSON report `unverified` for a member whose switch
was attempted but not confirmed by a passing health check. Neither the old
nor the intended engine is then known to be running. Keep the member
drained. If its service is down, restore it with a checked binary first.
Run `kronik cluster status` on that host and read `engine_version` in its
own row (`member_id` equal to `local_member_id`). See [Cluster
members](../guides/operations.md#cluster-members) before ending the drain.
Once all members are healthy and no drains remain, check which members
would still change before retrying:

```sh
kronik upgrade roll --binary /opt/kronik-0.8.0 --reason "resume after recovery" --dry-run
```

The text has one line for each step as it ends:

```text
member 2: drain: drained; it handed over shards 2, 5, 8, 11, 14
member 2: check: `kronik upgrade check` passed for 16 shards: 412 turns replayed
member 2: switch: /usr/local/bin/kronik is kronik-0.8.0+wasmtime-51.0.0, and the service started
member 2: health check: healthy on kronik-0.8.0+wasmtime-51.0.0: every shard has a leader and every voter has caught up
member 2: end of the drain: its drain ended
member 2: health check: healthy on kronik-0.8.0+wasmtime-51.0.0: every shard has a leader and every voter has caught up
...
Every member of cluster 5a1c0e7d93b2f4a8 runs kronik-0.8.0+wasmtime-51.0.0 (members 2, 3, 1, in that order). The old binary is kept at /usr/local/bin/kronik.before-roll on each member's host that the roll switched.
```

`--dry-run` makes the same checks, prints the plan, and changes nothing:

```text
Dry run: members 2, 3, 1 of cluster 5a1c0e7d93b2f4a8 would change from kronik-0.7.0+wasmtime-50.0.5 to kronik-0.8.0+wasmtime-51.0.0, one at a time:
  member 2 (192.0.2.2): leads shards 2, 5, 8, 11, 14
  member 3 (192.0.2.3): leads shards 3, 6, 9, 12, 15
  member 1 (local): leads shards 0-1, 4, 7, 10, 13
For each: `kronik node drain`, `kronik upgrade check` with /opt/kronik-0.8.0, the switch of /usr/local/bin/kronik (kept as /usr/local/bin/kronik.before-roll), a health check, and the end of the drain.
Nothing was written.
```

With `--json`, a refusal before the roll starts prints a standalone
[`Error`](json.md#error) with `error.code`. Once the roll starts, read
[`RollOutput`](json.md#rolloutput) by `outcome`: `planned` for a dry run,
`completed` on success, `rolled_back` if a step failed but rollback succeeded,
or `stopped` if rollback failed too. Both failure outcomes exit 1. Each
failure embeds a complete `Error`: read `error.error.code` for the step and
`rollback_error.error.code` for the failed rollback. Use `steps` to see what
ran and `members` to see where each member was left.

### Failed rollout

Here member 2 failed its check before switching binaries. The rollback
could not end its drain. The command exited 1 with this result (formatted
for readability):

```json
{
  "dry_run": false,
  "cluster_id": "5a1c0e7d93b2f4a8",
  "from_engine": "kronik-0.7.0+wasmtime-50.0.5",
  "to_engine": "kronik-0.8.0+wasmtime-51.0.0",
  "binary": "/opt/kronik-0.8.0",
  "installed": "/usr/local/bin/kronik",
  "outcome": "stopped",
  "members": [
    {"member_id":2,"host":"192.0.2.2","engine_before":"kronik-0.7.0+wasmtime-50.0.5","engine":"kronik-0.7.0+wasmtime-50.0.5","drained":true,"led_shards":[1]},
    {"member_id":3,"host":"192.0.2.3","engine_before":"kronik-0.7.0+wasmtime-50.0.5","engine":"kronik-0.7.0+wasmtime-50.0.5","drained":false,"led_shards":[2]},
    {"member_id":1,"host":"local","engine_before":"kronik-0.7.0+wasmtime-50.0.5","engine":"kronik-0.7.0+wasmtime-50.0.5","drained":false,"led_shards":[0]}
  ],
  "steps": [
    {"member_id":2,"action":"drain","rollback":false,"ok":true,"detail":"drained; it handed over shard 1"},
    {"member_id":2,"action":"check","rollback":false,"ok":false,"detail":"ENGINE_UPGRADE_DIVERGED: `kronik upgrade check` with kronik-0.8.0+wasmtime-51.0.0 found a behavior change on shard 1"},
    {"member_id":2,"action":"undrain","rollback":true,"ok":false,"detail":"UNAVAILABLE: shard 0, which records drains, has no leader"}
  ],
  "error": {"error": {
    "code": "ENGINE_UPGRADE_DIVERGED",
    "message": "`kronik upgrade check` with kronik-0.8.0+wasmtime-51.0.0 found a behavior change on shard 1",
    "hint": "The diff is on the member's host, next to the report. Keep the old binary, and report the diff.",
    "docs": "kronik explain ENGINE_UPGRADE_DIVERGED"
  }},
  "rollback_error": {"error": {
    "code": "UNAVAILABLE",
    "message": "shard 0, which records drains, has no leader",
    "hint": "It needs a majority of its voters: start the members that are away. Then run the command again. Nothing was written.",
    "docs": "kronik explain UNAVAILABLE"
  }}
}
```

## kronik cluster init

`kronik cluster init --advertise <HOST:PORT> --reason <REASON> [--listen <ADDR:PORT>] [--gateway <HOST:PORT>] [--zone <ZONE>] [--shards <N>] [--config <PATH>] [--dry-run]`

Makes this node the first member of a new cluster (M16:
[docs/design/m16-cluster.md](../design/m16-cluster.md)). The daemon must be
stopped: the command takes the data directory's lock. The node's log becomes
shard 0's log as it is, with its history; nothing is rewritten. It writes
`<data>/cluster/`: the cluster's CA, this member's certificate (member 1),
the key that signs join tokens and every shard's Raft state. `--listen`
(default `0.0.0.0:7480`) is where the member listens for the others,
`--advertise` where they reach it, and `--gateway` where the others forward
gateway requests while this member leads (default: the advertised host and
the gateway's port). `--advertise` is host:port, the host a DNS name of
ASCII letters, digits, hyphens, dots and underscores that does not begin
with a hyphen or a dot, an IPv4 address, or an IPv6 address in brackets:
`kronik upgrade roll` gives the host to `ssh`. `--shards` (default 256, 1
to 4096) is the number of shards, fixed for the cluster's life: actors are
placed by a hash of `kind/key`, and the actors the node has so far stay on
shard 0 with their history (ADR 0171). A cluster of more than one shard
refuses deployment watches with `NOT_IMPLEMENTED`.

`--zone` records this member's failure zone in `labels.zone`. Use 1 to 63
lowercase ASCII letters, digits or hyphens, with no leading or trailing
hyphen. With at least three distinct zones among members that have not
left, each shard, including shard 0, selects three voters in different
zones. Other members keep copies as learners. With fewer zones, all members
are eligible to vote and there is no three-zone guarantee. See
[Placing voters across failure zones](../guides/operations.md#placing-voters-across-failure-zones).

It appends member 1's record to the node's log, with the reason and
`unix:uid=<n>` of the user who ran the command (with more than one shard,
after the shard count and the actors that stay on shard 0), so `kronik audit`
shows a `cluster.init` line. `--dry-run` checks what the command checks (the
daemon is stopped, the node is not a member yet, the addresses, and with
more than one shard the start of the log) and prints the plan: the shards,
member 1's addresses, how many actors stay on shard 0, the files it would
write and the records it would append. It writes nothing, not even the data
directory. Run as root over the nonroot service's data directory, the dry run
gives up root for its owner before it locks or reads that directory, as the
command does, and it opens a log segment only if it is a regular file with one
link and at most 4 GiB, without following a link or waiting on a FIFO, as
`kronik audit verify` does; anything else in a segment's place fails it:

```text
Dry run: would make /var/lib/kronik the first member of a new cluster of 256 shards
member 1  advertise 192.0.2.1:7480, listen 192.0.2.1:7480, gateway 192.0.2.1:80
actors    3 stay on shard 0
files     /var/lib/kronik/cluster/: ca.pem, ca.key, node.pem, node.key, cluster.key, shard-0.state to shard-255.state, members, member.json
records   ClusterShards (256 shards), ClusterPinned (3 actors in 1 record), ClusterMember (member 1, with this reason), appended to /var/lib/kronik/branches/main/log
Nothing was written.
```

With `--shards` above 1, and so by default, the command refuses a node whose
retention has deleted the start of its log (ADR 0179): the actors that stay on
shard 0 and the configuration that the other shards copy are read from it. It
exits 1 with `BAD_REQUEST`, and changes nothing in the node: it goes on as a
single node, or becomes a cluster with `--shards 1`.

```text
error: BAD_REQUEST: this node's log starts at lsn 34: retention deleted the records that a cluster of several shards needs of its actors and configuration; use --shards 1
hint:  Use `--shards 1`, or restore a log that still starts at lsn 1. Nothing was written.
docs:  kronik explain BAD_REQUEST
```

Start the daemon afterwards; it leads shard 0, and the shards spread over
the members as they join.

```sh
kronik cluster init --config /etc/kronik/kronik.toml --advertise 192.0.2.1:7480 --listen 192.0.2.1:7480 --reason "first member" --dry-run
kronik cluster init --config /etc/kronik/kronik.toml --advertise 192.0.2.1:7480 --listen 192.0.2.1:7480 --reason "first member"
```

## kronik cluster token

`kronik cluster token [--ttl-minutes 60] [--config <PATH>]`

Prints a token that one node joins the cluster with: the cluster's id, this
member's address, the SHA-256 of the cluster's CA and an expiry, signed with
the cluster's token key. `--ttl-minutes` (default 60, 1 to 525600, a year)
is how long the token is valid; a value outside that range is an invalid
argument (exit 2), and no token is printed. Anyone with the token can join
until it expires, and a member receives the cluster's keys, so treat it as a
secret.

```sh
kronik cluster token --config /etc/kronik/kronik.toml
```

## kronik cluster join

`kronik cluster join --advertise <HOST:PORT> --reason <REASON> [--listen <ADDR:PORT>] [--gateway <HOST:PORT>] [--zone <ZONE>] [--config <PATH>] [--dry-run] <TOKEN>`

Joins a cluster with a token. The daemon must be stopped and the data
directory must hold no log. The command checks the cluster's CA against the
token, asks the leader for a member id and a certificate, and writes
`<data>/cluster/`, and the cluster's master key to `[keys] master_key_file`
when that file does not exist yet (a different key there is refused). Start
the daemon afterwards: the member catches up as a learner on each shard
and becomes a voter only where selected. `--advertise` and `--zone` have the
same rules as on [init](#kronik-cluster-init), and the leader refuses a
join at another address with `BAD_REQUEST`. Both dry runs show the zone when
supplied. Nodes can join at the same time, with one token or with
several: the leader takes one join at a time, and each address gets a member
id of its own. A join at an address still in use is refused, even if the
member is down. If an interrupted join left no usable identity, retire its
id with `cluster leave --lost` before retrying. The record that adds the
member keeps the reason and `unix:uid=<n>` of the user who ran the
command (`cluster.join` in `kronik audit`).

The command follows redirects to a new leader of shard 0 immediately. If a
member knows no leader or names itself but is not ready, `join` reports the
wait on standard error and asks again once a second. After about three
minutes without a ready leader it fails with `UNAVAILABLE`. Check `kronik
cluster status` on a member and retry with a valid token once a majority of
shard 0's voters can elect a leader.

`--dry-run` checks the token's form and expiry, that the data directory holds
no log, and that `[keys] master_key_file` is set, then makes a TLS handshake
with the member in the token against the token's CA. It does not ask the
leader to add the member, so the token stays unused, and it writes nothing. A
member it cannot reach is `UNAVAILABLE`:

```text
Dry run: would join cluster 5a1c0e7d93b2f4a8 through 192.0.2.1:7480, which answered with the token's CA
token     valid for 59 more minutes; not used
member    advertise 192.0.2.2:7480, listen 192.0.2.2:7480, gateway 192.0.2.2:80
data      /var/lib/kronik holds no log
key       the cluster's master key would be written to /etc/kronik/master.key
Nothing was written.
```

```sh
kronik cluster join --config /etc/kronik/kronik.toml --advertise 192.0.2.2:7480 --listen 192.0.2.2:7480 --reason "second member" "$TOKEN"
```

## kronik cluster status

`kronik cluster status [--config <PATH>] [--json]`

Prints this member's view of the cluster as JSON, the shape of
`GET /v1/cluster/status` ([cluster-status.schema.json](cluster-status.schema.json)):
the reporting member (`local_member_id`), the configuration epoch every
shard has (`configuration_epoch`) and one being copied (`active_barrier`),
and the members with their addresses. Each entry in `shards[]` names the
`shard_id` and `leader_member_id`. Its `local` object gives this replica's
`term`, `commit_index`, `applied_index`, `persisted_index`, `voters` and
`learners`. Only the reporting member's own row in `members[]` has its
engine, clock, free disk (`free_disk_bytes`), observation age and hosted
`groups`: in another member's row they are null and `groups` is empty,
because this member does not observe them. Run the command on that member
for its view. The command asks the local member over the cluster port with
the member's certificate, so it works on followers too. With `--json` the
same object is one line, and a failure is the error JSON on stdout. Without
`--json`, a failure is the error text on standard error, with a code and a
hint. If the daemon is not reachable, that error is `UNAVAILABLE` and names
the address.

With multi-shard shipping enabled, `backup.shards[]` lists the published
`term`, first retained `first_lsn`, `shipped_lsn`, age in milliseconds (`age_ms`) and any `error` per
`shard`. The CLI checks the bucket selected by `--config`; the API checks
the running member's bucket. `inventory_complete` means the listed objects
are present, not that they decrypt or that the cut needs no trimming. Run
`restore --dry-run` with the independent master key to check recovery.

With zone labels, the command warns on stderr if there are fewer than
three zones or this member cannot yet confirm three voters in three zones
on every shard. `--json` suppresses these warnings. Check that
`local.configuration_index <= local.commit_index` on each shard's leader,
then look up its three `local.voters` by `members[].member_id` and compare
`labels.zone`. A leader alone does not show placement. A permanent learner
on shard 0 can be `ACTIVE`; the phase does not prove catch-up.

For a [lost disk](../guides/operations.md#replacing-a-lost-disk),
`metadata.leader_member_id` names the leader of shard 0. On that leader,
look up `live` in `members[]` by `member_id`, not `advertise`: the old id
stays with `persisted_phase: REMOVED` even when a replacement uses the same
address. `live: false` does not prove that the member is fenced.
`metadata_lag` covers shard 0 only.

Check each shard on its own leader (`local.role: LEADER` in `shards[]`).
Only there does `local.backfilling` show a snapshot transfer. Wait for the
replacement in `local.voters` or, where not selected, `local.learners`,
`local.commit_index` at least `local.configuration_index` and
`under_replicated: false`. That flag covers voters only. A follower reports
`null`, which does not confirm recovery.

```sh
kronik cluster status --config /etc/kronik/kronik.toml
```

## kronik cluster leave

`kronik cluster leave --reason <REASON> [--lost <MEMBER_ID>] [--config <PATH>] [--dry-run]`

With `--lost`, retire a different member whose disk was lost or rolled
back. **Fence it first**. Never restart it on the old disk. Run on the
leader of shard 0 with a surviving majority on every shard. A recently
active member is refused. `--dry-run` prints the id and the shards this
member sees it in. After every shard confirms removal, join the replacement
from an empty directory for a fresh id. See [Replacing a lost disk](../guides/operations.md#replacing-a-lost-disk).

Without `--lost`, the command takes this member out of the cluster. Keep
its daemon running. The leader of shard 0 marks the member removed, then the member hands each shard it leads
to an active voter that has caught up and is staying in the cluster. If
several members leave together and no such voter is ready, the leader
can still remove other departing members. A sole voter adds a learner if
needed and promotes one that has caught up. Keep the joining member's daemon
running so it can catch up. Each shard's leader takes the departing member
out of the group. The command waits up to three minutes for this, printing
what it is waiting for, then tells you to stop the daemon. A shard has the
member until the configuration that takes it out has committed: a leader
shows that configuration in `voters` and `learners` once it has appended it,
and `configuration_index` in `kronik cluster status` is its index, which
`commit_index` reaches when a majority of the new voters holds it. After the daemon
has answered once, a restart while it hands over shard 0 does not fail the
command: it keeps asking and says that it is waiting for the daemon to come
back. If the daemon has not answered once, the command fails within a few
seconds with `UNAVAILABLE` and names the address it could not reach, instead
of waiting out the three minutes. The data directory keeps the cluster's data
up to then; it does not run as a node of its own. The command takes no
`--json` (exit 2). A failure is the error text: a code, the message and a
hint. The record that marks the member removed keeps the reason and
`unix:uid=<n>` of the user who ran the command (`cluster.leave` in `kronik
audit`).

`--dry-run` asks the daemon for its status, as `kronik cluster status` does,
and prints the shards that have the member and the ones it leads, which it
would hand over first. It asks nothing to change:

```text
Dry run: member 3 would leave cluster 5a1c0e7d93b2f4a8: the leader of shard 0 would mark it removed, then it hands over the shards it leads and every shard takes it out
in        16 shards: 0-15
leads     5 shards, handed over first: 2, 5, 8, 11, 14
Nothing was written.
```

```sh
kronik cluster leave --config /etc/kronik/kronik.toml --reason "decommission" --dry-run
kronik cluster leave --config /etc/kronik/kronik.toml --reason "decommission"
```

For a member that comes back, use [kronik node drain](#kronik-node-drain).

## kronik node drain

`kronik node drain <MEMBER_ID> --reason <REASON> [--end] [--config <PATH>] [--dry-run]`

Moves all leadership off a member before its maintenance, such as a reboot
(M17; [ADR 0201](../adr/0201-drain-a-member-for-maintenance.md)). The member
keeps its id, its data and its vote. Run the command on any member whose
daemon runs; `<MEMBER_ID>` is the id in `kronik cluster status`.

The leader of shard 0 records that the member is drained, and the member then
hands each shard it leads to another member, shard 0 last. Losing shard 0
restarts its daemon, so it needs a service manager, as every member does. The
command prints what it waits for, and succeeds once the member leads no shard,
every shard has another leader, and every member that answers knows of the
drain. If that takes more than three minutes it fails with `UNAVAILABLE` and
says what holds it up. The drain stays then: run the command again to go on
waiting.

A drained member is given no shard until the drain ends, whether or not it
restarts. If other members fail, it can still be elected. It then leads the
shard until another member is ready to take it, which is better than a shard
without a leader.

**`--end`** ends the drain, and only that does: no restart, time or health
check ends it. Run it when the member is back and has caught up. From then on
the member may lead shards again: those that prefer it return within seconds,
one a second from each leader, and shard 0 stays where it is. A drain of a
drained member only waits for it, and an end of one that is not drained
succeeds: neither records anything.

The command refuses a drain with `UNAVAILABLE`, and writes nothing, when a
shard the member leads has nobody to take it over: another voter that answers,
follows the member, has caught up and is not drained itself. The error names
the shards and what is wrong with each other member. It also refuses while a
member that answers runs a version that does not know drains, because that
member could give the shards back. A member that does not answer and leads no
shard can be drained: it stays without shards when it returns. Without a leader
of shard 0 neither a drain nor its end can be recorded: both are refused, and
the error names the members that do not answer. An id that the cluster does not
have is `BAD_REQUEST`.

A drain moves leadership, not votes. Before you stop the member, check that
the others are live, because each shard needs a majority without it: one
of three voters may be away, and none of two. See [Maintenance of one
member](../guides/operations.md#maintenance-of-one-member).

`--dry-run` makes the same checks, prints the shards the member would hand
over, and writes nothing:

```text
Dry run: member 1 of cluster 5a1c0e7d93b2f4a8 would be drained: it would hand over shards 0, 3 and lead none until `kronik node drain 1 --end`.
Nothing was written.
```

With `--json`, the command prints one [`DrainOutput`](json.md#drainoutput) in
place of its text. `led_shards` has the shards the member led when the command
began:

```json
{"dry_run":false,"cluster_id":"5a1c0e7d93b2f4a8","member_id":1,"drained":true,"led_shards":[0,3]}
```

The records keep the reason and `unix:uid=<n>` of the user who ran the command
(`node.drain` and `node.drain.end` in `kronik audit`).

```sh
kronik node drain 1 --config /etc/kronik/kronik.toml --reason "kernel update" --dry-run
kronik node drain 1 --config /etc/kronik/kronik.toml --reason "kernel update"
kronik node drain 1 --config /etc/kronik/kronik.toml --reason "kernel updated" --end
```

## kronik init

`kronik init [--lang ts|rust|python|go] <NAME>`

Creates the directory `<NAME>` with an actor project in TypeScript (the
default), Rust, Python or Go: one actor type named `<NAME>`, with the route
`POST /<NAME>/{key}/increment`, and a test (`test/actor.test.ts`,
`tests/actor.rs`, `tests/test_actor.py` or `test/actor_test.go`). The SDK
and the WIT are copied from the binary into `vendor/kronik-sdk`, for Go into
`kronik-sdk` (Go reserves `vendor/` for its own vendoring; `go.mod` replaces
`kronik.dev/sdk` with it). A Python project is tested with `python3 -m
unittest discover -s tests`, a Go project with `go test ./test`; both test
and build with the pinned tools of `scripts/install-sdk-tools.sh` (from a
Kronik checkout), which the next steps name first. The name may have lowercase letters, digits and dashes
and starts with a letter; an existing directory must be empty. See
[Writing actors](https://github.com/G-man3207/Kronik/wiki/Writing-actors).

The generated `.gitignore` excludes `cloudflare.env`, `ship.env`,
`keys/master.key` and local `.env` files (including `.env.local` and
`.env.production`) at any depth. Use a name such as `.env.example`,
`.env.sample` or `.env.template` for a file of placeholders you want to
commit. Git ignore rules do not protect files Git already tracks.

```text
$ kronik init --lang ts billing
created billing/ with the actor type billing and the SDK in vendor/kronik-sdk
next:
  cd billing
  npm install
  npm test
  kronik build
  kronik deploy dist/billing.wasm --reason 'first deploy'
```

## kronik build

`kronik build [--dir <DIR>] [--force] [--entry <ENTRY>]`

Builds the project in `<DIR>` (default `.`) into `dist/<name>.wasm` and checks
the component's imports against the allowlist, failing with
`IMPORT_NOT_ALLOWED` as `kronik deploy` would. A TypeScript project (it has a
`package.json`; run `npm install` first) is type-checked with `tsc --noEmit`
and bundled by `jco componentize` on every build, including in the test
host. Kronik checks the effective compiler settings (including `extends`)
and the bundle (including imports outside the project) before reusing a
component. If the inputs are unchanged, it skips the Wasm build and keeps
the same code hash, unless you pass `--force`. `--entry` builds another
entry than `package.json`'s `kronik.entry` as a variant:
`--entry src/step2.ts` gives `dist/<name>-step2.wasm`.

For Rust, Kronik runs
`cargo build --release --target wasm32-wasip2 --package <name>` in `<DIR>`.
It builds the package defined in `<DIR>/Cargo.toml`, even if the workspace's
`default-members` excludes it. The same sources give the same component
wherever they are. Kronik copies the component to `dist/` from the target
directory selected by Cargo, including overrides in `.cargo/config.toml` or
`CARGO_TARGET_DIR`. If the Cargo workspace root
contains `Cargo.lock`, Kronik passes `--locked` so the build fails rather
than rewriting the lockfile. If there is no lockfile, Cargo creates one
on the first build.

A Python project (`pyproject.toml`) is built with componentize-py from the module in
`[tool.kronik] entry` (default `actor`, in `src/`), a Go project (`go.mod`)
with TinyGo from the package `.`; both are then composed with WASI-Virt's
adapter, which keeps the filesystem and sockets out of the component, and
keep the previous component when no input changed (ADR 0030). Both `build`
and the SDK test hosts pick up changes to helpers such as `src/target/helper.py`
or `target/helper.go` without `--force`. For Go, Kronik asks TinyGo which
packages and embedded files the entry uses for `wasip2`, including those
in the project, the SDK and sibling modules selected by `replace` or
`go.work`. `--entry step2` (Python) or
`--entry ./step2` (Go) builds a variant
`dist/<name>-step2.wasm`. Their tools come from `$KRONIK_SDK_TOOLS/bin`
(default `~/.cache/kronik/sdk-tools/bin`, `scripts/install-sdk-tools.sh`)
and must be the pinned versions. Progress goes to stderr. A TypeScript
build needs Node.js 22.20 or later on `PATH`, and checks for it before it
runs the toolchain.

```text
$ kronik build
building billing (TypeScript, @bytecodealliance/jco@1.39.0, @bytecodealliance/componentize-js@0.23.0, typescript@7.0.2)
  tsc --noEmit                                     0.1 s
  jco componentize                                 3.6 s
  imports: 18, all within the allowlist
dist/billing.wasm  b3:7ca3c84a00b3  13119624 bytes

$ kronik build
building billing (TypeScript, @bytecodealliance/jco@1.39.0, @bytecodealliance/componentize-js@0.23.0, typescript@7.0.2)
  tsc --noEmit                                     0.1 s
  jco componentize                                 0.4 s
  inputs unchanged since the last build (input sha256:f20db4c60316), kept the component
  imports: 18, all within the allowlist
dist/billing.wasm  b3:7ca3c84a00b3  13119624 bytes
```

## kronik deploy

`kronik deploy <WASM> --reason <REASON> [--dry-run]`

Deploys a component as a new actor type. A kind that already has history
needs `kronik propose` instead (`VERIFY_REQUIRED`). Deploying the code a kind
already runs changes nothing. After a deploy, the `curl` line shows the first
route using the gateway URL reported by `GET /v1/health`. With TLS this is
HTTPS on the first `[tls] domains` name, with the gateway port unless it is
443. Without TLS, a local client uses HTTP and reaches a wildcard listener
on loopback. With `--url` or `$KRONIK_URL`, the CLI omits `curl` for a
loopback gateway. It also omits `curl` if the daemon reports no URL, for
example when using a certificate from files without a configured domain.

For every capability that the manifest asks for and that has no grant yet,
the daemon warns, and `Next` starts with the exact `kronik grant` command;
asking for a capability grants nothing.

```text
$ kronik deploy counter.wasm --reason "first deploy" --dry-run
Dry run: counter b3:73c790c0997e (schema 0) can be deployed; nothing was written
  Routes        POST /counter/{key}/{op}
                GET /counter/{key}
  Capabilities  none
Next     kronik deploy counter.wasm --reason 'first deploy'

$ kronik deploy counter.wasm --reason "first deploy"
Deployed counter b3:73c790c0997e (schema 0) at lsn 1, epoch 1
  Routes        POST /counter/{key}/{op}
                GET /counter/{key}
  Capabilities  none
Next     curl -X POST 'http://127.0.0.1:8080/counter/<key>/<op>'
         kronik send counter/<key> <name> --reason "..."
         kronik history counter/<key>
```

With requested capabilities (a daemon on `127.0.0.1:18080`):

```text
$ kronik deploy webhook-relay.wasm --reason "relay webhooks"
Deployed webhook-relay b3:b38bc360a255 (schema 0) at lsn 12, epoch 6
  Routes        POST /hooks/{key}
                GET /hooks/{key}/{id}
  Capabilities  http:webhooks.example.com
                secret:relay-signing-key
  Warnings      capability http:webhooks.example.com is not granted
                capability secret:relay-signing-key is not granted
Next     kronik grant webhook-relay http:webhooks.example.com --reason '...'
         kronik grant webhook-relay secret:relay-signing-key --reason '...'
         curl -X POST 'http://127.0.0.1:18080/hooks/<key>'
         kronik send webhook-relay/<key> <name> --reason "..."
         kronik history webhook-relay/<key>
```

## kronik deployments list

`kronik deployments list`

Lists every deployment, oldest first: the epoch that names it, its LSN, its
cause (`deploy`, `promote` or `rollback`), the code it switches to, who made
it (`token:<name>`, or `unix:uid=<n>` on the socket without a token) and its
reason. `Next` offers to roll back the newest one.

```text
$ kronik deployments list
EPOCH  LSN  CAUSE   CODE                     BY             REASON
1      1    deploy  counter b3:bf34162595e6  token:release  first deploy
Next     kronik actors list
```

## kronik send

`kronik send <KIND/KEY> <NAME> [--text <TEXT> | --file <PATH>] [--content-type <TYPE>] [--fork <FORK>] --reason <REASON> [--dry-run]`

Sends an operator message to an actor and waits for its turn. The body is
`--text`, the bytes of `--file`, or empty. The content type defaults to
`text/plain` with `--text`, else the daemon's `application/octet-stream`. A
turn that fails exits with 1; its message is then a dead letter.

The reply and the error message show each secret value as `[secret:NAME]`,
as `kronik history` and a turn by id show them: a turn can echo a value from
its state that it never revealed. While the node cannot load its secret
values (`kronik secret backends` shows `false` in INVENTORY COMPLETE), the
command fails with `SECRET_UNAVAILABLE` after the turn has run, rather than
show the reply. `kronik history` shows the turn; do not send the message again.
A reply too large for a JSON response (128 MiB, which a reply reaches only
under a `message_bytes` limit raised far above its default) fails the command
the same way after the turn has run, with `INTERNAL` and the turn's id.

If the actor is on another shard, the daemon waits while the message has
not reached that shard's leader: the shard has no leader, the endpoint
does not lead it, or the leader cannot be connected to. A leader that loses
the shard before the message's turn began says so, and the daemon sends the
message to the next leader, unless it hears from that leader first. A leader
that refuses before queueing the turn returns that error, and the command does
not say the message may have run: `UNAUTHENTICATED` when the token it was sent
with was revoked by then, which that leader checks again (ADR 0186). If the
answer is lost after the message may have reached the leader, the command
says it may have run and does not send it again. Check `kronik history
<KIND/KEY>`: running `send` again creates a new message, even if the first
turn is still in progress.

```text
$ kronik send counter/a increment --reason "try it"
Turn main:3 committed on counter/a
  Reply         1
Next     kronik history counter/a
         kronik actors inspect counter/a

$ kronik send counter/a fail --reason "see a failure"
Turn main:6 failed on counter/a
  Error         TURN_FAILED: deliberate failure
  Dead letter   main:6: fix the cause, then resend it
Next     kronik dead-letters resend main:6 --reason "..."
         kronik explain TURN_FAILED
         kronik history counter/a
```

With `--fork`, the message goes to the actor in a fork instead (M3): it
runs under the fork's code, on the fork's state from the fork point on.
A multi-shard replay fork refuses manual messages; use `kronik replay`
to run the recorded traffic instead.
Only a GET without secret headers to a host in `[fork] live_allowlist`
whose grant's effective delivery class is `replay-safe` can reach the
guest's HTTP service. Separately, the [model simulator](#kronik-replay)
can POST request data and examples to its provider.
The output lists the turn's effects, with the version of
each secret they used in a `SECRETS` column when there is one (as in
`kronik history`). A message into a fork has no dry run. The reply shows
secret values as `[secret:NAME]`, and while the node cannot load its secret
values the message is refused with `SECRET_UNAVAILABLE` before its turn runs:
send it again once they load.

```text
$ kronik send counter/a increment --fork try --reason "try it"
Turn try:7 committed on counter/a in fork try
  Reply         3
Next     kronik diff show try
         kronik fork list

$ kronik send counter/a fetch-ok --text "GET https://api.example.com/x" --fork try --reason "effects in a fork"
Turn try:8 committed on counter/a in fork try
  Reply         error FetchError::Denied("CAPABILITY_NOT_GRANTED: http:api.example.com")

EFFECT      TARGET                DELIVERY  STATUS  ERROR
http.fetch  http:api.example.com  -         denied  CAPABILITY_NOT_GRANTED: http:api.example.com
Next     kronik diff show try
         kronik fork list
```

## kronik actors list

`kronik actors list [--kind <KIND>] [--after <KIND/KEY>] [--limit <N>]`

Lists actors by kind and key, 100 per page by default. When a page is full,
the last `Next` line fetches the next one. A cluster of several shards
lists every shard's actors in the same order (M16, ADR 0176).

```text
$ kronik actors list
ACTOR      SCHEMA  TURNS  LAST TURN  SQL
counter/a  0       2      main:6     no
notes/n    1       2      main:5     yes
Next     kronik actors inspect counter/a
         kronik history counter/a
```

## kronik actors inspect

`kronik actors inspect <KIND/KEY>`

Shows an actor's key-value state, with the LSN and subject of each value,
and the row counts of its SQL tables. On a node with blobs, `--json` adds
`blobs`: how many distinct blobs the actor holds and their bytes, which is
what its quota counts (M26); the text shows a `Blobs` line when it holds
any (`kronik blobs list --actor` lists them).

```text
$ kronik actors inspect notes/n
Actor    notes/n (schema 1, 2 turns, last turn main:5)
State    (none)
SQL      notes: 1 row
Next     kronik history notes/n
         kronik actors timers notes/n
```

## kronik actors timers

`kronik actors timers <KIND/KEY>`

Lists an actor's pending timers, by due time: the timer id that
`timers.schedule` returned, the logical time it is due (UTC), and the name
of its message. A timer leaves the list when its turn has run. `--json`
gives the id as a decimal string, because a 64-bit id does not fit a JSON
number exactly.

```text
$ kronik actors timers counter/t
ID                    DUE                   MESSAGE
12684291335336720919  2026-10-25T05:02:04Z  increment
Next     kronik history counter/t
```

## kronik history

`kronik history <KIND/KEY> [--limit <N>] [--before <LSN>] [--connection <ID>]`

Shows an actor's turns, newest first, 100 per page by default: the input,
the outcome, what the turn changed, the blobs it carried (`BLOBS`, when a
turn has one) and the hash of the code that ran it (`CODE`). `--json` gives
each turn's logical time, fuel and whole blob hashes too.

```text
$ kronik history counter/a
TURN    TYPE     INPUT                       OUTCOME                                   CHANGES  CODE
main:8  message  increment from operator     committed                                 set n    b3:d440473283f4
main:7  message  fail from resend of main:6  failed (TURN_FAILED: deliberate failure)  -        b3:d440473283f4
main:6  message  fail from operator          failed (TURN_FAILED: deliberate failure)  -        b3:d440473283f4
main:3  message  increment from operator     committed                                 set n    b3:d440473283f4
Next     kronik dead-letters list

$ kronik history counter/a --limit 1
TURN    TYPE     INPUT                    OUTCOME    CHANGES  CODE
main:8  message  increment from operator  committed  set n    b3:d440473283f4
Next     kronik history counter/a --before 8 --limit 1
```

The turns' effects (M2) follow in a second table: the effect, its target,
the delivery class, the status (`ok`, `denied`, `network`, `timeout`,
`too_large`, `outcome_unknown`, and for `call` also `not_found`,
`rejected`, `failed` and `reentrant`) and the error the guest got. The
target of an HTTP effect is its request's method, host and path, such as
`POST api.example.com/hooks` (`request` in the JSON); a denied one, which
sent nothing, shows the capability it lacked. Without a grant the guest
gets `denied` with `CAPABILITY_NOT_GRANTED`, and `Next` starts with the
exact command that grants the capability:

```text
$ kronik send counter/a fetch-ok --text "GET https://api.example.com/v1/rates" --reason "try a fetch"
Turn main:2 committed on counter/a
  Reply         error FetchError::Denied("CAPABILITY_NOT_GRANTED: http:api.example.com")
Next     kronik history counter/a
         kronik actors inspect counter/a

$ kronik history counter/a
TURN    TYPE     INPUT                   OUTCOME    CHANGES   CODE
main:2  message  fetch-ok from operator  committed  1 effect  b3:d440473283f4

TURN    EFFECT      TARGET                DELIVERY  STATUS  ERROR
main:2  http.fetch  http:api.example.com  -         denied  CAPABILITY_NOT_GRANTED: http:api.example.com
Next     kronik grant counter http:api.example.com --reason '...'
```

An effect that used a secret (M23) says which version in a last column,
`SECRETS`, as `secret:<name>@v<N> (<hash>)`: the hash is the first 8 hex
characters of the version hash that `kronik secret list` shows in full, and
several secrets are separated by a comma. The column is there only when an
effect on the page used a secret. When a secret is rotated, with
`kronik secret set` and a new value, the turns after it show the new version
while the turns before it keep the one they used. The value is never shown.
`--json` gives the effect a `secrets` list of `name`, `version` and
`version_hash`; it is absent when the effect used no secret, and, like
`request`, when the request is sealed for a data subject.

A turn that carries blobs (M25, M26) has them in a `BLOBS` column, there
only when a turn on the page carries one: each is `blob <hash> (<size>)`
with the hash shortened to its first 12 hex characters and the size in
binary units, several separated by a comma, such as
`blob b3:4f1c09ab77e9 (300.0 MiB)`. They are every reference the turn has:
its input's body or message, its effects' bodies, the messages, timers and
compensations it made, its blob hold operations, and its reply. `--json`
gives the whole hash and the exact size in a turn's `blobs`; it is absent
when the turn has none. The hash is the one `kronik blobs inspect` takes.

```text
$ kronik history media/a
TURN    TYPE  INPUT                OUTCOME    CHANGES  BLOBS                             CODE
main:8  http  POST /media/a/write  committed  -        blob b3:4f1c09ab77e9 (195.3 KiB)  b3:d440473283f4
Next     kronik actors inspect media/a
```

```text
$ kronik history billing/acme
TURN    TYPE     INPUT                 OUTCOME    CHANGES   CODE
main:9  message  charge from operator  committed  1 effect  b3:d440473283f4
main:5  message  charge from operator  committed  1 effect  b3:d440473283f4

TURN    EFFECT      TARGET                           DELIVERY           STATUS  ERROR  SECRETS
main:9  http.fetch  POST api.example.com/v1/charges  idempotency-keyed  ok      -      secret:stripe-key@v2 (3fa9c1d2)
main:5  http.fetch  POST api.example.com/v1/charges  idempotency-keyed  ok      -      secret:stripe-key@v1 (8b705664)
Next     kronik actors inspect billing/acme
```

A connection turn (M24) has the input type `connection`: `open`, `frame`
or `close`, with the connection id shortened to its first 8 digits. What
turns sent on connections follows in a table of its own: the operation
(`send`, also for a broadcast, or `close`), its connections, the frame or
the close code, and the fates of a send's frames: `written`, `queued`,
`dropped` (the connection was closed or not live) or `unknown` (a restart
hid whether they were written). `--connection <ID>` shows only one
connection's turns: its inputs and the turns that sent to it or closed it.
Each request scans at most 5,000 of the actor's turns. Even if none match,
follow the `Next` history command to keep looking for older turns. With
`--json`, pass `next` as `--before` until `next` is null, keeping the same
`--connection` and `--limit`.

```text
$ kronik history chat/lobby --connection c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d --limit 1
TURN     TYPE        INPUT                           OUTCOME    CHANGES       CODE
main:17  connection  frame c-3f9a0d1c… #3 text 27 B  committed  1 SQL change  b3:0123456789ab

TURN     CONNECTION OP  TO                                             FRAME      FATES
main:17  send           c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d and 1 more  text 96 B  1 written, 0 queued, 1 dropped, 0 unknown
Next     kronik history chat/lobby --connection c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d --before 17 --limit 1
```

## kronik history --operations

`kronik history --operations [--limit <N>]`

Shows the durable operator audit through the existing `GET /v1/audit` consumer,
with the same `admin` scope as `kronik audit show`. This is not actor-turn or
orphan history: it takes no actor, `--before`, `--orphans` or `--all`.
The limit is 1–1000, default 100. Native pages retain their original LSNs;
Member pages retain the actual metadata source/cut rather than inventing an
actor LSN. JSON preserves the server response after validating the page's
domain; mixed native/metadata fields are rejected.

The principal, reason, time and immutable audit identity come from the recorded
mutation. Reading this history neither appends an audit nor retries a mutation.
Current read-time privacy can withhold a historical flat reason without changing
the durable original. Pagination uses the existing `kronik audit show --from`
hint. This read command does not enable maintenance drain or a metadata reader
capability.

## kronik history --orphans

`kronik history --orphans [--all]`

Lists orphaned changes (M2): a change that a called actor committed in a
`call` whose caller then failed. Each row names the callee (`ACTOR`) and its
turn, the caller and its failed turn, and the compensation's state (`none`,
`pending`, `dead letter` or `done`). A change stays orphaned until a
compensation for it succeeds; `--all` includes the resolved ones, with the
turn that resolved them, until retention deletes the log segment that holds
that turn. `--orphans` takes no actor.

```text
$ kronik send counter/c call-fail --text "counter/d increment" --reason "see an orphan"
Turn main:9 failed on counter/c
  Error         TURN_FAILED: failing after call: reply 1
  Dead letter   main:9: fix the cause, then resend it
Next     kronik dead-letters resend main:9 --reason "..."
         kronik explain TURN_FAILED
         kronik history counter/c

$ kronik history --orphans
ACTOR      TURN    CALLER     CALLER TURN  COMPENSATION  RESOLVED BY
counter/d  main:7  counter/c  main:9       none          -
Next     kronik history counter/d
```

## kronik trace

`kronik trace <TURN-ID>`

Shows a turn's causal tree (M3): the root input, the turns from it down to
this one, and everything this turn caused, as a tree of at most 1000
turns. Turn ids are on main (`main:<lsn>`); fork turns follow once forks
keep logs. `--json` also has the traced turn's effects, with the secret
versions each used (`secrets`).

A trace of a main turn reads at most 2000 other turns of its tree, those
nearest the turn in the log (1000 on each side when both have more), and
the root input, so a tree of any size answers as fast. A trace that a
bound cut ends with a line naming it, and `--json` has `truncated` and
`truncated_by`: `descendants` when the turn caused more than 1000 turns,
`turns` when the tree has more turns than the trace reads. With `turns`,
the ancestors stop where the chain leaves the turns read, and turns
further from this one are left out of the tree.

A turn that carries blobs (M25, M26) ends its line with them, as
`blob b3:4f1c09ab77e9 (300.0 MiB)`: every reference its input, effects,
messages, holds and reply carry, several separated by a comma. The hash is
shortened to its first 12 hex characters for the line; `--json` gives the
whole hash and exact size in each turn's `blobs` (the traced turn, its
`ancestors`, the root and every `descendants` node), absent when it has
none.

```text
$ kronik trace main:2
Trace of main:2 on counter/a
Root     message fanout from operator at lsn 2 (root id 4c3568017ff1…)

main:2  counter/a  message fanout from operator  committed   <- this turn
├─ main:3  counter/f1  message note from counter/a  committed
└─ main:4  counter/f0  message note from counter/a  committed
Next     kronik history counter/a

$ kronik trace main:3
Trace of main:3 on counter/f1
Root     message fanout from operator at lsn 2 (root id 4c3568017ff1…)

main:2  message fanout from operator  committed
└─ main:3  counter/f1  message note from counter/a  committed   <- this turn
Next     kronik history counter/f1
```

## kronik dead-letters list

`kronik dead-letters list [--after <ID>] [--limit <N>]`

Lists dead letters, oldest first: inputs whose turn failed. A dead letter's
id is the turn id of the failed turn; `RESENT AS` is the turn that resent it.
A cluster of several shards lists shard 0's dead letters, then shard 1's
(ids `main:1:<lsn>`), and so on; `--after` goes on after the shard and LSN of
the id it names (M16, ADR 0176). When another dead letter follows the page,
`Next` ends with the `kronik dead-letters list --after <ID>` that lists it.

For `EFFECT_OUTCOME_UNKNOWN`, check the target system before resending.
For example, look up the charge at the payment provider. Resend only if
you confirm the effect did not happen. `send`, `dead-letters resend` and
`dead-letters list` suggest `kronik explain EFFECT_OUTCOME_UNKNOWN`
instead of a resend command for that failure. A resend dry run checks
whether Kronik can accept the input, not whether the effect happened.

```text
$ kronik dead-letters list
ID      ACTOR      INPUT                               ERROR                            RESENT AS
main:6  counter/a  message fail from operator          TURN_FAILED: deliberate failure  main:7
main:7  counter/a  message fail from resend of main:6  TURN_FAILED: deliberate failure  -
Next     kronik dead-letters resend main:7 --reason "..."
         kronik explain TURN_FAILED
```

## kronik dead-letters resend

`kronik dead-letters resend <ID> --reason <REASON> [--dry-run]`

Runs a dead letter's input again as a new root input and waits for its
turn. A dead letter can be resent once (`DEAD_LETTER_ALREADY_RESENT`); if the
new turn fails too, it is a dead letter of its own, and the command exits
with 1. On a cluster, the dead letter's shard runs the resend and checks
the caller's token again: a token revoked before the turn starts there is
`UNAUTHENTICATED` (ADR 0186). If the command fails with `NOT_LEADER`,
`RESENT AS` in `kronik dead-letters list` shows whether it ran. The reply
and the error message show secret values as `kronik send` shows them, and
the command fails with `SECRET_UNAVAILABLE` after the turn has run when the
node cannot load its secret values, or with `INTERNAL` when the reply is too
large for a JSON response; `RESENT AS` then shows the turn.

```text
$ kronik dead-letters resend main:6 --reason "retry after the fix"
Resent main:6 as turn main:7, which failed
  Error         TURN_FAILED: deliberate failure
  Dead letter   main:7: fix the cause, then resend it
Next     kronik explain TURN_FAILED
         kronik dead-letters list
```

## kronik connections list

`kronik connections list [--actor <KIND/KEY> | --kind <KIND>] [--state open|closed|all] [--after <ID>] [--limit <N>]`

Lists long-lived WebSocket and SSE connections (M24) in id order: the open
ones by default (also those closing), `--state closed` the closed ones,
until retention passes their close, or `all`. `FRAMES IN/OUT` counts the
client's frames and the actor's. When another connection follows the page,
`Next` ends with the `kronik connections list --after <ID>` that lists it.

```text
$ kronik connections list --state all --limit 2
ID                                  ACTOR       PROTOCOL   ROUTE           STATE   OPENED   FRAMES IN/OUT  CLOSED
c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d  chat/lobby  websocket  /chat/{key}/ws  open    main:14  12/40          -
c-7b1e0a9f8e7d3f9a0d1c4b2e4f6a8d7c  chat/lobby  websocket  /chat/{key}/ws  closed  main:31  3/9            client 1001 (client)
Next     kronik connections inspect c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d
         kronik connections list --state all --limit 2 --after c-7b1e0a9f8e7d3f9a0d1c4b2e4f6a8d7c
```

## kronik connections inspect

`kronik connections inspect <ID>`

Shows a connection: its owner, its open turn and its close, and its frames
by fate. An outgoing frame is `written`, `queued` while this node's writer
has it, `dropped`, or `unknown` after a restart, which loses the count of
frames written. `Queued` (the bytes waiting for the client) is there while
this node holds the connection, and `Subject` only with `pii:read`.

```text
$ kronik connections inspect c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d
Connection c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d
  Actor      chat/lobby
  Protocol   websocket /chat/{key}/ws
  State      open
  Opened     main:14 at 2026-01-01T00:00:01Z
  Frames     12 in; 40 out: 39 written, 1 queued, 0 dropped, 0 unknown
  Queued     212 bytes
  Subject    user:ada
Next     kronik history chat/lobby --connection c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d
         kronik connections close c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d --reason "..."
```

## kronik connections close

`kronik connections close <ID> [--code <N>] [--message <TEXT>] --reason <REASON> [--dry-run]`

Closes an open connection that this node holds, as the operator. The
client gets the close code (1000, 1001, 1003, 1007, 1008, 1009, 1011, or
3000 to 4999; default 1008) and `--message` as the close frame's reason;
an event stream ends. The actor's close handler runs with the initiator
`host` and the reason `operator`, and the close input records the reason
given here (I12). A closed or unknown connection answers
`CONNECTION_NOT_FOUND`.

```text
$ kronik connections close c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d --code 4001 --message "closed by the operator" --reason "an abusive client"
Closing c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d of chat/lobby with 4001: its close input records the reason
Next     kronik connections inspect c-3f9a0d1c4b2e4f6a8d7c5b1e0a9f8e7d
```

## kronik grant

`kronik grant <KIND> <CAPABILITY> [--delivery replay-safe|idempotency-keyed|unsafe] [--rate <N/s|N/m|N/h>] [--in-forks compute|recorded] --reason <REASON> [--dry-run]`

Grants an actor type a capability (M2). Every external effect is denied
until it is granted (I6). Capabilities are `http:<host>`, `http:*.<domain>`
(the most specific match wins, and a wildcard never matches the domain
itself), `foreign:<name>` (call exactly that foreign actor),
`secret:<name>` (use the secret in a header template or in `crypto`),
`secret-reveal:<name>` (read its value) and
`connection:send-now` (send on a WebSocket or SSE connection during the
turn, M24; always delivery class `unsafe`, so `--delivery` other than
`unsafe` and `--rate` are refused). Grants apply per actor type, not per
code hash, and take effect at a new configuration epoch.

For `foreign://<name>/...`, grant the calling kind `foreign:<name>`, not
`http:<name>`. There is no wildcard for foreign actors. Requests and
responses are inline only; see the
[grant and request example](wit.md#calling-a-foreign-actor).

An `http:` host is a hostname, an IPv4 address, or an IPv6 literal. Brackets
are accepted (`http:[::1]`, `http:[2001:db8::1]`) and stored without them
(`http:::1`, `http:2001:db8::1`); a denial names that same spelling. Grant
the host without a port: `http:example.com:8443` is refused.

Outside loopback, a fetch URL must use the scheme's default port (80 for
HTTP, 443 for HTTPS), whether omitted or written explicitly. For example,
`http:example.com` allows `https://example.com/` and `https://example.com:443/`,
but `https://example.com:8443/` is denied with
[`HTTP_PORT_REFUSED`](../errors.md#http_port_refused). Only `localhost`,
`127.0.0.1` and `[::1]` may use other ports in the URL. They still need a
host grant: `http:localhost` allows `http://localhost:8080/`.

`--in-forks` chooses what a fork does with an unmatched
`crypto.hmac-sha256` or `crypto.sign-ed25519` of a `secret:` grant
([ADR 0112](../adr/0112-fork-crypto-grant-mode.md)). `recorded`, the
default for a new grant, returns a matching recording or denies the call.
`compute` signs on the host; the key does not enter the guest, the log, or
the diff. A grant written before the field existed stays `compute` until it
is granted again. Re-granting without `--in-forks compute` writes
`recorded`. Under `compute`, a name linked to an external backend at the
fork point is computed with the value the node holds for that link, and is
denied with `SECRET_UNAVAILABLE` when it holds none: a fork never fetches.
Either way the effect is graded synthetic (ADR 0132), as what the node
holds is not part of the log.

For `http:` and `foreign:` capabilities, `--delivery` says how the target
tolerates retries after a crash. Kronik sends `replay-safe` and
`idempotency-keyed` requests again with the same `Idempotency-Key`. It does
not resend `unsafe` ones; the guest gets `outcome-unknown` (I17).
Without `--delivery` the method decides:
`replay-safe` for GET, HEAD and OPTIONS, `unsafe` otherwise. `--rate`
limits requests per target host or foreign actor; N is from 1 to 10000,
and a larger N is refused with `BAD_REQUEST`.

```text
$ kronik grant counter http:api.example.com --delivery idempotency-keyed --rate 5/s --reason "rates API" --dry-run
Dry run: counter can be granted http:api.example.com at epoch 2; nothing was written
  Delivery      idempotency-keyed
  Rate          5/s
Next     kronik grant counter http:api.example.com --delivery idempotency-keyed --rate 5/s --reason 'rates API'

$ kronik grant counter http:api.example.com --delivery idempotency-keyed --rate 5/s --reason "rates API"
Granted http:api.example.com to counter at lsn 3, epoch 2
  Delivery      idempotency-keyed
  Rate          5/s
Next     kronik grants list --kind counter
         kronik revoke counter http:api.example.com --reason "..."

$ kronik grant counter secret:signing-key --in-forks compute --reason "forks may sign"
Granted secret:signing-key to counter at lsn 5, epoch 4
  In forks      compute
Next     kronik grants list --kind counter
```

## kronik revoke

`kronik revoke <KIND> <CAPABILITY> --reason <REASON> [--dry-run]`

Revokes a granted capability. A capability that is not granted gives
`CAPABILITY_NOT_GRANTED`.

```text
$ kronik revoke counter http:api.example.com --reason "rates come from elsewhere now"
Revoked http:api.example.com from counter at lsn 4, epoch 3
Next     kronik grants list --kind counter
```

## kronik grants list

`kronik grants list [--kind <KIND>]`

Lists the grants in force. `DELIVERY` is `by method` for an `http:` grant
without a delivery class. `IN-FORKS` is `compute` or `recorded`.

```text
$ kronik grants list
KIND     CAPABILITY            DELIVERY           RATE  IN-FORKS  EPOCH  REASON
counter  http:api.example.com  idempotency-keyed  5/s   recorded  2      rates API
Next     kronik revoke counter http:api.example.com --reason "..."
```

## kronik limits set

`kronik limits set <KIND> [--fuel <N>] [--memory <SIZE>] [--message-size <SIZE>] [--state-value-size <SIZE>] [--sql-size <SIZE>] [--effect-timeout <DURATION>] [--effect-response-size <SIZE>] [--fingerprint-exclude-header <NAMES>] [--fingerprint-exclude-query <NAMES>] [--blob-threshold <SIZE>] [--upload-size <SIZE>] [--blob-size-per-actor <SIZE>] [--effect-bytes-per-turn <SIZE>] --reason <REASON> [--dry-run]`

Changes an actor type's limits (M2); limits that are not named keep their
value, and at least one must be named. Turns use the limits of their
configuration epoch. The output shows every limit in force afterwards.

- `<N>` is a number, optionally with `k`, `M` or `G` (powers of 1000), e.g.
  `100M`.
- `<SIZE>`, here and on every other command, is bytes, optionally with
  `Ki`, `Mi`, `Gi` or `Ti` (powers of 1024), which may end in `B` as in
  `kronik.toml` (`KiB` to `TiB`, and `B` alone), or with `k`, `M`, `G` or
  `T` (powers of 1000), e.g. `128Mi` or `128MiB`. `serve --disk-reserve`
  reads it as `kronik.toml` does: it needs a binary unit.
- `<DURATION>` is a number with `ms`, `s`, `m`, `h` or `d`, e.g. `10s`.

| Option | Limit | Default |
| --- | --- | --- |
| `--fuel` | Fuel per turn | 50000000 |
| `--memory` | Memory per instance, and the host bytes one turn may buffer (guest logs, stdout/stderr, state writes, messages and timers; ADR 0149) | 64 MiB |
| `--message-size` | Largest message body | 1 MiB |
| `--state-value-size` | Largest state value | 1 MiB |
| `--sql-size` | Largest SQL database per actor | 1 GiB |
| `--effect-timeout` | How long an effect may take | 10s |
| `--effect-response-size` | Largest effect response | 10 MiB |
| `--fingerprint-exclude-header` | Header names left out of HTTP fingerprints | none (the six defaults always) |
| `--fingerprint-exclude-query` | Query-parameter names left out of HTTP fingerprints | none |
| `--blob-threshold` | Bodies above it become blobs for code that imports `blobs` (M25), except on `foreign://` calls; at most the message size, and a smaller message size lowers it too | 1 MiB |
| `--upload-size` | Largest HTTP request body, for code that imports `blobs` (M25) | 64 MiB |
| `--blob-size-per-actor` | Blob bytes one actor may keep alive (M26): its holds, and the blobs of its timers, of the messages and compensations it sent while they wait, and of the dead letters of its messages and timers, each blob once; and the bytes one turn may create | 1 GiB |
| `--effect-bytes-per-turn` | Bytes one turn's effects may record in the log: the requests and responses of its effect results, a body stored as a blob counting only its reference; an effect that would pass it fails with `EFFECT_BYTES_EXCEEDED` (ADR 0145) | 32 MiB |

`--fingerprint-exclude-header` and `--fingerprint-exclude-query` take
comma-separated names (ADR 0134). They leave a header or query parameter
that changes on every request, such as a rotating `x-api-key` or a `ts`
timestamp, out of the fingerprint of the type's `http.fetch` and
`foreign.http` requests, so that a re-run or a fork still matches the
recording exactly. `authorization`, `cookie`, `date`, `idempotency-key`,
`user-agent` and `x-request-id` are always left out. A list replaces the
type's list, `''` clears it, and the request itself is still recorded
whole. Header names are matched without case; query names as the URL
writes them.

```text
$ kronik limits set billing --fingerprint-exclude-header x-api-key --fingerprint-exclude-query ts,nonce --reason "rotating key and timestamp"
```

```text
$ kronik limits set counter --fuel 100M --memory 128Mi --effect-timeout 2s --reason "invoices with many lines"
Set the limits of counter at lsn 5, epoch 4
  Fuel              100000000
  Memory            128 MiB
  Message size      1 MiB
  State value size  1 MiB
  SQL size          1 GiB
  Effect timeout    2s
  Effect response   10 MiB
  Effect bytes      32 MiB
  Not fingerprinted -
  Blob threshold    1 MiB
  Upload size       64 MiB
  Blobs per actor   1 GiB
Next     kronik limits show --kind counter
```

## kronik limits show

`kronik limits show [--kind <KIND>]`

Shows the limits in force for every deployed actor type, or for `--kind`,
deployed or not.

```text
$ kronik limits show
KIND     FUEL       MEMORY   MESSAGE  STATE VALUE  SQL    EFFECT TIMEOUT  EFFECT RESPONSE  EFFECT BYTES  NOT FINGERPRINTED  BLOB THRESHOLD  UPLOAD  BLOBS PER ACTOR
counter  100000000  128 MiB  1 MiB    1 MiB        1 GiB  2s              10 MiB           32 MiB        -                  1 MiB           64 MiB  1 GiB
Next     kronik limits set counter --fuel <n> --reason "..."
```

## kronik secret set

`kronik secret set <NAME> --reason <REASON> [--dry-run]`

Stores a secret (M2), or a new version of it, in the daemon's secret store,
encrypted under the master key. The value is read from stdin, never from
the command line: from a terminal, one line that is not echoed; otherwise
everything up to the end of input. One trailing newline is removed from a
value that is text, so `echo "$VALUE" |` works too; other bytes are kept
exactly. Names are up to 64 of `a-z`, `0-9`, `_`, `.` and `-`, starting
with a letter or a digit. The value is never shown, by this command or any
other; the log and the API know a secret by its name and a keyed hash of
each version. On a node that ships, the daemon then takes a snapshot in the
background, because the value reaches the bucket only inside one (#979).

At the terminal prompt, Ctrl-C cancels without sending the value to the
daemon. The CLI discards the unfinished line and restores the terminal's
previous echo setting. The same applies to `secret restore` and to a
`SIGTERM` or `SIGHUP` at either prompt.

```text
$ printf %s "$VALUE" | kronik secret set stripe-key --reason "payments"
Stored secret stripe-key, version 1
  Version hash  8b705664281cdfcde70f57adae0396f7
Next     kronik grant <kind> secret:stripe-key --reason "..."
         kronik secret list
```

## kronik secret list

`kronik secret list`

Lists the secrets: name, current version, version hash and when that
version was stored (UTC). Never values.

```text
$ kronik secret list
NAME        VERSION  VERSION HASH                      CREATED
stripe-key  1        8b705664281cdfcde70f57adae0396f7  2026-10-25T04:02:15Z
Next     kronik grant <kind> secret:stripe-key --reason "..."
```

## kronik secret delete

`kronik secret delete <NAME> --reason <REASON> [--dry-run]`

Disables every version of a built-in secret without erasing its encrypted
values. Kronik [keeps the values for redaction](../guides/operations.md#secret-retention)
in `keys/secrets.db`. An effect that needs a deleted secret is denied,
even when a turn runs again after a crash. An unknown name gives
`SECRET_NOT_FOUND`.

If the directory sync fails after the store marks the versions as deleted,
the command returns `SECRET_UNAVAILABLE` but the deletion still takes
effect. The node records it the next time it certifies the secret inventory,
without a restart, even if a subsequent `secret set` for the same name
also failed.

```text
$ kronik secret delete stripe-key --reason "rotated out" --dry-run
Dry run: secret stripe-key can be deleted; nothing was written
Next     kronik secret delete stripe-key --reason 'rotated out'

$ kronik secret delete stripe-key --reason "rotated out"
Deleted secret stripe-key: 1 version
Next     kronik secret list
```

## kronik secret restore

`kronik secret restore <NAME> --version <N> --reason <REASON> [--dry-run]`

Puts back the value of a recorded version that this node lacks, read from
stdin as for `secret set`; it needs the admin scope. A node restored from a
snapshot older than the version, or whose `keys/secrets.db` lost the
version's row, answers every read that scrubs with `SECRET_UNAVAILABLE`, and
its log names the version (`failed_version`). So does a node that lacks the
scrub-only copy of a linked secret's version that its backend no longer
serves; such a value is written as the version's copy, which only scrubs: no
turn, read or answer uses it. The value must match the version's keyed hash
in the log, so only the exact value is accepted (`BAD_REQUEST` otherwise),
and only for a version whose value the node lacks (`BAD_REQUEST` for one
whose row or copy it holds, whatever the value).
`--dry-run` checks that the version qualifies, not the value, and reads no
value from stdin. Each attempt is an audit event, `secret.restore` or
`secret.restore.failed`; as for `secret set`, its reason is withheld while
the inventory cannot be certified. The answer says whether the secret
inventory is complete again; if not, the log names the next missing
version.

```text
$ kronik secret restore api-key --version 3 --reason "lost with the old host" --dry-run
Dry run: this node lacks version 3 of secret api-key, which can be restored; the value was not checked and nothing was written
Next     kronik secret restore api-key --version 3 --reason 'lost with the old host'

$ printf %s "$VALUE" | kronik secret restore api-key --version 3 --reason "lost with the old host"
Restored the value of secret api-key, version 3
  Version hash  4f1c09a2d7e3b5c86a90e1f2d3c4b5a6
The secret inventory is complete again.
Next     kronik secret backends
```

## M23 external-secret CLI commands

The following five commands are in the binary since `v0.5.0` (M23 B2-B6).
See the [API examples](api-examples.md) for the owned `demo-env`
backend configuration, permitted dummy environment reference and startup
snapshot semantics. The link, unlink and refresh mutations require a nonblank
reason; a dry run does not commit them.

## kronik secret backends

`kronik secret backends`

List configured backend identities without contacting providers. Inspect
`configured` and `inventory_complete` separately; neither the command's
presence nor an identity listing proves an external service is healthy.
LAST SUCCESS and LAST ERROR (`last_success_ms`, `last_error_ms` and
`last_error` in JSON: `unavailable`, `denied`, `not_found`, `version_gone` or
`invalid`, never a provider's words) are what this node last heard from each
external backend since it started; UNCACHED (`uncached`) lists the linked
names that have no value an effect could use now, so the next effect that
needs one asks the backend. `kronik doctor` warns about both.

```sh
kronik --socket /owned/fixture/api.sock secret backends
```

## kronik secret link

`kronik secret link <NAME> --backend <ID> --ref <REFERENCE> --reason <REASON> [--dry-run]`

Binds a name to an explicitly configured backend and an allowed reference.
A run without `--dry-run` commits a `SecretLink` record. `--dry-run` only
previews that binding and does not commit it. The command does not set the
remote provider's value. Use only the fixture's allowed dummy environment
reference.

```sh
kronik --socket /owned/fixture/api.sock secret link demo-api-key \
  --backend demo-env --ref KRONIK_DEMO_API_KEY \
  --reason "preview owned fixture binding" --dry-run
```

## kronik secret refresh

`kronik secret refresh <NAME> --reason <REASON> [--dry-run]`

For a separately approved, committed fixture link, preview observing its
current external version without replacing recorded historical identities.
The preceding dry-run link alone does not establish that prerequisite.

```sh
kronik --socket /owned/fixture/api.sock secret refresh demo-api-key \
  --reason "preview owned fixture refresh" --dry-run
```

## kronik secret history

`kronik secret history <NAME>`

Read committed immutable version identities and provenance, not secret values.
Inspect recorded phases and deletion markers; a reserved or failed row is not
proof of an activated version. Never rewrite the ledger to make it fit a
provider's current value.

```sh
kronik --socket /owned/fixture/api.sock secret history demo-api-key
```

## kronik secret unlink

`kronik secret unlink <NAME> --reason <REASON> [--dry-run]`

Preview the admin change that returns future turns to the built-in store.
This does not delete the provider's value, erase recorded version identities
or permit historical replay to substitute a different source version.

```sh
kronik --socket /owned/fixture/api.sock secret unlink demo-api-key \
  --reason "preview owned fixture unlink" --dry-run
```

## kronik keys status

`kronik keys status`

Shows the loaded master-key source, the wrapping key and version when there
are any, and whether the seed passed the local store checks. Needs `read`;
calls `GET /v1/keys`. It never returns key bytes, ciphertext or credentials.
`check_ok` describes the loaded key, not current provider reachability:
the running node does not unwrap again for this command.

```sh
kronik keys status
```

## kronik keys wrap

`kronik keys wrap --source <openbao|aws|gcp|azure|pkcs11> [--config <PATH>] [--data-dir <DIR>] [--master-key-file <PATH>] --reason <REASON> [--dry-run] [--remove-file]`

Offline migration of an existing file or environment master seed.
`--source` is `openbao|aws|gcp|azure|pkcs11`. `openbao`, `aws`, `gcp` and
`azure` are cloud KMS providers; `pkcs11` is the PKCS#11 helper, not a
cloud KMS. Stop the daemon first. The target configuration must already
select the same `source` as `--source` and contain that source's settings;
this command does not rewrite the configuration. See
[master-key configuration](../guides/operations.md#the-master-key) for the
four cloud provider tables and bootstrap credentials.

`--data-dir` overrides `server.data_dir`. The old file comes from
`--master-key-file`, else `KRONIK_MASTER_KEY_FILE`, else
`<data-dir>/keys/master.key`; alternatively give the old 64-character hex
seed with `KRONIK_MASTER_KEY`, not both. Unset both old-key environment
variables in the shell and service before starting with the target KMS
configuration. A relative `wrapped_file` selects the encrypted envelope;
its default is `keys/master.wrapped` under the data directory.

`keys wrap` does not update `kronik.service`. Follow the
[migration steps](../guides/operations.md#migration-and-rewrap): keep the
old file, then rerun `kronik serve --init` as root with the target
`--config` and the existing mode (`--rootless` or `--root`). A foreground
daemon instead starts as the data directory owner. Verify the loaded
source, key, version and check result with `kronik --socket <PATH> keys
status` before removing the old key file.

The command validates the existing encrypted stores, wraps the same seed,
unwraps it to check the result, then atomically persists the envelope.
It does not rotate the seed or re-encrypt the stores. A private marker
becomes a `keys.source` audit event at the next start. Never put key bytes
or credentials in `--reason`; reasons are history.

`--dry-run` contacts the provider and checks the wrapping operation but
writes neither envelope nor marker and removes no file. The old file is
preserved by default; `--remove-file` explicitly removes it only after a
successful non-dry migration. Deletion is not secure erasure of disk
snapshots or backups. A migrated file seed therefore was on disk before
migration.

New daemons and this command cooperate through a lock on the data directory
itself, with no writable parent or sibling required. A running daemon with
that lock is refused. Released v0.3 daemons did not hold it: explicitly stop
an older daemon rather than relying on lock detection.

```sh
kronik keys wrap --source openbao --config /etc/kronik/kronik-kms.toml \
  --master-key-file /etc/kronik/master.key \
  --reason "move the existing seed into OpenBao" --dry-run
```

## kronik keys rewrap

`kronik keys rewrap --reason <REASON> [--dry-run]`

Online re-encryption of the already loaded seed with the configured KMS's
current wrapping-key version. Needs `admin`; calls `POST /v1/keys/rewrap`.
Read and operate tokens cannot rewrap, including a dry run. The file and
environment sources must be migrated with offline `keys wrap` first.

The command checks that old and new ciphertext unwrap to the existing
seed, validates the stores and atomically replaces only the envelope.
It records `keys.rewrap` (and `keys.rewrap.failed` if the operation fails).
The daemon keeps its loaded key; turns and shipping do not need another
unwrap. A dry run still performs the provider checks but leaves the
envelope and audit log unchanged.

Keep older provider key versions decryptable while any backup still
depends on them. Shipping publishes the current envelope independently of
keystore changes and pairs each encrypted keystore backup with an envelope;
restore checks the chosen material before installing it. Rewrap is not
master-seed rotation.

On an already configured KMS-backed installation, validate the new wrapping
operation without publishing it:

```sh
kronik keys rewrap --reason "validate the provider key rotation" --dry-run
```

## kronik keys enroll

`kronik keys enroll [--config <PATH>] [--json]`

Verifies a configured PKCS#11 key through the isolated helper and prints the
non-secret possession probe. This is an offline operator command: it reads the
`[keys]` configuration from `--config` (default `/etc/kronik/kronik.toml`),
drives the configured module through the helper, and prints the probe to save
under `[keys.pkcs11.probe]` in that same file. It does not load or change the
master seed, and it never prints key bytes, the private PIN or other module
credentials. Normal startup, wrap, rewrap and restore require the enrolled
probe. A helper, module, token or credential failure is
[`KEY_HELPER_FAILED`](../errors.md#key_helper_failed). After a verified
enrollment, the probe's own output names the next step:
`kronik keys wrap --source pkcs11`. `--source` accepts
`openbao|aws|gcp|azure|pkcs11`, the same set as the wrap synopsis.
`pkcs11` is the PKCS#11 helper, not a cloud KMS. See the installation guide's
[PKCS#11 helper](https://github.com/G-man3207/Kronik/wiki/Installing#optional-gnu-pkcs11-helper) section and
the operations guide's master-key tables.

```sh
kronik keys enroll --config /etc/kronik/kronik.toml --json
```

## kronik fork create

`kronik fork create --at <LSN|now|TIME> [--name <NAME>] [--no-pii] --reason <REASON> [--dry-run]`

Creates a fork (M3): a branch of the history from an LSN, with main's state
at that point and a log of its own from there on. Only an unrecorded GET
without secret headers to a host in `[fork] live_allowlist` whose grant's
effective delivery class is `replay-safe` can reach the guest's HTTP
service (I7). This does not block [model simulator calls](#kronik-replay).
`--at` is an LSN, `now`, or a logical time in RFC 3339, which means the
last turn at or before it. The name is generated without
`--name`. `--no-pii` makes a fork without access to personal data, and a
token without `pii:read` always gets one: the flag is recorded on the
fork, and in every privacy mode its actors read each value tagged with a
subject as a pseudonym (see
[forks without personal data](https://github.com/G-man3207/Kronik/wiki/Privacy#forks-without-personal-data)).

With several shards, `now` selects each shard's head and an RFC 3339
time bounds every shard. An LSN anchors shard 0 and bounds the rest by
its logical time. The result, including a dry run, lists each shard's
actual fork point (`fork.cluster.windows` with `--json`). A boundary
can move back to keep a cross-shard call together or to exclude a
receipt whose send is outside the history.

```text
$ kronik fork create --at 1 --name try --reason "try step 2"
Forked main at lsn 1 -> fork try
Next     kronik fork deploy try <wasm> --reason "..."
         kronik replay try --reason "..."
```

## kronik fork deploy

`kronik fork deploy <FORK> <WASM> --reason <REASON> [--dry-run]`

Deploys a component in a fork, also for a kind that has history: the code
that the fork's replay runs.

```text
$ kronik fork deploy try counter-step2.wasm --reason "step 2"
Deployed counter b3:9ae922b13c24 (schema 0) in fork try
Next     kronik replay try --reason "..."
```

## kronik fork list

`kronik fork list`

Lists the forks, those of proposals included (their name is the proposal
id): where each starts and how far its replay has verified main.
For a multi-shard fork, read the shard lines below the table for the
individual windows (`forks[].cluster.windows`) and, after replay, the
saved `diff_hash`. The main head in the table is shard 0's.

```text
$ kronik fork list
Main is at lsn 4.
FORK  FORK LSN  VERIFIED THROUGH  PROPOSAL
try   1         4                 -
Next     kronik diff show try --md
```

## kronik fork delete

`kronik fork delete <FORK> --reason <REASON> [--dry-run]`

Deletes a fork and its state.

```text
$ kronik fork delete try --reason "done"
Deleted fork try
Next     kronik fork list
```

## kronik replay

`kronik replay <FORK> [--to <LSN>] [--mode isolated|continuous|both] [--sample <SHARE>] [--ignore-header <NAME>]... [--ignore-json-path <PATH>]... [--threads <N>] [--stub <FILE>]... [--simulators <TARGET=FILE>]... --reason <REASON>`

Runs main's root inputs after the fork point, up to `--to` or HEAD, through
the fork's code, and writes the fork's behavior diff. Isolated replay runs
each root input on production's state at its own LSN; continuous replay
lets the fork's state evolve under the new code; `--mode` picks one. When
`--mode` is omitted, the value is `[replay] default_mode` in the
configuration file (`$KRONIK_CONFIG`, else `/etc/kronik/kronik.toml` if it
exists), and `both` when that file is absent or leaves the key at its
default. `--threads` above the room the daemon's instance pool has for
replay workers and their calls is clamped to that room: the diff does not
depend on the worker count, so the replay runs instead of answering
`UNAVAILABLE`. `--sample` replays a share of the root inputs in isolated
mode, as a percentage (`10%`) or a fraction (`0.1`), the same share every
time for the same fork. An omitted `--sample` is `[replay] sample` from
that file, `100%` by default. `--ignore-header` and `--ignore-json-path`
(JSONPath such as `$.a.b[*].c`) leave noise out of the comparison. The
output is the diff in short, the same as `kronik diff show`.

With several shards `--to` anchors shard 0, as `fork create --at` does.
The result gives the diff hash and the window `(fork_lsn, to_lsn]` and
`verified_through_lsn` per shard (`cluster.windows` in JSON). Check the
verified positions, not just the end: if isolated replay alone skips a
root input, every shard stays verified only through its start. Multi-shard
replay uses recorded answers only: do not configure live GETs, stubs,
simulators or copies of foreign actors.

A snapshot expiring cached `Idempotency-Key` replies does not invalidate
a new cluster fork or proposal. Older v1 windows included those replies
in their history check. If such a window reports a different history
after a snapshot, create a new fork or proposal and review its diff.

`--stub` gives canned answers to effects that have no recording, before
any live GET or model call. The file is TOML with `[[stub]]` tables, or a JSON
array, of rules: `method` (any when absent), `url_prefix`, and either a
response (`status`, 200 by default; `headers`, as `[name, value]` pairs;
`body`) or an `error`: `network`, `timeout`, `too-large` or `denied`. The
first rule whose method and URL prefix match answers. A stubbed effect
counts as synthetic grounding, and the diff records the rules in
`options.stubs`. The flag repeats, and its rules apply in order.

`--simulators TARGET=FILE` gives one target the simulator configuration in
FILE (the rules file of `kronik stubs set`: stub rules, a contract,
`neighbor`, `model`) for this replay only. It replaces main's configuration
of TARGET as of the fork point, which is what a fork uses otherwise (I5),
and the diff records it in `options.simulator_overrides`. The flag repeats,
one per target.

**Model calls.** Even with `[fork] live_allowlist = []`, single-shard
replay can POST to the [model provider](../guides/operations.md#simulatorsmodel).
It needs both `[simulators.model]` on the daemon and `model = true` for
the target on main at the fork point. On a cache miss the provider can
receive the unmatched request's method, URL, filtered headers and text
body, plus eligible recorded request and response examples. This does
not execute the guest request against its target. The diff counts model
answers, including cached ones, in `summary.synthetic_by.model`, not
`summary.live`.

To prevent provider calls, run the daemon without `[simulators.model]`.
For one replay or proposal, pass `--simulators TARGET=FILE` with
`model = false` for each opted-in target. Keep any other rules you need
in each file. An override can turn the model off, never grant permission.

**Effect matching.** Replay grades each external effect against production's
effect at the same causal key and operation ordinal; the exact and
approximate checks do not align the two call lists or search another ordinal.
The ordinal is one counter per turn, shared with `send`, `call`,
`timers.schedule` and `connection.send-now`, so a call inserted, removed or
moved before another in the same turn changes the ordinals after it. Two
calls to different targets swapped both become synthetic and fail closed
unless a stub, live allowlist or simulator answers; two calls to the same
target swapped both become approximate and each reuses the response recorded
at its ordinal; later calls shifted onto another target's ordinal become
synthetic. Only an effect appended after production's last external effect
in a turn has no shifted successor, so only it is a pure addition; a pure
removal is the last effect of the turn. Any earlier change is reported
through the shifted pairs and the tail. A payment effect that is approximate
or synthetic needs an approval under the default rules. A payment call the
fork no longer makes has no row of its own; if the ordinal now carries
nothing or a non-payment effect, the default rules see no payment change.
Gate that with a rule on `diff.effects` (see `kronik diff show` below and
[ADR 0147](../adr/0147-effect-matching-by-operation-ordinal.md)).

```text
$ kronik replay try --reason "see the diff"
Replayed 3 of 3 root inputs in fork try (isolated and continuous), verified through lsn 4
  Causes        3 origins, 0 consequences
                counter on message increment: 3 origins (3 roots)
  Responses     no HTTP root inputs
  Effects       0 changed, 0 added, 0 removed
  State         1 actor changed
                1 actor drifting over the window (cumulative)
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 0.0%, memory p99 0.0%
  Grounding     0 exact, 0 approximate, 0 synthetic (confidence 1.00)
Next     kronik diff show try --md
         kronik policy test try

$ cat stubs.toml
[[stub]]
method = "GET"
url_prefix = "http://127.0.0.1:28191/items/"
headers = [["content-type", "text/plain"]]
body = "stubbed"

$ kronik replay extra --stub stubs.toml --reason "the extra GET, stubbed"
Replayed 2 of 2 root inputs in fork extra (isolated and continuous), verified through lsn 8
  Causes        2 origins, 0 consequences
                counter on POST /counter/{key}/{op}: 2 origins (2 roots)
  Responses     2 replayed, 0 identical, 2 changed
  Effects       0 changed, 2 added, 0 removed
                http.fetch GET 127.0.0.1/items/{}/extra: 2 changes
  State         0 actors changed
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 +55.4%, memory p99 0.0%
  Grounding     2 exact, 0 approximate, 2 synthetic (confidence 0.50)
                127.0.0.1 GET /items/{}/extra: 0 exact, 0 approximate, 2 synthetic
  Stubs         GET http://127.0.0.1:28191/items/ -> 200
Next     kronik diff show extra --md
         kronik policy test extra
```

## kronik diff show

`kronik diff show <FORK|PROPOSAL> [--md | --summary]`

Shows a fork's or a proposal's behavior diff (`kronik.diff/v1`, see
[M3 fork design](../design/m3-fork.md) §5): by default in short, with
`--md` as Markdown for a review, with `--json` as the JSON diff, whose
JSON Schema is [diff-v1.schema.json](diff-v1.schema.json). `--summary`
(M10) prints a short Markdown summary for public pull requests: counts
from the diff's totals, the code per kind, the policy, causes by declared
input pattern, error codes, and grounding per effect kind, method and host
(at most 10 targets, then "… N more"), where an `http.fetch` host shows as
the `http:` grant that matches it (`*.example.com` for a wildcard grant,
`(no grant)` without one), a method no route may declare as `(other)` and a
kind with no code as `(undeployed kind)`. It never shows a URL path or an effect's route,
a body, a header, a state key or value, an SQL row, an effect's fields, an
error message or an actor's key, whatever the privacy mode, and every
interpolated name is inline code ([ADR 0023](../adr/0023-diff-summary.md)).
`--md` and `--summary` exclude each other and `--json`. Credential header
values read `[redacted]` even on the local socket. With `pii:read`, an
effect's secret name and version hash remain visible. Without `pii:read`,
plain body values, JSON body keys and effect URLs' user info, queries and
fragments also read `[redacted]`
([security guide](../guides/security.md#the-log-is-sensitive)).

- **Shard**: for a whole-cluster replay, each shard's local interval
  `(fork_lsn, to_lsn]` and verified position, including idle shards.
  `base.cluster` in JSON carries these `windows` and the `start_shortened`
  and `end_shortened` flags. A `base.shards` warning instead identifies a
  saved **partial** replay. A single-shard diff has neither marker.
- **Cross-shard**: sends across shard boundaries that changed
  (`summary.inter_shard_messages_changed`). In `--mode both`, the count
  includes changes outside the isolated sample found by continuous replay.
  A send that changed in both passes counts once.
- **Causes**: the origins, the first turns whose outcome differs although
  their input is the same as production's, and their consequences further
  down the same causal trees.
- **Responses**: the HTTP root inputs whose status, headers or body changed
  after noise filters. A reply is a `200` with the message body and its
  `Content-Type` (default `application/octet-stream`). A committed turn
  with no output is a `204`, not a missing or failed turn.
  For non-HTTP inputs such as `kronik send`, changes to the reply name,
  content type, body or ordered blob attachments (hash and size) count as
  divergent turns, not HTTP responses.
- **Effects**: external effects added, removed or changed, paired with
  production by the turn's operation ordinal, per target. A call inserted
  or removed before another call appears as `changed` at each shifted
  ordinal plus `added` or `removed` at the tail, not as a pure insertion at
  its position; `fields` shows the two requests. A `removed` item's
  `grounding` is `live` because no fork effect exists, not because the fork
  called the target ([ADR 0147](../adr/0147-effect-matching-by-operation-ordinal.md)).
- **State**: the actors whose state changed, and those whose state drifts
  only over the window, in continuous replay.
  JSON and Markdown include blob holds by hash and size: `retain` and
  `release` in isolated replay, `held` at the end of continuous replay.
  `prod` and `fork` say which side performed the operation or holds the blob.
- **Errors**: errors introduced and fixed, and new orphaned calls.
- **Resources**: the change in fuel and memory at p99.
- **Grounding** counts exact and approximate recordings, synthetic answers,
  live GETs and answers from forked copies of foreign actors. Confidence is
  the fraction of the fork's effects that were exact, or 1.0 without effects.
  The text diff lists each target with a non-exact answer. Both Markdown
  views show live counts in the overview and in the grounding table.
  A call that only production made has no row here and does not lower
  confidence. **Effects** shows removals and pairs calls by ordinal.
  The 200-item cap on `effects.items` leaves the counts intact.

A proposal's diff names itself: **Diff hash** is the proposal's `diff_hash`,
in full, which `kronik approve --diff-hash` approves
([kronik approve](#kronik-approve)). A fork that is no proposal has no such
line. The hash is the proposal's own, not one of the text printed.

A policy gates a payment call the fork makes through its approximate or
synthetic grounding row (`payments-must-be-exact` does). A payment call the
fork no longer makes has no such row of its own; if the ordinal now carries
nothing or a non-payment effect, no payment row is raised. Gate that on the
uncapped counts with `diff.effects.added + diff.effects.removed +
diff.effects.changed > 0`, or on `diff.effects.items` for a target-specific
rule that can miss an item past the cap. The diff's `exact` says the same
request was answered at the same ordinal; it does not order the effect
against local state writes.

```text
$ kronik diff show try
Diff of fork try: main lsn 2 to 4
  counter   b3:d440473283f4 -> b3:9ae922b13c24
  Causes        3 origins, 0 consequences
                counter on message increment: 3 origins (3 roots)
  Responses     no HTTP root inputs
  Effects       0 changed, 0 added, 0 removed
  State         1 actor changed
                1 actor drifting over the window (cumulative)
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 0.0%, memory p99 0.0%
  Grounding     0 exact, 0 approximate, 0 synthetic (confidence 1.00)
Next     kronik diff show try --md

$ kronik diff show p-d8e829aa6c7a --md
# Behavior diff: p-d8e829aa6c7a

- Base: main at LSN 1, window 2..=6
- Code: counter b3:d440473283f4 → b3:9ae922b13c24 (schema 0 → 0)
- Policy: **require_approval**: any-change (require_approval)

## Summary
…
```

## kronik propose

`kronik propose <WASM_OR_DIR>... [--window <DURATION> | --at <LSN>] [replay options] [--async] --reason <REASON> [--dry-run]`

Proposes new code (M3), one component per changed actor type: Kronik forks
main, deploys the code in the fork, replays the root inputs of the window
(1 hour of logical time back from the newest root input by default, or
from `--at`), writes the behavior diff and evaluates the policy. The
`Replayed` line shows which modes ran: `--mode` overrides `[replay]
default_mode` in the CLI's configuration file (`both` by default).
The replay options are those of `kronik replay`, `--stub` rule files
included (stubbed effects count as synthetic). A denied
proposal gets the status `rejected`. With `--dry-run` the replay runs and
the policy is evaluated, but nothing is kept. On one shard, a dry run can
still send replay-safe GETs to hosts in `[fork] live_allowlist`. The **Grounding**
line reports those calls as `live`. A dry run never calls the model
provider; if it needs an uncached model answer it fails with `UNAVAILABLE`.
When the window reaches
back before the oldest point the log and snapshots still hold (see
[snapshots and retention](../guides/operations.md#snapshots-and-retention)),
the replay starts at the oldest usable snapshot and the output says so in a
`Warning: retention cut the window ...` line (`warnings` in the JSON,
`base.window_cut` in the diff).

On several shards, `--window` counts back from the newest root input on
**any** shard. `--at` anchors shard 0 as for `fork create`. The replay
uses recordings only, even in a dry run. The proposed change is evaluated
on the whole diff. Read `proposal.cluster.windows` for each shard's actual
start, end and verified position, and `proposal.diff_hash` for the
evaluated diff. The scalar LSNs represent shard 0. Check `start_shortened`
and `end_shortened` under `cluster` for boundaries adjusted for consistency
or retention. An old warning that the replay covers only shard 0 still
means partial coverage; [propose again](../guides/operations.md#a-cluster).

The checks run at once; the replay runs as a job in the daemon (M10,
[ADR 0022](../adr/0022-proposal-jobs.md)), so a long replay survives the
CLI going away. The CLI always starts the job (`"async": true`) and then
follows it as [kronik proposal wait](#kronik-proposal-wait) does, printing
the progress to stderr, until the proposal is done; the output is then
the same as a sync propose's (`ProposeResponse` with `--json`). A poll
answered with 503 `SECRET_UNAVAILABLE` or `UNAVAILABLE`, as one is while
the daemon certifies its secret inventory again (after a deployment, for
example), is retried for up to 30 seconds. If following it fails
otherwise (a broken connection, a proxy's timeout), the error names the
proposal and the hint is `kronik proposal wait <id>`; the job goes on.
With `--async` the command returns as soon as the job has
started, with the proposal's id and the status `running`. `--async` does
not go with `--dry-run`, which keeps nothing to follow; a dry run is
answered in the request.

```text
$ kronik propose dist/ --async --reason "notes learn tally"
Proposal p-3c1f0e8a9b27 is running: its replay of main from lsn 1200 runs in the daemon
Next     kronik proposal wait p-3c1f0e8a9b27
         kronik proposal status p-3c1f0e8a9b27
```

Several components make a system proposal (M9,
[design](../design/m9-system-proposals.md)): all of them go into one fork,
one replay runs them together, so a kind that starts calling a new message
of another is verified with that kind's new code, and the diff reports each
actor kind on its own (`Kinds`, and `kinds` in the JSON). A directory
stands for every `.wasm` file directly in it. A component is skipped, and
listed as `Skipped`, when main runs its code now and ran it at the fork
point; promote then checks that its kind still runs it
(`PROPOSAL_STALE` otherwise). When every component is skipped, nothing is
proposed (`NOTHING_TO_PROPOSE`). Two components for one kind are refused with
both file names (a TypeScript project's `dist/` can hold `<name>.wasm`
and `<name>-<entry>.wasm` builds of one kind: name the ones to propose),
and so is a set in which two kinds would serve one route
(`ROUTE_CONFLICT`).

The examples from here to `kronik promote` run with the one-rule policy of
[kronik policy set](#kronik-policy-set) in force: `any-change`, an approval
for every change. Under the default rules this proposal is allowed
(`Policy   ALLOW`).

```text
$ kronik propose counter-step2.wasm --reason "count in steps of 2"
Forked main at lsn 1 -> fork p-d8e829aa6c7a
Replayed 3 of 3 root inputs (isolated and continuous), verified through lsn 5

Proposal p-d8e829aa6c7a   counter   b3:d440473283f4 -> b3:9ae922b13c24   (evaluated)
  Causes        3 origins, 0 consequences
                counter on message increment: 3 origins (3 roots)
  Responses     no HTTP root inputs
  Effects       0 changed, 0 added, 0 removed
  State         1 actor changed
                1 actor drifting over the window (cumulative)
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 0.0%, memory p99 0.0%
  Grounding     0 exact, 0 approximate, 0 synthetic (confidence 1.00)

Policy   any-change -> APPROVAL REQUIRED
Next     kronik diff show p-d8e829aa6c7a --md
         kronik approve p-d8e829aa6c7a --diff-hash b3:... --reason "..."
         kronik promote p-d8e829aa6c7a --reason "..."   (catches up to HEAD first)
```

Here `dist/` holds a counter that now calls `tally` on notes, the notes
actor that serves `tally`, and an unchanged webhook relay; this sample and
the next run under the default rules:

```text
$ kronik propose dist/ --reason "notes learn tally; counter tallies"
Forked main at lsn 3 -> fork p-697d0d1911d4
Replayed 5 of 5 root inputs (isolated and continuous), verified through lsn 9

Proposal p-697d0d1911d4   counter   b3:bf34162595e6 -> b3:06d907243ec0   (evaluated)
                          notes   b3:5a268f14727f -> b3:98e7a1ef194c
Skipped webhook-relay   b3:b38bc360a255: main already runs this code
  Kinds         counter (changed code): 4 divergent turns, 0 errors introduced
                notes (changed code): 8 divergent turns, 0 errors introduced
  Causes        4 origins, 8 consequences
                counter on POST /counter/{key}/{op}: 4 origins (4 roots)
  Responses     4 replayed, 4 identical, 0 changed
  Effects       0 changed, 0 added, 0 removed
  State         1 actor changed
                1 actor drifting over the window (cumulative)
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 +47.7%, memory p99 0.0%
  Grounding     0 exact, 0 approximate, 0 synthetic (confidence 1.00)

Policy   ALLOW
Next     kronik diff show p-697d0d1911d4 --md
         kronik promote p-697d0d1911d4 --reason "..."   (catches up to HEAD first)
```

The counter alone would call a message the running notes code does not
serve:

```text
$ kronik propose dist/counter.wasm --reason "counter alone"
...
Proposal p-998bf4826ae5   counter   b3:bf34162595e6 -> b3:06d907243ec0   (rejected)
  Kinds         counter (changed code): 4 divergent turns, 4 errors introduced
                notes (unchanged code): 8 divergent turns, 4 errors introduced
...
  Errors        8 introduced, 0 fixed, 0 new orphaned calls
```

## kronik proposals list

`kronik proposals list`

Lists the proposals with their status (`running`, `failed`, `evaluated`,
`approved`, `promoted`, `rejected` or `stale`), the policy outcome and the
code. `running` and `failed` come from `kronik propose --async` (M10).
Multi-shard proposals list the individual shard windows and the hash
of each completed diff below the table.

```text
$ kronik proposals list
PROPOSAL        STATUS     POLICY            VERIFIED THROUGH  CODE
p-d8e829aa6c7a  evaluated  require_approval  5                 counter b3:9ae922b13c24
Next     kronik proposals show p-d8e829aa6c7a
```

## kronik proposals show

`kronik proposals show <PROPOSAL>`

Shows a proposal as `kronik propose` did, with its current status; a
`running` proposal's progress and a `failed` one's error (exit 1), as
[kronik proposal status](#kronik-proposal-status) does: the two are the
same.

For a [rollback by replay](#kronik-rollback), `Next` lists `kronik approve`
before `kronik promote` even when the policy says `ALLOW`. Once the current
diff is approved, `Next` skips the approval step. Promotion switches both
main's state and its code.

```text
$ kronik proposals show p-d8e829aa6c7a
Proposal p-d8e829aa6c7a   counter   b3:d440473283f4 -> b3:9ae922b13c24   (promoted)
  Causes        3 origins, 0 consequences
                counter on message increment: 3 origins (3 roots)
  Responses     no HTTP root inputs
  Effects       0 changed, 0 added, 0 removed
  State         1 actor changed
                1 actor drifting over the window (cumulative)
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 0.0%, memory p99 0.0%
  Grounding     0 exact, 0 approximate, 0 synthetic (confidence 1.00)

Policy   any-change -> APPROVAL REQUIRED
Next     kronik diff show p-d8e829aa6c7a --md
         kronik rollback <epoch> --reason "..."
```

A request for approval (`request_approval` over MCP) follows the policy,
with its requester and its reason in full: the evidence the human reads
before deciding.

```text
Approval requested at lsn 7 by token:agent-1 (pending):
  step 2 doubles the increment: every replayed response is n+2 instead of n+1,
  and no effect, error or other actor changed
```

## kronik proposal status

`kronik proposal status <PROPOSAL>`

Shows where a proposal is (M10). A proposal's replay runs as a job in the
daemon ([ADR 0022](../adr/0022-proposal-jobs.md)): while it is `running`,
this shows the root inputs replayed so far, per replay mode; afterwards the
proposal as `kronik proposals show` does; for a `failed` one its error
(exit 1). With `--json` it prints the proposal object in every case, and
exits 1 for a `failed` one too.
On several shards the running job shows the chosen windows. Verified
positions start at the fork points; progress counts are not verified
LSNs. The completed proposal gives the verified positions and diff hash.

```text
$ kronik proposal status p-3c1f0e8a9b27
Proposal p-3c1f0e8a9b27 is running: its replay of main from lsn 1200 runs in the daemon
  Progress      isolated 5 of 20, continuous 12 of 20 root inputs
Next     kronik proposal wait p-3c1f0e8a9b27
```

## kronik proposal wait

`kronik proposal wait <PROPOSAL> [--timeout <DURATION>]`

Waits until a proposal's replay is done (M10), printing a progress line to
stderr whenever it moves (also with `--json`: stdout stays one JSON
object), then shows the proposal (with `--json`, the proposal object). It
polls every half second. A poll that cannot reach the daemon, that the
daemon leaves unanswered or cuts short, or that a proxy answers with 502,
503 or 504 is retried with backoff (up to 5 seconds apart; one stderr line
when the trouble starts); a TLS failure (a certificate not trusted or for
another name) is not. `--timeout` (1 hour by default) bounds everything, a
single stalled poll included. It exits 1 with the proposal's error when
the job failed; with `PROPOSAL_RUNNING` when `--timeout` runs out after
the proposal was seen running; and with the transport's error
(`UNAVAILABLE`) when the daemon was never reached. The job goes on either
way. CI runs `kronik propose --async` and then this.
The final multi-shard result has the same `cluster.windows` and `diff_hash`
as `proposal status`. If the client disconnects, run `wait` again with the
same id, not a second `propose`.

```text
$ kronik proposal wait p-3c1f0e8a9b27 --timeout 45m
p-3c1f0e8a9b27: isolated 5 of 20 root inputs
p-3c1f0e8a9b27: isolated 12 of 20 root inputs
Proposal p-3c1f0e8a9b27   counter   b3:d440473283f4 -> b3:9ae922b13c24   (evaluated)
  ...
```

## kronik approve

`kronik approve <PROPOSAL> --reason <REASON> [--diff-hash <HASH>] [--dry-run]`

Approves a proposal's diff. A rollback by replay always requires approval,
even when the policy allows it. The approval holds for that diff: if
catch-up at promote changes the diff to a stricter outcome, to new changed
targets, or no longer replays every root input the approved diff sampled,
promote asks for a new one.
When `promote` returns `APPROVAL_REQUIRED`, the proposal goes back to
`evaluated`. Its `approvals` history still shows earlier reviews. A dry
run leaves the saved status and diff unchanged.
If the daemon stops after recording that new approval, you do not need
to approve the same diff again on restart. A request for approval alone
does not count.

Keep `--diff-hash` in the suggested command for every proposal. Use the
full **Diff hash** from `kronik diff show` (abbreviated as `b3:...` in
some examples). Without it, you approve whichever diff is current when
the command runs. If the hash no longer matches, the command returns
`APPROVAL_DIFF_MISMATCH` and records nothing, even in a dry run. Review
the updated diff before approving it with its new hash.

The command prints the approved hash in full, including in a dry run.
For a multi-shard proposal, `approval.cluster.windows` gives the windows
of the approved hash.

```text
$ kronik promote p-246d24b5ec78 --reason "ship it"
error: APPROVAL_REQUIRED: proposal p-246d24b5ec78 needs an approval for this diff (fired: any-change)
hint:  Review kronik diff show p-246d24b5ec78, then run kronik approve p-246d24b5ec78 --diff-hash b3:a6f0d829bc1d548e8ba7bd9a815be5d5cfe2411d4357820e00da80e3acd3e9d5 --reason '...'
docs:  kronik explain APPROVAL_REQUIRED

$ kronik diff show p-246d24b5ec78
Diff of fork p-246d24b5ec78: main lsn 4 to 7
  counter   b3:b310bc634637 -> b3:66fee2b792c8
  Diff hash     b3:a6f0d829bc1d548e8ba7bd9a815be5d5cfe2411d4357820e00da80e3acd3e9d5   (kronik approve --diff-hash <hash>)
  Kinds         counter (changed code): 3 divergent turns, 0 errors introduced
  ...
Next     kronik diff show p-246d24b5ec78 --md
         kronik approve p-246d24b5ec78 --diff-hash b3:a6f0d829bc1d548e8ba7bd9a815be5d5cfe2411d4357820e00da80e3acd3e9d5 --reason "..."

$ kronik approve p-246d24b5ec78 --reason "reviewed the diff" --diff-hash b3:a6f0d829bc1d548e8ba7bd9a815be5d5cfe2411d4357820e00da80e3acd3e9d5
error: APPROVAL_DIFF_MISMATCH: the diff of proposal p-246d24b5ec78 changed: the request names b3:a6f0d829bc1d548e8ba7bd9a815be5d5cfe2411d4357820e00da80e3acd3e9d5, but the proposal's current diff is b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210
hint:  Read the diff again with `kronik diff show <proposal>`, then `kronik approve <proposal> --diff-hash <hash> --reason '...'`.
docs:  kronik explain APPROVAL_DIFF_MISMATCH

$ kronik diff show p-246d24b5ec78
...
  Diff hash     b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210   (kronik approve --diff-hash <hash>)
...
$ kronik approve p-246d24b5ec78 --reason "reviewed the diff" --diff-hash b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210 --dry-run
Dry run: proposal p-246d24b5ec78 can be approved, for its diff b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210; nothing was written
Next     kronik approve p-246d24b5ec78 --diff-hash b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210 --reason 'reviewed the diff'

$ kronik approve p-246d24b5ec78 --reason "reviewed the diff" --diff-hash b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210
Approved proposal p-246d24b5ec78 at lsn 10, for its diff b3:24b5785c8b5d369724750fbeebc054b4f4317a0111318c7f278968fe85008210
  Verified      through lsn 9
Next     kronik promote p-246d24b5ec78 --reason "..."   (catches up to HEAD first)
```

Between the `diff show` and the first `approve` above, traffic reached main
and a real promote caught the proposal up: the hash read first was no longer
the proposal's, so the approval was refused.

## kronik promote

`kronik promote <PROPOSAL> --reason <REASON> [--dry-run]`

Switches to a proposal's code. It first catches up: the root inputs that
arrived since the proposal run through the new code too, until the gap is
at most 2 seconds of logical time (`PROPOSAL_STALE` after 5 minutes). Then
the policy is evaluated again on the whole diff (`POLICY_DENIED`,
`APPROVAL_REQUIRED`), and one deployment switches the code of every kind
in the proposal, with one epoch and one LSN per shard; turns that start after it run
the new code of every kind, and turns that arrive while it is being
written wait for it. `Verified` says how many root inputs arrived after
the verified point and ran on the old code only. Every kind in the
proposal, skipped or changed, must still run on main the code main ran
for it when the proposal was made (or still not exist), else promote refuses with
`PROPOSAL_STALE` naming the deployment that changed it: another promote
or a rollback came first, and promoting would overwrite it. This is
checked before catch-up and again at the switch. A proposal replayed in
isolated mode alone (`--mode isolated`) with a sample below 100% is
refused with `BAD_REQUEST`: the root inputs its sample skipped never ran
through the new code, and its `verified_through_lsn` is the fork point.
Propose again with `--mode both` (the default), `--mode continuous` or
`--sample 100%`
([ADR 0184](../adr/0184-an-isolated-sample-is-not-promoted.md)).

If a single-node catch-up fails or you lose the connection, check
`kronik proposals show <PROPOSAL>` before retrying. If the switch already
committed, the proposal is `promoted`. Otherwise a retry can rebuild the
verified window rather than continuing a partially replayed round.

With several shards, catch-up checks the gap on **each** shard. Both a
dry run and a switch show `deployment.cluster.windows` and the hash of
the diff evaluated after catch-up (`deployment.diff_hash`). A dry run
does not replace the saved diff. `Shard 0 gap` (`deployment.unverified_inputs`)
counts old-code-only root inputs on shard 0, not across the cluster.
Each shard records its own count at the switch. A saved partial proposal
cannot be promoted as a whole-cluster one: on `PROPOSAL_STALE`, create
and review a fresh proposal.

Turns already running when the switch lands finish with the old code, and
such a turn can still call a kind the switch changed: old caller, new
callee, a pair no replay ran. When a change stops serving a message or
changes its meaning, keep the old message working for one release. An HTTP
request routed just before the switch runs on the new code of the kind it
was routed to.

```text
$ kronik promote p-d8e829aa6c7a --reason "ship it"
Promoted proposal p-d8e829aa6c7a at lsn 7, epoch 3
  Code          counter b3:9ae922b13c24 (schema 0)
  Verified      through lsn 6; 0 root inputs after it ran on the old code only
Policy   any-change -> APPROVAL REQUIRED (approved)
Next     kronik rollback 3 --reason "..."
         kronik actors list
```

## kronik rollback

`kronik rollback <EPOCH> [--by-replay [--mode continuous|both] [--threads <N>]] --reason <REASON> [--dry-run]`

Writes a new deployment with the code that was in force before the
deployment with this epoch (`kronik deployments list` shows the epochs).
When that deployment switched several kinds (a system proposal), the
rollback restores all of them in one deployment, at one LSN, or none of
them. A plain rollback, including a dry run, checks every kind against the
version in force after any earlier switch finishes. If it would lower even
one schema version, the whole rollback is refused with
`ROLLBACK_SCHEMA_CHANGED`. An unknown epoch gives `DEPLOYMENT_NOT_FOUND`.

A deployment cannot remove a kind, so rolling back a deployment that
added one (a system proposal with a new actor kind) is refused with
`BAD_REQUEST`, and none of its kinds is rolled back. To undo the other
kinds, propose their earlier components together, `kronik propose
<earlier components> --reason "..."`, and promote that; the added kind
keeps running, and a later proposal can change its code.

`--by-replay` (M13, [design](../design/m13-rebase.md)) rolls back also
after a schema change, without losing data: it creates a rebase proposal
`r-<12 hex>` whose fork starts just before the deployment (before any
migration) and replays every root input since then through the old code.
Its diff shows the state the old code would have produced
(`state.continuous`) and, under `Irreversible`, the external effects the
rolled-back code made that the old code would not have made, which no
rollback can undo. Nothing changes on main yet: `kronik approve` (always
required) and `kronik promote` switch main to that state and the old code
at one epoch, holding new requests for at most `[rebase] max_pause`.
Main's history stays. Creating it needs `propose` and `pii:read` (the
rebase replays on full data), and below `[log] disk_reserve` neither the
creation nor its promote is allowed (use plain `kronik rollback`). With
`--mode both`, `--threads` above the room the daemon's instance pool has
for replay workers and their calls is clamped to that room. Only main's
newest deployment can be
rolled back this way, and only when every kind of it existed before;
`--mode isolated` alone is refused. Needs `propose`; the promote needs
`promote`.

With several shards, review **every** window in the diff's `base.cluster`.
The start can move earlier to include both sides of a call; Kronik refuses
a cut that would lose the previous code, configuration or retained history.
After `UNAVAILABLE` during a switch, check `kronik proposal status <id>`
and `kronik deployments list` before retrying. See [cluster
operations](../guides/operations.md#rebase).

```text
$ kronik rollback 4 --by-replay --reason "undo the schema change"
Rebase proposal r-470545e1b8f2 rolls back epoch 4: replayed main since lsn 8 through the old code, verified through lsn 16

  Causes        1 origin, 2 consequences
                counter on message fetch-ok: 1 origin (1 roots)
                counter on message increment: 0 origins (1 roots)
  Responses     no HTTP root inputs
  Effects       0 changed, 0 added, 1 removed
                http.fetch GET 127.0.0.1/v1/charges/{}/extra: 1 change
  State         2 actors changed
                2 actors drifting over the window (cumulative)
  Errors        0 introduced, 0 fixed, 0 new orphaned calls
  Resources     fuel p99 -52.1%, memory p99 +0.0%
  Grounding     1 exact, 0 approximate, 0 synthetic (confidence 1.00)
  Irreversible  1 external effect of the rolled-back code the old code would not have made (cannot be undone)
                http.fetch GET 127.0.0.1/v1/charges/{}/extra (ok, replay-safe) in main:16

Policy   ALLOW
Next     kronik diff show r-470545e1b8f2 --md
         kronik approve r-470545e1b8f2 --diff-hash b3:... --reason "..."
         kronik promote r-470545e1b8f2 --reason "..."   (switches main's state and code)

$ kronik approve r-470545e1b8f2 --diff-hash b3:... --reason "read the diff"
...
$ kronik promote r-470545e1b8f2 --reason "undo the schema change"
Rebased main at lsn 20, epoch 5: the state is the old code's from lsn 8 on, and the old code runs
  Code          counter b3:e06fea7099d7 (schema 0)
  Rebased       2 replayed turns, verified through lsn 19; 1 irreversible effect
Next     kronik diff show r-470545e1b8f2 --md
         kronik actors list
```

```text
$ kronik rollback 3 --reason "back to steps of 1"
Rolled back epoch 3 at lsn 8, epoch 4: the code before it runs again
  Code          counter b3:d440473283f4 (schema 0)
Next     kronik actors list
```

## kronik watch

`kronik watch <EPOCH> --for <DURATION> --reason <REASON> [--async] [--dry-run]`

Watches a deployment (M11): compares the error rate and latency of its
kinds' turns after it with the equally long window before it, and
evaluates the policy's guards every 5 seconds, once a turn ran after the
deployment, until `--for` (at most 24h) has passed. A `rollback` guard that
fires rolls the deployment back (audit token `kronik`); a deployment that
changed a schema version alerts instead. Each guard that fires is a
`GuardTriggered` record in the log with the metrics it saw. Without a
`guard` key in the policy the default guards apply (see
[M11 watch design](../design/m11-watch.md) §2).

On a cluster with more than one shard, `watch` returns `NOT_IMPLEMENTED`,
including with `--async` or `--dry-run`: shard 0's log cannot show the
whole deployment's traffic. An unfinished watch fails at restart with the
same error instead of evaluating guards.

Only the latest deployment of its kinds can be watched (`BAD_REQUEST`
otherwise). A later deployment of any of them ends the watch `superseded`
without any action, so a watch never rolls back newer code.

Both windows must be covered by retained history. If the baseline cannot
be established, even `--dry-run` returns `BAD_REQUEST`; try a shorter
`--for` or a newer deployment. A watch that loses unread history or
cannot rebuild its windows at restart fails without acting on partial
metrics. An already committed rollback is still reported.

The watch runs in the daemon and survives the CLI and a restart. Without
`--async`, `kronik watch` follows it, prints the metrics and each guard
that fires to stderr, and ends with the watch; it exits 1 when the watch
rolled back or failed, or when a rollback guard fired and the rollback was
refused or failed. With `--async` it prints the watch's id at once. With
`--dry-run` it shows the metrics now and the guards that would fire. An
unknown epoch gives `DEPLOYMENT_NOT_FOUND`.

```text
$ kronik watch 3 --for 10m --reason "after promote"
w-3k9x2a7b1c0d: watching epoch 3 for 10m
w-3k9x2a7b1c0d: after 25 turns, 25 failed (100.0%), p99 2.1 ms; before 20 turns, 0 failed (0.0%), p99 1.9 ms
Watch w-3k9x2a7b1c0d of epoch 3: rolled_back
  For           10m
  Reason        after promote
  Metrics       after 25 turns, 25 failed (100.0%), p99 2.1 ms; before 20 turns, 0 failed (0.0%), p99 1.9 ms
  Fired         error-rate-up (rollback): rolled_back at lsn 61, epoch 4
Next     kronik deployments list
```

## kronik watches list

`kronik watches list`

Lists the watches with their status (`watching`, `done`, `rolled_back`,
`superseded`, `stopped`, `failed`) and the guards that fired.

```text
$ kronik watches list
ID              EPOCH  FOR  STATUS       FIRED
w-3k9x2a7b1c0d  3      10m  rolled_back  error-rate-up (rolled_back)
```

## kronik watches show

`kronik watches show <ID>`

Shows a watch: its status, the last metrics and the guards that fired. An
unknown id gives `WATCH_NOT_FOUND`. Exits 1 when the watch rolled back or
failed, or a rollback guard's rollback did not happen, also with `--json`.

```sh
kronik watches show w-3k9x2a7b1c0d
```

## kronik watches stop

`kronik watches stop <ID> --reason <REASON> [--dry-run]`

Stops a watch that is `watching`: it ends `stopped` and from then on
writes no record and rolls nothing back. Needs the `promote` scope. A
watch that is over gives `BAD_REQUEST`.

```text
$ kronik watches stop w-3k9x2a7b1c0d --reason "known slow migration"
Stopped watch w-3k9x2a7b1c0d of epoch 3: it alerts and rolls back no more
Next     kronik watches list
```

## kronik policy show

`kronik policy show`

Shows the policy rules in force as TOML: the rules last set, or the
default rules (see [M3 fork design](../design/m3-fork.md) §7 and
[ADR 0007](../adr/0007-policy-cel.md)). Then the guards of `kronik watch`
when they are not in the file: the default guards while the policy has no
`guard` key, or a note that there are none (`guard = []`). The JSON has
them in `guards`, with `default_guards`.

```text
$ kronik policy show
The policy rules set at epoch 2:

guard = []

[[rule]]
name = "any-change"
when = "diff.summary.changed"
action = "require_approval"

No guards: `kronik watch` measures and does not act.

Next     kronik policy test <proposal> --rules <rules.toml>
         kronik policy set <rules.toml> --reason "..."
```

The same file may hold `[[guard]]` tables for `kronik watch`; `policy
show` prints them with the rules. A guard may not refer to `diff`.

## kronik policy set

`kronik policy set <RULES.TOML> --reason <REASON> [--dry-run]`

Replaces the policy rules with the rules in a TOML file. Rules that do not
parse are refused with `BAD_REQUEST`. It replaces every rule: `strict.toml`
below has only `any-change`, so the default rules no longer apply.

The file may contain at most 64 KiB of UTF-8, including comments and
whitespace, and 64 `[[rule]]` and `[[guard]]` entries in total. These
limits also apply to `policy test` and to policies set by older versions.
If the recorded policy is too large, replace it with a smaller file;
Kronik never drops entries or falls back to the defaults.

```text
$ cat strict.toml
[[rule]]
name = "any-change"
when = "diff.summary.changed"
action = "require_approval"

$ kronik policy set strict.toml --reason "review every change"
Set the policy at lsn 5, epoch 2
Next     kronik policy show
```

## kronik policy test

`kronik policy test <PROPOSAL|FORK> [--rules <RULES.TOML>]`

Evaluates the rules in force, or the rules in a file, against a proposal's
or a fork's diff, and changes nothing. A rule that fails to evaluate counts
as firing.

```text
$ kronik policy test try --rules strict.toml
The rules in strict.toml for try
Policy   any-change -> APPROVAL REQUIRED
Next     kronik policy set strict.toml --reason "..."
```

## kronik preview create

`kronik preview create <PROPOSAL> [--ttl <DURATION>] [--no-pii] --reason <REASON> [--dry-run]`

Creates a preview of a proposal (M11): a fork of main's HEAD, named
`v-<12 hex>`, that runs the proposal's code (its changed kinds and the ones
it pins) on HEAD's state and takes new requests at its own URL. With
`[gateway] preview_domain` the URL is `<scheme>://<id>.<preview_domain>/`
and only that host reaches the preview; without it, the gateway's path
prefix `<scheme>://<host>/__preview/<id>/`, where `<host>` is the first
`[tls] domains` name, else the gateway's address (`0.0.0.0` shown as
`127.0.0.1`). The scheme is `https` when the gateway serves TLS, else
`http`. Each request is a root input of the fork, its turns go to the
fork's log, and its diff lists them as preview inputs. A preview makes no
live effects (I7) but one: a fetch without a stub is denied, except a GET
without secret headers to a host in `[fork] live_allowlist` whose grant's
effective delivery class is `replay-safe`, which goes out live. A preview
runs without personal data when the proposal does, with `--no-pii`, or for
a token without `pii:read`. It is deleted after
`--ttl` (default `[fork] preview_ttl`, 24 h). Creating one needs the
`fork` scope; at most 16 previews live at once (`PREVIEW_LIMIT`).

```text
$ kronik preview create p-1a2b3c4d5e6f --reason "show the new checkout"
Preview v-9f8e7d6c5b4a of proposal p-1a2b3c4d5e6f at lsn 12
  URL           http://127.0.0.1:8080/__preview/v-9f8e7d6c5b4a/
  Expires       2026-10-28T12:00:00Z
  Effects       only allowlisted replay-safe GETs go live ([fork] live_allowlist)
Next     curl http://127.0.0.1:8080/__preview/v-9f8e7d6c5b4a/
         kronik diff show v-9f8e7d6c5b4a --md
         kronik preview delete v-9f8e7d6c5b4a --reason "..."
```

## kronik preview list

`kronik preview list`

Lists the previews that have not expired, with their URLs.

```text
$ kronik preview list
PREVIEW         PROPOSAL        EXPIRES               URL
v-9f8e7d6c5b4a  p-1a2b3c4d5e6f  2026-10-28T12:00:00Z  http://127.0.0.1:8080/__preview/v-9f8e7d6c5b4a/
Next     kronik diff show v-9f8e7d6c5b4a --md
```

## kronik preview delete

`kronik preview delete <ID> --reason <REASON> [--dry-run]`

Deletes a preview before it expires: its state and directory go, and its
URL answers `PREVIEW_NOT_FOUND`.

```text
$ kronik preview delete v-9f8e7d6c5b4a --reason "reviewed"
Deleted preview v-9f8e7d6c5b4a
Next     kronik preview list
```

## kronik foreign add

`kronik foreign add <NAME> --image <REF> --port <PORT> [--cpu <CPUS>] [--memory <SIZE>] [--isolation gvisor|trusted|microvm] [--secret [VAR=]<SECRET>]... [--fork-mode recorded|sandbox] --reason <REASON> [--dry-run]`

Declares a foreign actor (M7) and starts it: a Linux program from an OCI
image, pinned by digest (`<registry>/<repo>@sha256:<digest>`, or a local
layout `oci-layout:<dir>`, made absolute), in gVisor with no outbound
network. Actors call it with [`http-client.fetch`](wit.md#http-client) on
`foreign://<NAME>/...` once [granted](#kronik-grant) `foreign:<NAME>`.
Writes a `ForeignActor` record; needs `operate`.
A layout outside `[foreign] layout_dirs` needs `admin` (the daemon reads it
as root); symbolic links inside a layout are refused. Pulls stop after
`[foreign] pull_timeout` (default 10 minutes) and above 8 GiB.
`--secret` passes a secret as an environment variable at every start (the
program sees the value), read as the effects of turns read it: from the
built-in store, or, for a name linked to an external secret manager, from the
node's cache or the backend (`SECRET_UNAVAILABLE` while the backend does not
answer and nothing is cached; the next start retries). A link made later is
seen by the next start. `trusted` runs plain runc with a warning, a
seccomp filter and no user namespace: it is not a security boundary.
`microvm` (M20) is an opt-in that gives the actor a VM of its own; its proofs
passed on GitHub-hosted Ubuntu 24.04 runners, virtual machines with nested KVM on an AMD host and on an Intel host, on 2026-11-14. Its VMM runs as the
daemon's own user under a launcher of Kronik's (not Firecracker's jailer),
and its sandbox forks all resume one snapshot, so values a program holds in
memory repeat across forks (the
[operations guide](../guides/operations.md#foreign-actors) says what that
means). It runs the image in a
Firecracker VM with a pinned guest kernel and no network device; it needs a
usable `/dev/kvm` and the pinned tool bundle in `[foreign] microvm_dir`, and
without KVM the add is `KVM_UNAVAILABLE` (use `gvisor`) and nothing is
written. `--fork-mode` (M14) says how forks answer calls to it: `recorded`
(the default) matches production's recordings; `sandbox` (gVisor or microVM)
checkpoints the actor
with every snapshot, and each continuous fork gets a copy from the nearest
checkpoint, with no network and its own disk, deleted with the fork; its
answers are graded `forked`.
To change the mode, remove and add the actor again. Errors:
`FOREIGN_EXISTS`, `IMAGE_INVALID`, `RUNSC_MISSING`, `RUNC_MISSING`,
`SECRET_NOT_FOUND`, `SECRET_UNAVAILABLE`, `SCOPE_MISSING`, `UNAVAILABLE` when the image's new
layers do not fit above `[log] disk_reserve`, and `FOREIGN_UNAVAILABLE`
when another daemon holds `[foreign] run_dir` or the registry (or layout
directory) did not answer within `[foreign] pull_timeout`.
`SECRET_UNAVAILABLE` also comes while the node cannot load its secret values,
which the answer is scrubbed with: the add is then refused before the image
is fetched and declares nothing, so run it again once they load. See
[the M7 design](../design/m7-foreign.md) and
[the M14 design](../design/m14-foreign-forks.md).

```text
$ kronik foreign add echo --image oci-layout:examples/dist/foreign-echo.oci --port 8080 --reason "echo for tests"
Added foreign actor echo (epoch 3, main:3): running
Image    oci-layout:/srv/kronik/examples/dist/foreign-echo.oci@sha256:eef33d7c…
Sandbox  port 8080, 1 CPU, 512 MiB memory, isolation gvisor (systrap)
Secrets  none
Next     kronik grant <kind> foreign:echo --reason "..."   (then call foreign://echo/... from the kind)
         kronik foreign logs echo
```

## kronik foreign list

`kronik foreign list`

The declared foreign actors with their state (`starting`, `running`,
`backoff`, `stopping`), restarts, the last exit, limits and fork mode
(`FORKS`: `recorded`, `sandbox`, or `sandbox (lsn N)` with the newest
checkpoint).

```sh
kronik foreign list
```

## kronik foreign cleanup

`kronik foreign cleanup [--config <PATH>] [--data-dir <PATH>] [--json]`

Run on the host while the daemon is stopped (the systemd unit's
`ExecStopPost=`): deletes what the sandboxes of a daemon that stopped,
crashed or was killed left behind: runsc containers, network namespaces,
bridge sockets, every `bundle/config.json` (they hold secret values),
including those of fork copies (M14), partial checkpoints, and the cgroup
parent, and unmounts runsc's `null-netns`. Refused with
`UNAVAILABLE` while a daemon holds `[foreign] run_dir` or the data
directory's lock. Run it as root or as the nonroot service user (the unit's
`ExecStopPost=` does): as root against a nonroot installation (a data
directory owned by the `kronik` user) it first becomes that owner, and as the
service user it enters the pinned Kronik user namespace when a runtime
directory exists, so it leaves no file owned by root and needs no host
capability. A runtime directory that is gone is not recreated.
The data directory comes from `--data-dir`, `KRONIK_DATA_DIR` or the
configuration, as for `serve`. What it could not remove or list is printed
as a warning on stderr, counted in `failed` (`--json`), and makes the exit
code 1 (the unit's `ExecStopPost=-` ignores it).

For a stopped, allocated fixture only (never a shared runtime directory):

```sh
kronik foreign cleanup --config /owned/fixture/kronik.toml --data-dir /owned/fixture/data --json
```

## kronik foreign logs

`kronik foreign logs <NAME> [--tail <N>]`

The last lines (default 200) the program and its runtime wrote; values of
secrets are replaced by `[secret:<name>]`. Needs `operate`.

```sh
kronik foreign logs echo --tail 20
```

## kronik foreign remove

`kronik foreign remove <NAME> --reason <REASON> [--dry-run]`

Stops the sandbox and writes a `ForeignActor` remove record; the data
directory `foreign/actors/<NAME>/data` is kept, its checkpoints are
deleted. Needs `operate`.

```sh
kronik foreign remove echo --reason "retire the owned echo fixture" --dry-run
```

## kronik userns pin

`kronik userns pin [--user <NAME>] [--dry-run] [--json]`

Host setup for the nonroot daemon (M21, ADR 0060). As root, creates the Kronik
user namespace, owned by the `kronik` user, with id 0 mapped to that user and
ids 1-65535 to its range in `/etc/subuid` and `/etc/subgid`, and pins it at
`/run/kronik-userns/user`. Its range is the first line for the user, by name
or uid, of at least 65,536 ids starting at or above 100000 that overlaps no
other line of the file. The namespace denies `setgroups(2)`, so that its
uid 0 cannot drop the supplementary groups the service runs with. A namespace
already pinned there with the same owner and maps that denies `setgroups`, and
a matching root-only creation record, is kept; any other namespace or file at
that path (one pinned by an earlier version, which allows `setgroups`,
included) is refused, never replaced or adopted.
`kronik-userns.service` runs it before `kronik.service`. The identity files
must be root-owned and not writable by others, and the user must not be
root. Without user namespaces, the user or a safe range:
`ROOTLESS_UNAVAILABLE`. A local command: `--url` and `--token` are refused.
`--dry-run` shows the plan and changes nothing.

```sh
kronik userns pin --dry-run
```

## kronik userns unpin

`kronik userns unpin [--user <NAME>] [--dry-run] [--json]`

As root, removes the pinned namespace, but only one whose root-only creation
record and unchanged identity still match: a replacement or an unrelated file
at that path is left alone. The service unit stopping does not unpin it, so a
restart of the pin unit never strands a running daemon in another namespace.
Change the `kronik` user's identity only with the daemon and its consumers
stopped. `--dry-run` validates the record and changes nothing.

```sh
kronik userns unpin --dry-run
```

## kronik userns status

`kronik userns status [--user <NAME>] [--json]`

Whether a namespace is pinned, its owner and maps, whether it denies
`setgroups(2)`, the `kronik` user's ranges, and whether they match, so that the
daemon can enter it. Any user may run it;
only the owner and root can read the maps.

```sh
kronik userns status --json
```

## kronik stubs set

`kronik stubs set <TARGET> <RULES.toml> --reason <REASON> [--dry-run]`

Replaces how forks answer effects to `TARGET` (`http:<host>` or
`foreign:<name>`) that have no recording (M12): writes one
`SimulatorConfig` record, so the configuration is history, and every
replay uses the one in force at its fork point (I5), plus the overrides its
request carries (`--simulators`; an override can turn the model off for a
target, never on). Needs `operate`. The
file holds `[[stub]]` rules (as for `kronik replay --stub`; each
`url_prefix` must be on the target, an IPv6 host in brackets as a fetch
URL spells it: `http://[::1]/` on `http:::1`), `contract = "<file>.json"` (an OpenAPI
3 document in JSON, at most 1 MiB, path relative to the rules file),
`neighbor = true` (reuse the most similar recorded request to the same
route) and `model = true` (allow the model simulator, see
[model provider calls](../guides/operations.md#simulatorsmodel)). Unknown keys
are an error; an empty file clears the target. See
[the M12 design](../design/m12-simulators.md).

```text
$ cat charges.toml
contract = "charges.openapi.json"
neighbor = true

[[stub]]
method = "GET"
url_prefix = "https://api.example.com/v1/health"
body = "ok"

$ kronik stubs set http:api.example.com charges.toml --reason "fake the charges API in forks"
http:api.example.com now has 1 stub rule, a contract, neighbor (epoch 5, LSN 42).
Next     kronik simulators list
```

A fork effect without a recording tries, in order: request stub rules
(`--stub`), the target's stub rules, the `[fork] live_allowlist`, the
contract, the neighbor, the model, and else fails closed. Every answer
except a live one is synthetic and labeled with its simulator: the diff's
effect items say `grounding: synthetic` with `simulator` `stub`,
`contract`, `neighbor`, `model` or `fail-closed`,
`grounding[*].synthetic_by` and `summary.synthetic_by` count them, and
`kronik trace` shows the label on fork turns. A fork uses the target's
configuration as of its fork point (I5). Clearing the target on main does
not revoke model access for an earlier fork point. To disable it there,
use a [replay override](#kronik-replay). Policy evaluates the resulting
diff after replay. A rule can forbid synthetic answers per target, for
example:

```toml
[[rule]]
name = "no-model-for-payments"
when = "diff.grounding.exists(t, t.host.endsWith('payments.internal') && has(t.synthetic_by) && has(t.synthetic_by.model))"
action = "deny"
```

## kronik simulators list

`kronik simulators list`

The simulators in the order they are tried, whether the model simulator is
configured (endpoint host and model, never the key), and each target's
configuration: stub rules, contract title, neighbor, model, epoch and
reason.

```sh
kronik simulators list
```

## kronik privacy mode

`kronik privacy mode on|off --reason <REASON> [--dry-run]`

Turns privacy mode on or off (M8). With it on, values with a subject that
are written from then on are sealed with their subject's key. Values
written before stay as they are. With it off, new values are stored in the
clear, and sealed values stay sealed. Asking for the mode that is already
in force records nothing. Needs `operate`.

A value gets its subject from the message's `subject`, from the SDK's
`subject`, or, for HTTP root inputs, from `privacy.subject_from` in
`kronik.toml`. That setting is `header:<name>` (the value of a request
header) or `jwt:<claim>`, usually `jwt:sub`: that claim of a bearer JWT.
The gateway does not verify the JWT's signature; it only reads the claim.
The subject tags data for sealing and erasure and authenticates nothing.
`subject_from` is refused at start unless `[gateway] trusted_proxies` lists
the proxy that may set it; a peer that is not listed gets 400 `BAD_REQUEST`
and not another subject's saved response. A missing header, token or
claim gives no subject; one that can't be used gives 400 `BAD_REQUEST`.

```text
$ kronik privacy mode on --reason "GDPR: seal personal data" --dry-run
Dry run: privacy mode would turn on (epoch 1); nothing was written
Next     kronik privacy mode on --reason 'GDPR: seal personal data'

$ kronik privacy mode on --reason "GDPR: seal personal data"
Privacy mode is on (epoch 1, lsn 3)
Values with a subject written from now on are sealed with their subject's key;
values written before stay as they are.
Next     kronik privacy status

$ kronik privacy mode on --reason "again"
Privacy mode was already on; nothing was recorded
Next     kronik privacy status
```

## kronik privacy status

`kronik privacy status`

Shows privacy mode, the configuration epoch it was last set in (`none yet`
before the first change), the keystore's counts, how many erasures still
have a plain value in the log, in `state.db` (a state value, a queued
timer or message body, a saved response, a dead letter, an open turn's
recorded effect) or in flight from before the erasure (an input still
queued, a turn that runs across it), and reseal progress. Erasures also
count as pending while the subject's blobs await deletion. If a rewritten
segment or sealed blob has not been replaced in object storage yet, the
command says the shipped copy still holds the old bytes. Needs `read`.

```text
$ kronik privacy status
  Mode          on (epoch 1)
  Keystore      0 subjects, 0 keys, 0 erased
  Erasures      0 still have a plain value in the log, state.db or in flight
  Reseal        0 of 0 segments, 0 values sealed, 0 tombstones, 0 blob files sealed
Next     kronik privacy mode off --reason "..."
```

## kronik privacy erase

`kronik privacy erase <SUBJECT> --reason <REASON> [--dry-run]`

Erases a subject (M8), such as `user:42`, for a request under GDPR article
17. It deletes the subject's keys, so its sealed values can't be read again
anywhere: in the log, in the state, in replays and in forks. It also
deletes the subject's SQL rows. If another subject's row references one of
those rows, the command fails with `ERASURE_BLOCKED` and writes nothing:
the keys stay, and no `Erasure` record is appended. If the commit fails
after the keys were deleted, the daemon stops, the rows are already hidden,
and a restart records the erasure; do not erase again before that restart.
A turn that is running
and changes such rows blocks it the same way until it has ended, also after a
dry run that succeeded. An input that held a value of the subject
before the erasure fails its turn with `SUBJECT_ERASED` instead of
reaching the actor, and a turn that runs across the erasure records the
erased marker in place of the subject's values; if its SQL depends on a row
that went, it fails with `SUBJECT_ERASED`. An `Erasure` record keeps
the reason and the caller. `key version 0` means the subject had no key: none of its
values was sealed. Values that were written with privacy mode off are
still plain in the log until they are resealed, and the command warns with
their count. `blobs` counts the subject's local blob files deleted and
`pending_blob_objects` counts objects the shipper still has to delete.
When `complete_after_ms` is set, the command prints that wall time. The
erasure counts as complete after it, once reseal and snapshot replacement
have run. In a cluster of several shards (M16, ADR 0181) the
erasure takes effect on every shard before the command answers; with a shard
that has no leader it fails with `UNAVAILABLE`, and nothing is erased. Needs
`operate`.

```text
$ kronik privacy erase user:42 --reason "GDPR art. 17 request #1182" --dry-run
Dry run: subject user:42 can be erased (epoch 2); nothing was written
Erasure is complete after 2027-01-22T23:20:29Z, once reseal and snapshot replacement have run.
Next     kronik privacy erase user:42 --reason 'GDPR art. 17 request #1182'

$ kronik privacy erase user:42 --reason "GDPR art. 17 request #1182"
Erased subject user:42: its sealed values can't be read again (key version 0, epoch 2, lsn 4)
Erasure is complete after 2027-01-22T23:20:29Z, once reseal and snapshot replacement have run.
Next     kronik privacy status

$ kronik --json privacy erase user:43 --reason "GDPR art. 17 request #1183"
{"dry_run":false,"subject":"user:43","key_version":0,"epoch":3,"lsn":6,"plain_values":0,"complete_after_ms":1800660029146,"blobs":0,"pending_blob_objects":0}
```

## kronik privacy reseal

`kronik privacy reseal --reason <REASON> [--dry-run]`

Rewrites closed log segments and seals subjects' plain blob files in place.
Requires a keystore and privacy mode on (`BAD_REQUEST` otherwise).
A tagged plain value in the log becomes sealed with the
subject's current key; a value of an erased subject becomes a tombstone.
The rows the rewritten records hold in `state.db` follow: state values, the
bodies of pending timers and undelivered messages, saved responses and dead
letters. The segment still being written is left until it rolls.
`--dry-run` reports how many closed segments and blob files would change
and writes nothing. Needs `operate`.

```text
$ kronik privacy reseal --reason "seal history written before privacy mode" --dry-run
Dry run: reseal would rewrite 2 closed segments and seal 0 blob files; nothing was written
Next     kronik privacy reseal --reason 'seal history written before privacy mode'

$ kronik privacy reseal --reason "seal history written before privacy mode"
Resealed 2 closed segments
Next     kronik privacy status
```


## kronik snapshot list

`kronik snapshot list`

Lists snapshots of main, newest first (M6). Needs `read`. A snapshot is a
consistent copy of the materialized state at one LSN: `state.db`, every
actor database and the secret store. The daemon also takes one on a
schedule and on a controlled shutdown.

```text
$ kronik snapshot list
id                         lsn  state hash                                                            bytes    reason  shipped  created
main-00000000000000000012  12   b3:9f2c1a0e4b7d8c6a5e3f1d0c9b8a7061524332415069788a7b6c5d4e3f2a1b0  1.2 MiB  manual  no       2026-10-25T10:00:00Z
Next     kronik snapshot create --reason "..."
```

`shipped` is yes when `<data_dir>/ship.json` records both the LSN and the
current manifest's digest. A replacement at the same LSN shows no until
the new files are published and the old ones removed.

## kronik snapshot create

`kronik snapshot create --reason <REASON> [--dry-run]`

Takes a snapshot now (`POST /v1/snapshots`, scope `operate`). The reason is
required, as for every mutation; the snapshot record itself is marked
`manual`. `--dry-run` reports the LSN it would capture and writes nothing.
Nothing is taken when nothing has been applied since the last snapshot,
unless that snapshot still holds SQL rows an erasure deletes: a new one then
replaces it once the erasure's deletes have committed (#1457). Whether
it publishes a new snapshot or reuses a clean one, the daemon removes
older local snapshots that record an erasure but still hold the SQL rows
they should have deleted (#1761, #1858).
While an erasure's deletes wait for an open SQL turn, no snapshot is taken:
the command answers `UNAVAILABLE` and says to run it again once that turn
has ended (#1459). When those deletes failed as the turn ended, it says that
the deferred delete has not committed: the daemon runs it again at every
`[retention] snapshot_interval`, before the actor's next turn and at a
start, and logs why it fails (#1662).
Every snapshot also checkpoints the `--fork-mode sandbox` foreign actors
(M14); `kronik foreign list` shows the newest checkpoint.

```text
$ kronik snapshot create --reason "before the deploy" --dry-run
Dry run: a snapshot of main at lsn 12 would be taken; nothing was written
Next     kronik snapshot create --reason 'before the deploy'

$ kronik snapshot create --reason "before the deploy"
Snapshot main-00000000000000000012 at lsn 12
  State hash    b3:9f2c1a0e4b7d8c6a5e3f1d0c9b8a7061524332415069788a7b6c5d4e3f2a1b0
  Bytes         1.2 MiB
Next     kronik snapshot list
```

## kronik integrity

`kronik integrity [--through <LSN>]`

Prints the applied LSN, the state hash, a hash of the log still on disk,
and the retention window (`GET /v1/integrity`, scope `read`). A restore is
checked by comparing the hashes with the source node. A restored node's
first start appends one `restore` audit event after the source's last
record (M28), so compare its log through the source's applied LSN:
`kronik integrity --through <the source's applied LSN>` on the restored
node gives the source's log hash, its state hash is the source's, and
`kronik audit show --from <that LSN + 1>` shows the one `restore` line.
`--through` hashes the log only through that LSN (1 to the applied LSN;
`through_lsn` in the JSON). Log first LSN is the oldest
record retention has kept. The window is `[retention] history` back from
the newest logical time; a fork point before the cutoff is refused.

The state hash needs temporary space for the databases and their WALs
above `[log] disk_reserve`. If a file will not fit or the copy fails, the
command stops and reports `UNAVAILABLE` with the cause. Free space or fix
the reported I/O error before retrying. If the applied state kept moving,
retry during quieter traffic. Neither failure means the data is corrupt.

While an erasure's deletes wait for an open SQL turn, the state hash is
not taken: the command answers `UNAVAILABLE` and says to run it again once
that turn has ended (#1459), or, when those deletes failed as the turn
ended, that the deferred delete has not committed and is retried at each
snapshot interval (#1662). Sealed values whose subject key the keystore
lacks fail the check with `KEYSTORE_INCOMPLETE` and exit 1:
`keys_missing_count` says how many subjects for every caller, and
`keys_missing` names them only for a token with `pii:read` (#1518).
If a log record fails its check or the log ends before the LSN being
checked, the command reports `STORAGE_CORRUPT` instead of returning a hash
of a shorter log. A segment the daemon cannot read is `INTERNAL`, with
the I/O error (#1715).

```text
$ kronik integrity
Applied LSN   13
State hash    b3:9f2c1a0e4b7d8c6a5e3f1d0c9b8a7061524332415069788a7b6c5d4e3f2a1b0
Log hash      b3:1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80
Log first LSN 1
Window        7 days back from logical time 1761400000000 (cutoff 1760795200000)
Next     kronik snapshot list
```

## kronik blobs status

`kronik blobs status`

The blob store of M25 (`GET /v1/blobs`, scope `read`): how many blobs its
index keeps (those a record within retention or the state references) and
their bytes, the floor (records at or after it keep their blobs: the lowest
of the log's first LSN, each fork's point + 1 and each replay's floor), the
leases the daemon holds (turns, uploads, streams, downloads, replays), the
free disk and `[blobs] disk_reserve`, and the collector's last pass since the
daemon started. A node without a blob store (an embedded test node) says so. The
`kronik blobs` commands round the sizes they show to a tenth of a binary
unit (`30.0 MiB`); `--json` has the exact bytes.

```text
$ kronik blobs status
Indexed      12 blobs, 310.4 MiB
Floor        lsn 1190
Leases       2
Disk         88.1 GiB free, reserve 4.0 GiB
Last pass    14 files (311.0 MiB) left, 3 deleted (40.2 MiB), 1 candidates, floor lsn 1190
Next     kronik blobs gc --dry-run
```

## kronik blobs inspect

`kronik blobs inspect <HASH> [--verify]`

One blob (`GET /v1/blobs/{hash}`, scope `read`): its size, its subject (only
with `pii:read`), whether its frames are sealed, the first and last records
that referenced it, its state and what keeps it: `log` (a record at or
after the floor), `held` (an actor holds it, named as `kind/key`), `pin` (a
row of the state that carries it: a queued message, a timer, a dead letter,
a saved idempotent response or `call` outcome, an open turn or one of its
effects), `snapshot`, `fork` or `lease`. The state is `live`, `erased`
(its subject was erased), `missing` (referenced, but not in the store:
`BLOB_MISSING`) or `loose` (in the store, never referenced: the collector
deletes it). `--verify` also reads the whole file and checks every frame
and its identity; a file that does not check out exits 1. A blob this node
does not know is `BLOB_NOT_FOUND`. On a cluster of several shards, a blob
that shard 0's node does not know is looked up on every other shard's node,
and the first that has its index row (else its file) answers: a blob an
actor of another shard wrote is in that shard's store. Unless one of them
has its index row, a shard that has no leader at the moment fails the
search with `NOT_LEADER`, which can be retried: the row may be that shard's.

```text
$ kronik blobs inspect b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9
Blob         b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9
State        live
Size         30.0 MiB
Referenced   lsn 1203 to lsn 1203
Sealed       no
File         30.0 MiB
Kept by
root  what
log   a record at lsn 1203 (floor lsn 1190)
Next     kronik blobs get b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9 -o FILE
```

## kronik blobs get

`kronik blobs get <HASH> [-o <FILE> [--json]]`

Writes a blob's bytes to `FILE`, or to standard output
(`GET /v1/blobs/{hash}/content`, scope `read`, and `pii:read` for a
subject's blob). The bytes go through the secret output matcher, as every
answer of the daemon does: a secret value in them reads `[secret:NAME]`.
The CLI requests `application/octet-stream`. It accepts only HTTP 200
with that media type, even for an empty blob. A proxy's HTML page or an
unexpected 204 fails with `UNAVAILABLE` before any bytes are written.

`--json` requires `-o FILE` (or `--output FILE`). The CLI writes the blob
to the file and prints one JSON object with `hash`, `path` and `bytes`
(the number of bytes written). Without a file, `--json` exits 1 with a
`BAD_REQUEST` JSON error before contacting the daemon. Omit both options
to stream the bytes to stdout.

The daemon reads the blob to count and check what it sends, so the
transfer has its exact length, which can differ from the stored size.
When that is at most 1 MiB, it is sent from this read; a larger blob is
read a second time as it is sent. With `-o`, the CLI replaces the file
only after the whole transfer succeeds. A cut transfer fails, but bytes
already written to standard output cannot be taken back. A download may
take as long as the blob needs: it times out with `UNAVAILABLE` if the
daemon stays silent for an hour while it counts or between two parts of
the body.

Only blobs that a record within retention or the state references can be read:
`BLOB_NOT_FOUND` otherwise, `SUBJECT_ERASED` for an erased subject's blob,
`KEYSTORE_INCOMPLETE` for a sealed blob whose key the keystore lacks (the
error does not name the subject).
A blob file that fails its check is `STORAGE_CORRUPT`; one the daemon
cannot read is `INTERNAL`, with the I/O error. On a cluster of several
shards, a blob that shard 0's node does not know is read from the shard
whose node has it, as `inspect` finds it: from that shard's node when this
member leads the shard, else from a copy of the file that the shard's
leader sends, checked and deleted once it is read. A shard that has no
leader at the moment fails the search with `NOT_LEADER` when no other shard
has the blob's index row, and a copy that cannot be fetched with
`UNAVAILABLE`; both can be retried.

```text
$ kronik blobs get b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9 -o report.pdf
Wrote b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9 (30.0 MiB) to report.pdf
```

## kronik blobs list

`kronik blobs list --actor <KIND/KEY> [--after <HASH>] [--limit <N>]`

The blobs an actor holds (`GET /v1/actors/{kind}/{key}/blobs`, scope
`read`), by hash, 100 at a time (`--limit` up to 1000): each one's size, its
subject (only with `pii:read`) and the record that made the actor hold it.
`--after` takes the `next` of the previous page.

```text
$ kronik blobs list --actor media/alice
blob                                                                 size      subject  held since lsn
b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9  30.0 MiB  -        1203
Next     kronik blobs inspect b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9
```

## kronik blobs gc

`kronik blobs gc --dry-run [--verify]`
`kronik blobs gc --reason <REASON> [--immediate] [--dry-run]`

The collector (M26 §6). With `--dry-run` alone (`GET /v1/blobs/gc`, scope
`read`) it lists every blob file of main's store that nothing keeps now,
and why: `loose` (no record ever referenced it: a turn that failed, or
wrote a blob and did not answer with it or keep it, a crash before the
commit), `released` (its last holder released it, named in `released_by`,
and that record is below the floor), `out-of-retention` (its last reference
is below the floor) or `erased`. `--verify` also recomputes the pins of the
index from the rows they mirror (queued messages, timers, dead letters,
saved responses and `call` outcomes, open turns and their effects) and
lists any difference as `drift`, which should always be empty: `missing`
(a row carries a blob that no pin keeps, so the collector could delete it
under the row) or `extra` (a pin that no row accounts for). Drift exits 1.
The pins of a row that is gone are not drift: the next retention pass
deletes them. The check reads every such row at once, and the daemon applies
no record meanwhile: on a node with a long mailbox, run it when traffic is
low. A pass deletes a file without a root when the previous pass found
it without one too, so a file goes within two passes; the daemon runs a pass
after every retention pass and every `[blobs] gc_interval`. With `--reason`
(`POST /v1/blobs/gc`, scope `operate`) it runs a pass now; `--immediate`
deletes every file without a root at once, and `--dry-run` with a reason
says what such a pass would delete. A non-dry run records `blobs.gc`
before the pass and `blobs.gc.failed` with the error code on failure.
Revocation stops new deletions, not ones already admitted. The counts
are in the command's answer and `kronik blobs status`, not the intent.

```text
$ kronik blobs gc --dry-run --verify
blob                                                                 reason            bytes     last lsn  deleted by
b3:4f1c09ab77e9d0c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9  out-of-retention  30.0 MiB  1203      next pass
1 files (30.0 MiB) without a root; 12 kept; floor lsn 1290.
Pins         match the rows they mirror
Next     kronik blobs gc --reason "..."
         kronik blobs gc --immediate --reason "..."

$ kronik blobs gc --reason "free the disk now" --immediate
Deleted 1 files (30.0 MiB); 0 candidates for the next pass; 12 files left.
Next     kronik blobs status
```

## kronik export status

`kronik export status`

Shows every export stream of the daemon (M28): `traces` (spans over OTLP,
`[otel]`) and `audit` (`GET /v1/export`, scope `read`). For each: whether
it is on, the sink's scheme and host only (never a path, query or
credentials), the cursor (the last LSN the sink acknowledged), the lag
behind the applied LSN, the last success, the last error's code (such as
`http_503`, `connect` or `timeout`; never its text) and the gaps retention
made since the start. With `--json`, `stalled_ms` is, while there is lag,
the time since the last delivery (or since the start without one);
`kronik doctor` warns on it. A configuration change (a grant, a deployment, a
policy) that lands while a stream is reading a batch makes that read fail once
with `UNAVAILABLE`; the stream reads the batch again about a second later, so
the last error can read `UNAVAILABLE` for that moment without a sink being
down. Nothing is lost or sent twice.
`storage_sync` means any sync failure or EIO latched the file writer:
it makes no later filesystem attempts or cursor acknowledgements.
The node remains usable. Repair/quarantine storage, create a new writer
and safely rewind; restart alone does not prove durability repaired.
`s3_unsupported` means the audit backend cannot perform the required atomic
create; no cursor advances. Configure a supporting backend, not an overwrite
fallback. Current archive names are monotonic, independent of clock rollback:
`audit-v2-<sequence>.jsonl` locally and `audit/v2/<sequence>.jsonl` remotely.
The `v2` names the numbering scheme; the lines in them are
`kronik.audit/v3`.
Keep the remote namespace append-only; see the operations guide for rotation
and backend-consistency requirements.

```text
$ kronik export status
stream  enabled  sink                   cursor  lag  last success          last error  gaps
traces  yes      http://127.0.0.1:4318  41      0    2026-10-27T09:12:04Z  -           0
audit   yes      file://                41      0    2026-10-27T09:12:04Z  -           0
```

## kronik export rewind

`kronik export rewind <STREAM> --to <LSN> --reason <REASON> [--dry-run]`

Moves a stream's cursor back, so that the records after `--to` are sent
again, after a sink lost them (`POST /v1/export/{stream}/rewind`, scope
`operate`). `--to` is at most the cursor, and not before the record before
the first retained one (`AUDIT_RANGE_GONE`). For `audit`, retention is held
from `--to` at once. A stream that is off answers `EXPORT_NOT_CONFIGURED`.
The rewind writes audit intent before its effect; failure records an event
and stable code. An owned task preserves the request if the caller
cancels. New requests wake retries, survive older acknowledgements, and
begin a new generation with a checkpoint exactly at its earliest cut.
Pending replay clears only when that generation reaches its replay head.
For traces, causal state is rebuilt at `--to` from retained source records.
The hold is restored before exporter startup and moves only after durable
checkpoints. Current control/checkpoint and restore behavior is exercised
by the exporter integration and actual binary audit tests.

```text
$ kronik export rewind audit --to 1200 --reason "the bucket lost a day"
audit resends from LSN 1201 (its cursor was 1342)
Next     kronik export status
```

## kronik audit show

`kronik audit show [--from <LSN>] [--limit <N>]`

Prints the audit lines (`kronik.audit/v3`) of main's log from `--from` (the
first retained record by default), as an audit sink receives them, also
when no sink is set (`GET /v1/audit`, scope `admin`: the lines name tokens
and callers). `--limit` is 1 to 1000 lines, 100 by default; a page ends
between records. `--json` prints the lines in full.
Unavailable secret inventory returns HTTP 503 `SECRET_UNAVAILABLE`
rather than an unscrubbed projection.

```text
$ kronik audit show --limit 3
lsn  action         at                    token       reason
1    deploy         2026-10-27T09:10:00Z  unix:uid=0  first version
3    send           2026-10-27T09:10:02Z  unix:uid=0  check the key
3#1  secret.reveal  2026-10-27T09:10:02Z  unix:uid=0  check the key
Next     kronik audit show --from 4
```

## kronik audit verify

`kronik audit verify [--sink <URL>] [--from <LSN>] [--to <LSN>] [--config <PATH>] [--data-dir <DIR>]`

Compares an audit sink with main's log (m28-otel §4.5): every audited
record in (`--from`, `--to`] must have its line, deduplicated by `lsn`,
`effect` and `record_hash`, and equal in kind, action, token and time;
no line may be extra or conflict with the log's record. Known schema,
source-derived hash and identity fields are validated. New emissions are
`kronik.audit/v3`, whose `record_hash` (`b3k:v3:`) is keyed with the master
key, so verification loads the master key as the daemon does. Legacy v2 and
v1 lines are read too, and retries in mixed formats count as one logical
source item. Only trusted source restore records authorize superseding a
tail, never a sink's own restore claim. Restore/gap positions are
validated action-specific `u64`: JSON numbers in v3 and v2, decimal
strings in v1.
Needs no daemon: it reads the data directory (`--data-dir`, else `server.data_dir`)
and the sink, `--sink` or `[audit] sink`: a `file://` directory or an
`s3://` bucket (with `[audit] endpoint` and the `AWS_*` variables). A
webhook cannot be read back. `--from` defaults to the record before the
first retained one, `--to` to the audit cursor in `export.json`. It prints
the report, and exits 1 unless the sink is complete. If the log ends before
the requested upper LSN, verification stops with `STORAGE_CORRUPT` rather
than checking a shorter range. Run as root against a data directory that
the nonroot service owns, it reads the master key and
the credentials of an `s3://` sink as root, then gives up root and reads the
log, `export.json`, the stores and the sink as that user. The command refuses
any segment, `export.json`, `file://` sink file or `s3://` sink object larger
than 4 GiB. This limit applies to each object under both `audit/` and
`audit/v2/`. A store in `keys` may be at most 64 GiB. All of these local
files must be regular files with one link.

```text
$ kronik audit verify --sink file:///var/log/kronik/audit/
Complete: file://: 1342 audited items in (0, 1342], 1342 distinct lines
```

## kronik token create

`kronik token create --name <NAME> [--scopes <SCOPE>,...] --reason <REASON> [--dry-run]`

Creates an API token (M5): a bearer credential with scopes, for an agent,
a script or a person. The scopes are `read`, `fork`, `propose`, `approve`,
`promote`, `operate` (grants, limits, secrets, messages and resends on
main), `pii:read` and `admin` (every scope, and tokens); without
`--scopes` a token gets an agent's `read,fork,propose`. Every change the
token makes is recorded as `token:<name>` with its reason, so a name is
never reused, even after a revoke. Creating tokens needs `admin`. The token
is printed once; Kronik stores only its hash, in `keys/tokens.db`.

If the output is lost, check `kronik token list` on the same daemon. If the
token is live, revoke it with `kronik token revoke <name> --reason "lost output"`.
Fix the output destination and create a replacement under a new name.

```text
$ kronik token create --name agent-1 --reason "the CI agent"
Created token agent-1, recorded as token:agent-1
  Scopes        read, fork, propose
  Token         kronik_EXAMPLEexampleEXAMPLEexampleEXAMPLEexampleE
This is the only time the token is shown; Kronik keeps only its hash.
Give it to its holder through a secret store, not a chat or a ticket.
Next     KRONIK_TOKEN=<token> kronik <command>   (the CLI as this token)
         KRONIK_TOKEN=<token> kronik mcp   (an agent's MCP server, as this token)
         kronik token revoke agent-1 --reason "..."
```

A request outside the token's scopes fails with `SCOPE_MISSING`, and the
hint names the scope:

```text
$ KRONIK_TOKEN=$AGENT_TOKEN kronik grant counter http:api.example.com --reason "try"
error: SCOPE_MISSING: token token:agent-1 lacks scope operate
hint:  Use a token with the operate scope; an operator creates one with `kronik token create --name <name> --scopes operate --reason "..."`.
docs:  kronik explain SCOPE_MISSING
```

A token without `pii:read` always gets forks without personal data:
`fork create` and `propose` record `no_pii` for it whether or not it asked.

## kronik token list

`kronik token list`

Lists the tokens, live and revoked: name, scopes, when and by whom each was
created, and whether it is live. Never the tokens themselves. Needs `admin`.

```text
$ kronik token list
NAME     SCOPES                CREATED               BY          STATE
agent-1  read,fork,propose     2026-10-25T05:51:52Z  unix:uid=0  live
alice    read,approve,promote  2026-10-25T05:51:52Z  unix:uid=0  live
Next     kronik token revoke <name> --reason "..."
```

## kronik token revoke

`kronik token revoke <NAME> --reason <REASON> [--dry-run]`

Revokes a token: from then on it authenticates nobody, on the socket or
over TCP, also in the middle of an MCP session. The record stays, with who
revoked it and why. An unknown name gives `TOKEN_NOT_FOUND`. Needs `admin`.

```text
$ kronik token revoke agent-1 --reason "rotated"
Revoked token agent-1: it authenticates nobody from now on
  Scopes        read, fork, propose
Next     kronik token list

$ KRONIK_TOKEN=$AGENT_TOKEN kronik actors list
error: UNAUTHENTICATED: the bearer token is unknown or revoked
hint:  Send a live token as `Authorization: Bearer <token>` (KRONIK_TOKEN for the CLI). `kronik token list` shows the tokens and `kronik token create` makes one.
docs:  kronik explain UNAUTHENTICATED
```

## kronik fleet enroll

Part of M29 (fleet control), accepted since v0.7.0.

`kronik fleet enroll <URL> [--token <ONE_TIME> | --token-file <PATH> | --token-stdin] --reason <REASON> [--dry-run]`

Asks the local daemon to enroll with a fleet controller, through the ordinary
authenticated `POST /v1/fleet/enroll` API. Local operator configuration pins the
controller's server trust, canonical origin, installation identity and exact
ordinary scopes; see `[fleet]` in the [operations
guide](../guides/operations.md#fleet). Before the first request the daemon
durably creates its owned
private leaf key and CSR; normal bootstrap does not require a manually supplied
client certificate. The trusted issuer's returned certificate must match that
exact request and CSR. No private key is sent to the controller or generated
production root introduced. Dry-run reads the configured CA and checks the plan,
but does not test the [local client key path](../guides/operations.md#fleet),
create credentials or a durable grant, consume a one-time credential or contact
the controller.

Initial enrollment requires exactly one explicit credential source; the daemon
rejects a missing credential with `BAD_REQUEST`. Prefer `--token-file` or
`--token-stdin`: a literal `--token` appears in process listings and shell history.
File and stdin input are bounded to 4096 bytes; surrounding whitespace is
removed, and the remaining credential must be nonempty printable ASCII without
spaces. Neither input errors nor normal output print the credential.

Omit all credential flags only for a dry-run preview, or to recover the exact
existing durable requested enrollment after a lost controller reply. The CLI
sends `token: null`, never reuses the API bearer or invents an empty credential.
The daemon decides whether recovery matches its existing durable request;
omission cannot create a new grant, consume another credential or fall back to
permissive enrollment.

A dry run shows the proposed controller and scopes separately from the current
enrollment. Use `kronik --json fleet enroll ...` for the full API response.

A failed enrollment's message says which retry fits. "Retry with the same
one-time token" means the daemon failed before it recorded the request, for
example on an unreadable `ca_file`: the token was not sent, so keep it and run
the command again with it once the cause is fixed. "Retry the durable request
without its one-time token" means the request is recorded and the token may
have reached the controller: run the command again with no credential flag. A
lost or late controller reply answers `UNAVAILABLE`, and a refusal by the
controller `BAD_REQUEST`.

Within `fleet enroll`, `--token` is the **one-time enrollment credential**, not
the ordinary API bearer. Supply the API bearer in `$KRONIK_TOKEN`, in
`kronik --token <API_BEARER> fleet ...` before `fleet`, or as
`kronik fleet --api-token <API_BEARER> ...`. Outside the `fleet` command tree,
the global `--token` keeps its ordinary meaning and placement.

```sh
kronik fleet enroll https://controller.example.com:7443 \
  --token-file /run/secrets/fleet-enrollment --reason "join this installation"
```

## kronik fleet status

`kronik fleet status`

Reads `GET /v1/fleet`, showing the daemon's actual enrollment status. This is
an ordinary API request, not an offline configuration inspection. `--socket`
still selects a reachable local Unix API when the controller is unavailable.
The summary distinguishes a missing `[fleet]` section from a configured
daemon that has not enrolled. When there is an enrollment, it shows the
phase, epoch, controller and scopes. Local admission tells you whether
the daemon allows fleet requests, **not** whether the controller is connected.
If admission failed, the summary includes the error and recovery hint when
available.

Scripts should use `--json` with `fleet enroll`, `fleet status` and
`fleet revoke` for the complete [FleetStatus](json.md#fleetstatus) response,
including the certificate and signing request bytes omitted from the summary.

On a cluster, ask the member that leads shard 0. After another member has
taken shard 0, the enrollment is `active` there with `admitting: false` and
`admission_error: "UNAVAILABLE"`, because its key and bearer are on the member
that enrolled: see [`[fleet]`](../guides/operations.md#fleet) for the recovery.

```sh
kronik fleet status
kronik --json fleet status
```

## kronik fleet revoke

`kronik fleet revoke --reason <REASON> [--dry-run]`

Revokes enrollment using the ordinary `POST /v1/fleet/revoke` API. It remains
available through the daemon's Unix socket and has no alternate privileged
offline path. The daemon checks the API caller's authorization, records the
reason and enforces dry-run semantics.
A dry run shows the unchanged enrollment. After revocation the summary
shows `revoked` at the same epoch with local admission blocked.

```sh
kronik fleet revoke --reason "revoke the owned fixture's enrollment" --dry-run
```

## kronik events list

Part of M30 (operational events), accepted since v0.7.0.

`kronik events list [--source actor-native|actor-N] [--cursor <CURSOR>] [--limit <N>]`

Reads a bounded page from `GET /v1/events`; the limit is 1–256 (default 100). A secrets refresh does not fail the page: the daemon waits for the next certified inventory, for the same bound a mutation waits, and then reads it. A lasting `SECRET_UNAVAILABLE` still fails the command.
Pass the returned opaque cursor unchanged to continue. Cursors track installation,
branch and typed source positions, never a fabricated global LSN: actor positions
use the actual native/sharded actor-log LSN. Cursor keys are canonical
`actor-native` or `actor-<u32>`, not arbitrary shard labels; the cursor format
also reserves `metadata`, a source no daemon serves yet.
`--source` selects only an actual configured source: `actor-native`, shard 0's
and the only one on a single node, or on a cluster `actor-N` for a shard N
above 0. The CLI refuses `actor-0` and `metadata` before any request. A source
the daemon does not have, such as a shard the cluster lacks, fails; it is never
substituted with another source.
Without `--source`, the page is the first configured source's, in order, with
events at the cursor: on a cluster of several shards, `actor-native` (shard 0),
then `actor-1`, and so on, so paging with each returned cursor until `more` is
false reads every shard (M16, ADR 0176).
The response exposes history gaps rather than claiming uninterrupted delivery.
Both `events list` and `events tail` send `--cursor` in the standard
`Last-Event-ID` header, never in the URL. This preserves the complete bounded
cursor across all source streams without exceeding HTTP URI-length limits.
Small cursors can be literal JSON values. For a full cursor, use `--cursor -`
to read bounded JSON from stdin, including a file redirected by the shell:
`kronik events list --cursor - < checkpoint.json`. The CLI checks the published
cursor schema, source domains and 525568-byte bound locally before any HTTP
request. Invalid input errors never echo the input. There is no `@file` syntax,
extra cursor-file option or automatic disk cache.

```sh
kronik events list --source actor-native --limit 100
```

## kronik events tail

`kronik events tail [--source actor-native|actor-N] [--cursor <CURSOR>] [--limit <N>] [--json]`

Opens the actual long-lived `GET /v1/events/stream` SSE response over the same
Unix socket or verified TLS transport as every other API command. It does not
poll JSON pages. Ctrl-C ends the stream normally. A positive `--limit` also
stops it after that many complete operational events. Heartbeats and
cursor-only frames do not count. An SSE `error` frame is
the daemon reporting a failure: it exits non-zero with that stable code and
message rather than pretending the catch-up completed. EOF before completion,
malformed or oversized frames, disconnects and explicit gaps likewise fail
visibly. A clean exit therefore means Ctrl-C or the requested `--limit`, never a
silently truncated catch-up. A secrets refresh does not end the stream: the
daemon waits for the next certified inventory, for the same bound a mutation
waits, and continues from its cursor. A tail started during a refresh waits the
same bound before the stream opens. A lasting `SECRET_UNAVAILABLE` still ends
it, or fails a tail that has not opened yet.
Startup API failures retain their stable error codes.
Omitting `--source` follows all configured sources without inventing an order
between them. Selecting a source preserves the original full typed cursor.

Each SSE `id` is an opaque resume cursor **after** its event. It is not the
event envelope's replay-stable `id`. Cursor-only frames may advance past records
that emit no event. A checkpoint advances only after a complete valid frame and
successful event output, never when an `id` line precedes incomplete or invalid
data. Finite completion, Ctrl-C and disconnects publish the last acknowledged
checkpoint when available; a failed write still exits with an error. No reconnect
is automatic, and gaps are reported rather than silently skipped.

`--json` writes newline-delimited JSON (NDJSON) to stdout. Read each line
by its `schema`: `kronik.event/v1` for an event, `kronik.events-cursor/v1`
for the checkpoint, if available. On failure the command exits 1 and can
print a final [`Error`](json.md#error) after the checkpoint, or just the
error if it has no checkpoint. The resume hint goes to stderr.

Save stdout before extracting the checkpoint. In a plain `sh` pipeline,
`grep` can find a checkpoint and exit 0 even when `kronik` exited 1.
This example saves a batch of two events. Run it in a private directory,
one reader at a time. The first run starts without a cursor; later runs
resume from `checkpoint.json` through stdin.

```sh
(
  batch=$(mktemp -d ./events.XXXXXX) || exit 1
  stream=$batch/stream.ndjson
  printf '%s\n' "$stream"
  if [ -f checkpoint.json ]; then
    kronik events tail --cursor - --json --limit 2 < checkpoint.json
  else
    kronik events tail --json --limit 2
  fi > "$stream" || {
    status=$?
    grep '^{"error":' "$stream" >&2 || :
    exit "$status"
  }

  awk '
    /^\{"schema":"kronik\.event\/v1",/ { events++ }
    /^\{"schema":"kronik\.events-cursor\/v1",/ { print; cursors++ }
    END { if (events != 2 || cursors != 1) exit 1 }
  ' "$stream" > "$batch/cursor.json" &&
    mv "$batch/cursor.json" checkpoint.json
)
```

The script prints the path of each batch's NDJSON file. On failure it
keeps the events, any checkpoint and the error together and returns
`kronik`'s failing status. Even on exit 0 it checks the event count, since
Ctrl-C can stop a read early. Only a full batch with one checkpoint replaces
`checkpoint.json`, by a rename on the same filesystem. Copying the line
unchanged preserves full-width integer positions. If you need to process
the events before advancing, do so before `mv` and stop on failure.

Human output labels the complete JSON checkpoint and gives the same feasible
`--cursor - < checkpoint.json` hint. Event lines show stable event identity,
the actual actor branch when applicable, typed actor-log or metadata-consensus
position and record kind, not raw
operational metadata. `source` in JSON is a tagged `kind: actor` (optional numeric
shard and LSN) or `kind: metadata` (consensus index), with no legacy top-level LSN
or shard aliases.
Actor events carry their actual `branch`; metadata events omit `branch` entirely,
never claiming `main` or an empty synthetic branch. The cursor identity's branch
selects the actor feed only and does not assign branch provenance to metadata.
Imported native-history events include `data.adoption`. Human output explicitly
marks `adoption=archive (imported history)` or
`adoption=current-projection (imported history)`. The latter means a captured
current projection, not a newly created installation or grant; neither marker
changes the original action or invents an original issuer.
Resume IDs use the shared 525568-byte cursor budget. Complete frames permit two
full cursors plus a 1 MiB event page and 8192 bytes of envelope/framing overhead;
individual lines permit one cursor plus a 1 MiB page and 4096 bytes of overhead.
Oversized or invalid header values fail instead of truncating or dropping streams.
The consumer writes each event before reading more, so slow stdout applies
backpressure.

### Partial event stream

Here `kronik events tail --json --limit 2` received one event before the
stream ended. It exited 1. The script above leaves `checkpoint.json`
alone. To recover after processing the first event, copy the complete
`kronik.events-cursor/v1` line (here the second line, not the last) to
a separate file and pass it to `--cursor -` on stdin. Otherwise retry
from the previous checkpoint and be prepared to see the event again:

```ndjson
{"schema":"kronik.event/v1","id":"ke1.64656d6f.6d61696e.actor.native.7.0.49ef8bd708997b076b58ea953797acf1188a02b904a8c7461236e0d9e6351c32","installation":"demo","branch":"main","source":{"kind":"actor","shard":null,"lsn":7},"subindex":0,"record_kind":40,"data":{"schema":"kronik.audit/v3","kind":"audit_event","action":"proposal.create","at_wall_ms":123,"record_hash":"b3k:v3:49ef8bd708997b076b58ea953797acf1188a02b904a8c7461236e0d9e6351c32"}}
{"schema":"kronik.events-cursor/v1","identity":{"installation":"demo","branch":"main"},"streams":{"actor-native":{"source":{"kind":"actor","shard":null,"lsn":7},"subindex":1}}}
{"error":{"code":"UNAVAILABLE","message":"the event stream ended; resume explicitly with --cursor","hint":"Save the cursor JSON footer; resume with --cursor - < checkpoint.json and the same --source selection shown in the checkpoint hint.","docs":"kronik explain UNAVAILABLE"}}
```

## kronik events schemas

`kronik events schemas`

Reads `GET /v1/events/schemas`, the daemon's published schema registry.
See also [JSON output](json.md).

```sh
kronik events schemas
```

## kronik events webhooks status

`kronik events webhooks status`

Reads `GET /v1/events/webhooks`, showing the delivery status of each webhook
stream. It does not expose webhook signing secrets. Each `[[events.webhook]]`
entry configured in the [operations guide](../guides/operations.md#events)
has a stream of each source, named `<name>:<source>`: `billing-events:actor-native`
on one node, and also `billing-events:actor-<s>` for each shard `s` above 0
on a cluster.

```sh
kronik events webhooks status
```

## kronik events webhooks replay

`kronik events webhooks replay <NAME> --cursor <CURSOR> --reason <REASON> [--dry-run]`

```sh
kronik events webhooks replay billing-events:actor-native --cursor "$CHECKPOINT_CURSOR" \
  --reason "replay the retained boundary" --dry-run
```

`<NAME>` is a stream name that `status` lists, `<name>:<source>`, such as
`billing-events:actor-native`, or `billing-events:actor-1` for shard 1's
stream on a cluster. The bare configured name is refused with `BAD_REQUEST`
(`unknown event webhook`). The cursor holds a position of that stream's
source.

As with list and tail, `--cursor -` reads and validates the bounded cursor JSON
from stdin; file input uses shell redirection.
The CLI sends the validated cursor as the API's typed JSON object, not a quoted
JSON string. List and tail still encode that same cursor in `Last-Event-ID`.

Calls `POST /v1/events/webhooks/<name>/replay` with the opaque cursor, reason and
dry-run flag. The destination and signing key remain daemon configuration;
the command cannot choose a new destination or supply a signing secret.
Replay is an ordinary authenticated and audited mutation, not a direct sender.

The current Root integration is source-only. Its actual Native producers and
ordinary API/CLI adapters are separate from the genuine Member/registered-source
factories; no absent factory is a working empty source or a native fallback.
Historical native scenario receipts do not establish this newer source cohort.


## kronik mcp

`kronik mcp [--socket <PATH>] [--token <TOKEN>]`

Serves the Model Context Protocol on stdin and stdout for an agent's MCP
client, and forwards each request to the daemon's MCP endpoint, `/mcp` on
the API socket (see [Global options](#global-options)). With `--token`
or `$KRONIK_TOKEN`, the agent acts as that token, with its scopes; an
agent's token has `read`, `fork` and `propose`. Without a token, it acts as
the socket's caller, with every scope. The same endpoint answers over TCP
with `--api-listen` and a bearer token, so `kronik mcp --url` is refused
(`BAD_REQUEST`, exit 1), as is a set `$KRONIK_URL` unless `--socket` is
given, with the hint to point the agent's MCP client at
`https://<host>:<port>/mcp` (Streamable HTTP) with `Authorization: Bearer
<token>`. A failure to start is an error like any other command's, exit 1:
`UNAVAILABLE` when no daemon answers on the socket, `UNAUTHENTICATED` when
it refuses the token, with code, message, hint and `docs:` on stderr, or,
with `--json`, the error JSON on stdout. Once the session runs, stdout
belongs to the protocol and a failure goes to stderr. See
[ADR 0008](../adr/0008-mcp-server.md) and the
[agent guide](../guides/agent.md).

A request may be up to 64 MiB over stdio, as over the endpoint: a
TypeScript component in base64 (about 17.5 MB) fits. A longer one is
answered with a JSON-RPC error whose message starts with
`PAYLOAD_TOO_LARGE`.

The tools are thin layers over the JSON API, each with the scope its API
route needs:

| Tool | Scope | Does |
| --- | --- | --- |
| `list_actors`, `inspect_actor` | `read` | Actors and their state |
| `query_history`, `trace_turn` | `read` | History and causal trees |
| `list_dead_letters` | `read` | Failed inputs and uncertain effects |
| `inspect_blob` | `read` | `kronik blobs inspect`: a blob's state, size and roots; `verify` checks its file |
| `list_connections` | `read` | WebSocket and SSE connections, or one by `id`; closing one is an operator's command |
| `blob_gc_plan` | `read` | `kronik blobs gc --dry-run`: the blob files without a root, each with why; `verify` checks the pins (`drift`) |
| `create_fork`, `send_to_fork` | `fork` | Forks, without personal data for a token without `pii:read`; messages into local forks only |
| `propose_change` | `propose` | Replays recent traffic through new code; the proposal, its diff summary and the next commands |
| `get_diff` | `read` | The whole behavior diff of a proposal or a fork |
| `request_approval` | `propose` | A pending request, with the exact `kronik approve` command for a human |
| `promote`, `rollback` | `promote` | Switch code; promote runs catch-up first; `rollback` with `by_replay` creates a rebase proposal and needs `propose` and `pii:read` instead of `promote` |
| `explain` | `read` | `kronik explain`: concepts, error codes and the agent guide |

On several shards, read `fork.cluster`, `proposal.cluster`, `base.cluster`
in the diff, `request.cluster` and `deployment.cluster` for the windows
on **every** shard. The scalar LSNs and `deployment.unverified_inputs`
describe shard 0 only. Pass on the reviewed `diff_hash` and the command
in `request.command`. This includes `rollback` with `by_replay`.

Tools that change something require `reason`. All of them but
`send_to_fork` also accept `dry_run`. An argument not listed in the tool's
`inputSchema` in `tools/list` gives `BAD_REQUEST` before the tool runs.
A failed call returns the API's error JSON, `SCOPE_MISSING` included.
The resources, which need `read`, are
`kronik://agent-guide` (`AGENT_GUIDE.md`), `kronik://concepts`,
`kronik://errors`, `kronik://wit/kronik-actor.wit` and `kronik://config`.
Stdout carries only JSON-RPC; when no daemon answers, the command exits
with 1 and an `UNAVAILABLE` error on stderr.

With `KRONIK_TOKEN` already set to the allocated agent's scoped token, connect
the MCP client to the owned fixture socket:

```sh
kronik mcp --socket /owned/fixture/api.sock
```

## kronik explain

`kronik explain <TOPIC>` or `kronik explain --list`

Prints the built-in documentation for a concept, an error code or the agent
guide (`kronik explain agent` prints `AGENT_GUIDE.md`), without a daemon.
Topics ignore case, so `kronik explain actor_not_found` works.
`--list` lists every topic; `--json` gives a topic as
`{"name","kind","title","http_status","milestone","text"}` (`kind` is
`concept`, `guide` or `error_code`; `http_status` only for error codes) and
the list as `{"topics":[…]}`. `milestone` is the roadmap milestone that
introduces the topic.

```text
$ kronik explain dead-letters
dead-letters: Inputs whose turn failed, kept for inspection and resend

Dead letters are inputs whose turn failed. Failed messages end up there, and from M2 so do timers, uncertain effect outcomes and compensations that fail. They show up in `history` and in `kronik dead-letters list`. There is no automatic retry, because the outcome would then depend on time; `kronik dead-letters resend` creates a new root input instead.

    kronik dead-letters list
    kronik dead-letters resend main:1482331 --reason "retry after the fix"

See also: `turn`, `root-input`, `TURN_FAILED`, `EFFECT_OUTCOME_UNKNOWN`.

Milestone: M1
```

## kronik test-host

`kronik test-host [--dir <PROJECT>] [--entry <ENTRY>]... [--wasm <COMPONENT>]... [--seed <N>] [--start-ms <MS>]`

This hidden command is the SDK testkits' real in-memory host, not a production
deployment command. `--dir` builds/deploys the project; `--entry` requires it.
`--wasm` deploys an existing component and can be repeated. The host prints a
ready JSON line, then consumes one request per stdin line and returns one JSON
line per request. Progress/errors go to stderr. The clock and randomness are
seeded; the host settles work caused by a request before responding.

From a source checkout with the maintained counter component:

```sh
printf '%s\n' '{"op":"http","method":"POST","path":"/counter/a/increment","body":""}' | \
  kronik test-host --wasm tests/guests/counter.wasm --seed 0
```

The JSON-lines operations are `http`, `api`, `advance`, `stub`, `requests`,
`settle`, `open-connection`, `send-frame`, `close-connection` and
`frames-sent`; their actual request/response contract is
`crates/kronik-testhost/src/protocol.rs`. An `http` request uses the gateway;
an `api` request uses the management API, and its `path` may carry a query
after `?`, to which a separate `query` is appended; `advance` drives due timers;
`stub` supplies recorded fixture responses, and `requests` inspects them.
`open-connection` opens a WebSocket or an event stream through the gateway,
and the test then plays its client: `send-frame` and `close-connection` act
for the client (or for the host, with a cause such as `restart`), and
`frames-sent` returns what the actor sent on it.
This protocol is not MCP, a network deployment, or evidence that a new app has
been deployed by a fresh agent. IO protocol changes must update the actual
consumer examples and documentation-surface check together.
