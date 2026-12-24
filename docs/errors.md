# Error codes

<!-- Generated from crates/kronik-core/src/error.rs and
crates/kronik-core/explain/codes/ by
`cargo run -p kronik-core --example errors_md > docs/errors.md`.
Edit those files, not this one; `scripts/ci.sh docs` checks it. -->

Every error from the JSON API, the gateway and the CLI has the same shape, and
its HTTP status follows from its code:

```json
{
  "error": {
    "code": "CAPABILITY_NOT_GRANTED",
    "message": "billing is not allowed to call payments.internal",
    "hint": "kronik grant billing http:payments.internal --reason '...'",
    "docs": "kronik explain CAPABILITY_NOT_GRANTED"
  }
}
```

- `code` is stable: a code is never renamed or reused.
- `message` says what happened, for this request.
- `hint` says what to do next, often as the exact next command. Unless the
  error has a more specific one, it is the code's default hint listed below.
  It is omitted when an error has no hint.
- `docs` is `kronik explain <CODE>`, which prints the code's entry below.
  The lookup ignores case.

Each code names the milestone that introduces it; the
[introduction](introduction.md#roadmap) lists the milestones. Terms in the
entries are defined in [Concepts](concepts/glossary.md).

| Code | HTTP status | Milestone | Meaning |
| --- | --- | --- | --- |
| [`ACTOR_NOT_FOUND`](#actor_not_found) | 404 | M1 | No such actor or actor type |
| [`APPROVAL_DIFF_MISMATCH`](#approval_diff_mismatch) | 409 | M3 | The proposal's diff changed since the one the approval names |
| [`APPROVAL_REQUIRED`](#approval_required) | 403 | M3 | The proposal needs approval before promotion |
| [`AUDIT_RANGE_GONE`](#audit_range_gone) | 410 | M28 | The requested log range is before the first retained record |
| [`BAD_REQUEST`](#bad_request) | 400 | M1 | The request is malformed |
| [`BLOB_MISSING`](#blob_missing) | 500 | M25 | A committed blob reference's bytes are not in the blob store |
| [`BLOB_NOT_FOUND`](#blob_not_found) | 404 | M25 | This node knows no such blob |
| [`BLOB_NOT_HELD`](#blob_not_held) | 403 | M25 | The turn used a blob reference it neither holds nor received |
| [`BLOB_QUOTA_EXCEEDED`](#blob_quota_exceeded) | 409 | M26 | The actor would hold more blob bytes than its quota |
| [`BLOB_STORE_FULL`](#blob_store_full) | 503 | M25 | The blob store is below its disk reserve or its file system is full |
| [`CAPABILITY_NOT_GRANTED`](#capability_not_granted) | 403 | M2 | The actor type lacks a capability for this effect |
| [`CERTIFICATE_INVALID`](#certificate_invalid) | 400 | M6 | The TLS certificate cannot be used |
| [`CONNECTION_LIMIT`](#connection_limit) | 503 | M24 | The gateway holds as many connections as it may |
| [`CONNECTION_NOT_FOUND`](#connection_not_found) | 404 | M24 | No such connection, or it is not open |
| [`DEAD_LETTER_ALREADY_RESENT`](#dead_letter_already_resent) | 409 | M1 | The dead letter was already resent |
| [`DEAD_LETTER_NOT_FOUND`](#dead_letter_not_found) | 404 | M1 | No such dead letter |
| [`DEPLOYMENT_NOT_FOUND`](#deployment_not_found) | 404 | M3 | No such deployment |
| [`EFFECT_BYTES_EXCEEDED`](#effect_bytes_exceeded) | 413 | M1 | The turn's effects would record more than its effect bytes allow |
| [`EFFECT_OUTCOME_UNKNOWN`](#effect_outcome_unknown) | 500 | M2 | An unsafe effect may or may not have happened |
| [`ENGINE_UPGRADE_DIVERGED`](#engine_upgrade_diverged) | 409 | M6 | The new engine version changes behavior |
| [`ENGINE_VERSION_MISMATCH`](#engine_version_mismatch) | 409 | M6 | The engine version differs from the recorded one |
| [`ERASURE_BLOCKED`](#erasure_blocked) | 409 | M8 | Another subject's row references a row this erasure would delete |
| [`EXPORT_NOT_CONFIGURED`](#export_not_configured) | 409 | M28 | The export stream is off |
| [`FOREIGN_EXISTS`](#foreign_exists) | 409 | M7 | A foreign actor with this name is already declared |
| [`FOREIGN_NOT_FOUND`](#foreign_not_found) | 404 | M7 | No foreign actor with this name is declared |
| [`FOREIGN_UNAVAILABLE`](#foreign_unavailable) | 503 | M7 | The foreign actor is not reachable |
| [`FORK_NOT_FOUND`](#fork_not_found) | 404 | M3 | No such fork |
| [`FUEL_EXHAUSTED`](#fuel_exhausted) | 500 | M1 | The turn ran out of fuel |
| [`GATEWAY_TIMEOUT`](#gateway_timeout) | 504 | M1 | The turn outlived the gateway timeout |
| [`HOST_REDACTION_FAILURE`](#host_redaction_failure) | 500 | M28 | The host could not safely disclose a recorded effect result |
| [`HTTP_HOST_REFUSED`](#http_host_refused) | 403 | M2 | The fetch's Host header names another host or port than its URL |
| [`HTTP_PORT_REFUSED`](#http_port_refused) | 403 | M2 | The fetch URL uses a non-default port outside loopback |
| [`IDEMPOTENCY_IN_FLIGHT`](#idempotency_in_flight) | 409 | M1 | The original request with this key is still running |
| [`IDEMPOTENCY_KEY_REUSED`](#idempotency_key_reused) | 422 | M1 | The key was already used for a different request |
| [`IMAGE_INVALID`](#image_invalid) | 400 | M7 | The image cannot be used |
| [`IMPORT_NOT_ALLOWED`](#import_not_allowed) | 400 | M1 | The component imports an interface outside the allowlist |
| [`INTERNAL`](#internal) | 500 | M1 | An internal error in Kronik |
| [`KEYSTORE_INCOMPLETE`](#keystore_incomplete) | 409 | M8 | A sealed value's subject key is not in the keystore |
| [`KEY_HELPER_FAILED`](#key_helper_failed) | 503 | M23 | The isolated PKCS#11 key helper did not complete successfully |
| [`KEY_PROTECTION_UNAVAILABLE`](#key_protection_unavailable) | 503 | M23 | The operating system could not protect the key's memory |
| [`KEY_SOURCE_UNAVAILABLE`](#key_source_unavailable) | 503 | M23 | The configured KMS key source is unavailable |
| [`KVM_UNAVAILABLE`](#kvm_unavailable) | 503 | M7 | KVM is not available on this host |
| [`MASTER_KEY_MISMATCH`](#master_key_mismatch) | 409 | M2 | The master key or wrapped source does not match this data directory |
| [`MASTER_KEY_MISSING`](#master_key_missing) | 409 | M2 | The master key is missing, and the data directory holds encrypted stores |
| [`METHOD_NOT_ALLOWED`](#method_not_allowed) | 405 | M6 | The admin route does not accept this HTTP method |
| [`NOTHING_TO_PROPOSE`](#nothing_to_propose) | 409 | M10 | Main already runs every component of the proposal |
| [`NOT_IMPLEMENTED`](#not_implemented) | 501 | M1 | Not available in this version |
| [`NOT_LEADER`](#not_leader) | 503 | M16 | This cluster member does not lead the log the request needs |
| [`PAYLOAD_TOO_LARGE`](#payload_too_large) | 413 | M1 | The body or message is over the limit |
| [`POLICY_DENIED`](#policy_denied) | 403 | M3 | A policy rule denies the change |
| [`PREVIEW_FULL`](#preview_full) | 409 | M11 | The preview took as many requests, or as many blob bytes, as it can hold |
| [`PREVIEW_LIMIT`](#preview_limit) | 409 | M11 | As many previews are live as there can be |
| [`PREVIEW_NOT_FOUND`](#preview_not_found) | 404 | M11 | No such preview, or it expired |
| [`PROPOSAL_NOT_FOUND`](#proposal_not_found) | 404 | M3 | No such proposal |
| [`PROPOSAL_RUNNING`](#proposal_running) | 409 | M10 | The proposal is still running its replay |
| [`PROPOSAL_STALE`](#proposal_stale) | 409 | M3 | The proposal can no longer be promoted |
| [`REASON_REQUIRED`](#reason_required) | 400 | M1 | The mutation has no reason |
| [`REPLAY_DIVERGED`](#replay_diverged) | 500 | M2 | Replay did not reproduce the recorded history |
| [`ROLLBACK_SCHEMA_CHANGED`](#rollback_schema_changed) | 409 | M3 | The schema version changed since that deployment |
| [`ROOTLESS_UNAVAILABLE`](#rootless_unavailable) | 503 | M21 | The rootless service boundary is unavailable |
| [`ROUTE_CONFLICT`](#route_conflict) | 409 | M1 | Another actor type already serves this route |
| [`ROUTE_NOT_FOUND`](#route_not_found) | 404 | M1 | No deployed route matches the request |
| [`RUNC_MISSING`](#runc_missing) | 503 | M7 | runc is not installed |
| [`RUNSC_MISSING`](#runsc_missing) | 503 | M7 | gVisor's runsc is not installed |
| [`SCOPE_MISSING`](#scope_missing) | 403 | M5 | The token lacks the scope for this operation |
| [`SECRET_BACKEND_UNKNOWN`](#secret_backend_unknown) | 400 | M23 | The requested secret backend is not configured |
| [`SECRET_CLEARTEXT_REFUSED`](#secret_cleartext_refused) | 403 | M2 | A secret header would transit cleartext http |
| [`SECRET_EXTERNAL`](#secret_external) | 409 | M23 | The secret is managed by an external backend |
| [`SECRET_NOT_FOUND`](#secret_not_found) | 404 | M2 | No such secret |
| [`SECRET_REF_NOT_ALLOWED`](#secret_ref_not_allowed) | 403 | M23 | The secret reference is outside the configured allowlist |
| [`SECRET_UNAVAILABLE`](#secret_unavailable) | 503 | M23 | Secret values needed by this operation are unavailable |
| [`SECRET_VERSION_EXHAUSTED`](#secret_version_exhausted) | 409 | M23 | The secret version domain is exhausted |
| [`SECRET_VERSION_GONE`](#secret_version_gone) | 410 | M23 | The exact recorded secret version is no longer available |
| [`STORAGE_CORRUPT`](#storage_corrupt) | 500 | M1 | The log or state on disk is corrupt |
| [`SUBJECT_ERASED`](#subject_erased) | 410 | M8 | The subject's data was erased |
| [`TOKEN_NOT_FOUND`](#token_not_found) | 404 | M5 | No API token with that name |
| [`TURN_FAILED`](#turn_failed) | 500 | M1 | The turn failed |
| [`TURN_NOT_FOUND`](#turn_not_found) | 404 | M1 | No turn with that id |
| [`TURN_TOO_LARGE`](#turn_too_large) | 500 | M1 | The turn's record or host buffers would not fit its limits |
| [`UNAUTHENTICATED`](#unauthenticated) | 401 | M5 | No valid token |
| [`UNAVAILABLE`](#unavailable) | 503 | M1 | The daemon is not accepting requests |
| [`UPLOAD_TOO_SLOW`](#upload_too_slow) | 408 | M25 | The request body arrived too slowly |
| [`VERIFY_REQUIRED`](#verify_required) | 409 | M1 | The actor type has history; verify the change first |
| [`WATCH_NOT_FOUND`](#watch_not_found) | 404 | M11 | No such watch |
| [`WEBSOCKET_ORIGIN_REFUSED`](#websocket_origin_refused) | 403 | M24 | The gateway refused the WebSocket handshake's Origin |

## ACTOR_NOT_FOUND

HTTP status 404, milestone M1. No such actor or actor type.

Default hint: Check the kind and key with `kronik actors list`.

The actor or its actor type does not exist. Actors are addressed as `kind/key`: the kind must be deployed, and an actor appears once it has run its first turn.

Typical causes:

- A typo in the kind or the key.
- A message to a kind that has not been deployed yet.
- Inspecting an actor that has never run a turn.

To fix it, list the actors that exist, or deploy the kind first:

    kronik actors list
    kronik deploy ./dist/billing.wasm --reason "first deploy"

See also: [`actor`](concepts/glossary.md#actor), [`kind`](concepts/glossary.md#kind).

## APPROVAL_DIFF_MISMATCH

HTTP status 409, milestone M3. The proposal's diff changed since the one the approval names.

Default hint: Read the diff again with `kronik diff show <proposal>`, then `kronik approve <proposal> --diff-hash <hash> --reason '...'`.

An approval applies only to the diff it was given for, so `kronik approve --diff-hash` and `POST /v1/proposals/{id}/approve` can name the diff their caller read, by its `diff_hash`. The proposal's current diff is another one, so nothing was recorded: no `Approval` is in the log and the proposal's status did not change. A dry run answers the same, since the real request would be refused the same way.

Typical causes:

- A reviewer read the diff, then they, a colleague or CI ran a real promote. Catch-up moved the verified point, the promote built a new diff and saved it before it answered `APPROVAL_REQUIRED`.
- Two people looked at the same proposal: one read it again after that promote, the other approved from the output or the page they had read before it.
- A script approved with the `diff_hash` of an earlier `kronik proposals show`.

To fix it, read the current diff again, and approve it by the hash it prints:

    kronik diff show p-7h3k
    kronik approve p-7h3k --diff-hash b3:... --reason "reviewed the VAT change"

Do not retry without `--diff-hash`: that approves whichever diff is current when the command runs, even if it changed again after review.

See also: [`proposal`](concepts/glossary.md#proposal), [`behavior-diff`](concepts/glossary.md#behavior-diff), [`APPROVAL_REQUIRED`](#approval_required).

## APPROVAL_REQUIRED

HTTP status 403, milestone M3. The proposal needs approval before promotion.

Default hint: Review `kronik diff show <proposal>`, then run `kronik approve <proposal> --diff-hash <hash> --reason '...'`.

No approval covers the proposal's current diff. Approval is required when the policy outcome is `require_approval` or the proposal rolls back a deployment by replay.

Typical causes:

- A rule such as `payments-must-be-exact` matched, for example because payment effects changed.
- `kronik rollback --by-replay` created the proposal. Promotion switches both state and code, so it needs approval even when the policy says `allow`.
- The proposal was approved, but catch-up at promote made the outcome stricter, changed new targets, or stopped replaying a root input the approved diff sampled. An approval applies only to the diff it was given for, so a new approval is required.

A human with the `approve` scope must review the diff. Use the full **Diff hash** printed by `kronik diff show` in place of `b3:...`, even on one shard:

    kronik diff show p-7h3k
    kronik approve p-7h3k --diff-hash b3:... --reason "reviewed the VAT change"
    kronik promote p-7h3k --reason "Apply EU VAT"

If approval returns `APPROVAL_DIFF_MISMATCH`, nothing was recorded. Review the updated diff before approving it with its new hash. Never drop `--diff-hash` to retry.

See also: [`proposal`](concepts/glossary.md#proposal), [`behavior-diff`](concepts/glossary.md#behavior-diff), [`grounding`](concepts/glossary.md#grounding).

## AUDIT_RANGE_GONE

HTTP status 410, milestone M28. The requested log range is before the first retained record.

Default hint: Start at the first retained LSN named in the message.

The requested range starts before the first record the log still holds. Retention deletes closed segments once a snapshot covers them and they are older than `[retention] history`, so `kronik audit show --from` and `kronik export rewind --to` can only reach back to the first retained record. The message names that LSN.

To fix it, start at the first retained LSN:

    kronik audit show --from <first retained LSN>

Records before it are gone from this node. If the audit sink lost lines from that range, a shipped copy of the log (`kronik restore` into a scratch data directory) still has them.

See also: [`lsn`](concepts/glossary.md#lsn), [`segment`](concepts/glossary.md#segment), [`snapshot`](concepts/glossary.md#snapshot).

## BAD_REQUEST

HTTP status 400, milestone M1. The request is malformed.

Default hint: Fix the field or value named in the message and send the request again.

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

## BLOB_MISSING

HTTP status 500, milestone M25. A committed blob reference's bytes are not in the blob store.

Default hint: Restore the blob store from the backup the data directory came from; never expected otherwise.

A committed record refers to a blob whose bytes are not in the blob store.
Kronik writes and syncs a blob before any record refers to it and keeps it
while a record within retention refers to it, so this is never expected. It
can follow a restore that was told to go on without some blobs
(`--allow-missing-blobs`), or files removed from the data directory by hand.

`kronik restore` also reports this code when a referenced blob is missing
from the bucket or fails verification. It skips the download if the object
is larger than the reference allows or the file length would overflow.
Replace the damaged object from a good backup before retrying.

A turn that needed the blob before its first effect is not recorded; an HTTP
client gets `500 BLOB_MISSING`. Nothing else is affected. A turn that already
made effects, also one a crash left open, is closed as failed with this code
instead of running again, with every effect in its log: a call whose callee
committed stays an orphan, and its compensation is delivered. Restore the
blob store from the backup the data directory came from.

In a cluster (M16) each member has its own copy of the blobs of the shards it
follows, and a follower fetches a blob from the shard's leader before it
writes a record that refers to it (ADR 0175). A blob that the leader does not
have either is left out, and the follower logs
`the leader has no copy of a blob its entries reference`. Once that member
leads the shard, it reads the blob as the old leader did: with this code, or
as erased (`SUBJECT_ERASED`) when its subject was. A follower has no backup to
restore. A member that fetched the blob before the leader lost it may still
have the file, under `blobs/objects` in its data directory for shard 0 and
under `shards/<shard>/blobs/objects` for another shard. Copy it to the same
path on the members that lack it, readable by the daemon's user: the next read
finds it, without a restart.

From a replay (a proposal, `kronik replay`, a preview) or `kronik upgrade
check`, it means a replayed turn needed the blob: nothing was compared, and the
check writes no report. It is not a behavior difference.

See also: [`blob`](concepts/glossary.md#blob).

## BLOB_NOT_FOUND

HTTP status 404, milestone M25. This node knows no such blob.

Default hint: Check the hash: `kronik blobs list --actor <kind/key>` lists the blobs an actor holds, and `kronik blobs gc --dry-run` the files nothing keeps; a blob nothing kept may have been collected.

The API was asked about a blob (`kronik blobs inspect`, `kronik blobs get`,
`GET /v1/blobs/{hash}`) that this node does not know: no record within
retention or row of the state references it, and, for `inspect`, no file of
that identity is in the blob store. On a cluster of several shards, the
leader of shard 0 asks every other shard's node too, and this is the answer
when none of them knows it either. The hash may be mistyped, or name a
blob of another node; or the blob was kept by nothing any more, and the
collector deleted it (`kronik blobs gc --dry-run` lists what the next pass
deletes, and why). `get` serves only blobs a record or the state
references; a loose file has no metadata to serve it with.

Nothing changed. Check the hash: `kronik blobs list --actor <kind/key>`
lists the blobs an actor holds, and `kronik blobs inspect` one blob's
state. `kronik history` and `kronik trace` show a turn's blob references
(hash and size), and the API's turn JSON (`GET /v1/turns/{id}`) shows a
blob body's reference.

See also: [`blob`](concepts/glossary.md#blob), [`collector`](concepts/glossary.md#collector).

## BLOB_NOT_HELD

HTTP status 403, milestone M25. The turn used a blob reference it neither holds nor received.

Default hint: Use the reference the turn received in its input, from a fetch or a writer, or one the actor holds; a hash stored as data is not a reference.

A turn used a blob reference that it may not use. A `blob-ref` names a blob
(its hash and size); it is not a permission. A turn may use exactly the
references it holds, the ones its input carries (an HTTP body, a message's or
timer's blobs), and the ones it obtained during the turn (a fetch response, a
blob it wrote, a call's reply). Any other reference gives `BLOB_NOT_HELD`,
even when its hash is right: a hash that was stored in state, SQL or a
message body is data, not a reference.

In a turn, `blobs.get` and the other blob functions return `not-held`; a
fetch with such a request body is denied with `BLOB_NOT_HELD`; and returning
or sending such a reference fails the turn with this code. The check is the
same in production and in replay.

To keep a blob across turns, retain it (`blobs.retain`, M26) in the turn that
received it, and send it to another actor in the message's `blobs`, never in
its body.

See also: [`blob`](concepts/glossary.md#blob).

## BLOB_QUOTA_EXCEEDED

HTTP status 409, milestone M26. The actor would hold more blob bytes than its quota.

Default hint: Release blobs the actor no longer needs (blobs.release), or raise the quota with `kronik limits set <kind> --blob-size-per-actor <size> --reason '...'`.

An actor would keep more blob bytes alive than `blob_bytes_per_actor`
allows for its kind (1 GiB by default), or a turn would write more bytes
into blobs than that. The quota counts each blob once, across what the
actor holds and what its turns left in rows: its timers, the messages and
compensations it sent that still wait, and the dead letters of its
messages and timers. A blob counts against the actor that sent it, never
the receiver, and stops counting at the actor's first turn after its row
goes (the message taken, the timer fired or cancelled, the dead letter
resent). A blob several actors keep counts for each.

`blobs.put`, `blobs.retain` and a writer's `write` or `finish` answer
`quota-exceeded` to the guest. The turn continues and the refused call
does not count against the bytes the turn may create or move. If scrubbing
expands a chunk beyond the remaining quota and the store discards the
writer, `finish` also answers `quota-exceeded` even when the turn has
less than 64 KiB of blob I/O left.

The SDKs turn the answer into an error with this code; a turn that does
not handle it fails with it. A `send`, `schedule` or `call` that would pass
the quota with its blobs fails the turn with this code, because those calls
have no error to answer with; nothing of the turn is kept.

Release the blobs the actor no longer needs, cancel timers that carry
blobs, or raise the quota with
`kronik limits set <kind> --blob-size-per-actor <size> --reason "..."`.

See also: [`blob`](concepts/glossary.md#blob).

## BLOB_STORE_FULL

HTTP status 503, milestone M25. The blob store is below its disk reserve or its file system is full.

Default hint: Free space on the blob store's file system. If only the reserve was reached, you can lower [blobs] disk_reserve. Then retry.

`[blobs] disk_reserve` keeps room for the log and defaults to twice
`[log] disk_reserve`. Below the reserve, the store stops writing new blobs.
The gateway refuses an upload that would become a blob with
`503 BLOB_STORE_FULL` before starting a turn.
If the file system runs out of space during an upload, the gateway returns
the same code with the failed operation and the file system error instead
of free-space and reserve figures.

When a turn's blob write hits the reserve or the file system fills up,
the worker retries with backoff from 100 ms up to 30 s.
`kronik_blob_turn_retries_total` counts the retries. The worker stops
retrying after five consecutive attempts that each start with room above
the reserve and still fill the store. The caller gets `BLOB_STORE_FULL`.

Make room before retrying an unrecorded request. Lowering the reserve
cannot help a full file system. If the turn is open, do not resend it.
Its `TurnBegin` is in the log. At the next start the node runs that turn
again with its recorded effects, ahead of the actor's later inputs.
Check the result with `kronik history <kind/key>`.

See also: [`blob`](concepts/glossary.md#blob).

## CAPABILITY_NOT_GRANTED

HTTP status 403, milestone M2. The actor type lacks a capability for this effect.

Default hint: Grant it with `kronik grant <kind> <capability> --reason '...'`.

The actor type tried to use an effect against a target that has not been granted. Every external effect is denied until the operator grants a capability for that target (default deny, I6). The guest gets `denied`, and the attempt is recorded in the turn. Deploy also warns about requested capabilities that are not granted.

Typical causes:

- The capability was never granted, or it was revoked.
- The request goes to another target than the granted one, for example a different host.

To fix it, grant the capability to the actor type. Grants apply per actor type, not per hash, so they carry over to new code. `--delivery` sets the target's delivery class and `--rate` limits the call rate:

    kronik grant billing http:payments.internal --reason "billing charges invoices"

See also: [`capability`](concepts/glossary.md#capability), [`delivery-class`](concepts/glossary.md#delivery-class), [`effect`](concepts/glossary.md#effect).

## CERTIFICATE_INVALID

HTTP status 400, milestone M6. The TLS certificate cannot be used.

Default hint: Renew the certificate, or fix the path and permissions of the PEM files.

The TLS certificate configured for the gateway cannot be used. It has expired, its PEM cannot be parsed, the certificate or private-key file cannot be read, or the private key is not the one the certificate was issued for. A TLS handshake with that material fails, so the gateway cannot serve HTTPS until it is replaced. `kronik doctor` reports this from the `tls` check (files or a cached ACME certificate) and from the `dns01_hook` check (a cached wildcard certificate).

Typical causes:

- `[tls] cert_file` or `key_file` is missing, unreadable, or not PEM.
- `cert_file` was replaced without `key_file`, or the reverse, so the key is not the certificate's.
- `cert_file` does not start with the certificate the key belongs to: in a chain, the server's certificate comes first.
- The certificate's not-after date has passed.
- The certificate cached for `[tls] acme_directory` is unreadable or has expired. Certificates cached for other ACME servers do not count.

To fix it, replace the files or let the gateway renew, then check again:

    kronik doctor

## CONNECTION_LIMIT

HTTP status 503, milestone M24. The gateway holds as many connections as it may.

Default hint: Try again later; operators raise `[connections] max_open`, `max_per_actor` or `max_per_client`.

The gateway refused to open a WebSocket or SSE connection because it reached a limit: in total (`[connections] max_open`, which the open-file limit can lower further), for the actor that the route names (`max_per_actor`), or for the client's address (`max_per_client`). No turn ran and nothing was recorded. The answer is 503 with `retry-after: 5`.

`max_per_client` counts connections by the peer's address. If the peer is in `[gateway] trusted_proxies`, the gateway counts the rightmost `X-Forwarded-For` address that is not itself a trusted proxy. Only a trusted proxy that forwards no such address is exempt from this limit. IPv6 addresses count per /64.

Clients should reconnect with jittered backoff. Operators who expect more connections raise the limits in `kronik.toml` and give the daemon a higher open-file limit (the shipped unit has `LimitNOFILE=65536`); `kronik doctor` warns when the open-file limit is below `max_open`.

    kronik doctor

See also: [`connections`](concepts/glossary.md#connections), [`UNAVAILABLE`](#unavailable).

## CONNECTION_NOT_FOUND

HTTP status 404, milestone M24. No such connection, or it is not open.

Default hint: List connections with `kronik connections list`.

No WebSocket or SSE connection has this id, or the operation needs an open one and this one is closed. Connection ids are `c-` and 32 lowercase hex characters. A closed connection stays listed until retention passes its close; after that it is gone, like its turns. Closing works only on a connection that is open on this node.

List the connections, open ones by default, and look one up by its id:

    kronik connections list --state all
    kronik connections inspect c-0123456789abcdef0123456789abcdef

See also: [`connections`](concepts/glossary.md#connections).

## DEAD_LETTER_ALREADY_RESENT

HTTP status 409, milestone M1. The dead letter was already resent.

Default hint: See its `resent_as` turn in `kronik dead-letters list`.

The dead letter has already been resent, or a resend of it is in progress. Resending creates a new root input, so a dead letter can be resent only once; a second resend would run the input twice. This code is separate from `DEAD_LETTER_NOT_FOUND` because the dead letter exists: the conflict is with its state.

To fix it, look at the dead letter's `resent_as` turn. If that turn failed as well, it is a dead letter of its own; resend that one instead:

    kronik dead-letters list

See also: [`dead-letters`](concepts/glossary.md#dead-letters).

## DEAD_LETTER_NOT_FOUND

HTTP status 404, milestone M1. No such dead letter.

Default hint: List dead letters with `kronik dead-letters list`.

No dead letter has this id. A dead letter's id is the turn id of the failed turn, for example `main:1482331`. This code exists, apart from the other not-found codes, because the id names a failed turn rather than an actor, a turn in general or a route.

To fix it, list the dead letters and use an id from the list:

    kronik dead-letters list
    kronik dead-letters resend main:1482331 --reason "retry after the fix"

See also: [`dead-letters`](concepts/glossary.md#dead-letters), [`turn-id`](concepts/glossary.md#turn-id).

## DEPLOYMENT_NOT_FOUND

HTTP status 404, milestone M3. No such deployment.

Default hint: List the deployments and their epochs with `kronik deployments list`.

No deployment has this epoch. A deployment is named by its configuration epoch, which `kronik deploy` and `kronik promote` print; a rollback names the deployment to undo this way.

Typical causes: a typo, or an epoch that belongs to another configuration change, such as a grant or a limits change, and not to a deployment.

    kronik deployments list

See also: [`deployment`](concepts/glossary.md#deployment), [`configuration-epoch`](concepts/glossary.md#configuration-epoch), [`ROLLBACK_SCHEMA_CHANGED`](#rollback_schema_changed).

## EFFECT_BYTES_EXCEEDED

HTTP status 413, milestone M1. The turn's effects would record more than its effect bytes allow.

Default hint: Raise the kind's limit with `kronik limits set <kind> --effect-bytes-per-turn <size> --reason '...'`, move large bodies to blobs (streaming), or split the work over several turns.

An effect of a turn would have made the turn's effects record more than the actor type's `effect_bytes_per_turn` (32 MiB by default) in the log. The bytes counted are what the turn's effect results hold inline: the request and the response of every effect as recorded (an HTTP body with its headers, a `call`'s message and reply, a frame sent now, the small records of crypto and secret reveals). A body stored as a blob counts only its reference: the blob quota bounds it.

The effect fails; the turn goes on and its code decides what to do. When the request alone does not fit in what is left, the effect does not happen: nothing is sent. When the response would not fit, the request was sent and the response is not recorded: an `http.fetch` gets `too-large`, a `call` gets `failed` with this code in its text, a `send-now` gets `denied`, a crypto call `denied` and a secret reveal an error, each with this code. The failure is recorded as the effect's result, so a re-run and a fork's replay get the same answer.

The limit is per actor type, set in the log like every limit, so every node and every replay decides the same way:

    kronik limits set billing --effect-bytes-per-turn 64Mi --reason "monthly export fetches large pages"

Typical causes: a loop that fetches many pages in one turn, or responses that should be streamed into blobs. Prefer streaming large bodies into blobs (a kind whose code reads blobs keeps bodies above its blob threshold out of the log), or splitting the work over several turns, to a larger limit.

See also: [`effect`](concepts/glossary.md#effect), [`TURN_TOO_LARGE`](#turn_too_large), [`blob`](concepts/glossary.md#blob).

## EFFECT_OUTCOME_UNKNOWN

HTTP status 500, milestone M2. An unsafe effect may or may not have happened.

Default hint: Check the target system; resend the dead letter only if the effect did not happen.

The turn made an external effect against an `unsafe` target, and Kronik crashed before the result was recorded. Kronik never promises exactly-once towards the outside world (I17) and does not redo an `unsafe` effect, so it cannot know whether the effect happened. The guest got `outcome-unknown` for the effect and did not handle it, so the turn failed (or the turn failed for another reason, such as a record too large for the log, `TURN_TOO_LARGE`: the code is still this one, so that the effect is not forgotten). The input is in dead letters together with the request, and an HTTP client gets 500 with this code and the turn id.

To fix it, check in the target system whether the effect happened, for example whether the charge exists. Resend the input only if it did not:

    kronik dead-letters list
    kronik dead-letters resend main:1482331 --reason "the charge was not created"

If the target honors `Idempotency-Key`, grant it with the delivery class `idempotency-keyed`: Kronik then redoes such effects after a crash with the same key. Kronik cannot check that a target really honors the key.

    kronik grant billing http:payments.internal --delivery idempotency-keyed --reason "the API honors Idempotency-Key"

See also: [`delivery-class`](concepts/glossary.md#delivery-class), [`dead-letters`](concepts/glossary.md#dead-letters).

## ENGINE_UPGRADE_DIVERGED

HTTP status 409, milestone M6. The new engine version changes behavior.

Default hint: Keep the current binary and report the diff from `kronik upgrade check`.

`kronik upgrade check` ran an identity replay with the same code hashes under the new binary's engine version (Kronik plus Wasmtime), and the behavior diff has a verified difference. Differences of turns that met erased data (their recorded input, a state value they read, or an input or state that erased data shaped; ADR 0109) are not a behavior change, and a check whose only differences are those turns passes. A verified difference must be gone before a new binary is swapped in; fuel is not compared between engine versions.

Typical cause: a change in Kronik or Wasmtime that alters what guests observe, so existing code would behave differently under the new version.

To fix it, keep running the current binary, and report the diff together with both versions. Check a newer build again before switching:

    kronik upgrade check --window 6h

See also: [`behavior-diff`](concepts/glossary.md#behavior-diff), [`ENGINE_VERSION_MISMATCH`](#engine_version_mismatch).

## ENGINE_VERSION_MISMATCH

HTTP status 409, milestone M6. The engine version differs from the recorded one.

Default hint: Run the recorded engine version, or verify the new one with `kronik upgrade check`.

The engine version, Kronik plus Wasmtime, is part of replay identity and is written in every `TurnBegin` and turn record. This binary's engine version does not match the one that the work at hand was recorded or verified with.

Typical causes:

- Re-executing or replaying turns that were recorded with another engine version.
- Running a new binary against a data directory before `kronik upgrade check` has verified the switch and recorded it as an `EngineUpgrade` record.

To fix it, run a binary with the recorded engine version (`kronik --version` prints a binary's Kronik and Wasmtime versions), or verify the new binary first:

    kronik upgrade check --window 6h

On a cluster member the check replays this member's copy of every shard, and each shard needs its own passing report. A member logs this code with a shard's number when it leads a shard above 0 without that report: it does not run the shard, and takes the report without a restart once the check has written it. The report is local to the member, and is of one shard and one log.

See also: [`engine`](concepts/glossary.md#engine), [`ENGINE_UPGRADE_DIVERGED`](#engine_upgrade_diverged).

## ERASURE_BLOCKED

HTTP status 409, milestone M8. Another subject's row references a row this erasure would delete.

Default hint: Delete or reassign that row, then run `kronik privacy erase <subject> --reason '...'` again. Nothing was erased.

`kronik privacy erase` would delete a row of the subject that another subject's row, or a row with no subject, still references. Deleting it would either fail the foreign-key check or, if the reference cascades or sets itself to null or a default, change that other row. Nothing was written: the subject's keys are still there, and no `Erasure` record was appended.

A turn that is running can block an erasure too: one that has inserted such a reference, or that has deleted or changed rows which take part in one, or that drops or renames a part of the schema. It is not recorded yet and may still fail, and the erasure would delete the rows as they are without it. Run the erasure again when the turn has ended. A dry run can succeed and the erasure fail, because the check is made again right before the keys are deleted.

Find the referencing row (the error names the actor and the tables), delete it or point it at a row that stays, and run the erasure again. A parent and a child that both belong to the subject are deleted together in either table order. An `ON DELETE SET NULL` or `SET DEFAULT` action cannot change the child's `_subject` to escape that delete. If the action fails a constraint, the parent delete runs again after the child is gone. In a cluster of several shards (M16), every shard is checked before anything is erased, and the error names the shard (ADR 0181).

See also: [`SUBJECT_ERASED`](#subject_erased).

## EXPORT_NOT_CONFIGURED

HTTP status 409, milestone M28. The export stream is off.

Default hint: Turn it on in kronik.toml ([audit] sink or [otel] endpoint) and restart; see `kronik export status`.

The export stream named in the request is off: `audit` has no `[audit] sink`, or `traces` has no `[otel] endpoint`. A stream that is off has no cursor to move, so `kronik export rewind` refuses it.

To fix it, check which streams are on, then set the sink or endpoint in `kronik.toml` (or `KRONIK_AUDIT_SINK`, `KRONIK_OTEL_ENDPOINT`) and restart `kronik serve`:

    kronik export status

See also: [`lsn`](concepts/glossary.md#lsn).

## FOREIGN_EXISTS

HTTP status 409, milestone M7. A foreign actor with this name is already declared.

Default hint: Remove it first with `kronik foreign remove <name> --reason '...'`, then add it again.

A foreign actor with this name is already declared. Names are unique, and a declaration is history (a `ForeignActor` record), so an existing foreign actor is never changed in place.

To change its image, port, limits or secrets, remove it and add it again; the data directory `foreign/actors/<name>/data` is kept:

    kronik foreign remove payments --reason "..."
    kronik foreign add payments --image ghcr.io/org/fake-payments@sha256:... --port 8080 --reason "..."

See also: [`foreign-actor`](concepts/glossary.md#foreign-actor).

## FOREIGN_NOT_FOUND

HTTP status 404, milestone M7. No foreign actor with this name is declared.

Default hint: List the foreign actors with `kronik foreign list`.

No foreign actor with this name is declared at the configuration that applies. For the API this means the name is unknown; inside a turn, an actor that calls `foreign://<name>/...` gets `denied` with this code when no foreign actor of that name is declared at the turn's configuration epoch.

Typical causes: a typo in the name, a foreign actor that was never added, or one that `kronik foreign remove` removed.

To fix it, list the declared foreign actors, or add the missing one:

    kronik foreign list
    kronik foreign add <name> --image <ref>@sha256:<digest> --port <port> --reason "..."

See also: [`foreign-actor`](concepts/glossary.md#foreign-actor), [`FOREIGN_UNAVAILABLE`](#foreign_unavailable).

## FOREIGN_UNAVAILABLE

HTTP status 503, milestone M7. The foreign actor is not reachable.

Default hint: Check it with `kronik foreign list` and `kronik foreign logs <name>`.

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

See also: [`foreign-actor`](concepts/glossary.md#foreign-actor).

## FORK_NOT_FOUND

HTTP status 404, milestone M3. No such fork.

Default hint: List forks with `kronik fork list`.

No fork has this name or id. Forks are branches of the history; proposals create them too.

To fix it, list the forks and use a name from the list:

    kronik fork list

See also: [`fork`](concepts/glossary.md#fork), [`branch`](concepts/glossary.md#branch).

## FUEL_EXHAUSTED

HTTP status 500, milestone M1. The turn ran out of fuel.

Default hint: Make the handler cheaper, or raise the fuel with `kronik limits set <kind> --fuel <n> --reason '...'`.

The turn used up its fuel, the deterministic CPU budget per turn (50 million by default). The turn failed: nothing it buffered was committed, and a failed message or timer is in dead letters. This code is the error code of the failed turn in `history` and in dead letters; an HTTP client gets `TURN_FAILED`. Fuel is deterministic, so the same input fails the same way again.

Typical causes: an endless or very long loop, a loop that waits for a time to pass (a clock does not move during a turn), or work that is too large for one turn.

JavaScript runs in an interpreter inside the component, so a TypeScript actor runs out first: an empty turn costs about 2.3 million fuel, a host call such as `ctx.now()` or `ctx.state.get(...)` 35 000 to 120 000, and a simple statement about 1 000. JSON costs about 110 fuel per byte to parse and as much again to write, so under the default limit a JSON body above about 200 KB that is parsed and written back does not fit a turn. Prefer few host calls with more in each. The actor guide has the table and the figures of the other languages (https://github.com/G-man3207/Kronik/wiki/Writing-actors#fuel-in-javascript), and how to wait with a timer (https://github.com/G-man3207/Kronik/wiki/Writing-actors#time-inside-a-turn).

To fix it, make the handler cheaper or split the work over several turns, or raise the actor type's fuel limit (M2):

    kronik limits set billing --fuel 100000000 --reason "invoices with many lines"

See also: [`turn`](concepts/glossary.md#turn), [`dead-letters`](concepts/glossary.md#dead-letters).

## GATEWAY_TIMEOUT

HTTP status 504, milestone M1. The turn outlived the gateway timeout.

Default hint: Check the actor's history before retrying. The turn can still commit, and a retry may run the operation twice.

The gateway stopped waiting after `[gateway] timeout` (30 seconds by default). The 504 does not cancel the turn. It can still commit.

For an ordinary HTTP request to main, the retry hint names the header if the gateway accepted a key. Repeat the original request with the same input and the same nonempty key in that header (`[gateway] idempotency_header`, default `Idempotency-Key`). The repeat waits for the running turn or returns its saved response. After `idempotency_ttl` (24 hours by default), the same key can start another turn.

Without an accepted key, or if it may have expired, check the actor's history before retrying. Adding a key now cannot prevent a second turn. A missing result does not mean the turn stopped:

    kronik history billing/acme

Previews and WebSocket or SSE opens are never deduplicated, even with a key. Check the actor's history for an open. For a preview, inspect its own request count and samples with `kronik diff show <preview> --json`, not main's history.

See also: [`IDEMPOTENCY_IN_FLIGHT`](#idempotency_in_flight), [`turn`](concepts/glossary.md#turn).

## HOST_REDACTION_FAILURE

HTTP status 500, milestone M28. The host could not safely disclose a recorded effect result.

Default hint: Inspect the turn and its effects; repair the scrub inventory or reduce free output, and check the external system before resending.

Kronik refused to disclose an effect result because it could not safely redact the free data. This is a host-raised trap, not a guest error or a network error. The turn discards its buffered state changes, sends, timers and SQL work; unrelated actors remain usable.

An external request may already have completed. For a new response, Kronik durably records `EFFECT_STATUS_HOST_REDACTION_FAILURE` before terminating the caller. Its HTTP response retains the actual status, but its free headers and body are explicitly withheld. Recovery consumes that recorded failure rather than sending the request again.

A proven unsafe legacy response can also terminate the caller. Its original stored receipt and fingerprint remain unchanged. The new terminal record contains an explicit host-disclosure-failure projection, not another copy of the unsafe plain payload or a claim that the original network request failed. An unavailable key or an incomplete inventory is not proof that a legacy response is unsafe; the existing prerequisite handling still applies.

Inspect the turn and its effects, then resolve the reported redaction resource or data boundary. Do not disable secret matching, discard retained secret versions, or treat a withheld response as an empty successful response. Before resending a dead letter, check whether its external effect already happened; resending is a new attempt and can duplicate that effect.

    kronik dead-letters list

See also: [`EFFECT_OUTCOME_UNKNOWN`](#effect_outcome_unknown), [`SECRET_UNAVAILABLE`](#secret_unavailable), [`dead-letters`](concepts/glossary.md#dead-letters).

## HTTP_HOST_REFUSED

HTTP status 403, milestone M2. The fetch's Host header names another host or port than its URL.

Default hint: Leave out the Host header, or set it to the URL's host and port; a capability covers the URL's host only, so fetch another host by its own URL.

The request sets a `Host` header that does not name its URL's host and port, for example `Host: admin.internal` on a fetch of `https://shared.example/x`. The capability is checked against the URL's host and Kronik connects there, but a reverse proxy, load balancer or virtual-host listener at that address routes by `Host`, so the request could reach a host no grant covers. A second `Host` header, and one holding a secret, are refused the same way. The guest gets `denied`, and the attempt is recorded in the turn; a fork denies such a fetch the same way when it has no recording of it. A `Host` header that names the URL's host in any letter case, and its port with or without the scheme's default one, is sent as given.

To fix it, leave the `Host` header out (Kronik sends the URL's authority), or set it to the URL's host and port. To reach another host, fetch that host's own URL and grant it.

See also: [`CAPABILITY_NOT_GRANTED`](#capability_not_granted), [`HTTP_PORT_REFUSED`](#http_port_refused), [`capability`](concepts/glossary.md#capability), [`effect`](concepts/glossary.md#effect).

## HTTP_PORT_REFUSED

HTTP status 403, milestone M2. The fetch URL uses a non-default port outside loopback.

Default hint: Fetch the scheme's default port by omitting `:port`; ports are not part of the capability.

An `http:` grant names a host, never a port. Outside loopback (`localhost`, `127.0.0.1`, `[::1]`), a fetch may use only the scheme's default port (80 for HTTP, 443 for HTTPS). For example, `http:api.example.com` allows `https://api.example.com:443` but not `https://api.example.com:8443`, which may reach a different service. The guest gets `denied`, and the attempt is recorded in the turn. A fork denies such a fetch the same way when it has no recording of it, a `GET` to a host in `[fork] live_allowlist` included, and connects nowhere.

To fix it, fetch the scheme's default port by omitting `:port` from the URL. If the service has to stay on another port, give it a host name of its own that answers on the scheme's default port (for example a reverse proxy in front of it), fetch that name, and grant it as usual.

See also: [`CAPABILITY_NOT_GRANTED`](#capability_not_granted), [`capability`](concepts/glossary.md#capability), [`effect`](concepts/glossary.md#effect).

## IDEMPOTENCY_IN_FLIGHT

HTTP status 409, milestone M1. The original request with this key is still running.

Default hint: Repeat the original request with the same input and the same key in the configured idempotency header before the key expires.

A repeat with the same key in `[gateway] idempotency_header` (`Idempotency-Key` by default) waited for the original request until the gateway timeout. The original still completes.

Repeat the original request with the same input and key in that header. Once the original commits, the repeat gets the stored response without a new turn until `idempotency_ttl` expires (24 hours by default). After that, check history before retrying.

See also: [`GATEWAY_TIMEOUT`](#gateway_timeout), [`IDEMPOTENCY_KEY_REUSED`](#idempotency_key_reused).

## IDEMPOTENCY_KEY_REUSED

HTTP status 422, milestone M1. The key was already used for a different request.

Default hint: For a new operation, use a new key in the configured idempotency header. For a retry, keep the original key and input.

The key in `[gateway] idempotency_header` (`Idempotency-Key` by default) was already used for this actor with a different request. Keys apply per actor and are stored with the response for 24 hours by default.

Typical causes: a client that reuses keys, or a retry that differs from the original, for example a new timestamp in the body.

To fix it, send a retry that is identical to the original request, and use a new key for every new request.

See also: [`IDEMPOTENCY_IN_FLIGHT`](#idempotency_in_flight).

## IMAGE_INVALID

HTTP status 400, milestone M7. The image cannot be used.

Default hint: Pin the image by digest (`<ref>@sha256:<digest>` or `oci-layout:<dir>`) and check that it is a linux image for this host.

Kronik cannot use the image of a foreign actor. Images are always pinned by digest, every blob is checked against its digest and size, and the layers must unpack safely into a root file system for this host's platform.

Typical causes:

- A registry reference without a digest: use `<registry>/<repo>@sha256:<digest>`. A local OCI layout, `oci-layout:<dir>`, may omit the digest when it holds exactly one image.
- The registry or the layout directory is unreachable, or the image is private (registry pulls are anonymous in v0.1; copy a private image into a local layout with `skopeo copy`).
- The registry's response for a manifest or index exceeds 8 MiB. This limit also applies to error responses; increasing `pull_timeout` will not help.
- A blob does not match its digest or size, the image has no `linux` manifest for this architecture, or a layer has an unsupported media type, escapes the root file system or exceeds the unpack limits.

To fix it, check the reference and the image, then add the foreign actor again:

    skopeo inspect --raw docker://<registry>/<repo>@sha256:<digest>
    kronik foreign add <name> --image <ref>@sha256:<digest> --port <port> --reason "..." --dry-run

See also: [`foreign-actor`](concepts/glossary.md#foreign-actor).

## IMPORT_NOT_ALLOWED

HTTP status 400, milestone M1. The component imports an interface outside the allowlist.

Default hint: Remove the listed imports; only kronik:actor and deterministic WASI are allowed.

Deploy rejects a component that imports anything outside the allowlist, and the message lists the offending imports. Guest code may import Kronik's interfaces (`kronik:actor`) and deterministic versions of a WASI allowlist: `wasi:clocks` (logical time), `wasi:random` (the turn's seed), `wasi:cli` (stdout and stderr become log events), the `wasi:io` streams those need, and `wasi:http/types` and `wasi:http/outgoing-handler` at 0.2.x. Those two `wasi:http` imports are allowed: each outgoing request is an `http.fetch` effect, which is what a TypeScript `fetch` uses. `wasi:http/incoming-handler`, `wasi:filesystem` and `wasi:sockets` are denied, as is any other `wasi:http` interface and WASI 0.3.

Typical cause: a library that uses the file system or opens sockets. An import of `wasi:http/types` or `wasi:http/outgoing-handler` is not one to remove, and a standard `fetch` that uses those imports is supported.

To fix it, remove or replace the code that pulls in the imports the message lists, rebuild the component and deploy it again (from M3, propose it instead for a kind with history):

    kronik deploy ./dist/billing.wasm --reason "remove file system access"

See also: [`effect`](concepts/glossary.md#effect).

## INTERNAL

HTTP status 500, milestone M1. An internal error in Kronik.

Default hint: This is a bug in Kronik; please report it with the daemon log.

Something failed inside Kronik that should not fail: this is a bug. Kronik uses this code instead of guessing a more specific one, so that clients do not act on a wrong diagnosis.

To fix it, report the bug with the message, the request and the daemon log. Retrying may or may not help. A `privacy erase` whose commit fails after the keys were deleted also answers this code, or `UNAVAILABLE` if the log write failed, and stops the daemon: restart it so the start records the erasure, and do not erase again first. If a cross-shard `kronik send` says its message may have run, check `kronik history <KIND/KEY>` before sending again; the turn may already have performed effects. If it does not say that, the turn was refused before it was queued, and sending again does not repeat it.

A `kronik send` or `kronik dead-letters resend` answers this code after its turn has run when the turn's answer is larger than a JSON response may be, 128 MiB. The API sends a reply as base64 and, when it is text, as text too, so a reply of about 96 MiB, or about 55 MiB of text, reaches it under a `message_bytes` limit raised that far. The message names the turn: do not send it again, which would run it again. `kronik history` shows the turn; `GET /v1/turns/<id>` cannot show its reply either.

For a resend the API also returns the recorded turn in `Kronik-Turn-Id`. The admin UI marks the letter resent and shows the reply error.

If `kronik blobs gc` cannot list the branches or read a fork's blob roots, it stops before deleting blobs. Restore read access to the reported path and retry with `kronik blobs gc --dry-run`.

## KEYSTORE_INCOMPLETE

HTTP status 409, milestone M8. A sealed value's subject key is not in the keystore.

Default hint: Let the source ship its keystore again and restore again; if it is gone, `kronik restore --from <url> --allow-missing-keys` keeps every other subject readable.

A sealed value (privacy mode on, a value tagged with a subject) needs its subject's key from the privacy keystore, `keys/keystore.db`, and the keystore does not hold it. The subject was not erased either, so the value is not a tombstone: it is data that nobody can read on this node.

Where it shows:

- `kronik restore` checks every sealed value in the restored state and log against the keystore it would install (the bucket's newest keystore backup, with the log's later erasures applied again). If one has no key, the restore fails before it writes, and names the subjects.
- `kronik integrity` lists such subjects on a running node, for example one restored with `--allow-missing-keys` or `--without-keystore`, and exits 1. A token without `pii:read` gets only how many (`keys_missing_count`).
- `kronik blobs get` of a sealed blob whose key the keystore lacks fails with this code, and `kronik blobs inspect --verify` reports it in `verify_error`. Neither message names the subject; `inspect` shows it in `subject` to a token with `pii:read`.
- A proposal, fork or `kronik upgrade check` stops with this code if a root turn or any actor it calls needs the missing key.

Typical causes:

- The keystore backup in the bucket is older than the subject's first sealed value: the shipper uploads one within a minute of a keystore change, so restoring right after a new subject appeared can come too early.
- The backup with the largest name, which the restore opens, is not the newest one. The shipper names each backup above every one already in the bucket, but that of an earlier release named them by its clock alone: after its clock had jumped ahead and stepped back, it could upload a later backup under a smaller name. The refusal then names the backups with smaller names. Copy the backup it opened out of the bucket, remove it there and restore again: the restore opens the next largest name.
- The restore ran with `--allow-missing-keys` (some keys) or `--without-keystore` (every key).
- `keys/keystore.db` was deleted or replaced on this node.

To fix it, let the source node ship again (or wait a minute while it runs) and restore again, or restore from another bucket that has a newer backup. If the source is gone, `kronik restore --from <url> --allow-missing-keys` installs the newest backup anyway: the listed subjects' sealed values stay unreadable, every other subject's stay readable. `--without-keystore` is not the way out here: it installs no backup and drops every subject's key.

See also: [`MASTER_KEY_MISSING`](#master_key_missing), [`SUBJECT_ERASED`](#subject_erased).

## KEY_HELPER_FAILED

HTTP status 503, milestone M23. The isolated PKCS#11 key helper did not complete successfully.

Default hint: Check the helper, trusted module digest, private PIN credential and enrolled token/key; do not replace the key or create a fallback master.

# KEY_HELPER_FAILED

The optional PKCS#11 helper was unavailable or returned a bounded failure code. Kronik did not substitute a file/environment seed, replace the envelope, or continue with an unlocked key. A failed PIN or authentication request is not retried automatically: repeated attempts can lock a token.

Check the configured helper executable, module path and SHA-256 load-integrity digest, private `pin_file`, exact token manufacturer/model/serial, unique AES-256 key ID, key version and enrolled possession probe. The PIN travels only over the helper's private descriptor; one optional final LF is removed. Never put it in arguments, environment variables, configuration text or diagnostics. Fix the cause deliberately before retrying.

Keep the original key and probe. A replacement object with the same label or ID is not the enrolled key. Module security updates may change the trusted path/digest without changing cryptographic key identity; they must still load the same token/key and pass the original probe. The helper is a Linux capability; ordinary file/environment sources remain available on supported development platforms.

`kronik keys enroll --config <file>` verifies an existing configured probe, or prints a non-secret probe for a previously unenrolled configuration. It does not load or change the master seed. Normal startup, wrap, rewrap and restore require the probe. Retained envelopes and backups still need their matching wrapping key; losing it loses the encrypted data.

## KEY_PROTECTION_UNAVAILABLE

HTTP status 503, milestone M23. The operating system could not protect the key's memory.

Default hint: Check RLIMIT_MEMLOCK and available memory; key loading fails closed rather than keeping an unlocked key.

The operating system refused to protect key memory. Kronik stops loading the key rather than retain an unlocked master or derived key. This is a resource or host-configuration failure, not evidence of storage corruption.

On Linux the master seed and six retained derived keys use stable, dedicated `mlock`ed mappings with `MADV_DONTDUMP`. Check the service's `LimitMEMLOCK`/`RLIMIT_MEMLOCK` and available memory. Each retained mapping consumes one page, not one mapping per actor, subject or turn. On macOS, key mappings are locked and standard process core dumps are disabled with `RLIMIT_CORE=0`; that is not Linux's per-mapping dump exclusion or protection from a debugger.

Transient cryptographic working state and supplied credentials are not covered by a blanket no-swap guarantee. Controlled KMS payload and credential buffers are zeroized, not every HTTP header, Hyper buffer or dependency-internal copy. A successful file needle scan alone does not prove memory protection; Linux acceptance also checks the daemon's actual `lo` and `dd` mapping flags.

## KEY_SOURCE_UNAVAILABLE

HTTP status 503, milestone M23. The configured KMS key source is unavailable.

Default hint: Check the KMS endpoint, credentials, key version and start_timeout; Kronik never creates a fallback master key.

The configured KMS source could not finish within `[keys] start_timeout`. This is one total window for loading the key, including verification of a newly wrapped seed. Kronik does not write a plaintext key or create a fallback key when the provider is unavailable.

Check the provider endpoint, credentials or instance identity, wrapping-key permissions and whether the recorded provider key version remains enabled. The key reference in the envelope must match the configured source and key. Unsupported local credential sources are configuration errors, not service outages; their safe variable or credential-type name is reported without the value.

The KMS is needed when loading a key and when wrapping or rewrapping it. Once the daemon starts, ordinary turns and keystore shipping use its loaded key and make no KMS requests. A restart during a KMS outage cannot load the seed and is an installation outage.

Use `kronik keys status` for the loaded source, and `kronik doctor --config <file>` to check it. Keep wrapping-key versions enabled while retained backups need them. Losing the wrapping key loses the encrypted data.

## KVM_UNAVAILABLE

HTTP status 503, milestone M7. KVM is not available on this host.

Default hint: Set `platform = "auto"` or `"systrap"` under `[foreign]`, or enable `/dev/kvm`.

The configuration or the operation needs KVM, but `/dev/kvm` is missing or not usable. Everything in v0.1 works without KVM (I11): foreign actors run in gVisor with the `systrap` platform by default.

This applies either to gVisor's explicit `platform = "kvm"` or to an actor declared with `isolation = "microvm"`, the Firecracker level (M20).

MicroVM admission checks the real KVM API and VM-creation operation; an existing pathname alone is not proof. Missing hardware is an error, not a successful boot test. Never reinterpret a microVM snapshot as a gVisor checkpoint.

For gVisor, select `platform = "auto"` or `"systrap"`. For a microVM, use a host with a usable existing `/dev/kvm`, or explicitly choose `isolation = "gvisor"` instead; changing the gVisor platform does not change a microVM declaration. Kronik does not create a device, load a module or silently weaken isolation. Check the selected service identity and its device access:

    kronik doctor --rootless

See also: [`isolation-level`](concepts/glossary.md#isolation-level).

## MASTER_KEY_MISMATCH

HTTP status 409, milestone M2. The master key or wrapped source does not match this data directory.

Default hint: For file/env, use the original key file or KRONIK_MASTER_KEY. For KMS, restore matching master.wrapped and [keys] source/provider key; KMS never falls back to an env or raw-file seed.

The loaded master key does not match the data directory's encrypted stores, or a KMS envelope does not match its configured source, provider key, version or fixed purpose. Each store records a value derived from its key at first start; older stores are checked by decrypting an existing value. Kronik stops instead of replacing an envelope or serving secrets it cannot read.

Typical causes:

- The key of another node or installation: a copied configuration, or `KRONIK_MASTER_KEY` set for a different data directory.
- An older release generated a replacement seed after the original was lost.
- A store that holds values under two keys, left by older versions that
  made a new key when the old one was missing: the first value decides.
- A damaged store: a value that does not decrypt for another reason is
  reported here too. If the key is certainly right, treat it as
  `STORAGE_CORRUPT` and keep the directory.
- The wrapped ciphertext belongs to another provider/key, its recorded version is invalid for the configured key, or its metadata was changed.

Use the original seed or its matching KMS envelope and provider key. `kronik restore` unwraps and checks staged stores before installing the envelope or committing destination state; a mismatch preserves the existing destination. Do not repair this error by generating another seed or overwriting the wrapper.

For KMS custody, use the matching `[keys] wrapped_file` (default `<data_dir>/keys/master.wrapped`), `[keys] source` and provider key reference. Keep the original wrapping version available. Do not set `KRONIK_MASTER_KEY` or select a raw key file to bypass a mismatch: KMS custody rejects those fallbacks.

See also: [`MASTER_KEY_MISSING`](#master_key_missing), [`KEY_SOURCE_UNAVAILABLE`](#key_source_unavailable), [`KEY_PROTECTION_UNAVAILABLE`](#key_protection_unavailable).

## MASTER_KEY_MISSING

HTTP status 409, milestone M2. The master key is missing, and the data directory holds encrypted stores.

Default hint: For file/env, restore the original key file or KRONIK_MASTER_KEY. For KMS, restore matching master.wrapped and [keys] source/provider key; never substitute env/raw material or generate a replacement seed.

Kronik could not load the existing master key. For `source = "file"` (the default), the configured key file does not exist and `KRONIK_MASTER_KEY` is not set. For `source = "env"`, that environment variable is missing. For a KMS source, the configured wrapped-key file is missing while encrypted stores already exist. Kronik never creates a replacement seed over existing encrypted data: that would make secrets and sealed values unreadable and change keyed hashes. A new, empty data directory can create its first key.

Typical causes:

- A restored data directory: a file/env seed is never in the bucket and must be supplied separately. KMS restores need the shipped wrapped ciphertext and access to the configured provider key.
- The configuration names another key file than before, or `KRONIK_MASTER_KEY` is not set in this environment (a unit file, a container) although the node was started with it.
- The key file was deleted.
- A KMS envelope was removed or `wrapped_file` points at a different path.

Restore the original file/env material, or restore the original KMS envelope with its matching provider configuration and credentials. Never generate another seed to bypass this error. If the seed or provider key is permanently lost, keep the existing data for investigation; those encrypted values cannot be recovered by changing configuration.

For KMS custody, restore the matching `[keys] wrapped_file` (default `<data_dir>/keys/master.wrapped`) together with the matching `[keys] source` and provider key reference. `KRONIK_MASTER_KEY` and a raw `master_key_file` are not fallbacks: they conflict with a KMS source and must not be substituted for its envelope.

See also: [`MASTER_KEY_MISMATCH`](#master_key_mismatch), [`KEY_SOURCE_UNAVAILABLE`](#key_source_unavailable), [`KEY_PROTECTION_UNAVAILABLE`](#key_protection_unavailable).

## METHOD_NOT_ALLOWED

HTTP status 405, milestone M6. The admin route does not accept this HTTP method.

Default hint: Use one of the methods listed in the response's `Allow` header.

The admin listener recognizes the path, but not the method for that path. Unlike `BAD_REQUEST`, the request is well formed. The `Allow` response header lists the methods the path accepts.

Use `GET` for `/metrics` and `/healthz`, even if the monitor normally probes with `HEAD`. For an embedded UI asset, use `GET` for the content or `HEAD` for the headers alone.

## NOTHING_TO_PROPOSE

HTTP status 409, milestone M10. Main already runs every component of the proposal.

Default hint: Change a component and build it again. To replay the running code, choose a point before the inputs and run `kronik fork create --at <lsn> --reason '...'`, then `kronik replay <fork> --reason '...'`.

`kronik propose` skips a component when main runs its code now and ran it at the fork point too (M9). When that leaves nothing, there is no change to verify, and propose answers with this code and writes nothing: the message names each component with its kind and short code hash.

Kronik uses its own code for this, not `BAD_REQUEST`, because a program depends on telling it apart (ADR 0012, amendment of M10): the GitHub Action reports a pull request that changes no actor code, or a re-run after the promote, as a neutral check with a notice instead of a failure. The request is well formed; there is just nothing new in it.

Change a component and build it again, then propose:

    kronik propose <wasm>... --reason "..."

To replay the code main already runs, choose a retained LSN after deployment
and before the inputs you want to replay. Use the fork name printed by the
first command in the second:

    kronik fork create --at <lsn> --reason "..."
    kronik replay <fork> --reason "..."

See also: [`proposal`](concepts/glossary.md#proposal).

## NOT_IMPLEMENTED

HTTP status 501, milestone M1. Not available in this version.

Default hint: Use what this version supports; `kronik --version` shows the version.

The requested operation is not implemented by this version. This is not the error for microVM admission: its missing-KVM and missing-tool failures use KVM_UNAVAILABLE and FOREIGN_UNAVAILABLE.

A `foreign://` request needs an inline body. Passing a blob the turn holds traps the turn before sending the request, in production and in replay. Earlier effects still stand. Use an inline body within the actor's message size limit.

With more than one shard, `kronik watch` cannot measure the whole deployment. A dry run is refused too, and an unfinished watch fails at restart. Monitor all shards separately; missing traffic is not zero traffic.

Check the command's supported operations and `kronik --version`; an unavailable feature must not be replaced silently by a weaker isolation or different operation:

    kronik --version

See also: [`isolation-level`](concepts/glossary.md#isolation-level).

## NOT_LEADER

HTTP status 503, milestone M16. This cluster member does not lead the log the request needs.

Default hint: If the request may have run, check history before retrying. Otherwise retry shortly or use the leader named in the message.

A cluster member (M16) that follows forwards gateway requests to the member that leads shard 0 and runs the node, and that member sends a request for another shard's actor to that shard's leader. A member answers with this code when it cannot: no leader is known, or the leader has not been heard from within an election timeout (an election is under way, or this member cannot reach a majority); the leader's gateway cannot be reached; or the leader stopped leading, or stopped answering, while it held the request. A member that loses its leadership while it holds a request answers it with this code as it steps down. A forward never waits longer than an election timeout (one second) for a leader it no longer hears from. A TLS handshake failure on the hop to the leader's gateway is `UNAVAILABLE`, not this code: the leader is still leading (ADR 0182).

A forwarded request may have run. For ordinary HTTP to main with a still-valid key, repeat the same input with the same key in `[gateway] idempotency_header` (`Idempotency-Key` by default). Otherwise check history first: a retry can run it twice.

A follower forwards plain HTTP only. A WebSocket upgrade, or a GET that an SSE route answers, is this code: connect those clients to the member that leads shard 0. A hop that sends no response headers within the gateway timeout plus 5 s, or whose response body sends nothing for 10 s, is also this code. The leader may still be leading.

An election takes one to two seconds. If the error persists, run `kronik cluster status` on the members and check that a majority can reach each other on the cluster port. The API socket and the API's TCP listener are served only by the leader of shard 0. A follower under the root service has neither; one under the nonroot service, which binds them when it starts, answers the API socket's clients with this code and closes connections to its API's TCP listener and its admin listener at once. `kronik cluster status` works on every member.

If a shard above 0 has no leader despite a reachable majority, check the members' logs for `starting a shard's node failed; refusing leadership`. A member that logged it still votes but will not lead the shard until it restarts. Fix the reported problem before restarting the member.

If `kronik dead-letters resend` could not connect to the shard's leader or the member refused the request before it started, retry once the leader is reachable. If the message says the resend may have run, check the `RESENT AS` column in `kronik dead-letters list` before trying again. A dry run never sends the letter and is safe to repeat.

When a real resend's reply from another shard is lost, the API sets `Kronik-Resend-Outcome: unknown`. In the admin UI, refresh Dead letters and check **Resent as** before trying again.

## PAYLOAD_TOO_LARGE

HTTP status 413, milestone M1. The body or message is over the limit.

Default hint: Send less data; messages are limited to 1 MiB by default.

The request body or the message is larger than the limit, so it was rejected before any turn ran. Messages and state values are limited to 1 MiB each by default, and the limits can be set per actor type; the gateway and the API also limit the size of requests. This code exists, rather than `BAD_REQUEST`, because the request is otherwise valid: only its size is the problem.

The API takes a request body of at most 64 MiB on the Unix socket, the TCP API and the TLS admin listener, and refuses a larger one at once when its `Content-Length` says so. A GET or HEAD request takes no body: one with a body gets this code before the body is read (ADR 0199), except from the routes that stream their answer, such as event streams and blob content, which leave it unread. Send it without one.

For an actor type whose code imports `kronik:actor/blobs` (M25, the SDKs' blob API), an HTTP request body may be larger than a message: a body above the type's blob threshold becomes a blob, up to the type's upload size (64 MiB by default). A larger body gets this code, at once when its `Content-Length` says so, and the hint names the limit:

    kronik limits set media --upload-size 1Gi --reason "albums take camera originals"

To fix it, send less data, or raise the actor type's limits with `kronik limits set` (M2) if larger messages are expected.

On a cluster of more than one shard, a request for an actor whose shard another member leads crosses the cluster port with its body read whole, and that port carries at most 63 MiB of body. A larger body gets this code even below the type's upload size, and the message says the request was for another member's shard. Send less data in one request.

The response to such a request comes back over that port too, which carries less than 64 MiB of it. A larger response, such as a blob of the type's upload size that the actor answers with, gets this code from the member that leads the actor's shard, with the turn's id in the `kronik-turn-id` header; that member does not read the blob for it. The request ran: repeating the same input with the same unexpired key in the configured idempotency header gets the same error. Without that protection a retry can run it again. A read of an actor or a turn on that shard, a resend of one of its dead letters, and a call or `kronik send` to one of its actors get this code too when their answer does not fit, rather than `NOT_LEADER` or `UNAVAILABLE`, and the call or message is not sent again. Have the actor answer with less at once. For a shard that the leader of shard 0 also leads, the response streams as on one node.

A message, a call or `kronik send` for an actor on a shard that another member leads crosses that port too, which takes at most 64 MiB of them at once. Messages go in batches under that. One that alone is larger, which only a `message_bytes` limit raised to about 64 MiB or more allows, gets this code and is not sent: a call or `kronik send` returns it, and a message that an actor sent is logged as refused by the sending member, keeps its mailbox row, and does not hold back the messages after it. Send less data in one message, or pass a blob (M25), which crosses the port in chunks of its own.

When another member leads the shard, a read of an actor, a turn or a page of dead letters carries shard 0's scrub inventory so the leader can remove secrets from its answer. The whole request must fit in 64 MiB. Secret names and protobuf framing count too, so even values totaling just under 64 MiB can trigger this code. Repeating the same read with the same inventory will fail while it crosses the cluster port. Reads served on the same member avoid this limit.

For a `foreign://` call to another member, the encoded request and response must each fit in 64 MiB, including headers and framing. A size refusal reaches the actor as `too-large` and appears in history as `too_large`. The sandbox has already run if its response was too large. Retrying can repeat its work. Return less data per call. The same port limit applies to requests and answers between members for connections and privacy operations.

A follower forwarding a request to the leader's gateway refuses a response larger than 64 MiB with this code and does not keep reading it. The leader may already have answered. For a keyed HTTP request to main, repeat the same input and key in the configured header on shard 0's leader before the key expires. Otherwise check history before retrying.

Shard 0's leader reads the records of a shard that another member leads for a page of `GET /v1/events` and for a webhook of that shard's source. That answer may hold one record of the log's 128 MiB record limit. A larger answer gets this code rather than `NOT_LEADER`, and the webhook's stream waits at that record, with this code as its last error in `kronik events webhooks status`, until a replay or a restart instead of asking for it again.

## POLICY_DENIED

HTTP status 403, milestone M3. A policy rule denies the change.

Default hint: Read the diff with `kronik diff show <proposal>`, change the code and propose again.

A policy rule with the action `deny` matched the proposal's behavior diff. Policies are CEL rules against the diff (`kronik.diff/v1`), the strictest outcome wins, and a denied proposal goes back to its author.

Typical causes, with the default rules: the change introduces new errors (`no-new-errors`), fuel at p99 regresses (`fuel-regression`), or payments are covered only by a sample (`payments-full-coverage`).

To fix it, read the diff, change the code and propose again. To see the diff and the rules in force:

    kronik diff show p-7h3k --md
    kronik policy show

To test the rules in `rules.toml` against the proposal without changing the policy:

    kronik policy test p-7h3k --rules rules.toml

See also: [`proposal`](concepts/glossary.md#proposal), [`behavior-diff`](concepts/glossary.md#behavior-diff).

## PREVIEW_FULL

HTTP status 409, milestone M11. The preview took as many requests, or as many blob bytes, as it can hold.

Default hint: Delete it with `kronik preview delete <id> --reason '...'` and create a new one with `kronik preview create <proposal> --reason '...'`.

A preview keeps every request's effect on its state in memory (an in-memory copy of production's state, plus each request's rows), and anyone with its URL can send it requests. So a preview takes at most 10,000 requests; the next one answers this code and changes nothing. The count starts again when the preview's state is rebuilt from its fork point (after a daemon restart or an erasure).

Its blobs have a cap too. A preview's uploads, and the blobs its turns write, go to its own blob space, which no collector sweeps while the preview lives. The space holds at most `[fork] preview_blob_bytes` (256 MiB), counted as the bytes its blob files take on disk, each file's header and frame overhead included. An upload past it answers this code, and a turn's write past it answers `quota-exceeded` to the guest. The space is deleted with the preview, when it is deleted or expires.

Delete the preview and create a new one:

    kronik preview delete <id> --reason "..."
    kronik preview create <proposal> --reason "..."

See also: [`PREVIEW_LIMIT`](#preview_limit), [`PREVIEW_NOT_FOUND`](#preview_not_found).

## PREVIEW_LIMIT

HTTP status 409, milestone M11. As many previews are live as there can be.

Default hint: Delete one with `kronik preview delete <id> --reason '...'` (see `kronik preview list`), or wait until one expires.

A daemon keeps at most 16 previews live at once. Each one holds a copy of production's state at its fork point in memory for its whole time to live, and anyone with its URL can send it requests, so the number is capped to keep the daemon's memory bounded. `kronik preview create` answers this code when 16 previews have not expired yet; nothing is created.

Delete a preview you no longer need, or wait until one expires (`[fork] preview_ttl`, 24 h by default; `--ttl` sets it per preview):

    kronik preview list
    kronik preview delete <id> --reason "..."

See also: [`PREVIEW_NOT_FOUND`](#preview_not_found), [`fork`](concepts/glossary.md#fork).

## PREVIEW_NOT_FOUND

HTTP status 404, milestone M11. No such preview, or it expired.

Default hint: List the previews with `kronik preview list`; create one with `kronik preview create <proposal> --reason '...'`.

No preview has this id, or its time to live ran out and the daemon deleted it. A preview id is `v-` followed by 12 hex characters; `kronik preview create` prints it with the preview's URL, and the preview's fork has the same name.

A preview is a fork that takes new requests at its URL: any host under `[gateway] preview_domain` (`https://<id>.<preview_domain>/`), or, without a preview domain, `/__preview/<id>/...` on the gateway. Requests to an unknown or expired preview get this code instead of reaching main, so a stale preview link never runs against production.

    kronik preview list
    kronik preview create <proposal> --reason "..."

See also: [`fork`](concepts/glossary.md#fork), [`proposal`](concepts/glossary.md#proposal), [`FORK_NOT_FOUND`](#fork_not_found).

## PROPOSAL_NOT_FOUND

HTTP status 404, milestone M3. No such proposal.

Default hint: List the proposals with `kronik proposals list`.

No proposal has this id. A proposal id is `p-` followed by 12 hex characters; `kronik propose` prints it, and the proposal's fork has the same name.

Typical causes: a typo in the id, or an id from another data directory.

    kronik proposals list

See also: [`proposal`](concepts/glossary.md#proposal), [`FORK_NOT_FOUND`](#fork_not_found).

## PROPOSAL_RUNNING

HTTP status 409, milestone M10. The proposal is still running its replay.

Default hint: Follow it with `kronik proposal wait <proposal>`, then try again.

A proposal's replay runs as a job in the daemon (M10): `kronik propose --async` returns at once, and a plain `kronik propose` whose connection breaks leaves the job running. Until the job has written the diff and evaluated the policy, the proposal has the status `running`, and what needs the finished proposal answers with this code: `approve`, `promote`, `request-approval`, `diff show`, `send --fork` into the proposal's fork (MCP `send_to_fork`), and `kronik proposal wait` when its `--timeout` runs out first.

Kronik uses its own code for this, not `PROPOSAL_STALE` or `BAD_REQUEST`, because the request is right and only early: a client can wait and send it again unchanged.

Follow the job until it is done, then repeat the command:

    kronik proposal wait p-7h3k2a9c1d0e --timeout 45m

See also: [`proposal`](concepts/glossary.md#proposal).

## PROPOSAL_STALE

HTTP status 409, milestone M3. The proposal can no longer be promoted.

Default hint: Propose again with `kronik propose <wasm> --reason '...'`.

Promote first runs catch-up: the fork runs the root inputs that arrived after the proposal, in rounds, until it is at most `promote.max_gap` (2 seconds by default) behind main. Promote was aborted because catch-up did not converge within `promote.catch_up_timeout` (5 minutes by default), because the fork point is now outside the retention window, or because main's code for a kind changed since the proposal forked: a kind the proposal changes or skipped no longer runs the code main ran for it when the proposal was made, so promoting would overwrite that newer code. On a cluster each round rebuilds the window from the proposal's start, so it ends about as far behind as it takes; when a round ends no closer than the one before, promote stops at once and the message names the shard furthest behind, its gap and `promote.max_gap`, which must then be raised above that.

Typical causes: a proposal that waited too long, for example for an approval, heavy traffic during catch-up, or another proposal for the same kind promoted (or rolled back) first.

To fix it, propose the change again, so that it is verified against recent history, and promote the new proposal soon after review:

    kronik propose ./dist/billing.wasm --window 1h --reason "Apply EU VAT"

See also: [`proposal`](concepts/glossary.md#proposal).

## REASON_REQUIRED

HTTP status 400, milestone M1. The mutation has no reason.

Default hint: Add --reason with a short explanation.

Every mutation requires a reason (I12). Deploys, grants, messages, resends and every other change are recorded with the token id and the reason, so the log shows who did what and why. The reason was missing or empty.

To fix it, repeat the command with `--reason` and a short explanation, or set a non-empty `reason` in the API request body:

    kronik deploy ./dist/billing.wasm --reason "first deploy"

## REPLAY_DIVERGED

HTTP status 500, milestone M2. Replay did not reproduce the recorded history.

Default hint: This is a determinism bug; report it with the turn id and the daemon log.

A replay that must reproduce recorded history produced a different result. The same code hash, engine version, input, recorded effect results, logical time, random seed and starting state must give a byte-identical outcome (I1), so this is a determinism bug.

Typical causes: a bug in Kronik's host or engine configuration, or a value that reached the guest without going through a recorded host call (I2).

To fix it, do not promote or upgrade on top of the divergence. Report it with the turn id, the actor's history and the daemon log:

    kronik history billing/acme

See also: [`turn`](concepts/glossary.md#turn), [`behavior-diff`](concepts/glossary.md#behavior-diff).

## ROLLBACK_SCHEMA_CHANGED

HTTP status 409, milestone M3. The schema version changed since that deployment.

Default hint: For the newest deployment, run `kronik rollback <epoch> --by-replay --reason '...'` (scopes `propose` and `pii:read`). Review `kronik diff show <proposal>` (`read`), then run `kronik approve <proposal> --diff-hash <hash> --reason '...'` (`approve`) and `kronik promote <proposal> --reason '...'` (`promote`). With more than one shard, review every shard's replay window.

`kronik rollback <epoch> --reason '...'` would lower the schema version of at least one actor type. This can happen if a promotion raised the version while the rollback waited. No actor type is rolled back, even if no actor has run `migrate` yet.

You can undo the newest deployment by replay. This creates a proposal, not an immediate switch. It replays the inputs since the deployment through the old code on full data, so creation needs both `propose` and `pii:read`. The CLI also needs `read` to show the diff.

    kronik rollback 4 --by-replay --reason "undo the schema change"

Use the returned proposal ID below. Review the diff, especially the external effects that cannot be undone. Approval (scope `approve`) is always required, even if policy says `allow`. Only promotion (scope `promote`) switches main to the old code and the state it would have produced.

    kronik diff show r-470545e1b8f2
    kronik approve r-470545e1b8f2 --diff-hash b3:... --reason "reviewed the rollback diff"
    kronik promote r-470545e1b8f2 --reason "undo the schema change"

Replace `b3:...` with the full hash of the diff you reviewed. If it changed, review the new diff before approving.

With more than one shard, review every window in `base.cluster` in the diff. If replay is unavailable, propose a corrected version that keeps or raises the current schema version and promote it after review:

    kronik propose ./dist/billing.wasm --window 1h --reason "fix the invoice total"

See also: [`deployment`](concepts/glossary.md#deployment), [`proposal`](concepts/glossary.md#proposal), [`APPROVAL_REQUIRED`](#approval_required).

## ROOTLESS_UNAVAILABLE

HTTP status 503, milestone M21. The rootless service boundary is unavailable.

Default hint: Run `kronik doctor --rootless` under the service identity; repair its owned namespace pin and delegated cgroup, then retry.

The nonroot service cannot establish its owned user namespace, safely hand over its data directory or use a delegated cgroup, or `kronik serve --init` refuses the installation it found. Typical causes are a missing or mismatched namespace pin, unavailable user namespaces, missing subordinate IDs, an unexpected data owner, a unit without writable delegation, or an existing installation of the other kind (root or nonroot).

No host capability is retained to make this work, no actor resource limit is removed, and no weaker backend or root service is selected automatically. A daemon whose foreign boundary is unavailable can still serve Wasm after clearing its startup capabilities. A rejected setup or offline handover must be repaired before retrying.

`kronik serve --rootless` also stops with this code, before it creates or binds anything, where it could not report its API callers' real uids: when it runs as root, when its real, effective and saved user ids differ, and in a user namespace whose uid map is not the host's identity map, as in a rootless container or a nested user namespace. The message says which. Those hosts are not supported for the nonroot unit: use the root service (`kronik serve --init --root`). `kronik doctor --rootless` shows the same condition as `uid_view` before the service is started.

Run the diagnosis under the actual service identity and its owned unit:

    kronik doctor --rootless
    kronik userns status --json

Repair the root-controlled stable-user/subordinate-ID setup and the unit's `Delegate=yes` configuration. A matching pin is kept. A mismatched pin is never replaced automatically: stop its consumers and use explicit, ownership-checked unpin/setup before changing identity. Never remove a replacement or preexisting pin belonging to another runner.

`kronik serve --init` never converts an existing installation in place. Keep a root installation with `kronik serve --init --root` and a nonroot one with `kronik serve --init --rootless`.

To switch, follow “Moving between the two installations” in the operations guide. Ship the log, snapshot and code, stop the old service and keep its data, configuration and master key. Protect the backup from writes and set `[ship] enabled = false` before `--init` with the other flag: it starts the service and a fresh log could overwrite the backup. Run `systemctl disable --now kronik.service` again, move the new data aside and create an empty directory owned by the new service. Run `kronik restore` there, start the unit and compare `kronik integrity` and a known actor value with the source before resuming shipping. Foreign actors' data directories and checkpoints are local and are not part of a restore.

See also: [`FOREIGN_UNAVAILABLE`](#foreign_unavailable), [`isolation-level`](concepts/glossary.md#isolation-level).

## ROUTE_CONFLICT

HTTP status 409, milestone M1. Another actor type already serves this route.

Default hint: Change the method or pattern in the kind's describe, rebuild and deploy again.

Deploy found that another actor type already serves the same HTTP method and route pattern. Routes come from the manifest that `describe` returns, and each method and pattern belongs to at most one actor type. Patterns that differ only in parameter names count as the same route.

To fix it, change the method or the pattern in the component's manifest, rebuild the component and deploy it again:

    kronik deploy ./dist/billing.wasm --reason "move billing routes under /billing"

See also: [`kind`](concepts/glossary.md#kind), [`ROUTE_NOT_FOUND`](#route_not_found).

## ROUTE_NOT_FOUND

HTTP status 404, milestone M1. No deployed route matches the request.

Default hint: Check the method and path against the routes printed at deployment.

The gateway found no route for the request's method and path. Routes come from the manifests of the current deployments, and a `{name}` segment in a pattern matches one path segment. This code exists, apart from `ACTOR_NOT_FOUND`, because the gateway routes on method and path before any actor is involved.

Typical causes: a wrong method or path, a kind that has not been deployed, or a route that the latest deployment removed.

To fix it, compare the request with the routes in the kind's manifest, which `kronik deploy` prints.

See also: [`ROUTE_CONFLICT`](#route_conflict), [`deployment`](concepts/glossary.md#deployment).

## RUNC_MISSING

HTTP status 503, milestone M7. runc is not installed.

Default hint: Install runc for `--isolation trusted`, or use the default `gvisor`.

The foreign actor asks for `--isolation trusted`, which runs the image with plain `runc` and the host kernel, and Kronik found no `runc` in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin` or `/usr/bin`. Nothing was written.

To fix it, install `runc` (on Debian and Ubuntu, `apt install runc`), or use the default isolation, gVisor, which only needs `runsc`:

    kronik doctor
    kronik foreign add <name> --image <ref>@sha256:<digest> --port <port> --reason "..."

See also: [`isolation-level`](concepts/glossary.md#isolation-level), [`RUNSC_MISSING`](#runsc_missing).

## RUNSC_MISSING

HTTP status 503, milestone M7. gVisor's runsc is not installed.

Default hint: Install gVisor's runsc, then check the host with `kronik doctor`.

Foreign actors run in gVisor, and Kronik could not find its `runsc` binary (`runsc_path` under `[foreign]`, `/usr/local/bin/runsc` by default). `runsc` is optional: Kronik itself needs no external services (I10), but foreign actors need it.

To fix it, install gVisor's `runsc` (the install script offers to), or point `runsc_path` to it, then check the host:

    kronik doctor

See also: [`foreign-actor`](concepts/glossary.md#foreign-actor), [`isolation-level`](concepts/glossary.md#isolation-level).

## SCOPE_MISSING

HTTP status 403, milestone M5. The token lacks the scope for this operation.

Default hint: Use a token with the required scope.

The caller's token does not have the scope that the operation needs. The scopes are `read`, `fork`, `propose`, `approve`, `promote`, `operate` (grants, limits, foreign actors, privacy), `pii:read` and `admin`. Agents get `read`, `fork` and `propose` by default, and an operator message to main needs `operate`.

To fix it, use a token that has the scope, or ask someone who has one. Tokens and their scopes are created with `kronik token create --scopes`, and `kronik token list` shows the existing ones.

See also: [`UNAUTHENTICATED`](#unauthenticated).

## SECRET_BACKEND_UNKNOWN

HTTP status 400, milestone M23. The requested secret backend is not configured.

Default hint: List configured backends with `kronik secret backends`, or ask an administrator to configure the intended backend.

# SECRET_BACKEND_UNKNOWN

The requested link names a backend that this installation has not configured. Backend identity, endpoints, credentials and reference allowlists come from trusted installation configuration, never a link or wrapped envelope supplied by a caller.

Use `kronik secret backends` to inspect configured bindings without contacting providers. Select the intended backend, or have an administrator configure it and restart the installation deliberately. Link and unlink require `admin`; refreshing a configured name requires `operate`.

An unknown backend publishes no link or secret version and does not fall back to the built-in store. Historical resolved references must retain the exact backend binding, canonical resource, link generation and immutable version; changing a name's current link does not rewrite those identities.

## SECRET_CLEARTEXT_REFUSED

HTTP status 403, milestone M2. A secret header would transit cleartext http.

Default hint: Use an https URL for this request, or a loopback host, or send the header without a secret.

The request carries a secret header (`{{secret:NAME}}`) and its URL is cleartext `http` to a host beyond loopback. The host inserts the value at the effect boundary and never shows it to the guest, but on cleartext it would transmit it unencrypted to that host, readable by anything on the path. The guest gets `denied`, and the attempt is recorded in the turn; a fork denies such a fetch the same way when it has no recording of it. Loopback hosts (`localhost`, `127.0.0.1`, `::1`) are the exception: their bytes never leave the machine, so local sidecars and test servers may take a secret over `http`.

To fix it, use an `https` URL for the request, or send the header without a secret.

See also: [`CAPABILITY_NOT_GRANTED`](#capability_not_granted), [`SECRET_UNAVAILABLE`](#secret_unavailable), [`capability`](concepts/glossary.md#capability), [`effect`](concepts/glossary.md#effect).

## SECRET_EXTERNAL

HTTP status 409, milestone M23. The secret is managed by an external backend.

Default hint: Change the value in its backend, then run `kronik secret refresh <name> --reason '...'`.

# SECRET_EXTERNAL

This name is linked to an external secret manager. `secret set` and `secret delete` apply only to built-in secrets, so Kronik refuses both even in a dry run. It does not write or delete values in the external service.

Change or rotate the value using the backend's own authorized tools, then run `kronik secret refresh <name> --reason '...'`. To return future turns to the built-in store, an administrator can explicitly unlink the name. Unlinking does not redirect historical versions or make an old recorded value equal to the current one.

A foreign actor gets a linked name through the node's secret cache, and a fork uses the value the node holds for the fork point's link; neither answers with this code. Releases before 0.5.0 refused a linked name there with it.

`kronik secret restore` puts back a lost version of a linked secret as its scrub-only copy and does not answer this code; in 0.6.5 it answered it for every version of a linked secret.

## SECRET_NOT_FOUND

HTTP status 404, milestone M2. No such secret.

Default hint: List secrets with `kronik secret list`.

No secret has this name, or it was deleted. Secrets live in the secret store, encrypted with the master key; they are referred to by name and their values are never shown.

Typical causes: a typo in the name, a secret that was never set, or one that `kronik secret delete` removed.

To fix it, list the secrets that exist, or set the secret; `kronik secret set` reads the value from stdin:

    kronik secret list
    kronik secret set <name> --reason "..."

See also: [`secret-handle`](concepts/glossary.md#secret-handle).

## SECRET_REF_NOT_ALLOWED

HTTP status 403, milestone M23. The secret reference is outside the configured allowlist.

Default hint: Use an allowed reference or have an administrator update this backend's allowed_refs.

# SECRET_REF_NOT_ALLOWED

The requested resource is outside this node's trusted `allowed_refs` for the selected backend. An empty allowlist denies every link.

Use an authorized reference, or ask an administrator to update the node-local backend configuration deliberately. A value recorded in history cannot select a new endpoint, credential or resource to bypass this boundary. Link and unlink require administrator authorization; a dry run never publishes a link or version.

## SECRET_UNAVAILABLE

HTTP status 503, milestone M23. Secret values needed by this operation are unavailable.

Default hint: Check `kronik doctor`, the secret backend and access to retained versions; retry after complete secret coverage is restored.

The secret value or complete retained-secret inventory needed by this operation is unavailable. Kronik refuses the affected effect or redaction-dependent response rather than returning an unsanitized success body or substituting another version.

Typical causes include an unavailable external backend, denied access to a required immutable version, or a local secret-store value that cannot be decrypted. A successfully empty inventory is different from a failed or incomplete inventory.

On a healthy node a read that removes secret values answers this code only right after a start or a change to a secret, until the rebuild that follows ends (the `elapsed_ms` of the `secret inventory certified` log line, usually milliseconds). Retry the read; a mutation waits for the rebuild instead. `GET /metrics` on the admin listener is such a read, because it scrubs its label values, and the OTLP metrics push skips its turn. A page of the event log waits out that window, for the same bound a mutation waits, so `kronik events list` returns the page, a new event stream opens and an open one continues; the stream ends with this code only when the inventory is still unavailable when the bound runs out, and the client reconnects with its last cursor. In v0.6.0 and earlier such a read also answered this code while every periodic rebuild of the inventory ran, every 70% to 90% of `[secrets] refresh` (#990). While the rebuilds fail, as they do while a backend is down, the inventory in use stays valid until `[secrets] refresh` after its rebuild began; then these reads answer this code until a rebuild succeeds.

While the scrub inventory itself cannot be certified, records that carry operator free text (approvals, audit events, control operations, secret mutations) are refused with this code instead of being written with fields the node could not verify; fixed system receipts (restore, retention gaps, key source, fleet recovery) still record, with their reason withheld, and so does `kronik secret restore`, which repairs that state.

Check `kronik doctor`, the configured backend and access to the required retained versions. Read-only operations can be retried after coverage is restored; a destroyed old version cannot be replaced with the backend's current value. If a mutation reply says it is already committed, wait for inventory availability and inspect its history before explicitly submitting another mutation; do not automatically repeat SET, DELETE, LINK, UNLINK or REFRESH. Metadata-only health and key status remain available, and turns that need no linked secret do not wait for provider recovery.

If the API could not scrub a resend's reply after the turn ran, `Kronik-Turn-Id` identifies the recorded turn. Do not resend. Inspect that turn once the inventory is available.

This is not `KEY_SOURCE_UNAVAILABLE`: that code concerns loading the master seed. Do not switch master-key sources or create a fallback key to work around missing secret coverage.

After a restart, the node scrubs with the encrypted scrub-only copy it keeps of each version of a linked secret it recorded (ADR 0142), so a version that its provider no longer serves does not stop the reads. Disabling a version, or soft-deleting one, is the same when the node already has its copy: the catalogue still returns the versions that can be read and names the ones that cannot, and that does not revoke the current value. A recorded version without a copy (recorded by an earlier release, or after the newest snapshot of a restored node) that the provider no longer serves keeps every read that needs scrubbing at this code, until the provider serves the version again or the operator puts back its exact value as the copy: `printf %s "$VALUE" | kronik secret restore <name> --version <N> --reason '...'` (admin, ADR 0177), with the version that `failed_version` names. The copy only scrubs; an effect that needs the version still fails. Reads then succeed without a restart. A name with a `secret-reveal` grant also needs its provider to list its versions after a restart. See Troubleshooting in the operations guide.

On a node restored from a bucket, a built-in secret version that was set after the newest shipped snapshot has no value there (the log says `on file: the retained file value cannot be read`): a built-in value reaches the bucket only inside a snapshot. A node that ships takes one after each `kronik secret set`, so only a loss of the source within about a shipping round of the change leads here. The same happens when `keys/secrets.db` lost a version's row. Repair it with the value: `printf %s "$VALUE" | kronik secret restore <name> --version <N> --reason '...'` (admin), with the version that `failed_version` names; the value must match the version's hash in the log (ADR 0177). The reads come back without a restart once no other version is missing.

Data written by v0.3.0 or older certifies after an upgrade, its old snapshots included (ADR 0164). If a `secret-reveal` grant or a foreign actor's secret was ever configured and its log no longer starts at LSN 1, it certifies only if a finished certification read the records that retention removed (`secret-coverage.json` notes how far): otherwise the records that showed which versions reached an actor are gone, and the reads that scrub answer this code for good. "Upgrading from v0.3.0 or older" in the operations guide describes it.

An effect of a turn that needs a secret that is not cached and cannot be had gets this code as its error: the backend did not answer within `[secrets] fetch_timeout`, or it refused (bad credentials, an answer Kronik cannot use), or the configuration no longer has the backend the link names. The guest is told the same in each case; the log line `secret fetch failed` names the secret, the backend and the reason (`unavailable`, `denied`, `invalid` or `binding`). The request is not answered with a 503 and the turn is not left open: the error is recorded in the turn before the guest sees it, as for a network error (`http.fetch` fails with `network`, `crypto.*` and `secrets.reveal` with a denial), and nothing is sent. The guest decides: a handler that fails ends the turn as failed (`TURN_FAILED`; a failed message or timer is a dead letter), one that handles the error commits. Repeating the same HTTP input on main with the same unexpired key in the configured idempotency header gets the recorded answer, so use a new key to try again, or resend the dead letter with `kronik dead-letters resend` once the cause is fixed. A failure is remembered for 5 s, so right after the backend is back an effect can still fail for up to 5 s. In a cluster of several shards (M16), an effect on a shard above 0 gets this code too when the leader of shard 0 does not answer within `[secrets] fetch_timeout` for a value that only it has, such as an external secret's (ADR 0178).

A foreign actor's start gets its secrets the same way: a linked name with no usable cached value whose backend does not answer fails the start with this code, and the supervisor retries with its backoff. The daemon's log says `foreign actor failed to start`, and a call to the actor gets `FOREIGN_UNAVAILABLE` with this code in its message. `kronik foreign list` shows it too, but it is a read that scrubs: in an outage it answers this code itself once the inventory is older than `[secrets] refresh`. `kronik foreign add --secret` answers this code as well. In a fork, an unmatched `crypto.*` under a `compute` grant of a name linked at the fork point is denied with this code when the node holds no value of it for that link, because a fork never fetches; the diff marks it unverifiable. `kronik doctor` (check `secrets`) and `kronik secret backends` show which backend failed and which linked names have no cached value.

## SECRET_VERSION_EXHAUSTED

HTTP status 409, milestone M23. The secret version domain is exhausted.

Default hint: Use a new secret name; never reset or rewrite the durable version ledger.

# SECRET_VERSION_EXHAUSTED

The next immutable version would exceed 9,007,199,254,740,991 (`2^53−1`). This bound is positive in SQLite and exactly representable in the existing numeric JSON API.

Use a new secret name and update the relevant grants and application configuration deliberately. Do not reset a counter, remove failed reservations or rewrite the version ledger: doing so could make an old recorded reference resolve to another value. Migrated legacy data reserves the old `u32` range and can continue above it; that normal migration is not exhaustion.

## SECRET_VERSION_GONE

HTTP status 410, milestone M23. The exact recorded secret version is no longer available.

Default hint: Restore access to the matching source, immutable version and configuration; never substitute the current value.

# SECRET_VERSION_GONE

Kronik cannot recover the exact immutable secret identity recorded for this operation. The value may have been destroyed, an environment value may have changed across restart, access may have been revoked, or the trusted backend binding/reference may no longer match.

Restore access to the matching backend configuration and exact retained version where possible. Never substitute the current value, another reference or a plaintext fallback: that would change an already recorded outcome. A recorded successful reveal or resend stops before exposing a different guest result. Missing values also keep scrub-dependent publication incomplete rather than allowing unsanitized output.

The node's encrypted scrub-only copy of the version (ADR 0142) does not help here: it is for scrubbing only and never answers an effect. It does keep the reads that need scrubbing working after a restart; only a version without a copy (recorded by an earlier release) leaves them at 503 `SECRET_UNAVAILABLE` until the provider serves it again.

## STORAGE_CORRUPT

HTTP status 500, milestone M1. The log or state on disk is corrupt.

Default hint: Stop the daemon and keep the data directory; do not delete log segments.

Kronik found data on disk that it cannot trust, such as a log record whose checksum fails, a record with the enum value 0 or an unknown enum value, or a cluster member's `members-lsn` that fails its check. Kronik never applies such a record or reads it as a default value. Open checks the active segment only. An entry there that is incomplete, fails its checksum, or breaks LSN order, at or below the applied LSN, stops the start with this code and truncates nothing: that record was written and acknowledged before it was applied. The same kind of entry above that LSN is truncated from the first bad byte, including one in the middle of the segment with bytes after it; it is not only a torn last record. A bad closed segment is reported with this code when that segment is read, not at open. An entry that passes its checksum but does not decode is this code wherever it sits, and the file is left as it is. A segment file longer than its header whose header does not check is the same, even when that segment's start LSN is past the applied LSN: the file can hold records that were fsynced and not yet applied, so the start stops and changes nothing. A file that is not longer than a header cannot hold a record: it is a torn create, or a header-sized file whose check failed, and it is rewritten. When its start LSN is at or below the applied LSN, it is this code instead, and the file is left as it is.

On a cluster member, the applied LSN for this check comes from the affected shard's local `state.db`. If the replica cannot read that marker, it refuses to repair the segment. Keep the database and its WAL with the log; do not reset the marker to zero.

If `kronik integrity` reports "log has no record at lsn N", the retained log did not reach the LSN being checked. Even if every record it read was intact, a hash of that shorter log would not verify the requested history.

An error naming `Deployment.epoch` means the deployment has a missing or zero configuration epoch. Epochs start at 1, including for the deployment inside a rollback via replay (`RebaseSwitch`).

A proposal, fork or `kronik upgrade check` reports this code if replay finds corrupt state, even in a nested actor call. For example, references to the same blob must agree on its size, subject and key version.

`kronik blobs gc` stops before deleting any blobs if a fork's `blobs.roots` is malformed or a snapshot's declared `blobs.idx` is missing or fails verification. Do not remove the file or replace it with an empty one: it may be the only record that keeps a blob alive.

`kronik upgrade check` reports "corrupt recorded turn code hash" if a turn that ran code lacks a 32-byte code hash. A delivery that failed with `ACTOR_NOT_FOUND` because the kind was not deployed ran no code. Its empty hash is valid.

An error naming `sqlite3changeset_next` during SQL apply means SQLite could not finish reading a turn's changeset. The actor database rolls back the turn and keeps its previous applied LSN. SQLite result code 11 means the changeset is malformed. Code 7 means SQLite ran out of memory.

Typical causes: disk or file system errors, or files in the data directory that something other than Kronik changed.

To fix it, stop the daemon and keep the data directory as it is; do not delete or edit log segments. If shipping to object storage is enabled (M6), restore into a fresh data directory:

    kronik restore --from s3://bucket/kronik

`kronik restore` checks snapshot manifests only through the last LSN in the bucket's log. If a manifest declares a different LSN from its directory, restore stops before replacing any files. Recover the matching manifest and snapshot files from an intact backup before trying again.

A multi-shard backup contains only complete log records. `kronik restore` checks the entire active segment even when it extends past the last published shard head. Do not truncate a damaged tail: it could hide an erasure. Recover an intact copy or let the leader finish shipping and repeat `restore --dry-run`.

The message "state is at lsn N, but the log starts at M (compacted)" is a different case and does not mean corruption: an actor database that has not changed for longer than `[retention] history` is behind the log that retention kept. Releases up to v0.4.0 can stop at the start for this; the fix raises those databases before it deletes log, and repairs such a directory at the next start from the newest snapshot the retained log reaches. `kronik upgrade check` reports it before the restart, including for an actor database a running daemon holds: that applied LSN is read without taking the daemon's lock. If the database cannot be read, the check does not pass. See "A start that stops at the log's start" in the operations guide.

The start and `kronik upgrade check` also stop with this code when they cannot read the applied LSN in `state.db`: its `meta` row is missing or damaged, or the file is not a readable SQLite database. Neither takes it as LSN 0, which would replay the whole log over the existing state, or install a snapshot over it. Keep the data directory as it is and restore into a fresh one, as above. A `state.db` that a crash left before its schema was complete is not reported: it holds nothing, and the start rebuilds it.

When startup needs a snapshot, it checks the log's end before replacing any database. A torn active header that recovery can recreate leaves the log ending just before that segment. If no snapshot fits the retained log, or the active segment cannot be read or decoded, startup and `kronik upgrade check` report the problem. Keep the existing databases and restore a matching log and snapshot into a fresh directory.

The message "state.db has applied lsn N, but the log ends at M" means the log lost records that were acknowledged. Releases up to v0.4.1 could cause it themselves: a turn could write a record over 128 MiB, which their start then cut off as if it were a torn write. Do not delete segments; restore from a shipped copy taken before the crash into a new data directory. The message "the open turn ... began ... in log segment ..., which is gone" means retention of a release before v0.5 deleted the log of a turn that was still open, so the turn cannot run again; restore a snapshot taken after the turn ended, or a copy of that segment.

A rebuild omits an erased subject's SQL changeset, because its key is gone. A foreign key that fails only because that parent row is missing is applied without the erased row, and checked again when that subject's erasure is applied. While another omitted subject's erasure is still later in the log, the missing parent can be that subject's row, and the erasure is applied. If the violation is still there at the last of them, the start stops with this code and does not apply that erasure. The erased subjects' plaintext is not written into the rebuilt database. Restoring a copy that has to replay the same erasure stops the same way: keep the data directory as it is.

See also: [`segment`](concepts/glossary.md#segment), [`snapshot`](concepts/glossary.md#snapshot), [`TURN_TOO_LARGE`](#turn_too_large).

## SUBJECT_ERASED

HTTP status 410, milestone M8. The subject's data was erased.

Default hint: The subject was erased; its data cannot be read.

The data belongs to a subject that was erased with `kronik privacy erase`. Erasure deletes the subject's key, so its sealed values are unreadable everywhere: in the log, state, snapshots and shipped copies. Diffs and history show such values as `[erased]`. The subject's blobs go the same way (M26): their files are deleted at once, `kronik blobs get` answers this code, and in a turn the blob functions answer `erased`, which the SDKs raise as this code. That answer does not count against the bytes the turn may create or move.

A turn fails with this code when its input, or a result it recorded, belongs to an erased subject. So does one that ran while the subject was erased and whose SQL depends on a row that went: what it wrote, sent and scheduled is dropped, and its effects and compensations stay.

An HTTP response that holds a tombstoned header, an inline tombstone, or a blob of the erased subject is this code, not a body with the value left out. A call whose answer is that response fails with this code; the callee's turn still stands.

In a cluster of several shards (M16), each shard learns of an erasure when it copies its record, so a value may be on its way from a shard that does not know of it yet. What an actor sends to an actor of another shard is stamped with the newest erasure that the sender's shard knew of when it left. A value of a subject that was erased since fails the turn it arrives in with this code, whichever of the two shards copied the erasure first (ADR 0181).

This is permanent by design. Do not retry: the data cannot be recovered, and code that needs it must handle its absence.

See also: [`subject`](concepts/glossary.md#subject), [`sealed-value`](concepts/glossary.md#sealed-value), [`privacy-mode`](concepts/glossary.md#privacy-mode).

## TOKEN_NOT_FOUND

HTTP status 404, milestone M5. No API token with that name.

Default hint: List the tokens with `kronik token list`.

No API token has this name. Tokens are referred to by the name they were created with, such as `agent-1`; the token itself is shown only once, when it is created, and is never stored.

Typical causes: a typo in the name, or a token that was never created on this daemon. A revoked token keeps its name and is still listed, and names are never reused.

To fix it, list the tokens, or create one:

    kronik token list
    kronik token create --name <name> --scopes read,fork,propose --reason "..."

See also: [`UNAUTHENTICATED`](#unauthenticated), [`SCOPE_MISSING`](#scope_missing).

## TURN_FAILED

HTTP status 500, milestone M1. The turn failed.

Default hint: Inspect the turn with `kronik history <kind/key>`; resend failed messages with `kronik dead-letters resend <id> --reason '...'`.

The turn trapped, ran out of fuel or returned a `handler-error`, and a failed turn record was written with the input, the effects that already happened and the error. Its buffered state writes, SQL changes, messages and timers were discarded, but compensation messages for successful calls (M2) are delivered, and external effects that already happened stand. There is no automatic retry, since the outcome would then depend on time. An HTTP client gets 500 with this code and the turn id (also in the `Kronik-Turn-Id` header), and a failed message or timer ends up in dead letters. Deploy gives this code when `describe` traps.

If the message names `sqlite3changeset_next`, SQLite could not finish reading the turn's SQL changes during capture. Kronik discards the entire changeset, including any rows it already read. SQLite result code 7 means it ran out of memory and code 11 means the changeset is malformed.

To fix it, find the cause in the turn's error, fix the code (for a kind with history, through propose and promote from M3), and resend the failed input:

    kronik history billing/acme
    kronik dead-letters resend main:1482331 --reason "retry after the fix"

See also: [`turn`](concepts/glossary.md#turn), [`dead-letters`](concepts/glossary.md#dead-letters), [`FUEL_EXHAUSTED`](#fuel_exhausted).

## TURN_NOT_FOUND

HTTP status 404, milestone M1. No turn with that id.

Default hint: Check the full turn id, including the shard when present, with `kronik history <kind/key>`.

No turn record has this id on the requested branch and shard. On a single node or shard 0, the turn id is `<branch>:<lsn>`, for example `main:1482331`. On other shards, keep the shard in the id when opening a turn or its trace, for example `main:1:1482331` on shard 1. Each shard has its own log. An LSN can also hold another kind of record.

If the turn's LSN is below the first LSN the log still holds, retention has deleted that segment. The message says the turn is outside retention and names `log_first_lsn`.

To fix it, take the turn id from the actor's history, from a dead letter or from the `Kronik-Turn-Id` header:

    kronik history billing/acme

See also: [`turn-id`](concepts/glossary.md#turn-id), [`lsn`](concepts/glossary.md#lsn).

## TURN_TOO_LARGE

HTTP status 500, milestone M1. The turn's record or host buffers would not fit its limits.

Default hint: Split the work over several turns, or fetch and write less in one turn; see `kronik history <kind/key>`.

Everything a turn records must fit in one log record of at most 128 MiB: its input, the request and result of every external effect and `call`, its state writes, messages, timers, SQL changes and schema changes, compensations and its output. This turn would have needed more, so it failed instead of writing a record that later reads could not accept. Nothing it buffered was committed (state writes, SQL changes, messages, timers), compensation messages for successful calls are delivered unless this turn began before this release and its budget does not hold them, and external effects that already happened stand and are recorded. A failed message or timer is in dead letters. This code is the error code of the failed turn in `history` and in dead letters; an HTTP client gets `TURN_FAILED`, as for `FUEL_EXHAUSTED`. When the turn also had an effect whose outcome is unknown, its code is `EFFECT_OUTCOME_UNKNOWN` instead and its message says that the record was too large. The limit is the same on every node, so the same input fails the same way again.

A turn also buffers data outside its record: what it logs or writes to stdout/stderr, its state writes, messages and timers. Those buffers share one per-turn budget, the kind's memory limit (64 MiB by default, at most 1 GiB, and set with `kronik limits set <kind> --memory <size> --reason '...'`), counting 128 bytes for each buffered entry, plus the subject copied onto each message, timer, response header and open accept header. A turn that passes it fails with this code before the daemon's memory grows further; nothing it buffered is committed, and the log entries it wrote up to the budget remain for diagnosis. Raise the kind's memory limit for code that legitimately buffers more, or split the work over several turns. One `state.keys` call returns at most 100,000 keys of 16 MiB together, whatever the memory limit: a prefix that matches more fails the turn with this code instead of returning part of the set; list a narrower prefix.

A turn that an earlier release began and that was still open when this release started can have an input or recorded compensations that this release's budget does not hold. It is not run again: its re-run closes it with this code, under its own execution id, so that it does not stay open. The closing record keeps the input and leaves out, in order, its effects' requests and responses, its compensations (a call whose callee committed is left uncompensated, and listed as an orphan when its effect stays in the closing record), and its effects. If the input alone is over the turn budget the record is still written when the log's own 128 MiB limit holds it; if the input alone is over that limit, no record of this format can close the turn, and it stays open.

The turn fails at the effect that no longer fits, before that effect happens, or when it ends and its state writes, messages, SQL changes and output do not fit. An HTTP response that is larger than what is left of the turn's record is cut off like one over the actor type's `effect_response_bytes`: the guest gets `too-large` and may go on.

Typical causes: many large HTTP responses in one turn, a loop that writes many large state values or sends many large messages, one SQL transaction that changes a great many rows, or `state.keys` of a prefix that matches more than 100,000 keys.

To fix it, split the work over several turns, for example one message per page of a large download, and keep large data out of a single turn:

    kronik history billing/acme

See also: [`turn`](concepts/glossary.md#turn), [`dead-letters`](concepts/glossary.md#dead-letters), [`FUEL_EXHAUSTED`](#fuel_exhausted), [`PAYLOAD_TOO_LARGE`](#payload_too_large).

## UNAUTHENTICATED

HTTP status 401, milestone M5. No valid token.

Default hint: Send a valid token as `Authorization: Bearer <token>`.

The request has no valid token. The JSON API over TCP requires a bearer token, and this one is missing, malformed or revoked. Over the Unix socket a request without a token is the socket user's, identified by file permissions and the peer's user id; a token sent there must be live too. On a cluster of several shards, the shard that runs a send or resend for another shard's API checks the token again, and refuses it with this code when the token was revoked before that shard started the turn: the turn did not run. This code exists, apart from `SCOPE_MISSING`, because there a token is valid but lacks a scope, while here there is no valid token at all.

To fix it, send a live token as `Authorization: Bearer <token>`; the CLI and `kronik mcp` send `$KRONIK_TOKEN`. `kronik token list` shows the existing tokens, and `kronik token create` makes a new one:

    kronik token list
    kronik token create --name agent-1 --scopes read,fork,propose --reason "..."

See also: [`SCOPE_MISSING`](#scope_missing), [`TOKEN_NOT_FOUND`](#token_not_found).

## UNAVAILABLE

HTTP status 503, milestone M1. The daemon is not accepting requests.

Default hint: Retry shortly; if it persists, check the daemon log.

If the CLI says the request outcome is unknown, the daemon may have committed the change even though the CLI got no usable reply. Do not retry automatically. Check the state or history on the same daemon first. For `secret set` or `secret delete`, check `kronik secret history <NAME>`; repeating `secret set` can create another version.

If the CLI reports that writing to stdout failed, fix the output destination. A change may already have succeeded. Check the state or history on the same daemon rather than retrying automatically. For `token create`, check `kronik token list`; if the new token is live, revoke it and use a new name. The secret cannot be retrieved.

The daemon cannot serve the request right now: it is starting or shutting down, it stopped accepting turns after a fatal error such as a failed log write, or the data directory's file system is below `[log] disk_reserve`, where new inputs and changes are refused until there is room. This code exists so that clients can tell a temporary state of the daemon from an error in their request.

To fix it, retry shortly. If it persists, read the message and the daemon log. Below the reserve, free disk space (old snapshots, foreign actors' data; `kronik foreign remove` and rollback still work) or lower the reserve. After a fatal error, fix the cause, for example a full disk, and restart the daemon. A `privacy erase` that fails after the subject's keys were deleted stops the daemon this way: the rows are already hidden, `privacy status` still counts the erasure, and the restart records it. Do not erase again before that restart.

If the daemon stops with `SQL apply of <kind/key> at lsn N` and a full database or an I/O error, the turn is already in the log. Free space on the data directory's file system or fix the reported I/O problem, then restart. Kronik applies the recorded changes on startup. Do not resend the turn or restore a backup for this error.

For a cross-shard `kronik send`, if the message says it may have run, **do not retry blindly**. The leader may have committed the turn even though its answer was lost. Check `kronik history <KIND/KEY>`; a new send can repeat the change. If it does not say that, the turn was refused before it was queued, and sending again does not repeat it.

From `kronik fleet enroll`, with a message that the enrollment outcome may be unknown, the daemon recorded its request before it sent the one-time token, and the controller's answer was lost. Run the command again without a token: it resumes the same request and does not send the token again. A failure before the daemon recorded the request says to retry with the same one-time token instead, which was not sent.

For `serve`, `restore`, `keys wrap` or first key creation during `serve --init`, this also means another daemon or offline operation owns the data-directory lock. Stop that owning process, or use a different `--data-dir`. A missing or stale API socket is not evidence that the directory is free. Do not remove key files or bypass the ownership check.

`kronik integrity` needs room above `[log] disk_reserve` for temporary copies of the databases and their WALs. If a copy fails, free space or fix the reported I/O error before retrying. If the applied state kept moving or a checkpoint interrupted every copy, retry during quieter traffic. No hash was returned; this is not evidence of corruption.

From `kronik snapshot create` or `kronik integrity` (`POST /v1/snapshots`, `GET /v1/integrity`), with a message that an open SQL turn holds an erasure's deletes, an erasure was applied while an actor's SQL turn was still open, including a turn that waits on an effect after its statements. The deletes run when that turn ends, and until then neither a snapshot nor the state hash is taken: the actor's database still holds the rows the erasure deletes. Nothing is corrupt. Run the command again once the turn has ended; the snapshot that the erasure itself takes retries on its own.

With a message that an erasure's deferred SQL delete failed and has not committed, those deletes ran when the turn ended and failed, for example on a full disk; the daemon log has the error. The actor's database still holds the rows, so neither a snapshot nor the state hash is taken, and nothing is corrupt. The daemon runs the delete again at every `[retention] snapshot_interval`, before the actor's next turn, and when it starts. Fix the cause, then run the command again after the next interval.

In a cluster of several shards (M16), it also means that an operation on the whole cluster could not ask every shard: a shard has no leader, or its leader does not answer, and the message names it (`shard 3: ...`). `kronik privacy erase` checks the erasure on every shard before it erases anything, so with that message no key and no value is gone (ADR 0181). `kronik privacy status` and `reseal` ask every shard too; a reseal that fails this way has resealed the shards it reached. Run the command again once `kronik cluster status` names a leader of every shard, which an election takes a second or two to make. A request for an actor of a shard without a leader answers `NOT_LEADER` instead. From `kronik token create` or `revoke` in a cluster, it means that the leader of shard 0 made the change but a majority did not record it, as when it lost shard 0 meanwhile: `kronik token list` on the new leader shows whether the change is there (ADR 0175).

From `kronik cluster join`, with a message that shard 0 has no leader ready to add the member, the command waited about three minutes. No member was added. Check `kronik cluster status` on a running member. Once a majority of shard 0's voters can reach each other and elect a leader, retry with a valid token.

From `kronik node drain`, with a message that no other member can take over a shard, the drain would leave that shard with the member (M17). The message names the shards and what is wrong with each other member: it does not answer, has not caught up, or is drained itself. Nothing was written. Start or repair the member it names, or end its drain, and run the command again. A member that runs a version without drains has to be updated first. With a message that shard 0 has no leader, neither a drain nor its end could be recorded, and nothing was written: a leader needs a majority of shard 0's voters, so start the members that the message names. With a message that the member is drained but not every shard has moved, the drain is recorded and the members go on with it: run the same command again to wait for it, or end the drain with `--end`. With a message that the drain could not be confirmed, shard 0 had no leader that answered. The drain may be recorded all the same, and running the same command again is safe.

From the gateway, when the message says no turn was queued, the actor or node has too many unfinished HTTP turns or too many bytes of input, or the actor is waiting for recovery at the next start. Retry after `Retry-After`, keeping the same input and any key in the configured idempotency header. A timeout does not free capacity: the original turn still runs. Joining it or reading its saved answer needs no extra capacity. If the actor needs recovery, check the daemon log and fix the cause before restarting.

From the API, on the Unix socket, the TCP API or the TLS admin listener, with a message that request bodies on this listener are limited to 256 MiB at once, the listener's other requests already hold that much: the bodies it is reading or handling (ADR 0199). A body's declared `Content-Length` counts before any of it is read, and a chunked body's chunks as they arrive. The request was refused before its body was buffered, and nothing ran. Retry shortly, once the other large requests, such as deployments, have finished. A request without a body, such as a GET, is not refused this way.

A follower's forward to the leader's gateway answers this code when the gateway speaks TLS and the handshake fails (ADR 0182). The leader is still leading. The message says the handshake failed; the daemon log has the cause. Check that the leader's gateway is up and presents this cluster's member certificate for the name `kronik-cluster`. This is not `NOT_LEADER`.

From a CLI command, it can also mean that the CLI could not reach the daemon: nothing listens on the socket or at the URL, or the socket's permissions keep the user out (run as root or as a member of the socket's group). As root, the CLI also refuses a socket that another user could redirect, so that root's connection and token cannot be sent elsewhere: a directory on the socket's path belongs to another user, or the socket is not one that its directory's owner made and serves. The message says which. Use a socket on a path that only root controls, or run the command as the user that owns the socket's directory.

If a member refused cluster replay, check that member's WARN log and `kronik cluster status`. A member that stopped hearing from shard 0's leader can refuse even while that leader still holds the same term. `replay` and `propose` retry that refusal once on the same window. Retry on shard 0's leader once the members agree on it. Promotion retries within `[promote] catch_up_timeout`.

From a replay (a proposal, `kronik replay`, a preview, a message into a fork) or `kronik upgrade check`, with the message `replay could not run: maximum concurrent limit of N for ... reached`, it means the Wasm instance pool had no room for a replayed turn: a replayed `call` keeps its caller's instance while the callee runs, so a chain of calls holds one per link, and a daemon's replays share its pool with its turns. Nothing was compared, and the check writes no report: it is not a behavior difference. The daemon clamps a replay's requested workers to the room its pool has for those workers and their calls, so asking for more workers than fit no longer causes this by itself. Run it again, with fewer `--threads` (`--workers` for the check) if it persists.

As the outcome of an actor's call turn (input source `CALL`) that a start wrote, it means the daemon stopped while the call waited for its callee, after its caller had timed out: the call never ran. Its caller had already failed or gone on without the answer. A compensation the call carried is not sent, and nothing is orphaned. If the change still matters, send it again.

As the outcome of an open turn's re-run, on three starts, it means the prerequisite the turn recorded did not become available during any start's retries. The host closed the turn as failed under its own execution id, with the effects it had recorded, instead of running it ahead of that actor's inputs at every start and keeping its begin's log segment from retention. The failed turn's message counts the starts. A message or timer input other than a call's is in dead letters; a keyed HTTP input is recorded under its key from the configured idempotency header. Fix what the turn needs, then resend the dead letter (a new root input) or make the HTTP request with a new key. A recorded secret value that is still unavailable (`SECRET_UNAVAILABLE`) is not closed this way: the turn waits for it without bound, because the value is part of its record.

## UPLOAD_TOO_SLOW

HTTP status 408, milestone M25. The request body arrived too slowly.

Default hint: Send the body faster. Under `[gateway]`, an operator can lower the minimum rate or set `upload_min_rate = "0B"` to turn the check off.

A request body that may become a blob (a kind whose code reads blobs) is
read as it arrives, with no whole-body timeout, so that a slow large upload
is not cut off while bytes keep arriving. Instead, once `[gateway]
upload_rate_grace` (30 s) has passed, the bytes that arrived in the last
`[gateway] upload_rate_window` (30 s) must average at least `[gateway]
upload_min_rate` (8 KiB/s) per second. A body slower than that is refused
with `408 UPLOAD_TOO_SLOW`, and nothing of it is kept. Without the check, a
client sending a byte just inside the idle timeout would hold its
connection, and the upload's part file, indefinitely.

Send the body faster. An operator who expects slower uploads can lower
`[gateway] upload_min_rate`, or turn the check off with `"0B"`.

See also: [`blob`](concepts/glossary.md#blob).

## VERIFY_REQUIRED

HTTP status 409, milestone M1. The actor type has history; verify the change first.

Default hint: A kind with history changes through `kronik propose <wasm> --reason '...'` and `kronik promote <proposal> --reason '...'`.

A direct deploy is allowed only for a new actor type without history. This actor type has history, so new code goes the golden path (M3): propose, review the behavior diff and promote. `--skip-verify`, which deploys without verification if the policy allows it, does not exist yet.

To fix it, propose the new code and promote it after review:

    kronik propose ./dist/billing.wasm --window 1h --reason "Apply EU VAT"
    kronik promote p-7h3k --reason "Apply EU VAT"

See also: [`proposal`](concepts/glossary.md#proposal), [`deployment`](concepts/glossary.md#deployment).

## WATCH_NOT_FOUND

HTTP status 404, milestone M11. No such watch.

Default hint: List the watches with `kronik watches list`.

No watch has this id. A watch id is `w-` followed by 12 hex characters; `kronik watch` prints it.

Typical causes: a typo in the id, or an id from another data directory.

    kronik watches list

See also: [`deployment`](concepts/glossary.md#deployment), [`DEPLOYMENT_NOT_FOUND`](#deployment_not_found).

## WEBSOCKET_ORIGIN_REFUSED

HTTP status 403, milestone M24. The gateway refused the WebSocket handshake's Origin.

Default hint: Preserve the client's Host at the proxy, or list the trusted page's exact origin in `[gateway] websocket_origins`.

The gateway rejected the WebSocket handshake before running the actor. No open turn was recorded. A browser sends the origin of the page opening the socket, not the WebSocket URL.

Check that the proxy preserves the client's `Host` and `Origin`. The host and port must match, using 80 for HTTP or 443 for HTTPS when a port is omitted. A missing `Origin` is allowed; a repeated, malformed or `null` value is not.

For a trusted page on another origin, list its exact HTTP or HTTPS origin without a trailing slash in `kronik.toml` and restart the gateway:

```toml
[gateway]
websocket_origins = ["https://app.example"]
```

This applies to every WebSocket route. Do not allow `"*"` on a gateway serving cookie-authenticated apps.

See also: [`connections`](concepts/glossary.md#connections).
