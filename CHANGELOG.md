# Changelog

All notable changes to Kronik are recorded here. The project is in beta; the
formats, the API, the WIT interface and the CLI may change between releases
until the v1.0 compatibility promise takes effect.

## Unreleased

- **GitHub Action.** The example workflows now pin v0.7.1. Update the
  Action commit, `KRONIK_BASE_URL` and `KRONIK_VERSION` together.

- **`kronik build` selects the Rust actor package explicitly (#2739).**
  If a Cargo workspace's `default-members` excluded the root actor, a clean
  build failed and a later build could publish stale Wasm. Kronik now builds
  the actor and reports its compile errors instead.

- **Admin UI background actions (#2741).** If you leave a proposal while
  approving or promoting it, the status and any error now identify the
  original proposal, even when another one is open.

- **Admin UI proposal diffs (#2740).** The summary now shows the replay
  mode. State comparisons that did not run no longer report a match, and
  isolated replay alone no longer reports zero cumulative drift.

- **Admin UI session renewal (#2712).** Before your OIDC session expires,
  choose **Extend session (new tab)** to sign in again without losing your
  view, typed reasons or keyboard focus. Return to the original tab and
  choose **Continue here**.

- **Admin UI sign-in (#2711).** Signing in with OIDC from a turn or dead
  letter now reopens that record instead of History. If the provider refuses
  sign-in, the retry link keeps the destination.

- **Blob downloads (#2713).** `kronik blobs get --json` now requires
  `-o FILE` instead of writing binary data to stdout. Omit `--json` to
  pipe the blob's bytes to another command.

- **Replay (#2738).** A change to a non-HTTP reply's content type or
  attached blobs now counts as a divergent turn and sets `summary.changed`
  for policy rules, even if the reply body and the actor's state are unchanged.

- **Local message delivery (#2744).** Workers now wait for a turn permit
  before loading a mailbox message. A backlog across many actors no longer
  keeps one message body per waiting actor in memory.

- **SQL actor recovery (#2672).** A restart can now finish an interrupted
  first open of an empty actor database. If a populated database has lost
  its replay position, Kronik refuses to open it rather than replaying
  changes it may already have applied.

- **Local call recovery (#2677).** If the daemon stopped after recording a
  timeout but before the caller finished, a compensation for a call that
  never ran could stay pending until a second restart. The first restart
  now closes the lost call and drops the compensation.

- **Secret recovery after deployment (#2697).** A restart now restores the
  configuration epoch of a deployment. An open turn that recorded a
  successful `secret.reveal` at that epoch no longer fails with
  `SECRET_VERSION_GONE` when the recorded version is still available.

- **Rollback by replay across shards (#1071).** Review one diff covering
  every shard, approve it and promote to restore the previous code and its
  replayed state at one epoch. If a switch loses its reply, check the
  deployment before retrying.

- **Rolling upgrades (#2674).** If the new daemon fails to start on the
  member running `kronik upgrade roll`, the command can now confirm its
  drain with the other members and roll back the switch.

- **Cluster log recovery (#2670).** A replica could truncate a damaged
  record that the shard had already applied. It now reports
  `STORAGE_CORRUPT` and leaves the segment unchanged, including when a
  member reopens a shard after losing leadership.

- **Rollback staging on a single node (#2678).** A rollback by replay
  now copies only new turns for staging. When the replay is caught up,
  staging no longer copies old inputs during the switch pause.

- **Rollback by replay keeps writes that depend on an open call (#2668).**
  On a single node, a rollback created while a caller was still waiting to
  finish could replay a later input without the write it had read from the
  callee, and install state without that input's own write. The replay now
  stops before such a call and continues once the caller has finished. If
  a caller cannot finish, promotion returns `PROPOSAL_STALE` and leaves
  main unchanged.

- **Rollback status after catch-up (#2675).** On a single node, proposal
  status now shows the irreversible effect count from the latest saved
  diff, even when promotion stops for approval.

- **Ship and recover every shard of a cluster (#2000).** Use a fresh
  backup prefix on every member. `cluster status` checks each shard's
  coverage and `restore --dry-run` verifies a consistent recovery point.
  Restore into empty storage, then initialize a new cluster with the
  original shard count. A pending message may have caused an unsafe
  request in lost history; recovery reports an unknown outcome rather
  than risk sending it twice.

- **The first cluster backup keeps actors pinned to shard 0 (#2673).**
  When `cluster init` converts a populated node, the backup now records
  its actors even if saving the local membership file fails.

- **Interrupted shard uploads (#2671).** If a leader extends the active
  segment but fails to publish the new shard head, `restore` can still
  recover the last published position. It refuses a damaged segment or
  a recovery point that would undo an erasure.

## v0.7.1 — 2026-12-23

This patch release fixes cluster shutdown, replay, backups and the admin
UI on the v0.7 line. Log format v1 and WIT `kronik:actor@0.1.1` are
unchanged. API `/v1` adds no operations. It gains the optional `gateway_url`
in health responses, the `Kronik-Resend-Outcome` error header and the
`WEBSOCKET_ORIGIN_REFUSED` error code. Credential headers are now redacted
even for callers with `pii:read`.

The engine is `kronik-0.7.1+wasmtime-50.0.5`. Before starting it on
v0.7.0 data, back up the data and run `kronik upgrade check` with the new
binary. Check WebSocket origins, policy limits and the SQL file migration
before upgrading, including before a cluster roll
([Upgrading from v0.7.0](docs/guides/operations.md#upgrading-from-v070)).

- **SQL actors get distinct database files (#2606).** The first start
  checkpoints and renames databases using the full actor hash. If two
  actors already share a file, startup stops rather than give either one
  the other's rows. To go back to v0.7.0 after conversion, restore a
  pre-upgrade backup.

- **Shipping checks snapshot files before publishing the manifest
  (#2608).** A truncated or corrupt file now stops the upload before
  the bucket loses the previous snapshot and the log it needs for restore.

- **Shipping replaces repaired snapshots at the same LSN (#2609).**
  After an erasure repair, the bucket could keep the old actor database
  while `kronik snapshot list` said the clean copy had shipped. The
  shipper now checks the manifest and removes obsolete files before
  reporting success.

- **`kronik build` respects a Rust workspace's `Cargo.lock` (#2571).**
  Building an actor in a workspace now fails if its dependencies require
  changing the shared lockfile. Update the lockfile with Cargo before
  rebuilding. A first build can still create a missing lockfile.

- **`kronik integrity` reports the LSN of the state it hashed (#2613).**
  A write during the check could advance the reported LSN and log hash
  without changing the state hash, making a correct restore look different
  from its source.

- **Replay keeps the cause of a failed actor call (#2541).** A replay
  stopped by a missing prerequisite, a missing key, erased data or corrupt
  state now reports the same error code and recovery hint whether the
  failure happened in the first actor or one it called.

- **Python and Go builds notice edits to local helpers (#2614).** `kronik
  build` and the SDK test hosts no longer reuse stale components after
  changes under names like `target/` or `src/dist/`, or to files embedded
  by a local Go package.

- **OIDC sign-in accepts extra callback parameters (#2619).** Providers
  that return more than four parameters no longer cause a valid sign-in
  to fail. Repeated parameter names are still refused.

- **Breaking: the gateway checks WebSocket origins by default (#2543).**
  A browser page on another host or port now gets `403
  WEBSOCKET_ORIGIN_REFUSED` before the actor runs. List trusted page
  origins in `[gateway] websocket_origins`, for example
  `["https://app.example"]`. If a reverse proxy rewrites `Host`, pass
  through the client's `Host` instead or list the public origin. Clients
  without `Origin` and SSE streams are unaffected.

- **Kronik rejects invalid `[gateway] idempotency_header` names (#2466).**
  A name with a trailing space or colon could silently disable retry
  protection. `kronik serve` now stops with `BAD_REQUEST`. Use the header
  name alone, such as `"X-Idem"`, or omit the setting for `"Idempotency-Key"`.

- **Gateway timeouts give request-specific retry advice (#2553).** For
  keyed HTTP requests, the hint names the configured header and tells
  clients to keep the original input and key. For unkeyed requests,
  previews and connection opens, it says to check history first: a retry
  can run the operation twice.

- **A blob request to a foreign actor no longer blocks the caller (#2540).**
  Only inline request bodies are supported. A held blob now traps the turn
  with `NOT_IMPLEMENTED` in production and replay. Even after an earlier
  effect, the turn is recorded and the next input runs without a restart.

- **A missed heartbeat no longer ends cluster replay immediately (#2491).**
  If a member cannot confirm shard 0's leader but the coordinator still
  leads in the same term, `replay` and `propose` retry the refused work
  once. `promote` retries the catch-up round within `catch_up_timeout`.
  The refusing member logs its view of the leadership at WARN.

- **A quiet shard no longer keeps other shards' log entries in memory
  (#2561).** On a follower, a small cached entry could keep an entire
  network frame alive, well beyond the shard's cache budget. Entries
  evicted from the cache are still available from the log.

- **Cluster requests reuse connections (#2560).** Gateway forwards and
  API reads to the same member share an authenticated HTTP/2 connection.
  Snapshot and blob transfers no longer repeat the handshake for every
  4 MiB chunk. Raft still uses a separate connection.

- **A log backlog no longer becomes one large write (#2562).** On slow
  storage or during fork catch-up, the writer limits each group commit
  to 64 requests or 8 MiB. Larger records still fit up to the existing
  record limit and are written alone. The log format is unchanged.

- **`kronik restore --allow-missing-blobs` counts only installed blobs
  (#2542).** A blob that fails verification with its subject's key appears
  in the missing list, not in the restored count or byte total.

- **`kronik keys wrap` distinguishes service and foreground starts (#2478).**
  After wrapping a key, rerun `serve --init` with the KMS configuration
  and the existing service mode. Check `keys status` on the service's
  socket before removing the old key file.

- **Gateway errors give the correct settings (#2482).** `UPLOAD_TOO_SLOW`
  now shows `upload_min_rate = "0B"` to disable the check. `kronik explain
  CONNECTION_LIMIT` explains how `max_per_client` counts clients behind
  trusted proxies. Neither limit has changed.

- **Kronik rejects a zero `[retention] snapshot_interval` (#2465).**
  A zero interval made the daemon check for changes without pausing, even
  on an idle node. Set a positive duration or omit the key for the `"60m"`
  default. `[blobs] gc_interval = "0s"` still disables the collector's timer.

- **A shard handover no longer logs errors on the old leader (#2489).**
  The member logs `raft group stopped` at INFO when it loses leadership.
  If the handover interrupts startup, cleanup logs at DEBUG. Losing
  shard 0 still makes the daemon exit non-zero for a restart, now logged
  at INFO. Failures still log at ERROR.

- **Stopping a node is no longer logged as a storage failure (#2448).**
  When `kronik serve` exits on an error after the node started, such as a
  gateway port that is already in use, that error is the only one it logs.
  A cluster member that stops a shard's node after losing the shard, also
  while the node starts, no longer logs `fatal storage failure; the daemon
  must restart` or `a start step failed after a storage failure` while it
  goes on as a follower. A node logs why it stopped once.
  At INFO, `a start step stopped: its log's leadership went` in v0.7.0
  becomes `a start step failed: the node stopped`. A dropped log writer
  logs `the node stops: its log writer was shut down` at INFO.

- **A failed view load no longer hides a background action in the admin UI
  (#2616).** If you refresh or switch views while an approval, promotion or
  resend is pending, the UI reports both the load error and the outcome,
  including what to check if the reply was lost.

- **Open actor history by kind and key in the admin UI (#2458).** In
  History, enter `cart/u-4821` and press Enter to read that actor's turns
  without paging through the list. Enter just `cart` to filter as before.

- **Admin UI notices wrap long actor keys (#2487).** If history fails
  to load, you can read the full key and reach **Retry loading turns**
  without scrolling sideways at 320 CSS pixels.

- **Check uncertain effects before resending (#2551).** For
  `EFFECT_OUTCOME_UNKNOWN`, the CLI and admin UI now tell you to check
  the target system. Resend only if the effect did not happen.

- **The admin UI checks approval and resend receipts (#2548).** A missing
  or mismatched receipt no longer counts as success. The form clears the
  previous dry-run result when you submit and asks you to refresh if it
  cannot confirm a real change.

- **A missing dead letter no longer takes keyboard focus (#2618).** If
  you start typing while the admin UI opens a bookmark, the status line
  reports the missing letter and you can keep typing in the same field.

- **The admin UI keeps Resend disabled after a lost shard reply (#2615).**
  Refresh Dead letters and check **Resent as** before trying again. A
  refusal before the resend started or a failed dry run still allows a retry.

- **The admin UI remembers pending dead-letter resends (#2547).** Opening
  the letter again no longer offers a second resend. After a lost answer,
  refresh the view to check whether the resend was recorded. Background
  results name the original letter.

- **The admin UI focuses the invalid reason field (#2552).** Approval,
  promotion, resend and logout show the problem beside the field instead
  of moving you to the top of the page. Correcting the reason clears it.

- **Keyboard focus follows the result in the admin UI (#2490).** After
  you approve, promote or resend, focus moves to the result heading
  instead of getting lost on the disabled button. A dry run returns
  focus to the button. Neither moves focus back if you moved away.

- **Approval commands pin the reviewed diff (#2549).**
  The CLI, MCP and approval requests now include `--diff-hash` even on
  one shard. If catch-up changes the diff, the command records no approval
  and returns `APPROVAL_DIFF_MISMATCH`. Review the new diff before retrying.

- **The admin UI shows approval requests on the proposal (#2484).**
  Reviewers can see who requested approval, the full reason and whether
  each request is pending or answered without opening the JSON.

- **Retrying `kronik promote` after an interrupted catch-up no longer
  counts inputs twice (#2462).** On a single node, a failed replay could
  leave a partial round in the next diff. Disconnecting while the fork
  log was being written could also block later attempts with `INTERNAL`.

- **Deployment watches distinguish missing history from idle traffic
  (#2449).** If retention prevents a complete comparison, `kronik watch`
  and its dry run refuse it. A watch that loses unread history or cannot
  rebuild its windows after a restart no longer rolls back or reports
  success on partial data. A committed rollback is still reported.

- **The GitHub Action rejects `version` without `base-url` (#2574).**
  Set both inputs to install a signed release, or omit both to use
  `kronik` on `PATH`. The reference workflow checks `KRONIK_BASE_URL`
  before each install because the pinned v0.7.0 Action lacks this check.

- **The reference workflow uses the v0.7.0 GitHub Action (#2493).**
  When updating a copy, change the Action pins, `KRONIK_VERSION` and
  `KRONIK_BASE_URL` together. Pass `verify`'s `diff-hash` to `promote`
  alongside the proposal ID so approval covers the reviewed diff.

- **The GitHub Action reports `propose` setup failures (#2469).** If a
  component path matches nothing, `KRONIK_URL` is missing or CLI setup
  fails, the job summary explains why and the outputs are `status=failed`
  and `outcome=error`. The pull request gets a failing `Kronik proposal`
  check on its head commit and an updated comment unless comments are off.

- **A full SQL pool no longer sorts every connection on a miss (#2472).**
  Opening a cold actor closes the least recently used eligible connection.
  The idle checkpoint pass skips empty or missing WALs and leaves recently
  used connections in the pool.

- **Single-node replay waits for work in flight (#2460).** `propose` and
  `upgrade check` no longer report a queued message or an unfinished
  caller's committed callee as a behavior change. Promotion checks them
  against their recordings once they finish.

- **Promotion accounts for timers that fired after a proposal (#2461).**
  On a single node, `kronik promote` no longer reports an unchanged
  timer's effects as removed or asks for another approval on that basis.

- **New subjects no longer interrupt cluster replay (#2463).** With
  privacy mode on, `kronik propose` could fail with `UNAVAILABLE` when
  a member received a new subject's key while replaying its part of the
  window. Erasures still invalidate the result.

- **Policy files are limited to 64 KiB and 64 rules and guards combined
  (#2607).** `policy test` and `policy set` return `BAD_REQUEST` before
  compiling any expression if either limit is exceeded. The limits also
  apply to recorded policies. Replace a larger policy before upgrading.

- **The API hides recorded credential headers from every caller (#2545).**
  `pii:read`, `admin` and the local socket no longer reveal them in turns,
  diffs or `policy test`. WebSocket accepts show the selected position,
  not the value. Use the proposal's `diff_hash` for approval, not a hash
  of the redacted response. The log and stored diff are unchanged.

- **MCP rejects unknown tool arguments (#2546).** `dryRun` on `promote`
  and `byReplay` on `rollback` could switch production code instead of
  requesting a dry run or a replay. Both now return `BAD_REQUEST` naming
  the argument. Use `dry_run` and `by_replay`.

- **The CLI warns when a PUT or DELETE reply is lost (#2617).** As for
  POST, check the result before retrying. Repeating `secret set`, for
  example, can create a second version.

- **The CLI and `kronik mcp` use the socket in `KRONIK_CONFIG` (#2453).**
  Without an endpoint override, `propose` could read replay defaults from
  one installation and submit the proposal to another. The client now
  takes both from the same file and reports a missing or invalid selected
  file instead of falling back to the installed daemon.

- **`kronik propose` reports the replay mode it used (#2485).** When
  `[replay] default_mode` was `isolated` or `continuous` and `--mode` was
  omitted, the CLI said both modes ran. Only the report was wrong.

- **`kronik deploy` suggests the gateway's URL (#2486).** The `curl`
  command now uses HTTPS and the first configured domain for TLS. The CLI
  omits it when the gateway URL is unknown or a remote API reports loopback.

- **A cluster member that follows shard 0 now handles SIGTERM (#2447).**
  `systemctl stop` used to kill the process without a shutdown. The member
  now stops accepting gateway connections, gives requests in progress time
  to finish and takes shutdown snapshots of the shards it leads. Ctrl-C
  follows the same path.

## v0.7.0 — 2026-12-22

"Controllable from outside", v0.7 of the build brief. The maintainers
accepted its milestones on three VPSs, along with the cluster (M16): fleet
control (M29) and the event stream with webhooks (M30). Earlier releases
shipped both in part. An installation enrolls with a controller over mTLS. It
takes commands over a connection it opens itself, so it can sit behind NAT,
and those commands go through the same scopes, policy and audit as a local
operator's. Operational records reach `GET /v1/events`, SSE, WebSocket,
`kronik events tail` and signed, retried webhooks, which keep their event
IDs when shard 0's leader changes. The cluster also gains placement by load
and failure zones (M17), cluster-wide forks and promotes (M18), and a check
of every shard with `kronik upgrade roll` (M19); the maintainers have not
accepted those three yet. Wasmtime moves to 50.0.5, so the engine is now
`kronik-0.7.0+wasmtime-50.0.5`. Data written by v0.6.5 needs `kronik upgrade
check` before the new binary starts on it, and a v0.6.5 cluster changes all
its members at once
([Upgrading from v0.6.5](docs/guides/operations.md#upgrading-from-v065)).
`kronik serve --init` now installs the nonroot service; existing root
services stay as they are. The log format stays v1, with the new record
`CallReceipt` (kind 54) and fields that v0.6.5 does not know. The actor WIT
stays `kronik:actor@0.1.1`. API `/v1` gains no operation. It gains the
error codes `APPROVAL_DIFF_MISMATCH`, `HTTP_HOST_REFUSED` and
`METHOD_NOT_ALLOWED`, and its OpenAPI requires a nonblank `reason` on
mutations.

- **An erased blob's file stays deleted when a writer of its subject ends
  after the erasure (#2406).** A guest's writer, an upload or an effect
  response of a subject that began before the subject's erasure and
  finished just after it still named its blob. When its bytes were those of
  a blob the erasure had just deleted, the file came back under the same
  name: `privacy erase` answered with the erased blob's file on disk, and
  `privacy status` reported the erasure pending until something deleted it
  again. The store now checks the erasure under the lock that the erasure's
  deletion takes, and such a writer names no file: its finish answers
  `erased`, and an upload `SUBJECT_ERASED`.

- **A shard gets a leader again when its leader fails while a member catches
  up by snapshot (#2406).** A member that comes back after the shard's
  leader trimmed its log past it copies a snapshot from that leader. When
  the leader then failed, the member voted for the next one, whose first
  entry could commit only with that member, and whose node, which served
  the snapshots, starts only once that entry commits. Until another member
  came back, the shard had no leader: requests for its actors failed with
  `NOT_LEADER: shard N has no leader now`. A shard's leader now serves its
  snapshots from its files before its node runs, so the member catches up
  and the shard has a leader again within about 15 seconds.

- **A cluster promote under steady traffic says why it cannot catch up
  (#2406).** Each catch-up round rebuilds the proposal's window on every
  member, so it ends about as far behind as it takes, often more than the
  default `[promote] max_gap` of 2 seconds: promote then ran rounds until a
  member refused one, failing with `UNAVAILABLE: member N refused cluster
  replay (status 503)` and no reason anywhere, or until `catch_up_timeout`.
  A round that a member or a shard's leadership could not run now runs
  again, the member logs its reason at WARN, and once a round ends no
  closer than the one before, promote fails at once with `PROPOSAL_STALE`
  naming the shard, its gap and `max_gap`, which must exceed a round under
  steady traffic. A follower that read its log while creating the next
  segment no longer reports `STORAGE_CORRUPT`.

- **A member that has led shard 0 copies its snapshots again (#2406).** A
  node writes `secret-coverage.json` with the service's umask, so under the
  root unit's `UMask=0007` a member that had led shard 0 kept it
  group-readable. Once it followed again, each copy of the leader's
  snapshots stopped at that file (`insecure private file`, logged at every
  try): the member took no snapshot from the leader and did not trim its
  copy of the log. The leader's watermark is now written privately beside
  the file and renamed over it.

- **A member that has just started no longer shows every member as joining
  (#2406).** Until each of its shards' groups handled a first tick or
  message, `kronik cluster status` on a member that had just started showed
  every shard in term 0 with no voters and nothing committed, and so every
  member, itself included, as `JOINING`. It now shows the term, voters and
  indexes the member saved from its first answer.

- **Steady load no longer starves snapshots, and so retention (#2406).** A
  snapshot copied `state.db` and each actor database under the apply lock one
  at a time and started again when an apply had moved the applied LSN in
  between, at most 128 times. Under steady load every pass could fail with
  `the applied LSN kept moving during copy`, so no scheduled snapshot was
  taken and retention deleted no segment. After eight such passes a pass now
  holds the apply lock across all its copies: turns wait for that copy once.

- **`kronik upgrade roll` and `kronik node drain` refuse members of v0.6.5
  as a version without drains (#2406).** Against a cluster of v0.6.5 both
  stopped with `BAD_REQUEST: this member's status: missing field
  configuration_index`, and a member of v0.6.5 among newer ones looked as if
  it did not answer. Now the roll refuses with `BAD_REQUEST`: the member "is
  seen by a version of kronik that does not know drains", and the drain with
  `UNAVAILABLE`: the member "runs a version of kronik that does not know
  drains". Neither changes anything; [Upgrading from
  v0.6.5](docs/guides/operations.md#upgrading-from-v065) says how to change
  the binaries by hand. `kronik cluster leave` still takes no such member's
  status as confirming its removal.

- **A start that loses a shard's leadership no longer reports a storage
  failure (#2406).** When a cluster member's start lost a shard's leadership
  while it recorded the switch to a new engine, it logged `a start step failed
  after a storage failure` at ERROR. It now logs `a start step stopped: its
  log's leadership went` at INFO, as the node already did for a leadership it
  lost after its start; the next leader records the switch.

- **The event schema no longer constrains record kinds that do not exist
  (#2406).** `docs/reference/events.schema.json`, which `GET
  /v1/events/schemas` serves, had branches for record kinds 20 to 25, which
  no record has; no event matched them. Every event the daemon emits still
  matches the schema, and tests now check the real feed against it.

- **The admin UI checks promotion receipts (#2389).** If the API does not
  confirm a real deployment, the UI asks you to refresh the proposal
  instead of reporting that production changed.

- **A proposal that needs a fresh approval returns to `evaluated`
  (#2387).** After catch-up on a single node, the API no longer reports
  `approved` when promotion requires another review. Earlier approvals
  remain in the history.

- **OpenAPI now requires a nonblank reason for mutations (#2395).**
  The limit is 4,096 UTF-8 bytes. The schema for messages sent into a
  fork now rejects `dry_run: true`. Messages to main still support it.

- **The CLI shows the approval step for rollbacks by replay (#2390).**
  `kronik proposal status`, `proposals show` and `proposal wait` now
  suggest approval even under `ALLOW` until the current diff is approved.
  They also explain that promotion switches both state and code.

- **Error recovery commands include required arguments (#2396).** API
  hints and `kronik explain` now give reasons for preview changes and
  show how to choose a fork point to replay unchanged code.

- **The GitHub Action reports why `promote` failed (#2402).** Missing
  reviews, GitHub API errors and policy denials now set `status=failed`
  and `outcome=error` instead of leaving the outputs empty or reporting
  the earlier policy result. The job summary names the proposal and the
  reason for the failure.

- **GitHub Action approvals cover the verified diff (#2372).** Pass the
  `verify` job's `diff-hash` output to `promote` alongside `proposal`.
  If the diff changes while review is pending, verify again and review
  the new diff. Both automatic and manual approvals use `--diff-hash`.
  This requires an Action, CLI and daemon newer than `v0.6.5`.

- **Revoking access stops further deletions by `kronik blobs gc`.** The
  audit log records `blobs.gc` before the pass and `blobs.gc.failed` on
  failure. Deletion counts are still in the command's output and
  `kronik blobs status` (#2378).

- **TypeScript projects use patched build dependencies.** New projects
  from `kronik init --lang ts` use `minimatch` 11.0.20. To update an
  existing project, run `npm pkg set overrides.minimatch=11.0.20` and
  `npm update @bytecodealliance/weval`. This also removes the affected
  `tar` dependency from the build tools. Commit both npm files.

- **Promotion checks every changed effect target (#2371).** On one node
  and in a cluster, a new target during catch-up needs fresh approval even
  if its only change is a removed call beyond the 200 items shown.

- **Cluster replay preserves the order of same-shard calls (#2367).**
  An independent input to the callee now sees the same writes as in
  production, avoiding a false behavior diff when the caller commits last.

- **A lagging follower costs its leader less work during catch-up
  (#2376).** The leader no longer checks the same log prefix again for
  every consecutive batch it sends.

- **Restart and rollback by replay preserve each actor's timer order
  (#2386).** A message to another actor can no longer move an overdue
  timer ahead of a message released to its actor before the timer was due.

- **Slow local actors no longer keep a copy of every waiting message in
  memory (#2374).** Restart and rollback by replay restore the queue in
  one mailbox scan. The worker reads each message when it is ready to run.

- **Restarting with many pending timers uses less memory (#2377).** The
  scheduler restores deadlines without loading all the messages at once.
  It reads each message when its timer fires.

- **Slow shards no longer fill the sender's memory with waiting messages
  (#2262).** Each outbox reads one batch at a time from the durable mailbox,
  including after a restart. Sending actors do not wait for the other shard.

- **Cluster backups stop at the majority commit (#2258).** A restore no
  longer replays a leader's local writes that the cluster could still
  discard. The next shipping round picks up newly committed entries even
  if the log file has not grown. Single-node shipping is unchanged.

- **`kronik upgrade roll` marks an unconfirmed engine as `unverified`
  (#2272).** If rollback stops, the recovery hint and JSON no longer
  report a switch's target as running without a passing health check.
  See [Cluster members](docs/guides/operations.md#cluster-members).

- **Cross-shard messages survive a lost acknowledgement without running
  twice (#2259).** A sender restarting after the receiving shard has
  compacted its history now gets a receipt even if the original batch's
  reply exceeded 64 MiB. See [A cluster](docs/guides/operations.md#a-cluster).

- **The CLI reminds you which socket to use for follow-up commands
  (#2278).** If you pass `--socket`, add the flag shown under `Next` to
  the command you run. Without it, `$KRONIK_URL` can send the real change
  to a different daemon than the dry run.

- **TypeScript testkit: a failed request no longer takes the next reply
  (#2290).** If `TestHost.api` rejects a body containing a `BigInt` or a
  circular reference, you can catch the error and keep using the same host.

- **SQL rows use the first column with a given name in every SDK
  (#2388).** TypeScript and Python previously kept the last. Go now
  writes each name only once in JSON. Use distinct aliases or read by
  position if you need both values. See [SQL](docs/reference/wit.md#sql).

- **The TypeScript SDK rejects missing JSON values (#2288).** If the
  top-level value is `undefined` or its `toJSON()` returns `undefined`,
  `ctx.state.setJson` and `ctx.json` throw a `KronikError` of kind `json`
  instead of overwriting state or replying with an empty body. Use `null`
  for JSON null. You can still omit a message body or an optional property.

- **Admin UI: deep causal trees fit on narrow screens (#2287).** Each
  turn shows its level, so you can follow the chain and tab to its links
  without scrolling sideways.

- **Admin UI: loading actor history respects keyboard focus (#2286).**
  If you move to **Actor kind** and start typing while turns load, you can
  keep typing there when they appear.

- **The GitHub Action reports an empty `promote` as unchanged (#2284).**
  With an empty `proposal` input, the step succeeds without promoting
  anything and sets `proposal-id` to an empty string, `outcome` to `none`
  and `status` to `unchanged`.

- **The CLI rejects invalid success responses (#2279).** `--json` reports
  `UNAVAILABLE` instead of printing a proxy page or an incomplete receipt.
  If a send or resend has an unknown outcome, check the actor's history
  before trying again. The GitHub Action requires a deployment epoch and
  LSN before reporting a successful promotion.

- **`kronik fleet enroll` identifies local client key failures (#2243).**
  If a dry run succeeds but enrollment cannot read or create the key, check
  for symbolic links in the data directory path. The [operations guide](docs/guides/operations.md#fleet)
  shows how to inspect the paths the service sees.

- **`kronik doctor` checks only the configured ACME server's cache
  (#2271).** After a switch from staging to production, a staging certificate
  can no longer make the main or wildcard certificate check pass. A missing
  certificate warns; an unreadable one fails with `CERTIFICATE_INVALID`.

- **`serve --init` gives systemd the absolute configuration path
  (#2282).** With a relative `--config`, both the root and nonroot services
  now start and clean up using the file you named instead of looking for it
  from `/`.

- **`serve --init` shows how to check the same installation again
  (#2281).** The `kronik doctor` command under `Next` names the verified
  configuration file and includes `--rootless` for the nonroot service.

- **The gateway orders an ACME certificate for new names on restart
  (#2270).** Adding or replacing a name in `[tls] domains` no longer
  leaves it without a matching certificate until the old one is due for
  renewal. See [TLS](docs/guides/operations.md#tls).

- **OCI opaque whiteouts keep new files in reused directories (#2275).**
  When unpacking a foreign actor's image, Kronik now removes old files
  under an opaque directory without dropping new ones, whether or not
  the layer lists their parent directories. The first start after upgrade
  rebuilds cached bundles and keeps the actor's persistent data.

- **`kronik build --dir` uses the Rust project's Cargo target directory
  (#2219).** When a project set `build.target-dir` in `.cargo/config.toml`,
  building from outside it could copy an older component into `dist/` or
  report a missing file after a successful build.

- **Fleet commands summarize enrollment (#2244).** `kronik fleet enroll`,
  `status` and `revoke` show the enrollment and local admission instead of
  printing certificate and signing request bytes. Use `--json` in scripts
  for the unchanged API response.

- **Acceptance scripts preserve unrelated work directories (#2234).**
  `e2e-init.sh`, `e2e-m1.sh`, `acceptance-m1.sh` and `e2e-webhook-relay.sh`
  now refuse to delete a directory they did not create. If a previous
  version left an unmarked directory, save any results you need and move
  it aside or choose a new path. See [Scripts](scripts/README.md#milestone-acceptance).

- **Deployment watches refuse partial traffic (#2235).** With more than
  one shard, `kronik watch` and its dry run return `NOT_IMPLEMENTED`, and
  unfinished watches fail at restart. Shard 0 alone could miss failures
  elsewhere or trigger an unwarranted rollback.

- **Replay uses each secret header's own template (#2267).** Changing
  only the template of a fingerprinted header now shows a changed request
  with approximate grounding. Two headers using the same secret with
  different templates replay exactly when neither changed.

- **`kronik upgrade check` replays dead letters sent to undeployed kinds
  (#2225).** The check no longer reports `STORAGE_CORRUPT` for a delivery
  that failed with `ACTOR_NOT_FOUND` before any code ran. It compares the
  failed delivery even if the kind was deployed later.

- **Moving between the root and nonroot services (#2216).** The operations
  guide and `ROOTLESS_UNAVAILABLE` now account for `serve --init` starting
  the new service. Protect the backup and turn shipping off before that
  start, then stop the unit and set its new data aside before restoring.

- **Kronik rejects a zero `[blobs] lease_ttl` (#2283).** A zero lease
  let the collector delete an upload while its turn was queued. Set a
  positive duration or omit the key for the `"5m"` default. To disable
  only the collector's timer, set `gc_interval = "0s"` instead.

- **WebSocket and SSE refusals keep blob bodies (#2274).** When an actor
  refuses an open with a held blob, the client now receives its bytes
  instead of an empty response with the actor's status and headers.

- **Blob collection stops when it cannot read the forks (#2265).**
  Even with `--immediate`, a failed branch listing or an unreadable fork
  no longer puts blobs needed only by that fork at risk of deletion.

- **`kronik blobs get` rejects non-blob responses (#2232).** A proxy's
  maintenance page or a 204 response no longer replaces an existing file
  or reaches standard output as a successful download.

- **Shipping uploads code before the log and snapshots that need it
  (#2257).** An interrupted deployment backup no longer leaves `kronik
  restore` looking for a component that never reached the bucket. A failed
  listing of `code/` now fails the round instead of reporting it caught up.

- **Shipping keeps the log needed for restore (#2256).** A failed snapshot
  upload no longer leaves the bucket's previous snapshot without the log
  segments needed to recover from it.

- **Restore sets aside local proposals (#2226).** Restoring `main` over a
  used directory no longer shows promotions missing from the recovered log.
  Existing forks, proposals and diffs are kept in a private directory whose
  path `kronik restore` prints on stderr.

- **Appending to a continuous fork no longer copies its whole history
  (#2263).** A message into a live fork or a proposal catching up with
  production now copies only the new turns for its log. The records and
  turn IDs are unchanged.

- **Cluster replay carries HTTP response blobs across shards (#2370).**
  When a called actor returns a blob it created in the fork as an HTTP
  response body, the caller can now read and retain it. Previously the
  caller received the reference without the bytes.

- **Cluster replay keeps late calls across snapshots (#2369).** A snapshot
  taken after a caller timed out no longer makes a proposal skip a remote
  callee that ran during the replay window or the compensation it released.

- **Replay reports changes to actor blob holds (#2218).** A missing
  `retain` or `release` now counts as a divergent turn even when the reply,
  keys and SQL rows match. Reviewers and policy can see the operations and
  final holds by hash and size, without blob contents or subject IDs.

- **Cluster: count changed sends outside the isolated sample (#1076).**
  In `--mode both`, the diff and policy now count cross-shard sends that
  changed in either replay pass, once per send.

- **Cluster: proposals and promotion review every shard (#2205).** Forks
  and proposals now show the replay window and verified position for each
  shard. `kronik promote` checks new traffic across the cluster and applies
  policy to the whole diff before switching code. Propose again if you
  have an older proposal that covered only shard 0; its approval cannot
  stand in for a cluster review.

- **Ctrl-C at a secret prompt restores terminal echo (#2161).** Cancelling
  `kronik secret set` or `kronik secret restore` no longer leaves the next
  command invisible. Ctrl-C, `SIGTERM` and `SIGHUP` discard the unfinished
  line without sending it to the daemon.

- **Admin UI: proposal comparisons show JSON types and spaces (#2285).**
  The Production and Fork columns now distinguish `false` from `"false"`,
  `null` from an empty string, and strings that differ only in spacing.

- **Admin UI: proposal review keeps 64-bit SQL integers exact (#2229).**
  Distinct values and primary keys no longer round to the same number
  in SQL row changes or the full diff JSON.

- **Admin UI: switching dead letters retires a pending dry run (#2223).**
  Its answer can no longer replace a real resend confirmation with
  “Nothing changed” or move keyboard focus to an error for the old form.

- **Admin UI: a dead letter has its own address and page title (#2160).**
  Reloading or sharing the address opens the same letter, even beyond the
  first 50. If the letter is missing, the view says which id it could not
  find and shows the first page.

- **Cluster: a read of another shard builds the secret-scrub matcher once
  per inventory, not once per read (#2150).** Shard 0's API sends a read of
  another shard's actor, its history, a turn, a trace or a page of dead
  letters to the member that leads the shard, with its scrub inventory. That
  shard's node built an output matcher from the whole inventory for every
  answer, which costs more the more secrets are retained: with 100 secrets
  such a read took twice as long as a read of shard 0's own actor. The node
  now keeps the matcher while the names and values it is sent are the same,
  and builds another when a secret is set or set again. What a read answers
  is the same, and so is the 64 MiB limit of a read with its inventory
  (#1740). See
  [ADR 0214](docs/adr/0214-a-shard-keeps-the-matcher-of-the-inventory-it-is-sent.md)
  and
  [performance](docs/perf.md#a-secret-scrub-matcher-per-read-of-another-shard-issue-2150).

- **Admin UI: Use token and Sign out announce progress and keep keyboard
  focus (#2159).** Focus moves to the result or error unless you moved it
  elsewhere while waiting. After sign-out you can tab straight to the
  sign-in controls.

- **Admin UI: Enter in the logout reason no longer signs you out (#2157).**
  It moves focus to **Sign out**, keeping the reason, **Dry run** setting
  and current view. Press Enter or Space on the button to submit.

- **Connections: a broadcast copies its payload once, not once per
  connection (#2151).** The hub queued one frame for all the connections
  of a broadcast, but the gateway made every connection's bytes from it:
  each WebSocket connection copied the payload into a message of its own,
  and each SSE stream converted and encoded the event again, four
  allocations of the payload's size. The first writer of a protocol now
  makes the payload of the WebSocket message, or the chunk of the SSE
  event, and the broadcast's other connections send the same buffer. A
  broadcast of 64 KiB to 1,000 connections makes 12 allocations of that
  size, not 1,011 over WebSocket or 4,011 over SSE, and 1,000 SSE clients
  that have not taken the event yet hold 64 KiB of it, not 63 MiB. A
  client gets the bytes it got before. See
  [performance](docs/perf.md#a-copy-of-a-broadcast-per-connection-issue-2151).

- **The admin UI keeps session recovery available across views (#2391).**
  If the initial session check fails, **Retry session check** works even
  after navigation. A successful retry focuses the selected view's heading
  unless you moved focus elsewhere.

- **The admin UI keeps your session while it checks a bearer token
  (#2158).** A server error, a dropped connection or an unreadable answer
  no longer clears your view. Retry **Use token** without reloading the
  page. An authentication refusal still clears the session and its data.

- **API: reads check a turn's input for a sealed value in place (#2149).**
  To decide whether a caller without `pii:read` sees a sealed request's
  route pattern instead of its path, a history page, a turn, a trace and a
  fork's turn copied each turn's whole input, bodies, frames and headers
  included, and walked the copy; a trace of 2,000 turns copied up to 2,000
  inputs. The check now reads the input where it is and allocates nothing.
  What a read shows is unchanged.

- **A turn copies its input for its guest only (#2147).** Besides the copy
  its guest gets, every turn of a message, an HTTP request or a connection
  frame copied its whole input up to three more times: for a retry, should
  the blob store be full, on every node with blobs; into the `TurnBegin`
  that only a turn with an effect writes; and, for a connection turn, the
  whole connection input, which only an open turn reads. A turn now shares
  its input with its effects and gives it to its record: a `TurnBegin`
  copies it only when it is written, a turn that meets a full blob store
  gives it back for the retry, and only an open turn copies its event. A
  message turn with a 512 KiB body makes 4 allocations of that size, not 6,
  and a frame turn 5, not 8. What a turn runs and records is the same. See
  [performance](docs/perf.md#input-copies-on-every-turn-for-rare-branches-issue-2147).

- **Blobs: a turn takes a blob lease only when it keeps a blob (#2148).**
  On a node with blobs, every turn took a lease in the blob store's
  process-wide lease table and started a task to renew it, even when its
  input referenced no blob and it wrote none. A turn now takes its lease
  with the first blob it keeps: its input's references, or the first blob
  it writes. Blobs are kept as before. `kronik_blob_leases` and
  `kronik blobs status` no longer count turns that keep no blob. See
  [ADR 0120](docs/adr/0120-blob-gc-roots-and-leases.md).

- **SQL: a NULL in a primary key fails the statement instead of losing the
  row (#1282).** SQLite lets a primary-key column that is not an `INTEGER
  PRIMARY KEY` hold NULL in a rowid table, but the session that records a
  turn's changes skips such a row. A statement that inserted one, or set a
  key column to NULL, succeeded, and the row was gone after the turn. Such a
  statement now fails with `constraint` (`NOT NULL constraint failed:
  <table>.<column> ...`), whether it writes the NULL itself or through a
  trigger or a foreign-key action. It changes nothing, and the turn goes on.
  `INTEGER PRIMARY KEY`, `WITHOUT ROWID` tables and tables without a primary
  key are unchanged. See
  [ADR 0213](docs/adr/0213-a-null-primary-key-fails-the-statement.md).

- **Cluster: a follower's forward drops every hop-by-hop header (#2141).**
  A follower of shard 0 removed a short list of its own before it forwarded
  a gateway request to the leader, so `Proxy-Authorization`,
  `Proxy-Connection` and any other `Proxy-*` header reached the leader's
  gateway and the turn of the actor. It now drops the headers of the rule
  the gateway applies to an actor's response: `Connection`, `Keep-Alive`,
  `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, every `Proxy-*` header,
  and `Content-Length`, which it sets again from the body it read.

- **SDK testkits use literal actor keys for `send` and `state` (#2289).**
  In Rust, TypeScript, Python and Go, pass `kind/key` without URL encoding.
  `counter/a%41` no longer addresses `counter/aA`, and `?` in a key no
  longer starts a query. Raw `api` calls still take URL paths.

- **Testkits: an API request can carry a query (#2140).** The test host's
  `api` operation passed `path` to the API as it was, so
  `host.api("GET", "/v1/audit?limit=10")` asked for a route called
  `audit?limit=10`, and none of the four testkits sent the operation's
  `query` field. The host now takes the query after `?` in `path`, as the
  `http` operation does, and appends a separate `query` to it with `&`.
  The testkits take a query beside the path too: `api_with_query` in Rust,
  `APIWithQuery` in Go, `query=` in Python and `{ query }` in TypeScript.
  Existing calls are unchanged. The host and the four testkits run the same
  cases, `sdk/testdata/testhost-api.json`.

- **Rust SDK: `Request::json` keeps a content type the request already has
  (#2138).** `json` always added `content-type: application/json`, so a
  request that set its own with `.header` sent two, and servers disagree on
  which one counts. It now adds `application/json` only when the request has
  no `content-type` header, compared without case, as the Go, TypeScript and
  Python SDKs already did for a JSON body; their tests now pin it too.

- **Python SDK: blobs and binary frames refuse an int (#2137).**
  `ctx.blobs.put`, a blob writer's `write` and `Frame.binary` converted
  their argument with `bytes()`, which makes an int into that many NUL
  bytes: `ctx.blobs.put(1024)` stored 1024 zero bytes. They now take
  bytes, bytearray or memoryview, and `put` and `write` a str as UTF-8,
  and raise `TypeError` for anything else before they call the host, as
  `ctx.state.set` and `ctx.crypto` already did. A write refused this way
  leaves the writer open.

- **Cluster: a member's advertised address cannot pass an option to `ssh`
  (#2136).** `kronik upgrade roll` ran `ssh` with the host of each member's
  advertised address after its options, and a join recorded any address.
  A host that began with a hyphen, such as `-oProxyCommand=...`, was read
  as an option and could run a local command as root. `kronik cluster init`
  and `join`, and the leader that takes a join, now accept only host:port
  with a DNS name, an IPv4 address or an IPv6 address in brackets, and
  never a leading hyphen. The roll refuses a member whose recorded address
  is not one with `BAD_REQUEST` before it runs any command, and passes
  `--` before the host.

- **Cluster: `kronik upgrade roll` gives every host `--config` as an
  absolute path (#2135).** A relative `--config` was read here from the
  directory the roll ran in, but sent as it was to the other members'
  hosts, where `ssh` starts in the login's home directory. Their
  `kronik upgrade check` failed to find the file after the member was
  drained, or checked with another file of the same name. Every host now
  gets the path resolved against the directory the roll runs in; an
  absolute path is sent as it was.

- **SQL: a migration's DDL may not hold a secret's value (#2134).** Secret
  scrubbing covered the cells a turn wrote but not its DDL, which is
  recorded and replayed as written. A migration that revealed a secret
  could put the value in a table default, a view, a trigger or an index,
  and it stayed in the log, the actor's database, snapshots and backups.
  Such a migration now fails with `TURN_FAILED`, the error naming the
  secret, and changes nothing. See [ADR 0005](docs/adr/0005-sql-state.md).

- **SQL: a view, index or trigger cannot take a `_kronik` name (#2133).**
  The prefix was reserved for tables only. A migrate turn could create a
  view, index or trigger named `_kronik_scrubbed` or `_kronik_omitted`,
  which the host then took for its own table: the next turn that scrubbed a
  secret failed to apply after its record was durable, so the node stopped
  at every start, and an erasure could fail. Such a statement is now
  `denied`, in any ASCII case, as is an index or trigger on a `_kronik`
  table. An object an earlier version let a guest create stays the guest's,
  and the host keeps its own tables under other names. See
  [ADR 0005](docs/adr/0005-sql-state.md).

- **Cluster: a connection to another member that does not open is tried
  again from a new socket (#2125).** A member waited its full 3 s connect
  timeout when one TCP handshake to another member went unanswered, and
  then answered the forward `NOT_LEADER`, although that member still led
  the shard. A path can drop every packet of one connection: members in
  containers on Tailscale hosts lost each connection whose translated
  source port was the one Tailscale's peer API listens on, about one in
  28,000. A handshake without an answer after a second is now raced by one
  from a new socket, on another port, within the same 3 s. This covers the
  cluster port and a follower's gateway hop to the leader. See
  [ADR 0172](docs/adr/0172-a-forward-lasts-while-its-leader-is-heard.md).

- **`kronik propose` follows its proposal through a secret inventory
  rebuild (#2126).** The command polls its proposal until the replay is
  done, and ended with `SECRET_UNAVAILABLE` ("following it failed") when a
  poll came while the daemon certified its secret inventory again, as it
  does after every deployment. It now retries a poll answered with 503
  `SECRET_UNAVAILABLE` or `UNAVAILABLE` for up to 30 seconds, as
  `kronik watch` does.

- **A secret inventory rebuild that a configuration change interrupts is
  followed by another at once (#2126).** A configuration change, such as
  a deployment, refuses the inventory of a rebuild that was running when
  it came, and puts the inventory back from the catalogue the last
  rebuild read, which expires when that rebuild's would have. The node
  logged such a rebuild as `secret rebuild failed` and began the next
  one only twice `[secrets] fetch_timeout` later, so the inventory could
  expire in between, and the reads that remove secret values answered 503
  `SECRET_UNAVAILABLE` until a reader woke the rebuild. It now rebuilds
  at once and logs `the configuration epoch changed during a secret
  rebuild`.

- **M27's cluster gate requires what the API member observes (#2008).** The
  admin UI's browser acceptance (`scripts/e2e-ui-oidc.py`) no longer
  requires boot ids, incarnations or the other members' disk, clock, engine
  and groups, which M16 does not produce. It proves membership, leadership
  and replication from every member's own `kronik cluster status --json`,
  through the live fixture's `member_status_commands`, and checks that the
  cluster view shows the API member's answer with each null as `null`.
  `--cluster-only` runs that gate alone against a live fixture that is a
  cluster member. See
  [ADR 0104](docs/adr/0104-admin-ui-as-a-public-api-client.md).

- **Cluster status reports the member's own free disk (#2008).**
  `GET /v1/cluster/status` and `kronik cluster status` gave
  `free_disk_bytes: null` in every row. The reporting member's own row now
  has the free bytes of its data directory's file system. The schema says
  which fields only the reporting member's own row holds: another member's
  engine, clock, free disk and observation age are null, and its `groups`
  is empty because it is not observed, not because the member hosts none.

- **`kronik upgrade check` checks the shards that a member follows
  (#2123).** On a member of a cluster of several shards, the check failed
  with `INTERNAL` (`state.db: unable to open database file`) for a shard
  that the member held snapshots of but had never led: only a shard's
  leader writes its `state.db`. Every member that joined after the
  cluster's first start was affected, and `kronik upgrade roll` stopped at
  its check and rolled back. Such a member now checks the shard from its
  newest snapshot and the log after it. An erasure in that log rules out
  every snapshot the member holds, so the check never starts from a copy
  that still holds erased rows. See
  [ADR 0203](docs/adr/0203-each-shard-admits-an-engine-on-its-own-check.md).

- **Cluster: a read of another shard whose node stops under it is
  `NOT_LEADER`, not `INTERNAL` (#2127).** A read of an actor, a turn or a
  trace on a shard above 0, such as `GET /v1/actors/<kind>/<key>/history`,
  that was running when its member lost the shard failed with 500
  `INTERNAL` "log I/O failed: the shard's node was stopped": the member
  stops the shard's node and its file operations. It now answers 503
  `NOT_LEADER`, as other reads during a leadership change do, so the
  client asks again and the shard's new leader answers.

- **`kronik upgrade roll` changes a cluster's binary one member at a time
  (M19, #2003).** Run it as root on a member, with the new binary at
  `--binary` on every member's host. It drains each member in turn, the
  leader of shard 0 last, runs `kronik upgrade check` with the new binary
  there, installs it in place of the old one, which it keeps as
  `<binary>.before-roll`, restarts the service, and waits until the member
  and every shard are healthy before it ends the drain and goes on. It
  reaches the other members' hosts with `ssh`. A check that does not pass,
  or a member that is not healthy within three minutes, stops the roll,
  which then puts the old binary back on the members it switched by the
  same steps and exits 1 with the failure. `--dry-run` prints the plan, and
  `--json` every step and the outcome. While the members run two engines,
  a member that refused a shard for its engine no longer takes it back
  when a leader hands it over: before, such a shard went back and forth
  between the two and was without a leader for seconds at a time. See
  [Cluster members](docs/guides/operations.md#cluster-members) and
  [ADR 0212](docs/adr/0212-roll-an-engine-change-member-by-member.md).

- **`serve --init` writes paths with spaces and `%` into the unit intact
  (#2078).** The units named the binary, the configuration, the data
  directory and the directories of #2077 as they were, so systemd split a
  path with a space into two arguments or two `ReadWritePaths=` entries,
  and read a `%` as a specifier: `--config "/etc/kronik/my conf.toml"` gave
  a service that did not start, and a data directory with a space stayed
  read-only. The units now quote such a path and write `%` as `%%`, and
  `$` as `$$` in a command's arguments. A path with a quote, a backslash
  or a control character, and a nonroot master key file path with a space,
  which systemd does not start the unit with, stop `--init` with
  `BAD_REQUEST` before it changes anything. Units of the default paths are
  unchanged; run `serve --init` again to update the unit of an
  installation with such a path.

- **A follower of an installed cluster stores a deployment's code
  (#2087).** Under the root unit's `UMask=0007` the daemon creates
  `<data>/code` group-writable, and a follower refused to store there the
  code that a `Deployment` names (`insecure private file`). It never wrote
  the entry, and with every follower in that state `kronik deploy` did not
  return once a second member had joined. A follower now stores fetched
  code as the leader's code store does, and an error names the file. A
  data directory whose `code` directory an earlier version created
  group-writable needs no change. See
  [ADR 0211](docs/adr/0211-follower-stores-code-as-the-code-store.md).

- **`serve --init` lets the service write the directories its
  configuration names (#2077).** Under `ProtectSystem=strict` the root unit
  could write only `/var/lib/kronik`, `/run/kronik` and `/var/log/kronik`,
  and the nonroot unit its data directory, `/run/kronik` and
  `/var/log/kronik`, so `--init --root --data-dir /srv/kronik`,
  `--api-socket /run/kronik-alt/api.sock` or a configuration with another
  `[foreign] run_dir` gave a service that could not create its directories.
  Both units now name such a data directory with `ReadWritePaths=`, and the
  API socket's directory and the run directory with `RuntimeDirectory=`
  below `/run` and `ReadWritePaths=` elsewhere. `--init` refuses, with
  `BAD_REQUEST` and before it changes anything, a directory outside `/run`
  that does not exist and one below `/run` that exists and does not belong
  to the group `kronik`, which systemd would hand to the service and delete
  when it stops. The default configuration's units are unchanged. Run
  `serve --init` again to update the unit of an installation with such a
  path. See
  [ADR 0210](docs/adr/0210-init-makes-configured-directories-writable.md).

- **The GitHub Action's `promote` reports a failed promotion as failed
  (#2075).** When the branch had moved on and no newer run of the workflow
  could promote its new head, `promote` failed the step but wrote the
  proposal's `status` and policy `outcome`, such as `evaluated` and `allow`,
  as its outputs, and titled the job summary ALLOW or APPROVAL REQUIRED. A
  failed `kronik promote` also wrote the policy outcome. Both now write
  `status` `failed` and `outcome` `error`, as `action.yml` documents, and
  title the summary FAILED; the summary still says why the action did not
  promote.

- **`kronik secret restore --dry-run` reads no value (#2073).** A dry run
  checks that the version qualifies, not the value, yet the CLI prompted
  for the secret on a terminal and refused an empty stdin, and the API
  refused an empty value. The CLI now reads nothing from stdin for a dry
  run, so `kronik secret restore <name> --version <N> --reason "..."
  --dry-run </dev/null` checks the version, and `POST
  /v1/secrets/{name}/restore` accepts an empty or missing value when
  `dry_run` is true. A restore that is not a dry run still needs the exact
  value.

- **The admin UI shows a dry run in flight (#2074).** An approve, promote
  or resend said Working… on the status line only when Dry run was
  unchecked, and no form marked its result busy. The forms start as dry
  runs, and a dry-run promote replays the proposal, so the default Promote
  left the page unchanged until the answer, with nothing announced to
  assistive technology. Every approve, promote and resend, dry run or real,
  now says Working… while its request is in flight and marks its result
  `aria-busy` until the answer is shown, the request fails, or Refresh
  cancels a dry run. Focus and the final result are as before.

- **A demo no longer deletes a work directory that it did not make
  (#2072).** `demo/billing.sh`, the `demo/payments-platform-*.sh` demos,
  `demo/verify-change.sh`, `demo/vps-otel.sh` and `demo/vps-restore.sh`
  deleted their WORKDIR argument with `rm -rf` before they started, whatever
  it held. A demo now marks the directory it makes with a `.kronik-demo`
  file and deletes an existing WORKDIR only when it holds that file or when
  `KRONIK_DEMO_RESET=1` is set, and prints the path first. Otherwise it
  exits with status 2. It always refuses `/`, a directory right below it,
  `$HOME`, the checkout and a directory that holds one of them. A WORKDIR
  left by a demo before this change has no `.kronik-demo` file: remove it or
  set `KRONIK_DEMO_RESET=1` once. See
  [ADR 0209](docs/adr/0209-demos-delete-only-their-own-work-directory.md).

- **`kronik events` refuses the `metadata` and `actor-0` sources (#2070).**
  `kronik events list` and `events tail` accepted `--source metadata` and
  `--source actor-0`, and the CLI reference, the API examples and the
  OpenAPI document listed `metadata`, but the daemon serves neither: it
  answered `400 BAD_REQUEST` with `unknown event source`. The CLI now
  refuses both before it sends a request, and the documents name the
  sources the daemon serves: `actor-native`, shard 0's, and on a cluster
  `actor-N` for each shard N above 0. A test checks the reference and the
  OpenAPI document against the sources the daemon accepts. The event and
  cursor formats keep `metadata` for a future Member source. See
  [ADR 0162](docs/adr/0162-member-seams-wait-for-a-member-runtime.md).

- **Export streams share their cursor saves (#2065).** Every export
  stream of a data directory keeps its cursor in `<data>/export.json`, and
  each save rewrote and fsynced the whole file, one save at a time. A
  webhook saves twice per record, so W webhooks at R records per second
  made about 2·W·R rewrites and twice as many fsyncs per second. Saves
  that arrive while the file is being written now share the next rewrite:
  eight webhooks that each delivered the same 200 records took about
  1 600 rewrites instead of 3 200, and caught up sooner. A save still
  returns only once the file that holds it is durable, and the file's
  format is unchanged. See
  [ADR 0208](docs/adr/0208-export-cursor-changes-share-a-replacement.md).

- **An export batch no longer lists the log to look for a retention gap
  (#2066).** Before each batch of an OTel or audit export or a webhook, and
  every second while a sink asked for a retry, the follower listed and
  sorted every retained segment only to learn the oldest one. It now looks
  up the oldest segment its last listing found, and lists the log again
  only when retention deleted that segment or the cursor is before it.
  Retention gaps are reported as before.

- **A page from an old cursor no longer opens every segment after it
  (#2064).** A page of `GET /v1/events`, of a stream (`/v1/events/stream`,
  `/v1/events/ws`, `kronik events tail`) and each batch of an OTel or audit
  export or a webhook opened and held every retained segment from its
  cursor to the applied head, and a follower without a resume point every
  retained segment, though it reads at most 256 records, 64 or its batch.
  The next page opened them all again, so catching up on a backlog opened
  the remaining log once per page, with as many file descriptors held. A
  page now opens only the segments its records can lie in and closes them
  when it returns. See
  [ADR 0176](docs/adr/0176-lists-ask-every-shard.md).

- **A replay stops when the branch's `state.db` cannot be read (#2063).**
  A fork, a proposal, a promote and `kronik upgrade check` read the erasure
  and rebase floors from `state.db` to keep a replay off a snapshot that
  still holds an erased subject's rows, or one between a rebase's base and
  its switch. A missing, damaged or busy `state.db` counted as no erasure
  and no rebase, so they could start from such a snapshot. When the branch
  has a snapshot, a `state.db` that cannot be read now stops them with the
  read error, and a promote that meets it no longer marks the proposal
  stale. A data directory without a snapshot, such as a cluster member
  before its first start, is checked as before.

- **A percent escape is `%` and two hex digits (#2061).** Decoding read the
  two characters after `%` as a number, which may carry a sign, so `%+A` in
  an API or gateway path segment, a query value or an OTLP or webhook header
  value decoded to a newline instead of being refused. Such an escape, and
  `%-0`, `% A` or any other pair that is not two of `0-9`, `a-f` and `A-F`,
  is now refused as a malformed escape already was: `400 BAD_REQUEST` from
  the API and the gateway, and a configuration error for a header value.

- **A local OCI layout pinned by digest may have `:` in its path (#2062).**
  `kronik foreign add --image oci-layout:<dir>@sha256:<digest>` split a
  `<dir>` such as `/srv/images:cache/echo` at its first `:`, as if
  `cache/echo` were a ref name, and the daemon refused the add as a ref
  name and a digest together; the CLI made the wrong directory absolute.
  With a digest, everything before `@sha256:` is now the directory, as the
  design says, in the CLI and the daemon alike. Without a digest the first
  `:` still starts the ref name.

- **An RFC 3339 time must be a real date, second and offset (#2060).**
  `fork create --at` (`POST /v1/forks`) and the `deletion_time` of an
  OpenBao KV v2 version took a day up to 31 in every month and moved it
  into the next one, so `2026-02-30T00:00:00Z` meant 2 March. They took
  second 60 on any minute, an offset of one digit such as `+0:0`, and a
  sign before a number such as `2026-+1-01`. A day now has to exist in its
  month and year (`2024-02-29` does, `2025-02-29` does not), each field is
  its exact number of digits, and second 60 is a leap second, taken only as
  the last second of a month in UTC and read as that second's last
  millisecond, as contract literals already are. Anything else is refused,
  as other RFC 3339 times were.

- **A fetch's `Host` header must name its URL's authority (#2058).** The gate
  checked the capability against the URL's host and connected there, but sent
  a guest's `Host` header as given, so an actor granted `http:shared.example`
  could reach any virtual host behind a proxy or listener at that address.
  A `Host` header that names another host or port than the URL, a second
  `Host` header, or one holding a secret is now denied `HTTP_HOST_REFUSED`
  before anything is sent; a fork without a recording denies it in the same
  words. A `Host` header naming the URL's host and port, in any letter case
  and with or without the scheme's default port, is still sent.

- **An HTTP effect is framed by its body, not by the actor's headers
  (#2059).** Kronik sent an actor's `Content-Length` with an inline request
  body, and its `Transfer-Encoding`, `Connection`, `TE`, `Trailer`,
  `Upgrade` and other hop-by-hop headers with any body (`wasi:http` already
  refused some of them). A mismatched `Content-Length` or
  `Transfer-Encoding` could truncate the request, hang the upstream, or let
  a proxy in front of it read a second, smuggled request. The host now drops
  an actor's `Content-Length`, `Transfer-Encoding`, `Connection`,
  `Keep-Alive`, `TE`, `Trailer`, `Upgrade` and `Proxy-*` headers and frames
  every request from its actual body.

- **A diff hides bodies and URL queries from a caller without `pii:read`
  (#2057).** `GET /v1/forks/{name}/diff`, `GET /v1/proposals/{id}/diff`
  (JSON and Markdown, so `kronik diff show` and MCP `get_diff`) and
  `POST /v1/policy/test` redacted only credential headers for a token
  without `pii:read`, the default agent token's case. The query string of an
  effect's URL, a body without a subject and the keys of a JSON body showed
  as recorded, and a rule of the caller's own could probe them. Such a
  caller now gets `[redacted]` for every body value of a response, a
  connection frame and an HTTP effect, other than a blob's reference and a
  subject's redacted value, for each key and index of a JSON body's path,
  and for the user info, query and fragment of an effect's URL. A token
  with `pii:read` sees the diff as before.

- **A turn builds its secret matchers once, not once per effect or frame
  (#2053).** Each fetch, a streamed fetch twice, and each call built the
  matcher of the secrets the turn had revealed or used, and each `send-now`
  frame, the turn's logs and its output built its output matcher, which
  also finds Kronik credentials. A fork turn built one for each fetch and
  call. A build costs more the more secrets the turn holds, 0.4 ms for one
  and 7 to 9 ms for a hundred. A turn now builds each matcher once, and
  again only after it reveals or uses another secret: a connection turn
  that sends 100 frames builds one output matcher, not 101. What a turn
  records, sends and logs is the same. See
  [performance](docs/perf.md#a-secret-matcher-per-effect-and-frame-of-a-turn-issue-2053).

- **Compaction deletes resolved orphans that are past retention (#2054).**
  Every failed call whose callee committed left a row in `state.db`'s
  `orphans` table for the life of the node, also once its compensation
  resolved it, so a node where calls fail often grew every snapshot and
  every state hash with them. Compaction now deletes the orphans resolved
  below the log's first retained LSN, and a start does too after its replay,
  so a state rebuilt from a snapshot holds the same rows. An unresolved
  orphan stays whatever its age. `kronik history --orphans --all` lists a
  resolved orphan until retention deletes the segment that holds the turn
  that resolved it.

- **Shard leadership follows the load (M17, #2002).** A cluster's members
  now even out what their shards carry, not only how many each leads. A
  shard's load is the log records it committed in the last 60 seconds, and a
  member's is the sum over the shards it leads. A shard that commits a record
  a second or more stays with its leader while its preferred member would
  carry more with it, and the most loaded member hands one such shard a
  second to a voter that carries over 10 % less. A member that joins gets
  shards on its own until the members are within 20 % of each other; an idle
  cluster keeps the placement it had. The new gauge
  `kronik_cluster_member_load` shows each member's load, and
  `scripts/cluster-balance.py` checks a join and a leave under uneven work.
  `kronik cluster status` is unchanged ([ADR 0206](docs/adr/0206-balance-leadership-by-committed-records.md)).

- **SQL end of a turn that reveals a new secret reads each table once per
  value (#2051).** The first write that presents a secret value replaces
  it in every cell of the actor's SQL database. That scan ran two
  statements per column and value, each a full read of the table: 16 reads
  of a table of 8 columns for one secret, and the turn waited for all of
  them. It now reads each table once per value to find the columns that
  hold it, and runs only their statements. On a table of 200,000 rows, a
  turn that revealed one new secret took 111 ms instead of 360 ms, and one
  that revealed five 0.55 s instead of 1.8 s. The replaced cells and the
  recorded changeset are byte for byte the same as before.

- **A trace of a turn in a large causal tree reads a bounded part of it
  (#2052).** `GET /v1/turns/{id}/trace`, behind `kronik trace`, MCP
  `trace_turn` and the admin UI's turn view, read every turn of the tree
  before it cut the answer to 1000 descendants, so a turn of an actor that
  reschedules a timer, whose tree grows by a turn a tick, took seconds to
  open. A trace now reads at most the 2000 turns of its tree nearest it in
  the log and the root input. A tree within that bound answers as before.
  The answer's new `truncated_by` names each bound that cut it:
  `descendants` for more than 1000 descendants, `turns` for a tree larger
  than the trace reads; `kronik trace` and the admin UI say which.

- **Every size takes both `512Mi` and `512MiB` (#2050).** `kronik limits
  set` and `kronik foreign add --memory` now also accept `B`, `KiB`,
  `MiB`, `GiB` and `TiB`, as `kronik.toml` writes sizes, and
  `kronik.toml` and `kronik serve --disk-reserve` now also accept `Ki`,
  `Mi`, `Gi` and `Ti`. A size copied between the file and a flag no
  longer fails in one direction. Both read the binary units from one
  table; the flags still also take plain bytes and `k`, `M`, `G` and `T`.

- **The admin UI's page title names the proposal, turn or dead letter
  (#2047).** `#proposals/p-0123456789ab` is titled `Kronik · Proposals ·
  p-0123456789ab` and `#turn/main:12` `Kronik · Turn & causal tree ·
  main:12`, so tabs, history entries and screen-reader window announcements
  for different items no longer read the same. A view without an id keeps
  its title, such as `Kronik · Proposals`.

- **The admin UI's Approve and Resend buttons say when a click commits
  (#2046).** With Dry run unchecked, Approve is named `Approve p-…: record
  my approval` and Resend `Resend <id>: production effects may run`, as
  Promote already names the proposal and says production will change. A
  keyboard or screen-reader user no longer hears the dry run's name on a
  button that records an approval or resends an input.

- **A cluster's members book stops growing with its configuration history
  (#2039).** Shard 0's leader kept every deployment, grant, limit, policy,
  secret link, privacy mode and published secret version in
  `<data>/cluster/members` for the life of the cluster. Each change rewrote
  the whole file, and every follower downloaded it with shard 0's snapshot
  listing every 15 s. Once a configuration barrier shows that every shard's
  log holds an epoch, the book now drops the records of that epoch and
  before. It keeps only the latest deployment of each kind, which a
  follower's gateway needs to refuse SSE routes. A cluster that publishes a
  secret every hour keeps a book of constant size. An existing book shrinks
  at the next barrier.

- **Place shard voters across failure zones (M17, #1998).** `kronik cluster
  init` and `join` accept `--zone`. With at least three distinct labeled
  zones, each shard converges to three voters in three different zones.
  Other members still replicate the shard as learners. With fewer zones
  all members remain eligible to vote. `cluster status` warns about
  insufficient zones and unconfirmed placement on stderr unless `--json`
  is set. Unlabeled clusters keep the previous voting policy.

- **Security: Wasmtime 50.0.5 (#2023).** Existing data needs a passing
  `kronik upgrade check` with the new binary before startup. The patch fixes
  three advisories without changing the engine settings or ignoring any
  advisory. None was found to reach the daemon, by RUSTSEC-2026 identifier:
  - **0691:** A guest could abort the host when `max_wasm_stack` is more than
    about half of `async_stack_size`. Kronik runs guests on async fibers with
    Wasmtime's defaults, 512 KiB and 2 MiB, which are not affected.
  - **0692:** Only the Winch compiler is affected. Kronik compiles with
    Cranelift and does not build Winch.
  - **0693:** Only references to garbage-collected objects are affected.
    Kronik does not build that feature.

  The fix for 0691 changes one limit that a guest can see. When a host call's
  result is copied into the guest, the guest's allocator now has what is left
  of the turn's 512 KiB of native stack, not another 512 KiB. A recorded turn
  that needed more than that fails its replay, and the upgrade check reports
  it when the turn is in its window.

- **The admin UI shows which proposals still need approval (#2044).** A
  promoted, stale or rejected proposal shows its diff and a notice instead
  of Approve and Promote. Approve appears only when policy requires it and
  the current diff has no approval.

- **A shard stays on a working leader after a failed start (#2037).** If a
  member cannot start the node of a shard above 0, it logs the failure and
  keeps following that shard instead of repeatedly taking it back. It can
  lead the shard again after a restart. A start that the shard's engine
  check refuses is not such a failure (#2001).

- **`kronik cluster join` no longer waits indefinitely for a leader
  (#2038).** If shard 0 has no leader ready to add the member, the command
  reports the wait and fails after about three minutes with `UNAVAILABLE`
  and a retry hint. It still follows redirects to a new leader immediately.

- **Every shard of a cluster needs its own engine check (M19, #2001).** On a
  member of a cluster of several shards, `kronik upgrade check` now replays
  the member's copy of every shard and writes one report for each
  (`<data-dir>/shards/<shard>/upgrade/<engine>.json` above shard 0). It
  exits 0 only when no shard has a verified difference; `--json` has each
  shard's report in `shards`. Before, it replayed shard 0 only, and a
  member with another binary ran the other shards' turns without a check or
  a record. Now a shard's node starts on another engine's history only with
  that shard's passing report, and writes `EngineUpgrade` into that shard's
  log first. A member without the report logs `ENGINE_VERSION_MISMATCH`
  with the shard, gives the shard up and keeps its other shards; it takes
  the report without a restart once the check has written it. A shard's
  replay is of its own log: messages and calls from other shards are
  replayed from their recordings, which the check of shard 0 used to report
  as a behavior change on a cluster with such traffic. The report gains
  `shard` and `checked_through_hash`, and the start refuses a report of
  another shard or another log, also on a single node. A report allows one
  change of engines: the start refuses it once the log holds an engine
  change after the record it replayed through, so a report that is left
  from an earlier change cannot be used again. See [Cluster
  members](docs/guides/operations.md#cluster-members) and
  [ADR 0203](docs/adr/0203-each-shard-admits-an-engine-on-its-own-check.md).

- **`kronik node drain` moves all leadership off a cluster member before its
  maintenance (M17, #1999).** `kronik node drain <MEMBER_ID> --reason
  <REASON>` hands every shard the member leads to another member, shard 0
  last, and succeeds once it leads none. The member keeps its id, its data
  and its vote, and gets no shard back until the same command with `--end`,
  however often it restarts. `--dry-run` shows what would move, and `--json`
  prints the result as an object. A drain that would leave a shard with
  nobody to take it over is refused with `UNAVAILABLE` and writes nothing: the
  error names the shards and what is wrong with each other member. `kronik
  cluster status` shows `drained` for each member, and `kronik audit` has the
  records as `node.drain` and `node.drain.end`. Every member must run a
  version that knows drains. See [Maintenance of one
  member](docs/guides/operations.md#maintenance-of-one-member) and
  [ADR 0201](docs/adr/0201-drain-a-member-for-maintenance.md).

- **A busy shard is handed over at once, without an election (#1999).** A
  leader that handed its shard to another member stopped at its next append,
  often before that member had the end of the log. The shard then waited for
  an election, and a handover that failed cost the leader its node, or on
  shard 0 its process. Members therefore waited for a moment with no append on
  its way, which took ten seconds at 330 turns a second. The next append now
  waits for the handover, for a second at most, and goes on if it fails. A
  member that did not take a shard over is not asked again for ten seconds.
  `kronik cluster leave` and the moves of shards to their preferred members
  gain from this as well. See
  [ADR 0168](docs/adr/0168-raft-of-our-own-on-kroniks-log.md).

- **A message that had not begun when its shard's leader lost the shard is no
  longer reported as one that may have run (#2029).** When a shard's leader
  stops with a `kronik send` from another shard still in its queue, the
  message goes to the next leader (#1427). In the moment between the loss of
  the shard and that stop, or while the message waited for a code switch, for
  another actor's turn to end or for room in the blob store, the command could
  still answer that the message may have run, or that its request was revoked,
  and the message was not sent again. It now goes to the next leader in these
  cases too, also when the leader's node failed, and runs there once. A
  message whose token was revoked is still refused, and a turn that had begun
  still gets the answer that it may have run. It now gets that answer as well
  when its record waited for the log, instead of that its request was revoked,
  and when it met a full blob store after an effect, instead of the advice to
  free space and retry. As before, a sender on another member than the old
  leader can give the request up before the answer arrives. See
  [ADR 0173](docs/adr/0173-inputs-for-another-shard-wait-for-their-turns.md).

- **A deploy on a busy cluster no longer stops shard 0's leader (#1993).**
  The member that leads another shard copies each deployment and compiles
  its code, and it did so on a thread that also runs its Raft groups. When
  the compile took longer than an election timeout (one second), as it can
  on a loaded machine, shard 0's leader could stop hearing from that member.
  Without its majority it gave up the shard and restarted, and the deploy
  got no answer. The compile now runs on a thread of its own.

- **A former leader of shard 0 no longer gets a request run on another shard
  (#1995).** When the member that led shard 0 was paused or cut off and
  another member took over, it could still forward a send or a resend that it
  had admitted through an open connection, such as a fleet controller's, and
  a shard with another leader ran it. The request now carries the sender's
  term of shard 0, and a shard's leader that knows a later term refuses it
  with `NOT_LEADER` before it is queued. A member of an earlier version does
  not send or check the term. The operations guide now says what a fleet
  enrollment does when another member takes shard 0: the new leader admits
  nothing and says why, and `kronik fleet revoke` and a fresh `kronik fleet
  enroll` there restore control. See
  [`[fleet]`](docs/guides/operations.md#fleet) and
  [ADR 0186](docs/adr/0186-a-shard-checks-a-forwarded-operators-token.md).

- **A webhook reports the events of shard 0 that retention deleted before a
  new leader could send them (#1996).** The webhooks' cursors are each
  member's own. When another member took shard 0 over, its stream of shard 0
  started at the oldest record its log kept. An event that the old leader had
  not got acknowledged, and that retention had deleted since, was skipped
  with no gap, so the status read as if it had been delivered. The streams of
  the other shards already reported theirs. On a cluster, shard 0's stream
  now shows the gap too, in `kronik events webhooks status` and as an
  `audit.gap` line. So does a webhook added to a cluster whose shard 0 log
  no longer reaches back to its start. The operations guide now says what a
  new leader sends, repeats and cannot send: see
  [event webhooks](docs/guides/operations.md#events).

- **A webhook no longer stops at an unchanged event when the secret
  inventory is refreshed before its first delivery (#1994).** An event that
  was prepared but not yet saved was prepared again after a rebuild of the
  secret inventory or a configuration change, with a new signature timestamp.
  The stream took that for a changed disclosure: it showed
  `disclosure_conflict`, sent nothing and waited for a replay or a restart.
  It could also stop that way on a full disk, and stayed stopped after there
  was room again. It now sends the event with the new timestamp. An event
  whose content changed still stops the stream, and a retry still sends the
  same bytes, timestamp and signature. See
  [ADR 0106](docs/adr/0106-operational-events.md).

- **A rollback via replay holds requests for at most `rebase.max_pause`,
  also after many short turns (#1992).** The switch of `kronik rollback
  --by-replay` gives up when its last catch-up does not fit in `[rebase]
  max_pause`, but the replay of turns that use little CPU and wait for
  nothing never let that deadline pass. Every request waited until the whole
  round was done: 0.6 to 1.4 s with a `max_pause` of 150 ms and some hundred
  turns in the round. The replay now gives way before each turn, so the node
  takes requests again at the deadline, and promote fails with
  `PROPOSAL_STALE` as before. See
  [ADR 0018](docs/adr/0018-rebase-switch-pause.md).

- **A token store that another user could have written is refused
  (#1905).** The daemon accepts every API token whose hash is in
  `keys/tokens.db`, and opened that file by path whoever had put it there.
  A root service whose data directory belonged to another user, such as a
  directory an operator had made before the install, took a store of that
  user's, and with it an `admin` token they had made themselves. `kronik
  serve` now stops with `BAD_REQUEST`, and names the path, its owner and its
  mode, when the data directory or `keys/` belongs to another user than the
  one it runs as, or when `tokens.db` is another user's, a link, or has any
  permission for the group or others. `otel.key` has to meet the same rule.
  So a root daemon no longer starts on a directory of another user, such as
  a bind mount, until it is given to root, and a start no longer corrects
  the mode of `tokens.db`: `chmod 600` one that a copy or a backup gave a
  wider mode. `kronik serve --init --root` gives an existing data directory
  to root, and stops while anything directly in it belongs to another user.
  `kronik doctor` reports the owner as `data_dir`. See
  [who owns the data directory](docs/guides/security.md#who-owns-the-data-directory).

- **`kronik restore` refuses a log with a gap (#1989).** It did not compare
  a segment with the one before it. A bucket that had lost a segment in the
  middle of its log restored with exit 0, with `--force` also over a data
  directory that worked, and only the next `kronik serve` stopped, with
  `STORAGE_CORRUPT: segment 23 starts at lsn 23, expected 17`. With the gap
  before the snapshot the node did start, but it answered reads with
  `SECRET_UNAVAILABLE` and could take no snapshot. Restore now names both
  LSNs and writes nothing. It also refuses segments that overlap, which a
  change of shard 0's leader can leave in a cluster's bucket. See
  [what to do about it](docs/guides/operations.md#shipping-to-object-storage).

- **One client cannot fill the pending sign-ins and keep everyone else
  out of the admin UI (#1961).** `GET /v1/auth/login` needs no credential,
  and each request kept a sign-in pending for five minutes. Once 256 were
  pending, every further sign-in was sent to `/ui/?sign_in=refused`, so a
  client that sent 256 requests, even over one keep-alive connection, kept
  every operator from signing in for as long as it went on. Bearer tokens
  were not affected. A sign-in that finds all 256 in use now replaces the
  oldest pending one of the client address (an IPv4 address, or an IPv6
  /64) that holds the most: a client that floods the endpoint replaces its
  own sign-ins, and another address still signs in. Clients behind one NAT
  or proxy count as one address. See
  [the security model](docs/guides/security.md#api-access).

- **`kronik cluster token` takes a `--ttl-minutes` of 1 to 525600, a year
  (#1955).** The option had no range. `--ttl-minutes 0` printed a token
  that had already expired and exited 0, so the mistake showed only when
  `cluster join` refused the token. A value too large for the expiry
  wrapped to an unintended one, or panicked in a debug build:
  `--ttl-minutes 307445734561826` gave a token valid for 8 seconds. Any
  other value is now an invalid argument (exit 2), and no token is
  printed; `--ttl-minutes 0` says `0 is not in 1..=525600`. See
  [kronik cluster token](docs/reference/cli.md#kronik-cluster-token).

- **The admin UI names the sections it moves focus to, and its lists say
  when they load and what they loaded (#1954).** Paging the actor or
  dead-letter list and choosing an actor or a dead letter moved keyboard
  focus to a section with no accessible name, which assistive technology
  could only read out as all of its text. Each section of a view, apart
  from the state changes of a proposal's diff, is now a region named by
  its heading, such as "Actors" or "Dead letter" and the letter's id,
  and is listed among the page's landmarks. A filter, Next and First
  replaced their list without a word: the list is now marked busy while
  it loads, and the status line then says what was loaded, such as
  "Loaded 50 actors." or "Loaded 1 dead letters.", or "No further
  actors." or "No further dead letters." when a further page comes back
  empty. A view's first load and the reload after a resend leave the
  status line as before.

- **A fork turn and its trace read only their own records (#1950).**
  `GET /v1/turns/{fork}:{lsn}`, behind `kronik trace` and MCP `trace_turn`
  for a fork's turns, read the whole log segment that holds the turn, and
  its trace then read and decoded every record of the fork's log to find
  one causal tree; an isolated turn's trace read and parsed all of the
  fork's `isolated.jsonl`. With 100,000 turns in a fork, a turn read
  32.5 MB and took 11 to 14 ms, and a trace read 65 MB and took 102 to
  106 ms. A fork now keeps an index beside each file (ADR 0200):
  `log/turns.db`, each turn's position and causal root, and `isolated.idx`,
  where each isolated tree's lines are. A turn reads its own record, 343
  bytes in 0.17 ms, and a trace its tree's, 1,711 bytes in 0.3 ms for 4
  turns, however long the fork. A file without an index that matches it,
  such as a fork log written before this change or one appended past its
  index by a crash, is read as before until a new replay rewrites it. Each
  write to a fork's log also commits the index, about 1 to 2 ms, and the
  index takes about 100 bytes a turn.

- **The gateway's last-resort answer and the event streams' error frames
  are the stable error JSON (#1952).** When hyper refused a response the
  gateway built, such as one with a header that an older binary committed,
  the client got a 500 whose body was written by hand: no `content-type`,
  no `hint` or `docs`, and a message that named the fault. That answer now
  comes from the gateway's error helper: `content-type: application/json`,
  `{"error":{"code","message","hint","docs"}}` with `INTERNAL`'s generic
  message, and the fault in the daemon's log, as for any other failure
  inside Kronik. The `event: error` frame of `GET /v1/events/stream` and
  the error message of `GET /v1/events/ws` lacked `docs`; they are built
  from the same error type now, with the code, message and hint they had.

- **`kronik blobs get` reads a part of a blob once and builds no matcher
  per download (#1949).** `GET /v1/blobs/{hash}/content` answers with the
  exact `Content-Length` of the blob as the secret output matcher scrubs
  it. It counted that length by reading, checking and scrubbing every frame
  of the blob, then read the frames again to send them, even for a part
  named by `offset` and `len`, and each pass built the matcher from the
  whole secret inventory. With 100 secrets, 64 KiB at the start of a
  100 MiB blob read 1,602 frames and took 1 s. The counting pass now stops
  at the frame that completes the part and keeps a part of up to 1 MiB,
  which is sent without a second pass, and both passes share the matcher
  the node keeps for its inventory: that part reads 2 frames and takes
  2 ms, and 64 KiB at the end reads each frame once, not twice. A larger
  part, a whole blob over 1 MiB among them, is still read again as it is
  sent, so the length stays exact and a frame that fails then still cuts
  the transfer short. Every frame a part needs is still checked, but a
  damaged frame past those no longer fails it.

- **`kronik audit show` pages start where the last page stopped
  (#1948).** `GET /v1/audit` read a page from its `from` LSN by scanning
  the segment that holds it from the start: every record before `from` was
  read again and its CRC checked, so paging through a segment read its
  prefix again for every page. In a 63 MiB segment, the page after one that
  stopped 90% in took 81 to 89 ms, and all 552 pages 28 s. The API now
  keeps the position of the record after the last one each of the 16 most
  recent pages read. A page that starts at one of those LSNs, a page's
  `next` or the LSN after its `applied_lsn`, reads the segment's header
  and then only its own records, each still CRC-checked: that page now
  takes 6 ms, and the 552 pages 3.7 s. A reseal that rewrites a segment
  drops the positions, and bytes at a position that are not its record
  are not trusted: the segment is then read from its start, as a page from
  any other LSN is. The pages and the errors are the same as before.

- **`kronik history` and `kronik trace` open each log segment once, not
  once per turn (#1947).** `GET /v1/actors/{kind}/{key}/history` and
  `GET /v1/turns/{id}/trace` read each turn at the position `state.db`
  gives it, and every read opened the turn's segment and made three more
  trips to the blocking pool: the entry's envelope, the file's length and
  the body. A page of 100 turns made 400, and a history filtered to one
  connection, which reads up to 5,000 turns, made 20,000. A request now
  keeps the segment it read last open for the next turn: one open and one
  length per segment, then two reads per turn. A trace reads the turns in
  its turn's segment first, then the rest in log order. A held segment that
  does not have the turn where `state.db` says, because the writer appended
  it since or a reseal replaced the file, is opened again, so the turns
  and the errors are the same as before.

- **The start and `kronik upgrade check` no longer take an unreadable
  `state.db` applied LSN as 0 (#1946).** Before the store opens, the start
  reads the applied LSN in `state.db` to ask whether the log still reaches
  the databases, and `kronik upgrade check` asks the same. A missing or
  damaged `meta` row, a file that is not a database, or any other failed
  read was taken as LSN 0. With a log from LSN 1 the check passed, and the
  start put the row back at 0 and replayed the log over the existing
  state: that failed with a constraint error and left the damage hidden
  from every later check. With a compacted log, both chose the newest
  snapshot, and the start installed it over `state.db`. Both now stop with
  `STORAGE_CORRUPT` and leave the directory as it is. A `state.db` that a
  crash left before its schema was complete holds nothing and still reads
  as 0, so the start rebuilds it as before.

- **A blob header whose size overflows the file length is corrupt
  (#1945).** A blob file's header could name a size so large that the
  file length and frame offsets computed from it did not fit in 64 bits.
  A debug build panicked, and a release build wrapped the length, so a
  crafted header whose wrapped length matched its file passed the length
  check: a reader opened the file, an import copied it into the target
  space, and a claim of an existing object took it. Such a header no
  longer decodes: it is `STORAGE_CORRUPT`, like one whose CRC fails,
  before any length or frame offset is computed from it. No file the
  blob store wrote is affected.

- **A reply whose content type the gateway could not send fails the turn
  (#1944).** The gateway answers an HTTP request with a reply as 200 with
  the reply's content type as its `content-type` header, but the runtime
  checked only the reply's body and blobs. A content type with a newline,
  or another control character than a tab, committed the turn with its
  state writes, messages and timers, and the client then got a 500
  `INTERNAL` without the turn id. The runtime now checks the content type
  before the turn is recorded, as it does a response's headers (#1576), and
  fails the turn with `TURN_FAILED`; nothing it buffered is kept. A reply
  to any input is checked, so a reply to a message or a call cannot pass
  such a value on either. A valid content type is unchanged.

- **The API's listeners bound the request bodies they hold at once, and a
  GET or HEAD no longer buffers a body (#1942).** Every buffered request
  read its body, up to 64 MiB, before it was routed, and no listener
  bounded the bodies it held: the TCP API and the TLS admin listener capped
  their connections (up to 256), and the Unix socket not even those. So a
  caller with any token, even one with only `read`, could make the TCP API
  hold 64 MiB for each connection it allows, and a GET or HEAD buffered a
  body that no route reads. Each listener now holds
  at most 256 MiB of request bodies at once, those it is reading or
  handling: a declared `Content-Length` counts before any of the body is
  read and a chunked body's chunks as they arrive, and a body that does not
  fit is refused with `UNAVAILABLE` (503) before it is buffered. A GET or
  HEAD with a body is refused with `PAYLOAD_TOO_LARGE` (413), unless its
  route streams the answer (events and blob content) and leaves the body
  unread, and so is a body whose `Content-Length` is over 64 MiB, now
  before any of it is read.
  See [ADR 0199](docs/adr/0199-request-body-budget.md) and
  [API access](docs/guides/security.md#api-access).

- **Retention deletes a snapshot that the log no longer continues, and one
  from before an erasure once a snapshot after the erasure exists, however
  few are kept (#1941).** Retention kept the newest `[retention]
  snapshots_kept` (48 by default) counted over every snapshot. A snapshot
  from before an erasure, which still holds the erased subject's rows,
  stayed while it was among them if the erasure's own job had not deleted
  it, and a snapshot behind the compacted log, from which nothing can
  start, used the disk for as long. The newest `snapshots_kept` now count
  only the snapshots the log continues and, once one after an erasure
  exists, those after it. Until then the snapshots from before the erasure
  stay, as the erasure's job keeps them: a start can still install one and
  replay the erasure. The window's base, compaction and the snapshots a
  follower copies are unchanged. See
  [Snapshots and retention](docs/guides/operations.md#snapshots-and-retention).

- **The admin UI keeps a resend completed when the list reload after it fails
  (#1940).** A real resend that succeeds reloads the Dead letters list. When
  that reload failed while the letter was still open, the page contradicted
  the result it had just shown: an HTTP error made the status line say
  "Operation failed", a closed connection said the resend **may have been
  sent**, and Refresh during the reload said that the resend failed, with the
  browser's cancellation message as the error. The reload's failure is now
  reported as its own: its error is shown and takes focus, and the result, the
  note under the button and the status line still say that the resend
  completed. A reload that Refresh cancels shows no error. See
  [[oidc] and the embedded UI](docs/guides/operations.md#oidc-and-the-embedded-ui).

- **The admin UI says a real mutation "may have been sent" when its success
  answer cannot be read (#1939).** A real approve, promote or resend answered
  with a 2xx status and a body that is not JSON, such as a proxy's page or a
  body cut short, was reported as a plain failure, "The API returned an
  invalid JSON response", and its button was enabled again, although the
  server may have made the change: a second click or Enter could repeat it.
  It is now reported like an answer the connection lost (#1909): the status
  line and the error say the change **may have been sent** and name the view
  to refresh, and the form is not offered again until that view is
  refreshed. A dry run keeps its error and its retry. See
  [[oidc] and the embedded UI](docs/guides/operations.md#oidc-and-the-embedded-ui).

- **Audit scrubbing and metrics build the secret-scrub matcher once per
  secrets publication, not once per record or field (#1938).** A page of
  `GET /v1/audit` (`kronik audit show`) built an output matcher from the
  whole retained inventory for every record it held, an audit event built
  one for its reason, its target and each detail field, a mutation one for
  its audit reason, and so did every `/metrics` scrape and OTLP metrics
  push. Building one costs more the more secrets are retained. They now
  share the matcher the node keeps for its certified inventory while the
  publication is unchanged (#1914). What a page, an audit record and a
  scrape hold is the same, and so is the withholding while the inventory
  cannot be loaded. See
  [performance](docs/perf.md#a-secret-scrub-matcher-per-audit-record-and-field-issue-1938).

- **An audit export that died starts again (#1935).** The trace exporter
  and the event webhooks ran under a supervisor, but the audit export did
  not: if its follower died (a bug), its cursor and the retention hold it
  keeps stayed where they were until the daemon was restarted. It now runs
  under the same supervisor: after a backoff it starts again from its saved
  cursor, with last error `panic`, on a sink built from the same target. A
  file writer latched as `storage_sync` stays latched, and a deliberate stop
  leaves no follower running. As for traces, each start first rewrites
  `export.json`: while it cannot be written, the audit export waits with
  last error `cursor_save` instead of sending a first batch it could not
  acknowledge, and `kronik doctor` still warns once that wait has held
  retention longer than `[retention] history`. See
  [the audit log](docs/guides/operations.md#the-audit-log).

- **`kronik doctor` sees an export that cannot save its cursor (#1935).**
  The trace exporter rewrites `export.json` before it starts, and waits with
  last error `cursor_save` while it cannot. Its stall counted only from the
  start of the follower that reads the log, so while it waited,
  `kronik export status --json` had no `stalled_ms` and `kronik doctor`
  reported the export streams as delivering. The stall now counts from the
  stream's start.

- **A watch never rolls back a later deployment of the same code (#1934).**
  A watch's rollback checked, under the deploy lock, only that the watched
  kinds still ran the watched code. A later deployment of them that put
  the same code back (another build, then the watched one again) and
  landed between the watch's read of the log and its rollback passed that
  check, and the watch rolled it back. The rollback now also requires the
  watched deployment to still be the last one of each of its kinds;
  otherwise nothing is rolled back and the watch ends `superseded`. A
  later deployment that names only other kinds leaves the watch running.
  Promote and `kronik rollback` are unchanged. See the
  [amendment to ADR 0024](docs/adr/0024-watch-guards.md#amendment-2026-12-16-the-rollback-pins-the-watched-deployment-1934).

- **A `Retry-After` date is honoured (#1933).** A collector, an audit
  webhook or an event webhook that answered with `Retry-After` as an
  HTTP-date was retried on the ordinary backoff, from one second up,
  however much later it asked: only a number of seconds was read. The date
  is now read in the three forms RFC 9110 allows and counted from the
  node's clock. A date already past keeps the ordinary backoff, and a wait
  is still cut to an hour. See the
  [amendment to ADR 0081](docs/adr/0081-otlp-over-http-without-otel-crates.md#amendment-2026-12-16-dated-retry-after-1933).

- **`headers_env` values are percent-decoded (#1933).** `[otel]
  headers_env` and `[audit] headers_env` take headers as
  `OTEL_EXPORTER_OTLP_HEADERS` writes them, but each value was sent as
  written: `x-example=a%2Cb` arrived as `a%2Cb`, not `a,b`, so no value
  could hold a comma. The value is now percent-decoded after the pairs are
  split, as the OpenTelemetry specification has it: `%2C` is a comma, `%25`
  a `%`, and `+` stays a plus. **A literal `%` in a value must now be
  written `%25`.** A value with a malformed escape, bytes that are not
  UTF-8, or a decoded CR or LF stops `kronik serve` with an error that
  names the variable and the pair's position, never the value. See
  [[otel]](docs/guides/operations.md#otel) and the
  [amendment to ADR 0081](docs/adr/0081-otlp-over-http-without-otel-crates.md#amendment-2026-12-16-encoded-header-values-1933).

- **The daemon checks the privacy keystore once a second, not before every
  cached key (#1915).** Each value a node sealed or opened checked the
  custody of `keys/keystore.db` and read its revision with three SQLite
  statements before it used a cached key, under the keystore's lock. The
  node's sealer and those of a cluster member's shard nodes now check at
  most once a second and answer from their cache in between: an open of a
  sealed value took about 25 µs and 15 system calls on a four-vCPU machine,
  and takes about 1.9 µs and none. An erasure, a rotation or a new key
  through the daemon, and a new keystore copy on a shard node, are still
  seen at once. A keystore file replaced, or written by another process, is
  seen within the second. A full key cache (4,096 keys) now drops its least
  recently used key instead of every key. See
  [ADR 0198](docs/adr/0198-check-the-keystore-once-a-second.md) and
  [performance](docs/perf.md#a-keystore-check-per-sealed-value-issue-1915).

- **A failed `kronik init` or `kronik build` prints its `--json` error as the
  other commands print theirs (#1931).** The two printed the error object
  through a JSON value, which sorts its members, so it read `code`, `docs`,
  `hint`, `message`; the errors the CLI reports itself for its other
  commands read `code`, `message`, `hint`, `docs`, the order of the
  [error catalog](docs/errors.md). `init` and `build` now go through the
  same error reporter and print that order. The members and their values,
  the exit code and the streams are unchanged: the JSON on stdout, the human
  form on stderr. An error the daemon answers is still printed as the daemon
  sent it.

- **An empty `[fleet] scopes` is refused with the message of its section
  (#1917).** `scopes = []` was answered with "a token needs at least one
  scope", a message about tokens that names neither the section nor the
  key: `[fleet]` had its own message for the case, which no configuration
  could reach. It is now "[fleet] scopes must explicitly allow at least
  one ordinary API scope". See
  [[fleet]](docs/guides/operations.md#fleet).

- **An event page, a webhook and the admin API build the secret-scrub
  matcher once per secrets publication, not once per item (#1914).** Every
  record of a page of `GET /v1/events` or of a stream, every webhook
  delivery and every scrubbed answer of the admin API built its own output
  matcher from the whole retained inventory, and building it costs more the
  more secrets are retained. A page now shares one matcher across its
  records, and the node keeps one matcher for its certified inventory,
  which a webhook and the API reuse for as long as the publication is
  unchanged. What a page, a delivery or a response shows is the same. See
  [performance](docs/perf.md#a-secret-scrub-matcher-per-item-issue-1914).

- **The admin UI's actor history no longer stays on "Loading turns…"
  (#1913).** When the request for an actor's turns failed, as it does while
  the daemon restarts, the history section kept "Loading turns…" until the
  operator left the view, and a load that succeeded afterwards left the
  error of the failure above the turns. A failed load now puts back the
  turns that were on screen, or the prompt to select an actor, with a note
  and a **Retry loading turns** button, and a load that succeeds hides the
  error of the one that failed. While the turns load, the section is marked
  busy and the status line says "Loading turns…". See
  [[oidc] and the embedded UI](docs/guides/operations.md#oidc-and-the-embedded-ui).

- **`kronik fleet status` says why an active enrollment admits nothing after
  `[fleet]` changes (#1916).** When `url`, `ca_file`, `installation`, `node`,
  `cluster` or `scopes` changed and the daemon restarted with an active
  enrollment, the node admitted no fleet request, by design: a pinned value
  is never replaced silently. But nothing said so. `GET /v1/fleet` and
  `kronik fleet status` answered `admitting: false` with
  `admission_error: null` and no `recovery_hint`, the daemon logged nothing,
  and the message that names the remedy was never reached. The status now
  reports `admission_error: "BAD_REQUEST"` with a recovery hint that names
  enrolling again, and the daemon logs one warning at start that names each
  part of the plan that differs. Nothing is recorded and nothing is sent to
  the controller. `kronik fleet enroll` with a new one-time credential
  rotates the enrollment onto the configured values, and restoring the
  previous values and restarting admits again. See
  [[fleet]](docs/guides/operations.md#fleet).

- **The GitHub Action reports a summary it could not read instead of failing
  a passed proposal (#1912).** After `kronik proposal wait` the action reads
  the proposal's summary with `kronik diff show --summary`, in text mode. When
  that call failed, because the daemon was unreachable for a moment, the
  token lacked the scope the read needs or the diff could not be rendered,
  the action raised `EXIT` with only "exited with 1": the CLI's `error:`,
  `hint:` and `docs:` lines went to the job log and nowhere else, and the
  proposal was reported as failed. A change the policy allowed then got a
  `failure` check run and a comment with neither a code nor a hint, and in
  `promote` the same failure stopped the promotion. A text-mode error now
  carries the code, the message and the hint kronik prints to stderr. A
  summary that cannot be read once the proposal is decided is a notice: the
  check run's conclusion and the step's result follow the policy outcome,
  `promote` goes on, and the comment, the check run and the job summary say
  that the summary could not be read, with the error's code, message and
  hint. See [the GitHub Action guide](docs/guides/github-action.md).

- **The admin UI says a real mutation "may have been sent" when its answer is
  lost (#1909).** A real approve, promote or resend whose connection closed
  before the answer, as when a proxy times out while a promotion catches up,
  was reported as "was not sent" with "check the connection and try again",
  although the server may have made the change: the browser reports a lost
  answer like a refused connection. The status line and the error now say
  the change **may have been sent** and name the view to refresh for its
  status, this proposal or the Dead letters view, and the form is not
  offered again until that view is refreshed. A dry run changes nothing and
  keeps its retry. See
  [[oidc] and the embedded UI](docs/guides/operations.md#oidc-and-the-embedded-ui).

- **An event page no longer opens every retained segment (#1908).** `GET
  /v1/events`, `kronik events list` and every page of a stream
  (`/v1/events/stream`, `/v1/events/ws`, `kronik events tail`) captured a
  reader from LSN 1: two listings of the log directory and one open of
  every retained segment, whatever the cursor. A stream paid that every
  100 ms while its cursor was at the applied head, where the page reads
  nothing, so one idle tail on a node with a week of retention opened
  every retained segment ten times a second. A page now captures from the
  cursor's next LSN and lists the directory once: one segment at the head.
  A stream at the head captures no reader until a record is applied, which
  it then delivers at once instead of within the next 100 ms. A shard's
  leader reads the records of its page the same way. See
  [ADR 0176](docs/adr/0176-lists-ask-every-shard.md).

- **The gateway renews a short-lived ACME certificate by its lifetime
  (#1906).** A certificate that lives 30 days or less, as a private CA or
  a public CA's short-lived profile issues, was re-ordered every minute:
  renewal came 30 days before an expiry that was nearer than that. It is
  now renewed when the last third of its life begins; a longer-lived one,
  30 days before it expires. See [TLS](docs/guides/operations.md#tls).

- **`kronik serve` refuses a private key that is not the certificate's
  (#1907).** A certificate replaced without its key, or the reverse, used
  to start the gateway and pass `kronik doctor` while every handshake
  failed. The start now stops with `gateway TLS: the private key does not
  match the public key of the first certificate in the chain`,
  `kronik doctor` fails its `tls` check with `CERTIFICATE_INVALID`, and the
  12-hour reload keeps the certificate it has. See
  [TLS](docs/guides/operations.md#tls).

- **A replacement disk no longer inherits a voter's id (#1869).** Never
  restart a member on an older disk. Fence it, run `kronik cluster leave
  --lost <MEMBER_ID> --reason <REASON>` on shard 0's leader, then join from
  an empty directory as a new learner. See [Replacing a lost disk](docs/guides/operations.md#replacing-a-lost-disk).

- **Sandbox fork copies share disk admission with foreign adds and starts
  (#1901).** With `[log] disk_reserve` set, each copy checks fresh free
  space at its destination. If another copy or an image write took the
  room, the diff shows the actor as `recorded` and names `disk_reserve`.

- **Go actors use Go 1.27.5 (#1883).** TinyGo now builds `encoding/json`
  with the fix for GO-2026-7038. Run `scripts/install-sdk-tools.sh --only go`,
  then rebuild and redeploy existing Go actors to pick up the fix.

- **The admin UI warns before an OIDC session expires (#1881).** Signing
  in again from a proposal reopens it with the current diff. The UI does
  not save typed reasons or retry a refused action.

- **Foreign image pulls stop at the manifest size limit (#1876).**
  `foreign add` and automatic refetches now reject a registry response
  over 8 MiB while reading the manifest or index, even for an error
  response or a stream that never ends.

- **`kronik audit show` scans each log segment once per page (#1878).**
  `GET /v1/audit` used to reread the segment and check its prefix every
  1,024 records. It now reads forward in bounded chunks and stops when the
  page is full, even when audit lines are sparse.

- **A learner can finish a slow first fetch on a short shard log (#1871).**
  The leader now waits for a log acknowledgement before promoting the
  learner. Repeated promotion timeouts could otherwise restart the fetch
  and keep the shard at one voter.

- **A failed local snapshot listing no longer deletes backups (#1870).**
  If the shipper cannot read the snapshot directory or a manifest, it
  leaves the bucket's snapshots in place and retries next round. The blob
  collector also stops before deleting blobs a snapshot might still need.

- **Contract fakes bound the work of checking a merged answer (#1872).**
  Repeated `enum` lookups on a large `allOf` result could stall replay for
  tens of seconds. Checks now share a 16 MiB inspection budget per answer.
  If they exceed it, the next simulator gets the request.

- **A follower keeps a subject's blobs when it refuses an append (#1829).**
  It finishes interrupted erasures on restart and restores blobs when a
  new leader replaces an uncommitted erasure (ADR 0190).

- **A follower removes the old SQLite WAL before installing a store
  (#1874).** A crash could leave the leader's copy of the keystore, secret
  store or API token store beside the previous write-ahead log. SQLite
  could then replay old rows, including keys the leader had erased. The
  follower now makes the removal durable before replacing the database.

- **A built-in secret keeps its epoch after `secret unlink` (#1865).**
  On a cluster of several shards, reading or refreshing the name on shard 0
  could record the same value again without an epoch. A shard that had not
  copied the set could then read it. Shard 0 now reuses the recorded version
  and no longer treats such duplicate records as pre-cluster versions.

- **A follower enforces the gateway's connection limits (#1873).** A
  client over its share gets `503 UNAVAILABLE` with `Retry-After: 1`.
  A stalled response write frees the slot after the configured
  `[connections] ping_timeout`, as on the leader.

- **A silent second voter no longer strands a shard during promotion
  (#1828).** If the learner does not acknowledge the promotion in time,
  the sole voter continues in a new term and can commit writes alone.
  A committed two-voter group still needs both voters.

- **A crash during an ACME cache write no longer breaks renewal (#1875).**
  The gateway and cluster commands replace private files atomically and
  refuse links and unsafe permissions. The gateway also recovers from an
  empty or truncated account file left by an older release.

- **The admin UI opens history for actor keys `.` and `..` (#1723).**
  Browsers remove those path segments even when the dots are percent-encoded.
  The history route now also accepts `%2F.` and `%2F..` for these keys.
  Other keys and the CLI are unchanged.

- **`kronik upgrade check` warns when it covers only shard 0 (#1882).**
  On a multi-shard member the warning goes to stderr, also with `--json`.
  A pass no longer suggests starting the new binary. The report is local;
  changing the engine of a multi-shard cluster is not supported.

- **SQL erasure recognizes subject ids stored as blobs (#1759).**
  A turn now fails if `_subject` is neither valid UTF-8 text nor NULL.
  Erasure also removes rows that older writers tagged with the subject
  id's bytes as a blob. Replay, reseal and `--no-pii` forks recognize
  those rows under the subject id.

- **SQL erasure keeps a child's subject until it deletes the row (#1859).**
  When a foreign key includes `_subject`, `ON DELETE SET NULL` or `SET
  DEFAULT` could leave the child under no subject or another subject, or
  stop recovery if the default had no parent. Erasure now deletes the
  child in either table order. This does not identify rows already
  retagged by an earlier release.

- **Idle nodes retry snapshot cleanup after erasure (#1858).** A clean
  snapshot could hide older copies that still held erased SQL rows.
  The daemon now checks for those copies at startup and when it reuses
  a clean snapshot, without writing a new one. The next shipping round
  removes the corresponding remote copies.

- **Subject requests no longer log a second, plain `Idempotency-Key`
  (#1658).** Privacy mode now seals the only copy in the log. On upgrade,
  run `kronik privacy reseal --reason 'remove old ingress keys'` on closed
  segments to remove older copies, including those of erased subjects.
  `privacy status` counts an erasure as pending while a copy remains.
  Requests without a subject still record their keys in plain text.

- **The cluster port limits connections and join requests (#1742).** The
  listener now shares the daemon's open-file budget, including during TLS,
  and closes idle connections after 3 seconds. Clients without certificates
  cannot take all the slots after TLS. A `/join` body must fit in 32 KiB
  and arrive within 10 seconds. Raft's record limit is unchanged.

- **Foreign actors share the space above the disk reserve (#1789, #1892).**
  With a nonzero `[log] disk_reserve`, `foreign add` and actor starts take
  turns fetching layers and unpacking images. Each fetch checks the free
  space left on the image store's file system, even when the log is on a
  different disk. If the rootfs does not fit, the start keeps neither a
  partial bundle nor the layers it just fetched.

- **Followers check the client's upload speed (#1831).** A follower of
  shard 0 now enforces the 30-second inline deadline and the configured
  minimum rate for larger uploads before forwarding a request. Previously
  the leader measured only how fast the follower sent the buffered body.

- **Cross-shard resends report when to retry (#1830).** `kronik dead-letters
  resend` warns that a resend may have run only when the shard's reply
  was lost or unreadable. A failed connection, a refusal before the
  resend started and a dry run no longer carry that warning.

- **Cluster members can leave together (#1827).** Two departing voters
  could keep handing a shard to each other. A departing leader now hands
  it only to a voter that is staying and has caught up. Until then it
  can remove another departing voter and promote a learner.

- **Restore skips manifests beyond the log (#1816).** `kronik restore`
  now reads the bucket's log before fetching snapshot manifests. It
  reports newer snapshots by directory name, so a large or damaged
  manifest beyond the log can no longer delay or stop recovery.

- **Restore checks snapshot directory names (#1815).** A stray directory
  in the bucket could stop a restore or supply another snapshot's file
  list. `kronik restore` now ignores directories outside the shipper's
  20-digit LSN format and reports `STORAGE_CORRUPT` if a manifest's LSN
  disagrees with its directory.

- **An unrelated open turn no longer blocks a connection close (#1747).**
  When a close fails before writing a record, the owner queues one host
  close with cause `unavailable` and code 1013, even if it cannot read the
  list of open turns. Previously the connection could stay open until restart.

- **Deploy and recovery share one program per code hash (#1772).**
  Two callers could write the same temporary file, leaving one writer
  active after Wasmtime had mapped it. Kronik now closes each file
  before publishing it. A caller waiting for the same component reuses
  the loaded program.

- **A full blob store reports open turns (#1844).** When a turn fills the
  store on five consecutive retries, `BLOB_STORE_FULL` now tells callers
  whether to retry after making room or let the node resume the open turn
  at its next start.

- **Trace export retries preserve pending links (#1817).** If preparing
  a batch failed after a caller committed, each retry could add another
  copy of the same compensation link. The exporter now releases the
  callee when its last pending link arrives.

- **Turn traces work on every shard (#1809).** `kronik trace`, MCP
  `trace_turn` and the admin UI now show the causal tree held by the
  turn's shard. Links to ancestors and descendants keep the shard in
  the turn id.

- **OCI whiteouts match filenames byte for byte (#1788).** When unpacking
  a foreign actor's image, Kronik could leave a file with a non-UTF-8
  name in place and remove a different file containing the Unicode
  replacement character in its name. It now removes only the named file.
  The first start after upgrade rebuilds each actor's cached bundle from
  the image and keeps its persistent data.

- **SQL migrations read `_subject` from the new table layout (#1758).**
  If a migration moved the column and wrote rows in the same turn, Kronik
  could log those rows without a subject or under another column's value.
  Erasing the intended subject could then leave those changesets readable.
  This fix applies to newly captured turns. It does not retag existing logs.

- **Diffs and dry-run proposals show live GETs alongside confidence
  (#1799).** Both Markdown views now include live counts in the overview
  and grounding table. The text diff lists targets even when every call
  was live. These calls already counted toward confidence.

- **Recovered proposals show the policy for the saved diff (#1798).**
  If a restart finds a newer diff beside an older proposal, Kronik
  evaluates the saved diff under the current rules. When it requires
  approval, `proposal status` suggests `kronik approve` even if the
  previous diff was approved.

- **Snapshots expire saved responses at the copied logical time
  (#1762).** A turn that committed during a snapshot could leave an
  expired response in the copy after retention deleted it from live
  state. If expiry fails, Kronik now stops the snapshot and keeps the
  previous one.

- **Kronik removes local snapshots that still hold erased SQL rows
  (#1761).** Earlier releases could record an erasure in a snapshot
  before deleting the rows. If more turns ran before the next snapshot,
  those copies could stay listed and reach the shipper. Kronik now
  checks every other local snapshot after publishing a new one.

- **SQL changeset readers report errors even after reading complete rows
  (#1764).** A turn now rolls back if SQLite stops partway through
  reading its changes for secret scrubbing or capture.
  A `--no-pii` fork that encounters a truncated changeset stops with
  `STORAGE_CORRUPT` before applying any rows from that turn.

- **Rollback via replay orders a held compensation by its sent time
  when the replayed callee releases it (#1763).** The compensation could
  keep the failed caller's release time after the switch. That let a timer
  due between the two times run ahead of the compensation.

- **An unfinished turn keeps its place in the actor's queue (#1746).**
  If a first attempt stops after writing `TurnBegin` and leaves the turn
  open, later inputs now wait for recovery. Previously they could change
  the actor's state before the next start ran the unfinished turn again.

- **The log reader checks the deployment epoch in a rebase switch (#1753).**
  A missing or zero epoch in the `Deployment` inside a `RebaseSwitch` now
  gives `STORAGE_CORRUPT` before recovery can reset the configuration epoch.

- **`kronik cluster leave` checks each shard's leader (#1738).** An empty
  or lagging replica on the leader of shard 0 could make the command tell
  the operator to stop another shard's only voter. The command now waits
  for every shard's leader to confirm the member's removal has committed.

- **Audit verification limits S3 reads (#1733).** `kronik audit verify`
  now refuses an `s3://` object over 4 GiB and names it in the error.
  The same limit already applied to each `file://` sink file.

- **Restore checks blob sizes before downloading (#1730).** An oversized
  object in the backup bucket could fill the data disk before `kronik
  restore` rejected it. Restore now compares the object's size with the
  largest file its reference allows before creating the staged file.

- **Restore bounds component and snapshot manifest reads (#1729).**
  `kronik restore` now decodes each deployed component directly into a
  staged file and stops if it expands past 64 MiB. It rejects a snapshot
  manifest larger than 256 MiB before parsing it. Previously either object
  could exhaust memory before restore checked its contents.

- **The admin UI announces the end of actor history (#1810).** When
  the page requested with "Older turns" is empty, the status line now
  says "No further turns." The previous page stays on screen.

- **An admin UI resend that returns after its form was replaced marks its
  letter resent (#1722).** A real resend is not cancelled when its form
  leaves the page (#250), but when it returned after the operator had
  opened that dead letter again or another one, refreshed the view, or left
  Dead letters and come back, only the status line said that it completed:
  the letter kept no new turn, the list's "Resent as" stayed empty, and the
  letter, open again, offered Resend, which the daemon refuses as
  `DEAD_LETTER_ALREADY_RESENT`. Such a resend now marks its letter in the
  Dead letters view on screen and reloads its list, and the letter, if it
  is the one open, shows its new turn instead of Resend. A list reload that
  fails then is reported as its own failure, not the resend's. A resend
  that fails still marks nothing.

- **Next and First in the admin UI's actor list keep the kind of the last
  filter (#1724).** Each page of the actor list read the kind field as it
  was when Next or First was pressed. After an edit of the field that was
  not submitted, Next sent the new kind with the cursor of the kind on
  screen: a kind that sorts before it matched nothing, so the previous
  kind's rows stayed under "no further entries" while the field showed the
  new kind, and a kind that sorts after it showed that kind's first page
  without a filter. First listed the edited kind too. Next and First now
  page the kind of the last filter, and an edit of the field applies when
  the filter is submitted, which also closes the open history. An empty
  next page of the filtered kind still keeps its rows (#1362).

- **Revoking a token stops its send or resend on another shard (#1717).**
  On a cluster of several shards, `POST /v1/actors/{kind}/{key}/messages`
  for an actor of another shard and `POST /v1/dead-letters/{id}/resend` of
  another shard's dead letter (`kronik send`, `kronik dead-letters resend`)
  ran there as an internal input and as that node's local operator. A token
  revoked after shard 0's API had accepted the request did not stop it,
  though it stops one still queued on shard 0. The request now carries the
  token's name, and the shard's leader looks it up in its member's copy of
  the token store before it queues the turn and again when the turn starts
  and commits: a revoked token is `UNAUTHENTICATED`, and no turn runs. Shard
  0 checks the caller again before each try, and a request through the API
  socket still runs as the local operator. A browser session's request is
  checked there against the token it maps to (ADR 0186).

- **Enter after a real approve or promote in the admin UI no longer sends
  it again (#1721).** Only a resend left its form done. After a real
  approve or promote that succeeded, the button was enabled again and had
  focus, so the next Enter submitted the form again: a second promote was
  refused as already promoted, and the status said "Operation failed. See
  the error above." while the first result was still on the page, and a
  second approve recorded another approval. A real approve or promote that
  succeeds now leaves its form done, as a resend does: the result stays,
  the button stays disabled with a note that says what was done, and focus
  moves to the result's heading. A dry run and a refusal leave the form
  usable, as before.

- **The admin UI no longer reports the failure of a load that a newer one
  replaced (#1720).** The history view ignores the answer to an actor's
  turns once a filter or another load of turns replaced it, and the actor
  and dead-letter lists ignore an earlier page's answer (#1364, #1623). A
  failure of that load was still reported: it filled the error banner, set
  the status to "Operation failed. See the error above." and moved focus to
  the error, while the section on screen was the newer one and had loaded.
  Such a failure is now ignored as its answer is. A failure of the latest
  load is still reported and focused.

- **The MCP `propose_change` tool's dry run lists no approve or promote
  (#1719).** A dry run saves nothing, but its answer has a proposal id and
  a policy outcome, and `next` named that id: `kronik diff show` and
  `kronik promote` for `allow`, and `kronik approve` as well for
  `require_approval`. Each of those commands answered `FORK_NOT_FOUND` or
  `PROPOSAL_NOT_FOUND`. A dry run's `next` now has one step, to call
  `propose_change` again with the same arguments, without `dry_run`, as the
  CLI's dry run says to run `kronik propose` again without `--dry-run`. A
  saved proposal's `next` is unchanged.

- **A send or resend whose reply is too large for a JSON response says
  that its turn has run (#1716).** `POST /v1/actors/{kind}/{key}/messages`
  and `POST /v1/dead-letters/{id}/resend` (`kronik send`, `kronik
  dead-letters resend`) answered a turn whose answer is over the 128 MiB
  of a JSON response with `PAYLOAD_TOO_LARGE`, whose explanation says that
  the request was refused before any turn ran and whose hint is to send
  less data. The turn had run, and an operator message has no idempotency
  key, so sending it again ran it again. The API sends a reply as base64
  and, when it is text, as text too, so a reply of about 96 MiB, or about
  55 MiB of text, reaches that limit under a raised `message_bytes`. Such
  an answer is now `INTERNAL`, given after the turn has run as the
  `SECRET_UNAVAILABLE` of a missing secret inventory is: the message names
  the turn, and the hint says not to send it again and points at `kronik
  history`. A resend of another shard's dead letter answers the same. A
  dry run, and a reply under the limit, are unchanged.

- **A loose blob file on one shard no longer hides a shard without a leader
  (#1714).** On a cluster of several shards, `kronik blobs inspect` and
  `kronik blobs get` of a hash that shard 0's node does not know ask every
  other shard's node, and a shard that cannot answer, having no leader at
  the moment, fails the search with `NOT_LEADER`, since the blob's index
  row may be on it. A loose file on another shard dropped that failure:
  `inspect` answered with the loose file, and `get`, which has no row to
  serve a loose file with, said `BLOB_NOT_FOUND`. Both are now
  `NOT_LEADER`, which can be retried. An index row on a shard that answered
  is still returned while another shard has no leader, and with every
  shard answering, `inspect` still shows a loose file and `get` of it is
  still `BLOB_NOT_FOUND`.

- **The MCP `rollback` tool refuses `mode` and `threads` without
  `by_replay` (#1718).** They are arguments of the rollback via replay,
  and the CLI's `--mode` and `--threads` require `--by-replay`. With
  `by_replay` absent or `false`, the tool dropped them and posted to `POST
  /v1/deployments/{epoch}/rollback`, which switches production back with
  only the `promote` scope, for a call whose arguments named the replay.
  Such a call is now a tool error with `BAD_REQUEST`, and no route is
  called. `by_replay: true` still creates the rebase proposal with them, a
  switch back with neither still rolls back, and a `by_replay` that is not
  a boolean is still refused (#1357).

- **`kronik integrity` reports a corrupt log record as `STORAGE_CORRUPT`,
  not `INTERNAL` (#1715).** `GET /v1/integrity` answered a log record that
  fails its check with `INTERNAL` and the hint that this is a bug in
  Kronik, while `kronik history` answers the same record with
  `STORAGE_CORRUPT` and the hint to stop the daemon and keep the data
  directory. Both of the hash's log reads, of the records the daemon has
  not hashed yet and from a saved prefix for `--through`, now map the
  error as history does: a record that fails its check is
  `STORAGE_CORRUPT`, without the code repeated in its message, and any
  other log error, such as a segment that cannot be opened, is still
  `INTERNAL` with the log's message. A healthy log's hashes are
  unchanged.

- **A sealed blob whose key the keystore lacks no longer names its subject
  (#1713).** `kronik blobs inspect --verify` reports such a blob in
  `verify_error`, and `kronik blobs get` fails with `KEYSTORE_INCOMPLETE`,
  and both messages named the blob's subject. A token with `read` and
  without `pii:read`, which sees `subject` as null, could so learn the
  subject of any hash it can list, on the blob's own shard or through
  shard 0's API, as #1518 had stopped on `GET /v1/integrity`. The message
  now names no subject, for every caller and wherever it shows, an HTTP
  answer whose blob cannot be opened included. The code and its hint are
  unchanged, and `inspect` still shows the subject in `subject` to a token
  with `pii:read`.

- **A sandbox copy's catch-up reads an answer up to the limit production
  read it with (#1709).** A continuous fork brings each `fork_mode =
  "sandbox"` copy to the fork point by sending it main's recorded
  `foreign.http` calls, and since #1606 an answer too large for the call
  fails the replay or proposal with `FOREIGN_UNAVAILABLE`. That cap was a
  fixed 10 MiB, not the actor type's `effect_response_bytes`, so after
  the limit was raised an answer production had accepted, 12 MiB under
  20 MiB for example, failed the replay and stopped every copy. A
  catch-up call now reads its answer up to the calling actor type's
  `effect_response_bytes` as of the call, within what one turn records,
  as production could. The answer is still dropped, and a larger one
  still fails the replay.

- **A proposal describes the diff file saved without it (#1708).** A
  proposal's `diff.json` and `proposal.json` are replaced one after the
  other. A process that stopped between the two, which a promote's
  catch-up can since #1607, left the new diff beside the previous
  proposal: `proposal show` and `diff show` printed the earlier diff's
  hash over the new diff, so `kronik approve --diff-hash` of that hash was
  refused with `APPROVAL_DIFF_MISMATCH`, and an approve without it
  recorded the file in the log while the proposal kept the earlier hash.
  An approval appended just before such a stop was recovered with the
  earlier diff's hash and sample, and a later catch-up diff could then be
  promoted on a sample the approval never covered. A proposal now takes
  its diff file's hash, summary and verified LSN, and no sample, when the
  proposals load and before it is read, approved or promoted. A recovered
  approval names the file, with the proposal's sample only when the
  proposal described that file, and an approval request records the
  verified LSN of the file whose hash it records.

- **A gVisor checkpoint counts the blocks of its data's directories and
  symlinks against `[log] disk_reserve` (#1699).** A `fork_mode =
  "sandbox"` actor's checkpoint compared the room above the reserve with
  the sandbox's memory limit and its data directory's lengths, in which a
  directory counted nothing and a symlink its target's length. The copy
  allocates a block for each of them all the same, 4 KiB on ext4 for an
  empty directory or for a symlink whose target does not fit in its
  inode, so a guest could fill `/data` with empty directories or long
  symlinks whose copy took the free space below the reserve while the
  sandbox was paused for it. The data now counts the blocks of its
  directories and symlinks, before the pause and once it is paused: a
  tree that does not fit gets no checkpoint, the error names
  `disk_reserve`, the sandbox is resumed and nothing is copied. The
  checkpoint's `bytes`, which a fork's copy is refused by when they do
  not fit, count them too, for checkpoints taken from now on. Regular
  files, and a short symlink, which takes no block, count as before.

- **A start that unpacks an image counts the blocks of its directories
  and symlinks against `[log] disk_reserve` (#1698).** The unpack charged
  the room above the reserve, and the 8 GiB cap, with the decompressed
  layers' bytes and each file's logical size. A directory, or a symlink
  whose target does not fit in its inode, is only a 512-byte header in
  the layer, but the file system allocates a block for it, 4 KiB on ext4.
  An image of empty directories, explicit or implied by the paths of its
  files, or of long symlinks, whose layers fitted in the room could
  therefore take about eight times as much disk and leave the free space
  below the reserve. Each directory and symlink the unpack creates now
  also counts the blocks it takes on the bundle's file system. One that
  does not fit is removed, the start fails with an error that names
  `disk_reserve` (the 8 GiB cap's error when the cap is the smaller), and
  the partial bundle is removed. A short symlink, which takes no block,
  and regular files count as before.

- **Contract fakes no longer answer `{}` for an inline `false` schema
  (#1890).** If generation reaches `false` or a non-schema such as `null`,
  the next simulator gets the request, just as it does for a `$ref` to
  the same value. `true` still generates `{}`.

- **Contract fakes honor `required` and `properties` alongside `allOf`
  (#1778).** A replay now fills those fields after merging the object
  branches. If the result cannot satisfy the schema within the generation
  limits, the next simulator gets the request.

- **Contract fakes check merged objects against every `allOf` branch
  (#1777).** If a later branch replaces a property with a value that an
  earlier branch rejects, the next simulator gets the request. Valid
  merges keep the same response bytes.

- **Contract fakes check `const` and `enum` against the schema (#1776).**
  They now choose only values that match the type, bounds, length and
  format. If the constant is outside the enum or no value qualifies, the
  next simulator gets the request. An enum whose values all qualify gives
  the same answer as before.

- **A contract fake no longer answers a schema with an empty `enum`,
  `oneOf` or `anyOf` (#1692).** No value satisfies such a schema, but an
  empty `enum` was skipped: the fake answered the schema's `const`, or
  generated its `type`, such as an ordinary string that is not in the
  enum, or `{}` without one. An empty `oneOf` or `anyOf`, which has no
  first branch, was skipped too, and the rest of the schema was generated,
  `{}` when there was nothing else. Such a schema now gives no contract
  answer, as other schemas that cannot be satisfied do, and the next
  simulator answers. A non-empty `enum` still picks one of its values and
  a non-empty `oneOf` or `anyOf` still takes its first branch; answers of
  schemas without an empty `enum`, `oneOf` or `anyOf` keep their bytes.

- **A contract fake no longer answers `{}` for a `$ref` that does not
  resolve (#1691).** A `$ref` that is not a `#` pointer, points at nothing
  or at something that is no schema (such as the `null` of an empty YAML
  entry, or `false`), or starts a chain of `$ref`s that is still a `$ref`
  at depth 16 was generated as an empty object, so a fork's guest got a
  successful JSON body where the document has no schema to follow. Such a
  `$ref` now gives no contract answer, as required recursion past depth 16
  does, and the next simulator answers. A `$ref` at nesting depth 15, the
  deepest the fake generates, was given `{}` in place of the schema it
  names, and is now generated as that schema. Where that schema has
  properties, items or branches to generate, they are past depth 16 and
  there is no answer, so recursion that ended in `{}` at depth 15 now gets
  none, including required recursion, whose `{}` was invalid. Answers
  whose `$ref`s all resolved to a schema keep their bytes.

- **Finishing a discarded blob writer returns `quota-exceeded` (#1773).**
  When a scrubbed write exceeded the remaining quota, the store deleted
  the writer's file. Calling `finish` with less than 64 KiB of blob I/O
  left could still fail the turn with `FUEL_EXHAUSTED`. Kronik now reserves
  that I/O only for live writers, including empty ones.

- **A scrubbed blob write the store refuses no longer spends the turn's
  blob budgets (#1683).** Once a turn has used a secret, a blob writer's
  bytes are scrubbed of it, and a value can grow into its longer
  placeholder. A `write` whose scrubbed bytes fitted the writer's own limit
  of `blob_bytes_per_actor` but not what the turn's blobs had left of it
  was `quota-exceeded`, and the store dropped the writer with every chunk
  its earlier writes had stored. Those chunks stayed counted against the
  quota and the turn's I/O budget (fuel × 64) unless the guest called
  `finish`, which the SDKs do not do after a failed write, so a later `put`
  or writer in the turn that fitted its budget was `quota-exceeded`. They
  now stop counting at that write, as for a refused writer `finish`
  (#1481). A writer that keeps its chunks until it is dropped keeps their
  charge: one that scrubs nothing, or one whose scrubbed bytes passed its
  own limit.

- **A `wasi:http` request body that is not sent no longer spends the
  turn's blob budgets (#1682).** A request body above the blob threshold
  is stored as a blob while the guest writes it, and each piece the store
  accepts counts against `blob_bytes_per_actor` and the turn's I/O budget
  (fuel × 64). When the request was then not sent (the quota refused the
  rest of the body, the store refused its finish, for instance when what
  the scrubber held back did not fit, or the effect would not send a
  header), the blob was dropped but those pieces stayed counted, so a later
  `put` or writer in the turn that fitted its budget was `quota-exceeded`.
  They now stop counting, as for a refused writer `finish` (#1481). A body
  that is sent still counts its bytes and its finish.

- **Secrets: after an unlink, a shard is not given a later version of
  the name (#1672).** On a cluster of several shards, a turn whose epoch
  was a `secret unlink`, or later but before the next `secret set` or
  `secret delete` of the name reached its shard, asked shard 0's leader
  for the built-in value and was given the newest version of the unlink's
  new generation, whatever its epoch. A set after the unlink was then used
  by turns that had not copied it yet, and a delete after the unlink told
  them the secret did not exist. The leader now answers with the version
  in force at the turn's epoch, the one from before the link, in the scope
  it was recorded under, and gives it again by number when the turn runs
  again. After a later delete, such a turn gets `SECRET_VERSION_GONE`, as
  after a delete without a link, until its shard copies the deletion.

- **Secrets: a committed delete is published when a later write of the
  name failed (#1671).** A built-in `secret delete` that committed in
  `secrets.db` and then failed its directory sync was published by the
  secret cycle without a restart (#1469) only while it was the newest
  version of its name. A `secret set` of the name that failed after it left
  the deletion reserved, and the inventory was certified with the deleted
  version still in force: shard 0 answered `SECRET_VERSION_GONE` for the
  name, and on several shards a shard whose copy of the store still had
  that version kept serving it, until a restart. A newer active version
  from elsewhere, such as the external version of a link, left the deletion
  reserved too, and every rebuild of the inventory failed, so every read
  that removes secret values answered `SECRET_UNAVAILABLE` until a restart.
  A failed or reserved version is not in force: the cycle now publishes
  such a deletion as the active version, as the next epoch on several
  shards. Behind a newer active version it finishes the deletion as a start
  does, superseded and with no epoch. The inventory is not certified while
  a deletion that reached the store is unpublished, whatever write of the
  name came after it.

- **Secrets: a soft-deleted OpenBao version no longer fails the whole
  inventory (#1673).** OpenBao and Vault (KV v2) stop serving a version
  once its `deletion_time` has passed (`kv delete`) and answer 404 for it,
  while the metadata still lists it. The catalogue of a linked name that a
  `secret-reveal` grant or a foreign actor reveals took such a version as
  one to fetch, and its 404 failed the whole listing. No rebuild of the
  secret inventory succeeded, so after a restart, or once the inventory in
  use expired, every read that removes secret values answered
  `SECRET_UNAVAILABLE`, not only the effects that needed that version. The
  catalogue now names the version unreadable, as it does a disabled or
  destroyed GCP version and a disabled or soft-deleted Azure one (#1300).
  The node does not fetch it, scrubs it with its encrypted copy (ADR 0142),
  and keeps the current value. A fetch of that version is still
  `SECRET_VERSION_GONE`. The deletion time is compared with the node's
  clock: a version whose time is still ahead (`delete_version_after`) is
  read as before. A destroyed version is unchanged.

- **Connections: a catch-up from the log sends an erased subject's frames
  as tombstones (#1670).** On a shard above 0, a node that fell out of step
  with the gateway reads the frames and closes the gateway's hub missed
  back from its records and sends them again. That catch-up replaced a
  value with the erasure's tombstone only when the value was sealed and its
  key already gone. With privacy mode off, the frames and close reasons of
  a subject erased since were in clear in the records, and the catch-up
  sent that plaintext to the client, where each try of the live delivery
  would have sent the tombstone. The catch-up now checks each record
  against the erasures the node knows of, as the live delivery does: a
  value that predates its subject's erasure goes as the tombstone, whether
  it is in clear or sealed under a key that still opens it. Values written
  after the erasure, including those of a subject that came back, and the
  values of other subjects go out as before, and a value that does not open
  for another reason still fails the catch-up, which is tried again.

- **Snapshots: a replacement that fails or is interrupted keeps the
  snapshot it replaces (#1663).** A snapshot request, the interval and a
  stop replace a newest snapshot at the applied LSN that still holds SQL
  rows an erasure deletes (#1457, #1661). The old snapshot was deleted
  durably before the new one had its manifest. When the new one failed
  after that, for example on a failed directory sync, or the node stopped
  before its manifest was written, no snapshot was left at that LSN: the
  old one was gone, and the next start deleted the new one as partial.
  That snapshot is often the newest one retention kept, and the log may
  already have been compacted to it, so a start that needed a snapshot
  found none. The old snapshot now moves out of the snapshot names, to
  `.old-<lsn>`, and its files go only once the new manifest is durable.
  After a failure before then it is put back at once, and after a crash
  the next start puts it back before it reads the snapshots.

- **Store: an erasure's deferred SQL delete that failed runs again on the
  snapshot interval (#1662).** An erasure applied while a turn of an actor
  had its SQL savepoint open deletes the subject's rows when that turn ends.
  When that delete failed, for example on a full disk, it stayed queued and
  ran again only before the actor's next turn and in retention's raise
  before a compaction, which runs only after a snapshot. No snapshot is
  taken while the delete is queued, so on an actor that took no new turn
  the rows stayed readable until a restart, and every snapshot and
  `kronik integrity` answered `UNAVAILABLE`, saying that an open SQL turn
  held the deletes although that turn had ended. Every `snapshot_interval`
  and the snapshot at a stop now run the queued delete again first, whether
  or not they take a snapshot, and take the snapshot once it has committed.
  Until then the message says that the deferred delete failed, has not
  committed and is retried at each snapshot interval; a delete that an open
  turn still holds keeps the old message. On a full disk the commit that
  ends the turn could fail first and leave its transaction open: the
  deferred delete then ran inside it and was lost with it, while the
  subject index forgot the actor. The turn's end now rolls that transaction
  back, so the delete fails, stays queued and runs again.

- **Snapshots: the interval and a stop replace a newest snapshot that still
  holds erased SQL (#1661).** Since #1457 a snapshot request replaces a
  newest snapshot whose actor files still hold rows an erasure deletes, as
  v0.6.1 and v0.6.5 took one while those deletes waited for an open turn.
  The snapshot every `snapshot_interval` and the one at a stop still took
  such a snapshot for "nothing changed" when no record but its own marker
  followed it, so on a node that stayed idle it remained the newest one:
  `kronik snapshot list` and the shipper kept using it, and a start that
  needed it could not install it. Both now take a new cut of the live
  databases instead, once the deferred deletes have committed; one that
  cannot be checked is replaced too, and a clean one is still not copied
  again. When its own marker follows the old snapshot, the new cut is past
  that marker and gets another name, so the old snapshot is deleted once
  the cut is published, as durably as retention deletes one.

- **Scheduler: a rebase switch keeps a timer that was already due ahead of
  what was queued behind it (#1654).** After a `kronik rollback --by-replay`
  switch, the node replaces its queued messages and timers with the rebased
  state's. It queued every rebased message and left the overdue timers to
  the timer loop, which put them at the tail of their actors' queues:
  behind restored messages released after they were due, and behind root
  inputs (requests, operator messages, connection inputs) that had waited
  behind them. The reload now queues the rebased mailbox and the timers
  already due in the order a start uses (#1653): ahead of each message, the
  timers due by the time it was released. A root input that waited behind
  a timer the rebased state still has stays behind it. The timer loop
  waits until the reload has queued them: an overdue timer it queued
  before the reload rebuilt the queues was dropped from them and did not
  fire until the next start, and one that comes due during the reload now
  goes behind the restored messages, as at a start.

- **Scheduler: a timer that came due while a turn ran stays ahead of that
  turn's messages after a restart (#1653).** At start, a timer that was
  already due when a queued message was sent runs before that message, as
  in the process that queued both (#1429). The comparison used the time the
  sending turn started, but a turn's messages go out when it commits, which
  can be much later: a timer that came due while the turn ran was queued
  ahead of its messages, and ran after them at the next start. A turn
  record now keeps the logical time at which it released its messages and
  compensations (`TurnRecord.released_logical_time_ms`, field 35, an
  additive change to log format v1), and a start runs an overdue timer
  ahead of a message released at or after its due time, and behind one
  released before it. `state.db` keeps that time with each queued message
  (`mailbox.released_ms`, added on open), so a rebuild from the log orders
  them the same way. A message of a record from before the field is
  ordered by its sent time, as before.

- **Cluster: a response too large for the cluster port is
  `PAYLOAD_TOO_LARGE`, not a missing leader (#1647).** A request for an
  actor whose shard another member leads gets its response back over the
  cluster port, which reads at most 64 MiB of an answer. A larger one, such
  as a blob of the default 64 MiB upload size that the actor answered with,
  was reported as `NOT_LEADER` with "retry shortly", though the turn had
  run: a retry without an `Idempotency-Key` ran it again, and one with the
  key got the same answer. The shard's leader also read the whole blob into
  memory and encoded it before shard 0 refused it. That leader now answers
  such a response with a small 413 `PAYLOAD_TOO_LARGE` that names the turn
  in `kronik-turn-id`, without reading the blob, also when the key replays
  it. A read of that shard's actors or turns and a resend of its dead
  letters whose answer does not fit get `PAYLOAD_TOO_LARGE` too, and so do
  a call and `kronik send`, which are no longer sent again.

- **Cluster: a burst of messages to another shard no longer stalls that
  shard's outbox (#1646).** A node sent up to 256 messages to another
  shard in one `/run`, with no byte cap, and the cluster port reads at
  most 64 MiB of it: 65 messages at the default 1 MiB `message_bytes` were
  already past that. The port refused the batch, and the outbox sent the
  same batch again forever, so every later message to that shard waited
  behind it. A batch now holds at most 16 MiB of messages unless it holds
  one, so a burst goes in several. A message that alone is more than the
  port takes, which only a `message_bytes` limit raised to about 64 MiB or
  more allows, is `PAYLOAD_TOO_LARGE` and is not sent: the sender logs it
  as refused, keeps its row as for a message the other shard refuses, and
  delivers the messages behind it. A call or `kronik send` of that size
  gets `PAYLOAD_TOO_LARGE` at once, where a call was retried until its
  effect timeout and `kronik send` said the message may have run.

- **Ship: a keystore backup is never named below one in the bucket
  (#1638).** Keystore backups were named by the shipper's clock
  (`keystore/<wall_ms>.bin`), and restore opens the largest name. Once the
  clock had jumped ahead and a backup was shipped at the jumped time, a
  clock that stepped back held every later backup back until it passed that
  time again, and a shipper with a new state, such as a restored node's,
  named its backups below it. A restore then opened the older keyset: it
  refused with `KEYSTORE_INCOMPLETE`, or with `--allow-missing-keys` left
  unreadable, subjects whose keys the node held. A jump past
  `privacy.keystore_backup_retention` also left that backup the only one.
  A backup is now named by the clock, or one more than the largest name in
  the bucket when the clock reads earlier, so the largest name holds the
  latest keyset, and retention, which keeps the newest, keeps it. A clock
  that reads before the last backup ships one at once and measures the
  next intervals from it. A backup named ahead of a clock that stepped back
  is kept until the clock has passed its name by the retention window.
  When a restore refuses with `KEYSTORE_INCOMPLETE` and the bucket also
  holds backups with smaller names, as one an earlier release shipped into
  can, the message names the backup it opened and those.

- **Blobs: a writer whose part file cannot be deleted stays live until it
  is (#1637).** An aborted or dropped blob writer, and a finish that claimed
  an existing object, ignored a failed delete of its part file under
  `blobs/tmp/` and ended the writer anyway. With privacy mode off that file
  is the subject's plaintext, and a claim's file names the subject in its
  header. An erasure waits only for its subject's live writers, and the
  collector does not look in `tmp/`, so a pass could mark the erasure done
  (`blobs/erasures-swept`) while the file stayed until the next start. Such
  a writer now stays live, so `privacy status` keeps counting its subject's
  erasure as pending. Every collector pass tries the delete again before it
  reads the writers, and the writer ends once the file is deleted or no
  longer there.

- **Events: a webhook delivers a record whose events exceed 1 MiB in pages
  (#1634).** A webhook prepared all of a record's events as one batch and
  refused a batch over 1 MiB with `webhook_limit`. It retried that on
  every backoff without advancing, so a turn with a few thousand denied
  `secret.reveal` effects stalled its stream, and every later event of
  that source, until retention deleted the record. `GET /v1/events` pages
  through that record. A webhook now delivers such a record in pages of at
  most 1 MiB, the byte limit of a `GET /v1/events` page. Each page is
  persisted before its first POST, as a batch was. When a page is acknowledged, the durable cursor keeps the
  record's next event, so a restart resumes at the page not yet
  acknowledged, and the records after it follow. An event that alone is
  larger than 1 MiB shows `webhook_limit` and waits at its record until a
  replay or a restart, instead of being prepared again on a timer. A
  webhook's cursor state is now `kronik.webhook-state/v3`. A v2 state
  still opens, but an earlier version does not open a v3 one.

- **Restore: a snapshot file is written as it decodes, and what a bucket
  object decodes to is capped (#1631).** Restore read each snapshot file's
  object and each segment object whole and decoded it whole in memory, with
  no cap on what it decoded to. A `state.db` that shipping uploads without
  holding it in memory (#1379) had to fit in memory with its object to come
  back, and a damaged object of a few kilobytes that decodes to gigabytes
  could exhaust memory before any check ran. From an S3 bucket, the keystore
  backup and a KMS source's wrapped master key were also read whole, without
  the 4 GiB and 1 MiB limits a `file://` bucket holds them to. A snapshot
  file is now decoded into `.restore` as its object arrives, and one that
  decodes past the size its manifest gives is refused as `STORAGE_CORRUPT`
  as it passes it. A segment is still held in memory while its records are
  checked, and one that decodes past 4 GiB, the size `kronik audit verify`
  reads, is refused as `STORAGE_CORRUPT` before it is written. A keystore
  backup or wrapped key over its limit fails the restore with `BAD_REQUEST`
  before it is read, from S3 as from `file://`.

- **Restore: a zstd frame that does not decode is a damaged object, not a
  disk error (#1636).** A bucket object whose zstd frame did not decode was
  reported as an I/O error: `kronik restore` answered `BAD_REQUEST` with the
  hint to check that the data directory is writable and has room, although
  the object was damaged and the data directory had not been touched. Such
  an object is now `STORAGE_CORRUPT`: the message names it, and the hint is
  the damaged-object one, which says that nothing in the data directory was
  replaced. An I/O error of the data directory, such as a full disk while
  the restore stages, is still `BAD_REQUEST` with its hint.

- **Restore: a segment object whose name is not 20 digits is refused
  (#1635).** Restore accepted any `segments/<n>.seg.zst` whose `<n>` parsed
  as an integer, counted its records toward the log's last LSN and wrote it
  into the log, but the log opens only `<20 digits>.seg`. Such an object,
  which the shipper never writes, could make a snapshot past the canonical
  log look covered: restore installed it, and `kronik serve` then exited
  with "state.db has applied lsn N, but the log ends at M". Restore now holds
  every segment object to the log's own name rule and refuses any other with
  `STORAGE_CORRUPT`, before it scans a segment, so nothing is written. An
  object in `segments/` that ends in `.zst` but not `.seg.zst` was refused
  as `BAD_REQUEST` and is now `STORAGE_CORRUPT` too.

- **Shipping: a `file://` delete is on disk before the round forgets the
  name (#1633).** The local store unlinked an object and returned without
  syncing its directory, even with `with_fsync`, and the round then dropped
  the name from `ship.json`. A power loss after that could bring the object
  back with no record to delete it again. Restore lists the bucket, so it
  downloaded a resurrected segment, and a partial active segment that does
  not chain to the next one left a log `kronik serve` refuses to start. A
  delete from a `file://` target now returns only once its directory is
  synced, also when the object was gone already, as an S3 delete has
  completed when it returns. S3 targets are unchanged.

- **Shipping: a blob's delete mark and upload record are on disk before the
  round acts on them (#1632).** `ship-blobs.db` ran in WAL mode with
  `synchronous = NORMAL`, under which SQLite does not sync a commit. A round
  marks a blob's row before it deletes the remote object, and a power loss
  after the delete could roll the mark back to the previous digest. If the
  same bytes came back, the next round then skipped the upload and shipped
  the segment that references the blob, so the bucket held a reference
  without its object. The database now uses `synchronous = FULL`, which syncs
  each commit, as `ship.json` is synced. Each change to it now costs an
  fsync: one per blob a round uploads, two per blob it deletes.

- **A `--force` restore no longer leaves a later snapshot that the next
  start installs over the restored state (#1630).** Restore replaced the
  log, the actor databases and the blob store as whole trees, but only the
  snapshot directories it installed. A snapshot the node had taken past the
  backup stayed, and the first start installed it, deleted the restored
  `state.db`, and exited with "state.db has applied lsn N, but the log ends
  at M", as did every start after it. Restore now replaces
  `snapshots/<branch>/` as a whole, as it does `log/` and `sql/`, and a
  failure before the staged tree takes its name puts the previous set back.
  The start also no longer installs a snapshot past the log's last record.

- **MCP: the `rollback` tool names the scopes of both of its branches
  (#1625).** Its text ended with "Requires the `promote` scope.", while
  `by_replay: true` calls the rebase route, which needs `propose` and
  `pii:read` and not `promote`. A token minted from the tool text could
  switch production back and got `SCOPE_MISSING` for the replay. The text
  now says that a switch back requires `promote` and that `by_replay`
  requires `propose` and `pii:read` instead. `_meta["kronik/scope"]` stays
  `promote`, the switch back's scope, and the API's scope checks are
  unchanged.

- **The admin UI no longer offers Approve on a running or failed proposal
  (#1624).** The proposal view hid Promote while replay was running or had
  failed, and still rendered the Approve form below the notice, with no diff
  on the page. The daemon refuses an approval in both states, so a reviewer
  who filled in a reason was told the proposal was not ready, and the form
  stayed. Approve is now shown only with Promote, on a proposal whose diff
  is on the page.

- **Filtering actors in the admin UI closes the open actor's history
  (#1623).** "Filter actors" reloaded the actor table and left the turns of
  the actor that was open, so the history view could show an actor that the
  filtered table no longer listed, and "Older turns" kept paging it. A
  history load still in flight when the filter was submitted filled the
  section when it returned. A filter now returns the section to "Select an
  actor to read its turns." and drops that load. Next actors and First
  actors keep the open history.

- **Cluster (M16): `kronik blobs inspect` and `kronik blobs get` find a
  blob that only another shard stores (#1622).** A blob that an actor of a
  shard above 0 writes is in that shard's store, and the API, which runs on
  the leader of shard 0, read shard 0's store only: a hash that the turn
  view of another shard showed was `BLOB_NOT_FOUND`. When shard 0's node
  does not know a hash, the API now asks every other shard's node, and the
  first that has the blob's index row (else its file) answers `inspect`.
  `get` reads its bytes from that shard's node when this member leads it,
  else from a copy of the file that the shard's leader sends, checked,
  opened with this member's keys and deleted once read, so shard 0's store
  keeps nothing. A subject's bytes still need `pii:read`, a hash that no
  shard knows is still `BLOB_NOT_FOUND`, and a shard without a leader fails
  the search with `NOT_LEADER`. Shard 0's own blobs are read as before.

- **Cluster (M16): an actor's blobs are listed on every shard (#1621).**
  `GET /v1/actors/{kind}/{key}/blobs` (`kronik blobs list --actor`) for an
  actor on a shard above 0 answered `NOT_IMPLEMENTED`, though
  `kronik actors inspect` of the same actor showed how many blobs it holds.
  Shard 0's API now sends the list to the node that leads the actor's shard,
  as it does the actor's state, history and timers: the answer is that
  shard's holds, a page at a time with `--after` and `--limit`, and the
  subject only with `pii:read`. An actor on shard 0 is unchanged.

- **A blob download reports a read error as `INTERNAL`, not
  `STORAGE_CORRUPT` (#1620).** `GET /v1/blobs/{hash}/content`
  (`kronik blobs get`) counts the blob before it sends a byte, and answered
  every failure to read a frame in that pass with `STORAGE_CORRUPT` and the
  hint to stop the daemon and keep the data directory. That included a
  blob file that could not be read. The pass now maps the error as the
  blob endpoints do before the file is open: a frame that fails its check
  is still `STORAGE_CORRUPT`, a full blob store is `BLOB_STORE_FULL`, and
  any other error is `INTERNAL` with the blob store's message, e.g.
  `blob store I/O failed: reading a blob: …`. A normal download is
  unchanged.

- **Actor history reports a log I/O error as `INTERNAL`, not
  `STORAGE_CORRUPT` (#1619).** `GET /v1/actors/{kind}/{key}/history`
  (`kronik history`) answered every failure to read a turn's record with
  `STORAGE_CORRUPT` and the hint to stop the daemon and keep the data
  directory. That included a segment that could not be opened or read, so
  a permissions error or a segment removed under the daemon was reported
  as a corrupt log. History now maps the read as `GET /v1/turns/{id}`
  does: a record that fails its check is still `STORAGE_CORRUPT`, and any
  other log error is `INTERNAL` with the log's message, e.g.
  `log I/O failed: No such file or directory (os error 2)`. A corrupt
  record's message no longer repeats the code (`STORAGE_CORRUPT: …`), as
  on the turn route. A normal history page is unchanged.

- **An API request body that ends early is `BAD_REQUEST`, not
  `PAYLOAD_TOO_LARGE` (#1618).** The API's Unix socket and TCP listener,
  and the admin listener, answered every failure to read a request body
  with 413 `PAYLOAD_TOO_LARGE` and the hint to send less data. That
  included a body that ended before its `Content-Length` or its last
  chunk, so a client that retries a 413 with less data retried the wrong
  failure. Only a body over the limit (64 MiB) is now 413. A body that
  ends early, or fails to read, is 400 `BAD_REQUEST` with hyper's reason,
  e.g. `end of file before message length reached`, and the hint to send
  the whole body. The body timeout and a complete body are unchanged.

- **A simulated crash point stops its node before another task runs
  (#1610).** In the deterministic simulation, an operation that reaches a
  crash point takes effect and never returns, and the node is crashed.
  Until the supervisor ran, the executor still polled the node's other
  ready tasks, so a `sync_dir` of the same blob shard could make the
  crashed rename or unlink durable first, and the crash could no longer
  lose it. The crash hook now halts the node (`Handle::halt_node`): none
  of its tasks runs again, and the crash takes the disk as it was at the
  crash point. A new test polls a ready `sync_dir` beside a rename and an
  unlink crash point and checks that the crashed name is not synced
  before the crash. The behavior of the daemon is unchanged.

- **A not-held blob body sent to a fork's sandbox copy is a denial, not a
  failed replay (#1609).** A `foreign.http` request whose body is a blob
  the turn neither holds nor received is a denied effect in production
  (`BLOB_NOT_HELD`), and the turn continues. In continuous replay, and so
  in the default `both` mode, a call to an actor with a sandbox copy
  failed the turn with `NOT_IMPLEMENTED: blob request bodies are not
  supported in forks yet` before production's recorded denial was served.
  The fork now serves that recording (grounding `exact`) when production
  made the same request, and otherwise records the `BLOB_NOT_HELD` denial
  in production's words. The copy never gets the request. A held blob
  body to a foreign actor still fails the turn, as in production.

- **A promote stopped after its switch takes its verified LSN from the
  deployment (#1608).** A process that stopped after a promote's or a
  rollback via replay's switch was applied, and before the proposal was
  saved, came back with the proposal marked promoted but still on its
  earlier `verified_through_lsn`, while `deployments list` showed the
  later one the switch recorded. The diff file it kept (the diff before
  catch-up, as a release before #1607 saved it, or a rollback via replay's
  diff from before its last round) was presented as the diff that was
  promoted. The proposal now takes `verified_through_lsn` from the
  deployment. When its diff file covers less, `proposal show` warns that
  the saved diff covers main only through that file's own LSN.

- **A proposal describes the diff file it saved after a promote's switch
  gives up (#1607).** A promote that the policy allowed kept its catch-up
  diff's hash, summary, sample and verified LSN in memory only, until the
  switch succeeded. A switch that gave up otherwise (the request revoked
  while waiting for the deploy lock or the turn-commit gate, a failed log
  barrier), or a rollback via replay refused below `[log] disk_reserve`,
  left `proposal show` on a diff that `diff show` did not serve. The admin
  UI's approval was refused with `APPROVAL_DIFF_MISMATCH`, and an approve
  without `diff_hash` recorded the file's hash next to the unsaved verified
  LSN and an approval a later promote took as an exact match. The diff is
  now saved before the switch (before the disk check for a rollback via
  replay), and an approval records the hash and verified LSN of the file
  it read.

- **A failed catch-up call to a fork's sandbox copy fails the replay
  (#1606).** A fork brings each copy of a `fork_mode = "sandbox"` foreign
  actor up to the fork point by sending it main's recorded calls. A call
  that got no answer (a connection or I/O error, a response above 10 MiB,
  or none within 30 s) was dropped like an answer and counted in
  `replayed_calls`, and the copy was reported as `sandbox`: later calls
  went to a copy that had missed a change, and a timed-out call could still
  be running when the next was sent. Such a call now stops every copy the
  replay started, sends no later call, and fails the replay or proposal
  with `FOREIGN_UNAVAILABLE`, naming the call's LSN. `replayed_calls`
  counts the answered calls. An answer of any status is still dropped.

- **A gVisor checkpoint measures the data directory once the sandbox is
  paused (#1597).** A checkpoint compared the actor's data directory with
  the room above `[log] disk_reserve` before `runsc pause`, while the
  sandbox could still write it, and then copied whatever was there after
  the pause: a guest that grew `/data` in between made the checkpoint's
  copy go past the reserve. A directory it could not read counted as
  empty. The paused data directory is now measured again before it is
  copied; a tree that no longer fits is not copied, the sandbox is
  resumed, and the error names `disk_reserve`. A data directory that
  cannot be read fails the checkpoint. A tree that fits is checkpointed as
  before.

- **A start that unpacks an image is held to `[log] disk_reserve`
  (#1596).** `foreign add` checks the reserve against the image's
  compressed layers, and a start then unpacked the rootfs with no room
  limit: a small gzip or zstd layer could unpack to up to 8 GiB and fill
  the data file system, reserve included. A start that unpacks now reads
  the free space above `[log] disk_reserve` on the bundle's file system
  first and counts the bytes it unpacks against it. An image that does not
  fit fails the start with an error that names `disk_reserve`, and the
  partial bundle is removed. Without a reserve, or with room, the start
  unpacks as before.

- **A start that fetches an image again is held to `[log] disk_reserve`
  (#1595).** When a foreign actor's layer was missing from the blob store
  or failed verification, its start fetched the image again with no room
  limit: only the 8 GiB cap applied, so it could write layers into the
  reserve. The refetch now gets the room an add gets, the free space on
  the blob store's file system above `[log] disk_reserve`, read when it
  fetches. New layers that do not fit fail the start with an error that
  names `disk_reserve` before any of them is kept. Without a reserve, or
  with room, the start fetches as before.

- **A body under the blob threshold is held to `--upload-size` (#1587).**
  For a kind whose code reads blobs, the gateway refused a body larger than
  `upload_bytes` only when it declared a `Content-Length` or was past the
  blob threshold. With `--upload-size` below the threshold (1 MiB by
  default), a chunked body between the two was admitted inline and its turn
  ran, while a retry under the same `Idempotency-Key` was 413. Such a body
  is now 413 `PAYLOAD_TOO_LARGE` with the `--upload-size` hint as soon as
  the bytes read pass the limit, for main's actors and previews alike, and
  no turn runs. Bodies within both limits are unchanged.

- **A dial past 64 proxied connections is logged (#1581).** A microVM's
  guest init proxies at most 64 host connections at a time. It accepted a
  65th and closed it without writing anything to the guest log, so the
  host saw a stream that closed before `KRONIK/1 READY`, which looks the
  same as a guest whose application is not listening. The guest log now
  says `refused a proxied connection: 64 are already open`. The
  connection is still closed without reaching the application and takes
  no slot, the supervisor keeps accepting, and the cap is unchanged.

- **A runtime test reads `wasi:clocks` and `wasi:random` (#1580, ADR
  0001).** No turn in the runtime tests called them, so a wall clock that
  read the host clock, a monotonic sleep that waited, or a WASI random
  interface that drew from `context.random-bytes`'s stream would have
  passed. A new determinism test runs a guest that reads both clocks, a
  60 s `subscribe-duration` and all three `wasi:random` interfaces, then
  `context.random-bytes`, on two fresh instances: the outcomes must match,
  the clocks must read the turn's logical time without advancing, the sleep
  must be ready at once, and drawing more WASI bytes must not change the
  context bytes. The behavior is unchanged.

- **An open accept charges the subject on its handshake headers (#1579).**
  The host budget of a turn (ADR 0149) counts the subject copied onto each
  HTTP response header, and a response over it fails with `TURN_TOO_LARGE`.
  An open accept seals each handshake header with the same subject but was
  not charged, so a budget that rejected a response committed an accept
  with the same headers and subject. An accept is now charged one copy of
  the turn's subject per header and fails with `TURN_TOO_LARGE` past the
  budget, without opening the connection. An accept with no subject
  charges nothing; the 64-header and 16 KiB caps are unchanged.

- **`describe` traps on `context` and `privacy.current-subject` (#1578).**
  `describe` runs at deploy in an isolated turn where only `log` may be
  used, but `context.self-ref`, `causal-id`, `now-ms`, `random-bytes` and
  `privacy.current-subject` answered with the values of that synthetic
  turn: actor `describe/describe`, time 0, bytes from an all-zero seed and
  no subject. A component that took its manifest's kind from `self-ref`
  deployed as kind `describe`. These calls now trap there like every other
  import but `log`, and the deploy fails with `TURN_FAILED` and a message
  that names the interface (`describe must not use context`). `log` in
  `describe`, and these calls in every other turn, are unchanged.

- **The WIT says that `send-now` on the connection being opened traps
  (#1577).** The WIT comment of `connections.send-now`, and the Rust,
  TypeScript, Python and Go SDKs' docs of it, said that an id that is not a
  live connection of the actor answers `closed` (or `false`). On the
  connection that the current turn opens, the call traps instead, and the
  open turn fails with its accept, as ADR 0115 decides: that connection
  opens only when the turn commits. A guest written from the WIT could
  expect `closed` and lose the accept. The WIT, the generated Go and TypeScript
  bindings, `docs/reference/wit.md` and the four SDKs now say that the call
  traps there and that `send` is the call to use; any other id that is not
  a live connection still answers `closed`. The behavior is unchanged.

- **An HTTP response with a bad status or header fails the turn (#1576).**
  `handle` could answer with a status outside 200 to 599, or a header whose
  name or value the HTTP stack rejects (a value with a newline, say), and
  the turn committed: its state writes, messages and timers were kept, while
  the gateway told the client that the turn failed (`TURN_FAILED`, or 500
  `INTERNAL` without the turn id for a header). A client that retried ran
  the turn twice. The runtime now checks the status and the headers before
  the turn is recorded, as it already did for an open's refusal and accept,
  and fails the turn with `TURN_FAILED` and a message that names the status
  or the header; nothing it buffered is kept. An open's refusal with such a
  header fails the same way. A valid response is unchanged.

- **A reseal wipes the plaintext it replaces (#1570).** `privacy reseal`
  replaced an erased subject's plain value with a tombstone, and a live
  subject's plain value with ciphertext, by dropping the plain buffer
  without zeroizing it, and the seal path encrypted an ordinary clone of the
  bytes that was dropped the same way. Both paths now zeroize the plain value
  they take out, as sealing a value at record time already did, and the
  seal path encrypts the value it holds instead of a clone. What a reseal
  writes is unchanged: an erased subject's value is still a tombstone and a
  live subject's still opens as its bytes.

- **A scrub-only copy that does not open is replaced once the backend
  serves the version again (#1569).** When a recorded external version's
  copy in `keys/secrets.db` did not open (a damaged store), the inventory
  rebuild fetched the version from the backend, but the write that should
  keep it left the row as it was: it replaced only a copy of another
  identity, and the node counted the version as kept, as the sweep at every
  start did for each copy without opening it. Once the backend no longer
  served the version, every read that scrubs answered 503
  `SECRET_UNAVAILABLE` after a restart. The node no longer counts a copy
  that does not open as kept, and the next time it holds the version's
  value, that value replaces the copy. A copy that opens is still never
  rewritten, and `secret restore` of a version that has a copy is still
  refused.

- **An `allowed_refs` prefix no longer allows a longer name that only
  shares its string (#1568).** `secret link`, the fetches after it and the
  cache matched a ref against `[secrets.backends.<id>] allowed_refs` as a
  raw string prefix, so `secret/payments` also allowed
  `secret/payments-evil#field`, `payments` allowed `payments-evil`, and an
  Azure or GCP prefix allowed every secret whose name continued it. An `env`
  backend captured every variable whose name started with a prefix at
  start, so `KRONIK_` captured the daemon's own `KRONIK_MASTER_KEY` and
  `KRONIK_TOKEN`. A ref now lies under a prefix only when it equals the
  prefix, continues it with `/` or `#`, or the prefix ends in `/` or `#`:
  `secret/payments` still allows `secret/payments#stripe` and
  `secret/payments/child#field`, and `payments/` still allows
  `payments/stripe`. Any other ref is `SECRET_REF_NOT_ALLOWED` before the
  provider is called, and an `env` backend captures only the variables its
  prefixes name that way, never `KRONIK_MASTER_KEY` or `KRONIK_TOKEN`. A
  link recorded past the boundary fails closed at its next fetch: unlink
  it, or list the secret's own name. A prefix that ends in another
  character, such as `projects/P/secrets/payments-`, now covers only that
  exact name; list each GCP, Azure or environment name, or end the prefix
  in `/`.

- **A rebuild from the log and a snapshot drop the saved responses
  retention deleted (#1563).** Retention deletes a saved idempotent
  response once it is older than `[gateway] idempotency_ttl` (24h by
  default) before the newest turn, but the turn that saved it stays in the
  log for `[retention] history` (7 days). A start that replayed that turn,
  after `state.db` was deleted or an older snapshot was installed, stored
  the response and pinned its blobs again, and the state hash differed from
  the live one. A snapshot pass also copied the state before it deleted the
  responses, so the snapshot it published, which a shipper uploads, kept
  outcomes the live node no longer had, under a hash that was no longer the
  live one. A start now deletes the responses past the TTL, and the pins of
  their blobs, after it replays the log and before the node serves, and a
  snapshot pass deletes them before it copies the state. A response inside
  the TTL is still stored, hashed and returned.

- **An actor leaves the subject index once its deferred erasure delete
  commits (#1562).** An erasure applied while a turn of an actor had its
  SQL savepoint open kept the subject in `sql_subjects` so that a stop
  could still find the actor (#1277), but nothing removed the row once the
  delete ran after the turn, and the row was kept for every actor of the
  subject, also one whose delete had already run. The live `state.db` then
  differed from one rebuilt from the log, and every later snapshot still
  named the actors that had held the erased subject. Each actor's row now
  goes when its own delete commits: an actor whose delete ran at once
  leaves with the erasure, and one whose delete waits for its turn stays
  indexed until that turn ends.

- **A join or leave audit is checked before it is recorded (#1559).** The
  leader of shard 0 stored the audit a `/join` or `/remove` request carried
  in the member's record as it came: a blank reason, a token id such as
  `system`, or a multi-megabyte string, and the audit export copied it into
  the `cluster.join` or `cluster.leave` line. The leader now refuses an
  audit with a blank reason or one over 4096 bytes, or a token id other
  than `unix:uid=<n>` or over 1024 bytes, and appends nothing. A request
  without an audit, from a member of an earlier version, is still
  recorded. `kronik cluster init`, `join` and `leave` refuse a reason over
  4096 bytes with `BAD_REQUEST` before they write or send anything.

- **A retention delete is done only once the log directory is fsynced
  (#1558).** Deleting a closed segment unlinked it and fsynced the log
  directory, but when the directory did not open (the process out of file
  descriptors, for example) it skipped the fsync and still reported
  success. Retention then moved the log's first LSN past the segment and
  deleted its index rows, and a power loss could bring the segment back
  without them. The delete now fails, and the pass stops before the index
  changes. A later pass whose index still has a segment the directory no
  longer lists fsyncs the directory before it deletes that segment's rows.

- **A `BLOB_MISSING` close keeps the effects already in the log (#1551).**
  An open turn that misses a blob is closed as failed with `BLOB_MISSING`
  instead of running again. Its re-run only holds a recorded result once its
  guest asks for it again, and the close took only those: a guest that read
  the blob before it repeated a call closed without that call, so the
  callee's committed change was neither an orphan nor compensated. The close
  now reads the turn's effects from the log, as the secret-loss close does:
  a call among them is an orphan, and its compensation is delivered. A turn
  that had not begun still fails without a record.

- **A close that fails before a record still closes its connection
  (#1550).** The hub drops a connection when it admits the close input. If
  that close's turn returned an error without writing a record (a blob it
  needed was missing before its `TurnBegin`, or its output could not be
  scrubbed), nothing set `closed_lsn`: the actor's connection list showed it
  open, and a later send named a connection the hub no longer held. A node
  without an edge closed it at its next start. A shard above 0 that stayed
  in step with its gateway never did. The owner's node now admits one host
  close `unavailable` (1013) from the row in `state.db`. It admits none when
  the turn left its `TurnBegin` open, because the re-run closes the
  connection, and none for a host close that fails the same way.

- **A turn's frames and answer that wait across an erasure go out as its
  tombstones (#1549).** A turn that ran across an erasure replaced the
  subject's values in its frames, closes and answer once, under the
  erasure's fence, before its record was appended. On a shard above 0, an
  accept then waits until the gateway's hub has its delivery, retrying every
  few seconds. An erasure could begin and `kronik privacy erase` return
  during that wait, and the pre-erasure plaintext still went out afterwards:
  the accept headers the client was answered with and, on a live retry, the
  frames and close reasons. These are now checked again when the fence is
  dropped, at each delivery try and as the answer is returned. A reply
  already on the wire, and a send-now, are not undone (ADR 0123).

- **A connection's catch-up from the log sends the frames' plaintext
  (#1548).** On a shard above 0 with privacy mode on, a node that fell out of
  step with the gateway, after a lost delivery or under a new leader, read
  the missing frames and closes from its records and sent them sealed. The
  client got an empty text or binary frame in place of each frame whose turn
  had a subject, and an actor's close without its reason. The frame counted
  as written and was not sent again. Catch-up now unseals them as the live
  turn hands them over. A frame of a subject erased since still goes out
  empty, as the erasure's tombstone, and a value that does not open fails
  the catch-up, which is tried again, instead of going out empty.

- **A follower's gateway admits connections and request bodies as the
  leader's gateway does (#1542).** A member that followed shard 0 accepted
  every connection on the gateway port. Its HTTP/1 server had no timer, so a
  request head never timed out, and it read each request body into memory,
  up to 64 MiB, for as long as the client took. Slow clients could fill the
  memory or the descriptor table of the followers, which are Raft voters.
  A follower now holds at most as many connections as the leader's gateway
  under the same open-file limit, and a connection past that waits until
  another one closes. It closes a connection whose request head does not
  arrive within 10 seconds, and answers `BAD_REQUEST` when a body sends
  nothing for 30 seconds. A body that cannot be read is `BAD_REQUEST`, no
  longer `PAYLOAD_TOO_LARGE`.

- **A follower's catch-up no longer has an append refused after each one
  that went short of 8 MiB (#1541).** The leader named up to 512 entries per
  append and moved its cursor for the follower past all of them, then sent
  only those that fit in 8 MiB. The follower's success left the cursor past
  what it held, so the next append was refused and probed back, and about a
  third of the bytes of a catch-up of large records went in appends the
  follower refused. The cursor now stays after the entries the append
  holds. The entry that starts the next append is no longer copied from the
  log for the one it does not fit, so a 128 MiB record behind other entries
  is copied once for the follower instead of twice.

- **`kronik cluster leave` waits until every shard's removal of the member
  has committed (#1540).** The command exited 0 and said to stop the daemon
  as soon as the leader of each shard had appended the configuration that
  took the member out, because a leader shows that configuration from the
  append. With another voter slow or down, the committed configuration still
  counted the member, and stopping it then could leave the shard without a
  quorum. Each group in `kronik cluster status` now has
  `configuration_index`, the index of the configuration its `voters` and
  `learners` show, and `/leave` keeps answering 202 while a shard's
  `commit_index` is below it.

- **`scripts/cluster-leave.py` ends when the stop of the member that left
  times out (#1537).** A `systemctl stop kronik` that took longer than 60
  seconds raised in the leave thread before it ended the load, so the
  script kept sending increments and never printed its summary, and the
  nightly `cluster` job ran until its own timeout. The stop now has 300
  seconds, past systemd's default stop timeout, and a stop that times out
  or fails still ends the load and fails the run, with the leave's result
  and the stop's outcome in the summary.

- **`audit verify` no longer follows a link, waits on a FIFO or copies a
  sparse file in the service user's `keys` or `file://` sink (#1536).** Run
  as root over the nonroot service's data directory, the command gives up
  root for the directory's owner and then copied the stores for the check
  against the key by path, because the directory was now its own: a link was
  followed, a FIFO hung the command with no output, and a sparse store was
  copied to its full size into the temporary directory. The files of a
  `file://` sink were read whole with no size cap. The stores are now copied
  only if each is a regular file with one link and at most 64 GiB, in every
  tree, which `upgrade check` and `restore` use too, and a sink file only if
  it is a regular file with one link and at most 4 GiB, without following a
  link or waiting on a FIFO.

- **A webhook stream of another shard no longer opens every segment of
  shard 0 (#1535).** Each record that a webhook delivered from a shard
  above 0, and each empty page while that shard's group had committed more
  than its node had applied (every 100 ms), captured a reader of shard 0's
  whole retained log for the disclosure check and held a descriptor for
  every segment until the POST finished, so a few such streams could reach
  the daemon's file limit. A webhook's gap also read all of shard 0's log
  to look for an earlier `audit.gap` line. The check now uses a reader of
  shard 0's applied head that holds no segment, as does a page of
  `GET /v1/events` for another shard, and a gap writes its line without
  that search. A crash between a gap's line and the stream's checkpoint can
  write the line again.

- **`cluster init --dry-run` no longer reads the service user's log as root
  (#1534).** Run as root over the nonroot service's data directory, the dry
  run kept root and read every log segment as root, following a link the
  service user had put in a segment's place, or waiting on a FIFO there with
  the data directory's lock held, so the daemon could not start. It now gives
  up root for the directory's owner before it locks or reads that directory,
  as `cluster init` does, and opens a segment only if it is a regular file
  with one link and at most 4 GiB, as `kronik audit verify` does. Anything
  else fails the plan at once.

- **A dead-letter resend no longer stalls trace export (#1533).** Once the
  trace exporter had checkpointed in a process, it read the log only from
  its resume point, so the link of a message or connection resend to an
  earlier turn failed the batch with `STORAGE_CORRUPT`. The stream retried
  that batch until a restart and exported no later spans. The exporter's
  reader now reads a retained record before its resume point, opening only
  the segments that read needs, so the resend links to the dead-lettered
  turn and the cursor moves on. A trace re-preparation, which rebuilds its
  open turns from the first retained record, reads them the same way.

- **A restore's I/O error says whether the directory can be started
  (#1532).** Every I/O error of `kronik restore` told the operator not to
  start the daemon and that the previous tree was kept in
  `<data-dir>/.restore/previous`. A failure while staging, before anything
  in the data directory is replaced, now says that a node that served the
  directory can be started again. A failure after the new log has taken its
  name says not to start it and that the previous copy of each replaced
  tree was removed with `.restore`. Only a tree that could not be put back
  is still named in `.restore/previous`.

- **A restore no longer installs a closed segment with a torn tail (#1531).**
  `kronik restore` accepted bytes after the last record of every segment in
  the bucket, so a closed segment with such a tail was installed, and
  `kronik serve` then refused to open the log; with `--force`, the previous
  log had already been replaced. Only the highest segment, the active one,
  may now end in a torn tail, which startup truncates. Any earlier one
  fails the restore with `STORAGE_CORRUPT` before anything in the data
  directory is replaced. A shipping round likewise no longer uploads a
  closed segment that does not decode to its end.

- **An erasure is no longer marked done when the collector cannot read a
  blob file's header (#1530).** The pass after an erasure deletes every
  loose file whose header names the erased subject, in main's store and in
  every fork space. A failed read of that header was taken for a file
  without a subject: the pass skipped the file, returned success and moved
  `<data>/blobs/erasures-swept` past the erasure, so `privacy status`
  counted it done and no later pass looked at the file again. With privacy
  mode off, its bytes stayed in plain text. The read error now fails the
  pass, the watermark stays, and the next pass deletes the file. A header
  that does not decode still names no subject.

- **A restore stopped while it installs the key stores no longer serves
  the previous secrets (#1529).** `kronik restore` renamed the staged
  `keys/secrets.db`, and `keys/keystore.db` when it installed a backup or
  ran with `--without-keystore`, into place before it removed the previous
  store's `-wal` and `-shm`. A kill or power loss between the two left the
  restored file beside the previous write-ahead log, and the next open
  replayed it: the node read the previous secret store, or keystore,
  instead of the restored one. Each store's previous `-wal` and `-shm` are
  now unlinked and `keys/` fsynced before the staged file takes the name,
  the order `state.db` already used.

- **A public authentication request on the admin listener no longer
  buffers up to 64 MiB (#1522).** `/v1/auth/login`, `/v1/auth/callback`,
  `/v1/auth/session`, and a logout that is not an authenticated `POST`,
  need no credential, yet the TLS admin listener read their body up to the
  API's 64 MiB for up to 120 s before the handler dropped it, so each of
  its connections could hold that much for anyone who could reach the
  port. Those operations read no body, and one is now refused with
  `PAYLOAD_TOO_LARGE` (413) before it is read, at once when
  `Content-Length` declares it. An authenticated logout and the other API
  operations keep the 64 MiB limit.

- **The webhook reference names the streams that `kronik events webhooks
  status` lists (#1521).** Every `[[events.webhook]]` target has a stream
  of each source, `<name>:actor-native` on one node and also
  `<name>:actor-<s>` for each shard above 0 on a cluster, and `replay`
  takes one of those names. The operations guide and the CLI reference
  said both commands used the configured name, and the documented replay
  of `owned-native` was refused with `BAD_REQUEST` (`unknown event
  webhook`). The guide, the CLI and API references and `replay --help` now
  give the `<name>:<source>` form, and the examples replay
  `billing-events:actor-native`, or `owned%3Aactor-native` in the API's
  path. A test checks that the CLI reference's example names such a
  stream.

- **A full last page of connections no longer offers an empty next page
  (#1520).** `GET /v1/connections` set `next` whenever a page was full, as
  actors and dead letters did before #1362, so a list whose length was a
  multiple of the page ended with an empty page, and `kronik connections
  list` printed a `Next` command that said `No connections.` The page now
  reads one row past itself, and `next` is set only when another connection
  follows, on a node and across a cluster's shards.

- **A secrets refresh no longer fails a new `kronik events tail` (#1519).**
  `GET /v1/events` waited out a refresh that retired the certified secret
  inventory, and an open stream did too, but `GET /v1/events/stream` and
  `GET /v1/events/ws` read their first page once and answered
  `SECRET_UNAVAILABLE` (503) at once, so a tail started in that window
  exited 1. The first page now waits for the next inventory for the same
  bound, and the stream then opens. A refresh that outlasts the bound still
  answers `SECRET_UNAVAILABLE`, and other errors are still immediate.

- **`GET /v1/integrity` no longer names subjects to a caller without
  `pii:read` (#1518).** Its `keys_missing`, the subjects whose sealed values
  have no key in the keystore (after `kronik restore --without-keystore` or
  `--allow-missing-keys`, or a lost `keystore.db`), listed their ids to any
  `read` token, which the rest of the API hides (m8-privacy §5). Without
  `pii:read` the list is now empty, and the new `keys_missing_count` gives
  every caller how many subjects lack a key. `kronik integrity` still exits
  1 for such a caller, and prints the count instead of the ids. With
  `pii:read` the ids are still listed.

- **A record over 64 MiB on a shard that another member leads no longer
  stops that shard's events and webhooks (#1516).** Shard 0's leader reads
  such a shard's records from its leader, and read the answer with the
  64 MiB cap of every cluster answer, though one record may be up to the
  log's 128 MiB limit. `GET /v1/events` of that source failed at the record
  with `NOT_LEADER`, and its webhook asked for the same cursor forever. That
  answer now has the ceiling `POST /raft` already has, so the record is
  listed and delivered. An answer that is still too large is
  `PAYLOAD_TOO_LARGE`, and the webhook's stream waits at the record with
  that code as its last error until a replay or a restart.

- **A turn no longer shows a connection's subject to a caller without
  `pii:read` (#1517).** `GET /v1/turns/{id}` copied the subject an open
  turn's accept set into `output.accept.subject` for every reader, so a
  default token (`read`, `fork`, `propose`) learned the id that
  `GET /v1/connections` hides. The turn view, a fork's turn and what MCP
  and the CLI show for them now leave it null without `pii:read`, as every
  other subject id in the turn already was (m8-privacy §5). With `pii:read`
  the subject is still shown. The log and the connections table are
  unchanged.

- **A proposal that goes stale on promote no longer leaves its foreign
  sandbox copies running (#1510).** A promote that found main's state
  rebased past the proposal's fork point, or a pinned kind running other
  code than when the proposal was made, marked the proposal `stale` and kept
  its live replay state: the copies of `fork_mode = "sandbox"` actors that
  the evaluation started, or that the promote had just started, kept running
  until the fork was deleted or the daemon stopped. Both exits now stop the
  copies and delete their directories, as the other stale exits already did
  (m14-foreign-forks §4). A dry run still leaves them as they were.

- **A cached model answer is no longer served to a request with a secret
  header (#1509).** The model simulator refuses a request that carries a
  secret header (m12-simulators §3.3), but only when the answer was not
  already cached. The cache key is the request's fingerprint, which leaves
  out `authorization` and `cookie`, so a GET with a secret one of those
  matched the answer to the same GET without it, and the diff graded it
  `model`. Such a request now fails closed (`replay: no recording`) whether
  or not the answer is cached, the model is not called, and the cached answer
  stays for the same request without a secret header.

- **A fork's live GET no longer reaches a port the fetch gate refuses, and
  the live allowlist matches a host as its grant spells it (#1508).** A fork
  admitted an unrecorded `GET` to a `[fork] live_allowlist` host on the host
  string alone and sent the guest's URL, port included:
  `https://api.example.com:8443/` reached a service the host-only grant does
  not cover, and the diff showed a live success where production answers
  `HTTP_PORT_REFUSED` (#269). An HTTP effect that a fork answers without a
  recording now passes that check first. Beyond loopback, an explicit port is
  `HTTP_PORT_REFUSED` and a secret header over cleartext `http` is
  `SECRET_CLEARTEXT_REFUSED`, in production's words, and no stub, simulator or
  live GET answers it. Loopback keeps every port, and a recorded effect is
  still answered from its recording. The allowlist also compared hosts as
  written, so `::1` never admitted `http://[::1]/` and `API.Example.com`
  never matched `api.example.com`. It now matches a host as an `http:` grant
  does, and `options.live_allowlist` records the hosts in that spelling.

- **One leftover microVM that cannot be reclaimed no longer leaves the others
  running (#1499).** At startup, the first instance under `run/microvm` that
  the daemon could not kill and remove (an ownership state it rejects, or a
  cgroup that does not empty) ended the sweep: every later VMM a previous
  process left kept running in its old cgroup, and the daemon started every
  actor anyway, a second VMM on a data drive the old guest, with the previous
  secrets, could still have open. The sweep now reports such an instance,
  keeps its jail, snapshot output and fork copy, and goes on to the others,
  whose outputs and stopped copies are removed as before. The next start of
  the kept instance's actor name reclaims it first and fails, and backs off,
  while its cgroup still has a process, or, when its ownership state names no
  cgroup of this daemon, while its runtime directory is there. Other actors
  start as before. Each kept instance counts as one failure in
  `kronik foreign cleanup --json`.

- **A declaration change no longer starts a second VMM on a microVM's data
  drive (#1498).** When a microVM's cgroup still had a process after its
  stop, only that `Actor` remembered to retry the cleanup at its next start.
  A change to the declaration replaces the `Actor`, and the new one, with a
  cgroup of its own, opened the name's `data.ext4` while the old VMM could
  still have it, with the old guest still running on the previous secrets.
  The daemon now keeps every microVM of an actor name that may still exist
  until its cgroup is found empty and its jail removed, and every start of
  that name, by the same actor or a new one, reclaims them first: while one
  still has a process, the start fails and backs off, and no second VMM
  starts. A restart that does not change the declaration reclaims as before.

- **A microVM whose data drive did not flush no longer stops as if it had
  (#1483).** Guest PID1 ended the VM with `sync`, which cannot fail, so a
  writeback of the data drive that failed (`EIO`) or a drive that filled
  (`ENOSPC`) still restarted the guest, and the host logged a clean stop
  while the last writes were missing. PID1 now flushes the data drive with
  `syncfs`, which returns those errors. On one, it logs the error to the
  console and keeps the VM up for 20 seconds, past the host's 10 second
  stop grace, instead of restarting it: the host kills the VMM and logs the
  stop with `forced = true`. When the application ended on its own, the VM
  ends 20 seconds later and the actor restarts as before. A stop whose
  flush succeeds ends as before.

- **A GNU sparse layer can no longer unpack past the 8 GiB limit (#1497).**
  The unpack limit counted only the bytes read from the decompressed layer,
  and `tar` fills the holes of a GNU sparse member (typeflag `S`) with zeros
  that are not in it, so a layer of a few kilobytes could write files of
  nearly 8 GiB each into the rootfs, in the daemon, until the data volume
  filled. A file now counts its logical size: one larger than what is left
  of the limit fails the unpack before it is created, and the holes are
  charged to the limit that every member and layer of the image shares.
  Regular files are counted as before.

- **A contract fake no longer answers outside a `minimum` or `maximum`
  (#1492).** An integer bound that is not an i64 (a float token such as
  `1.5`, or 2^63 and above) was read as no bound, so the fake drew 0 to
  1000, and a number range wider than f64 (`-1e308` to `1e308`) answered
  `null`. Both now give no contract answer, as `minimum` above `maximum`
  does, and the next simulator answers. A number drawn at the top of its
  range is now held at `maximum` where the sum rounded one step past it.
  Bounds the fake already honored give the same bytes as before.

- **One address can no longer hold every gateway connection on a cluster
  (#1491).** With member forwarding on, a leader's gateway left the
  per-client share (a quarter of `max_connections`) until the first request
  head was read, so that a follower's hop was not refused at accept. Until
  then each connection held a slot that counted against nobody: one address
  could fill every slot with sockets that sent nothing, or TLS handshakes
  that never finished, for the 10 second head or handshake timeout, and the
  gateway accepted no other client and no member hop meanwhile. A head over
  the share was answered `503` on the slot it held, for up to
  `[connections] ping_timeout`. Every connection that is no trusted proxy's
  is now counted at accept, as without member forwarding, and one over the
  share is refused there without a slot. A connection whose first request
  is a verified member hop gives its count back, so any number of hops stay
  open once each has sent its first request; a follower that opens more
  than the share at once gets `503` with `retry-after: 1` for the rest
  (ADR 0183, amended).

- **A microVM's application now starts with `SIGPIPE` at its default
  (#1484).** The guest's PID1 ignores `SIGPIPE`, as every program the Rust
  toolchain builds does, and the application it execs kept that ignored
  disposition, because `execve` leaves an ignored signal ignored. A write
  to a closed pipe or socket returned `EPIPE` and the application kept
  running, where a program started any other way dies with `SIGPIPE`. PID1
  now resets `SIGPIPE` to the default with the other signals before it
  execs the application. PID1's own sockets still send with `MSG_NOSIGNAL`.

- **An empty blob now spends the turn's blob I/O budget (#1482).** The
  store writes a blob's header and syncs its file when the blob is
  finished, also when it is empty or already stored, but the turn's I/O
  budget (fuel × 64) only counted the bytes a call moved. A `put` of no
  bytes, or a writer finished without a write, synced a file for free, so a
  loop of them synced one file per call until the turn's Wasm fuel ran
  out. Every blob a turn finishes (`put`,
  a writer's `finish`, a spooled `wasi:http` request body) now costs one
  64 KiB frame of that budget on top of its bytes, checked before the store
  is called: such a loop stops with `FUEL_EXHAUSTED` after 48,828 blobs. A
  refused finish still costs nothing, and the create quota
  (`blob_bytes_per_actor`) is unchanged.

- **A `call` that is never enqueued no longer keeps its blobs in the
  turn's quota (#1480).** A `call` charges its request and compensation
  blobs against `blob_bytes_per_actor` before it is enqueued (#1311), and
  they stayed charged for the rest of the turn even when the call answered
  `not-found` or `reentrant`, or `failed` because policy denied it or it did
  not fit the turn's effect bytes. None of these leaves a row that keeps the
  blobs, yet a later `send`, `schedule` or `retain` could trap or answer
  `quota-exceeded`, and releasing a hold of such a blob made no room. Those
  blobs now stop counting when the call returns, unless a hold or another
  edge of the turn keeps them. A call that was enqueued (it timed out,
  answered, was rejected, or its callee failed) stays charged until the
  sender's next turn, as before.

- **A refused writer `finish` no longer spends the turn's blob budgets
  (#1481).** A writer's `write` counts each chunk the store accepts against
  `blob_bytes_per_actor` and the turn's I/O budget (fuel × 64). When the
  store then refused the `finish` (`quota-exceeded`, for instance when what
  the scrubber held back did not fit, or `erased`), it kept no blob, but
  the chunks stayed counted, so a later write that fitted the turn's budget
  was refused. A refused `finish` now gives those bytes back, as a refused
  `put` never spends them. The writer stays finished.

- **A turn's blob quota counts the bytes stored after scrubbing (#1479).**
  Once a turn has used a secret, the blobs it writes are scrubbed: each
  value becomes its `[secret:<name>]` placeholder, which can be much longer.
  `put`, writer `write` and a spooled `wasi:http` request body counted the
  bytes the guest passed against `blob_bytes_per_actor` and the turn's I/O
  budget (fuel × 64), while the store kept the longer scrubbed bytes. One
  turn writing a one-byte secret over and over could store about 73 times
  its quota. Both meters now count what the store keeps, including what a
  writer's `finish` stores, and a call whose scrubbed bytes do not fit is
  `quota-exceeded` (or `FUEL_EXHAUSTED` for the I/O budget) and stores
  nothing. A writer whose scrubber has taken in a refused chunk stores
  nothing more. Turns that used no secret are unchanged.

- **A scrubbed `wasi:http` request body is sent with its own length
  (#1478).** A request body above the blob threshold is stored as a blob,
  and a secret the turn used is replaced in it by its placeholder, which has
  another length. The `Content-Length` the guest set (as StarlingMonkey's
  `fetch` does) still counted the bytes the guest wrote, and went out with
  the scrubbed body: when the body grew, the peer read the rest as another
  request on the same connection, which the log did not show as an effect;
  when it shrank, the peer waited for bytes that never came. A streamed
  request body now always goes out with the length of the bytes sent, on
  the first execution and when an effect is sent again. Inline bodies are
  unchanged.

- **An erasure waiting for an open SQL turn is no longer reported as
  corrupt storage (#1459).** While an erasure's SQL deletes waited for an
  open turn, `kronik snapshot create` and `kronik integrity` failed with
  `INTERNAL` and a `STORAGE_CORRUPT` message, which say to report a bug or
  restore. They now answer `UNAVAILABLE`, saying that an open SQL turn holds
  the erasure's deletes and to retry once that turn has ended. A state hash
  that failed only because applies kept moving said an erasure was waiting;
  it now says the applied state kept moving.

- **A head snapshot that still holds erased SQL is replaced (#1457).** A
  snapshot taken while an erasure's SQL deletes waited for an open turn, as
  v0.6.1 and v0.6.5 took one, still holds the subject's rows. When it was the
  newest snapshot and no record had been applied after it, every snapshot
  request returned it again: the erasure's snapshot job failed its check on
  every retry, the snapshots from before the erasure were never deleted, and
  `kronik snapshot list` and the shipper kept using it. Such a snapshot is no
  longer reused: a new cut of the live databases replaces it once the
  deferred delete has committed, and the older snapshots are then deleted.
  A clean snapshot at the applied LSN is still reused.

- **A snapshot older than an erasure stays deleted after a power loss
  (#1458).** After an erasure, the snapshots from before it were removed
  without syncing the snapshots directory, so a power loss after the
  erasure's snapshot job had finished could bring one back, still holding
  the subject's rows, as a snapshot that `kronik snapshot list` and the
  shipper use. Retention removed snapshots the same way. Both now rename the
  directory out of the snapshot names and sync the snapshots directory
  before removing its files, as a follower already did.

- **A secret inside a stored `_subject` no longer fails the turn that
  reveals it (#1455).** Scrubbing replaced the secret in every SQL column,
  `_subject` included. A row stored as `_subject = 'user:alice@example.com'`
  made every turn that revealed `alice@example.com` and wrote SQL fail with
  `subjects/move-detected`, though the guest did not change that column:
  the host's own rewrite looked like a move to another subject. The turn was
  discarded with the cells that did need scrubbing. Scrub now leaves a
  `_subject` column, in any ASCII case, as pseudonymization does, so erasure
  still finds the row; the row's other cells are still scrubbed.

- **A SQL secret marker no longer puts another secret of the same turn back
  into a cell (#1454).** The secrets a turn used were replaced in SQL cells
  one after another, and a later secret's marker could contain an earlier
  value: `[secret:password]` contains `pass`, and every ordinary marker
  contains `secr`. That value then stayed in the changeset sealed into the
  log and in the actor database, and later turns did not scan for it again.
  A cell is now set to `[~]` when its marker would contain any value the
  turn scrubs, and, when one of those values contains `[` or `]`, when the
  cell still holds one after the markers are in place. The ordinary marker
  is kept otherwise.

- **A rebuild applies an erasure while another erased subject's child is
  still there (#1453).** A rebuild cannot open an erased subject's SQL
  changeset, so it omits that subject's rows and keeps a child that
  references one until the child's delete. At each erasure of such a
  subject it then required no foreign-key violation at all, so a child of
  another erased subject, deleted later in the log, stopped the rebuild with
  `STORAGE_CORRUPT` and the node did not start, though the live node had
  committed the same history. An erasure is now applied while another
  omitted subject's erasure is still later in the log. A violation still
  there at the last of them stays `STORAGE_CORRUPT`, and that erasure is not
  applied.

- **A deferred erasure whose delete fails stays pending, and retention does
  not skip it (#1452).** An erasure applied while a turn of the actor had its
  savepoint open ran its deletes when the turn ended. When they failed, the
  erasure was dropped from the queue, with every erasure queued after it,
  though `state.db` already had it. Retention's idle raise then stamped the
  actor database past the erasure with the rows still in it, so the next
  snapshot published them, and once the log was deleted no start could
  replay the record. The failed erasure and the ones after it now stay
  queued and run again before the actor's next turn and in the idle raise.
  Until they succeed, the raise leaves that database alone and retention
  keeps the log, snapshots and the state hash wait as for an open turn, and
  the connection is not closed to make room for another actor's.

- **An erasure deletes a child of the same subject whose `ON DELETE SET
  NULL` would fail, whatever the tables are called (#1451).** The erasure
  deleted the subject's rows table by table in name order. When a parent
  table sorted before its child, and the child's `ON DELETE SET NULL` or
  `SET DEFAULT` would put NULL into a NOT NULL column, deleting the parent
  failed, though the child was the subject's too and about to be deleted.
  The check let the erasure through, so the keys were destroyed and the
  record appended, and its apply, live and on every start, stopped with
  `STORAGE_CORRUPT`. A table's delete that fails a constraint now runs again
  after the other tables' deletes, so both rows go and the record applies,
  also from a log that already holds it. A failure that no table order
  avoids, such as a cycle of such actions, is a constraint, not
  `STORAGE_CORRUPT`. Another subject's reference is refused as before.

- **A seen secret in a text or blob primary key is scrubbed from the whole
  row (#1450).** Once a secret had been scanned for, a later turn replaced it
  only in the rows it wrote, one column at a time, finding the row by the key
  the changeset named. When the secret was in a text or blob primary-key
  column, the first update rewrote the key, and the updates of the columns
  after it matched no row: the secret stayed in those cells, in the changeset
  sealed into the log and in the actor database. Each update now returns the
  row's key, and the next one uses it, so every column of the row is scrubbed,
  with a composite key or more than one secret too. An integer key, a key
  without the secret, and a table without a primary key are scrubbed as
  before.

- **A request's sealable path, query or parameter value with a plain copy
  does not decode (#1444).** A `TurnBegin`, `TurnRecord` or connection open
  whose `HttpInput` set `sealed_path` and a non-empty `path`, `sealed_query`
  and `query`, or `Param.sealed_value` and `Param.value`, decoded. Erasure and
  reseal visit only the sealable, so the plain copy stayed in the segment
  after the subject was erased. Kronik never writes one; a restored or
  otherwise written log that holds one is now `STORAGE_CORRUPT`. A record with
  only the sealable fields, or only the plain ones (a request without a
  subject, or a record from before the sealable fields), still decodes.

- **A configuration record with epoch 0 does not decode (#1443).** A
  `Deployment`, `Grant`, `Limits`, `Policy`, `ForeignActor`,
  `SimulatorConfig`, `PrivacyMode` or `Erasure` record whose epoch was 0
  decoded and was applied on shard 0, but no other shard copied it, because a
  shard copies only epochs above its own, which starts at 0. An erasure or a
  privacy mode change in such a record held on shard 0 only. Kronik never
  writes one; a restored or otherwise written log that holds one is now
  `STORAGE_CORRUPT`. A `SecretVersion` with epoch 0 still decodes: there 0
  means the version is not an epoch.

- **A timer that gives up on a full blob store stays ahead of its actor's
  later inputs (#1429).** A timer turn that filled the blob store by itself
  before any effect was given up after five attempts, as a message is, but
  the worker then ran that actor's later messages, timers and connection
  inputs, which could commit ahead of it. The actor now waits until the
  process stops, the timer's row stays at its due time, and the next start
  fires a timer that was due when a queued message was sent before that
  message, where it used to queue every message first.

- **An open turn that accepts and closes completes the handshake (#1428).**
  A connection's open turn that accepted and also closed the connection, or
  whose own frames passed `[connections] outbound_queue_bytes`, was answered
  `UNAVAILABLE` "the client left before the connection was open": the client
  got no `101` (or SSE `200`), no welcome and no close frame. The client now
  gets the handshake, then the frames the turn queued and the actor's close,
  or the slow consumer's 1008 close. A client that leaves while the open
  waits is still not told it is open.
- **An operator's message that a shard's leader drops when it loses the shard
  goes to the next leader (#1427).** A `kronik send` to an actor of another
  shard that was still queued when that shard's leader lost its leadership,
  or that the worker had taken but not begun, was answered `UNAVAILABLE` as
  if it might have run: the command did not send it again and told the
  operator to check the history, which was empty. Such an input is now
  answered `NOT_LEADER` as not queued, so the sender sends it to the next
  leader, where it runs once. A turn that had begun keeps the answer that it
  may have run. A sender on another member than the old leader still gives
  the request up, and says the message may have run, when it hears from the
  next leader before that answer arrives (ADR 0172, 0173).
- **A leadership transfer that was given up no longer deposes the leader
  (#1416).** A transfer sends `TimeoutNow` to its caught-up target and gives
  up after an election timeout, after which the leader accepts new entries.
  The message named neither the leader's log nor the transfer, and it shares
  the member's link with every shard's appends, so a large frame could hold
  it until after the leader had given up and appended. The target then
  campaigned, the leader stepped down inside its lease, and the target lost
  the election: a shard's node stopped, and on shard 0 the member exited.
  `TimeoutNow` now carries the leader's last index and the target campaigns
  only while its log still ends there; a leader that gives a transfer up drops
  the `TimeoutNow` still waiting on the link, which goes in a frame of its
  own; and a leader hears a forced vote within its lease only from the target
  of the transfer it makes now. A `TimeoutNow` from an older leader is taken
  as before (ADR 0168).
- **A reseal in a cluster no longer sends a follower the envelopes it
  replaced (#1414).** A reseal renamed a closed segment's new image over the
  old one and then had the shard's group drop that segment from its caches.
  A send the group had already started, and appends already queued for a
  member's link, still carried the old envelopes, and a follower that lacked
  the segment kept them: Raft matches index and term, not bytes, so the
  range was not sent again and that follower's log differed from the
  leader's file. The group now stops sending the segment's entries, drops
  the queued appends of them and waits for the frames on their way, and only
  then is the new image put in place. A follower that stored the old
  envelopes before the reseal keeps them, as before (ADR 0168).
- **The close of an open turn after three `UNAVAILABLE` starts keeps the
  effect its last attempt made (#1426).** On the third such start, the re-run
  could fsync a new call or fetch and then end `UNAVAILABLE` with no retries
  left. The close read the turn's recorded effects before the applier had
  that result, so the closing record left it out: a call there was neither
  an orphan nor compensated, and the turn's history did not show it. The
  close now waits until that result is applied, as the in-start retry
  already did (#1241). A node that fails meanwhile leaves the turn open for
  the next start (ADR 0148).
- **A failed erasure commit during an open turn no longer leaves the
  subject's SQL rows behind (#1425).** When the `Erasure` record failed to
  commit after the keys were deleted, the node hid the subject's rows and
  stopped. An actor whose turn had its SQL savepoint open got its delete
  only when that turn ended, but the subject was dropped from the index of
  actors that hold its rows at once. A stop before the turn ended lost the
  delete, and the next start's record found no actor, so the rows stayed
  readable and `privacy status` counted the erasure done. The index now
  keeps such an actor until its delete commits, as an applied record
  already did (ADR 0123).
- **An input refused before it reached its shard's turns is answered as not
  queued (#1415).** Before a shard's node runs inputs from another shard, it
  brings the blobs they reference into its store. A failure there was
  answered without saying that no turn was queued, or, when the sender's own
  member led both shards, as a link-level `UNAVAILABLE`, which the sender
  takes for an answer that may have been lost after the turn was queued. A
  connection's open whose request body is such a blob then failed its
  handshake instead of going again. Every input of such a batch is now
  refused as not queued with `UNAVAILABLE`, and an open that its shard refuses
  before its turn with an error worth another try goes again while its client
  waits (ADR 0173, ADR 0180).
- **A cluster member refuses a client without a certificate before reading
  its body (#1417).** A member read the whole body of a request before it
  looked at the client certificate, and `POST /raft` takes a body of up to
  129 MiB. A client that completed TLS without a certificate, as a joiner
  does, could make the member buffer that much on every stream it opened,
  and a connection could open any number of them. Every path except `/join`
  now answers such a client with 401 from the request's headers, and a
  connection has at most 16 requests open at once. Members use one at a
  time; `/join` keeps its token check and its 64 MiB limit.
- **A 128 MiB record behind other entries replicates (#1413).** A group
  packed the entries of an append up to 8 MiB and also took the entry that
  crossed that, so a follower catching up to a record of the log's 128 MiB
  limit behind a few mebibytes of other entries was sent both in one
  message. Its `POST /raft` frame was over the 129 MiB body limit, the
  receiver refused it with `body too large`, and the leader sent the same
  append again, so the follower never got past that record. An entry that
  would take an append past 8 MiB now waits for the next append, which it
  starts: a record of the limit's size always goes alone, and one alone
  fits the frame.
- **A heartbeat no longer commits a follower's entries of another term
  (#1412).** A follower took the commit index of its leader's heartbeat from
  the index alone, and the leader sends its match point for that follower,
  which can predate a replaced disk or a member restored from an older copy.
  A follower that came back with entries of another term at those indexes
  committed them, and the leader's append that replaces them then stopped
  the group with `STORAGE_CORRUPT: the leader rewrites committed entry`,
  again after every restart. A heartbeat now carries the term of the
  leader's entry at its commit index, and a follower commits through it only
  when its own entry there has that term; otherwise the leader's appends
  replace the suffix first. Newer followers of an older leader learn the
  commit index from appends only until that leader is upgraded (ADR 0168).
- **A client's close behind a refused frame closes as `unavailable` in a
  cluster (#1408).** When the owner's shard refuses a frame of a
  connection, or the frame's turn fails there without a record, the
  connection closes with the cause `unavailable` and the frames after it do
  not run (ADR 0180). If the client had already closed, its close was on
  its way behind the frame and reached the actor as a `client` close, which
  says that every frame the client sent ran, while the last ones never did.
  That close now arrives as `unavailable` with 1013 and an empty reason;
  `frames_received` still counts every frame the gateway read. Found by
  seed 715 of the `shard_connections` simulation.
- **The TypeScript SDK refuses NaN and the infinities in JSON (#1404).**
  `JSON.stringify` writes them as `null`, so `ctx.json(200, {amount: NaN})`
  committed a body that said null, and a message body, a JSON frame or
  `ctx.state.setJson` did the same, where the Go, Python and Rust SDKs fail
  the turn. The SDK's JSON encoding now throws a `KronikError` of kind
  `json` for NaN, `Infinity` and `-Infinity`, also nested in an object or
  an array, as Go's does. Plain `JSON.stringify` still runs first, and the
  check walks the value only when its text has a `null`: text without one
  costs what it did, and the walk of a value with one costs about 2.4 times
  the fuel `JSON.stringify` spends on it (22.5 million for 1,000 rows of 10
  fields with a null in each). Finite numbers, strings and bigints encode
  as before. Log text (`ctx.log` fields and `console`) still writes them as
  `null`, so a log line does not fail the turn, as in Go.
- **Metric labels leave the node scrubbed for secrets (#1398).** Spans and
  audit lines scrub secret values and token spellings out of names and
  labels (ADR 0082), but `GET /metrics` and the OTLP metrics push copied
  label values as they were recorded: a secret value or token spelling in a
  secret's name (`kronik_secret_stale`), an actor kind or a foreign actor's
  name was exported as it was. Both now run every label value through the
  same scrubber as spans, built once per scrape and per push, and series
  whose labels are then the same are added together. While the secret
  inventory is not certified, `/metrics` answers 503 `SECRET_UNAVAILABLE`
  and the push skips its turn, as the other exporters stall.
- **Event webhooks deliver the events of every shard of a cluster
  (#1392).** On a cluster of more than one shard, `GET /v1/events` and
  `kronik events tail` read every shard's source (`actor-<s>`), but each
  `[[events.webhook]]` followed shard 0's log only: an event of another
  shard was never POSTed, and `kronik events webhooks status` looked
  healthy because shard 0's cursor moved. Each webhook now has a stream of
  each source, `<name>:actor-native` and `<name>:actor-<s>`, with a cursor
  of its own, on the leader of shard 0, which reads the shard's records
  from its leader and makes and signs the events as the feed does. The
  status shows each stream's cursor with its shard, and a replay of a
  shard's stream takes a position of that shard's source. A one-shard node
  keeps its single stream.
- **A blob write that fails no longer leaves a writer that can seal the
  wrong bytes or hold one of a turn's 64 writer slots (#1395).** The Go,
  Python and TypeScript SDKs send a write in host calls of up to 1 MiB.
  When a later call failed, the host kept the earlier ones, but the writer
  still described the buffer from before the write: a retry stored those
  bytes twice, and `Finish` sealed the part that went through although the
  write had reported an error. Go and TypeScript never dropped the host
  writer of a failed write either, so 64 large `Put`s that failed made the
  next writer trap the turn. A write that fails now ends the writer: the
  SDK drops it, and a later write or finish fails with `blob.finished`.
  None of these host errors goes away within a turn, so no retry could
  have succeeded. Go's new `BlobWriter.Close` drops a writer that is
  abandoned without a failure; it does nothing after `Finish`. A TypeScript
  `BlobWriter` can be dropped the same way with `[Symbol.dispose]()`
  (`using`). The Rust SDK's writer sends a full frame at the next write,
  flush or finish, so an error takes none of the caller's bytes and a
  non-empty write never returns `Ok(0)`.
- **`[log] segment_max_mb = 0` and `segment_max_age_s = 0` are refused at
  startup (#1397).** Either value closed the log segment after every commit
  batch, so a busy node made a new segment file every few milliseconds until
  the disk or its inodes ran out. A `segment_max_mb` whose size in bytes does
  not fit in 64 bits wrapped in a release build, to 0 at 2^44. The
  configuration check now refuses both zeros and that size before the log
  opens, and names the key. The defaults, 64 and 60, are unchanged.
- **A resent connection frame or close is in the audit export and links to
  the dead letter's trace (#1396).** `kronik dead-letters resend` of a
  failed connection frame or close stored the operator's audit on the new
  turn, but the audit export wrote a `resend` line only for a resent
  message, so the resend had no line and `kronik audit verify` did not miss
  one. Its span was also a root with no link to the dead-lettered turn. It
  now gets one `resend` line, with the token, the reason, the actor (per
  `[otel] actor_keys`) and `resend_of`, and never the frame, the close
  reason or the connection id; a `secret.reveal` in that turn carries the
  same audit. Its span links to the dead-lettered turn with `kronik.link =
  "resend"`, as a resent message's does. An operator close keeps its
  `connection.close` event and has no turn line.
- **The Go SDK no longer reads a blob body of 4 GiB or more as a short one
  (#1394).** `Request.Body`, `FetchResponse.Body` and a connection request's
  body converted the blob's 64-bit size to `int`, which has 32 bits in a
  wasm32 guest: a 4 GiB blob read as an empty body without an error, one of
  4 GiB and 100 bytes as its first 100 bytes, and one of 2 GiB or more as a
  `blob.range` error. A size that the guest's `int` cannot hold now fails
  with a `blob.too-large` error that points to `ctx.Blobs.Reader`, before
  any read. `Blobs.Reader` and smaller bodies are unchanged.
- **The Action's `promote` no longer passes when the newer run that should
  promote the new head failed (#1393).** When `main` had moved on, `promote`
  skipped an older commit's proposal and exited 0 if any newer push run of
  the workflow existed, whatever its state. A newer run that failed, was
  cancelled or timed out still counted, so the job was green while nothing
  deployed either commit. A newer run now counts only if it is for the
  branch's current head and is still requested, queued, pending, waiting or
  in progress, or finished with success. Otherwise the job fails as it does
  without a newer run, and prints the `kronik promote` command for the
  proposal it left.
- **`sudo kronik audit verify` no longer reads the nonroot service's log as
  root (#1391).** The command opened `branches/main/log` and `export.json`
  as root, by path: a link that the service user put in a segment's place
  was followed to a file only root may read, a FIFO there hung the command,
  and a large file was read whole. Against a data directory that the
  nonroot service owns, the command now reads only the master key (and the
  credentials of an `s3://` sink) as root, then gives up root, as `upgrade
  check` does, and reads the log, `export.json`, the stores and a `file://`
  sink as that user. A segment or `export.json` is opened only if it is a
  regular file with one link and at most 4 GiB, without following a link or
  waiting on a FIFO. A root installation's directory is verified as before.
- **`kronik blobs get` no longer stops a download that is still moving
  after 30 seconds (#1390).** The download used the event-stream client,
  which gives every body but a live event stream 30 seconds from the start
  of the request, and the daemon's counting pass before the first byte
  shared them. A large blob, or one over a slow link, failed with `event
  stream opening deadline elapsed` and left no file. A download now has the
  bound of every other request: it fails only when the daemon stays silent
  for an hour, before the response or between two parts of the body.
  `kronik events tail` keeps its opening deadline.
- **`kronik restore --dry-run` no longer creates a `file://` bucket
  directory, and no longer promises the newest snapshot (#1381).** The dry
  run opened the bucket as the shipper does, which makes a missing
  directory, and it runs as the caller: as root, a mistyped path became a
  root-owned directory while the command said nothing was written. A
  missing `file://` directory is now refused and left absent. As root
  against a nonroot installation, the dry run opens a `file://` bucket by
  descriptor, as the real restore's root phase does, following no link;
  and that restore's credentials step no longer makes the directory either.
  The dry run reads no manifest, so its text no longer says the newest
  snapshot would be installed: it says that it chooses none, and that the
  restore installs the newest snapshot the bucket's log reaches.
- **The shipper no longer reads a snapshot file whole to compress it
  (#1379).** Each file of a snapshot was read into memory and compressed
  into a second buffer before its upload, so a round of `kronik serve` held
  `state.db` or an actor database and its compressed copy at once, with no
  bound on either. A snapshot file is now compressed as it is read, in
  zstd's 128 KiB input chunks, and its compressed stream goes up in 8 MiB
  parts: one put when it fits in one part, a multipart upload above, as
  blobs already do. The objects are unchanged: `<file>.zst` holds one zstd
  frame and restores as before.
- **A failed read of an existing blob no longer replaces it (#1378).** A
  writer that finds an object with its blob's name reads the object's header
  and length to decide whether to claim it or replace it. A failed read was
  taken for a mismatch, so the writer's file was renamed over the object:
  with privacy mode turned off, a plain writer of a subject's blob could
  install plaintext over the sealed file. The read error now fails the write
  and the object stays in place. A header that reads and does not match,
  such as a damaged one, is still replaced.
- **A preview's blob cap counts the bytes its files take on disk (#1377).**
  `[fork] preview_blob_bytes` charged each blob its plaintext length, but a
  blob file is a 512-byte header plus the plaintext plus 4 bytes per frame
  (16 sealed). A 1-byte blob cost 1 byte of the cap and took 517 bytes on
  disk, so anyone with a preview's URL could fill about 129 GiB with
  distinct tiny blobs under the default 256 MiB cap, and an empty blob cost
  nothing. A restart seeded the cap with the file lengths, so the same
  space could then refuse every write. Writers now charge each blob's file
  length, header and frame overhead included, the unit the seed counts in,
  and an upload's `Content-Length` is checked against the room in that
  unit.
- **A secret that spells a fleet phase no longer stops the event feed
  (#1376).** An operational event read a fleet-state record's phase back
  from its `phase` detail, which the audit scrubber rewrites wherever a
  secret's bytes occur, so a secret such as `active` or `a` turned the
  phase into a marker. The projection then failed with `STORAGE_CORRUPT`:
  `kronik events` and the events API stopped at that record, and a webhook
  retried it without advancing, leaving every later event undelivered. The
  phase now comes from the typed `FleetState` record, as ADR 0105 requires.
- **A restore that cannot list `keystore/` fails with the store's error
  (#1375).** Any error listing the bucket's keystore backups, such as a
  denied list or an I/O error, was taken for a bucket without a backup. A
  KMS-keyed restore then said the bucket had no keystore backup and
  suggested `--allow-missing-keys` or `--without-keystore`, which install a
  node that cannot open its sealed values while the backups are still in
  the bucket, and a `--without-keystore` restore reported `none_in_bucket`.
  The restore now fails with the listing's error and writes nothing. A
  missing or empty `keystore/` is still `none_in_bucket`.
- **`kronik restore --without-keystore` removes the keystore the directory
  had (#1374).** The flag installs no keystore backup, so every sealed value
  stays unreadable, but a forced restore over a directory that had
  `keys/keystore.db` left it in place, and `kronik serve` opened the sealed
  values with those keys. A restore from a snapshot without a secret store
  likewise kept the directory's `keys/secrets.db`. Both are now removed,
  with their WAL and index, in the same install as the rest, and are durable
  before the new `state.db` takes its name. A restore into a fresh
  directory is unchanged and still reports `keystore: skipped`.
- **A `file://` ship target syncs each object before the round records it
  (#1373).** The local store wrote an object and returned without syncing
  the file or its directory, and the round then recorded the segment,
  snapshot, blob or keystore backup in `ship.json` or `ship-blobs.db`. A
  power loss after that could drop the object while the record stayed, and
  a recorded closed segment is not sent again, so the directory kept a hole
  for good. An upload to a `file://` target now returns only once the file
  and its directory are on disk, as an S3 put does. S3 targets are
  unchanged.
- **The admin event WebSocket checks Origin (#1366).** A cookie GET skipped
  the Origin check, and a WebSocket handshake is a GET, so a page on another
  port of the admin host could open `/v1/events/ws` with the operator's
  session cookie and read the admin event feed. A handshake authenticated by
  the session cookie now needs the exact configured Origin, as a cookie write
  does; another or a missing one is refused with `SCOPE_MISSING`. A bearer
  caller is unchanged, and so are the SSE stream and the event pages, whose
  answers CORS already hides from another origin.
- **An older answer no longer replaces a newer one in the admin UI (#1364).**
  The actor list and the dead-letter list showed whichever answer arrived
  last, so a slow filter could leave the table on another kind than the
  field named, and a Next in flight during a resend could replace the
  reload with a page from before the resend, which then offered Resend
  again. Only the latest load fills either list now, as actor history
  already did. An authentication failure (a 401, `SCOPE_MISSING`, or an
  unreadable 401 or 403) to a request sent with a previous bearer, such as a
  real approve, promote or resend, which runs to completion, cleared the
  bearer connected since. It now clears only the sign-in its request was
  sent with.
- **The page after a full list no longer says the list is empty (#1362).**
  `GET /v1/actors` and `GET /v1/actors/{kind}/{key}/history` set `next`
  whenever a page was full, so a list whose length was a multiple of the
  page ended with an empty page, and the admin UI showed it as "no entries".
  The dead-letter list had no `next`; the UI and `kronik dead-letters list`
  took a full page as proof of another. `next` is now set only when another
  entry follows the page, on a node and across a cluster's shards, and
  `GET /v1/dead-letters` (and the MCP `list_dead_letters` tool) returns one,
  which the UI and the CLI follow. A further page that comes back empty all
  the same, because the list changed in between, keeps the rows on screen
  and says no further entries follow.
- **A fork turn in the admin UI's proposal diff no longer signs the operator
  out (#1361).** The diff linked every fork turn id to its turn view. A turn
  of a fork built with personal data needs `pii:read`, so a session without
  it got `SCOPE_MISSING`, which clears the session and the bearer. Without
  `pii:read` the diff now shows that fork's turn ids as text and sends no
  request for them; its production turns stay links. With `pii:read`, or for
  a `--no-pii` fork, the fork turns open from the diff as before.
- **A fork send or foreign add that cannot scrub its answer changes nothing
  (#1360).** `POST /v1/forks/{name}/actors/{kind}/{key}/messages` (`kronik
  send --fork`) and `POST /v1/foreign` (`kronik foreign add`) ran the turn or
  declared the actor and then answered 503 `SECRET_UNAVAILABLE` while the
  secret inventory was not certified, as after a restart or while a rebuild
  fails. A retry sent a second message into the fork, or got
  `FOREIGN_EXISTS`. Both now load the inventory before the change, waiting as
  a mutation's reason does, and are refused with 503 before it when it does
  not load: no fork turn, no `fork.send` audit, no foreign actor and no image
  fetch. A retry is the first attempt. The inventory taken before the change
  scrubs the answer if the inventory is lost after it.
- **An operator send or resend answers with its reply scrubbed as the turn
  view shows it (#1358).** `POST /v1/actors/{kind}/{key}/messages` and `POST
  /v1/dead-letters/{id}/resend` (`kronik send`, `kronik dead-letters
  resend`) returned the turn's reply and outcome message as recorded. A
  turn's own scrub covers only the secrets it fetched or revealed, so a
  turn that echoed a secret value from its state showed it in the clear,
  where `GET /v1/turns/{id}` shows `[secret:NAME]`. Both answers now go
  through the same scrub, also for a dead letter of another shard, which
  shard 0 scrubs. While the secret inventory is not certified they answer
  503 `SECRET_UNAVAILABLE` after the turn has run, rather than the reply,
  and the message names the turn: do not send it again. A dry run and a
  reply without a secret value are unchanged.
- **An isolated sample no longer counts the roots it skipped as verified
  (#1351).** A replay or proposal in `--mode isolated` with `--sample` below
  100% reported the window's end as `verified_through_lsn`, and promote
  recorded it on the deployment, so the switch counted the root inputs the
  sample never ran as verified. Such a diff now reports the fork point, and
  `kronik promote` refuses its proposal with `BAD_REQUEST` before catch-up,
  a dry run too; propose again with `--mode both` (the default), `--mode
  continuous` or `--sample 100%` (ADR 0184). `both` and `continuous` still
  verify the whole window, sample or not.
- **The MCP `rollback` tool refuses a `by_replay` that is not a boolean
  (#1357).** Only a JSON `true` chose the rollback via replay; a string
  `"true"`, a number or any other value fell through to `POST
  /v1/deployments/{epoch}/rollback`, which switches production back with
  only the `promote` scope, for a caller who asked for a rebase proposal
  (`propose` and `pii:read`). Such a value is now a tool error with
  `BAD_REQUEST`, as is a `mode` that is not a string or a `threads` that is
  not a non-negative integer, and no route is called. A boolean `true`
  still creates the rebase proposal, and `false` or no `by_replay` still
  rolls back.
- **A cached model answer is not served to a turn that has seen personal
  data (#1350).** The model simulator declines a turn that has seen a
  subject or a secret, or ran SQL (ADR 0015), but it checked that only
  before asking the model. When the proposal's cache already held the
  answer to the request, filled by an earlier clean turn or by the same
  turn before it read tagged state or used a secret, the turn got the
  cached answer and the effect was graded `model`. The check now runs
  before a cached answer too: such a turn fails closed with `replay: no
  recording`, and the model is not called. The cache entry stays, so a
  clean turn with the same request still gets it. A recorded-only replay,
  such as `promote --dry-run`, declines the same way.
- **A replay does not hand a body from before an erasure to the fork's
  guest (#1348).** Continuous and isolated replay copy a timer's or a
  message's body into their queue when the turn that sends it runs, or
  when the store holds it at the fork point. When an erasure in the window
  came between that copy and the turn that receives it, the fork's guest
  still got the body from before the erasure: in mode `off`, or for a
  value an earlier fork turn produced, the plaintext. Production fails such
  a turn with `SUBJECT_ERASED` before its guest runs (ADR 0123). Applying
  an erasure in a replay now tombstones the subject's values in what the
  queue holds from before it. A fork turn whose input holds a tombstone
  fails with `SUBJECT_ERASED` before the guest runs, and its record holds
  the tombstone, as production's does. A `kronik upgrade check` or a
  proposal whose window holds an erasure no longer runs the new code on
  the erased subject's data. The turn is still reported as unverifiable.
- **A rebuilt preview starts no copies of foreign actors (#1349).** Creating
  a preview replayed with copies skipped, but the first request after a
  daemon restart, or after an erasure dropped the preview's state, built it
  again with the skip left out. That replay started sandbox copies of
  `fork_mode = "sandbox"` foreign actors and sent production's recorded
  calls into them, and the copies' answers went back to whoever had the
  preview's URL, which ADR 0025 rules out. Every replay of a preview's state
  now starts no copies: the actor is `recorded`, and `options.foreign[].why`
  says "a preview starts no copies". Proposals, `kronik replay`, catch-up
  and messages into a fork still start copies.
- **A later usable subordinate range is used when an earlier one overlaps
  (#1342).** The `kronik` user's subordinate range was the first line of
  `/etc/subuid` or `/etc/subgid` for it that was large enough; when that line
  overlapped another allocation, a later line for the user that overlapped
  nothing was never considered, so `kronik serve --init --rootless` refused
  the file as an insufficient range and `kronik userns pin` found no safe
  range. The range is now the first line for the user, of 65,536 ids at or
  above 100000, that overlaps no other line. A file whose every such line
  overlaps is still refused, and init still appends no range to it.
- **The cluster membership commands take a reason and a dry run (#1196).**
  `kronik cluster init`, `join` and `leave` changed membership with no
  `--reason` and no `--dry-run`, which I12 asks of every mutation. They now
  require `--reason`: a missing or blank one fails with `REASON_REQUIRED`
  before anything is written or sent, so a script that runs them needs the
  flag. The record that adds a member or marks it removed keeps the reason,
  the time and `unix:uid=<n>` of the user who ran the command
  (`ClusterMember.audit`, a new field; a record without it still decodes),
  and `init` appends member 1's record to the log, with one shard too. Each
  such record is a `cluster_member` line of the audit export, `kronik audit`
  and the events feed, with the action `cluster.init`, `cluster.join` or
  `cluster.leave`. `--dry-run` writes nothing: `init` prints the shards,
  member 1's addresses, the actors that stay on shard 0 and the files and
  records it would write; `join` checks the token, the data directory and
  the master key's path, and makes a TLS handshake with the token's member
  without using the token; `leave` prints the shards that have the member
  and the ones it leads (ADR 0171, amendment of 2026-12-08).
- **A corrupt image layer of the right size is fetched again (#1341).** A
  start checked only the size of an image's layers in the blob store, and
  the unpack that then found a layer's digest wrong left the file there, so
  every later start of the actor failed on the same file until it was
  removed by hand. A start that is going to unpack the image now reads
  every layer through SHA-256 first and fetches a corrupt one again from
  the recorded source, and a layer that fails the unpack's own check is
  deleted. A start that keeps its bundle still reads no layer.
- **A checkpoint whose `runsc pause` fails resumes the sandbox (#1340).**
  A foreign actor's checkpoint returned at once when `runsc pause` exited
  non-zero or was killed at its 30 s timeout, without the resume that every
  other failed step gets, so a sandbox that the pause had stopped could stay
  paused while the actor was still `running` and its calls waited until
  they timed out. Every failure after the pause has been spawned now goes
  through the resume, which is retried twice and kills a sandbox that still
  does not resume, so its supervisor restarts it.
- **A foreign actor restarts after its container could not be deleted
  (#1339).** When `runsc delete` or `runc delete` failed or timed out after
  an exit, the supervisor only logged it, and the next start ran the same
  container id, which was still registered: the actor stayed in backoff
  until the daemon restarted. The next start now deletes the id again first
  and, while that fails, fails with the delete's error instead of running.
  At the daemon's start, a runtime whose leftovers cannot be listed is
  listed up to three times; if it still fails, each of its actors deletes its
  own container before its first start. An exit is reported as out of
  memory only when the cgroup's `oom_kill` count rose during that run: a
  cgroup a failed delete kept no longer turns a later clean exit into
  `oom: true`.
- **A microVM actor restarts after its VMM outlived the launcher (#1338).**
  After an exit or a stop, the supervisor removed a microVM's jail at once,
  and the removal refuses a cgroup that still has a process: the VMM runs in
  a PID namespace of its own and can still be exiting when its launcher has
  been reaped. The jail's directory stayed, and every later start of the
  actor failed with `creating a new private microVM launcher directory`
  until the daemon restarted. Cleanup now kills the VM's whole cgroup and
  waits until it is empty before it removes the jail, as a fork's copy
  already did, and the next start removes what is left first; while the old
  cgroup keeps a process, the start fails and backs off, and no second VMM
  starts.
- **The rate limiter's memory is bounded (#1331).** The limiter kept a
  window for every (kind, grant, host) it had paced until the process
  exited, so a guest under a wildcard grant could grow it with each new
  host, and a window kept the last N send times for any N up to
  4294967295. A window idle for longer than its period is now dropped, the
  limiter keeps at most 65536 windows (a new key while all of them are in
  use waits until one goes idle), and `kronik grant --rate` refuses N
  above 10000 with `BAD_REQUEST`. A larger N already in the log is paced
  as 10000, slower than recorded, never faster. `1/s`, `60/s` and a grant
  that changes its rate pace as before.
- **A contract fake strips its server's path only at a segment boundary
  (#1330).** A `ContractFake` removed the path of `servers[0].url` as a
  text prefix, so with `https://payments.internal/v1` a fork's request for
  `/v1charges/search` or `/v1refunds` got a synthetic answer of
  `/charges/search` or `/refunds`, paths the contract does not have at
  that URL. The base is now removed only when the path equals it or goes on
  with `/`: `/v1/charges/search` is answered as before, and `/v1charges/...`
  is left unmatched.
- **An upload for an actor of another shard gets its kind's limits (#1327).**
  On a cluster of more than one shard, the leader of shard 0 read every
  request for another shard's actor with the gateway's fixed 1 MiB
  (`max_body`) and the 30 s whole-body timeout before it forwarded it, so
  a kind whose code reads blobs refused a body above 1 MiB, or one slower
  than 30 s, unless its actor was on shard 0. Such a request now gets the
  kind's body phase: a shard that the leader of shard 0 also leads reads
  the body as it arrives, as on one node; for a shard another member
  leads, the body is read into memory up to the kind's upload size, under
  the gateway's fixed 30 s idle timeout and `[gateway] upload_min_rate`,
  and the cluster port carries at most 63 MiB of it. A kind that does not
  read blobs keeps `max_body`.
- **A stub on an IPv6 target takes the URL a guest sends (#1329).** An
  `http:` target stores an IPv6 literal without brackets (`http:::1`), and
  the check that a stub's `url_prefix` is on its target compared the two as
  text, so `kronik stubs set` refused `http://[::1]/v1/` and accepted only
  `http://::1/`, a URL no guest can fetch. The check now compares the
  prefix's host as a grant does, brackets or not: `http://[::1]/v1/` and
  `https://[2001:db8::1]:8443/` are on their targets, and a prefix on any
  other host is still refused.
- **A table holds 100,000 elements, and the reference says so (#1319).**
  The limits reference and ADR 0001 said a guest could grow a table to
  1,000,000 elements, and the runtime's limiter allowed that, but the
  instance pool's table slot holds 100,000, so `table.grow` past 100,000
  returned -1. One constant now sizes the pool's slot and bounds the
  limiter, and the reference and the ADR say 100,000. Guests see no change.
- **A microVM's working directory on `/data` belongs to the image user
  (#1318).** When the image's working directory was under `/data` and not
  on the drive yet, guest PID1 made it as root with mode `0755`, so an
  image user other than root could not write its own working directory.
  PID1 also followed symbolic links while making it, so a link the actor
  left on `/data` made the missing directories at the link's target, off
  the persistent drive. PID1 now makes the missing directories one at a
  time without following a link, owned by the image user under `/data`,
  and fails the boot when a link is on the way. A working directory that
  exists is left as it is, and only the `/data` mount point is reowned.
- **A microVM's guest syncs only after the processes it killed are gone
  (#1317).** On a graceful stop, guest PID1 sent `SIGKILL` to the processes
  that outlived `SIGTERM`, looked once for any that had ended, and synced
  and restarted the VM. `SIGKILL` takes effect when a process next runs, so
  a killed process could still write to `/data` during the sync or after
  it, and that write was lost. PID1 also waited without end for an
  application stuck in uninterruptible I/O, until the host killed the VMM
  without any sync. PID1 now waits up to a second after `SIGKILL` until no
  process is left, and goes on to the sync when an application that
  `SIGKILL` has not ended is still there a second later.
- **A spooled `wasi:http` request body and its effect have one subject
  (#1316).** A body past the blob threshold was spooled into a blob of the
  turn's subject when it passed the threshold, while the `http.fetch`
  effect took the subject the turn had when the body was finished. A
  `set-subject` in between sealed the blob under one subject and recorded
  the request under another, so erasing either subject left part of the
  request behind. The effect now takes the blob's subject; a body that
  stays inline still takes the subject the turn has when the effect runs.
- **`state.keys` returns at most 100,000 keys of 16 MiB together
  (#1315).** It read every committed key matching its prefix onto the
  daemon's heap, with no cap and no yield, so an actor whose keys had
  accumulated over many turns could make one call allocate its whole key
  set. The store now stops one key past the cap, and a prefix that matches
  more fails the turn with `TURN_TOO_LARGE`; it does not return part of the
  set. A prefix under the cap lists every match in order, as before. The
  WIT reference, the error catalog and ADR 0149 state the cap.
- **`kronik cluster leave` returns once the member is out (#1190).** A
  member that leaves stops hearing the leader of shard 0 as soon as shard 0
  has taken it out, which comes before the shards it led have. Its daemon
  then answered `shard 0 has no leader now; waiting` until the command gave
  up after three minutes with `UNAVAILABLE`, saying that the member was
  still in some shard when no shard had it. It now asks the other members
  which shards still have it, and the command returns within seconds.
  `scripts/cluster-leave.py`, which the nightly `cluster` job runs, leaves
  the member that leads shard 0 under load and checks that no acknowledged
  write is lost.
- **A cluster member says that `[ship]` uploads shard 0 only (#1185).**
  On a cluster of more than one shard, the shipper uploads shard 0's log,
  snapshots and blobs, and `kronik restore` brings back shard 0's actors
  only; the health field and the metric stayed green while the other
  shards reached no bucket. The member now logs `shipping covers only
  shard 0 of the cluster's N shards` when it starts to ship, and the
  operations guide and the design's §9 say what is shipped. `--shards 1`
  ships the whole cluster.
- **A `wasi:http` body written in one blocking call is sent (#1313).**
  `blocking-write-and-flush` of more than the outgoing channel (two 1 MiB
  slots) waited for the frames it had just queued, and the turn trapped
  as if that wait could never finish. Drive takes those frames and the
  write continues. A drive that leaves the stream unwritable still traps.
  A body past the blob threshold is spooled, as a write in smaller pieces
  already was.
- **A `call` charges its request blobs before it enqueues (#1311).**
  The request was pinned to the sender without the quota check `send`
  and `schedule` make. A timed-out call could park blobs the turn never
  checked. The request and the compensation are charged together, each
  hash once, and a set past `blob_bytes_per_actor` traps with
  `BLOB_QUOTA_EXCEEDED` before the call is enqueued.

- **A disabled or deleted historical secret version no longer revokes the current value (#1300).**
  A GCP or Azure catalogue page that also names an enabled version still
  yields that version, and reports the disabled, destroyed, or soft-deleted
  ids instead of failing the page. A fetch of one destroyed GCP version is
  `VersionGone`; a denial of one version clears only that version.

- **An extra Ed25519 hex digit no longer signs as the first 64 (#1328).**
  `crypto.sign-ed25519` accepts a 32-byte seed, raw or as 64 hex
  characters, and one leading or trailing whitespace byte around that
  hex. A 65th byte that was not whitespace was ignored, so two secrets
  signed the same. That secret is now the same error as a short key,
  and nothing is signed.

- **A failed rebase feed no longer skips the records it did not apply (#1279).**
  The shadow's counters move only after those records are applied, so the
  same feed applies them on the next try. A switch whose counters name
  turns the shadow has not applied is refused, and that shadow is not
  installed.

- **A follower's gateway hop is not the client (#1232).**
  The leader accepts `X-Kronik-Forward` only when it is a MAC, under the
  cluster key, of the connection's source and the address the follower
  appended. That address is the peer: the subject is accepted when it
  would have been from there. The hop is exempt from the gateway's
  per-client connection share; it is not counted as the follower or as
  the appended client. Members are not added to `trusted_proxies`.

- **A timer rescheduled while the node is starting fires at the new due (#1243).**
  The wheel was filled from timer rows read before a recovered turn ran. A
  reschedule that committed in that window was put back at the old due, and
  the fire was dropped until the next start. The wheel is filled from the
  rows after those turns may have committed. A cancel in that window is not
  put back.

- **A cross-shard send refused before queue is not reported as may have run (#1237).**
  The leader's `NOT_LEADER` before enqueue is retried, as a link refusal
  is. A node that has already stopped, or a lookup that fails before
  enqueue, is returned as that error. A lost answer after the turn was
  queued still says it may have run and is not sent again.
- **A `send-now` frame is scrubbed like a buffered send (#1240).**
  A revealed secret in a `connections.send-now` frame is replaced with
  `[secret:<name>]` before the frame is handed to the connection and before
  it is stored in the effect request, with privacy mode on or off. If
  scrubbing fails, the frame is not sent and the effect records
  `HOST_REDACTION_FAILURE` without the frame. A re-run still matches the
  guest's frame and does not send the secret.
- **A cluster replicates a record of the log's full size (#1173).**
  A Raft frame is cut below the `/raft` body limit, which holds one record
  of 128 MiB plus its framing. Other cluster routes stay at 64 MiB. A
  backlog is no longer refused as one frame. A message that does not fit is
  sent alone, so a size refusal cannot take other groups' heartbeats. A
  refusal for any other reason still drops the frame.

- **A superseded secret version is no longer served as the one in force (#1298).**
  On a cluster of more than one shard, a reserved built-in version that a
  start finishes behind a newer one is `ACTIVE` with epoch 0: it was never
  in force. Shard 0's leader treated that 0 as an epoch, so a shard still at
  the older epoch was told the secret was gone, or was handed that version.
  The answer is the newest version whose epoch is a real epoch at or below
  the asker's. A version from before the cluster had several shards, which
  is also epoch 0, is still served.

- **An empty keystore copy is no longer reported as no such key (#1301).**
  A shared sealer whose copy was not installed yet answered every blob
  key lookup as missing. A plaintext blob of an erased subject was then
  readable, and a call that named it was recorded as a success. The copy's
  error is now unavailable: the read fails closed, and the call is a
  missing prerequisite. A sealer with no keystore at all still answers
  missing.

- **A retried keystore install no longer keeps an erased subject's wrapped key (#1302).**
  Staging a backup deleted the previous stage file's rows before
  `secure_delete` was on, so a crashed cluster install retried with an
  erasure left those wrapped keys in `keys/keystore.db`. The stage
  connection now sets the same pragmas as a live keystore before that
  delete.

- **An erasure inside a fork overlay no longer defers later foreign keys (#1283).**
  Erasure deferred foreign-key checks and left them deferred when an outer
  savepoint was still open. A fork turn after that erasure could insert a
  child with no parent and record it. The deferral now ends with the erasure
  savepoint, so that statement fails as it does in production. A parent and
  child of the same subject still erase together.

- **A rebase switch no longer keeps a discarded database's secret scans (#1284).**
  Replacing an actor database reloads which secrets were scanned from the
  file now connected. A secret the discarded database had scanned, and the
  new file had not, is removed from cells that file still holds on the next
  reveal. A snapshot restore does the same.

- **A finite log read no longer hides a corrupt segment (#1253).**
  `LogReader::read` of a finite range, and `EnvelopeReader::read`, returned
  the records before a hole and reported success. A caller that asked
  through an applied LSN could not tell that prefix from the range, and a
  follower was told the entries were missing. A hole at or before that LSN
  is now `STORAGE_CORRUPT`, in the active segment as well as a closed one.
  A read through `Lsn::MAX` still returns the valid prefix of a torn active
  tail. An envelope read that stops at its byte cap still resumes at the
  next LSN.

- **A crash after a segment roll no longer hides the applied head (#1256).**
  The new segment's header is fsynced before its first record. Open treated
  that empty segment as the whole log, so the node never published the
  applied head and a native source capture failed until another record was
  applied. Open now reports the previous segment's last record. An empty log
  still has none.

- **Closing an open turn no longer strips a record the gate admitted (#1242).**
  The log stores sealed values. The close billed that ciphertext and then the
  seal allowance again, so effect payloads and compensations that fit when the
  turn ran were left out. It now bills the plaintext, as a live turn does.

- **An erased subject's HTTP answer is no longer a successful call (#1245).**
  A tombstoned header, or a blob of the erased subject, is the call error
  `SUBJECT_ERASED` on a callee that committed, not a reply that keeps the
  blob reference. A direct HTTP response is the same code, not that blob.

- **A secrets refresh no longer ends `kronik events tail` (#1228).**
  A page that meets the refresh answered `SECRET_UNAVAILABLE`, so `kronik
  events list` failed and `kronik events tail` ended. A page now waits for
  the next certified inventory, for the same bound a mutation waits. The
  tail continues from its cursor. A lasting failure still fails the list
  and ends the tail, and the client reconnects with that cursor.
  `scripts/cluster-lists.py` reads event envelopes only, and when the event
  it wants did not arrive it reports the tail's return code and output
  instead of `KeyError: 'source'`.

- **A lost answer no longer repeats a cross-shard `kronik send` (#1170).**
  If the message may have run, the command reports that uncertainty and
  points to the actor's history instead of sending it a second time.

- **Security: Wasmtime 50.0.4 (#1169).** Existing data needs a passing
  `kronik upgrade check` with the new binary before startup. The patch
  fixes 18 advisories without changing the engine settings or ignoring any
  advisory. Their reach in the v0.6.5 daemon, by RUSTSEC-2026 identifier:
  - **0634, 0637, 0638, 0646:** Kronik compiles untrusted components with
    Cranelift and meters turns by fuel. The fixes cover large function
    frames and branch offsets, work out of proportion to the fuel charged,
    and instantiation of components with nested resources.
  - **0629, 0639:** Kronik uses the affected WASIp2 HTTP body writer, but
    buffers requests and checks the body before sending it through the fetch
    gate; forwarding excess bytes was not established. The Spectre fix
    hardens bulk memory operations. The native engine uses Wasmtime's default
    memory guards and guests see logical time, not a high-resolution clock;
    disclosure in this configuration was not established.
  - **0631, 0632, 0635, 0636, 0640, 0641, 0644, 0647:** Kronik keeps
    the default HTTP field limit, below the threshold for 0631. It does not
    build WASIp3 HTTP (0632), guest component-model async (0635, 0644,
    0647), call hooks (0636, 0641), or the host GC downcasts (0640).
  - **0633, 0642, 0643, 0648:** The host instantiates whole components,
    not extracted non-exported modules (0633). It does not synchronously
    re-enter Wasm on another native stack (0642) or call back into the guest
    from a resource destructor and suppress a trap (0643). The actor WIT
    exposes no list with a zero-sized element (0648).
- **CI exercises secret version allocation and backend outages (#1177).**
  `scripts/ci.sh dst` runs the M23 `allocator` and `secret-outage` scenarios
  over 200 seeds each; the `nightly` workflow's `dst-seeds` job runs them
  over 10,000 each. Both run every seed twice and compare the traces.
- **A refused OIDC sign-in returns the reviewer to the admin UI (#1191).**
  Login and the callback answered every refusal with the same
  `UNAUTHENTICATED` JSON document, so the browser stayed on the callback
  URL with the authorization code and state in the address bar, and the
  daemon logged nothing an operator could use. A refusal is now a redirect
  to `/ui/?sign_in=refused`. The page says sign-in failed, links to sign-in
  again, and moves focus to that error. The daemon logs the cause class
  (`no_binding`, `expired_or_reused`, `provider_error` or `unavailable`)
  and not the code, state, cookie or subject.
- **An approval names the diff its caller read (#1187).** `POST
  /v1/proposals/{id}/approve` takes an optional `diff_hash`. Another hash
  than the proposal's current diff answers `APPROVAL_DIFF_MISMATCH` (409)
  and records nothing, a dry run included. Before, a real promote that
  catch-up refused replaced the diff, and an approve sent from a page or an
  output read before it was recorded for a diff nobody had seen. A request
  without the hash, as a released client sends, still approves the current
  diff. `kronik approve --diff-hash <hash>` names the diff read, which
  `kronik diff show` prints for a proposal as `Diff hash`; without it the
  command prints the full hash it approved, in a dry run too, where it
  stopped at ten hex characters. The admin UI's approve form sends the hash
  of the diff its page rendered, and after a real promote that catch-up
  refuses, or an approval refused for another diff, the page reloads the
  proposal and shows the diff the daemon holds. The session, the typed
  reason and the refusal stay.
- **A member that joins again with an empty log catches up from the same
  leader (#1184).** The leader kept the match point from the member's old
  disk, so every refusal of that index was probed again there: the member
  stayed empty, `metadata_lag` stayed small, and the exchange grew without
  a bound. A refusal at or below the match point now drops that follower's
  progress and probes from its hint, and a reply from before the drop is
  ignored. A member restored from an older copy is checked the same way,
  from the next heartbeat after it has been quiet. `metadata_lag` is then
  the committed entries the member has not acknowledged. A member that is
  gone for good still cannot be removed except by its own `kronik cluster
  leave`.
- **A shipping round no longer reads the retained log when nothing new is
  waiting (#1188).** Every round read every segment into memory before it
  consulted `ship.json`, so the cost of an idle round was the whole
  history, on a runtime worker, and a segment retention deleted between
  the listing and that read failed the round. A round now reads a closed
  segment only when `ship.json` does not list it or a reseal mark names
  it, and the active segment only when its length has changed. The read,
  the record scan and compression run on the blocking pool. A segment that
  is gone by the time it would be read is skipped, and the round continues.
- **`kronik cluster leave` fails at once when the member's daemon has not
  answered (#1183).** The command retried every transport error for three
  minutes in silence, including a daemon that was never there, and then
  said the member was still in some shard. A transport error before the
  first answer now fails within seconds with `UNAVAILABLE` and names the
  address. After a first answer it still waits through the restart that
  handing over shard 0 causes, and prints what it is waiting for. Every
  cluster command reports a failure through the CLI's renderer, with a
  code and a hint. `cluster init`, `token`, `join` and `leave` refuse
  `--json` (exit 2); `cluster status --json` prints the status on one
  line, and a failure as the error JSON.
- **The operations guide no longer tells a host to publish an `AAAA` record
  for a gateway that only listens on IPv4 (#1193).** The default
  `http_listen`, `0.0.0.0:443` with TLS, and what `serve --init` writes
  accept IPv4 only, so every connection to the `AAAA` address was refused.
  The TLS section and the `[server]` table now say so, and that
  `http_listen = "[::]:443"` serves IPv6 and IPv4 on one socket; the
  preview section's wildcard `AAAA` advice points there. A test starts a
  daemon on `[::]` and gets an answer on `127.0.0.1` and on `::1`. The
  defaults are unchanged.
- **An admin UI approve, promote or resend submitted from the keyboard no
  longer drops focus to the document (#1182).** The button is disabled
  while its request runs, and a disabled button loses focus; nothing gave it
  back, so after every dry run a keyboard user had to find the form again
  from the top of the page. When the result is shown, focus returns to the
  button, so a second Enter acts on the form, or, when the form is done, as
  after a resend, to the result's heading. Focus moved elsewhere during the
  request stays there, and a failure still moves focus to the error.
- **A cluster member decides from the stop's class, not its words, whether
  a shard's group lost its leadership (#1179).** Two string tests decided
  it: the group reopened a shard as a follower when its stop began
  "leadership lost", and the node answered `NOT_LEADER` and logged no
  storage failure when the text held "leadership". They disagreed. A leader
  that began a new term while its node's writer owned the log ("leadership
  changed while a node's writer owns the log") was not restartable, so on a
  shard above 0 it ended the member's process, yet its node answered
  `NOT_LEADER`. A node append that the shard refused because its leadership
  was going ("not the leader") had the opposite problem: the shard reopened
  as a follower, but the node logged a fatal storage failure and answered
  `UNAVAILABLE`, so clients did not send again to the new leader. The stop
  is now a typed value (`kronik_log::Stop`), either a lost leadership or a
  failure. It is set where the stop happens and passed through the log
  writer to the node. The group's restart, the node's log line and the code
  a held request gets all read it. Both stops above are lost leaderships:
  the shard reopens as a follower (losing shard 0 still restarts the
  member, ADR 0169), and held requests answer `NOT_LEADER`.
- **`kronik restore` and `kronik upgrade check` choose their error code from
  the error, not from words in its message (#1178).** Both searched the
  message of a library error for words such as "does not match" or
  "corrupt". A segment in the bucket that does not decode was answered
  `BAD_REQUEST`, with a message that said `STORAGE_CORRUPT`; a replay that
  lacked a recorded prerequisite was `INTERNAL`; and any message of `upgrade
  check` with "corrupt" in it, a path for one, was `STORAGE_CORRUPT`. A
  restore now refuses a damaged bucket copy with an error of its own: a
  snapshot file that does not match the manifest, a manifest path that is not
  a plain relative path, a component whose content does not match its name,
  or a segment that does not decode is `STORAGE_CORRUPT`, with a hint that
  says the copy is damaged; a destination that already holds state and a
  bucket with no snapshot its log reaches keep `BAD_REQUEST` and their hints.
  `upgrade check` returns a typed error that keeps the log's, the store's and
  the replay's: a damaged log or state is `STORAGE_CORRUPT`, a missing
  prerequisite has its own code, and anything else that is not a known class
  is `INTERNAL`, whatever its words.
- **A cluster's member that falls behind catches up across a segment roll
  (#1171).** A shard's leader keeps the shard's newest entries in memory
  (64 MiB for shard 0; for another shard 64 MiB divided by the number of
  shards, at least 1 MiB) and reads older ones for a follower from the log's
  files. The reader kept the image of the segment it had read last, also
  when that was the active segment, and used the image again once the
  segment had closed, without the entries the segment had gained in between.
  A follower that needed one of those was sent nothing, at every heartbeat,
  and stayed behind on that shard until the shard's leader restarted or
  changed, with no line in any log; only `under_replicated` in `kronik
  cluster status` showed it, and the shard stopped committing when its other
  follower failed. The reader now keeps the image of a closed segment only.
  On three machines with 16 shards and the default segments of 60 s, a
  member that was stopped twice around a segment's roll, each time while one
  shard grew by 6 MiB or more, stayed at entry 66 of 114 of that shard for
  as long as it was watched, and a write to the shard was answered 504 once
  the other follower stopped; with this change the member held every entry
  3 s after its start, and the write was answered. A leader that drops an
  append because entries it holds durably are neither in its memory nor in
  its log's files now says so: `dropped an append: its entries are not in
  the log`, with the shard (`group`), the follower (`to`) and the first
  entry (`first`), once for each entry that a follower waits at.
- **Nodes that join a cluster at the same time get a member id each
  (#1172).** The leader of shard 0 chose a joining node's id before it had
  recorded anything, and outside the lock that orders shard 0's membership
  changes. Two `kronik cluster join` requests that overlapped, from two
  addresses, got the same id and a certificate for it: both reported
  success, the members' book kept only the second address, and the node
  recorded first started and never heard a leader. On three machines, 28
  of 34 pairs of joins started within 10 ms of each other got one id. The
  leader now chooses the id and writes its record under that lock, one join
  at a time, and each address gets an id of its own. It chooses once its
  members' book has read every record that has committed: the book is
  filled after the commit, by a task of its own, so a node that joined
  again right after its first join could be given a second id for its
  address. A join that waited for the book while shard 0 changed its leader
  is refused ("shard 0's leadership changed"), and the node joins again.
- **A cluster's group of one voter confirms a membership change (#1172).**
  A leader compared a membership change with its group's status as soon as
  the change had committed. A group of one voter, while its leader's node
  has not yet taken over its log, commits a change in the step that appends
  it and before its status shows it, so the leader could report "another
  membership change came first" for a change that had taken effect: to a
  join made in that moment, which failed, or in the log of the shard's own
  upkeep. The leader now compares with the status that follows the change's
  commit.
- **A cluster's follower fsyncs an append once, not three times (#1189,
  ADR 0168).** A follower rewrote its Raft state file before every append
  that carried entries: a temporary file and its fsync, a rename and the
  directory's fsync, and only then the entries and their fsync. An append
  changes the state only when it starts a term's run, carries a
  configuration or replaces a suffix, and a follower now saves the state
  for those appends only. Every commit in a cluster waits for a follower's
  answer, so every turn carried the two extra syncs: on a cluster of three
  KVM guests, a turn's median went from about 6 ms to about 5 ms. A member
  that starts on a state file ahead of its log (it stopped between the
  save and the write, or after it cut a suffix and before it saved the
  state without it) saves the file again, without what the log lacks,
  before it writes anything; until now its first append did that as a side
  effect.
- **`kronik serve --init` installs the nonroot service by default (#1098,
  ADR 0062).** The maintainers ruled on 2026-12-05 that the nonroot service
  of M21, until now the opt-in `--init --rootless`, is the default from
  0.7.0: its installed proofs passed on Ubuntu 24.04, the install target, on
  2026-11-14 and again on the `v0.6.5` release commit, on GitHub-hosted
  virtual machines only (no other distribution, no hardware). **A root
  installation reruns `serve --init` with `--root`.** Without a flag,
  `serve --init` refuses an existing root installation with
  `ROOTLESS_UNAVAILABLE` before anything is written, and the hint names
  `--init --root`; it never converts one (ADR 0063). A host whose systemd
  is older than 255, or that lacks cgroup v2 or user namespaces, stops and
  names `--init --root` too; it never gets the root service by itself.
  `--init --root` installs the root service as before, the unit of v0.4.1
  byte for byte, and an upgrade does not run `serve --init`, so an installed
  service keeps running as it is.
- **`kronik secret restore` repairs a lost version of a linked secret too
  (#1161, ADR 0177).** A node restored from a bucket whose newest snapshot
  predates a version of a linked secret has no scrub-only copy of it (ADR
  0142). When the backend no longer serves that version either, every read
  that scrubs answered 503 `SECRET_UNAVAILABLE` for good, and `secret
  restore` answered `SECRET_EXTERNAL`. It now takes such a version, as it
  takes a built-in one: the value must match the version's keyed hash in
  the log, the node must have no copy of the version, and the value is
  written as the version's scrub-only copy, never as a value that a turn, a
  read or an answer can use. The reads come back without a restart; each
  attempt is an audit event, and a cluster's followers copy the store at the
  `secret.restore` event, as for a built-in version.
- **`/mcp` over TCP refuses a request that carries `Origin` (#1100, ADR
  0008).** With `--api-listen`, a request to `/mcp` with an `Origin` header
  is answered 403, whatever its value; one without it is served as before.
  Only a browser sends `Origin`, and no MCP client outside one does. Over
  TCP `/mcp` still accepts any `Host`, and on the Unix socket only loopback
  `Host` names. ADR 0008's amendment and the security guide say what the
  TCP listener checks, and why.
- **No exported span lasts zero time (#1156).** A callee whose turn lay
  wholly after or before its caller's `actor.call` span was clamped onto
  that edge with no duration, and an effect done within its first
  microsecond had none either. Jaeger 2.22 reports such a span as one of
  negative duration, and `demo/vps-otel.sh` failed on it now and then.
  Every span now lasts at least 1 µs: a clamped span keeps 1 µs at the
  edge it landed on, and an effect span is at least 1 µs long, as a turn
  span already was.

## v0.6.5 — 2026-12-04

The cluster (M16 of the build brief), not yet accepted, and the fixes,
cleanup and speedups merged since v0.6.1. A release on the v0.6 line: the
brief tags v0.7.0 when v0.7's milestones, M29 and M30, are closed. The log
format stays v1, with the cluster's records
(`proto/kronik/log/v1/cluster.proto`) and `SecretVersion.epoch` added, and
the actor WIT stays `kronik:actor@0.1.1`. API `/v1` only gains: `POST
/v1/secrets/{name}/restore`, `ship` in `GET /v1/health`, the error code
`NOT_LEADER` and `base.shards` in `kronik.diff/v1`.

- **No PKCS#11 helper outlives `kronik` (#1105, ADR 0093).** When `[keys]
  start_timeout` passed while `kronik-keyhelper` had not answered, as with a
  token that hangs, `kronik serve` or an offline command such as `restore`
  could exit with `KEY_SOURCE_UNAVAILABLE` before the exchange had killed
  the helper, which then ran on until its own 10 s alarm. `kronik` now
  waits, for at most 5 s, until every helper it started is killed and
  reaped before it exits.
- **The PKCS#11 proof runs ADR 0093's drills (#1105).**
  `scripts/e2e-pkcs11.py`, which the nightly workflow's `pkcs11` job runs
  against SoftHSM2, now also ships the helper-wrapped master key and
  restores it, migrates a `file` seed with `kronik keys wrap` and `rewrap`,
  and checks that a wrong key version, AAD or tag, a replaced module, token
  or key, a duplicate token or key and a helper that hangs each fail the
  start closed, with nothing written and no helper left. It prints the
  checks it passed. ADR 0093 says which items of its acceptance list have
  run and which have not.
- **The cluster scripts run in the nightly workflow (#1108).** Its new
  `cluster` job runs the checks of the eight `scripts/cluster-*.py` (a
  partition, a slow call, failover, the lists, secrets, connections,
  retention and privacy), each against a 16-shard cluster of its own, three
  members in containers on one runner (`scripts/cluster-docker.py`). Each run
  keeps the scripts' output and every member's journal as its `cluster`
  artifact. The scripts take a member as an SSH target, as before, or as
  `docker:CONTAINER`.
- **A start reads the log once to certify the secret inventory (#1119, ADR
  0108).** A start whose certification was refused after it had read the
  log, as on a node that cannot certify, tried 49 more times, and without a
  coverage watermark each try read the whole retained log. It now tries
  again only when a try stopped before the log, and leaves the rest to the
  secret cycle. The first certification is measured and the start keeps
  waiting for it: with 1 GiB of log, 1 to 4 s on four vCPUs, about a sixth
  of the replay (`docs/perf.md`). `startup_speed` sets secret versions
  (`--secrets`) and times a start with and without the watermark.
- **Retention waits for the bucket (#1118, ADR 0084).** With `[ship] enabled`
  retention keeps a log segment until the bucket has it, also past
  `[retention] history`: a node whose bucket was out of reach for longer
  deleted segments that were never shipped. The log grows meanwhile, until
  free disk falls below the new `[ship] hold_release` (default twice
  `[log] disk_reserve`); then retention deletes as before and logs each
  segment that the bucket lacks. `kronik_ship_behind_seconds`, `ship` of
  `GET /v1/health` and the `ship_lag` check of `kronik doctor` show how far the
  bucket is behind.
- **The OTLP export reaches a Collector (#1111, ADR 0081).** The nightly
  workflow sends the traces, the metrics and the audit lines of a real daemon
  to an OpenTelemetry Collector and checks that all arrived and none was
  refused (`scripts/e2e-otelcol.py`). The golden sample of the span tests is
  the Collector's encoding, no longer ours by hand. The operations guide says
  how to send the audit lines through a Collector.
- **The bundled SQLite is pinned (#1117, ADR 0005).** A test fails when the
  linked SQLite is another version, and the determinism checks that a SQLite
  upgrade needs are tests; ADR 0005 says how far the engine version covers
  SQLite.
- **Idle SQL actors give their WAL back (#1117, ADR 0005).** After each
  `[retention] snapshot_interval` the daemon empties the WAL of every actor
  database that did not change in that interval; it kept up to 4 MiB per actor
  until retention passed its last change.
- **The integrity hash is exact beside a checkpoint (#1117, ADR 0153).** `GET
  /v1/integrity` could answer with the hash of an older state when a
  checkpoint fell between its copies of a database and its WAL.
- **The aarch64 installer runs (#1113, ADR 0100).** The Release workflow
  installs the attested aarch64 archive on an arm64 runner, with `install.sh`
  and with the Action, before it makes the draft. No check had ever executed
  the arm64 verifier or the aarch64 binary. `gh workflow run
  install-aarch64.yml -f tag=v0.6.1` runs the same check on a published
  release. On aarch64 `scripts/e2e-install.sh` failed before: it corrupted only
  the x86_64 archive, and so installed an intact one.
- **The installed units' hardening (#1103, ADR 0027).** A test per unit that
  `serve --init` installs fails when it loses `NoNewPrivileges`, gains
  `RestrictSUIDSGID=`, or gains or loses `User=`; no test read the nonroot
  service's units before. The new `root` job of the `isolation` workflow runs
  the foreign suite under the unit of the installed root service, not only
  outside systemd (`gh workflow run isolation.yml -f proofs=root`).
- **Where the microVM proofs ran (#1126, ADRs 0064, 0095, 0096 and 0133).**
  The evidence of the `isolation` workflow names the vendor of the runner's
  CPU, and evidence without it fails. ADR 0095 lists the runs of 2026-11-14
  and 2026-11-15 with their hosts, AMD and Intel, and the memory that the VMs
  used; the operations guide says that the sizes were measured on nested KVM,
  not on bare metal.
- **Foreign actors with a linked secret, in a sandbox (#1106, ADR 0091).** The
  `foreign` step starts a gVisor sandbox whose variable is linked to an
  external secret and checks what ADR 0091 decides: the start uses the cache, a
  rotation waits for the next start, and past `max_stale` a start fails. `kronik
  explain SECRET_UNAVAILABLE` no longer says that `kronik foreign list` shows
  such a failure during an outage: the daemon's log and the caller's error do.
- **Metrics of foreign actors (#1116, ADR 0003).** `/metrics` and the OTLP push
  show what each started foreign actor costs: `kronik_foreign_cpu_seconds`,
  `kronik_foreign_memory_bytes` and `kronik_foreign_pids`, by isolation level
  and name, read from the sandbox's cgroup. A stopped actor has no series. ADR
  0003 also no longer promises an apt route for `runsc` or a recheck of the
  bridge's numbers on Ubuntu 24.04.
- **Docs: time and fuel inside a turn (#1123, ADRs 0001 and 0002).** `kronik
  explain FUEL_EXHAUSTED` states what JavaScript costs in fuel, and that a
  loop which waits for a clock never ends. The actor guide on the wiki says,
  per language, that a clock does not move during a turn, what a sleep does
  (in Go, `time.Sleep` fails the turn) and how to wait with a timer. ADR 0002
  says which fuel figures are current.
- **Nightly workflow: the key and secret backends of M23 (#1107).** The `kms`
  job runs `scripts/e2e-keys.py` with a static build and the
  `secret-backends` job runs `scripts/e2e-secrets.py`, against OpenBao and the
  emulators they pin. Neither ran in a workflow before, and a full
  `e2e-keys.py` run had failed since a field of `ship.json` was renamed on
  2026-11-01: the script now reads `keystore_revision`. A test fails when a
  `scripts/e2e-*` script is neither run by a workflow nor listed as run by
  hand.
- **DST: the mutation suite (#1102, ADR 0004 §7).** `--mutants` of the
  simulator's harness plants each of 14 deliberate bugs in the log, the
  scheduler and the blob store and fails unless the check that is there for it
  reports it for some seed. `scripts/ci.sh dst` and the nightly workflow run
  it. Six of the bugs are new in the tree, and `ack-before-fsync` was run by
  nothing. The effect workloads now also check that a request's charge is sent
  under one idempotency key: before, a request that ran twice and charged twice
  went unnoticed.
- **Docs: what the cluster changed (#1124, ADRs 0173 to 0181).** `kronik
  explain` says what `BLOB_MISSING`, `UNAVAILABLE`, `SUBJECT_ERASED` and
  `FOREIGN_UNAVAILABLE` mean on a cluster, and how to repair a blob that only
  some members have. The JSON reference has `restart_after_lsn` of a closed
  connection, and the CLI reference says when `kronik cluster init` refuses.
  The operations guide says how an input for another shard waits and fails,
  and which clusters have to be made again because of their linked secrets.
- **Cluster (M16): tests of three claims (#1109).** The limits of a grant's
  `--rate` over a cluster (ADR 0171) have unit tests. The Raft simulation's
  planted bugs (ADR 0168) run with the tests, and the ADR gives the seeds that
  run. `kronik secret restore` on a cluster (ADR 0177) is tested with three
  members of the real binary.
- **Fetch: `pollable.ready` depends only on what the guest did (#1110, ADR
  0070).** A guest that asked `wasi:io/poll`'s `pollable.ready` more than 128
  times between two of its effects was told that a request body which took
  bytes was not ready, until the turn had really waited for something. The
  answer, and so the turn, could differ in a replay. It no longer does.
- **DST scenario `--scenario wasi-http` (#1110).** The effects workload with a
  guest that fetches through `wasi:http`, part of `--scenario all`: identical
  turn records and fuel for a seed, and identity replay of every run. Without
  the fix above, 961 of 10,000 seeds gave two traces.
- **Privacy: no turn gets between an erasure's check and its deletes (#1120,
  ADR 0159).** `kronik privacy erase` checks for rows of other subjects that
  reference the subject's again while every turn's record is held back, right
  before it deletes the keys, and answers `ERASURE_BLOCKED`. Before, a turn
  that committed such a reference in between left an `Erasure` record in the
  log that no start could apply, and the node did not start again. The check
  also counts a running turn that may hide a reference (its deletes are rolled
  back before the erasure's run), so an erasure can fail until that turn has
  ended. A turn that ran across an erasure and whose SQL depends on a row that
  went fails with `SUBJECT_ERASED`; before, its record stopped the node with
  `STORAGE_CORRUPT`. Such a turn is unverifiable in a replay. The operations
  guide says what to do about a blocked erasure.
- **Init: a configuration that the service cannot read is warned about
  (#1125, ADR 0150).** `kronik serve --init` with a `--config` under `/home`,
  `/root`, `/run/user`, `/tmp` or `/var/tmp` prints a warning on stderr before
  its steps, also with `--dry-run` and `--json`: the sandbox of either unit
  hides those directories. Before, it installed a service that could not start
  and failed with `ROOTLESS_UNAVAILABLE: reading service PID ...`.
- **Docs: what a `Skipped` line of `kronik restore` means (#1125, ADR 0146).**
  The operations guide says that the bucket is incomplete, why not to restore
  it again, and how to ship to a fresh path instead.
- **Blobs: an erased subject's blob reads as erased for as long as something
  names it, and forks replay over it (#1114, ADR 0118).** `GET
  /v1/blobs/{hash}/content` (`kronik blobs get`) of an erased subject's blob
  that only records name answers `SUBJECT_ERASED` until those records leave
  the retention window. Before, the collector's next pass, which every erasure
  asks for, made the node forget the blob: the answer was `BLOB_NOT_FOUND`.
  A fork that replays a turn in which an erased subject stores a blob, with
  privacy mode `on`, gives the guest `erased` and marks the turn
  unverifiable. Before, the whole replay failed with `INTERNAL` ("an erased
  blob where nothing was read").
- **Blobs: a download holds a lease, and a replay reports a missing blob
  (#1115, ADR 0120).** `GET /v1/blobs/{hash}/content` (`kronik blobs get`)
  holds a lease on the blob until its stream ends, renewed however slow the
  client: the collector sees it, and `kronik blobs inspect` and
  `kronik_blob_leases` count it. Before, only the open file kept the bytes.
  `kronik upgrade check`, proposals, replays and previews that need a blob
  that is not in the store fail with `BLOB_MISSING`. Before, they answered
  `INTERNAL` with the hint to report a bug.
- **Cluster (M16): a proposal says that it covered shard 0 only (#1076).** On
  a cluster of more than one shard, forks replay shard 0's history only.
  `kronik propose`, `proposals show` and `promote` now warn of it (`warnings`
  in the JSON, also over MCP and in the admin UI), and so do a diff's JSON
  (`base.shards`, new in `kronik.diff/v1`), its Markdown and its summary. A
  policy rule can read it: `has(diff.base.shards)`. Before, such a proposal
  looked as if it covered the whole cluster.
  `rollback --by-replay` and the promote of one, refused there (#1071), now
  fail before the replay, also in a dry run.
- **Cluster (M16): privacy mode and erasure with more than one shard (#1070,
  ADR 0181).** Actors on every shard keep subjects' values sealed, under keys
  of one keystore, which the leader of shard 0 grants to the other shards
  once a majority of the members has them. `kronik privacy mode` and `privacy
  erase` are copied to every shard by the configuration barrier: an erasure
  destroys the keys on every member and deletes the subject's values on every
  shard, and no turn starts between the two. A value on its way between
  shards fails with `SUBJECT_ERASED`, as on one node. A member deletes the
  state it had of a shard before it writes an erasure, also when it was away.
  An erasure that a shard cannot run, or with a shard that has no leader,
  erases nothing (`ERASURE_BLOCKED`, `UNAVAILABLE`). `privacy status` and
  `privacy reseal` cover every shard. A follower now copies the keystore of
  each new leader, also one at the same revision as the copy it has. Before,
  a cluster of more than one shard refused privacy mode and erasure with
  `NOT_IMPLEMENTED`. Upgrade every member.
- **Cluster (M16): connections and foreign calls on every shard (#1075, ADR
  0180).** An actor on any shard accepts WebSocket and SSE connections, which
  the member that leads shard 0 holds: its frames, each once and in order,
  go to the leader of the actor's shard and back, and the connection stays
  open when that leader changes. A `send-now` goes out at most once; its
  lost answer is `outcome-unknown`. A change of shard 0's leader closes
  every connection with the cause `restart`. `kronik connections list`,
  `inspect` and `close` cover every shard. `foreign://` calls of actors on
  every shard go to the foreign actors, which run on the member that leads
  shard 0. Before, connections reached shard 0's actors only
  (`NOT_IMPLEMENTED` for the others), and calls from other shards answered
  `FOREIGN_UNAVAILABLE`. Upgrade every member.
- **Cluster (M16): snapshots and retention on every shard, and members that
  were away past it (#1072, ADR 0179).** Each shard's leader takes the
  shard's snapshots and deletes its log past `[retention] history`; before,
  shards above 0 kept everything. Followers copy the leader's snapshots over
  the cluster port and trim their logs behind the leader's; before, they
  kept every record. A member that joins, or comes back, after the leaders
  deleted entries it needs fetches a snapshot of each shard, checked as
  `kronik restore` checks one, with the code, blobs, keys and secrets that
  go with it, and catches up from the log after it; before, it never caught
  up. `backfilling` in `GET /v1/cluster/status` is true on the leader of
  shard 0 meanwhile. `kronik cluster init --shards N` (N above 1) refuses a
  node whose retention has deleted the start of its log. Upgrade every
  member.
- **Cluster (M16): secrets with more than one shard (#1069, ADR 0178).**
  Actors on every shard reveal, sign and send with secrets, and scrub them.
  `kronik secret set` and `secret delete` are configuration epochs there,
  as `secret link` is: the record (`SecretVersion.epoch`, new) is copied to
  every shard, and the request answers once the epoch's barrier has
  committed. A turn uses the built-in version in force at its epoch, read
  from its member's copy of `keys/secrets.db` and checked against the
  record's hash; versions of external backends, and what the copy lacks,
  are asked of the leader of shard 0. Upgrade every member before the first
  secret is set. Before, a cluster of more than one shard refused secrets
  with `NOT_IMPLEMENTED`.
- **`kronik secret restore` repairs a node that lacks a secret version's
  value (#980, ADR 0177).** A node restored from a snapshot older than a
  built-in secret version, or whose `keys/secrets.db` lost the version's
  row, answered every read that scrubs with 503 `SECRET_UNAVAILABLE`, with
  no repair. `printf %s "$VALUE" | kronik secret restore <name> --version
  <N> --reason '...'` (admin; `POST /v1/secrets/{name}/restore`) puts the
  value back when it matches the version's keyed hash in the log, and only
  for a version whose value the node lacks; a version that a `secret
  delete` covers comes back deleted. The inventory is rebuilt and the reads
  come back without a restart; the answer's `inventory_complete` says
  whether another version is still missing. Each attempt is an audit
  event, `secret.restore` or `secret.restore.failed`, whose reason is
  withheld while the inventory cannot be certified; a dry run checks the
  version, not the value. In a cluster, each follower copies the leader's
  secret store when it writes the `secret.restore` event.
- **Cluster (M16): the API's lists show every shard (#1074, ADR 0176).**
  `GET /v1/actors` (`kronik actors list`) merges every shard's actors in
  `kind/key` order. `GET /v1/dead-letters` lists shard 0's dead letters,
  then shard 1's, and so on; `after` goes on from the shard and LSN of the
  id it names. A resend of another shard's dead letter is audited on shard
  0 and runs on the dead letter's shard. Each shard `s` above 0 is the
  event source `actor-<s>`: shard 0's API makes its events from the
  records its leader reads, with shard 0's keys and secrets. A page of
  events without `source` is the first source's, in order, that has events
  at the cursor, and `kronik events tail` follows every shard. Before, the
  lists showed shard 0's node only, and a resend could not reach another
  shard's dead letter.
- **Cluster (M16): blobs and API tokens outlast a failover (#1073,
  ADR 0175).** Before a follower writes a leader's entries, it fetches the
  blobs they reference from that leader, checks them and names them in its
  copy of the shard's blob store; before it writes an `Erasure`, it
  deletes its copies of the subject's blobs. The nodes of shards above 0
  have a blob store of their own, and a blob that an input or a call's
  answer carries to another shard is copied into the receiving node's
  store before it is used. A token's creation or revocation is answered
  once a majority of the members has the leader's token store: the leader
  of shard 0 commits a `ClusterMeta` entry after the change, and each
  follower copies the store before it writes it. Before, the new leader of
  a shard read the blobs written through the old one as `BLOB_MISSING`,
  refused the tokens made through it, and accepted the tokens revoked
  through it.
- **Cluster (M16): members under the nonroot service (#1078).** A member
  can run `kronik serve --rootless` (M21). Before, the nonroot daemon
  refused to run as a member, and `kronik cluster init` and `join`, run as
  root, left the member's files root's in the service user's data
  directory, where the daemon could not read them. They now give up root
  for the directory's owner before they write in it, as `kronik restore`
  does; `join` writes the cluster's master key as root, only at a path that
  root alone controls. While a nonroot member follows shard 0, its gateway
  forwards on the listener it bound at its start, its API socket answers
  `NOT_LEADER` at once, and its API's and admin's TCP listeners close
  connections at once: a root follower has none of them.
- **Admin UI:** a proposal's sample turns take one row per category, with
  the turn ids on wrapping lines. Before, each of the up to 20 turn ids of
  a category had a line of its own, and the section, between the diff and
  the approve form, was the tallest of the proposal view: 1,539 px at a
  width of 1,280 for two categories of 20, now 524 (#1066).
- **Admin UI:** a proposal's diff shows its frames (M24): a Frames section
  after the responses with the counts, and the changed root inputs grouped
  by what changed, as the responses are: the input, the open's answer and
  each changed operation's kind, close code, SSE fields and data paths,
  with each input's operations, connections and values behind a
  disclosure. Before, a reviewer found a changed frame only as a turn id
  under the sample turns, or in the full diff JSON (#1067).
- **Cluster (M16): a follower's fetch no longer holds its Raft group
  (#1079).** Before a follower writes entries that need a deployment's
  code, shard 0's keystore or the secret store, it fetches them from the
  leader (ADR 0170). The fetch now runs beside the follower's group, which
  goes on ticking, voting and answering heartbeats, and it ends once the
  follower stops hearing from the leader that sent the entries. Before,
  the group stood still for up to 16 s per missing item: a stalled fetch
  of a deploy's code got a working leader deposed by check-quorum, and when
  the leader died during a fetch, the election waited until a majority's
  fetches gave up (ADR 0174).
- **Cluster (M16): a call to another shard's actor waits for its turn
  (#1081).** Inputs for another shard's actors (calls, messages from the
  outbox and root inputs) wait for their turns to commit, as they do on
  their own shard, up to a call's effect timeout. Before, the cluster port
  gave up on the answer after 10 s and sent the inputs again. The resend
  queued behind every turn that had reached the callee since, so a call
  whose turn took over 10 s to come up was answered late. Such a request's
  connection is pinged while it waits, so one that dies without a word is
  still given up within 10 s (ADR 0173).
- **Cluster (M16): no forward waits for a leader that is gone (#1077).** A
  member sends a request only to a leader it has heard from within an
  election timeout, and a forward to a leader that stops leading, or stops
  answering, ends with `NOT_LEADER` within that timeout. Before, a follower
  whose leader was cut off by a partition while it held a forwarded request
  could wait for its answer indefinitely, and the cluster port's calls for
  up to 16 s. A member that loses its leadership answers the requests it
  holds with `NOT_LEADER` instead of `UNAVAILABLE` or a closed connection,
  and a request for another shard's actor waits for its turn as long as
  one for the member's own shards (the gateway timeout) instead of 10 s
  (ADR 0172).
- **Cluster (M16, shards):** `kronik cluster init --shards N` (default 256)
  spreads actors over shards by a hash of `kind/key`; every member
  replicates every shard, the leaderships spread over the members, and the
  member that leads a shard runs its turns (ADR 0171). A message to an actor
  of another shard stays in the sender's outbox until that shard has
  committed the turn that took it, so it arrives once across crashes and
  leader changes; a call goes to the shard's leader. Configuration written
  on shard 0 is copied to every shard, and a barrier lets a new epoch's
  turns start only once every shard has it. A grant's `--rate` holds for
  the whole cluster. `kronik cluster leave` takes a member out. The API
  reads another shard's actors and turns from its leader. With more than one
  shard, state rebases are refused with `NOT_IMPLEMENTED`; `--shards 1` keeps
  them.
- **Cluster (M16, phase A):** `kronik cluster init`, `token`, `join` and
  `status` make a node and two or more others a cluster that replicates the
  node's log over Raft (our own core on Kronik's log, ADR 0168), between
  members that authenticate each other with certificates from the
  cluster's CA (HTTP/2 over TLS 1.3, port 7480). The leader runs the node
  and acknowledges a turn only once a majority has fsynced it; followers
  forward gateway requests to it and fetch the code, keystore and secret
  values the log's entries need before they write them (ADR 0170). When the
  leader fails, another member is elected, replays the log and re-runs the
  turns in progress; a leader that loses its leadership restarts as a
  follower (ADR 0169). A single node becomes the first member with its
  history as it is. New error code `NOT_LEADER` (503). Blobs (#1073) and
  snapshot install (#1072) came later, in the entries above.
- **Admin UI:** a proposal's diff groups its responses, effects and state
  changes by what changed: one row per group with its count and first
  turns, and each item's full card behind a disclosure. A proposal of the
  counter guest with 40 changed responses made a page of 45,003 px at a
  width of 1,280, and now makes one of 6,246 px (#1002).
- **Admin UI:** the proposals list shows a policy evaluation as its outcome
  and the rules that fired instead of JSON, and the proposal adds each
  rule's action, the reason of the `pii-masked-needs-approval` floor and
  the rules that could not be evaluated (#1002).
- **Secrets:** `kronik privacy erase` no longer logs the warning
  "native-current prepare unavailable; applying without the certified
  capture and retrying the rebuild", and no longer schedules a full rebuild
  of the secret inventory. The erasure's configuration epoch retires the
  inventory, as any configuration change does, and the node now certifies
  it again from its cached catalogue before the snapshot that follows the
  erasure, not after it. The reads that remove secret values answer 503
  `SECRET_UNAVAILABLE` until then, usually a few milliseconds. Before, that
  could last until the snapshot ended, which grows with the state (#1061).

The engine is now `kronik-0.6.5+wasmtime-50.0.3` (was
`kronik-0.6.1+wasmtime-50.0.3`). Data written by any earlier release needs a
passing `kronik upgrade check` with this binary before the first start;
without one the start stops with `ENGINE_VERSION_MISMATCH`, and a passing
start appends one `engine.upgrade` record. Going back to v0.6.1 needs
v0.6.1's own check. A cluster's members cannot go back: v0.6.1 has no
cluster.

## v0.6.1 — 2026-11-30

Fixes to v0.6.0 found after its release, and faster continuous replay. No
log-format, WIT, data-format or API change: the actor WIT stays
`kronik:actor@0.1.1`, and API `/v1` is unchanged.

- **Replay:** `propose --mode continuous` rebuilds production's store on
  another CPU while it replays, instead of after it, and applying a turn no
  longer compiles its savepoints again. M3's replay target is checked on the
  gate machine ([ADR 0167](docs/adr/0167-replay-target-on-the-gate-machine.md)),
  where `both` runs at 47x to 62x real time. The test machine, which is
  slower, stays in `docs/perf.md` as the floor (#611).
- **Logs:** an orderly shutdown no longer logs the warning "secret refresh
  cycle cancelled"; it is a debug line (#1025).
- **Logs:** a stop during the blob collector's pass, or any other background
  task's file work, no longer logs a warning such as "the blob collector's
  pass failed … blob store I/O failed: … task 18655 was cancelled". The
  runtime's shutdown cancels a file job that has not started, and that was
  reported as an I/O error (#1011).
- **`serve --init`:** refuses a binary under `/home`, `/root`, `/run/user`,
  `/tmp` or `/var/tmp`, which the service's sandbox hides, before it changes
  anything; `--dry-run` still prints the plan (#1049). It installed and
  enabled a service that failed with status 203/EXEC every 2 s, and
  reported `ROOTLESS_UNAVAILABLE` (#1044).
- **Event webhooks:** a stream no longer parks on `disclosure_conflict` when
  a batch's retry comes after the batch's secret publication went stale, at
  a secret-inventory rebuild or one `[secrets] refresh` after it was taken.
  A receiver that was down for longer than that stopped the stream until an
  operator rewound it (#1004).
- **Secrets:** the reads that remove secret values (history, turns, traces,
  audit, blob content, foreign logs) no longer answer 503
  `SECRET_UNAVAILABLE` while the periodic rebuild of the secret inventory
  runs, every 70% to 90% of `[secrets] refresh`, also on a node without
  secrets. The inventory in use serves until the rebuild installs the next
  one, and expires `refresh` after its rebuild began (#990).
- **CLI:** as root, a refused API socket now says why, for example the
  directory on its path that another user owns. It said "permission denied"
  and told root to run as root (#1041).
- **Fleet proof:** `scripts/e2e-fleet.py` runs on Debian 13's Docker 26,
  which takes `--ip` only on a network with a configured subnet, also where
  the host filters bridged traffic. It stopped in setup (#1003).
- **CI:** the `ts` step also runs M1's e2e and acceptance, M2's relay e2e
  and M3's `verify-change` with the TypeScript examples (#1020).
- **Nightly workflow:** it also checks a trace in Jaeger and the audit export
  to S3 (`demo/vps-otel.sh`, #1021), the PKCS#11 master key against SoftHSM2
  (`scripts/e2e-pkcs11.py`), and the admin UI in Chrome with OIDC sign-in, up
  to the cluster gate, which needs M16 (`scripts/e2e-ui-oidc.py`, through the
  new `scripts/e2e-ui-oidc-sandbox.sh`, #921).

The engine is now `kronik-0.6.1+wasmtime-50.0.3` (was
`kronik-0.6.0+wasmtime-50.0.3`). Data written by any earlier release needs a
passing `kronik upgrade check` with this binary before the first start;
without one the start stops with `ENGINE_VERSION_MISMATCH`, and a passing
start appends one `engine.upgrade` record. Going back to v0.6.0 needs
v0.6.0's own check.

## v0.6.0 — 2026-11-29

The "Visibility" release (M27 of the build brief; M28 shipped in v0.4.0):
the admin web interface is accepted on a single node, and the release
hardens privacy, erasure, forks, durability and performance. Log format v1
gains no record kind; one record carries a value that v0.5.0 cannot read (a
call whose answer an erasure tombstoned, ADR 0124). The actor WIT stays
`kronik:actor@0.1.1`; API `/v1` gains no operation and three fields (`blobs`
on `TurnSummary`, `TraceNode` and `TraceRoot`).

- **The admin web interface (M27):** its acceptance runner passes every
  check with the release binary: the interface calls only operations in the
  OpenAPI document, a reviewer signs in with OIDC and approves a proposal
  whose `Approval` carries the verified identity, the diff view withholds
  personal data without `pii:read`, and the WCAG 2.2 AA checks pass. The
  cluster status view shows a standalone node until the cluster track (M16)
  exists. Mutations start as dry runs, survive a refresh, and keep the
  session on a refusal that is not an authentication failure.
- **Security:** Wasmtime 50.0.3 and `curve25519-dalek` 5.1.0 for their
  advisories; the fetch gate refuses an explicit port and a cleartext secret
  header beyond loopback (#269); `[privacy] subject_from` needs a trusted
  proxy (ADR 0155); the turn API scrubs secrets from connection fields; a
  turn's host-side buffers are bounded (ADR 0149).
- **Privacy and erasure:** erasure through indexes instead of scans, also
  of SQL rows that share a foreign key and of tables whose names need
  quoting, and after a round trip through v0.5.0 (#1005); reseal of failed
  connection frames; a fork seals with the provenance of what it writes and
  waits for an erasure in flight.
- **Forks, proposals and replay:** a fork's live allowlist sends only
  `replay-safe` GETs; approvals and sampled promotes stay bound to what was
  reviewed; a fork's replay finds a recorded secret header as a rerun does.
- **Performance:** replay and apply reuse their prepared statements, so
  isolated replay is 3 to 5 times faster (#611); recording a metric
  allocates nothing (#273); the gateway matches routes outside its cache
  lock (#272); the code cache drops code that no deployment names (#274).
- **Durability and storage:** restore and the startup install of a
  snapshot make their files durable before they replace anything; a restore
  installs the newest snapshot the bucket's log reaches; a node that ships
  snapshots after each `kronik secret set` (#979); retention's index work
  takes the store lock only when due (ADR 0165).


- A start that records an engine upgrade fills the subject indexes again
  before it runs a turn: `sql_subjects`, which names the SQL actors that
  hold a subject's rows, and the `subject` of queued timers and mailbox
  rows. An erasure finds a subject's SQL actors and queued bodies only
  through them, and v0.5.0 writes neither. So after going back to v0.5.0 and
  upgrading again, an erasure left the subject's SQL rows in an actor that
  had none of them before, and did not tombstone a timer or mailbox body
  that v0.5.0 had queued in the clear: that turn still ran with the erased
  values. Development builds since v0.5.0 had the gap; v0.5.0 scans every
  actor and queued body (#1005).
- The `kronik` crate's tests run their client commands with an empty
  `KRONIK_CONFIG`. A command without one reads `/etc/kronik/kronik.toml`
  when it exists, so on a machine with an installed node the M26 restore
  test restored with that node's master key and failed with
  `MASTER_KEY_MISMATCH` (#993).
- The M25 acceptance test gives the `media` kind a 10-minute effect timeout:
  at the VPS sizes, a 1 GB fetch on two CPUs takes about the default 10 s,
  and the test failed on its speed, with v0.5.0 too, although the criterion
  is constant memory (#994).
- The operations guide and `kronik explain SECRET_UNAVAILABLE` say that a
  read that removes secret values answers 503 `SECRET_UNAVAILABLE` while the
  periodic rebuild of the secret inventory runs: every 70% to 90% of
  `[secrets] refresh`, for the rebuild's `elapsed_ms`, also on a node without
  secrets. v0.5.0 does the same. Retry such a read; a mutation waits for the
  rebuild instead. The M24 load acceptance retries it now: one run failed its
  room-history check on it (#990, #991).
- `curve25519-dalek` moves to 5.1.0 (RUSTSEC-2026-0620, through
  `ed25519-dalek`). The advisory concerns the AVX-512 backend, which Kronik's
  builds never select: none enables the AVX-512 target features or sets
  `curve25519_dalek_backend` (#992).
- The hourly retention pass holds the store lock for its index deletes only
  when one is due: a segment went, an ingress key is past its TTL, or a saved
  call outcome is below the history floor (#162, #196). The delete of causal
  tree rows runs only after a segment went. Development builds since v0.5.0
  also indexed those rows by LSN; that index was as large as the table, every
  snapshot copied it, and the delete was no faster with it. It is dropped on
  open, and no release had it (#981, ADR 0165).
- A node that ships takes a snapshot after each `kronik secret set`. A
  built-in secret's value reaches the bucket only inside a snapshot, so
  before, a node restored from a bucket after its source was lost could lack
  the value of a version set in the last `snapshot_interval` (60 minutes by
  default). Every read that scrubs then answered 503 `SECRET_UNAVAILABLE`,
  with no repair. Now only a loss within about one shipping round of the
  change does that (#979; a repair is #980).
- A fork's replay finds the recorded version of a secret header by the same
  rule as a rerun on the node: the header at the same position for the oldest
  recordings, otherwise any recorded header with that secret. A recording that
  holds one secret in two headers at different versions is refused as
  ambiguous. Before, a fork took the first header with exactly the same name,
  so it could use another version than a rerun, or treat a secret sent under a
  renamed header as never recorded (#883).
- A node whose secrets were imported from v0.3.0 or older, with a
  `secret-reveal` grant or a foreign actor's secret, keeps certifying its
  secret inventory after retention compacts its log, when a certification had
  read the records that retention removed (ADR 0164, amendment of
  2026-11-29). From v0.4.0 to v0.5.0 such a node stopped certifying once its
  log no longer started at LSN 1, and every read that scrubs answered 503
  `SECRET_UNAVAILABLE` from then on. A node without such a certification still
  cannot certify; the operations guide says when that happens (#968).
- Data that v0.3.0 or older wrote certifies its secret inventory after the
  upgrade while a snapshot from those versions is still retained: the log
  vouches for such a snapshot, as it already did for the log itself (ADR
  0164). Under v0.4.x and v0.5, ten reads such as `history` and `audit show`
  answered 503 `SECRET_UNAVAILABLE`, `deployments list` withheld every reason,
  and `snapshot create` waited about 7 s, until retention had deleted the last
  such snapshot. The released-compatibility check of v0.1.0 and v0.3.0 data
  passes again (#965).
- The introduction, the architecture page, the guides and the runbooks are on
  the [wiki](https://github.com/G-man3207/Kronik/wiki). The checkout keeps
  the documents that tools read or check (`docs/AGENT_GUIDE.md`, the error
  catalog, the glossary, the reference, the design notes and the ADRs) and
  short pointers where older links still use the old paths (#615).
- `kronik foreign add` and `POST /v1/foreign` accept a caller with a bearer
  token: `operate` adds a foreign actor, and `admin` is still needed for an
  `oci-layout:` directory outside `[foreign] layout_dirs`. Every token caller
  was answered `401 UNAUTHENTICATED` ("Verified Unix peer credentials are
  required") whatever its scopes, so only the local socket's own caller could
  add one. v0.5.0 has the bug (#777).
- A 401 that `/v1/events`, `/v1/events/stream` or `/v1/events/ws` answers
  itself carries the `WWW-Authenticate: Bearer` challenge, like every other
  401 of the API (#780).
- The GitHub Action accepts a `timeout` in days (`1d`), as `kronik proposal
  wait --timeout` does; it refused the unit itself before the CLI saw it
  (#762).
- `crypto.sign-ed25519` decodes the seed into a buffer that is wiped when the
  signature is made, instead of leaving a copy on the stack (#664).
- The nightly workflow also runs `scripts/e2e-acme-pebble.sh`,
  `scripts/acceptance-m3.sh` and `scripts/acceptance-m10-hold.sh`, which
  nothing ran before (#918, #919, #920). Like every workflow, it starts only
  when someone runs it (ADR 0110).
- An `improve-codebase-architecture` agent skill scans the codebase for
  deepening opportunities and reports them as an HTML page.
- Engine updated to Wasmtime 50.0.3 (RUSTSEC-2026-0566 through 0573 and
  RUSTSEC-2026-0587), with the same features and configuration; data written
  by an earlier engine still needs a passing `kronik upgrade check` before
  the new daemon serves it (ADR 0001). `url` moves to 2.5.9
  (RUSTSEC-2026-0592).
- A pre-commit hook runs formatting, the determinism hygiene and `cargo deny`.
  `npm ci` at the repository root installs the pinned Husky that points Git
  at it (ADR 0163). `git commit --no-verify` skips the hook. Hosted CI is
  still started by hand.
- `cargo deny` rejects a new duplicate version of a crate. Versions already
  duplicated in the lockfile stay as exact, reasoned skips until that
  version leaves the graph, and a skip that no longer matches fails the
  check (ADR 0163).
- Continuous replay no longer compiles an SQL statement for every fork turn
  it applies: the bulk applier's check for open turns now uses the statement
  cache. On the development machine's two-CPU control, continuous replay of
  the reference window takes 1.44 to 1.57 s instead of 1.56 to 1.84 s. A test
  counts the statements a bulk replay compiles turn by turn (#611).
- Applying a record no longer compiles its SQL again: a `state.db`
  connection keeps 256 prepared statements instead of rusqlite's 16, which
  one apply has outgrown since the blob index, so every cached statement was
  evicted before its next use. Isolated replay, which applies a production
  record and a fork turn per root input, runs 3 to 5 times faster again;
  the node's own applier runs the same statements. A test counts the
  statements an apply-and-overlay cycle compiles (#611).
- An approval now covers a forked grounding row only if that row was already
  changed when the approval was given. A diff after catch-up whose only new
  change is an answer from a foreign actor's copy needs a new approval; before,
  `approve` recorded the row but `promote` did not require it (#406).
- `kronik build` builds again when the component in `dist/` is damaged
  before its `kronik-build-input` section, instead of stopping with
  `BAD_REQUEST` on every build until the file is removed; a section
  shorter than its own name no longer panics (#325).
- `kronik secret set` turns the terminal's echo off and back on itself
  instead of running `stty`. A value typed at the prompt is hidden on a
  host without coreutils too (#321).
- `kronik doctor` reads the free space of the data directory's file system
  itself instead of parsing `df`'s output. The `disk` check still counts the
  room an ordinary user has, and it also answers on a host without coreutils
  (#321).
- Recording a metric allocates nothing once its label set is in the
  registry, and each metric's series have a lock of their own instead of
  one mutex for them all: every turn, connection frame, log write and
  request records, and each built a key to look up under that lock. The
  gateway takes its status label from a table instead of formatting a
  string per request, the turn timer borrows its label instead of copying
  it, and a delivery to many connections copies the owner's kind once, not
  once per target frame. A test counts the heap allocations of every
  recorder (#273).
- The node's in-memory code cache no longer grows with every deploy:
  when a switch installs new code, it drops the cached programs and
  bytes of every code hash that is no longer live, and a rerun or a
  fork replay that needs switched-away code reloads it from the code
  directory. Dry-run code — a proposal that was only checked, never
  deployed — exists only in memory and stays cached, as before (#274).
- An `http:` capability names only a host, and the fetch gate now refuses
  what a host-only grant cannot cover beyond loopback: a URL with an
  explicit port is denied `HTTP_PORT_REFUSED`, and a secret header on a
  cleartext `http` URL is denied `SECRET_CLEARTEXT_REFUSED` instead of
  transmitting the value unencrypted. Loopback hosts (`localhost`,
  `127.0.0.1`, `::1`) keep ports and cleartext secrets: local sidecars and
  test servers never leave the machine (#269).
- Enter in an admin UI mutation reason field (approve, promote, resend)
  moves focus to the form's button instead of doing nothing. It still does
  not submit; the button's name says what will change, so a second Enter is
  an informed confirmation (#279).
- The gateway asks the node for the deployed routes only when the
  configuration epoch changes. Before, every HTTP request copied every
  route of every kind under the kinds lock. Requests also match against a
  shared copy of the route table outside the gateway's cache lock, so
  concurrent requests no longer queue behind each other's lookup (#272).
- `kronik explain fork`, `kronik fork create` and the agent guide name the
  same live-effect exception as `kronik preview create`: a `GET` without
  secret headers, whose grant's effective delivery class is `replay-safe`,
  to a host in `[fork] live_allowlist`. Allowlisting a host does not send
  every effect, and a fork is not described as never sending one. The same
  sentence is on `kronik send --fork` and the `create_fork` tool (#247).
- The security guide's threat table no longer says forks exclude personal
  data by default. A caller without `pii:read` still cannot receive
  personal data in a fork. A token without that scope always gets one; a
  Unix-socket caller without a token keeps subject values unless
  `--no-pii` (#246).
- Paging the actor list or the dead-letter list in the admin UI keeps
  keyboard focus on that section. Next and First no longer drop focus to
  the top of the page. Opening a view still moves focus to the heading,
  and choosing a row still moves focus to its detail (#251).
- A real approve, promote, or resend in the admin UI is not cancelled by
  Refresh or a view change. The status line says Working… while it is in
  flight. If the form is gone when the POST settles, the page says the
  action completed, failed, or was not sent, instead of only that the view
  loaded. A failure still moves focus to the error. A dry run is still
  cancelled with the view (#250).
- An actor close and an operator close share one close-code rule. `1010`
  and a 124-byte reason fail on both, and the allowed codes stay 1000,
  1001, 1003, 1007, 1008, 1009, 1011, and 3000 to 4999 (#249).
- The offered WebSocket subprotocols are split in one place. The guest, the
  101 response and a turn's JSON name the same value at the recorded index,
  including when a piece is empty or padded and one value is a bearer token
  (#248).
- The operations troubleshooting row for `STORAGE_CORRUPT` no longer says
  to rebuild every case by moving `state.db` aside. When the applied LSN
  is past the end of the log, that deletes the only copy of acknowledged
  records the log no longer has. That case keeps the directory and
  restores a shipped copy into a new one. Moving `state.db` aside is
  only for a log that still holds every acknowledged record. The start's
  refusal is unchanged (#245).
- A `--no-pii` fork no longer treats a text cell equal to the subject id
  as the `_subject` column. The column is the one the actor schema names
  `_subject`. Every other text and blob cell is rewritten, including one
  whose value is the subject id, and erasure still finds the row (#244).
- A SQL turn that writes both sides of a foreign key for different subjects
  no longer fails apply and takes the node down on every restart. The child
  was applied before the parent when its subject sorted first, and the
  delete of a parent whose subject sorted first failed the same way. Apply
  combines the turn's per-subject changesets and checks foreign keys once,
  after every subject's changes. A conflict that is still there is an error
  and rolls back; it does not abort the process. The log still keeps one
  changeset per subject for erasure and sealing (#242).
- `kronik privacy erase` of a subject whose rows share a foreign key no
  longer deletes the parent first, fails the apply, and leaves a durable
  `Erasure` that every later start dies on. Foreign-key checks wait until
  every delete of that subject has run. A row of another subject that still
  references a row the erasure would delete fails the call with
  `ERASURE_BLOCKED` before the keys are destroyed and before a record is
  appended (#241).
- The security policy no longer says forks have no access to personal data
  by default. A caller without `pii:read` still cannot receive personal
  data in a fork. A Unix-socket caller without a token has every scope, so
  `kronik fork create` keeps production subject values unless `--no-pii`.
  The socket's scopes are unchanged (#226).
- The security guide no longer says the gateway listens on `127.0.0.1:8080`
  unless `--http-listen` says otherwise. A config-less `kronik serve` does.
  `serve --init` without `--domain` writes and binds `0.0.0.0:80` with TLS
  off. The bind is unchanged (#225).
- A timer fire already queued no longer deletes a later schedule of the
  same timer id. The queued turn runs, and applying it removes the row,
  only when the stored due time is still the one that fired. The
  replacement stays and fires at its own time with its own message.
  Cancelling still suppresses the queued fire. A fork skips the same
  stale fire.
- `kronik restore` fsyncs each staged file before renaming it into place,
  and fsyncs the destination directory after. A power loss after restore
  returns no longer leaves `state.db`, an actor database, a log segment, or
  a code object empty or short. The previous `state.db` stays until the new
  file's bytes and name are durable. The restore marker is still durable
  before that name is what readers open.
- The four SDKs decode a query parameter the same way. A malformed `%`
  stays, `;` is data, and a value that is not UTF-8 after decoding is
  missing. Go no longer drops a semicolon URL or a bad percent escape,
  and TypeScript and Python no longer accept `%ff` as U+FFFD.
- Startup install of a snapshot no longer deletes the live `state.db`
  before the replacement is durable. The new `state.db` and actor
  databases are staged, fsynced, and their directories fsynced before the
  live tree is replaced, so a failure before that fsync leaves the previous
  `state.db`. A `secrets.db` copied from the snapshot on that path is
  fsynced the same way.
- `fork create --at <RFC 3339>` uses the last turn at or before that time
  when a closed configuration-only segment sits between that turn and a
  later one. The segment mark is a turn-time high-water mark, so the
  configuration segment kept the earlier turn's time, the search started
  there, saw the later turn first, and returned LSN 0. A time before
  every turn is still 0, and a time after the latest turn is still that
  turn's LSN.
- A committed SQL turn that used a secret no longer scans every column of
  every table before the turn can commit. The first write that sees a
  secret value scans once, and that replacement is in the turn's changeset.
  A later turn scrubs only the rows it wrote. A turn that used a secret and
  did not write SQL does not run `instr`. A value written after the scan by
  a turn that did not use the secret stays until a revealing turn writes
  that cell (ADR 0158).
- The live SQL pool grows with the actors it has opened, up to the open-file
  budget, instead of staying at 256. A cold open no longer runs under the
  apply lock or while the pool mutex is held, so one actor's first database
  does not stall every other actor's apply (ADR 0156).
- `privacy.subject_from` is refused at start unless `[gateway] trusted_proxies`
  is non-empty. An empty list no longer treats every peer as a proxy, so a
  client cannot forge a subject and replay that subject's saved response.
  A listed proxy's own retry, with the same subject and a rotated
  `Authorization`, is still a replay (ADR 0155).
- An `http:` grant accepts an IPv6 literal with brackets (`http:[::1]`),
  and a fetch to `http://[::1]/` matches it. The grant and the denial name
  the host without brackets (`http:::1`). A port in the capability
  (`http:example.com:8443`) is refused: ports are not part of the capability.
- Revoking the caller's authority while a connection dead-letter resend is
  still queued removes the job, clears the resend reservation, and returns
  `UNAUTHENTICATED`, as a message or timer resend already did. The frame or
  close does not run. A resend a worker has already started is left to finish.
- The admin UI no longer treats Enter in a mutation reason field as a
  real change. Dry run starts checked. A real promotion is the button
  whose name includes the proposal and "production will change"; that
  warning is in the button's description. Promote is not offered while
  the proposal is running or has failed. A dry-run promote that policy
  denies still returns `POLICY_DENIED` without marking the proposal
  rejected or retiring its fork.
- The admin UI no longer treats `APPROVAL_REQUIRED`, `POLICY_DENIED`, or
  any other non-authentication 403 as sign-out. The session, the bearer and
  the proposal stay on screen; the error shows the code, hint and docs line,
  and focus moves to it. `UNAUTHENTICATED` and `SCOPE_MISSING` still clear
  the session.
- `GET /v1/turns/{id}` scrubs a stored secret from a connection open's
  request, an inbound frame, a close reason, buffered `connection_ops`,
  and an accept's headers and selected subprotocol. The read-side
  scrubber skipped those fields, so the turn API returned the secret to
  any `read` token, and to `pii:read` after unsealing. Fork turns use the
  same walk. An input type the scrubber has not classified is refused
  instead of returned as rendered.
- `privacy reseal` rewrites a failed connection frame or close in
  `state.db` to the sealed copy, as it already did for a message or timer
  dead letter. Those rows stayed plain, so `privacy status` counted the
  subject pending after the log was sealed, and a restart left the
  plaintext in place while the applied LSN was current.
- Subject erasure of a SQL table whose name contains `"` deletes that
  subject's rows and leaves the node running. The name was interpolated
  into `DELETE FROM "{name}"` without escaping the quote, so the statement
  was not SQL, the apply savepoint stayed open, and the applier marked the
  node fatal. The erasure record was already in the log, so the next start
  failed the same way and the rows were never deleted. Schema names in
  erasure, subject lookup, and the actor database hash are quoted, and a
  failed erasure statement rolls its savepoint back before the error is
  returned.
- A registry pull keeps a layer whose bytes match its descriptor even when
  the registry's `Docker-Content-Digest` header does not. The header cannot
  authorize bytes that do not match the pin; those are refused and not
  stored.
- `cargo deny` records exceptions for unmaintained `humantime`
  (RUSTSEC-2026-0542) and `chrono` (RUSTSEC-2026-0543). Neither has a
  patched release, and the locked graph still resolves them through
  `object_store`, `oci-client`, `rmcp` and `schemars`. `unmaintained`
  stays `"all"`, so either crate without its exception still fails the
  check (ADR 0154).
- The admin UI no longer treats a failed first load or bearer connect as
  sign-out. An authentication failure still clears the session, the
  in-memory bearer and the displayed data. Any other failure keeps them,
  so the operator can retry from the page without reloading or pasting
  the token again.
- `GET /v1/integrity` hashes a private copy of the committed databases and
  does not hold the apply lock across that copy or the hash. The log hash
  resumes from the last LSN hashed in this process, instead of reading the
  log from LSN 1 on every request. The hashes are unchanged, so a restored
  node at the same applied LSN still matches (ADR 0153).
- An erasure deletes a subject's `kv`, `ingress_keys` and `dead_letters`
  rows through an index, and tombstones only that subject's queued timer
  and mailbox bodies, instead of scanning those tables under the apply
  lock. Actor-database WAL checkpoints after the erasure run after the
  lock is released. The subject column on `timers` and `mailbox` is an
  index probe added on open; it is not part of the state hash.
- An actor call reads the callee's source from the turn index and one log
  frame, instead of decoding every retained record from LSN 1. A call whose
  callee is still in the log succeeds after retention moves the log start
  past 1; before, that walk failed the call with `UNAVAILABLE` (ADR 0152).
- SQL erasure, `has_table_without_subject`, and `--no-pii` pseudonymization
  treat any ASCII case of `_subject` as the subject column, as the write
  path already did. A column declared `_Subject` is erased, and its text
  and blob cells are pseudonymized; the subject id is left unchanged.
- A connection dead-letter resend that checked its letter just before a
  rollback via replay and was queued just after the switch answers
  `DEAD_LETTER_NOT_FOUND` and starts no turn, as a message resend already
  did. One whose letter the rebased state still has still runs once.
- Fork replay of a failed `actor.call` runs the compensation with the
  caller's subject, as live delivery does. The compensation message body
  already carried that tag; replay queued the turn with none, so its KV
  writes, SQL rows and outgoing messages were untagged in the fork and
  tagged on main. A compensation whose body has no subject still runs with
  no default subject.
- `examples/payments-platform` adds dogfood scenario 3: `billing-ts-reorder.wasm`
  inserts a replay-safe `GET payments.internal/healthz` after charge. Fork diff
  shows three tail `added` effects without shifting earlier pairs; replay uses
  live GETs when `[fork] live_allowlist` and an `http:payments.internal`
  `replay-safe` grant are set. `demo/payments-platform-reorder.sh` exercises it;
  the `foreign` CI step runs scenarios 1–3 when root and gVisor are available.
- `demo/payments-platform-pure-refactor.sh` forks before it records traffic so
  fork replay actually re-runs the invoices (it forked at the tip before).
- `examples/payments-platform` adds dogfood scenario 2: billing-ts with EU
  VAT diverges on the German and US finalize turns only and propose hits
  `payments-must-be-exact` (`require_approval`). `demo/payments-platform-eu-vat.sh`
  exercises it; the `foreign` CI step also runs scenarios 1 and 2 when root
  and gVisor are available.
- `examples/payments-platform` adds dogfood scenario 1: a refactor-only
  `billing-ts-refactor.wasm` must replay with zero divergent turns and
  propose with policy `allow`. `demo/payments-platform-pure-refactor.sh`
  exercises it with billing-ts, the ledger actor and fake-payments.
- The retention pass's orphan-pin sweep now probes each pin's source row by
  an indexed generated `owner` column on `timers`, `ingress_keys` and
  `dead_letters` (added on open to an existing `state.db`) instead of
  scanning the source table once per pin while holding the store's writer.
  A pass with 500 pins over 200 000 saved responses is bounded by the pins
  rather than their product with the table.
- The TLS admin listener serves `GET /v1/blobs/{hash}/content` with the
  same streamed bytes, length and headers as the Unix socket and TCP
  listeners. It forwarded every `/v1` request to the buffered router, which
  refuses that answer with `BAD_REQUEST`, although OpenAPI and the API
  reference document the operation on the listener (ADR 0104). A parity
  test now drives every GET operation `openapi::OPERATIONS` declares
  through the admin listener.
- `kronik serve --init` writes the configuration path `--config` names into
  both `ExecStart` and `ExecStopPost` of the installed root
  `kronik.service`; before, the root unit kept
  `/etc/kronik/kronik.toml`, so a custom path was written but never read by
  the service. The default path still renders the unit of v0.4.1 byte for
  byte, and a v0.4.1 installation is left unchanged (ADR 0150).
- The host-side buffers one turn fills are bounded: guest logs and
  stdout/stderr, state writes, messages and timers share a per-turn budget
  equal to the kind's memory limit (64 MiB by default, at most 1 GiB,
  128 bytes of bookkeeping per entry). A turn that passes it fails with
  `TURN_TOO_LARGE` and commits none of its writes, messages or timers,
  instead of a deployed actor being able to grow the daemon's RSS by
  gigabytes in one turn (ADR 0149).
- An open turn whose re-run keeps ending `UNAVAILABLE` is closed as failed on
  the third such start instead of being run at every start for ever. The
  closing record names the starts and keeps the turn's recorded effects; a
  message or timer input other than a call's becomes a dead letter, and the
  daemon logs a warning on each start it leaves open. `SECRET_UNAVAILABLE`
  keeps its unbounded wait: a recorded secret value is part of the turn's
  record.
- A replay request for more isolated workers than the daemon's one Wasmtime
  instance pool has room for, with each worker's call chain, is clamped to
  that room instead of stopping with `UNAVAILABLE` when a replayed turn finds
  no instance. The diff does not depend on the worker count, so `kronik replay`,
  `kronik propose` and `kronik rollback --by-replay` still compare the window.
- An open turn begun before v0.5 whose recorded call compensations, not just
  its input, exceed the turn budget is closed as `TURN_TOO_LARGE` at the next
  start instead of being re-run at every start and pinning its log segment
  from retention for ever. The closing record keeps the input, leaves the
  effect payloads out, then the compensations (a call whose callee committed
  is left uncompensated, and listed as an orphan when its effect stays in the
  record), then the effects; only an input that alone exceeds the log's
  128 MiB record limit cannot be closed. `Fit::Over` now means the input alone
  is over the budget.
- A promote's `Deployment.unverified_inputs` counts the root inputs the
  switch actually made unverified: the node now takes the count under the
  switch gate, over main's log through the switch, instead of using the
  proposal's earlier read. From before the count until the Deployment is
  in the log it holds the turn-commit gate, so a turn append that is
  already under way lands below the Deployment and is counted, while one
  that reaches the gate later lands above it. A turn cannot append between
  the count and the record, but a running turn is not made to finish: an
  open turn keeps its re-run. `kronik promote --dry-run` takes the same
  commit gate and barrier and reports the same projection; it still stores
  nothing.
- A fork's live allowlist admits an unrecorded GET only when the matching
  grant's effective delivery class is `replay-safe`: `unsafe` and
  `idempotency-keyed` targets stay in the fork (denied, `replay: no
  recording`) instead of sending the request for real during a replay, a
  proposal or a preview. A live effect's record carries that class.
- `kronik history`, `kronik trace` and the MCP history tools show a turn's
  blob references (M25, M26): each is the hash and size an operator passes to
  `kronik blobs inspect` or the MCP `inspect_blob`. The text shows the first
  12 hex characters, as the design planned; `--json` grows `blobs` on
  `TurnSummary`, `TraceNode` and `TraceRoot` with the whole hash, and the
  field is absent from a turn that carries none.
- `kronik restore` installs the newest snapshot the bucket's log reaches,
  not the newest manifest: a shipping round can upload a snapshot ahead of
  the segments that hold its records, and installing it made a directory
  `kronik serve` refused with `STORAGE_CORRUPT`. A newer snapshot is named
  in the report (`snapshots_skipped`), the log's end is reported
  (`log_last_lsn`), and a bucket with no reached snapshot is refused before
  anything is installed.
- A fork seals with the provenance of what it writes: a value copied from a
  production turn before its subject's erasure is the erasure's tombstone in
  the fork log, its samples and the turns a rebase stages into main's log,
  never a value sealed under a key version created after the erasure. A
  caller that cannot supply provenance refuses instead of sealing an erased
  subject. The fork log's own leading records and a turn the fork computes
  itself take its current generation.
- A fork's seal takes the node's erasure fence from before its tombstone
  check until the record is written (a rebased turn: until main applies it).
  An erasure that began between the check and the sealing key's creation
  could delete the subject's keys first and let the fork seal a copy of the
  pre-erasure plaintext under a newer key version; now one side waits for
  the other, and a fork still never creates a key version for a subject
  already erased.
- A sampled proposal's promote re-samples the whole window on every catch-up
  round instead of appending a fresh sample of that round's roots. A promote
  after a restart therefore returns the same isolated trees, summary and
  diff hash as the promote before it, and an existing approval is reused only
  if the later diff replays every root the approved diff sampled.
- A call whose callee committed but whose answer an erasure tombstoned is a
  standing call: if the caller then fails, the change is listed as an orphan
  and the call's compensation is delivered exactly once, instead of being
  recorded as a failed callee and silently dropped. A saved answer keeps the
  callee's committed outcome with its values tombstoned, so a call that
  arrives across the erasure still owes the same guarantee (ADR 0124).
- Changing a grant's rate takes effect on the next call: the target's limiter
  starts its window over at the new rate instead of spending the superseded
  grant's pace. Raising `1/h` to `60/s` no longer waits out the hour.
- A zero-length `blobs.get` is an empty read, not `invalid`; like every other
  length it checks the reference first, so one the turn does not hold is
  `not-held`.
- A dry-run deploy, fork deploy or propose compiles and describes the
  candidate without storing it (I12): the component and its precompiled
  cache no longer appear in `<data_dir>/code/` for a component no committed
  deployment names, and are no longer uploaded by the shipper or left
  unreachable by a restore of the bucket.
- A test daemon is given a minute, not ten seconds, to answer its health
  check in the M1 acceptance, the M1 perf run and the privacy bench, and
  those scripts print the tail of its log when it does not; the acceptance
  run of one hosted CI job failed on the tight wait after the rest of the
  same job had passed.
- The report of `kronik upgrade check` and the reseal progress file are
  written durably, as the blob roots files are: fsynced before the rename,
  the directory fsynced after it, and no temporary file left behind when a
  step fails. Before, a power loss right after a successful check could
  take the report, and the next start refused until the check ran again
  (#315).

The engine is now `kronik-0.6.0+wasmtime-50.0.3` (was
`kronik-0.5.0+wasmtime-50.0.1`). Data written by any earlier release needs a
passing `kronik upgrade check` with this binary before the first start;
without one the start stops with `ENGINE_VERSION_MISMATCH`, and a passing
start appends one `engine.upgrade` record. The check refuses a
`[privacy] subject_from` without `[gateway] trusted_proxies`, but it does
not catch a fetch that the gate now denies (an explicit port, or a secret
header over `http`, beyond loopback): look for those before upgrading.
Going back to v0.5.0 needs its own check and works only until the log holds
a call whose answer an erasure tombstoned: the operations guide's
"Upgrading from v0.5.0" has the details, including the backup to take
before the restart.


## v0.5.0 — 2026-11-15

The "Isolation, standards and web" release (M20 to M26 of the build brief).
Log format v1 gains records, all additive, but a release before this one
cannot read a log that holds them; the actor WIT becomes
`kronik:actor@0.1.1`, also additive; API `/v1` and the CLI's JSON gain fields
and endpoints.

- **Long-lived connections (M24):** `WEBSOCKET` and `SSE` routes, whose owner
  actor accepts, sends and closes in recorded turns; `send-now`; the replay
  and diff of connections; their API, CLI and MCP surface; the four SDKs and
  the `chat-ts` example.
- **Streaming bodies and app blob storage (M25, M26):** bodies above a kind's
  threshold stream into a content-addressed blob store, also through
  `wasi:http`; actors hold, pass and release blobs; a collector deletes what
  nothing keeps; blobs are sealed, erased and resealed with their subject,
  shipped and restored with the log, read by forks and previews, capped and
  paced in previews; `media-ts` and the SDKs show them. Blobs are always on.
- **External secret backends (M23 B2–B6):** OpenBao or Vault, AWS Secrets
  Manager, GCP Secret Manager and Azure Key Vault behind a cached, outage-
  tolerant reader; a PKCS#11 helper; scrub-only copies of external secret
  versions at rest (ADR 0142).
- **Isolation, opt-in (M20, M21):** the nonroot daemon and the microVM level,
  both proven on disposable hosted runners; gVisor and the root service stay
  the defaults.
- **Replay, forks and the upgrade check:** every point of the retention
  window; erased inputs reported unverifiable rather than divergent
  (ADR 0109); calls and timers in forks; replay instance pools sized for
  nested calls, so a check on a one-CPU machine no longer fails on a call.
- **Privacy and erasure:** connection frames, requester answers and blobs of
  an erased subject are tombstoned or deleted, locally and in the bucket;
  `privacy reseal` seals blobs written in the clear and re-uploads their
  objects; erasure keeps reporting pending until its objects are gone.
- **Durability:** a node makes durable whatever a dead process left in the
  page cache before building on it (a segment's tail, its footer, a segment
  name never directory-synced); a snapshot is durable before its marker; a
  reseal marks a segment durably before replacing it, fails when the rename
  is not durable, and is finished at the next start if it stopped in between.
- **The gateway, the API, the CLI and MCP:** connection routes and commands,
  blob routes and commands, upload pacing, preview blob caps and space
  deletion, the piece of a failure an operator sees.


- An answer that is a blob reaches whoever asked for it (M25, M26). A
  `call` whose callee answered with a blob body, such as a blob it wrote,
  failed the caller with 503 `UNAVAILABLE` and left the caller's turn open,
  to fail the same way at every start; the caller now gets a reply named
  `http <status>` with an empty body and the blob in its `blobs`, which it
  may read and retain. An operator's message answered with a blob (`kronik
  send`, `POST /v1/actors/{kind}/{key}/messages`) failed with 503
  `UNAVAILABLE` and the hint to retry; its reply now carries the blob's
  reference as `blob`, and a reply message's blobs as `blobs`. `GET
  /v1/turns/{id}` showed a body that is a blob as `null` and left out the
  blobs a message carries; it shows their references: hash, size and, to a
  caller with `pii:read`, subject (`TurnBlobRef` in the turn schema).
- `kronik upgrade check`, and the start of a daemon whose engine changed,
  replay blob turns (M25, M26): they replayed without the blob store, so a
  turn with a recorded blob response failed the check, and a node with one
  in its window could not start after an upgrade. The check reads
  production's blobs and removes what its replayed turns wrote.
- Blobs are on in every daemon (M25, M26): a kind whose code imports
  `kronik:actor/blobs` gets request bodies and `fetch` responses above its
  blob threshold as blobs, and can write, hold and send blobs. The
  development switch `[blobs] enabled` is gone: a `kronik.toml` that still
  sets it fails to load (remove the line). `[blobs]` keeps `disk_reserve`
  (`"2x"`), `lease_ttl` (`"5m"`) and `gc_interval` (`"1h"`), now documented
  with the rest of `kronik.toml`, and the operations guide has a section on
  blobs: which bodies become blobs, holds and the quota, what keeps a blob,
  collection, disk sizing, failures, and shipping and restoring them.
- `kronik upgrade check` no longer reports a replayed `call` as a
  divergence because its Wasm instance pool was full. The pool had one
  instance per worker (`--workers`, by default one per CPU), but a replayed
  call keeps its caller's instance while the callee runs, and the check runs
  its continuous replay next to the workers. The callee's turn then failed
  with "maximum concurrent limit of N for component instances reached", the
  check reported `ENGINE_UPGRADE_DIVERGED`, and the daemon refused to start
  on the new engine: with one worker, the default on a one-CPU machine,
  whenever the window held a call, and now and then with two. v0.1.0 to
  v0.4.1 have this. The check runs with the new binary, so the check before
  the upgrade to v0.5.0 already has the fix. Its pool now has room for 8
  instances per worker, at least 16, and at least the machine's default
  `--concurrency`. A daemon's forks, replays and previews share its pool
  with its turns; the pool now has room for 8 instances per CPU (16 to 128)
  even with a lower `--concurrency`, which at the default changes nothing on
  2 to 8 CPUs. A replayed turn that still finds the pool full is not a
  result: the replay, the preview or the check stops as one that could not
  run (`UNAVAILABLE`, "replay could not run"), and the check writes no
  report.
- Erasure reaches blobs (M26, docs/design/m26-blobs.md §9). Applying a
  subject's erasure marks its blobs erased, and the node deletes their files
  at once, in main's store and in every fork's space (`blobs` in the answer
  of `POST /v1/privacy/erase`). `privacy status` counts the erasure as
  pending while one of its blobs still has a file or an object in the bucket
  (`pending_blob_objects` in the erase answer). `kronik privacy reseal`
  seals the blobs a subject wrote while the mode was `off`, in place, and
  marks them for the shipper to replace in the bucket (`reseal.blobs_sealed`
  and `reseal.pending_blobs` in `GET /v1/privacy`). A restore refuses with
  `KEYSTORE_INCOMPLETE` a blob reference whose subject key is neither in the
  keystore backup nor erased. A turn that runs across its subject's erasure
  can no longer read or write that subject's blobs (`erased`), so none
  outlives the erasure under a new key version. Some files have no row for
  the erasure to find: a blob a turn wrote and did not commit, or an
  upload whose turn never ran. The erasure wakes the blob collector, whose
  next pass deletes the subject's such files at once, also in fork spaces,
  and `privacy status` counts the erasure as pending until it has. With the
  mode `off`, these files are plain text until then. An actor's blobs of an
  erased subject no longer count against its blob quota from its next turn
  on (the rows that named them went with the subject); the holds stay, and a
  read answers `erased`.
- `kronik serve`'s default `--concurrency` follows the CPUs the daemon may
  use: 8 turns at once per CPU, at least 8 and at most 64 (ADR 0140). Its
  CPU affinity and a cgroup's CPU quota count, so a 2-vCPU machine runs 16
  turns at once instead of 64, and the Wasm instance pool keeps fewer slots
  warm (64 MiB instead of 256 MiB at most). From 8 CPUs nothing changes.
  An explicit `--concurrency` is used as given. The `kronik is serving` log
  line shows the value.
- The CLI's replay summaries (`kronik replay`, `kronik diff show`, `kronik
  proposals show` and the others) count the turns that met erased data as
  `Unverifiable N turns met erased data and were not verified`, as `kronik
  upgrade check` does. They said these turns had run on pseudonyms and asked for a re-run
  with a `pii:read` token, which cannot verify them. A fork with personal
  data shows no `PII-masked` line any more; a `--no-pii` fork keeps it, and
  with erased data in the window it says the turns ran on pseudonyms or met
  erased data.
- A node restarted after `kronik privacy reseal` could fail to certify its
  secret inventory for good, so reads that remove secret values answered 503
  `SECRET_UNAVAILABLE` ("the retained secret identity or value is
  unavailable") until the log was cut. The cause was a reseal that turned a
  value of an erased subject that never had a key (one written while the
  privacy mode was off) into a tombstone. The keystore refused to look up
  version 0, the version such a subject is erased through, so the coverage
  scan read the tombstone as unreadable instead of erased. It happened when
  the restart's scan reread the resealed segment, which depends on how far
  the coverage watermark had got. The keystore now answers "erased" for every
  version an erasure covers, 0 included; a tombstone of a subject it never
  erased still fails closed. v0.4.1 had the same defect.
- A per-kind limit on what one turn's effects record in the log (#74, ADR
  0145): `effect_bytes_per_turn`, 32 MiB by default, set with `kronik limits
  set <kind> --effect-bytes-per-turn <size>`. It counts the requests and
  responses of the turn's effect results as recorded; a body stored as a
  blob counts only its reference. An effect that would pass it fails with
  the new code `EFFECT_BYTES_EXCEEDED`, recorded as its result, and the turn
  goes on. A request that does not fit is not sent; a response that does not
  fit is not recorded. One turn now writes at most about that limit plus one
  record (128 MiB) to the log, instead of about twice the record limit.
- `isolation = "microvm"` runs a foreign actor in a Firecracker microVM of
  its own (M20; ADRs 0095 and 0096, accepted on 2026-11-14), an opt-in
  level beside gVisor, which stays the default. It needs a usable `/dev/kvm`
  (`KVM_UNAVAILABLE` otherwise, with a hint to use gVisor) and the pinned tool
  bundle that `scripts/build-microvm-tools.sh` builds: Firecracker 1.17.0, a
  Linux 6.18.25 guest kernel, a Rust guest init and e2fsprogs 1.47.2. Calls go
  over vsock, the VM has no network device, its data drive is a fixed 1 GiB,
  sandbox forks restore from a full snapshot, and a stop ends the VM within a
  second. Its VMM runs as the daemon's own user under Kronik's own jail, and
  every fork of a microVM actor resumes the same snapshot. Its proofs passed
  on 2026-11-14 on GitHub-hosted Ubuntu 24.04 runners, virtual machines with
  nested KVM on an AMD host and on an Intel host, through the manual
  `isolation` workflow (ADR 0133). On the root service it needs a delegated cgroup (a
  drop-in, in the operations guide). `[foreign] start_timeout` (30 s) sets how
  long a started sandbox or microVM may take to answer before its start is
  retried.
- `kronik serve --init --rootless` installs a nonroot service (M21; ADRs
  0060-0065): the daemon runs as the `kronik` user, foreign sandboxes run as
  root of a user namespace that `kronik userns pin` makes, and an API
  acceptor keeps the callers' real uids. Its installed proofs (the hostile
  actor, the v0.1 demos, the Postgres fork, ship and restore) passed on the
  same runners, once with Ubuntu's AppArmor restriction on unprivileged user
  namespaces active and once with it lifted. `serve --init` without the flag
  keeps the root service. `kronik doctor --rootless` checks its prerequisites
  (`ROOTLESS_UNAVAILABLE` names a missing one), and `kronik restore` and
  `kronik upgrade check` do the part that needs root as root and the rest as
  the data directory's owner.
- The log no longer builds on writes that a dead process left unsynced. A
  process that dies without a power loss (killed, out of memory) leaves in
  the page cache what it had not fsynced yet: the tail of its last log
  segment, a segment's closing footer, or the name of a segment whose
  directory it had not synced. The next start replayed those records,
  appended to them and answered from them without an fsync, so a power
  loss afterwards could take back records it had applied, or tear the
  footer of a closed segment, after which the node refused to start
  (`STORAGE_CORRUPT`: "closed segment … is invalid"). Opening the log now
  fsyncs the last segment and the log directory first. Every release so
  far, v0.4.1 included, opened the log the old way. Found by the DST
  connections workload, whose graceful stops end a process without a power
  loss.
- Uploads that may become blobs have a minimum pace, and previews a blob
  cap (M25 review). Such a body has no whole-body timeout, so a client
  sending a byte now and then could hold a connection and an upload
  indefinitely. Once `[gateway] upload_rate_grace` (30 s) has passed, the
  last `[gateway] upload_rate_window` (30 s) must bring at least `[gateway]
  upload_min_rate` (8 KiB) per second, else `408 UPLOAD_TOO_SLOW`. A
  preview's blob space, which anyone with its URL uploads into and no
  collector sweeps, holds at most `[fork] preview_blob_bytes` (256 MiB): an
  upload past it is `409 PREVIEW_FULL`, and a write by one of its turns
  answers `quota-exceeded`. The space is deleted with the preview, when it
  is deleted or expires.
- `kronik promote` warns when the new code of a kind that holds open
  WebSocket or SSE connections does not handle connections: their frames
  and closes would fail (M24). The API's promote response carries it in
  `warnings`.
- Replays and proposals compare what actors send to long-lived
  connections (M24, ADR 0116). Connection inputs replay like HTTP
  requests, with the connection's subject. Isolated replay runs them
  against production's state. Continuous replay evolves the fork's own
  connections, and does not run the frames and closes of a connection the
  fork's code never accepted: they are counted as skipped, and their
  production turns are missing in the fork. A turn's outgoing frames and
  closes are compared without their seqs, frame data normalized like
  bodies (`ignore_json_paths`). So are an open's answer and the frames sent
  with `send-now`, whose answers count in no grounding. `kronik.diff/v1`
  gains the optional `frames` section after `responses`: the connection
  inputs by event; unchanged, changed and skipped inputs; the frame targets
  sent on each side; the `send-now` answers recorded and modeled; and the
  changed inputs with their open answers and JSON Pointer operations on the
  frames, values with a subject redacted. Also `summary.frames_changed`,
  `kinds[].frames` and `samples.frames_changed` and `frames_skipped`. The
  Markdown gets a "Frames" section, and `--summary` gets their counts
  only. Diffs without connections are unchanged.
- `connections.send-now` works (M24): with a grant of `connection:send-now`
  (always delivery class `unsafe`; `--delivery` other than `unsafe` and
  `--rate` are refused), an actor sends a frame on its connection during
  the turn, after a durable `TurnBegin`, ahead of the turn's buffered
  frames. The guest gets `ok` once the frame is handed to the connection,
  `closed` when it is closed or closing or its client did not read for the
  effect timeout (which closes it as a slow consumer), `denied` without the
  grant, and after a crash `outcome-unknown`: a re-run never sends it
  again (I17). An id without a live connection answers `closed` without a
  `TurnBegin`, and the connection a turn opens cannot take one. Forks
  answer from the recording or from a connection model (simulator
  `connection`). New metric `kronik_connection_send_now_total`.
- What keeps a blob, and why one has nothing (M26 slice B16): the
  collector's dry run gives the reason `released` (its last holder let it
  go, named in `released_by`, and that record left retention) besides
  `loose`, `out-of-retention` and `erased`, and `kronik blobs gc --dry-run
  --verify` (`GET /v1/blobs/gc?verify=true`) checks the index's pins
  against the rows they mirror and lists any `drift` (exit 1).
  `kronik blobs inspect` names the actors that hold a blob (`held` roots);
  `kronik actors inspect` (`GET /v1/actors/{kind}/{key}`) counts the blobs
  an actor holds and their bytes; `kronik blobs list --actor KIND/KEY`
  (`GET /v1/actors/{kind}/{key}/blobs`) lists them; the MCP tool
  `blob_gc_plan` is the dry run.
- After a restart, the views that remove secret values (`history`,
  `actors inspect`, turns, traces, dead letters, the audit log and others)
  answered 503 `SECRET_UNAVAILABLE` for good once the external backend of a
  linked secret no longer served a version the node had recorded (destroyed,
  removed by a version limit, a changed `env` variable): a known defect of
  0.5.0-dev. The node now keeps an encrypted, scrub-only copy of each external
  version it records in `keys/secrets.db` (XChaCha20-Poly1305 under a key
  derived from the master seed, bound to the version's identity; ADR 0142),
  and a restart scrubs with it. The copies never answer an effect, a re-run,
  a fork, a reveal or a foreign actor; they travel inside snapshots with
  `secrets.db` and stay valid across `keys rewrap`. Versions recorded by an
  earlier release get their copy at the first start while the backend still
  serves them. **External secret values are now at rest, encrypted, in the
  data directory, its snapshots and the bucket.**
- DST scenario `--scenario connections` (M24): WebSocket and SSE clients of
  the room guest through the gateway's connection path and the hub, with
  crashes, graceful stops and lost `state.db`. It checks that every
  accepted connection gets exactly one close input, that incoming seqs
  have no gaps, that no client gets a frame before its record is durable
  or from another actor, that a `send-now` frame comes only after its
  turn's `TurnBegin` is durable and is never sent twice or by a re-run,
  that `frames_written` matches what the client got, that recovery and identity replay agree with the log, and that a
  run is a function of its seed. It is part of `--scenario all` and of
  the long run; `--mutation deliver-before-fsync` must make it fail.
  Found with it: a graceful stop closed connections in an order that
  differed per process, and a replay ran a connection's frame and close
  turns without the connection's subject, so its state writes differed
  from production's.
- Long-lived connections never wait for ever on a client (M24 review): a
  WebSocket or SSE client that takes no frame for `[connections]
  ping_timeout` is closed as a slow consumer, every close gets
  `close_timeout`, and the gateway drops any connection whose client takes
  no bytes for `ping_timeout`, HTTP responses included. An open whose
  client leaves while its turn runs, or whose transport never attaches
  (10 s), is closed as `abandoned`, so it holds no slot.
- Connection admission and memory (M24 review): `max_per_client` counts
  the client a trusted proxy forwards (`X-Forwarded-For`) and IPv6 clients
  per /64; an SSE stream no longer holds a `[gateway]` HTTP connection;
  new `[connections] total_queue_bytes` and `total_inflight_bytes` bound
  the memory of all connections together; a broadcast shares one copy of
  its frame; no false ping timeout while Kronik pauses reading; reading
  and writing take turns; state.db keeps the newest 10,000 dead letters of
  frame and close turns; a broadcast past the per-turn target limit traps
  before it reads any connection; invalid UTF-8 closes with 1007, and a
  client that drops the connection without a close is a client close
  (1006).
- Smaller connection fixes (M24 review): an SSE stream's `retry:` hint
  after a restart is 2 to 8 s, spread per stream; an SSE stream the host
  ends counts its last frame as written; an open's accept sets at most 64
  headers of 16 KiB together; nothing attaches during a graceful stop.
  The security guide covers `Origin` checks and bearer tokens in
  `Sec-WebSocket-Protocol`.
- The gateway serves WebSocket routes (M24): an upgrade to a `WEBSOCKET`
  route opens a connection whose owner's open turn accepts it, and the
  client gets `101 Switching Protocols` (with the selected subprotocol and
  the actor's headers) only after that turn's record is durable; a
  refusal or a failure answers like an HTTP turn. Incoming messages become
  frame inputs of the owner, paced by an in-flight window and a rate;
  idle connections get pings; a message over the limit, a protocol error,
  a client that stops reading or answering, and a graceful stop close the
  connection with their WebSocket codes (1009, 1002, 1008, 1001, 1012).
  New `[connections]` settings in `kronik.toml` (caps per node, owner and
  client address, frame and queue sizes, timeouts); over a cap an open
  gets `503 CONNECTION_LIMIT` with `retry-after`. `kronik doctor` warns
  when the open-file limit leaves fewer connections than `max_open`.
- The gateway serves SSE routes (M24): a GET to an `SSE` route opens a
  connection like a WebSocket upgrade, and an accept answers `200
  text/event-stream` whose body streams the actor's frames as events (`id:`,
  `event:`, one `data:` line per line), with a `: keep-alive` comment every
  `[connections] sse_heartbeat`. A reconnecting browser's `Last-Event-ID`
  reaches the open turn as a header, so the actor can resume. The actor's
  close ends the stream; a client that goes away is a client close (1006);
  a graceful stop sends `retry: 5000` first.
- Actors can hold connections (M24, in progress): a connection input runs
  the component's `connection-handler`, whose open turn accepts (with a
  subprotocol, headers and the connection's subject) or refuses with an
  HTTP response. `connections.send`, `broadcast` and `close` are buffered
  in the turn record with per-connection outgoing seqs and handed to the
  connection after the turn commits; a failed turn sends nothing. A turn
  may use the live connections its actor accepted; an operation on any
  other id (closed, never accepted, or another actor's) is recorded as
  dropped and never delivered (ADR 0114, amended 2026-11-13 and
  2026-11-14: a turn decides from its own actor's connections only, so it
  replays the same). Closed connections move from state.db's
  `connections` to `connection_history`, which retention trims at its base
  and turns never read; offered WebSocket subprotocols are recorded only as
  the sealable `Sec-WebSocket-Protocol` header, which the API redacts like
  `Authorization`, and an accept records the selected one's position.
  Every accepted connection gets exactly one close input; after a
  restart, every connection the last process held gets a host close with
  the reason `restart` (code 1012). Failed frame and close turns are dead
  letters and can be resent. New: the error code `CONNECTION_LIMIT`, the
  explain topics `connections`, `frame` and `send-now`, and the
  `kronik_connection*` metrics. The gateway's WebSocket and SSE routes and
  `send-now` follow.
- Log format v1 gains the records of long-lived connections (M24,
  docs/design/m24-connections.md §6), all additive (I16): the input case
  `Input.connection` (5) with `ConnectionInput` (an open with its request
  and subprotocols, a frame with its incoming seq, or a close with its
  cause, code and how many frames were written), the turn's buffered
  `connection_ops` (`TurnRecord` field 30), an open turn's accept
  (`Outcome.output` case 6), the effect status `CLOSED` (12) and the
  request `ConnectionSendRequest` of the `connection.send-now` effect.
  Logs of earlier versions read unchanged; a release before this one
  cannot read a log with such records. The turn JSON (`GET
  /v1/turns/{id}`, `turn.schema.json`) shows them: input type
  `connection`, `connection_ops`, `output.accept` and effect status
  `closed`; history summarizes a connection input as `open|frame|close
  <id> ...`.
- The actor WIT is now `kronik:actor@0.1.1` (M24, ADR 0113). It adds the
  `connections` interface (WebSocket and SSE frames: `send`, `broadcast`,
  `close`, `send-now`) and the world `actor-connections`, whose components
  also export `connection-handler` (`open`, `frame`, `close`); nothing that
  existed changes, and components built for `0.1.0` link and run as before.
  Routes may declare the pseudo-methods `WEBSOCKET` and `SSE`; deploy and
  propose refuse such a kind with `BAD_REQUEST` when its component lacks the
  `connection-handler` export, and an `SSE` route conflicts with a `GET`
  route on the same pattern (`ROUTE_CONFLICT`). The SDKs build against the
  new version.
  new version; until the rest of M24 lands, the `connections` functions
  trap with `NOT_IMPLEMENTED` and the gateway opens no connections.
- The world `actor` imports the new `blobs` interface (M25 and M26,
  [ADR 0121](docs/adr/0121-blob-interface-and-wasi-0-3.md)), complete from
  its first version: `get` reads a blob in ranges, a `writer` resource
  writes one in chunks, and `put`, `retain` and `release` hold blobs. The
  import allowlist accepts `kronik:actor/blobs@0.1.x`; until the rest of
  M25 and M26 lands, the functions trap with `NOT_IMPLEMENTED`. The Go
  bindings and TypeScript types are regenerated; components built for
  `0.1.0` link and run as before.
- The daemon can run turns with a blob store (M25), still switched off:
  a blob a turn writes is scrubbed of the secret values the turn used or
  revealed, named durably before the turn's record is appended, and covered
  by the turn's lease until the record is applied; a fetch whose body is a
  reference the turn may not use is a recorded denial (`BLOB_NOT_HELD`).
  A turn whose blob write meets `[blobs] disk_reserve` is not recorded and
  runs again once there is room, as a re-run with its recorded effects when
  it had begun. New codes `BLOB_STORE_FULL` (503) and `BLOB_MISSING` (500),
  the health field `blobs_low_disk`, and the metrics
  `kronik_blob_written_bytes_total`, `kronik_blob_read_bytes_total`,
  `kronik_blob_store_below_reserve`, `kronik_blob_turn_retries_total` and
  `kronik_blob_missing_total`.
- With blobs on, an HTTP effect of code that imports `blobs` streams
  (M25): a response above the kind's blob threshold is written into a blob
  as it arrives, scrubbed of the turn's secrets and named durably before
  its result is recorded, and a blob request body is streamed from the store
  with its length. The effect's record holds only the references.
- The TypeScript, Python and Go SDKs read and write blobs (M25): a
  request's and a fetch response's `body` reads a blob body when first
  used, and `blob` gives the blob; `ctx.blobs` reads ranges (`get`), a
  stream (TypeScript, a `ReadableStream`) or a reader (Python
  `io.RawIOBase`, Go `io.Reader`, `io.ReaderAt`, `io.Seeker`) that fetches
  whole 64 KiB frames, and writes blobs (`writer()`); `ctx.blob(...)`
  (Go `kronik.BlobResponse`) answers with a blob, and a fetch sends one
  (`body`, Go `FetchRequest.BodyBlob`). **Go: `Request.Body` and
  `FetchResponse.Body` are now methods, `Body()`, which may fail.**
  TypeScript projects add `esnext.disposable` to their tsconfig's `lib`
  (`kronik init` and the examples do). A test kit's stub sees the bytes of
  a blob a fetch sent.
- The four SDKs hold blobs and carry them in messages (M26): `ctx.blobs`
  gains `put` (store bytes and hold them, any size), `putFor` (with
  another subject; Rust `put_for`, Python `put_for`, Go `PutFor`), `retain`
  and `release`. Outgoing messages take `blobs` (Rust `Message::blob`, Go
  `OutgoingMessage.Blobs`) for `send`, `call`, timers and replies, and an
  incoming message has them as `blobs` (Rust `blobs()`, Go `Blobs`).
- The Rust SDK reads and writes blobs (M25): `ctx.blobs()` (`get`,
  `read_all`, a `reader` that is `Read + Seek` and reads whole 64 KiB
  frames, a `writer` that is `Write`), `HttpRequest::body_blob` and
  `read_body`, `HttpResponse::blob`, `Request::body_blob`, and a fetch's
  `Response::blob` and `read_body`; `text()` and `json()` of a blob body
  fail with `Error::BlobBody` instead of reading nothing. The test kit's
  responses carry a blob answer's reference, and `kronik test-host` stores
  blobs as a node does.
- The gateway reads request bodies as they arrive (M25): for a kind whose
  code imports `blobs`, on a node with blobs, a body above the kind's
  threshold is written to a blob as it arrives, up to its upload size (413
  above it, at once for a `Content-Length`), with about a frame of it in
  memory; an upload that sends nothing for 30 s is 400; a retry of a
  request still running or answered is only hashed. A blob response is
  streamed from the store with its length, one frame at a time; an erased
  subject's is 410 `SUBJECT_ERASED`, a missing one 500 `BLOB_MISSING`.
  Other kinds read bodies as before. A preview of code that imports `blobs`
  writes uploads to its fork's blob space and streams its blob answers from
  there.
- Idempotency-Key request hashes are version 4 (M25): the body counts as
  its BLAKE3 digest, so a large body read as a stream and a small one held
  in memory hash alike. Responses saved under version 3 are still replayed
  to a retry with an inline body until their TTL ends; a retry whose body
  would be stored as a blob runs anew. A retry of a request still running or
  answered no longer needs its large body stored again (the gateway can ask
  `Node::ingress_peek` first).
- A call's reply cannot carry blobs before M26 (M25): its turn traps with
  `NOT_IMPLEMENTED`, as a sent message's does; a reply naming a reference
  reached the record unchecked, and one the log could not decode stopped the
  node from starting (found in review). Every record is also checked as the
  log's readers will decode it before it is appended: a turn whose record
  would not decode fails instead of being written.
- With privacy on, a fork seals its blobs of a subject as its records (M25):
  a preview's upload, or a preview turn's own blob, of a subject without a
  key was stored plain in the preview's space, survived the subject's
  erasure and was not counted by `privacy status`; it now takes the
  subject's key, created when the subject was never erased, and a fork
  refuses a blob of an erased subject (`SUBJECT_ERASED`, `erased`) (found
  in review).
- A preview reopened after a restart takes uploads as blobs again (M25): it
  read every request body inline, with the message size limit, until it was
  created again (found in review).
- A rollback by replay brings the blobs its re-run turns wrote into main's
  blob store before it switches (M25): they were left in the rebase's fork,
  so main's records referenced blobs main did not have (found in review).
- Uploads, streamed blob answers and replays keep their blobs however long
  they take (M25): their leases are renewed while held, and a running turn
  holds the blobs of its input; an upload that waited for its turn longer
  than `[blobs] lease_ttl` could be collected before the turn read it
  (found in review).
- Blob limits found in review (M25): a turn holds at most 64 blob writers
  open at once (constructing another traps); a writer creates its part file
  with its first full frame and holds at most one frame; a blob read is
  charged for every 64 KiB frame it touches; written bytes count against
  the blob store's free space between two disk readings, so the blob reserve
  holds under concurrent writers; a turn that fills the store past the
  reserve by itself stops waiting after five attempts with
  `BLOB_STORE_FULL`. An erased subject's blob reads as erased also when it
  was written unsealed, and a sealed write replaces a plain file of the
  same blob. A turn's blob host no longer keeps the turn's effect state
  alive, so its lease (renewed while it runs) ends with the turn.
- Forks replay turns with blobs (M25): a fork's turns read production's
  blobs and write new ones to the fork's own space, recorded blob responses
  and blob request bodies replay as production recorded them, and `kronik
  diff` compares blob bodies by reference, showing `{"blob", "size"}` when
  they differ. A `--no-pii` fork reads a subject's blob as its pseudonym and
  counts the turn as `pii-masked`; a read of an erased subject's blob makes
  the turn unverifiable; a fork never creates a subject key; a replay holds
  a floor lease at its fork point so the collector keeps what it reads.
- Three new per-kind limits (M25, M26): `blob_threshold_bytes` (bodies above
  it become blobs for code that imports `blobs`, 1 MiB, never above
  `message_bytes`), `upload_bytes` (the largest upload for such code,
  64 MiB) and `blob_bytes_per_actor` (1 GiB). `kronik limits set` takes
  them as `--blob-threshold`, `--upload-size` and `--blob-size-per-actor`,
  `POST /v1/limits` as fields, and `limits show` lists them.
- The runtime can run a turn with blob storage (M25): a component that
  imports `blobs` reads the blobs its input carries in ranges, writes blobs
  and returns one as its HTTP response, and a fetch's request or response
  body can be a blob. A reference the turn neither holds nor received gives
  the new code `BLOB_NOT_HELD`, whatever its hash; one call moves at most
  1 MiB, and a turn moves at most 64 bytes per unit of its fuel limit. The
  daemon does not run turns with blobs yet.
- A new crate, `kronik-blob`, holds the blob store of M25 and M26: framed,
  content-addressed files under `<data>/blobs`, synced before their name
  exists and named durably before any record refers to them, sealed per
  subject with XChaCha20-Poly1305
  ([ADR 0117](docs/adr/0117-blob-store.md), amended for streaming writes).
  The daemon does not use it yet.
- The privacy keystore provides the keys of a subject's blobs
  ([ADR 0118](docs/adr/0118-sealed-blob-identity.md)): derived, with labels
  of their own, from the subject's oldest key version that is not erased.
  A subject's first blob creates its key also in privacy mode `off`, so a
  later erasure can unlink its blobs.
- Log format v1 gains the blob fields of M25 and M26, all additive:
  `BlobRef` names its subject and key version, `EffectRecord.blobs` lists
  the blobs an effect references, HTTP effect requests and responses can
  hold a `body_blob`, and `Limits` has the blob limits. Every blob reference
  is validated when a record is read; logs from earlier releases read
  unchanged.
- A turn could commit a log record over the 128 MiB record limit (for
  example many large HTTP responses or state writes in one turn), which
  `history` then refused with `STORAGE_CORRUPT: entry length ...`, and after
  an unclean stop the start cut the acknowledged record off as a torn tail
  and stopped with `state.db has applied lsn N, but the log ends at M`
  (#26). Everything a turn records now counts against one budget: an effect
  that no longer fits does not happen, a response is read only as far as
  fits, and a turn whose record would not fit fails with the new code
  `TURN_TOO_LARGE` (an HTTP client gets `TURN_FAILED`; a message becomes a
  dead letter). The log refuses any record over the limit without writing
  it. Readers accept a complete over-limit record that an earlier release
  wrote, and a start never truncates a record `state.db` has applied: a
  damaged one is `STORAGE_CORRUPT` with nothing cut off. No log-format
  change. A turn that fails after an effect whose outcome is unknown keeps
  the code `EFFECT_OUTCOME_UNKNOWN` also when its record was too large. A
  turn that an earlier release left open with an input this budget does not
  hold is closed as failed (`TURN_TOO_LARGE`) at the next start instead of
  being refused at every start. A fork denies a call to an undeclared
  foreign actor with production's text and fits the answers it makes up
  (stub rules, contract fakes, neighbors, the model) to the record as it
  fits live ones.
- Forks, replays and proposals now work at every point of the
  `[retention] history` window, as the brief requires (#66). Retention kept
  the log for the window but only the newest `snapshots_kept` snapshots and
  the oldest one the log continued, so a point older than that snapshot
  (between 2 and 7 days back with the defaults) had no snapshot to start
  from and was refused as outside retention. Retention now keeps the
  window's base (the newest snapshot from before the window) and about one
  snapshot a day between it and the newest 48, and deletes only log that
  the base covers. **After the upgrade an installation keeps more on disk:
  about six more snapshots (each a full copy of the state), up to a day
  more log than `history`, and right after the upgrade, while no kept
  snapshot is older than the window yet, no log is deleted until one is (up
  to about 5 days with the defaults, at most one `history`), so the log can
  then reach back up to about twice `history`.** A proposal whose
  `--window` reaches back before the history window starts at its oldest
  point and says so (`window_cut`). Data from v0.3.0 or older: a v0.3.0
  snapshot that is the base is kept until a newer one is old enough, and so
  are the 503 answers described in the operations guide's "Upgrading from
  v0.3.0 or older".
- A snapshot taken while a turn was open could stop the next start that
  used it with a bare `log I/O failed: No such file or directory`:
  retention deleted the segment holding the open turn's begin, which the
  start reads to run the turn again (#35). Retention now keeps that segment
  while a turn is open in the state or in a kept snapshot, the snapshot's
  manifest names it, and a directory that already lost it fails with
  `STORAGE_CORRUPT` naming the turn's execution id. When that keeps a
  segment past `[retention] history`, the daemon says so: a log line naming
  the turn (a warning for a turn open in the running state), the gauge
  `kronik_retention_open_turn_segments`, `retention_pin` in `/v1/health`,
  and the new `kronik doctor` check `retention`.
- `kronik privacy erase` no longer lets the subject's plaintext that was
  already in flight reach an actor or be sealed again under a new key
  version: a message or call a turn had sent, a request waiting in a queue,
  a turn running across the erasure, or (privacy mode `off`) the recorded
  effects of a turn still open. Before, such a value reached the actor after
  the erasure, the turn's record was sealed under a new key version of the
  erased subject, and `privacy status` reported the erasure complete. Now
  an input that held a value of the subject from before the erasure fails
  with `SUBJECT_ERASED` before the actor sees it, a turn running across the
  erasure records and sends the erased marker in place of the subject's
  values, the erasure tombstones the subject's values in open turns'
  recorded effects (reseal seals them), and `privacy status` counts inputs
  still queued and turns still running from before the erasure
  ([ADR 0123](docs/adr/0123-erasure-stops-plaintext-in-flight.md)).
- An erasure applied while a turn of an actor had its SQL savepoint open
  left the subject's rows in that actor's live database: the deletes ran
  inside the savepoint, the turn's end rolled them back, and a rebuild
  from the log deleted them. The deletes now run right after the turn
  ends.
- `kronik upgrade check` (and every fork diff) no longer excuses more than
  an erasure explains. A turn whose input and effects are intact but which
  wrote a value of a subject erased later is compared like any other turn,
  without that subject's values, instead of counting as unverifiable. Once a
  subject's erasure in the window deleted its SQL rows, the actor's later
  SQL turns are verified again even when its database has a table without
  `_subject`: only an engine before 0.5.0 let a subject's turn write such a
  table. Before, a real change in those turns passed the check as
  unverifiable ([ADR 0109](docs/adr/0109-erased-input-is-unverifiable.md)
  points 7 and 9, now accepted). The check shows the count of unverifiable
  turns right under its verdict, also when it is 0.
- The privacy guide and the design now state a limit of `--no-pii` forks:
  they pseudonymize the text and blob cells of a subject's SQL rows only;
  integer and real cells reach their actors as production stored them.
  Store numeric personal data as `TEXT` where a `--no-pii` fork must not see
  it (#70).
- A fork (a proposal, a preview, a rebase) never creates a key version for
  an erased subject: what it writes of one - its log, and the turns a rebase
  stages into main's log - is the erasure's tombstone. A replay that
  meets a sealed value of an erased subject fails with `SUBJECT_ERASED`
  instead of `KEYSTORE_INCOMPLETE` ("its key is not in this node's privacy
  keystore").
- An open turn whose re-run after a restart met an input of an erased
  subject, or a kind that is no longer deployed, is closed once: its failed
  record now carries the turn's own execution id and its recorded effects.
  Before, the turn stayed open, every start added another dead letter for
  it, and retention kept the log from its begin on for good.
- `kronik upgrade check` passes after an erasure whose turns wrote state or
  SQL rows: those writes, and every other difference of a turn that met
  erased data (effects, response, errors, fuel), are no longer counted as
  changes. Before, `ENGINE_UPGRADE_DIVERGED` failed the check and `serve`
  refused the directory (issues #16, #27). A verified difference still fails.
- An erasure no longer makes other turns verified divergences
  ([ADR 0109](docs/adr/0109-erased-input-is-unverifiable.md), amended):
  production turns missing below a turn that met erased data are
  unverifiable, not divergent, origins or consequences (#28); a turn that
  reads state or SQL rows an erasure removed or shaped, whose input an
  unverifiable turn shaped, or that calls one, is unverifiable too (#29);
  the continuous replay applies production's erasures in its window, so a
  value written before the window and erased inside it is no difference;
  and `unverifiable` counts each turn once.
- In a fork, an erased state value reads as absent and marks the turn that
  read it, also when the value was written inside the replayed log; before,
  the guest read the bytes `[erased]` as the value (#49).
- `kronik privacy reseal` also seals the bodies of pending timers and
  undelivered messages in `state.db`, and an erasure turns its subject's
  queued bodies into tombstones, plain ones too: a timer scheduled in `off`
  mode no longer hands an erased subject's value to its actor, or seals it
  again under a new key version, after the erasure. Its turn fails with
  `SUBJECT_ERASED` as a dead letter. `privacy status` counts an erasure as
  pending while its subject has a plain value in `state.db`, not only in the
  log (#31).
- A replay hands the guest a pending timer's or an undelivered message's
  body the way it hands it any recorded value: opened, pseudonymized in a
  `--no-pii` fork, and `[erased]` for an erased subject, whose turn is then
  unverifiable. Before, the body went to the guest as the fork's store held
  it, sealed when a base snapshot held it.
- A `--no-pii` fork replaces a production value that already looks like a
  pseudonym (`pii:` and 12 hex characters) like any other tagged value; only
  a value the fork itself wrote is read back as it is (#69).
M23, key and secret backends:

- Foreign actors get a secret linked to an external backend through the
  node's secret cache, as the effects of turns do: `foreign add --secret` and
  every start read it from the cache or its backend (`SECRET_UNAVAILABLE`
  while the backend does not answer and nothing is cached; the next start
  retries) instead of refusing the name with `SECRET_EXTERNAL`.
- An unmatched `crypto.*` of a fork under a `compute` grant computes a name
  linked at the fork point with the value the node already holds for that
  link, and is denied with `SECRET_UNAVAILABLE` when it holds none, instead of
  `SECRET_EXTERNAL` for every linked name. Both are graded synthetic (ADR
  0132): what the node holds is not in the log, so the diff of a proposal
  grades them the same after a restart. The fork reads the value without
  touching production's stale tracking, `kronik_secret_stale` or its log. A
  fork still never asks a backend.
- After a restart, the crash re-run of a turn that used an older version of a
  linked secret made new effects use that version too, until `[secrets]
  refresh` passed, although a newer one had been recorded. Found against a
  real OpenBao.
- An effect whose backend did not answer in time could fail with
  `SECRET_UNAVAILABLE` although a value younger than `[secrets] max_stale` was
  held. Found by the new DST scenario `secret-outage`.
- The AWS Secrets Manager client takes an empty `NextToken` as the last page
  (moto sends one), and the Azure Key Vault client reads a secret whose
  `attributes` has no `enabled` (the emulator omits it).
- The reads that remove secret values from what they show (the
  OpenTelemetry and audit exports and event streams among them) could answer
  503 `SECRET_UNAVAILABLE` for up to about a tenth of `[secrets] refresh`
  (30 s with the default) in about half of the refresh windows. The
  inventory of secret values stays valid for `refresh` after its rebuild
  began, but the node began the next rebuild 90% to 110% of `refresh` after
  the last one ended, and an inventory that expired woke nothing. The next
  rebuild now begins 70% to 90% of `refresh` after the last one began, so
  the new inventory is in place before the old one expires; the node reads
  its secrets' sources about a quarter more often.
- New metrics `kronik_secret_fetch_total`, `kronik_secret_fetch_seconds`,
  `kronik_secret_stale` and `kronik_secret_versions_total`, and
  `kronik_key_source_up` is exported at last: it was set on every scrape and
  dropped, as it was missing from the catalog (#38). A test now fails when the
  daemon records a metric that the catalog lacks.
- `kronik secret backends` (and its API) shows each backend's last success,
  last error and the linked names without a cached value; the new `kronik
  doctor` check `secrets` warns about them.
- DST scenarios `--scenario allocator` (one allocator of secret versions under
  concurrent first uses, refreshes and crashes) and `--scenario
  secret-outage` are available through `scripts/dst.sh` when explicitly selected.
- `scripts/e2e-secrets.sh` runs the external-secret criteria against OpenBao
  (token and AppRole), moto's Secrets Manager and the GCP and Azure
  emulators, pinned by digest; `scripts/e2e-cloud-secrets.sh` runs them
  against the real clouds with an operator's credentials (not run by the
  project); `scripts/e2e-pkcs11.sh` runs the `kronik-keyhelper` flow against
  SoftHSM2.
- The gateway sent an actor's status of 600 to 999 to the client as it was,
  although an actor answers with 200 to 599; like an informational status, it
  is now answered with `TURN_FAILED` (#68).
- The API read a `+` in a path segment as a space, so an actor whose key
  holds a `+` (which the gateway creates and serves) answered `BAD_REQUEST`
  at `/v1/actors/<kind>/<key>` unless the client wrote `%2B`. A `+` in a path
  is now literal; in a query it still means a space (#47).
- An answer that is not the API's (a proxy's error page, an empty body) made
  the human CLI print an uncoded `error: the daemon answered HTTP 502: ...`
  while `--json` printed `UNAVAILABLE` with a hint. Both now print the same
  `UNAVAILABLE` error, with its hint, `docs:` line and the start of the page
  (#41).
- `kronik mcp` ignored `--json` when it could not start (no daemon on the
  socket, a refused `--url`, a bad configuration), so an agent host decoding
  stdout got nothing, and the unreachable-daemon error had no `docs:` line. A
  failure to start is now the error JSON on stdout with `--json` and a full
  error (code, hint, `docs:`) otherwise, and a token the daemon refuses is
  `UNAUTHENTICATED` instead of `UNAVAILABLE` (#42).
- `GET /v1/actors/{kind}/{key}/timers` returned pending timers' message names
  unscrubbed, and answered 200 while the secret inventory was unavailable,
  where every other view of a turn's data scrubs them or answers 503. It now
  scrubs names like a turn's `timers[].name` and fails closed with
  `SECRET_UNAVAILABLE` (#44).
- `demo/verify-change.sh` with `GUESTS=test` stopped with a Python traceback
  after a successful promote: the test guests answer the decimal n, and the
  script parsed JSON. It reads both now, and the M3 acceptance script runs
  that mode too (#50).
- A revealed secret written into a SQL `BLOB` cell was not scrubbed: the
  scrub covered text cells only, so its bytes reached the turn's SQL
  changeset in the log and the actor database, also in privacy mode `on`.
  Blob cells are scrubbed byte for byte now and stay blobs, and a secret
  that is not UTF-8 is scrubbed from them too (#37).
- A `call` that timed out while its callee was busy still committed at the
  callee, but when the caller's turn then failed the change was neither an
  orphan (`history --orphans`, `GET /v1/orphans`) nor compensated, and a
  compensation attached to the call was dropped (#30). Such a call now
  becomes an orphan, and its compensation is delivered exactly once, as soon
  as the callee's turn commits, whether that is before or after the caller's
  failure; a callee turn that fails leaves neither. A successful call whose
  reply was withheld (`HOST_REDACTION_FAILURE`) is now an orphan too, as its
  compensation already was delivered. The behavior diff counts orphans the
  same way, so `errors.new_orphans` no longer reports production's orphan of
  a timed-out call as new in the fork.
- A fork could not replay a turn whose call reply production had withheld
  as over the caller's response limit (`HOST_REDACTION_FAILURE`): the fork's
  call record named no callee source, so the replay stopped with
  `UNAVAILABLE`. The fork's record now names the fork's callee turn, and the
  fork withholds the reply, fails the turn and delivers the call's
  compensation as production did.
- After the host clock stepped back (an NTP correction, a VM resume, an
  operator fixing a clock that ran ahead), every timer waited until the wall
  clock had climbed back by the step, minutes late for webhook retries,
  leases and holds, although ADR 0006 said timers are due against logical
  time (#40). A timer now fires when logical time reaches its due time or
  when its delay has passed on the monotonic clock, whichever comes first;
  nothing recorded changes. DST's webhook workload steps its clock back 5 to
  10 minutes and no longer corrects it before draining, and every run checks
  that a timer turn runs at or after its due time.
- An actor type can leave more headers and query parameters out of its HTTP
  fingerprints than the six default headers (#39, ADR 0134): `kronik limits
  set <kind> --fingerprint-exclude-header x-api-key
  --fingerprint-exclude-query ts,nonce` (and `fingerprint_exclude_headers` /
  `fingerprint_exclude_query` in `POST /v1/limits`), so a rotating key or a
  timestamp no longer makes a re-run diverge or a fork's match approximate.
  The rules are part of the log: a request with rules is recorded as
  fingerprint version 3 with the names it left out, and every recording is
  matched under its own rules. Requests without rules stay version 2, byte
  for byte; a binary from before this release refuses a log with version 3
  requests.
- A fork replayed a call that had timed out in production by running its
  callee at once (a fork's calls never time out), so the caller got an answer
  where production's got `timeout`, and an identity replay of that turn
  showed a change. The fork now serves the recorded timeout to the caller, as
  it serves other recorded effects, and runs the callee's turn where
  production ran it; a compensation the call carried goes out once that turn
  committed, as in production.
- A timed-out call whose callee had not run it when the daemon stopped was
  lost with the process, and its held compensation and bookkeeping row stayed
  in `state.db` for good. The next start now closes such a call as a failed
  turn of its callee with `UNAVAILABLE` ("the call never ran"): its
  compensation is dropped and nothing is orphaned, in a rebuild of the log
  too.
- The keystore backup retention the daemon publishes for the shipper
  (`<data>/privacy/keystore_retention_ms`) is replaced whole at each start,
  through a synced temporary file: a crash while it was written could leave
  a shorter number, and the shipper would then delete keystore backups
  before `privacy.keystore_backup_retention` had passed.
- Standard `fetch` through `wasi:http` handles bodies above the blob
  threshold (M25 §7.6) for a component that imports `kronik:actor/blobs`:
  a request body that passes `blob_threshold_bytes` is stored as a blob of
  the turn's subject while the guest writes it, within the bytes a turn may
  write into blobs, and sent from the store; a response above it is a blob
  the guest reads through the body's stream, one 64 KiB frame at a time and
  only when it waits after the stream ran out, so what a read returns
  never depends on disk or network timing. A secret value the turn
  revealed and wrote into such a request body is stored and sent as its
  placeholder, with a warning in the turn's log.

- A snapshot is durable before its marker is appended, and so before a
  compaction may delete the segments it replaces: its files and directories
  are fsynced before it is renamed into place, and the snapshots directory
  after the rename, before its manifest. Before, the snapshots directory was
  never fsynced: a power loss could keep a compaction's deletions and lose
  the snapshot that replaced them. v0.4.1 has the same gap.
- `kronik privacy reseal` marks a segment for the shipper's re-upload
  durably (the mark and its directory fsynced) before the resealed image
  replaces the segment. Before, the mark was written after the rename and
  never fsynced: a crash or a power loss in between left the segment
  resealed and unmarked, which no later reseal finds again, and the bucket
  kept the plain copy shipped before. v0.4.1 has the same gap.
- A reseal fails when the fsync of the log directory after it renames a
  resealed segment into place fails; before, it went on as if the rename
  were durable. v0.4.1 has the same gap.
- A call whose callee answers with an erased subject's tombstone, or with the
  row the store keeps in place of such an answer, is a recorded call error
  `SUBJECT_ERASED` instead of a missing prerequisite: before, the caller's
  turn stayed open and was re-run at every start, forever, and a message turn
  was neither delivered nor dead-lettered. An answer sealed under a key this
  node does not hold stays a prerequisite (a restored keystore may read it).
- A reseal that stops between renaming a resealed segment into place and
  fixing `state.db` for it (a crash, an error) is finished at the next
  start, or by the next reseal pass: the fix is journaled durably before
  the rename (`privacy/reseal-fix/<start>`) and applied then from the
  segment's records as they are. Before, no reseal found that segment
  again: the state values, queued bodies, saved responses and dead letters
  of its turns kept their plaintext in `state.db`, and the turn index
  pointed into the old image. `privacy status` counts such a segment in
  `reseal.pending_segments`, and every erasure as pending, until the fix is
  done. v0.4.1 has the same gap.
- A start that a storage failure stops (the log writer, the applier or the
  blob store's disk failed) fails with that failure, `UNAVAILABLE: a
  storage failure stopped the node while it started: ...`, so that the
  daemon is started again as for any I/O error of a start. Before, a later
  step failed with its own error, such as "the original native execution
  lifetime ended", which hid the cause (found by the DST: an erasure whose
  record a start recovered, then the snapshot the erasure takes failed its
  log fsync). v0.4.1 has the same gap.

The engine is now `kronik-0.5.0+wasmtime-50.0.1` (was
`kronik-0.4.1+wasmtime-50.0.1`). Data written by any earlier release needs a
passing `kronik upgrade check` with this binary before the first start;
without one the start stops with `ENGINE_VERSION_MISMATCH`, and a passing
start appends one `engine.upgrade` record. Going back to v0.4.1 needs its own
check and works only until the log holds a record v0.4.1 cannot read, such as
a connection's turn: the operations guide's "Upgrading from v0.4.1" has the
details, including why a copy of the shipping bucket's prefix is taken before
the upgrade and what to do about erasures made after it.


## v0.4.1 — 2026-11-07

Fixes to v0.4.0; no log-format, WIT or breaking API/CLI change.

- A node whose retention had deleted the log past the last SQL change of an idle
  SQL actor could not restart (`STORAGE_CORRUPT: state is at lsn N, but the log
  starts at M (compacted)`). Releases v0.1.0 to v0.4.0 were affected once an
  actor database instance had been idle for longer than `[retention] history`
  (7 days by default) and the node restarted. Retention now raises such
  databases before deleting, the next start repairs an already affected
  directory by installing its newest snapshot, a restore from a bucket in that
  state starts, and `kronik upgrade check` reports the directory that the start
  would refuse.
- Restart time no longer grows with the log: a start certifies the secret
  inventory from the coverage watermark instead of reading the log twice (24 s
  at the 326th cycle of the nightly crash test before). A first start also no
  longer logs `watermark write: rename: No such file or directory`.
- Erasing a data subject no longer leaves `history`, `actors inspect` and the
  other reads that scrub their output at 503 `SECRET_UNAVAILABLE`, neither after
  the erase nor after a restart.
- An operator's `--reason` is no longer replaced for good by `[withheld: secrets
  could not be loaded]` when a mutation begins while a configuration change
  rebuilds the secret inventory.
- The audit exporter no longer stays unavailable for up to five minutes after a
  secret-inventory rebuild: the certificate a new one displaces is retired, and
  a batch refused at admission is prepared again. No line is lost or exported
  twice.
- An audit export, trace or event-webhook follower that a configuration commit
  overtakes captures a new reader at once instead of pausing for a minute;
  nothing is lost or exported twice.
- A held resend whose dead letter a rollback removed answers
  `DEAD_LETTER_NOT_FOUND` instead of running.
- `kronik upgrade check` no longer writes the data directory's path into the
  `engine.upgrade` audit record, and neither does an upgrade.
- An `upgrade check` that diverges because a subject was erased after the last
  snapshot now names the reason and the way out: the check forks from the root
  inputs, not from snapshots, so make one new turn and rerun it with a window
  shorter than the time since the erasure. A snapshot alone does not move the
  fork point. (v0.5.0 will report the erased turn as unverifiable rather than as
  a change.)
- `kronik restore` validates manifest paths and names before installing
  anything, installs a `code/` object only when it is named `<64 hex>.wasm`
  and its bytes hash to that name, and refuses unsafe entries. (v0.4.1 still
  installed every such object, named by a deployment or not; from v0.5.0 a
  restore installs only the components the snapshot's and the segments'
  deployments name, as the design says.)
- The daemon's log carries ANSI colours only when standard error is a terminal:
  a redirected, piped or journaled log no longer holds escape sequences between
  a field's name, its `=`, and its value (`NO_COLOR` is still honoured on one).
- The `watch` test no longer races its first evaluation against the directory
  change (test-only).

The engine is now `kronik-0.4.1+wasmtime-50.0.1` (was
`kronik-0.4.0+wasmtime-50.0.1`). Data written by any earlier release needs a
passing `kronik upgrade check` with this binary before the first start; without
one the start stops with `ENGINE_VERSION_MISMATCH`, and a passing start appends
one `engine.upgrade` record. Going back needs the reverse check. The first start
reads the retained log once (1.8 to 3.0 s for a 136,000-record log in testing).

## v0.4.0 — 2026-11-03

- Standard `fetch` through `wasi:http` (M22): `http.fetch` effects are recorded,
  replayed and matched in forks, and the TypeScript SDK handlers may use
  ordinary `fetch` with `{{secret:NAME}}` header templates.
- OpenTelemetry and audit export (M28): traces built from committed turn
  records, Prometheus and OTLP metrics, and a verifiable audit export to files,
  webhooks and object storage, with durable export cursors.
- KMS-backed master key (M23 B1): OpenBao transit, AWS KMS, GCP Cloud KMS and
  Azure Key Vault can wrap the master seed, with `kronik keys
  wrap|rewrap|status` and the optional `kronik-keyhelper` distribution.
- Engine updated to Wasmtime 50.0.1 (RUSTSEC-2026-0420 through 0424), with the
  upgrade procedure unchanged.
- Crash-path hardening: atomic secret-catalogue publication, paced rate
  windows, resumable cold scans, restart-safe custody and a bounded applier.
- Static musl binaries for x86_64 and aarch64, with Sigstore attestations,
  checksums, CycloneDX SBOMs and two-build reproducibility evidence.
- The build brief and project status are now maintained in the project wiki.

## v0.3.0 — 2026-10-29

- Python and Go SDKs (M15).
- The CLI against a remote API (M10, except the criterion that requires a run
  in a public repository), watch after promote (M11) and preview forks.
- Effect simulators (M12) and rollback via replay (M13).
- Foreign actors copied into forks (M14).
- `kronik upgrade check` opens sealed values with the data directory's keystore
  and master key.
- New engine: `kronik-0.3.0+wasmtime-50.0.0`; upgrade check required before the
  first start on existing data.

## v0.1.0 — 2026-10-29

- Durable turns on one node (M0 to M3): a single binary runtime, Wasm actors
  with key-value state and per-actor SQLite, deterministic replay, fork, replay
  and behavior diff.
- The TypeScript and Rust SDKs (M4).
- Policy, the JSON API and the MCP server (M5).
- Operations on a VPS (M6): TLS and ACME, systemd, snapshots, shipping,
  restore and `upgrade check`.
- Foreign actors in gVisor (M7).
- Privacy mode (M8): sealing, erasure, resealing and forks without personal
  data.
- System proposals (M9).
- Static musl binaries; these binaries report `0.1.0-dev`.
