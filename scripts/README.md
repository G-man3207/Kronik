# Scripts

Every script here is run by `scripts/ci.sh`, a workflow under
`.github/workflows/`, another script, or a documented manual procedure. Each
check below runs from the repository root; the tool requirements are in
[Contributing](../CONTRIBUTING.md).

## CI and repository checks

| Script | Purpose |
| --- | --- |
| `ci.sh` | Runs the CI steps locally, with the same commands as `ci.yml` |
| `cargo-test-ran.sh` | `cargo-test-ran.sh [FILTER [ARGS...]]` runs `cargo test --locked ARGS FILTER` and requires a passing test matching `FILTER`. Without arguments it runs the whole project and requires at least one passing test (`ci.sh examples`, `foreign`, `sdks` and `ts`). |
| `go-test-ran.sh` | `go-test-ran.sh [-run NAME[\|NAME...]] [ARGS...]` runs `go test -v -count=1 ARGS` without reusing cached test results. With names it runs `-run '^(NAME\|...)$'` and requires every named test to pass; otherwise at least one test must pass. Any skip fails the check (`ci.sh sdks`). |
| `unittest-ran.sh` | `unittest-ran.sh [ARGS...]` runs `python3 -m unittest discover ARGS` and fails unless it ran a test and skipped none: a skip exits 0, and before Python 3.12 so does a discovery that finds no test (`ci.sh sdks` and `action`) |
| `lib.sh` | Shell helpers that the other scripts and the demos source |
| `check-ci-steps.py` | The workflow runs every default `ci.sh` step exactly once |
| `check-comments.py` | `hygiene` rejects new implementation comments. Use `--list [PATH]` for review, `--stats [PATH]` for line counts and `--ratchet` to lower `comment-baseline.txt` after deletions ([ADR 0195](../docs/adr/0195-implementation-comment-ratchet.md)) |
| `check-deny.py` | Runs `cargo deny` on the committed lockfiles (`ci.sh deny`) and the generated `github-flow` lockfile (`ci.sh examples`), with exceptions scoped to one graph ([ADR 0163](../docs/adr/0163-commit-hook-and-duplicate-crates.md)) |
| `source_tokens.py` | Source comment inventory and the Rust token scanner shared with `check-doc-surface.py` |
| `check-doc-surface.py` | The CLI, API, WIT and error catalog have examples, API hints and command examples in the error catalog, glossary and agent guide include mandatory arguments, the CLI reference's `/metrics` table matches the metrics catalog, and the security model matches the released isolation levels and cluster |
| `check-book-links.py` | Internal links and anchors in the built book resolve |
| `unsafe-allowlist.txt` | The files that may contain `unsafe` code, each with a reason (`ci.sh hygiene`) |
| `dst.sh` | Deterministic simulation at the Definition of done's scale: refuses an empty seed range and fails unless the shards report every seed of the range and a run of each seed in each scenario |
| `cluster-sim.sh` | kronik-sim's cluster simulations over a range of seeds: refuses an empty seed range and fails unless each of the three simulations reports every seed of it |
| `tests/` | Unit tests for these scripts (`ci.sh action`) |

## Building

| Script | Purpose |
| --- | --- |
| `build-examples.sh` | The Rust example actors |
| `build-examples-ts.sh` | The TypeScript example actors |
| `build-examples-py-go.sh` | The Python and Go example actors |
| `build-foreign-examples.sh` | Builds Linux OCI images for the Rust host architecture (x86_64 or aarch64). The builder selects the matching Docker platform for the pinned Postgres base and rejects a mismatched executable before packing. |
| `build-test-guests.sh` | Rebuilds the test actors committed under `tests/guests/`. `--check` compares a temporary build with the committed files without replacing them (`ci.sh examples`). |
| `build-microvm-tools.sh`, `e2fsprogs-1.47.2-directory-times.patch` | The pinned Firecracker guest tools (ADR 0095) |

## Tool installers

Each installs a pinned version and verifies its checksum.

| Script | Installs |
| --- | --- |
| `install-mdbook.sh` | mdBook, for `ci.sh book` |
| `install-actionlint.sh` | actionlint, for `ci.sh action` |
| `install-zig.sh` | zig and cargo-zigbuild on Linux hosts, for `ci.sh musl` and releases |
| `install-sdk-tools.sh` | The Python and Go SDK toolchains, for `ci.sh sdks` |
| `install-runsc.sh` | gVisor's `runsc`, for `ci.sh foreign` |

## Releases

| Script | Purpose |
| --- | --- |
| `release.sh` | Builds the release candidates into `dist/release/` on Linux hosts |
| `install.sh` | The installer that a release publishes |
| `package-release.py`, `licenses/` | Packages a binary with its license notices |
| `reproduce-release.py` | Builds one source twice and compares the output |
| `set-version.py` | Moves every version site to a new version |
| `e2e-install.sh` | Checks a release's `install.sh` as root and as a regular user, then the operations guide's single-node upgrade before restart on a clean Ubuntu, x86_64 or aarch64 |
| `check-installed-release.sh` | For each install, compares `kronik` and the three files in `kronik-licenses/` with the signed archive and requires `kronik --version` to succeed as the installing user |
| `e2e-release-signatures.py` | Checks release signatures against a real Sigstore fixture |

## Milestone acceptance

The acceptance runs that the build brief's milestones name.

`acceptance-m1.sh`, `e2e-m1.sh`, `e2e-init.sh` and `e2e-webhook-relay.sh`
each take an optional work directory as their first argument. Choose a new
path. The script marks it with `.kronik-<script-name>` (including `.sh`)
and deletes everything in it on the next run of the same script. This also
applies to the defaults in `/var/tmp`. If an earlier version left an unmarked
directory, move it aside or remove it after saving any results you need.
`KRONIK_DEMO_RESET` does not override these checks.

`acceptance-m1.sh` needs Bash 5.1 or later. For both the counter and SQL
loads, `load-m1.py` sends `SIGKILL` just after sending a request once half
the requests have been acknowledged. The script checks that the daemon died
by that signal before restarting it. Each JSON report must show progress at
the kill (`acked_at_kill`) and a key whose request lost its reply and was
acknowledged on retry (`retried_key`). Connection failures while the daemon
is down do not count as interrupted requests.

| Script | Milestone |
| --- | --- |
| `acceptance-m1.sh`, `load-m1.py`, `e2e-m1.sh` | M1: the core runtime |
| `acceptance-m3.sh` | M3: fork, replay and behavior diff |
| `acceptance-m10-hold.sh` | M10: a held replay survives the CLI |
| `acceptance-m15.sh` | M15: the Python and Go examples |
| `acceptance-m24.sh`, `acceptance_m24.py`, `m24_ws.py` | M24: WebSocket and SSE connections |
| `acceptance-m25.sh` | M25: streaming bodies |
| `acceptance-m26.sh` | M26: blob storage |

## End-to-end checks

| Script | Checks |
| --- | --- |
| `e2e-init.sh` | Creates, tests and builds each selected `kronik init` project. Set `E2E_INIT_LANGS` to a whitespace-separated list of `ts`, `rust`, `python` and `go` (default: `ts rust`). An empty list or an unknown language fails before the work directory is touched. Each project must pass a test; a successful build alone does not count. |
| `e2e-webhook-relay.sh` | The webhook-relay example |
| `e2e-acme-pebble.sh` | Gateway certificates from an ACME CA (Pebble), and the renewal of a short-lived one (about 3.5 minutes) |
| `e2e-keys.py`, `e2e-secrets.py`, `e2e-pkcs11.py` | M23: key and secret backends against emulators and SoftHSM2 |
| `e2e-otelcol.py` | M28: traces, metrics and the audit export reach an OpenTelemetry Collector |
| `e2e-events.py`, `events-receiver.py` | M30: operational events |
| `e2e-fleet.py`, `fleet-controller.py` | M29: fleet enrollment |
| `e2e-github-flow.py` | The GitHub Action's propose, verify and promote jobs |
| `e2e-ui-oidc.py`, `e2e-ui-oidc-sandbox.sh`, `requirements-oidc-tests.txt` | M27: the admin UI's browser acceptance with OIDC |
| `test-ui-*.cjs` | Admin UI browser tests (`ci.sh ui`) |
| `identity-examples.sh`, `identity-examples.py` | Identity replay of every example app. Isolated and continuous replay must both cover the distinct root turns acknowledged during traffic through the same final LSN, with no changes, masked or unverifiable turns, or non-exact effects. |
| `kronikd.py` | Starts a real `kronik serve` for the Python scripts |

## Isolation

| Script | Purpose |
| --- | --- |
| `isolation-ci.py` | The steps of the `isolation` workflow |
| `isolation-conformance.py`, `isolation-conformance-test.py` | The foreign-isolation proof (ADR 0064) and its regression tests |
| `proof-rootless.sh` | The installed rootless proof |

## Robustness and performance

The failover, secrets, retention, connections and M16 failover drills require
`SIGKILL` to reach the member's main process. An already stopped service
does not count as a crash. After stopping the service, the drills check
that it is `inactive` or `failed` immediately and again at the end of the
outage. They restart it even on error and fail if it does not become active.

| Script | Purpose |
| --- | --- |
| `chaos.py` | The crash test: `kill -9` under load |
| `chaos-retention.py` | Retention under `kill -9` |
| `cluster-docker.py`, `cluster_member.py` | Three members of a cluster in containers on one machine, and the checks of every `cluster-*.py` script against them (the `nightly` workflow's `cluster` job); the scripts reach a member by SSH or, as `docker:CONTAINER`, by `docker exec` |
| `cluster-connections.py` | WebSocket and SSE clients on a real cluster: frames in order, each once, before and after stopping a member that leads a connected room and again after verifying the new leaders, all on the same connections (`--rounds` at least 3). When shard 0's leader fails, each SSE client reconnects and must receive the last 100 messages (or all if fewer), including the offline post, once in order with the original sequence, sender and text, before live chat resumes. Also checks calls from every shard to a foreign actor (ADR 0180) |
| `cluster-drain.py` | `kronik node drain` on the member that leads shard 0 and other shards of a real cluster, under load on every shard: it leads nothing from the command's success until the end of the drain, also when it is stopped and started, its id stays and its shards return, and every acknowledged increment is kept, each once (ADR 0201) |
| `cluster-engine.py` | A change of the members' binary to one of another engine on a real cluster, one member at a time by the operations guide's steps and under load on every shard, with messages and calls between shards: every member's `kronik upgrade check` passes for every shard, members on the old engine refuse a switched shard, no acknowledged request is lost or run twice, and every member's log of every shard has one engine at a time, changed by one `EngineUpgrade`. With `--roll`, one `kronik upgrade roll` makes the change, and its result must show each member's steps in turn; with `--fault check` or `--fault health` the second member's check fails or its daemon does not start, and the roll must stop there and roll back every member to the old engine. The roll runs on the leader of shard 0 except with `--fault health`, when it runs on the host whose daemon fails. SSH targets only (ADR 0203, ADR 0212) |
| `cluster-failover.py` | Blobs (puts, uploads, and transfers between shards) survive failure of shard 0's leader. On both the old and new leader, `GET /v1/actors` must complete with HTTP 200 for the kept token and HTTP 401 for the revoked token (ADR 0175) |
| `cluster-leave.py` | `kronik cluster leave` on the member that leads shard 0 and other shards of a real cluster (with `--keep-shard-0`, on another member that leads shards), under load on every shard: every acknowledged increment kept, each once, the remaining members committing and replicating every shard, and the member REMOVED with its service stopped within 300 s (ADR 0171) |
| `cluster-lists.py` | Page through every shard's actors, dead letters and events on a real cluster, resend a dead letter on another member's shard, then resume `events tail` and require `deadletter/created` for the newly failed turn on a remote shard (ADR 0176) |
| `cluster-m16.py` | The build brief's M16 criteria that no other script checks, on a real cluster of three members: actors spread over every member's shards; a member killed under load, with every acknowledged forward kept once, its message matched to one arrival in the receiver's history, and the turns it had begun re-run by the next leader; two kinds switched at one epoch on every shard; logical time for every forward and receipt across a leader whose clock is 30 s behind or ahead; `--rate 2/s` held across the three members; failing writes on one member's disk. On every shard each pair of members must share at least one log entry and agree at every shared LSN. |
| `cluster-partition.py` | The cut of shard 0's leader must succeed and overlap a forwarding attempt. After the counters settle, the drill matches each acknowledged turn and ingress key to one send and its message ID to one delivery at the intended actor, including across shards. Requires curl and history covering the run. Long waits still fail (ADR 0172). |
| `cluster-privacy.py` | Privacy mode and erasure on a real cluster: wait for a snapshot containing the first subject, then check every member's live state, snapshots and keystore after erasure, including a member that was away, and the leader of shard 0 and another member each killed while an erasure waited for its answer: a kill counts only when it succeeded and the daemon's process went before the answer, and inconclusive tries are repeated up to `--attempts` (#2295). No plaintext value may appear in any member's files (ADR 0181) |
| `cluster-retention.py` | Retention on a real cluster: a member that was away past it catches up from snapshots of every shard, and carries them when another member fails (ADR 0179) |
| `cluster-secrets.py` | A built-in secret on every shard of a real cluster: rotation, failover of shard 0's leader, and no value in any member's files (ADR 0178). After deletion, each actor's HTTP 500 `TURN_FAILED` must identify a turn whose trace records the HMAC denied with `SECRET_NOT_FOUND` for that secret. |
| `cluster-slow-call.py` | A call to another shard's actor whose turn queues longer than 10 s on a real cluster: answered once, when its turn commits (ADR 0173) |
| `runbook-drills.py` | Backup, restore, crash recovery and credential rotation drills |
| `perf-m1.sh` | Throughput and latency of committed turns (`docs/perf.md`) |
| `bench-privacy.sh` | The cost of privacy mode |
| `benchmark-single-node.py`, `check-performance.py` | Single-node benchmark reports and their comparison |

## Compatibility

| Script | Purpose |
| --- | --- |
| `verify-compatibility.py` | Released logs and components through a candidate binary. After identity replay and before sending new messages, it compares the live counter, notes and downstream counter with the release's observations. It then lists the notes to check both texts in order, not just the row count. |
| `verify-cluster-migration.py` | A released v0.1.0 node becomes member 1 of a cluster through a candidate binary: its log stays an unchanged prefix, its turns keep their ids on every member, and its actors stay on shard 0 (M16) |
| `compatibility-contracts.py` | Backward compatibility of the published JSON contracts |
| `compatibility-corpus.py`, `promote-compatibility-corpus.py` | Records released data under `tests/compatibility/` |

## Throwaway services

| Script | Runs a command against |
| --- | --- |
| `jaeger.sh` | A local Jaeger (OpenTelemetry) |
| `s3.sh` | A local S3-compatible server (`ci.sh s3`) |
