# Contributing to Kronik

Kronik is in beta. Before you change anything, read
[the build brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief), the
English translation of the original
[Swedish build brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief-Original-Swedish).
The [project status page](https://github.com/G-man3207/Kronik/wiki/Project-status)
has the current status, and `docs/adr/` records the decisions so far.

## Contributor License Agreement

External contributions require a signed Contributor License Agreement. Read
[`CLA.md`](CLA.md) and sign it as described there before your first pull
request can be merged.

## Build and test

You need [rustup](https://rustup.rs),
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)
(`cargo install --locked cargo-deny`) and Python 3.11 or later as `python3`,
which `scripts/ci.sh`, the commit hook and the scripts they run use. The Rust
toolchain is pinned in `rust-toolchain.toml`, and rustup installs it on first
use.

Default Cargo API mutation and real CLI audit tests also run the existing
in-repo TLS/code/PKCE/JWT provider. Prepare Python 3.11+ with the pinned
test-only dependencies before `cargo test` or the `test` step; no target test
installs packages, skips missing dependencies, or substitutes a mock identity:

```sh
python3 -m venv target/oidc-test-python
target/oidc-test-python/bin/python3 -m pip install --only-binary=:all: \
    --require-hashes -r scripts/requirements-oidc-tests.txt
export KRONIK_TEST_PYTHON="$PWD/target/oidc-test-python/bin/python3"
```

The requirements pin each package's version and the SHA-256 of its wheels:
with `--require-hashes`, pip refuses a wheel with any other digest and a
requirement without a hash.

On Debian/Ubuntu, creating that environment requires the `python3-venv` system
package. The fixture uses that exact interpreter in isolated mode and checks
the pinned packages, including cryptography. Do not globally activate
the environment or replace Python for unrelated action/PyYAML or SDK steps;
CI prepares its own private environment and scopes it to the existing test
step. These are development dependencies, not daemon/runtime requirements.

Run the same checks as CI before you push:

```sh
scripts/ci.sh                # fmt, clippy, keyhelper, hygiene, test, docs, book, examples, ui, ts, sdks, dst, deny, musl, foreign, s3, identity and action
scripts/ci.sh clippy test    # selected steps
```

Formatting, the determinism hygiene and `cargo deny` also run before each
commit, once the hook is installed. From the repository root, with Node.js
22.20 or later:

```sh
npm ci
```

That installs the pinned Husky and points Git at `.husky/`. The pre-commit
hook runs `scripts/ci.sh fmt hygiene deny`. It needs `cargo-deny` on `PATH`,
as the deny step does. `git commit --no-verify` skips the hook. The hook is
local: GitHub still does not start CI on a pull request
([ADR 0110](docs/adr/0110-manual-github-workflows.md),
[ADR 0163](docs/adr/0163-commit-hook-and-duplicate-crates.md)). It runs only
in the checkout where `npm ci` ran: a linked worktree (`git worktree add`) has
no `.husky/_`, so Git finds no hook there and commits without one. Run
`scripts/ci.sh fmt hygiene deny` yourself before committing in one.

`scripts/ci.sh` exits non-zero if any step fails. The M20 and M21 isolation
checks are explicit and are not CI steps: they need root, runsc, systemd 255
or newer and free numeric ids, the microVM ones also `/dev/kvm`, and the
wrapper expects an Ubuntu 24.04 host (the brief's install target). They change
their host, so they run only on a disposable one: the manual `isolation`
workflow runs them on GitHub-hosted runners and keeps their evidence
([ADR 0133](docs/adr/0133-isolation-proofs-on-hosted-runners.md);
`scripts/isolation-ci.py` is its driver, and refuses its host-changing steps
anywhere else).
`scripts/build-microvm-tools.sh` builds the pinned
microVM tool bundle, `scripts/proof-rootless.sh` (and the commands of
[ADR 0064](docs/adr/0064-foreign-isolation-conformance.md)) runs the
conformance harness and the escape probe. The two explicit drivers,
`rootless_boundary` and `isolation_fixture`, are built by name
(`cargo test -p kronik --no-run --test isolation_fixture`; ADR 0064 gives
their arguments) and are never run by `cargo test`; the `clippy` step builds
and lints them by name. The `foreign` step
needs root and `runsc` and is skipped with a message otherwise; without
libfaketime, `identity` skips `todo-ts` the same way, unless
`KRONIK_TEST_FAKETIME=require`, as CI sets it. The `ui` step
syntax-checks `ui/app.js` and runs the admin UI's Node+Chrome test scripts
(`scripts/test-ui-session-retry.cjs`, `scripts/test-ui-paging-focus.cjs`,
`scripts/test-ui-paging-end.cjs`, `scripts/test-ui-proposal-view.cjs`,
`scripts/test-ui-approve-diff.cjs`, `scripts/test-ui-oidc-refusal.cjs`,
`scripts/test-ui-fork-turn-link.cjs`, `scripts/test-ui-cluster-null.cjs`,
`scripts/test-ui-stale-response.cjs` and `scripts/test-ui-trace-bounds.cjs`),
which drive a real Chrome over CDP and check some states with axe-core; it
needs Node.js 22.20 or later with npm and network access, since it installs
`ui/`'s pinned packages (`npm ci --prefix ui`, which downloads no browser),
and a Chrome at `/usr/bin/google-chrome` unless `KRONIK_CHROME` names
another binary. The `s3` step runs the
S3 variants of the shipping, restore, blob and audit-sink tests (every test
with `s3` in its name in `kronik-ship`'s `ship` and `blobs` and
`kronik-otel`'s `audit_export`) against moto's S3 server in Docker
(`scripts/s3.sh`). That covers multipart uploads, ranged reads, conditional
creates and listing by prefix, which the directory buckets of the `test`
step do not reach. Without Docker the step skips with a message, or fails
under `KRONIK_TEST_S3=require` as in CI. With Docker, each binary must
run at least one S3 test and every selected test must pass. An ignored
test fails the step even when the others pass. Run as root, the
`foreign` step also runs, under `KRONIK_FOREIGN_TESTS=require`, every unit
test of `kronik-foreign` (`--lib`, whole, so that a root test in any of its
modules runs as root: the rehearsals of the microVM launcher in `sys::tests`,
and the tests that make cgroups, mount a tmpfs, apply an image's owners or
give a lock file to another user), the
installer's hand-over of a data directory to another user, a root
client's refusal of an API socket that another user swapped, the key
source's work in a tree that another user owns and `kronik restore` as root
into the nonroot service's directory (`--test restore_drop`, which really
gives up root), so that a host that cannot run them fails the step instead
of leaving them out. The runs that pick their tests by name go through
`scripts/cargo-test-ran.sh`, which fails the step unless a test whose name
contains the filter passed: `cargo test` exits 0 when its filter matches
nothing, so a renamed, moved or ignored test would otherwise drop out
unnoticed. It also runs the conformance harness's own regressions
(`scripts/isolation-conformance-test.py`): one audits the owner of a separate
actor root, which needs root, so the suite fails without it and lives
outside `scripts/tests`. The trusted actor needs runc at `/usr/bin/runc` (CI
installs it), and the registry test needs Docker and skopeo; under require a
missing binary fails the foreign test instead of skipping. Docker starts the
registry from the multi-architecture digest in `REGISTRY_IMAGE` in
`crates/kronik/tests/foreign.rs`. The `foreign` step also builds the hostile
`foreign-probe` image and runs M21's malicious actor, bounded for CI:
root in its gVisor sandbox under the
root daemon, the probe tries the host's TCP, UDP, Unix and abstract-socket
listeners, its files, processes and devices, writes into its directories and a
neighbouring sandbox, and must fail at all of it while its own controls work
(about ten seconds). The full proof, under the installed nonroot service with
SysV, demo and microVM checks, is the manual `isolation` workflow. Its `root`
job runs this same suite under the unit that `serve --init --root` installs
([ADR 0027](docs/adr/0027-systemd-unit-hardening.md)); this step runs it
outside systemd. The
microVM level's refusal without KVM (`KVM_UNAVAILABLE` with the gVisor hint)
is tested on every host, including CI's runners, which have `/dev/kvm`, by
`crates/kronik/tests/microvm_admission.rs`: a debug build of the daemon
checks the device that `KRONIK_TEST_KVM_DEVICE` names instead of
`/dev/kvm`, and the test names one that does not exist. A release build
ignores the variable, and only the admission check reads it: the VMM's jail
binds `/dev/kvm` itself. The `action` step
installs checksum-verified actionlint 1.7.12 into `target/tools/` and lints
the actual workflows and composite action; a download or lint failure
fails the step. Its YAML structure checks of the workflows need PyYAML
(Debian and Ubuntu: `python3-yaml`), the check of the `run:` blocks needs
shellcheck, and the history checks need the full Git history with the
release tags, not a shallow clone (`git fetch --unshallow --tags`). The
step checks for all three before it starts and fails without them. Its
unittest discoveries of `action/tests` and `scripts/tests` go through
`scripts/unittest-ran.sh`, so a skipped test fails the step too.
The same step runs `scripts/e2e-release-signatures.py`: genuine public
Sigstore bundles through the actual source/standalone installer and Action,
including wrong-identity/artifact refusal and real authenticated EFBIG faults.
It needs HTTPS access for official fixed-hash verifier archives and maintained
TUF roots, but no account or GitHub token. Fixture identities are private SOURCE
copies, never production runtime trust overrides.
It also runs the pure-Python documentation-surface, frozen released-corpus,
corpus-promotion and performance-comparator boundary tests in `scripts/tests`.
These are semantic checks of parsers, provenance, tampering and regression
enforcement, not real benchmark results or between-release performance
acceptance.
It also runs the regressions of the microVM tool builder
(`scripts/tests/test_build_microvm_tools.py`), which run
`scripts/build-microvm-tools.sh` for its argument checks and for its
cancellation of the processes it owns, without fetching or building anything.
The `examples` step runs `scripts/build-test-guests.sh --check`. It rebuilds
the Rust guests for `wasm32-wasip2` in a temporary directory, including both
webhook relays from the examples, and compares the filenames and bytes with
`tests/guests/*.wasm`. After a guest, SDK, WIT or toolchain change, run
`scripts/build-test-guests.sh` to regenerate the files and commit the changes.
If either counter used by the GitHub flow changes, review and update its
SHA-256 pin in `scripts/e2e-github-flow.py`. Ordinary `cargo test` runs still
use the committed guests without rebuilding them.

The `examples` step also tests `tools/loadgen` and runs the locked tests of
`fake-payments`, `foreign-echo` and `foreign-probe` separately. The probe
needs Linux with `/proc`, not root or gVisor. The step also builds `kronik`
and runs the `github-flow` actor test in a temporary copy with the SDK
from `kronik init`. It runs `cargo deny` on that copy's freshly generated
lockfile before testing it. Each of the four example crates must pass a test.
The `ts` step reuses its already-built binary for the CLI/API/WIT/error
documentation-surface gate, the frozen published log and genuine tagged
component consumers, and the published v0.1.0 node that becomes a cluster's
first member (`scripts/verify-cluster-migration.py`). The compatibility
verifier checks each component's size, SHA-256 and Git blob ID against its
bytes. With the full history and tags, as in CI, it also requires that blob
at `tests/guests/<role>.wasm` in the release commit. Unlike contract
snapshots, components cannot declare an edit. A newly routed operation or
error code requires the regenerated reference and usage examples in the same
change; results from an earlier revision are not evidence for the integrated
build. Compatibility failures retain their fresh, printed fixture directory;
success removes only that step's temporary parent directory. The same step
runs the TypeScript examples through the M1 to M3 acceptance commands that
`scripts/acceptance-m15.sh` runs for Python and Go (M4's criterion 2), then
builds `loadgen` and runs the M24 criteria 2 and 4 acceptance
(`scripts/acceptance-m24.sh replay`, then `restart`) against `chat-ts`; their
default ports (47811, 17812, 47821 and 47822, and 17510 and 17511 for M24)
must be free, so two `ts` runs on one machine collide. See
[compatibility](https://github.com/G-man3207/Kronik/wiki/Compatibility) and [performance](docs/perf.md)
for the historical results and remaining physical gates.
`hygiene` checks literal `scripts/ci.sh` commands in workflow `run:` fields
against the default step inventory; missing, unknown, duplicate or reordered
steps fail. A change must keep it green; GitHub does not start CI on the pull request.

The HTTP listeners in `kronik-api` and `kronik-gateway` keep their runtime
dependencies behind the `server` feature, which the `kronik` binary enables.
`kronik-cluster` has only its exact opt-in `server` boundary, which
`hygiene` checks; no crate has a whole-crate hygiene exemption. Vendored
third-party Rust is included in the unsafe scan and still needs a per-file
justification. Release packaging treats local third-party path dependencies
as third-party: an explicit, hash-checked upstream/ordered-patch/license origin
is required, rather than silently excluding every null Cargo `source`.

Release candidates from `scripts/release.sh` are unsigned. The manual exact-tag
workflow uses `scripts/reproduce-release.py` for two independent compiled builds
before keyless attestation. No compiled Kronik output is shared; pinned tools
and source inputs may be. Both builds use the copies of Zig, `cargo-zigbuild`
and `cargo-cyclonedx` in the proof's temporary tools directory, even if the
same versions are on `PATH`. `reproducibility.json` records their SHA-256
hashes. Actual comparison evidence and a real signed Kronik run are required
before release claims. The workflow then installs what
it attested: the x86_64 archives in the job that built them, and the aarch64
one on an arm64 runner (`install-aarch64.yml`: `scripts/e2e-install.sh`, then
the Action). It makes the draft only after both. The aarch64 install also runs
by hand on a published release:
`gh workflow run install-aarch64.yml -f tag=v0.6.1`. See
[ADR 0100](docs/adr/0100-signed-reproducible-releases.md).
Set `KRONIK_RELEASE_KEYHELPER=yes` for the separate default-off x86_64 GNU
PKCS#11 helper. Both real builds must compile and compare it, preserving actual
Cargo logs and compiled artifact identities. Its notices/SBOM select the helper
normal root; daemon musl/static checks and cryptoki-free closure are unchanged.
`KRONIK_INSTALL_KEYHELPER=yes` selects only a correctly attested helper through
the same strict standalone verification path. Source tests cover GNU loader/
dependency rejection, independent helper ELF/payload comparison and real
consumer signature/write-failure boundaries; tests are not release/HSM claims.

A release moves every version site with `scripts/set-version.py`: `--from
0.5.0-dev --to 0.5.0` for the release commit, and `--from 0.5.0 --to
0.6.0-dev` on `main` after the tag. The sites are the workspace's and the
examples' manifests and lockfiles, the Rust and TypeScript SDKs' manifests and
npm lockfiles, the `/v1/health` example of `docs/design/m1-core.md` and
`info.version` of `docs/reference/openapi.json` (regenerate it afterwards; it
must not change). The script checks every site before it edits any, refuses
one at another version, and lists the tracked text that still names the old
version: the changelog, ADRs and the evidence in the guides keep the version
they were written with, as do binary fixtures. `--check` only checks that
every site is at the workspace's version; a test runs it on the repository.

CI (`.github/workflows/ci.yml`) and the long checks
(`.github/workflows/nightly.yml`) start only from `workflow_dispatch`. A push
or pull request does not spend hosted-runner minutes. Run `scripts/ci.sh`
locally, and start the GitHub workflow by hand when a hosted run is needed.
The Release workflow was already manual. See
[ADR 0110](docs/adr/0110-manual-github-workflows.md).

One nightly run starts every job of the workflow; `docs/perf.md` describes
each. Those that run M23's proofs are `kms` (`scripts/e2e-keys.py`),
`secret-backends` (`scripts/e2e-secrets.py`, without `--cloud`) and `pkcs11`
(`scripts/e2e-pkcs11.py`). A new `scripts/e2e-*` script goes into a workflow
or into the table below; a test (`scripts/ci.sh action`) fails until it does.

A pull request's description lists the `scripts/ci.sh` steps that were run
and their results. Before each release, a maintainer runs `ci.yml` on the
commit to be tagged, and the wiki's Project status page records the date and
commit of the last green hosted run (ADR 0110, amendment of 2026-11-29).
Every release changes the engine id, so the release's issue lists, next to
that run, an upgrade drill from the previous release. A build of the commit
to be tagged passes `kronik upgrade check` and starts on data that the
previous release's binary wrote, with privacy mode on and the shapes the
check replays: turns of each kind, forks and proposals, SQL actors, blobs
and connections (the wiki's
[Upgrade](https://github.com/G-man3207/Kronik/wiki/Upgrade) runbook). When
the Wasmtime version changes, ADR 0001 records that drill, as its amendment
of 2026-12-04 does for 50.0.1 to 50.0.3.

CI runs the steps of `scripts/ci.sh` in parallel jobs, each step once: fmt,
clippy, hygiene, docs, book and deny; test; dst; musl; foreign; s3; examples, ts,
sdks and identity, in one job because identity replays the examples the others
build; and action. A job runs its steps in the script's order.

The pinned Zig archives are for x86_64 and aarch64 Linux hosts. On macOS
and other non-Linux hosts, `scripts/ci.sh` skips `musl` with a message unless
`KRONIK_TEST_MUSL=require` makes the skip an error, as in CI.
`scripts/release.sh` and `scripts/install-zig.sh` refuse non-Linux hosts
before downloading tools. On Linux, `musl` links `kronik` for the static
release target (`x86_64-unknown-linux-musl`) with the release's pinned Zig
and cargo-zigbuild in a debug build. A libc function available on glibc but
missing from Zig's musl fails to link here, not first in the release.

The hygiene step checks step coverage and order with `scripts/check-ci-steps.py`,
so a new default step in `scripts/ci.sh` must also go into one of the jobs.
It also checks that the workflow step running `musl`, `foreign`, `s3` or
`identity` sets `KRONIK_TEST_MUSL`, `KRONIK_FOREIGN_TESTS`, `KRONIK_TEST_S3`
or `KRONIK_TEST_FAKETIME` to exactly `require` so that CI never passes by
skipping them. Set it on the command itself, export it earlier in the same
`run:` block, or set it in an `env:` that reaches the command (the step's,
its job's or the workflow's).
An assignment on another command, such as `KRONIK_TEST_S3=require echo
preparing`, does not carry over to `scripts/ci.sh s3`.

The synthetic M10 workflow (`.github/workflows/kronik.yml`) is not a general
build. It still starts only when `examples/github-flow/proof/change.json`
changes, and only on a real pull request or push, because a manual dispatch
cannot stand in for that proof. No such manifest is committed, so installing
the workflow does not start a run. See the [GitHub flow example](examples/github-flow/README.md)
for the local smoke test and the optional public promotion exercise.

### Acceptance scripts run by hand

These proofs need more than a CI runner gives a pull request, and no
workflow runs them (#921). Run one when you change what it proves, and list
the run and its result in the pull request. Pin each external Docker image by
digest so that a run is reproducible from the repository. The `action` step
runs `scripts/tests/test_e2e_images.py` on the scripts' image constants
and the foreign test's registry image. A tag alone or a bare repository
name fails the check.

| Script | Proves | Needs | How to run | Where the result is recorded |
| --- | --- | --- | --- | --- |
| `scripts/cluster-m18.py` | M18: a consistent cut with pending work, identical saved diffs, policy and worker failure controls, and at least 2.5× replay speed with three participants | Three private-network VPSs with four vCPUs each, root SSH and systemd; the [proof protocol](docs/perf.md#cluster-replay-m18) lists the prerequisites | `python3 scripts/cluster-m18.py --binary target/release/kronik --hosts "$A" "$B" "$C"` | [Performance results](docs/perf.md#cluster-replay-m18) |
| `scripts/e2e-fleet.py` | M29: a real binary enrolls with a fleet controller through a real SNAT hop, follows events over SSE and WebSocket, keeps its identity over a restart, and is refused with the wrong CA or certificate; a local policy denies a promote through the tunnel as it does locally; a revocation closes its stream | Root; Docker with internal bridge networks (on a host that filters bridged traffic, the script adds an `ACCEPT` for its own LAN bridge to `DOCKER-USER` for the run); the pinned Debian image the script names in `IMAGE`, already present (the script downloads nothing); `iptables`, `openssl` and Python 3 on the host | `docker pull debian@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4`, then `sudo KRONIK_BIN="$PWD/target/release/kronik" python3 scripts/e2e-fleet.py --scratch /var/tmp` | The pull request that changes it. Last run: passed with the v0.7.0 release build on the pinned image and Docker 29.10.1, 2026-12-22 (#2406) |
| `scripts/e2e-events.py` | M30: the event stream of a real binary: SSE and WebSocket with resume, unavailable sources refused, signed webhook deliveries (a bad MAC, a tampered body and a wrong event refused), a 503 and a restart with the webhook's key rotated, and the redelivery after a lost acknowledgement | Docker; the pinned Debian image the script names in `RUNTIME`, already present (the script pulls and installs nothing, and runs the scenario with `--network none`); Python 3 and the system CA bundle on the host | `docker pull debian@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4`, then `python3 scripts/e2e-events.py --binary target/release/kronik --scratch /var/tmp/kronik-events-proof` (a directory that does not exist yet) | The pull request that changes it; the script's unit test runs in `scripts/ci.sh action`. Last run: passed with the v0.7.0 release build on Docker 29.10.1, 2026-12-22 (#2406); v0.6.0 fails at the redelivery after the key rotation (#1004) |
| `scripts/cluster-engine.py` | M19: the binary of every member of a real cluster is changed to one of another engine, one member at a time by the operations guide's steps, under load on every shard with messages and calls between shards: every member's `kronik upgrade check` passes for every shard, members on the other engine refuse a shard that has switched, no acknowledged request is lost or run twice, and every member's copy of every shard's log has one engine at a time, changed by one `EngineUpgrade`. With `--roll`, `kronik upgrade roll` makes the change and its steps must be each member's in turn; with `--fault check` or `--fault health` it must stop at the second member and roll every member back | Three or more machines that `ssh` reaches as root without a password, members of one cluster on one engine with the test guest deployed, as `scripts/cluster-leave.py` needs; on every member, a second `kronik` binary of another engine (a build of another version); the members' gateways reachable from the machine that runs the script. It stops and starts the members' services and replaces `/usr/local/bin/kronik`, and does not run in `scripts/cluster-docker.py`'s containers, which have one binary | `python3 scripts/cluster-engine.py --hosts SSH_TARGET SSH_TARGET SSH_TARGET --binary /usr/local/bin/kronik-next`, and with `--roll`, `--roll --fault check` and `--roll --fault health` | The pull request that changes it; the unit tests of its log and roll checks run in `scripts/ci.sh action`. Last run: passed in both directions between release builds of this change as v0.7.0-dev and as v0.7.1-dev, on three VPSs and 16 shards, 2026-12-19 (#2001); with `--roll`, and with each fault, between release builds as v0.7.0-dev and v0.7.1-dev on three VPSs and 16 shards, 2026-12-20 (#2003, ADR 0212) |
| `scripts/cluster-m16.py` | M16: the brief's criteria that no other cluster script checks, on a real cluster of three members: actors spread over every member's shards; a member killed under load, every acknowledged forward between shards kept once, its message matched to one arrival in the receiver's history, and the turns it had begun re-run by the next leader; two kinds switched at one epoch on every shard; logical time across a leader whose clock is 30 s behind and then ahead; `--rate 2/s` held across the three members; failing writes on one member's disk; and every member's copies of every shard's log equal at the LSNs they share | Three machines that `ssh` reaches as root without a password, members of one cluster of 16 or more shards with the test guest deployed, `--effect-timeout 60s` for `counter` and a grant of `http:` this machine, as `scripts/cluster-docker.py` deploys them, curl on each, history that keeps a check's turns until it ends (for `epoch`, more than the proposal's window of an hour) and a `[promote] max_gap` above one catch-up round under its load (`30s` in `scripts/cluster-docker.py`'s `kronik.toml`); this machine serving on port 80 and reaching the members' gateways. It kills, drains and starts the members' services. `clock` sets one member's system clock (stop the host's time synchronization first) and `disk` needs `/var/lib/kronik` on one member on a device-mapper device with a `linear` table, so neither runs by default | `python3 scripts/cluster-m16.py --hosts SSH_TARGET SSH_TARGET SSH_TARGET --serve-host ADDRESS [--checks distribution failover rate clock disk epoch] [--disk-host SSH_TARGET --dm NAME]` | `docs/design/m16-cluster.md` §10 and the pull request; the unit tests of its checks run in `scripts/ci.sh action`. Last run: every check passed on three VPSs with the v0.7.0 release build, 2026-12-21/22 (#2406) |
| `demo/vps-restore.sh --hosts` | M6: a node that ships is lost on one machine and restored on another from the bucket alone, with the source's state hash, its log through its applied LSN and one `restore` audit event after it, and the same counter, history and turns, a secret's two values replaced in them | Two machines that `ssh` reaches without a password, as a user who may run the daemon there, with bash, curl and python3; an S3 bucket or S3-compatible server that both reach, its credentials in the `AWS_*` variables, and a prefix that holds nothing yet; a `kronik` binary that runs on the machines. The source machine loses the daemon and the directory of the run, and nothing else | `KRONIK_TEST_S3_URL=s3://BUCKET/PREFIX KRONIK_TEST_S3_ENDPOINT=URL demo/vps-restore.sh --hosts SOURCE RESTORED` | The pull request that changes it; the comparison's unit test runs in `scripts/ci.sh action`, and the `nightly` workflow's `runbook-drills` job runs the script without `--hosts`, on one machine. Last run: passed with a release build of b51fc83a (v0.7.0-dev) on two VPSs, with moto's S3 server on a third machine, 2026-12-19 (#2006) |

## Implementation comments

Do not add implementation comments. Prefer names and tests that show what
happens. Delete redundant and stale explanations, track workarounds in
issues and record non-obvious decisions in `docs/adr/`. Use the repository
skill [`/delete-comment PATH`](.agents/skills/delete-comment/SKILL.md) for a
review batch ([ADR 0195](docs/adr/0195-implementation-comment-ratchet.md)).

`scripts/ci.sh hygiene` checks first-party Rust, Python, Go, JS/TS, shell,
HTML, CSS, Protobuf and WIT, including tests and new non-ignored files. It
skips documentation, compatibility snapshots, vendored protocols, generated
SDK bindings and symlinks. Keep API documentation, directives, legal notices
and required safety justifications. Do not turn ordinary prose into doc
comments. String contents (including embedded scripts) are not comments.

```sh
python3 scripts/check-comments.py --list crates/kronik-log
python3 scripts/check-comments.py --stats
python3 scripts/check-comments.py --ratchet
scripts/ci.sh fmt hygiene
```

Run `--ratchet` once after reviewing all deletions for a change. It verifies
partial reductions against `HEAD`; it cannot verify a second partial
reduction of the same file before the first is committed. Include the reduced
`scripts/comment-baseline.txt` in the same change. A new path has no
allowance. Do not hand-edit the baseline. The `comment-only` estimate
includes protected lines; `ordinary-only` is the subset for review. An
inline comment on a `mixed` line does not save a line when removed.

## Conventions

- **English only.** Code, comments, docs, commit messages, error messages and
  all user-facing text are in English.
- **Public information only.** Keep personal and environment-specific
  information out of repository files and commit messages. This includes names,
  email addresses, usernames, hostnames, private network addresses, home-directory
  or absolute local paths, private repository or branch references, internal
  receipts and credentials. Keep project-management documents on the wiki.
  Report sensitive information to the maintainers privately.
- **Git identity.** You can use your own Git identity for commits and merges.
- **Small commits** with descriptive messages.
- **Commit messages.** The subject is `area: summary` in the imperative,
  at most 72 characters and with no final period, for example
  `CI: run the foreign step as root with gVisor installed`. A squashed
  milestone or release is `Kronik M28: OpenTelemetry and audit export`.
  The body, wrapped at 72 columns, says why when the diff does not. A
  message describes the change, not how it came about: no people, agents
  or machines, and no review rounds.
- **Docs move with behavior.** Docs and the error catalog are updated in the
  same commit as the behavior they describe.
- **No panics in the daemon.** No `unwrap` or `expect` in daemon code paths; a
  panic is a bug. Clippy denies both outside tests.
- **`unsafe` only in allowlisted modules.** `unsafe_code` is denied in the
  whole workspace. A module that needs `unsafe` opts out explicitly with
  `#![allow(unsafe_code)]` and a comment that justifies it.
- **Errors.** `thiserror` in libraries, `anyhow` only in the `kronik` binary.
  Error codes are stable and live in `kronik-core`.
- **Logging.** Use `tracing` in the daemon, never `println!`.
- **Dependencies.** Justify every new dependency in the commit message. Avoid C
  dependencies beyond SQLite, which is bundled through `rusqlite`. Every
  dependency must pass `scripts/ci.sh deny`. It checks every committed
  `Cargo.lock` with all features, including the Wasm actors on
  `wasm32-wasip2` and the foreign examples on `x86_64-unknown-linux-musl`
  and `aarch64-unknown-linux-musl`.
  Add new lockfiles and their targets to `scripts/check-deny.py`. Extend
  the license allowlist in `deny.toml` only when a new dependency needs it.
  Exceptions are local to one graph. A second version of a crate fails
  unless the older version has an exact `skip` with a reason
  ([ADR 0163](docs/adr/0163-commit-hook-and-duplicate-crates.md)); remove the
  skip in the change that drops the version.
- **Formats are versioned.** A change to a format (the Protobuf log schema, the
  diff schema or CLI JSON) requires a version bump and a compatibility fixture.
- **Helper tests in a child process.** A test that runs a helper test of its
  own binary (`--exact <helper> --ignored`) requires a sign that the helper
  ran, such as a line it prints after its last assertion, not only a zero
  exit: libtest exits 0 when the filter matches nothing. The helper is
  `#[ignore]`d and fails when the variable its parent sets is missing.
- **Functional core, imperative shell.** tokio handles I/O in the shell. The
  core (scheduler, replay, matching, diff and policy) is synchronous and pure
  where possible, and all I/O sits behind traits with a real and a simulated
  implementation.
- **Decisions.** Non-trivial decisions are recorded as ADRs in `docs/adr/`,
  starting from `docs/adr/0000-template.md`.
- **Workspace settings.** Every crate inherits the workspace package metadata
  and lints (`[lints] workspace = true`). Rust is stable, edition 2024.
