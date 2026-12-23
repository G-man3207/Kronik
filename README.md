# Kronik

![Kronik: infrastructure that remembers. A recorded booking timeline forks at change #128; of 1,482 requests from yesterday replayed through it, 1,445 get the same answer and 37 a new one, and the change waits for a human's approval.](docs/media/kronik-hero.png)

Kronik is the runtime that replaces Kubernetes and the stack around it. One
`kronik` binary runs your services, their state, their messages and their
deploys on Linux servers you control. It remembers everything they do, so
every change meets yesterday's traffic before it meets your customers.

Kronik is a source-available runtime in which a system is a deterministic
function of its history. Every input, every effect result and every state
change is written to an append-only log before a turn is applied, delivered or
answered. A proposed change can be replayed against that recorded traffic and
reviewed as a behavior diff before it goes live.

What Kronik replaces ([compared in detail](https://www.kronik.se/compare)):

- Kubernetes: scheduling, restarts and deploys
- Ingress and certificates: the gateway answers HTTPS and gets its own
  certificates over ACME
- A message queue
- Redis
- A staging environment
- Canary and rollback tooling

The runtime is one `kronik` binary. It runs actors: Wasm components with
key-value state and their own SQLite database, written in TypeScript, Rust,
Python or Go, or Linux programs from OCI images. The CLI, the JSON API and
the MCP server are the interfaces, and an embedded admin web interface where
a reviewer signs in with OIDC to read a diff and approve it.

[Website](https://www.kronik.se/) ·
[Documentation](https://github.com/G-man3207/Kronik/wiki) ·
[Quickstart](https://github.com/G-man3207/Kronik/wiki/Quickstart) ·
[Project status](https://github.com/G-man3207/Kronik/wiki/Project-status) ·
[Build brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief)

> **Status: beta.** Kronik is not ready for production, and interfaces
> may change between releases. See [Status](#status).

## How it works

![Record, replay, decide, promote](docs/media/kronik-how-it-works.png)

1. **Record.** Every request, outside call and timer is written to the log
   before anything is answered, with each turn's time and random seed.
2. **Replay.** A proposed change forks the history and runs recorded
   traffic through the new code: the last hour by default, or a day with
   `--window 24h`. By default, replay answers outside HTTP calls from
   recordings and denies calls with no match. On a single shard, you can
   set [`[fork] live_allowlist`](docs/guides/operations.md#fork) to let
   unrecorded, replay-safe GETs without secret headers reach listed hosts.
   In the default `both` mode, the same GET can go out twice: once in
   isolated replay and once in continuous replay.
3. **Decide.** The behavior diff shows what would answer, call or store
   differently. Your policy decides whether the change may go live, needs a
   person's approval, or is denied.
4. **Promote.** Kronik switches the code at one point in the log.
   `kronik watch` then compares errors and latency with the time before,
   and the policy's guards can roll the change back on their own.

## Install

On Linux (x86_64 or aarch64), the latest release:

```sh
curl -fsSL https://github.com/G-man3207/Kronik/releases/download/v0.7.1/install.sh | sh
kronik doctor
```

To build current `main` from a trusted checkout, with the prerequisites in
[CONTRIBUTING.md](CONTRIBUTING.md):

```sh
cargo build --locked --release -p kronik
export PATH="$PWD/target/release:$PATH"
kronik doctor
```

`kronik serve` runs in the foreground. The
[quickstart](https://github.com/G-man3207/Kronik/wiki/Quickstart) goes from an
empty machine to a verified deploy, rollback and restore.
[Installing](https://github.com/G-man3207/Kronik/wiki/Installing) covers the
release contents and the SDK toolchains.

## Documentation

Guides, the introduction, the architecture page and the runbooks are on the
[wiki](https://github.com/G-man3207/Kronik/wiki). This repository keeps the
documents that have to move with the code:

| Path | Why it stays |
| --- | --- |
| [`docs/AGENT_GUIDE.md`](docs/AGENT_GUIDE.md) | Embedded in the binary (`kronik explain agent`) and served over MCP |
| [`docs/concepts/glossary.md`](docs/concepts/glossary.md), [`docs/errors.md`](docs/errors.md) | Generated from the code; CI checks they match |
| [`docs/reference/`](docs/reference/) | CLI, JSON, OpenAPI, WIT and examples, checked against the binary |
| [`docs/guides/operations.md`](docs/guides/operations.md), [`docs/guides/security.md`](docs/guides/security.md) | Checked by tests. `kronik serve --init` reads the operations guide |
| [`docs/perf.md`](docs/perf.md) | Measurements for this tree |
| [`docs/adr/`](docs/adr/), [`docs/design/`](docs/design/) | Decisions and design notes for this tree |

`docs/introduction.md`, `docs/concepts/architecture.md` and the guides other
than operations, security and the agent guide are short pointers to the wiki.
Older links, including from [kronik.se](https://www.kronik.se/), still use
those paths. `scripts/ci.sh book` builds an mdBook from `docs/`.

## Repository layout

| Path | Contents |
| --- | --- |
| [`crates/`](crates/) | The Rust workspace: the `kronik` binary and the crates it is built from |
| [`sdk/`](sdk/) | Actor SDKs for Rust, TypeScript, Python and Go |
| [`wit/`](wit/), [`proto/`](proto/) | The actor ABI (WIT) and the log's protobuf schema, with the vendored OpenTelemetry protos |
| [`ui/`](ui/) | The admin web interface, compiled into the binary |
| [`examples/`](examples/) | Example actors in all four languages, foreign (OCI) actors and the GitHub flow fixture |
| [`demo/`](demo/) | Demo scripts that run the real binary end to end |
| [`scripts/`](scripts/) | CI, build, release, acceptance and end-to-end scripts; [`scripts/README.md`](scripts/README.md) lists them |
| [`tests/`](tests/) | Data from released versions for the compatibility checks, and prebuilt test actors; each crate keeps its own tests |
| [`docs/`](docs/) | Reference, decisions (ADRs), design notes and the mdBook |
| [`action/`](action/), [`deploy/`](deploy/), [`tools/`](tools/) | The GitHub Action, systemd units and the load generator for `docs/perf.md` |

## Status

The latest release is **v0.7.1** (23 December 2026,
[release notes](https://github.com/G-man3207/Kronik/releases/tag/v0.7.1)).
It fixes cluster shutdown, replay and backups. Read
[Upgrading from v0.7.0](docs/guides/operations.md#upgrading-from-v070)
before switching, especially if you use SQL or WebSockets.
The maintainers accepted fleet control (M29), the event stream with signed
webhooks (M30) and the cluster (M16) on three VPSs in v0.7.0. v0.6.0
brought the admin web interface, accepted on a single node.
Earlier attested releases are **v0.7.0**, **v0.6.5**, **v0.6.1**, **v0.6.0**,
**v0.5.0**, **v0.4.1** and **v0.4.0**. The historical **v0.3.0** and
**v0.1.0** remain unsigned, and current consumers refuse their unsigned
artifacts. `v0.7.1` ships static musl binaries for x86_64 and aarch64 with
`install.sh`, checksums, CycloneDX SBOMs and two-build byte-equality
evidence.

`main` is the unreleased `0.8.0-dev` line. The [changelog](CHANGELOG.md)
lists what changed since `v0.7.1`. As of `v0.7.0`, 168 of the 196 criteria
in the [build brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief)
are implemented. The
[compliance audit](https://github.com/G-man3207/Kronik/wiki/Compliance-audit)
maps each one, and the
[project status](https://github.com/G-man3207/Kronik/wiki/Project-status)
page tracks the milestones and the known gaps.

Kronik replaces Kubernetes on one server today. Running it on several
servers is a 1.0 goal. The cluster (M16), accepted in `v0.7.0`, replicates
each shard's log to other members over Raft, fails over to one of them and
spreads the actors over shards. Placement by load and failure zones (M17),
cluster forks and promotes (M18) and `kronik upgrade roll` (M19) are in the
release but not accepted. The release ships shard 0 only; on `main` see
[recovering a cluster](docs/guides/operations.md#recovering-a-cluster).
The admin web
interface (M27) is accepted on a single node; its browser acceptance runs in
the manual nightly workflow on a single node, up to the cluster gate, which
needs a cluster of three members. The WASI 0.3 remainder (M22) and the
hardening tracks (M31–M34) are partial or absent. Some checks ran against
pinned emulators and disposable hosted runners, not production: ACME against
Pebble, key and secret backends against emulators, blob shipping against
directory buckets and a local S3 server, and the nonroot and microVM levels
on GitHub-hosted Ubuntu 24.04 runners. There has been no independent
external security review, production pilot or three-node soak.

## Development

Kronik builds with the Rust toolchain pinned in `rust-toolchain.toml`.

```sh
git clone https://github.com/G-man3207/Kronik.git
cd Kronik
cargo build -p kronik
scripts/ci.sh
```

`scripts/ci.sh` runs the same 18 checks as CI: fmt, clippy, keyhelper,
hygiene, test, docs, book, examples, ui, ts, sdks, dst, deny, musl, foreign,
s3, identity and action. `scripts/ci.sh clippy test` runs a subset.
[CONTRIBUTING.md](CONTRIBUTING.md) has the conventions and what each step
needs. `npm ci` at the repository root installs a pre-commit hook that runs
formatting, hygiene and `cargo deny`. [AGENTS.md](AGENTS.md) is the same list
for automated contributors.

CI, nightly, isolation and release workflows start only when someone runs
them (`workflow_dispatch`). Only the GitHub Action demo runs on push and
pull request. The nightly adds the 1,000-crash test, deterministic
simulation with 10,000 seeds and the release build.

## Security

Do not report vulnerabilities in public issues. See [`SECURITY.md`](SECURITY.md).

## License

Kronik is licensed under the [Elastic License 2.0](LICENSE). It is
source-available, not open source. External contributions require a signed
[Contributor License Agreement](CLA.md).
