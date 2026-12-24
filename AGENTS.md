# Agents

Kronik accepts contributions from people and from automated agents. Before you
change anything, read:

1. [The build brief](https://github.com/G-man3207/Kronik/wiki/Build-Brief): the
   English translation of the project's build brief, and the source of truth
   for scope, invariants and milestones.
2. The original build brief, in Swedish:
   [Build-Brief-Original-Swedish](https://github.com/G-man3207/Kronik/wiki/Build-Brief-Original-Swedish).
   It is authoritative if the two disagree, and the two pages are kept in sync.
3. [The project status](https://github.com/G-man3207/Kronik/wiki/Project-status):
   the current state of each milestone, the open questions and the known gaps.
4. `docs/adr/`: the decisions so far. Record new non-trivial decisions as ADRs
   based on `docs/adr/0000-template.md`.

Guides, the introduction, the architecture page and the runbooks are on the
[wiki](https://github.com/G-man3207/Kronik/wiki). This checkout keeps the
documents tools read or check: `docs/AGENT_GUIDE.md` (embedded in the binary
and served over MCP), the generated glossary and error catalog, the reference
under `docs/reference/`, the operations and security guides, `docs/perf.md`,
the design notes and the ADRs. `docs/introduction.md`,
`docs/concepts/architecture.md` and the guides other than operations, security
and the agent guide are short pointers, because older links still use those
paths.

The build brief also sets out the project's conventions: follow the milestone
order, verify changes against the tests and the demo scripts, and never change
an invariant without a maintainer decision. If a change would alter an
invariant or the scope of v0.1, open an issue for a maintainer decision before
proceeding.

## Public repository

Contributors can use their own Git identities for commits and merges.

Kronik's repository is public. Keep personal and environment-specific
information out of repository files and commit messages. This includes names,
email addresses, usernames, hostnames, private network addresses, home-directory
or absolute local paths, private repository or branch references, internal
receipts and credentials.

Keep project-management documents on the [wiki](https://github.com/G-man3207/Kronik/wiki).
If you find sensitive information in the repository or its history, report it
privately to the maintainers.

## Conventions

The full list is in `CONTRIBUTING.md`. In short:

- Everything in the repository is in English.
- Small commits with descriptive messages; justify new dependencies in the
  commit message; update docs and the error catalog in the same commit as the
  behavior.
- No `unwrap` or `expect` in daemon code paths; `unsafe` only in allowlisted
  modules with a justification; `tracing`, not `println!`, in the daemon.
- `thiserror` in libraries, `anyhow` only in the `kronik` binary.
- Avoid C dependencies beyond bundled SQLite.
- Format changes need a version bump and a compatibility fixture.

## Running CI locally

```sh
scripts/ci.sh                # fmt, clippy, keyhelper, hygiene, test, docs, book, examples, ui, ts, sdks, dst, deny, musl, foreign, s3, identity and action, as in CI
scripts/ci.sh clippy test    # selected steps
```

It needs rustup, which installs the toolchain pinned in `rust-toolchain.toml`,
`cargo-deny`, and Python 3.11 or later as `python3`. `npm ci` at the
repository root installs a Husky pre-commit hook that runs
`scripts/ci.sh fmt hygiene deny` (ADR 0163); a linked worktree has no hook,
so run those steps there before committing. Hosted CI stays
manual: list the steps you ran and their results in the pull request, and a
maintainer runs `ci.yml` on the commit to be tagged before each release
(ADR 0110). Some steps need more:

- `test` needs the pinned Python runtime of the OIDC tests, prepared as
  `CONTRIBUTING.md` describes, in `KRONIK_TEST_PYTHON`. The step checks it
  first; the tests that need it fail without it, they do not skip.
- `ts` needs Node.js 22.20 or later with npm and network access.
- `ui` needs Node.js 22.20 or later with npm and network access (it
  installs `ui/`'s pinned axe-core) and a Chrome for the UI scripts'
  driver (`KRONIK_CHROME` names another binary than
  `/usr/bin/google-chrome`).
- `sdks` installs the pinned Python and Go toolchains with
  `scripts/install-sdk-tools.sh` on first use (Linux x86_64, `python3` with
  pip, network access).
- `book` downloads the pinned mdBook and `action` the pinned actionlint, both
  checksum-verified; a failed download or check fails the step. `action` also
  needs PyYAML, shellcheck, the full Git history with the release tags (not a
  shallow clone) and HTTPS access. It checks for the first three before it
  starts and fails without them, and it fails when one of its Python tests
  is skipped.
- `musl` skips with a message on non-Linux hosts unless
  `KRONIK_TEST_MUSL=require`, as in CI. On Linux it links
  `kronik` for `x86_64-unknown-linux-musl` as the release does,
  with the release's pinned zig and cargo-zigbuild
  (`scripts/install-zig.sh`, into `target/tools`, checksum-verified; network
  access on first use), so a libc function that musl lacks fails here.
- `foreign` needs root and gVisor's `runsc` (`scripts/install-runsc.sh`) and
  is skipped with a message without them, unless
  `KRONIK_FOREIGN_TESTS=require`. The trusted actor also needs runc at
  `/usr/bin/runc`; CI installs it, and under require its absence fails the
  foreign test instead of skipping. When the step runs, it also needs Docker
  for the pinned Postgres image, and skopeo for the registry test.
- `s3` runs the S3 variants of the shipping, restore, blob and audit-sink
  tests against moto's S3 server (`scripts/s3.sh`). It needs Docker and is
  skipped with a message without it, unless `KRONIK_TEST_S3=require`.
- `identity` needs libfaketime for `todo-ts`, which it skips with a message
  otherwise, unless `KRONIK_TEST_FAKETIME=require`.

`ts` uses the local ports 47811, 17812, 47821, 47822 and 47831, and 17510
and 17511 (M24); `sdks` uses the first four too. `ts`, `sdks` and `identity`
work in fixed directories under `/var/tmp`, so two runs of them on one
machine collide.
