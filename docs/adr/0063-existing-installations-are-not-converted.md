# 0063. An existing installation is not converted in place

- **Status:** Accepted (2026-11-13). Implemented as the behavior of `kronik serve --init`. An in-place migration is the alternative; it is kept out of this decision as a separate, optional patch. The amendment of 2026-12-18 is proposed: it ships with the fix for #1905 and awaits a maintainer's acceptance.
- **Date:** 2026-11-07
- **Updated:** 2026-12-04 (what has run under systemd), 2026-12-05 (which kind a plain `serve --init` asks for), 2026-12-18 (a root installation's directory that another user owns)

## Context

Until M21 every installation is a root installation: the daemon, the data directory and the foreign actors' files are owned by host root. The nonroot installation of ADR 0062 runs as the stable `kronik` user, and the foreign actors' files are owned by that user's subordinate id range (ADR 0061). Moving an existing installation from one kind to the other therefore changes the numeric owner, mode bits, capabilities and extended attributes of every file under the data directory, while the daemon is stopped, with foreign actors' trees that mix ids from the whole range.

A conversion in place needs a journal that survives a crash and a restart fence that keeps systemd from starting the old unit on a half-converted tree. That is a substantial feature (the prototype's version is about 1,300 lines of unsafe-allowlisted code), and nothing in the brief asks for it.

## Decision

`kronik serve --init` looks at the owner of the data directory before it changes anything, in `--dry-run` as well:

- A missing directory is not an installation, and neither is a root-owned one that is empty or holds only `keys` (a first run of `--rootless` that stopped early): the nonroot service adopts it, installs what it needs while the directory is still root's and private, and hands it over to the service user.
- The same kind as the requested one (root-owned with `--root`, service-owned with `--rootless` or without a flag, which asked for the root service until 0.7.0: ADR 0062's amendment of 2026-12-05) is rerun as before; every step checks first and changes nothing that is already right.
- The other kind is refused with `ROOTLESS_UNAVAILABLE` (503) before anything is written or stopped. The message names the kind that was found, and the hint names both ways forward: keep the installation by running `kronik serve --init` with `--root` (for a root one) or `--rootless` (for a nonroot one), or re-initialize it. A directory that belongs to the nonroot service's user is its installation even when it is empty: the root service would write into it as root, by path, in a tree that user controls.
- Beyond that the root service behaves as v0.4.0 did, so that no existing installation becomes impossible to repair: it follows a symbolic link to the data directory (a mounted volume) and asks nothing about the owner of a directory that is not the service user's. The nonroot service accepts only a directory that root owns or the service user owns, reached without a symbolic link in its path (root changes the owner of what is below it; use a bind mount), and refuses any other owner.

[Moving between the two installations](../guides/operations.md#moving-between-the-two-installations) requires a shipped backup. `kronik serve --init` starts the new service, so shipping must be off before initialization and the service stopped and its new data set aside before restore (#2216). Restore as root into the nonroot service's directory does the work that needs root first, then gives up root and finishes as the directory's owner (ADR 0062), so no file is left owned by root; the owner reads the remote after that, so a `file://` target has to be readable by the `kronik` user, or the remote is `s3://`. What is not shipped is not restored: foreign actors' data directories and checkpoints are local. Their records are in the log, so the actors are declared again; their persistent data has to be copied by the operator, with the ids of the other kind, or is lost.

## Alternatives

- **Convert in place.** Journal every inode's original owner, mode, capabilities and extended attributes before the first change, fence the old unit, change owners epoch by epoch and be able to reverse. It keeps foreign actors' data. It is the optional patch that accompanies this series; whether the project wants that much privileged, crash-sensitive code for a one-time move is the maintainer's call.
- **`chown -R` in the documentation.** Unsafe: it follows no policy for the subordinate ranges, drops capabilities and misses extended attributes.
- **Quietly keep the installation of the other kind.** Hides that `--init` did not install what was asked.

## Consequences

- No privileged code walks the data directory; the unsafe-allowlisted surface is smaller by the migration module.
- Moving an installation takes a restore, and foreign actors' persistent data does not move with it automatically.
- When this was decided, nothing here had been run on a host with systemd; the decision logic is a pure function with unit tests. The nonroot init and the restore have since run under systemd 255 (amendment 2026-12-04).
- Revisit if operators need to keep foreign actors' data across the change: that is the case for the in-place migration.

## Amendment (2026-12-04): the nonroot init and the restore ran under systemd

The consequence that nothing here had run on a host with systemd described the tree of 2026-11-07. Since then:

- The installed fixture of the manual `isolation` workflow ([ADR 0133](0133-isolation-proofs-on-hosted-runners.md)) runs `kronik serve --init --rootless` on an empty data directory, which the nonroot service adopts and hands over to its user, and later `kronik restore` as root into the nonroot service's directory, after which the proof finds no file of the data directory owned by root. It passed on 2026-11-14 on GitHub-hosted Ubuntu 24.04 runners with systemd 255 (the status line of [ADR 0062](0062-non-root-systemd-units.md); [ADR 0064](0064-foreign-isolation-conformance.md), "Evidence boundary").
- The `root` job of the same workflow runs `kronik serve --init --root` on a fresh runner; it passed on 2026-12-03 ([ADR 0027](0027-systemd-unit-hardening.md), "The foreign suite under the installed root unit").

No run refuses an installation of the other kind. That refusal and the rerun of the same kind are still checked only by the unit tests of `admit_data_directory` in `crates/kronik/src/init.rs`.

## Amendment (2026-12-18): the root service takes its directory, and nothing of another user's in it (#1905)

Proposed. Ships with the fix for #1905 and awaits a maintainer's acceptance.

The decision has `--init --root` ask nothing about the owner of a directory that is not the service user's. That owner can replace anything in it, and the daemon accepts every API token whose hash is in `keys/tokens.db`, so a user who put a token store of their own there held an `admin` token of a root daemon (#1905).

- **The daemon** refuses to start, with `BAD_REQUEST`, when the data directory, `keys/` or the token store is not its own user's alone. The message names the path, its owner and its mode. It corrects nothing: a file that others could write may already hold their token. `otel.key` follows the same rule where the daemon opens it.
- **The installer** still takes such a directory for the root service, so that an installation can be repaired. It warns whose the directory is, gives the directory itself to `root:kronik` and takes the write permission of others away. Then it refuses, with the same code, while anything directly in it belongs to another user or the token store is not root's alone.
- **Why it looks at what is in it.** With `StateDirectory=kronik`, systemd gives root everything in `/var/lib/kronik` at a start, unless the directory is `root:kronik` already, and afterwards nobody can tell whose a file was. `--init --root` relied on that for a directory of another user, whose planted files became root's. Now the directory is `root:kronik` before the first start, and after a refusal too, so systemd leaves what is in it alone, a later start still sees whose the token store is, and the files of foreign actors keep their owners.
- **One level.** The installer looks at the entries of the directory and at the token store, and does not walk the tree, as this record wants. What is further down is the operator's to give to root, and the hint names the command (`chown -R --from=<uid>`).

This was run under systemd 257 with the unit that `--init --root` installs, against `main` and against the fix: a first install over a directory with a planted store, one over a data directory that was another user's throughout, a directory given away after the install, and an empty directory that an operator had made.

Two things are left to a maintainer:

- **A restart alone.** When `/var/lib/kronik` is given to another user after the install and the service is only restarted, systemd takes the directory back before the daemon looks, and a planted store is accepted. Only a unit without `StateDirectory=` closes that, and the root unit stays the one of v0.4.1 byte for byte (#1099, [ADR 0027](0027-systemd-unit-hardening.md)). The security guide gives the drop-in with which the daemon sees the owner at every start.
- **The rule itself.** A directory of another user with that user's files in it was accepted before and is refused now, until the operator has given them to root. The installer could also refuse every directory of another user, as the nonroot one does. That would be simpler, and it would stop the rerun of an installation whose directory only has the wrong owner, and the first install over an empty directory that an operator made.
