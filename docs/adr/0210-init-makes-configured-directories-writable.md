# 0210. `serve --init` makes the configured directories writable in the unit

- **Status:** Proposed. Ships with the fix for #2077 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20
- **Amends:** ADR 0062's rendering interface and ADR 0150

## Context

Both units set `ProtectSystem=strict`, which leaves the service only
`/run/kronik` (`RuntimeDirectory=kronik`), `/var/log/kronik`
(`LogsDirectory=kronik`) and its data directory: the root unit's
`StateDirectory=kronik`, the nonroot unit's `ReadWritePaths=`, which
`serve --init` renders from `server.data_dir`. `serve --init` accepts
`--data-dir` and `--api-socket` and keeps an existing configuration's
`[foreign] run_dir`, but rendered none of them into the root unit and only
the data directory into the nonroot one. A root service with another data
directory, or either service with an API socket or run directory elsewhere,
could not create them, and `--init` failed only once the service did not
answer (#2077).

The root unit renders the bytes of v0.4.1 for the default configuration, and
a test pins that digest (ADR 0027, ADR 0150).

## Decision

`serve --init` adds what the configuration needs after the unit's
`RuntimeDirectoryPreserve=restart` line, in both units:

- A data directory that the unit's own directories do not hold gets
  `ReadWritePaths=`. The plan creates it before the service starts. It is
  never a `RuntimeDirectory=`: systemd deletes those when the service stops.
- The API socket's directory and `[foreign] run_dir`, when no writable
  directory above holds them, get `RuntimeDirectory=` below `/run`, relative
  to it, and `ReadWritePaths=` elsewhere. `/run` is a tmpfs: a
  `ReadWritePaths=` there would name a missing directory after a reboot, and
  systemd does not start a unit whose `ReadWritePaths=` is missing. A
  runtime directory is created at every start, with the mode and owner of
  `/run/kronik`, and kept across restarts.
- `--init` refuses, with `BAD_REQUEST`, a directory below `/run` that exists
  and does not belong to the group `kronik`: systemd would give it to the
  service and delete it when the service stops. It refuses a directory
  outside `/run` that does not exist, which the service could not start
  with. The refusals come before any step, also in a dry run.

Paths are taken as the service sees them, from `/`. The default
configuration adds nothing, so the root unit keeps the bytes of v0.4.1.

## Alternatives

- **Refuse every directory outside the unit's own.** Simpler, but
  `--data-dir` and `--api-socket` are documented `--init` flags whose values
  the service is promised to start on.
- **`ReadWritePaths=` for every directory, with `--init` creating them.** A
  directory below `/run` is gone after a reboot, and the service would not
  start again. Creating directories for the nonroot service means handing
  root-made directories to its user, which the installer does only for the
  data directory, by descriptor (ADR 0062).
- **`ReadWritePaths=-<dir>`.** The unit would start without the directory,
  and the daemon would fail to create it on a read-only file system.

## Consequences

The flags of `serve --init` and an existing configuration's paths produce a
service that starts, and a path that cannot work is refused with a hint
before anything changes. Changing one of these settings needs another
`serve --init` to update the unit. A directory that another setting names,
such as a `file://` ship target, still needs the operator's drop-in.
`systemctl stop` deletes a runtime directory below `/run`, as it deletes
`/run/kronik`.

Unit tests render both units with directories inside and outside the
unit's own, below `/run` and elsewhere, and the refusals; the digest test
keeps the default root unit unchanged.
