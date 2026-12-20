# 0211. A follower stores fetched code as the code store does

- **Status:** Proposed. Ships with the fix for #2087 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

Before a follower writes a leader's entries, it fetches the code that each
`Deployment` names into `<data>/code` (ADR 0170). It stored that code with
the private-file writer, which since #1875 (ADR 0191) refuses a parent
directory that its group can write. The code store creates `<data>/code`
with the process's umask, and the root unit's `UMask=0007` makes it
group-writable. Every follower of an installed cluster refused the code and
never wrote the entry, so `kronik deploy` did not return. The integration
tests run with umask 022 and did not see it.

## Decision

The code is not a secret: it is named by its hash, which the follower checks
when it fetches the code and the code store checks when it loads it. A
follower stores it with the code store's writer,
`kronik_runtime::engine::write_durable` (exclusive temporary file, fsync,
rename, directory fsync), in the directory that the code store uses, and
creates that directory as the code store does when it is missing. The leader
and the followers write `code/` the same way, so its mode can no longer suit
one and not the other. A failure names the file.

## Alternatives

Creating `<data>/code` without group write, as `cluster/` and `keys/` are:
the code store, the upgrade and `kronik restore` each create the directory,
and a data directory whose `code/` an earlier version made group-writable
would fail until an operator changed its mode. It would protect nothing
that the leader's code files do not already leave to the group.

## Consequences

Fetched code gets the mode of the leader's code (0660 under the root unit)
rather than 0600. An upgrade needs no change of mode.
`a_follower_stores_code_in_a_group_writable_code_directory` stores code in a
directory with mode 0770.
