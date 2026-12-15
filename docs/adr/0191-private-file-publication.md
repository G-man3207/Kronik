# 0191. Publish ACME and cluster keys with the core private-file writer

- **Status:** Proposed. Ships with the fix for #1875 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-15

## Context

The ACME cache ([ADR 0009](0009-acme-instant-acme.md)) used in-place
writes. A crash could leave half an account and prevent every renewal.
Cluster commands used predictable temporary names, including the same name
for a certificate and its key (#1875). Both created directories under the
process umask, often 0755.

## Decision

Share the descriptor-relative writer in `kronik-core`. Create missing
cache and cluster directories with mode 0700. Allow existing directories
owned by the writer if group and others cannot write to them. Keep the
stricter fleet rule: only create the last directory and require it to be
private. The file checks, exclusive random temporary file, file sync,
rename and directory sync are the same in both cases.

When credentials end prematurely, register a new ACME account on the next
order. Keep the incomplete file until the replacement is ready. Do not
treat other read errors or incompatible credentials as a missing account.

## Alternatives

Requiring 0700 everywhere would stop renewal on upgrades. Changing modes
on existing directories would silently change operator-managed access.

## Consequences

Publication is atomic per file, not across the whole cluster directory.
A child process interrupted mid-write tests the published account, and
`scripts/e2e-acme-pebble.sh` checks renewal from a truncated legacy file.
