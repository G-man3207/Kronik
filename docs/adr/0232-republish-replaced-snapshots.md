# 0232. Republish a snapshot replaced at the same LSN

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

An erasure repair can replace a snapshot without advancing its LSN. The
old actor database can still contain the erased row even when the two
manifests report the same state hash (#2609). The bucket may have no other
recovery point.

## Decision

Keep the LSN list in `ship.json` for retention. Record the BLAKE3 of each
published manifest in `snapshot_manifests_v1`, using the same pretty JSON
as the scheduler. Only a matching receipt counts for status and log pruning.
For an LSN tracked without a digest, compare the bucket's manifest before
adopting it. Never infer its contents from the local snapshot alone.

Before replacing a published copy, publish a complete new copy under the
LSN's `.replacement/`, files first, manifest last. Withdraw the old manifest
before overwriting its files. Restore uses the replacement only when the
ordinary manifest is absent, with the same checks and no mixing of files.
Publish the ordinary manifest last, remove the temporary manifest and all
obsolete objects, then record success. Retention withdraws both manifests
before removing files.

## Alternatives

Overwriting files in place makes a published manifest describe a mix of
copies. Deleting the manifest first without a second copy can lose the
only usable backup if the source fails. Permanent versioned file names
would require a new bucket layout even after a successful round.

## Consequences

A replacement costs a second upload and temporary storage. A normal new
snapshot still uploads once. An interrupted replacement is retried and
older restore binaries do not see the temporary copy. The shipping tests
interrupt both publication and cleanup and inspect the actor database in
directory and S3 buckets.
