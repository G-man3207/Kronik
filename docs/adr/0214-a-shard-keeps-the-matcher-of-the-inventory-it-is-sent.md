# 0214. A shard's node keeps the scrub matcher of the inventory it is sent

- **Status:** Proposed. Ships with the fix for #2150 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-20

## Context

The cluster's only secret store is shard 0's
([ADR 0178](0178-secrets-in-a-cluster-of-several-shards.md)). Shard 0's API
sends a read of another shard's actor, turn, trace or dead letters to the
node that leads the shard, with shard 0's scrub inventory
([ADR 0176](0176-lists-ask-every-shard.md)), and that node scrubs its answer
with it. It built an output matcher from the whole inventory for every
answer. A build costs about 65 µs a secret
([performance](../perf.md#a-secret-scrub-matcher-per-item-issue-1914)), far
more than the scrub, so every such read cost as much as the inventory is
large (#2150).

A node keeps the matcher of its own certified inventory under the
certificate's coverage fingerprint (#1914). A shard's node has no secret
store and no certificate.

## Decision

A shard's node keeps one output matcher together with the inventory it was
built from. A read uses it when the names and values sent with the read are
equal to the ones held, in the same order. Otherwise the node builds a
matcher for what it was sent and holds that one.

- An empty inventory has no values to compile and leaves the entry as it
  was. The reads whose answers shard 0 scrubs itself send an empty one,
  between the reads that send shard 0's.
- A matcher that cannot be built is not kept. The answer is
  `SECRET_UNAVAILABLE`, as before.
- The read still carries the whole inventory, and the 64 MiB limit of a read
  with its inventory (#1740) is unchanged.
- The entry belongs to the node, and goes with it when the member stops
  leading the shard.

## Alternatives

- **The coverage fingerprint of shard 0's certificate, sent with the read,
  as the key.** A hit would compare 32 bytes. But the receiver would then
  trust what another member says identifies its inventory, across the
  members' versions: a sender whose fingerprint did not change with a value
  would be answered from a stale matcher. A member of an earlier version
  sends no fingerprint, so the build per read would stay for it. The
  fingerprint also changes with every configuration epoch, while the secrets
  are the same. The comparison reads bytes that the read has already copied
  and decoded.
- **A digest of the inventory as the key.** A hash of secret values is keyed
  in this code base, so that it cannot be tested against a guessed value.
  That key would be one more secret to hold, to replace a comparison.
- **The fingerprint alone in the read, and the inventory only when the
  leader lacks it.** This would also remove the copy of the inventory into
  every read. It needs an answer that asks for the inventory, and a rule
  for the time the members' binary changes: a member of an earlier version
  reads a read without an inventory as one that scrubs nothing. The build
  was the larger cost by far, and the copy can go in a change of its own.
- **One matcher for all the shards a member leads.** The nodes of a member
  would share it through their `Cluster` and build one matcher, not one
  each. That is state shared between nodes that start and stop on their
  own; an entry of the node's goes with the node.

## Consequences

A read of another shard compares the inventory instead of compiling it. On
the member that leads shard 0 the values are the buffers of shard 0's
secret cache, which are compared by address. The inventory is still copied
into every read that crosses the cluster port and decoded there, which
costs as much as the inventory is large, though far less than a build did.

A member holds one matcher and one inventory for each shard it leads that
is read, until another inventory is sent or the node stops. The values it
holds stay in zeroizing buffers: the ones the read decoded them into, or
shard 0's own on the member that leads shard 0.

`crates/kronik-sched/src/scrub/tests.rs` checks that the matcher is rebuilt
only for other names or values and that an empty or oversized inventory does
not replace it. `crates/kronik-api/tests/shards.rs` counts the builds: fifty
reads of another shard's actor build at most one matcher, also after a
secret is set, set again or deleted, and each answer is scrubbed as shard
0's own answer for the same bytes. A deleted secret's value stays in the
inventory, so its delete builds none. Revisit the copy per read if it shows
in a measurement.
