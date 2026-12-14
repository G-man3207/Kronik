# 0187. A follower measures uploads at the client connection

- **Status:** Proposed. Ships with the fix for #1831 and awaits a
  maintainer's acceptance.
- **Date:** 2026-12-14

## Context

A follower of shard 0 buffers a plain HTTP request before opening a
connection to the leader ([ADR 0169](0169-a-leader-runs-the-whole-node.md)).
The leader sees the speed of that transfer. A client sending a byte
every two seconds could take 32 seconds to send a 17-byte inline body
and get a successful response through the follower. The leader refused
the same request at 30 seconds.

## Decision

Use the gateway's clock and settings on the follower. Keep the idle
timeout between chunks and the 64 MiB forwarding cap. A declared length
up to the gateway's inline limit gets the whole-body deadline. Larger
uploads get the gateway's minimum rate, window and grace period.

Without a declared length, track both limits from the start. Remember a
missed rate check in case the body grows past the inline limit. At the
deadline, a body still within that limit may continue as an upload only
if it has kept pace through the deadline. Reject it if it ends inline.
A refusal opens no connection to the leader.

## Alternatives

Applying the deadline to all chunked bodies would cut off a steady large
upload before its first MiB. Starting the rate check at the first MiB
would give a slow client a new grace period.

## Consequences

The follower can enforce both limits without running a shard 0 node.
The leader still checks each actor type's upload size. Use the same
gateway settings on all members. Tests advance a manual clock through
the inline deadline, the grace period and successive rate windows.
