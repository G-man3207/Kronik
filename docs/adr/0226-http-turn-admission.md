# 0226. Bound unfinished HTTP turns, not client waits

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

A gateway timeout ends the client wait, not the turn. New clients can
fill an actor's queue while the first turn still runs. Each input keeps
its completion task and possibly an upload lease and an idempotency key.
An actor parked for recovery makes no progress until restart (#2373).

## Decision

Admit new HTTP turns against two limits together: 4,096 turns and 256 MiB
per node across its shards, 256 turns and 128 MiB per actor. Count the
encoded HTTP input, including headers and the inline body. A spooled body
costs its reference; the turn count bounds the number of leases. The node
byte limit matches the API listener's allowance (ADR 0199). One actor has
room for a maximum-sized log record but cannot consume the whole budget.

Check for joins and saved answers first. Refuse new work for a parked
actor or a full budget with 503 `UNAVAILABLE` and `Retry-After: 1` before
registering a key or queuing the turn. Release capacity on completion,
not on timeout or disconnect. Recovery replays already accepted work
without seeking admission again.

## Alternatives

A connection limit cannot see work left behind after a timeout. Cancelling
such work would break the gateway contract. A node limit alone lets one
slow actor keep all others out.

## Consequences

A rejected request leaves no turn or key to retry. Previously admitted
work can still wait behind a parked actor, but it stays charged. The byte
limit measures inputs, not total process memory or blob storage.
