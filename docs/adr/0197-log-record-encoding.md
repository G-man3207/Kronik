# 0197. Stable encoding and validation of log records

- **Status:** Accepted (records existing behavior)
- **Date:** 2026-12-16

## Context

Hashes depend on the encoded bytes. `kronik-proto` must also read old
records and validate sealed fields without the subject's keys
([build brief, I9 and I16](https://github.com/G-man3207/Kronik/wiki/Build-Brief#invariants)).

## Decision

`records!` pairs each protobuf type with its envelope kind once. Never
renumber or reuse a kind byte. Generate `AuditEvent.details` and
`ClusterMember.labels` as `BTreeMap`s so their entries encode in key order
(ADR 0004). Derive `Eq` and `Hash` explicitly on `EffectRecord`: adding the
repeated `blobs` field stopped prost from deriving them, although every
field still supports both.

Interpret defaults per field. A new keystore starts at revision 0, so
`ClusterMeta` accepts 0 for keys but not for tokens. An approval can omit
its verified identity, but an identity with only an unknown value field
fails the same check in proposal history as in the log (ADR 0103).

A sealable path, query or route parameter needs a value and no plain copy:
erasure and reseal would miss the copy. Older requests and those without a
subject can still use plain fields. The reader can check that a host close's
subject-tagged reason is empty only in plaintext. It rejects a subprotocol
index for SSE, but the runtime checks a WebSocket selection before recording
it because the offer may later be sealed ([M24 §6.3](../design/m24-connections.md#63-validation-kronik-proto-recordvalidate)).

## Alternatives

An unordered map can give equal records different bytes. Boxing the larger
`Record` variants would complicate construction and matching to save space
on the few moves a record makes.

## Consequences

Review map ordering and trait derives when the schema changes.
`kind_bytes_are_unchanged` pins the kind list; the compatibility fixtures
and `a_sealable_request_line_has_no_plain_copy` check old and new forms.
