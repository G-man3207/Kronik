# 0196. Bound the buffers that hold secrets in effects

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

The host signs with a secret and scrubs streams that may contain one (I8).
Wiping a buffer on drop cannot wipe copies it left behind as it grew.

## Decision

Decode an Ed25519 seed directly into the 32-byte buffer that is wiped on
return. A hex seed must have exactly 64 digits after trimming: the optional
65th byte allows surrounding whitespace, not another digit. Reserve the
stream scrubber's full lookahead buffer before copying in the first raw
byte. Wipe the discarded tail before truncating the buffer.

Keep the larger output matcher boxed so literal-only scrubbers stay small.
Only delimiter states in its automaton carry outputs: otherwise a long
prefix could collect every matching suffix.

## Alternatives

Returning the seed from a match arm can leave a second array on the stack.
Growing the lookahead buffer on demand can leave raw input in a previous
allocation. Neither copy is covered by wiping the final buffer.

## Consequences

The first nonempty chunk may need the whole lookahead allocation. Review
buffer lifetimes when changing the decoder or scrubber: the signature and
split-stream tests check results, not what remains in freed memory.
