# 0230. No API scope reveals a recorded credential header

- **Status:** Accepted ([maintainer decision in #2545](https://github.com/G-man3207/Kronik/issues/2545#issuecomment-7968314963)). Amends [ADR 0207](0207-redact-plain-diff-values-without-pii-read.md).
- **Date:** 2026-12-22

## Context

Reading a customer's personal data should not let a support operator
sign in as that customer. HTTP cookies and authorization headers can
still work when the operator reads a turn. A browser can also offer a
bearer token as a WebSocket subprotocol.

## Decision

Every API caller, including `admin` and the local operator, sees
`[redacted]` instead of a recorded credential header's value. This covers
requests, responses, connection opens and accepts, and HTTP effects.
The header name and the number of values remain visible. An accept shows
only the selected position, not the value from the offered list. A copy
of a credential header used as an ingress key is redacted too.

Apply the same rule to main and fork turns, JSON and Markdown diffs and
`policy test`. History, traces, dead letters and events do not include
header values. CLI and MCP use the same API. With `pii:read` a reviewer
can still see a secret handle's name and version hash in an effect diff:
they identify a change of key without disclosing the value (I8). The
other redactions in ADR 0207 still depend on `pii:read`.

## Alternatives

An `admin` exception or a new scope would still let a compromised session
read credentials. No operational need justifies either exception.

## Consequences

This changes reads of existing records too, not the live handshake,
recordings or replay inputs. Proposal policy and approvals still use the
stored diff. When a header is redacted, even a local reader must use the
proposal's `diff_hash`, not a hash of the response. A rule tested against
a header value sees the marker, not what the saved policy evaluated.
