# 0182. A follower's gateway hop speaks TLS when the gateway does

- **Status:** Proposed. Ships with the fix for #1229; a maintainer's
  acceptance is the ruling it awaits.
- **Date:** 2026-12-07

## Context

A follower of shard 0 forwards gateway requests to the leader's gateway
(HTTP/1, `relay`, ADR 0172). `cluster init` records that address as the
advertised host and the gateway's port. When `[tls]` is not `off`, that port
speaks TLS, and the plaintext handshake fails. The follower answered
`NOT_LEADER` ("the leader's gateway refused the connection") although the
leader was still leading. There is no second, plaintext gateway listener.

The recorded address is an IP. The public certificate is for a name, and
members need not present the same one. Each member already has a certificate
for the name `kronik-cluster`, signed by the cluster CA.

## Decision

1. When `[tls]` is not `off`, the follower dials the recorded address with
   TLS and checks the certificate the leader presents for `kronik-cluster`
   against the cluster CA. The leader's gateway presents its member
   certificate for that name, beside the public certificate.
2. The recorded address stays `host:port`. It is not a plaintext forward
   address when the gateway speaks TLS: the dial in point 1 is its only use.
3. A TLS handshake failure on that hop is `UNAVAILABLE`, not `NOT_LEADER`.
   The Raft lease bound of ADR 0172 is unchanged. A TCP connect failure stays
   `NOT_LEADER`.
4. When `[tls]` is `off`, the hop stays plaintext HTTP and carries the
   request in the clear. Turning TLS on is how that body is protected.

## Alternatives

- **Keep the hop plaintext and refuse `init` when the recorded address is
  the TLS port.** That needs a second listener the process does not have,
  and the default init example would not forward.
- **Check the public gateway certificate.** The dial is to an IP, and an
  ACME or files certificate is for a name. Members need not share one.
- **Skip certificate verification.** Any peer that can reach the gateway
  port could then present a certificate.

## Consequences

A request a follower accepts reaches a leader whose gateway speaks TLS. The
follower's own listener is unchanged: it still speaks the plaintext HTTP it
serves today, so a client that speaks TLS connects to the leader. Upgrade
every member. An older follower still speaks plaintext to the TLS port; a
newer follower's handshake fails until the leader presents the member
certificate.
