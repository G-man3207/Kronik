# 0183. A member forward is not the client

- **Status:** Proposed. Ships with the fix for #1232; a maintainer's
  acceptance is the ruling it awaits.
- **Date:** 2026-12-07
- **Updated:** 2026-12-10 (the share is counted at accept, #1491)

## Context

A follower of shard 0 appends the client's address to `X-Forwarded-For` and
relays the request to the leader's gateway. The leader trusts that header,
and a subject, only when the TCP peer is in `[gateway] trusted_proxies`.
Members are not in that list. A request sent to any member, as the
operations guide says to, fails the privacy path on a follower, and every
client behind one follower shares that follower's quarter of the gateway
connections.

The member book has cluster and gateway addresses. The TCP source of the
hop is not one of those strings. Listing a wide range so that it is would
undo [ADR 0155](0155-subject-from-requires-a-trusted-proxy.md): a client
who can reach the leader could set the subject.

## Decision

1. A follower strips a client `X-Kronik-Forward`, appends the address it
   accepted, and sets a MAC of its connection's local address and that
   client address, keyed by `cluster.key`.
2. The leader trusts the hop only when the MAC matches the TCP source it
   sees and the rightmost `X-Forwarded-For` address. That address is then
   the peer: the subject is accepted only when it is in `trusted_proxies`,
   and the forwarded-client walk uses it. The header is not recorded.
3. A verified hop is not one client's share of the gateway connections.
   Every connection is counted against its TCP peer at accept, as without
   member forwarding, and one whose first request is a verified hop gives
   that count back (amended below, #1491).
4. `trusted_proxies` stays the operator's reverse proxies. Members are not
   added to it, and the default stays empty.

## Alternatives

- **Put member addresses in `trusted_proxies`.** The source is not the
  address in the book, and a range wide enough to cover it trusts clients
  who are not members.
- **Trust a source address taken from the book, with no pin.** A client
  that can connect from that address could set the subject. The book does
  not name the source the hop actually uses.

## Consequences

A subject on a request a member forwarded is accepted when the address that
member accepted would have been allowed to set it. A non-member cannot set
the subject or the client address. Forwards from one member are not capped
as that member's address.

A NAT between members changes the source the leader sees. The check fails
closed and the hop is an ordinary client. The hop is plaintext when
`[tls]` is off ([ADR 0182](0182-a-followers-gateway-hop-speaks-tls.md));
the MAC is not the key, and a copy of it does not verify from another
address.

## Amendment (2026-12-10): the share is counted at accept

Decision 3 first deferred the per-client cap until the first request, so
that a follower was not refused at accept. The pin cannot be checked before
the head is in, so every connection that was no trusted proxy's held a
`max_connections` slot uncounted until then (#1491). One address could open
every slot with sockets that sent nothing, or TLS handshakes that never
finished, and hold them for the 10 second head or handshake timeout, wave
after wave; `accept` waited for a free slot, so no other client and no
member hop was accepted. A head over the share was answered on the slot it
held, for up to `[connections] ping_timeout`.

Every connection that is no trusted proxy's is now counted against its TCP
peer at accept. One over the share is refused there on the refusal path,
which holds no slot: `503` within 2 seconds, or closed unanswered while 64
refusals are already in flight. A
connection whose first request is a verified hop gives its count back, so
any number of hops stay open once each has sent its first request. A
follower that opens more connections at once than the share, before the
first request of each, has the excess refused with `503` and
`retry-after: 1`.
