# 0230. Reuse cluster connections by destination and purpose

- **Status:** Proposed (awaiting the maintainers' ruling on sharing a
  connection between forwards under ADR 0172)
- **Date:** 2026-12-22

## Context

A gateway forward or API read to another member paid for TCP, mutual TLS
and HTTP/2 setup each time. A follower copying a snapshot or blob paid
again every 4 MiB (#2560). The leader's lease must still bound a forward,
and a lost answer does not mean that the leader did not act.

## Decision

Share one HTTP/2 connection per peer for `/gateway`, `/api` and `/records`
requests. A change of advertised address replaces the channel. Admit up to
16 streams, the listener's limit, with one handshake at a time. Waiting for
a stream and connecting count against the same deadline as the answer.
Keep the path's answer limit. Under [ADR 0172](0172-a-forward-lasts-while-its-leader-is-heard.md),
now the stream, not the socket, ends with a cancelled forward.

Replace a closed idle connection before opening a stream. After dispatch,
never resend on a transport error or timeout. Retire that connection for
new calls without interrupting other answers already in flight.

A snapshot copy and a blob download each open their own connection on
first use and reuse it across chunks. Each chunk has its own deadline.
Raft and the calls that need their own pings ([ADR 0173](0173-inputs-for-another-shard-wait-for-their-turns.md))
keep their separate connections.

## Alternatives

A single connection for all traffic would queue heartbeats and pings behind
large transfers. A serial connection for forwards would make every read
wait behind a slow turn.

## Consequences

A broken connection can lose several answers at once. The caller still
decides whether to retry. Loopback tests count accepted sockets across
concurrent forwards, a disconnect, Raft traffic and multi-chunk copies.
The wire format and the checks before publishing a copy do not change.
