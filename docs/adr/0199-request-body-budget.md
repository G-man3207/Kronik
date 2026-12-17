# 0199. A listener's budget of request bodies

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

The API reads every buffered request's body whole, up to `MAX_REQUEST`
(64 MiB), before it routes the request: a deployment carries its component
as base64. The TCP API and the TLS admin listener cap how many connections
they hold (up to 256 each), not how many bytes their requests hold, and the
Unix socket caps neither. A caller with any credential, even a token with
only `read`, could open as many connections as the TCP API or the admin
listener allows and send each a 64 MiB body: up to 16 GiB per listener,
held for up to the 120 s body timeout. A GET or HEAD buffered a body that
no route reads (#1942).

## Decision

- Each of those listeners holds at most `MAX_IN_FLIGHT`, four bodies of the
  largest size (256 MiB), of request bodies at once, across its connections:
  the bodies it is reading and those of the requests it is still handling.
  A fleet controller's connection, of which there is one at a time, has a
  budget of its own.
- A body's declared `Content-Length` is taken from the budget before any of
  it is read; a chunked body's bytes as each chunk arrives, before the chunk
  is kept. The request returns its share when it has been handled.
- A body that does not fit is refused with `UNAVAILABLE` (503), before it is
  buffered. The listener does not wait for room.
- A body whose `Content-Length` is over `MAX_REQUEST` is refused with
  `PAYLOAD_TOO_LARGE` at once, as the admin listener already did and the
  gateway does for a blob upload.
- A GET or HEAD on the buffered routes takes no body: one with a body is
  refused with `PAYLOAD_TOO_LARGE` before it is buffered, as a public
  authentication operation's is (#1522). The streamed routes (event streams,
  the event page and blob content) are unchanged; they buffer no request
  body.

## Alternatives

- Waiting for room instead of refusing: chunked bodies that each hold part
  of the budget and wait for more would wait for one another until the body
  timeout, and the Unix socket has none. Waits served in order would also
  hold small requests behind a large one. A refusal is immediate and the
  client can retry.
- One budget for the daemon: a client of the TCP API could then keep a
  local operator on the socket from deploying.
- Counting only the bytes that arrive: a client could be refused halfway
  through a large upload. Taking the declared length first refuses it before
  it sends anything. A client can take that share without sending the body,
  for up to the 120 s body timeout of the TCP API and the admin listener
  (the socket's clients are local), but only from its listener's budget,
  and only from requests with a body.
- A configuration key: the limit protects the daemon's memory and no
  operator needs another value yet. The gateway's inline body limit is
  fixed too.

## Consequences

The request bodies the daemon holds are bounded: 256 MiB per listener, and
so 768 MiB for the socket, the TCP API and the admin listener, plus the
copies a handler makes. Four deployments of the largest size can upload at
once through one listener; a fifth is refused with `UNAVAILABLE` and can be
retried. A refused body is not read: when not all of it has arrived, the
listener closes the connection after its answer, as it does after the other
refusals that come before the body.

The tests in `crates/kronik-api/src/server.rs` (`body_tests`) fill the
socket's budget with declared bodies that are never sent, and check that a
declared and a chunked body are then refused, that a GET still runs, and
that a body is taken again once a holder leaves; that a GET or HEAD with a
body is refused; and that a declared body over the limit is refused before
it is read. `crates/kronik/tests/admin_listener.rs` checks that the admin
listener and the TCP API each have a budget of their own. Revisit the size
if operators need more large deployments at once than four per listener.
