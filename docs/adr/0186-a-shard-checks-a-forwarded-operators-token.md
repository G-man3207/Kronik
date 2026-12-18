# 0186. A shard checks a forwarded operator's token

- **Status:** Proposed. Ships with the fix for #1717; a maintainer's
  acceptance is the ruling it awaits.
- **Date:** 2026-12-13
- **Updated:** 2026-12-18 (the request carries its sender's term of shard 0)

## Context

On a cluster of several shards the API is the leader of shard 0's. An
operator's send to an actor of another shard goes to that shard's leader as
an input (`/run/<s>`), and a resend of another shard's dead letter as a
request of its own (`/resend/<s>`). The receiving node queued the send as an
internal input and ran the resend as its local operator, so revoking the
caller's token stopped neither: shard 0's queue, which a revocation clears,
never held them (#1717).

[ADR 0107](0107-original-authority-final-admission.md)
says that a forwarded request carries only the stable original principal,
and that its receiver looks up the actual durable authority. The receiving
member has no token store of its own, but it has a copy of shard 0's:
a follower copies `keys/tokens.db` before it writes a `ClusterMeta` entry of
shard 0, and every change of the store writes one
([ADR 0175](0175-blobs-and-tokens-reach-a-majority.md)).

## Decision

1. A lease names the durable principal it stands for
   (`Authority::principal`): an API token by its name, which is never
   reused, or the local operator, which the API socket's caller is. A
   browser session's lease names the token it maps to, and a fleet-managed
   token's lease its token. A lease that names neither is refused with
   `UNAUTHENTICATED` when its request would go to another shard.
2. An operator's send to an actor of another shard carries the token's name
   (`RemoteJob.token`), and a resend of another shard's dead letter carries
   it too (`/resend/<s>`). Empty is the local operator, as from a sender
   that does not set it.
3. The receiving shard's leader looks the name up in its member's copy of
   the token store before it queues the turn. A revoked or unknown token is
   `UNAUTHENTICATED`, one without `operate` or `admin` is `SCOPE_MISSING`,
   and the request is refused before its turn was queued, so the sender
   does not report it as one that may have run. Otherwise the turn is
   queued under a lease on the copy and the receiving node's local
   operator: the turn's start and its final append check it again, as for a
   request on shard 0, and the lease ends once the copy has the token
   revoked. An empty name runs under the receiving node's local operator.
4. A member reads its copy again once it has installed the leader's, and
   the leader of shard 0 once it has changed the store, before the change
   is recorded and answered. A copy that cannot be read refuses every
   token until a later one can.
5. A token that the copy does not have may be newer than the copy: the
   receiver waits until its log of shard 0 has committed through the
   sender's commit of shard 0, which the request carries, and looks again.
6. The sender checks the caller's own lease before each try, so a request
   revoked while the sender retries, for a shard without a leader, is not
   sent again.

A lost answer after the receiver has queued the turn still says that the
turn may have run (#1427), and a turn admitted before the revocation still
finishes.

## Alternatives

- **Send the caller's scopes, or a signed capability.** ADR 0107 rules
  out serialized scopes: the receiver must look up the current authority,
  and a capability would stay valid after the revocation.
- **Ask shard 0's leader at each check.** The final admission must not wait
  (ADR 0107), and every send would fail while shard 0 has no leader.
- **Refuse the requests of browser sessions and fleet-managed tokens on
  other shards**, whose session or fleet binding the receiver cannot see.
  The UI resends dead letters, and the dead letters of other shards would
  no longer be resent from it. The receiver checks the token they map to,
  and the sender checks the session and the binding before each try.
- **Keep the local operator for a resend.** That is the issue.

## Consequences

Revoking a token refuses a send or resend that another shard has not queued
yet, and one it queued and has not started once the receiving member's copy
has the revocation. A member's copy has a change once the member has written
its entry: a revocation is answered when a majority has it, so a member
outside that majority can still accept the token until it writes the entry.
Between the sender's last try and the turn, the receiver does not check a
browser session's logout or a fleet binding. `docs/design/m16-cluster.md`
§9 lists both.

The new fields are optional fields of the cluster port's messages. A
receiver that does not know them runs the request as before; a sender that
does not set them is treated as the local operator.

`crates/kronik-api/tests/shards.rs` revokes the token while each request is
on its way to shard 1 and checks that no turn ran, and that a send revoked
between two tries is not tried again where shard 1's copy lags. The copy is
tested in `kronik-api`'s `tokens::copy` and in the binary's test of a
follower's token store.

## Amendment (2026-12-18): the request carries its sender's term of shard 0

The token shows who asked, not that the member that took the request still
leads shard 0. A leader that is stopped or cut off and then goes on sends what
its API had authorized before it hears of its successor. On shard 0 such a
request cannot commit, because the entry needs a majority in the old term.
Another shard has its own leader and majority, and it ran the turn: with the
old leader paused, a request sent through its open fleet connection committed
on shard 1 in 6 of 24 runs, after the successor served the API (#1995).

1. `/run/<s>` with an operator's message and `/resend/<s>` carry the term in
   which the sender leads shard 0. A member that does not lead shard 0 does
   not send them.
2. The receiving shard's leader compares it with the term of its own member's
   copy of shard 0, after it has waited for the keys and the token. If that
   term is later, the request is `NOT_LEADER` and its turn was not queued.
3. A turn that was queued before the receiver heard of the later term
   finishes. So does one from a sender that leaves the field out, as an
   earlier version does.

The receiver learns a term with its vote or with the new leader's first
append, so a member outside the majority that elected the successor can still
accept a request until then. Asking shard 0 at each request would close that
too, and is rejected above for the same reason as for the token. A `privacy
reseal` needs no term: it commits its configuration on shard 0 before it asks
the other shards.

`an_operators_request_from_a_former_leader_of_shard_0_is_refused` in
`crates/kronik/src/cluster.rs` checks both requests with an earlier, the
current and no term. `crates/kronik/tests/cluster_fleet.rs` pauses the leader
of a real cluster and sends through its open connection: with the check no
such request committed in any of the repeated runs.
