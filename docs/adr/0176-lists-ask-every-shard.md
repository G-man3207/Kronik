# 0176. The API's lists ask every shard

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-02)
- **Date:** 2026-12-02

## Context

On a cluster of several shards (M16, ADR 0171), the API runs on the leader
of shard 0. Reads of one actor or one turn of another shard went to that
shard's leader, but the lists did not (#1074): `GET /v1/actors`, the dead
letters (`kronik dead-letters list`) and the events (`kronik events list`,
`events tail`) showed shard 0's node only, and `kronik dead-letters resend`
could not reach another shard's dead letter. An operator did not see most
of the cluster's actors, failures and events.

The lists' cursors are what clients already page with: `kind/key` for the
actors, the last dead letter's id for the dead letters (the CLI's
`--after`, the web interface's next page), and the event resume cursor,
which already holds one position per source (`actor-native`, `actor-<s>`,
`metadata`; `kronik events list --source actor-N`). Nodes of shards above 0
have no keystore and no secret store, so they cannot make an event's keyed
identity (`b3k:v3:`) or scrub with the cluster's secrets. Every cluster call
opens a TLS connection, and a stream that asked every shard's leader ten
times a second would open thousands a second with 256 shards.

## Decision

1. **Actors.** `GET /v1/actors` asks every shard's node, at once, for its
   page after the same `kind/key` (`/api/<s>`) and merges them. An actor
   lives on one shard, so `kind/key` orders the cluster's actors and `next`
   stays the one cursor.
2. **Dead letters.** `GET /v1/dead-letters` lists shard 0's dead letters in
   LSN order, then shard 1's, and so on. A dead letter's id names its
   shard (`<branch>:<s>:<lsn>`), so the `after` id of the last page says
   where the next one goes on: after it on its shard, then from the start
   of each later shard. The shards are asked one after another, each for
   what the page still lacks. A dead letter written to an earlier shard
   after a listing passed it shows on the next listing from the start.
3. **Resend.** `POST /v1/dead-letters/{id}/resend` of another shard's dead
   letter is authorized and audited on shard 0, as one of shard 0's is, and
   sent to that shard's leader (`/resend/<s>`), whose node resends it as
   the local operator would. Like an input for another shard, it waits for
   its turn with no answer timeout of its own (ADR 0173). If the answer is
   lost, the command fails with `NOT_LEADER`; the dead letter's
   `resent_as` shows whether the resend ran, and another resend is refused
   with `DEAD_LETTER_ALREADY_RESENT` if it did.
4. **Events.** Each shard `s > 0` is the event source `actor-<s>`. Shard
   0's API asks its leader for the committed records from the cursor's
   position (`/records/<s>`, at most 256 records and about 1 MiB, as a
   page reads locally), and makes the events itself, with its own keys,
   secrets and disclosure checks: the record source is the only thing that
   differs from shard 0's own page. A page without `source` is the first
   source's, in order, that has anything at the cursor; `more` is true
   while a later source may have more. The stream follows every source, as
   it did with one. A shard's source that a cursor has read up to the
   commit index this member knows for the shard's group is not asked
   again until that index moves, so a caught-up stream asks no shard's
   leader.

## Alternatives

- **A cursor per shard for dead letters**, with a merged order (by time,
  say). It would show dead letters added to every shard while one pages,
  but it changes the `after` the CLI and the web interface send, and dead
  letters have no order across shards that the log guarantees.
- **Events made on each shard's node.** It needs the member's keystore and
  shard 0's secrets on every node of a shard above 0, which is the work of
  #1069 and #1070; the records are the smaller thing to move.
- **One merged event page across sources.** A page has one `applied`
  position and at most one gap, both of one source; merging would change
  the page's format.

## Consequences

- An operator sees, pages through and resends every shard's actors and
  dead letters, and reads and follows every shard's events, through the
  same commands and cursors as on one node.
- A list fails with `NOT_LEADER` while a shard it needs has no leader,
  instead of showing part of the cluster.
- A full listing of dead letters asks the shards one after another;
  asking them at once would make a long listing faster.
- `crates/kronik-api/tests/shards.rs` covers the lists, a resend and the
  event sources on two nodes; the cluster port's calls ran on three
  members with 16 shards.
