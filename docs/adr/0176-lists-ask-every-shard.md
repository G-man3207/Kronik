# 0176. The API's lists ask every shard

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-12-02)
- **Date:** 2026-12-02, amended 2026-12-09 (webhooks, #1392), 2026-12-15
  (the native source's page, #1908), 2026-12-18 (webhooks after a transfer
  of shard 0, #1996), 2026-12-20 (a page holds the segments of its records,
  #2064), 2026-12-21 (event page offsets, #2375)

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
   what the page still lacks plus one to tell whether `next` is needed,
   including when the page ends exactly at a shard boundary (#1362).
   A dead letter written to an earlier shard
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

## Amendment (2026-12-09): webhooks follow every shard (#1392)

Point 4 gave the feed every shard's source, but the event webhooks
(`[[events.webhook]]`, ADR 0106) still followed shard 0's log only. A
shard's events were listed by `GET /v1/events` and never POSTed, and the
webhook's status looked healthy because shard 0's cursor moved.

Decision: each webhook has a stream of each source the feed has, as point 4
reads it.

- **Where.** The streams run on the leader of shard 0, with the native
  stream. A stream of shard `s` asks that shard's leader for its records
  (`/records/<s>`), and makes, scrubs and signs the events here, with this
  node's keys, secrets and disclosure checks, as a page of the feed does. It
  waits for the commit index this member knows for the shard's group, so an
  idle stream asks no leader. A leader that does not answer is asked again
  after the short backoff of the follower's other preparation retries.
- **Cursors.** Each stream is its own M28 follower, `events-<name>:actor-<s>`
  in this node's cursor registry, with its own pending batch and replay
  generation. A stall on one shard holds that shard's stream only. The
  webhooks' status shows each stream's cursor with its shard, and a replay
  of `<name>:actor-<s>` takes a position of `actor-<s>`, checked against
  what that shard's log keeps. `kronik export status` and `kronik doctor`
  measure an export's lag against this node's log, so they list the stream
  of shard 0 only.
- **Start and gaps.** A new stream of a shard above 0 starts at LSN 0: the
  native start, the oldest record that this node's log keeps, is not that
  shard's. When the shard's retention deleted records before the stream read
  them, its leader answers from the oldest record it keeps, and the follower
  records the range as a gap (`audit.gap`) before it goes on, as for shard 0.
- **This node's log.** A stream of another shard reads none of it (#1535).
  The reader that holds a batch's disclosure check is captured at this
  node's applied head and holds none of its segments, as is the reader of
  a feed page of another shard. A gap's `audit.gap` line is written once per
  gap the sink sees, without a search of this node's log for an earlier
  one, so a crash between the line and the stream's checkpoint can write it
  again.

Consequences: a cluster of `n` shards runs `n` streams per webhook, each
with an entry in `export.json`, which the registry rewrites whole at every
checkpoint. Each record a stream of another shard delivers costs one
request to that shard's leader. Verified by
`a_webhook_delivers_the_events_of_every_shard`
(`crates/kronik/tests/cluster_webhooks.rs`): a member of the real binary
with two shards POSTs shard 1's dead letter as `GET /v1/events` lists it,
shows a cursor of each shard, and replays shard 1's stream.

## Amendment (2026-12-15): a page of the native source holds only the
segments from its cursor (#1908)

The amendments above made a page of another shard's source cheap for this
node, whose reader then holds none of its segments. A page of the native
source, shard 0's own log, was still captured from LSN 1, as a follower
without a resume is. The capture opened every retained segment and listed
the directory twice: on every page of `GET /v1/events`, and every 100 ms of
a stream whose cursor was at the applied head, where the page reads nothing.

Decision: the feed captures the reader of a native page from the cursor's
next LSN (`Node::capture_export_reader_from`), and a shard's leader does the
same for the records of the page it is asked for.

- **The readset** holds the segments from that LSN to the applied head, and
  one listing gives both the point's retained start and the readset. A page
  at or after the LSN opens no segment before it. One before it, as a
  rewind reads, captures a readset of its own, as a page before a resume
  does. This costs a directory listing per rewind page, but does not keep
  old segments open between pages. The point still reports the oldest
  record the log retains, so a cursor behind retention gets its gap as before.
- **Resume offsets** are a process-local hint, not part of the durable
  cursor. After restart the reader can scan to the saved LSN. If resealing
  moved a record, fall back to the LSN for this page rather than trust a
  stale byte offset.
- **An idle stream** captures no reader for the native source once the
  cursor has read it up to the applied head, as for a shard's source once
  this member knows its group committed nothing more. At rest, a stream that
  follows the native source waits for the applied LSN to advance instead of
  the tick. After a round that read records it keeps the tick, so traffic
  does not speed it up, and the tick bounds the wait too. For another shard,
  poll the locally known commit index every 100 ms rather than request a
  page from the leader while no records are ready.

Consequences: a page at the head opens one segment and lists the directory
once, and an idle stream opens none; `docs/perf.md` has the counts before
and after. A stream at the head still wakes at the tick to compare its
cursor with the applied LSN, which reads no file.

## Amendment (2026-12-18): webhooks after a transfer of shard 0 (#1996)

The cursors of the 2026-12-09 amendment, with their pending batches, are in
the registry of the member that leads shard 0 (`export.json`). They do not
replicate. When another member takes shard 0 over, the streams start from
that member's own registry.

- **What was wrong.** A stream without a cursor started at LSN 0 for a shard
  above 0, and at the oldest record of this node's log for shard 0. On a
  single node such a stream is a new target, which is owed nothing older. On
  a member that takes shard 0 over it can also be a target that another
  member served, with an event outstanding. If retention had deleted that
  event, the new leader's cursor started after it with no gap, as if it had
  been acknowledged.
- **Decision.** On a cluster member, with any number of shards, shard 0's
  stream without a cursor starts at LSN 0 too. What retention deleted is
  then a gap of that stream, with its `audit.gap` line, as for the other
  shards. A new target on a cluster whose shard 0 log was trimmed records
  that gap as well: the member cannot tell the two apart. A single node
  still starts at the oldest record.
- **What a transfer delivers.** A member that never led shard 0 sends every
  retained event of every shard, the outstanding one included. A member that
  led it before goes on from its checkpoint and its pending batch. Event ids
  come from the installation's identity, which shard 0's log holds, so a
  repeated event has the same id and body on every member.

**Alternative:** replicate the cursors through shard 0's log. It would avoid
the repeats, but costs a replicated record per acknowledged event of every
webhook. Delivery is at least once either way, and receivers deduplicate by
event id.

Consequences: a transfer repeats up to a retention window of events to each
webhook. Verified by two tests in `crates/kronik/tests/cluster_webhooks.rs`
with three members of the real binary and a receiver that checks the
signatures:
`a_new_leader_of_shard_0_sends_the_page_that_was_pending_and_every_retained_event`
and
`a_new_leader_of_shard_0_reports_what_retention_deleted_as_a_gap_of_each_source`.

## Amendment (2026-12-20): a page holds the segments of its records (#2064)

The 2026-12-15 amendment's readset still held every segment from the
cursor to the applied head, and an export follower without a resume point
held every retained segment. A page reads at most its record bound, 256 for
the feed, 64 for a stream round and the batch for an export, but a capture
from an old cursor opened and held every retained segment after it, and the
next page opened the rest again. Catching up across `M` segments cost
`O(M)` opens per page, and each reader held up to `M` files while its page
was read and its events were queued.

Decision: a reader holds no segment. The capture lists the log once and
reads the applied head with one `read_at`, as before, and keeps the
listing. A page then captures the readset of its own range from that
listing: LSNs are dense, so its at most `n` records after `after` lie in
the segments that hold `after + 1` to `after + n`. The page holds those
files while it reads them and drops them when it returns. A page before a
resume reads the same way, from the same listing, instead of a listing of
its own. `Node::capture_export_reader_from` and
`Node::capture_disclosure_reader` are gone: with nothing held at capture,
they were `Node::capture_system_export_reader`.

**Alternatives:** open one segment at a time as the walk reaches it, as
`LogReader::read_buffered_while` does. It would hold one file instead of
the page's few, but it would retire the held readset, its resume offsets
and its tests for the same opens. A cache of open segments shared by the
readers would make the opens of a segment independent of the pages, but it
holds files between pages, which is what this removes, and needs an
eviction rule.

Consequences: a page opens at most the segments its record bound spans,
those of its records when no byte bound stops it first, so a catch-up opens
each segment in the pages that read it, at most the segments plus the
pages in all. A segment that retention deletes between a capture and its
page is no longer held for that page: the page fails as unavailable, and
the follower's next batch reports the gap. Verified by
`a_catch_up_opens_each_segment_only_in_the_pages_that_read_it`
(`crates/kronik-sched/src/node/records/export_reads.rs`): over more than
200 segments, every capture opens only the head's segment and every page
only those of its records.

## Amendment (2026-12-21): resume event pages within a segment (#2375)

A stream asks for 64 events at a time. Starting each page at the segment
header checked the same prefix again, even though the previous scan had
already verified the record at the cursor.

Keep the offsets of the last 16 event scans on the node that owns each
log. A scan reads up to 256 records. The projection can stop partway
through any one of them, sometimes on a different node, so keeping just
the end of the scan would miss the next page. Keep positions, not records
or open files. The cursor and the request to another shard still name
only logical positions.

The fresh read point still decides retention gaps. A reseal invalidates
earlier scans, and the reader checks the LSN at the offset in the held
segment in case a rewrite raced the read. A moved record, eviction or
restart costs a scan from the segment header, not a change of cursor.
