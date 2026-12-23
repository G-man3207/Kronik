# M16 replicated log and membership

Status: design for M16; phase A (shard 0, §1–§7) and the shards (§8) are built. It builds on [m1-core](m1-core.md),
[m2-effects](m2-effects.md) and [m6-storage](m6-storage.md), and on the
build brief's M16 section. The decisions, with their alternatives, are
[ADR 0168](../adr/0168-raft-of-our-own-on-kroniks-log.md) (the Raft
implementation and the log as its log) and
[ADR 0169](../adr/0169-a-leader-runs-the-whole-node.md) (what a leader
runs, how a follower serves, and the order the brief's M16 is built in) and
[ADR 0170](../adr/0170-a-follower-fetches-what-its-entries-need.md) (code,
keys and secrets a follower fetches before it writes) and
[ADR 0171](../adr/0171-shards-a-node-per-led-shard.md) (shards, the
messages between them and the configuration barrier) and
[ADR 0172](../adr/0172-a-forward-lasts-while-its-leader-is-heard.md) (how
long a request forwarded to a leader may wait) and
[ADR 0173](../adr/0173-inputs-for-another-shard-wait-for-their-turns.md)
(inputs for another shard wait for their turns) and
[ADR 0174](../adr/0174-a-follower-fetches-beside-its-group.md) (a
follower's fetch runs beside its group, while its leader is heard from) and
[ADR 0175](../adr/0175-blobs-and-tokens-reach-a-majority.md) (blobs and API
tokens reach a majority before their entries commit) and
[ADR 0176](../adr/0176-lists-ask-every-shard.md) (the API's lists ask
every shard) and
[ADR 0179](../adr/0179-a-follower-copies-its-leaders-snapshots.md) (snapshots
and retention on every replica, and the member that was away past it) and
[ADR 0180](../adr/0180-connections-and-foreign-calls-in-a-cluster.md)
(connections and foreign calls of actors on every shard) and
[ADR 0181](../adr/0181-privacy-mode-and-erasure-in-a-cluster.md) (privacy
mode and erasure on every shard) and
[ADR 0182](../adr/0182-a-followers-gateway-hop-speaks-tls.md) (a follower's
gateway hop speaks TLS when the gateway does).

How this design upholds the invariants it touches:

| Invariant | How |
| --- | --- |
| I4 | The log stays the truth. A replica's `state.db` is derived from its own copy of the log, which holds the same entries at the same LSNs. |
| I7 | The keys are in one keystore, which a follower copies before it writes what they seal. An erasure deletes them there, and is a configuration epoch that every shard copies; a member deletes the state it has of a shard before it writes one (ADR 0181). |
| I14 | `TurnBegin` resolves only when a majority has fsynced it, so an effect never runs before a new leader could re-run its turn. |
| I15 | Logical time's high-water mark is in the log; a new leader starts from it, whatever its clock says. |
| I16 | The segment format is unchanged. Five record kinds are added (50–54): `OutboxDelivered` (53) and `CallReceipt` (54) are written by a node of a cluster of several shards; a single-node log never holds any of them. |

## 1. Groups

A cluster runs Raft groups. Each has a log in Kronik's segment format, and
its leader is the only replica that appends.

- **Shard groups**: shard 0 is the log a single node has always had
  (`<data>/branches/main/log`), so a v0.1 node is shard 0 and its turn ids
  stay valid. Shards above 0 are §8.
- **The cluster's own records**: the members, their addresses and labels
  (`ClusterMeta`) and the configurations (`ClusterConfig`). They are
  entries of shard 0's log, whose leader is the one member that changes
  anything (ADR 0169): shard 0's group is the metadata group, with shards
  above 0 too (§8, item 1). The leader of shard 0 still speaks for the
  whole cluster with several shards: the shard map, the configuration that
  the other shards copy, the barriers, the rate limits and the API are its
  (ADR 0171). A group of its own would add a second election and a second
  leader for the configuration and the barriers to agree with, without
  deciding anything that shard 0 does not (ADR 0169's amendment of
  2026-12-04). A member keeps the members it has read from the log in
  `<data>/cluster/members`. The book stays in v0.6.5's bare Protobuf format,
  with no version or CRC (#1192). A member reads those bytes on restart and
  when installing a shard 0 snapshot (§5); requiring a version and CRC would
  need a reader for old books or an explicit migration. The LSN that book
  covers is `<data>/cluster/members-lsn`, a fixed-size file rewritten when shard 0's
  commit index moves and the book did not. The book file is rewritten only
  when its contents change, so a commit on shard 0 does not clone or fsync
  the pinned actors, and a shard lookup does not wait on that save (#1175).
  A directory with no book file yet is given one the first time that
  coverage is saved; the watermark is read only beside it. A restart uses
  the later of the two LSNs. A save of the book that fails leaves the
  watermark where it was, so the next start reads the change from the log
  again. A directory written before that split has no `members-lsn`; the
  `applied` field in `members` is the LSN. A `members-lsn` that fails its
  check is `STORAGE_CORRUPT`, and the member does not start.

Every member is a voter or a learner of every group. With three or more
labeled zones, each group selects three voters in different zones (§6).
The other members still hold copies.

## 2. Raft

The core is `kronik-cluster::raft`: a pure state machine without I/O, clock
or entry bytes (ADR 0168). Pre-vote, check-quorum, leases on votes,
leadership transfer, learners and single-voter membership changes. A
replica persists its group's state file (`<data>/cluster/shard-0.state`:
term, vote, the runs of equal terms, the configurations, the compaction
base; version 1 with a CRC32C over the Protobuf body), written to a temporary
file, fsynced and renamed. A replica refuses other state versions.

Entries are Kronik records. Their terms are not in the envelope: a leader's
first entry of its term is a `ClusterTerm` record, the core keeps the runs
of equal terms, and `raft.state` persists them before the entries they
describe. An append asks for a save only when it changes what the file
holds: one that starts no run, carries no configuration and replaces nothing
costs a follower the fsync of its entries and no other (#1189). A replica
that stops between the save and the write, or after it cut a suffix and
before it saved the state without it, leaves a file that names runs and
configurations past the end of its log. When it starts it drops them, and
saves the file again before it writes there, so that entries of an earlier
term are never read under a run that was cut. Entries a node wrote before
it became a cluster have term 0.

A replica's log starts after its compaction base: an entry it has committed
and, with everything before it, deleted (§5). A leader whose base is at or
after what a follower needs next sends it one empty append a heartbeat, at
the base, until the follower holds that entry: from a snapshot, which it
fetches itself.

`ClusterConfig` records carry the voters and learners of a group. A
configuration takes effect when a replica appends it. A sole voter sends a
second voter's promotion before writing it locally. If the second voter
does not acknowledge that entry within an election interval, the sole
voter starts a new term in its place
([ADR 0189](../adr/0189-a-sole-voter-waits-for-the-second.md)).

A leadership transfer waits until the target has the leader's whole log,
sends it `TimeoutNow` with the leader's last index, and takes no new entries
for an election timeout; then the leader gives it up and goes on. The target
campaigns only while its log still ends at that index, and the leader hears
the forced vote only from the target of the transfer it makes now. A given-up
transfer's `TimeoutNow` that still waits on the member's link is dropped, and
a `TimeoutNow` goes in a frame of its own, so a large frame does not carry it
past the transfer and depose a leader that went on (#1416). A batch that a
node's log writer reserves during a transfer waits for its outcome, while the
writer goes on answering what it wrote before. A refusal would stop the
writer, and the leader with it, before the target has the end of the log
(#1999).

## 3. Commit

"Commit means that a majority has fsynced" (brief, M16). A leader's log
writer reserves each batch with the core before it writes, reports its
fsync, and acknowledges an append and hands it to the applier only at the
commit index. `TurnBegin`, `EffectResult` and turn records are such appends,
so every gate the single node has (an effect after its `TurnBegin`, a
response after its turn record) now waits for a majority. A leader that
loses its leadership fails everything it holds and stops its writer, like
after a failed fsync.

A follower writes the leader's envelopes byte for byte at the same LSNs
(`kronik_log::Replica`), and cuts a suffix that never committed when a new
leader's log disagrees. It never cuts a committed entry, and it does not
cut a prefix that does not parse up to the truncation point (a torn entry,
an LSN break, or a kind 255 entry that is not the closing footer): that is
`STORAGE_CORRUPT`, and the files stay as they are. A follower learns the
commit index from the leader's appends, and from its heartbeats only through
an entry that has the leader's term there: a match point the leader still
holds can predate a replaced disk or an older copy (#1412).

Before repairing a torn header or tail, a replica reads the applied LSN
from its shard's `state.db`, even on an in-place group restart. Damage at
or below that LSN, or a marker it cannot read, stops recovery with
`STORAGE_CORRUPT` and leaves the segment unchanged. A missing database
protects no entries. An intact log needs no marker to follow the leader
([ADR 0204](../adr/0204-follow-after-a-failed-shard-start.md)).

## 4. What a leader runs

The leader of shard 0 runs the node: the scheduler, the gateway, the API and
everything else a single node runs, on its copy of the log (ADR 0169).
Before it starts, it writes its `ClusterTerm` and waits until it commits,
which commits everything before it; then `Node::start` replays the log as at
any start and re-runs every turn that has a `TurnBegin` and no turn record.
A new leader therefore resumes turns in progress from the replicated
`TurnBegin`, with the effect results that were replicated with it.

A leader that loses its leadership exits, and its service manager starts it
again as a follower: the crash path is the one path a node already takes
after any failure, and it is tested by the 1,000 `kill -9` cycles.

## 5. What a follower runs

A follower runs no node. It replicates shard 0 and serves its gateway's
address, which forwards each plain request to the leader's gateway and answers
`NOT_LEADER` when no leader is known or the leader cannot be reached. When
the gateway speaks TLS, that forward dials with TLS and checks the leader's
member certificate ([ADR 0182](../adr/0182-a-followers-gateway-hop-speaks-tls.md));
a handshake failure is `UNAVAILABLE`, not `NOT_LEADER`. With TLS off, the
forward is plaintext. The follower appends the client's address and a pin
the leader checks ([ADR 0183](../adr/0183-a-member-forward-is-not-the-client.md));
on a match that address is the peer, so the subject follows the client. The
hop is exempt from the per-client connection share, not counted as the
follower or as that client, once its first request has verified it; until
then it counts as the follower's address (#1491). Members are not added to
`trusted_proxies`.

It forwards plain HTTP only. A WebSocket upgrade, and a GET that an SSE
route of a deployment in the book answers, is `NOT_LEADER` with no hop
(#1230). A response is kept up to 64 MiB; a larger one is `PAYLOAD_TOO_LARGE`
and the rest is not read. Response headers must arrive within the gateway
timeout plus 5 s, and each body frame within 10 s, or the forward is
`NOT_LEADER` while the leader may still be heard on the cluster port.
The follower and leader share the gateway's accept loop (#1873). The
follower counts the client against its own connection cap and per-address
share before reading the request head. The exemption for a verified hop
on the leader does not release the client's slot on the follower. A write
to the client that stalls for `[connections] ping_timeout` ends the
connection and frees the slot.

Before the hop the follower requires a request head within 10 s and a
body of at most 64 MiB whose frames come within the gateway's body idle
timeout of 30 s (`BAD_REQUEST` otherwise, #1542).
The follower measures the client's whole inline read against `BODY_TIMEOUT`
and a larger body's pace against the gateway's upload rate. Measuring at
the leader alone would time only the buffered hop
([ADR 0187](../adr/0187-follower-upload-timing.md), #1831).

The API socket and the API's listener are the leader's
alone;
`kronik cluster status` works on every member over the cluster port. A
member under the nonroot service (M21) binds its listeners before it gives
up its privileges: while it follows, it serves the gateway on that
listener, answers the API socket's clients `NOT_LEADER`, and closes
connections to the API's and the admin's TCP listeners (#1078).

A request goes only to a leader this member has heard from within an
election timeout, and a forward lasts only while it still hears from that
member as the leader ([ADR 0172](../adr/0172-a-forward-lasts-while-its-leader-is-heard.md)).
A leader cut off from the others, or deposed, while it holds a request
answers nothing this member would hear, and a dropped path holds a
connection open without an error; the forward ends with `NOT_LEADER`
within an election timeout instead. A leader that steps down answers what
its gateway holds with `NOT_LEADER` as it goes, and a member that lost
shard 0 gives those answers half a second to go out before it restarts.

Some of what the log's entries need lives outside the log, so a follower
fetches it from the leader that sent the entries before it writes them
(ADR 0170). An entry is then never on a majority of logs without what a
new leader needs to run it:

- the code of a `Deployment` (`code/<hash>.wasm`, checked against its
  hash);
- the privacy keystore of shard 0's leader, up to the revision the leader
  stamps on every append of shard 0 (the keystore is outside the log so that
  erasure can destroy keys, I7); a follower installs the leader's backup as
  `kronik restore` does, which also carries erasures. The stamp names the
  open store as well as its revision, since two leaders' stores can differ
  at one revision. The member's nodes of other shards seal with this copy
  (§8, item 12);
- the secret store after a `SecretVersion` or `SecretLink`, or a
  `secret.restore` event (ADR 0177), whose values are encrypted under the
  master key every member shares;
- every blob the entries reference that its copy of the shard's store
  lacks (`/blob/<name>`, the file as stored, checked as `kronik restore`
  checks one); a blob the leader lacks too is left out, and reads as
  `BLOB_MISSING` there as well. Before it writes an `Erasure`, the follower
  deletes its copies of the subject's blobs (ADR 0175), and the `state.db`
  and actor databases of the shard that a node here left when this member
  led it (ADR 0181). A node marks its own before it writes an `Erasure` and
  while it builds it anew, and a member deletes a marked state when its node
  has stopped or the member starts: the node may have lost the shard before
  it had applied the record;
- the API token store (`keys/tokens.db`) before any `ClusterMeta` entry of
  shard 0, except the grant of keys (`ClusterMeta{keys}`). The leader writes
  `ClusterMeta{tokens}` after each change of the store and answers the change
  once that entry has committed (ADR 0175).

A follower installs `keystore.db`, `secrets.db` and `tokens.db` in the same
order as restore (#1874). It removes the previous `-wal` and `-shm` files
and fsyncs `keys/` before renaming the new database into place, then fsyncs
`keys/` again. Otherwise SQLite could replay the old WAL into the new file
after a crash, even bringing back a key the leader had erased.

The append waits for its fetch beside the group's driver, which goes on
ticking, voting and answering the leader's heartbeats, and the fetch lasts
while the leader that sent the append is heard from
([ADR 0174](../adr/0174-a-follower-fetches-beside-its-group.md)). A slow
fetch does not get a working leader deposed, and a fetch from a leader that
dies ends with the leader's lease, not after the transport's timeouts.

A follower's `state.db` is not kept current: a new leader replays the log
from its last snapshot as any start does. The snapshots are its leader's,
which takes them and deletes the log past retention. Every 15 s a follower
asks for `/snapshots/<s>`, per shard
([ADR 0179](../adr/0179-a-follower-copies-its-leaders-snapshots.md)):

- Of the snapshots listed it keeps the first, the window's base, and one per
  thinning step after it. It fetches those it lacks, one at a time and above
  `[log] disk_reserve`, checked file by file as `kronik restore` checks a
  downloaded one, with the code and the blobs their state needs. Once its
  log has committed as far, the positions in `state.db` are rewritten to its
  own segments', and the snapshot is one that a start here can use. The
  others it holds are deleted.
- It deletes the closed segments of its log before the leader's first, which
  is behind its commit index, once a snapshot here reaches what is left. The
  reported first LSN moves only after that directory entry is synced away; a
  failed sync leaves it unmoved, and the next trim reports the first segment
  still listed even when it deletes nothing. On shard 0 it has copied the
  leader's `secret-coverage.json` before: a node whose log no longer starts
  at its beginning certifies its secret inventory from what that file says
  has been read (ADR 0164).
- If it has not committed the leader's base, because it was away past
  retention or has just joined, it takes the newest snapshot first, and for
  shard 0 the keystore, the secrets, the tokens and the members' book. The
  state a node here left is deleted first, since an erasure can be among what
  was missed. Its log is then emptied to start after the base, and the
  leader's appends go on from there.

## 6. Membership

- `kronik cluster init` makes a data directory, new or a single node's, the
  first member: a cluster id, member id 1, a cluster CA, the member's
  certificate, the token key, and a one-voter configuration for shard 0.
- `kronik cluster token` prints a join token: the cluster id, the issuing
  member's address, an expiry and the CA's SHA-256, with a keyed BLAKE3
  hash under the token key.
- `kronik cluster join <token>` dials the address in the token, checks the
  member's certificate against the token's CA hash, and presents the token.
  The joiner follows a redirect to another member immediately. If the reply
  names no leader or points back to the same member, the joiner waits a
  second between requests and gives up after three minutes with `UNAVAILABLE`.
  A ready leader of shard 0 gives the joiner the next member id,
  records it (`ClusterMeta`), adds it as a learner,
  signs its certificate and sends it the CA, the token key and the master
  key (only a `[keys] source = "file"` master key can be sent). When a
  selected learner has caught up, the leader promotes it, one at a time.
  The learner must be active and, in the current term, have acknowledged
  a nonempty log prefix through the latest configuration and no more than
  64 entries behind the commit index (ADR 0194).
  Otherwise, on a short log, a heartbeat alone could trigger a promotion
  whose timeout cancels the learner's first fetch over and over (#1871).
  The leader takes one join at a time, from the choice of the id to its
  record, under the lock that orders shard 0's membership changes, and it
  chooses once its members' book has read every record that has committed
  (the book is filled by a task of its own, after the commit). A join that
  waited there into another term of shard 0 is refused, because a leader
  between may have recorded members that this one has not committed; the
  node retries. Joins at different addresses get distinct ids (#1172).
  An address that has not left is refused. Removed ids stay in the book;
  a new disk at an old address never gets its predecessor's vote (#1869).
- `init` and `join` take `--zone` for `ClusterMember.labels["zone"]`.
  Each leader selects voters from the same ordered member book, not from
  local observations of which peers answer. With at least three zones it
  rotates triples of zones across shards and members within each zone
  ([ADR 0202](../adr/0202-place-voters-across-zones.md)). Otherwise all
  members are candidates. A leader promotes selected learners before
  demoting surplus voters, handing over first if it must itself become a
  learner, even on shard 0.
- `kronik cluster status` prints what `GET /v1/cluster/status` answers.
  `local.voters` is committed once `local.commit_index` reaches
  `local.configuration_index`; a learner can stay a learner on shard 0
  and still be `ACTIVE`. An expired leader is not reported. A member reports
  only what it observes itself: its own row has its engine, clock, free disk
  and hosted groups, and another member's row has them null, with `groups`
  empty (#2008). M27's cluster gate compares the members' own reports
  ([ADR 0104](../adr/0104-admin-ui-as-a-public-api-client.md), amendment
  2026-12-20).
- Run as root over the nonroot service's data directory, `init` and `join`
  give up root for its owner before they write in it; `join` writes the
  master key, which is outside it, first. `init --dry-run` gives up root too,
  before it locks or reads that directory, and reads the log's segments as
  `audit verify` does: regular files with one link, at most 4 GiB, no link
  followed and no FIFO waited on (#1534).
- `kronik cluster leave` marks the member removed, hands over every shard it
  leads and takes it out of every shard's group (§8, item 13). For a fenced
  member with a lost or rolled-back disk, `leave --lost <MEMBER_ID>` on
  shard 0's leader asks for the same removal without the lost daemon (ADR 0194).
- `kronik node drain <MEMBER_ID>` has shard 0 record that a member is drained
  (`ClusterMember.drained`) and waits until it leads no shard; `--end` records
  that its maintenance is over (§8, item 14;
  [ADR 0201](../adr/0201-drain-a-member-for-maintenance.md)). It runs on any
  member, and asks the leader of shard 0 for the record (`/drain/<id>`,
  `/undrain/<id>`) and every member for its `/status`.
- `init`, `join`, `leave` and `node drain` require `--reason` and support
  `--dry-run` (I12; ADR 0171, amendment of 2026-12-08). The member's record
  keeps the command's `Audit` (`ClusterMember.audit`): `init` appends member
  1's to the node's log next to the shard map, the leader of shard 0 writes a
  joiner's with the audit in its `/join` request, and the record that marks
  a member removed takes the one that `/leave`, `/leave-lost/<id>` or
  `/remove` carries, as a drain's takes that of `/drain/<id>` or
  `/undrain/<id>`. Each is a line of the audit export (`cluster.init`,
  `cluster.join`, `cluster.leave`, `node.drain`, `node.drain.end`). A dry run
  writes nothing and asks for no change: `init` prints the plan, `join` checks
  the token and makes a TLS handshake with its member without presenting it,
  `leave` prints the shards its daemon reports, and `node drain` those it
  would move.

## 7. Transport

HTTP/2 over TLS 1.3 with mutual authentication, on the `--listen` address
of `kronik cluster init` or `kronik cluster join` (default `0.0.0.0:7480`).
Each member's certificate is signed by the cluster CA and carries its
member id as the serial number; a peer is the member its certificate names,
whatever its messages say. Only `/join` is served without a client
certificate, and it needs a valid token; any other path refuses such a
client with 401 from the request's headers, before reading its body.

The listener waits for a slot before `accept`, so the port's share of the
open-file limit includes handshakes (#1742). After TLS, at most half the
slots can be held by clients without certificates. TCP, TLS and HTTP/2
each have 3 s to finish the handshake. A TCP handshake without an answer
after a second is raced by another one from a new socket, on another
source port, and the first to finish is used (ADR 0172, amendment
2026-12-20, #2125); a follower's gateway hop to the leader opens its
connection the same way. A connection with no open stream times
out in 3 s; that deadline does not cut short a `/run` waiting for a turn
(ADR 0173). A member reconnects a closed idle link before sending its
next frame. Each connection allows 16 concurrent requests (#1417). A
`/join` body has 10 s to arrive and a 32 KiB limit, checked before the
join handler runs. A client without a certificate gets only the default
HTTP/2 receive windows, not the larger windows for log records.

Forwards to `/gateway/<s>`, `/api/<s>` and `/records/<s>` share one
connection per destination member. Waiting for one of its 16 streams
counts against the request deadline. Losing leadership cancels that
stream, not other shards' requests. A closed connection is replaced
before dispatch; a lost answer never triggers a transport retry.
Each snapshot or blob transfer uses a separate connection for its
successive 4 MiB chunks ([ADR 0230](../adr/0230-cluster-request-connections.md)).

Raft messages travel in batches (`POST /raft`), one connection per pair
of members. The receiver accepts only version 1 of the Raft frame. A
frame is cut by bytes under the `/raft` body limit (the log's 128 MiB
record limit plus 1 MiB of framing), so one entry of that size replicates
and a rejoining member's backlog is not refused as one frame. A message
that alone exceeds the limit is sent by itself, so a size refusal of that
message does not cost other groups their heartbeats.
A group's append holds at most 8 MiB of entries unless it holds one: an
entry that would take the entries before it past that starts the next
append, so a record of 128 MiB goes alone and stays under the limit
(#1413). That entry is not copied from the log for the append it does not
fit, and the leader's cursor for the follower stays after the entries the
append holds, so the follower's success is followed by the entries after
them, not by an append past its log that it refuses (#1541). A `TimeoutNow` goes in a frame of its own (§2, #1416).
The answer of `/records/<s>`, a page of a shard's log for the events of
another member's shard, has the same limit, since the page may be one such
record (#1516). A larger answer is `PAYLOAD_TOO_LARGE`, not `NOT_LEADER`,
and a webhook of that source waits at the record instead of asking for it
again. The other member paths
stay at 64 MiB. They
are `/status`, `/code/<hash>`, `/keystore`, `/secrets`, `/tokens`,
`/blob/<name>`, `/snapshots/<s>` and `/snapshot` (§5), and those of the
shards (§8).
The member paths' other Protobuf messages, outside the log schema, have no
version. Bytes that v0.6.5 encoded hold their tags and types: a test decodes
each one in `crates/kronik-cluster/tests/fixtures/v0.6.5/` and encodes it
back, so a renumbered tag or a changed type fails it, and a field added since
decodes as its default from a v0.6.5 member (#2048).

## 8. Shards

ADR 0171 records the decisions; this is how they run.

1. **Shard map.** `kronik cluster init --shards N` fixes N for the cluster's
   life and writes it to shard 0's log (`ClusterShards`). N is from 1 to
   4096; a record outside that range does not decode. An actor's shard is
   the first 8 bytes of BLAKE3(`kind/key`), little endian, modulo N. The
   actors a single node already had when it became the first member stay on
   shard 0 with their state and history, listed in shard 0's log at init
   (`ClusterPinned`). Shard 0's group is the metadata group: its log carries
   the members, the map, the configuration and the barriers.
2. **Groups.** Every member replicates every shard; shard `s > 0` keeps its
   data in `<data>/shards/<s>/`, a data directory of its own, and its Raft
   state in `<data>/cluster/shard-<s>.state`. Each group's leader keeps its
   membership in step with the member book (§6), one change at a time. A
   shard's preferred leader is the `s mod n`-th voter, or a stand-in while
   that one leaves or is drained (item 14); a leader whose preferred
   successor is active and has every committed entry hands the shard over, at
   most one move a second, so leaderships spread over members. Shard 0 is
   never moved this way. A voter that was asked and did not take a shard over
   is passed over for ten seconds, since each try holds the shard's appends.
   A shard that commits a record a second or more stays where it is while
   its preferred leader would carry more with it, and the most loaded
   member hands such a shard to a less loaded voter: a shard's load is the
   records it committed in the last minute (ADR 0206).
3. **A node per led shard.** A supervisor per shard waits until the member
   leads it with its log caught up, attaches the node's writer to the group
   (as phase A does for shard 0) and starts a `kronik_sched::Node` on the
   shard's directory (`start_shard`: its own blob store, `shards/<s>/blobs`,
   its own snapshots and retention, and no keystore, secret store or foreign
   actors of its own: items 9, 11 and 12). While it leads the shard its node
   owns the shard's files; otherwise the copying of §5 does. The nodes of a
   process share one Wasm engine, code store and set of turn permits. A node
   runs on a scoped environment (`kronik_cluster::scope`): when the member
   loses the shard, the group stops, the scope drops every task the node
   started, fails its later file operations and blocking jobs, and waits
   for those already running, and the group opens again from disk as a
   follower. If `start_shard` fails while the member still leads, it follows
   that shard until the member restarts. It still votes and replicates but
   neither starts an election nor accepts a leadership transfer (ADR 0204).
   A refusal of the shard's engine is the exception (item 15).
   The member's other shards keep running. Turn ids of shards above 0 are
   `<branch>:<shard>:<lsn>`; shard 0's stay `<branch>:<lsn>`.
4. **Routing.** Shard 0's gateway matches the route and computes the
   actor's shard; a request for another shard's actor goes to the local
   node of that shard, or over the cluster port (`/gateway/<s>`) to the
   member that leads it. Either way its body gets the kind's body phase
   (M25 §6.2, #1327): the local node's gateway reads it as it arrives; for
   another member, shard 0's gateway reads it whole first, up to the kind's
   upload size and at most 63 MiB (the cluster port's 64 MiB less the
   request's head), under the upload's idle timeout and pace. The response
   comes back whole over the port, which reads at most 64 MiB of an answer.
   The shard's leader replaces a response that would not fit, such as a
   blob of the upload size that the actor returns, with a small 413
   `PAYLOAD_TOO_LARGE` that names the turn, without reading the blob or
   encoding the response, also when an `Idempotency-Key` replays it. An
   answer to `/gateway/<s>`, `/api/<s>` or `/resend/<s>` that shard 0
   cannot read is that code as well, not `NOT_LEADER`: the leader did what
   was asked, and asking again gets the same answer (#1647). Followers of shard 0 forward their gateway to its
   leader (§5). WebSocket and SSE connections are shard 0's gateway's
   (item 10). The leader of shard 0 serves the API. It sends reads of
   another shard's actor (state, history, timers), turn or trace to that
   shard's leader (`/api/<s>`). Such a read whose node stops under it, as
   the member loses the shard (item 3), answers `NOT_LEADER` rather than
   the `INTERNAL` of a file operation the stop failed (#2127). A trace
   shows the causal tree in the requested turn's shard, with that shard's
   turn ids. It does not join trees across shards. Other requests act
   through shard 0's node, and
   `kronik send` reaches any actor (item 6). The lists
   ask every shard ([ADR 0176](../adr/0176-lists-ask-every-shard.md)):
   `GET /v1/actors` merges each shard's page after the same `kind/key`;
   `GET /v1/dead-letters` lists shard 0's dead letters, then shard 1's,
   and so on. `from` starts at or after the given shard and LSN, while
   `after` continues strictly after the previous page's last id.
   Reads of an actor, a turn, a trace or a page of dead letters on another
   member carry shard 0's full scrub inventory. Shard 0 checks the encoded size of
   `/api/<s>` before sending it. A request over 64 MiB, counting names and
   framing as well as values, gets `PAYLOAD_TOO_LARGE` (#1740). The shard's
   node keeps the output matcher it builds from that inventory while the
   names and values it is sent are the same
   ([ADR 0214](../adr/0214-a-shard-keeps-the-matcher-of-the-inventory-it-is-sent.md)).
   A resend goes to the dead letter's shard (`/resend/<s>`), audited on
   shard 0. An operator's send to another shard's actor and a resend
   there carry the name of the caller's token, which that shard's leader
   looks up in its member's copy of the token store (§5) before it queues
   the turn, and again when the turn starts and commits: a revoked token
   is `UNAUTHENTICATED`, before any turn ran. A name the copy lacks waits
   for the sender's commit of shard 0; the API socket's caller is that
   node's local operator, and shard 0 checks the caller's own lease before
   each try ([ADR 0186](../adr/0186-a-shard-checks-a-forwarded-operators-token.md),
   #1717). Both also carry the term in which the sender leads shard 0, and a
   receiver that knows a later term answers `NOT_LEADER` before it queues
   the turn (#1995). Each shard `s > 0` is the event source `actor-<s>`: its leader
   reads its records (`/records/<s>`), and shard 0's API makes the events
   with its own keys and secrets. A page of events without a `source` is
   the first source's, in order, that has anything at the cursor, and the
   stream (`events tail`) follows them all; a source read up to the commit
   index this member knows for its shard is not asked again until that
   moves. A webhook has a stream of each source, with its own cursor, on
   the leader of shard 0, that reads the same records (#1392). Every request to a shard's leader (`/gateway/<s>`, `/api/<s>`,
   `/run/<s>`, `/resend/<s>`, `/records/<s>`, `/privacy/<s>`, `/pace`,
   `/barrier`, `/secret`, `/connections`, `/foreign`)
   is bound to that leader as §5 describes; a request for another shard's
   gateway waits for its answer up to the gateway timeout, as one for this
   member's own shards does, and inputs for another shard's actors
   (`/run/<s>`) and resends (`/resend/<s>`) wait for their turns with no
   answer timeout of their own (items 6 and 7). Their connection is pinged
   every 5 s instead, so one that stops answering is given up within 10 s
   (ADR 0173).
5. **Configuration epochs.** Configuration is written on shard 0, as on a
   single node. The member book collects shard 0's committed configuration
   records (`Deployment`, `Grant`, `Limits`, `Policy`, `ForeignActor`,
   `SimulatorConfig`, `SecretLink`, the built-in `SecretVersion`s that are
   epochs, item 9, and `PrivacyMode` and `Erasure`, item 12). Each carries an
   epoch of at least 1, since a shard's own epoch starts at 0; one with 0
   does not decode (#1443). The leader of
   every other shard copies each record it lacks into its own log, in order,
   under its turn gate's switch lock (`Node::copy_config`), and reports the
   LSN of each epoch its log holds to the leader of shard 0. It compiles a
   copied deployment's code off its async workers, so that the member's Raft
   groups go on answering their leaders meanwhile (#1993). Once every shard
   holds an epoch, that leader writes
   `ClusterBarrier{epoch, source_lsn, lsns}` on shard 0. The book then drops
   the records of that epoch and before, which no shard copies again, and
   keeps the latest deployment of each kind for the routes a follower's
   gateway checks (§5), so the `members` file and shard 0's snapshot listing
   do not grow with the configuration history (#2039). A shard behind the
   barrier is not copied to from the book: its own group has those records,
   in its log or a snapshot. A node of a cluster
   of several shards starts a turn only when its epoch is the committed barrier's, so no turn anywhere starts with
   the new configuration while another shard can still start one with the old.
   Turns in progress finish under the epoch they began with, as during a
   deploy on one node. A request that changes the configuration answers once
   its barrier has committed (at most 10 s later, while a shard has no
   leader), so the change is in force everywhere when the command returns.
6. **Messages between shards.** A message to an actor on another shard
   stays in the sender's mailbox. Each destination shard has one outbox.
   A send wakes it without waiting for space: one pending wakeup covers
   any number of commits. The outbox reads the mailbox in release order,
   one batch (at most 256 messages) at a time, and waits for the answer
   before reading the next. No message bodies queue behind that batch,
   even on restart: startup reads only the destinations of remote messages
   and wakes their outboxes (#2262). The destination's leader (`/run/<s>`)
   deduplicates on the message id (`deliveries`,
   as within a node), takes the actor's messages in order and answers once
   the turn that took each one has committed. The sender then writes
   `OutboxDelivered`, which removes the rows and their pins. The sender's
   charge lasts until its next turn, as a delivery on this shard does
   (ADR 0119). A crash on either side, a lost answer or a leader change
   leaves the rows; they go again and are answered as delivered. The
   receiver keeps each such receipt across compaction and restart. It
   cannot tell when the sender has recorded `OutboxDelivered` (#2259).
   The cluster port reads at most 64 MiB of a `/run` body (§7), so a batch
   holds at most 16 MiB of messages unless it holds one: a message that
   would take the messages before it past that starts the next batch
   (#1646). A message that alone is larger than the port takes is not
   sent. The member answers `PAYLOAD_TOO_LARGE`, and the outbox treats that
   as a refusal by the receiving shard, such as a kind it does not have: it
   logs the message as refused and keeps its row, which the sender's next
   start sends again, and the messages behind it go. An answer to a batch
   that the port does not read is `PAYLOAD_TOO_LARGE` too, and is taken
   the same way: the rows stay, and the next start's resend is answered as
   delivered (#1647). Messages
   carry the sender's logical time, and the receiver's turn does not go
   below it (I15). The blobs a message, a call
   or a call's answer references are brought into the receiving node's
   store before it runs the input or records the answer: from another store
   of the member, or else from the member that sent it, leased until the
   records that reference them commit (ADR 0175).
7. **Calls between shards.** A `call` to an actor on another shard is an
   RPC to that shard's leader, which runs the callee's turn, or answers the
   recorded outcome of the call's message id. It waits for the callee's
   turn as a call on its own shard does, however long the turn queues,
   until the call's effect timeout. Unreachable or leaderless shards are
   retried until then. An answer that the cluster port does not read is
   `PAYLOAD_TOO_LARGE`, which is not retried (#1647).
   If the caller fails after a timeout, its leader asks the callee's
   leader for the decision by call ID, also after restart. An unavailable
   shard leaves the compensation held. A committed call releases it once;
   a failed call or a durable decision not to run it drops it. The caller
   records the decision, not a turn for the other shard's actor (ADR 0225).
   On startup the caller looks up unresolved compensations by index.
   Later passes pick up only new releases, including those for older
   calls that timed out. Only remote compensations stay on the retry
   list. A dead letter stays there until a resend succeeds, even if the
   caller was offline when it succeeded.

   `GET /v1/orphans` lists the callers' orphans across the shards.
   A compensation stays `pending` until its outcome reaches the caller.
   A failed one shows as `dead_letter`; resend it on its own shard with
   `kronik dead-letters resend`. After success only `?all=true` shows
   the orphan, with `done` and the actual compensation or resend turn ID.
8. **Rate limits.** With several shards, a grant's `--rate` is paced by the
   leader of shard 0 for the whole cluster (`/pace`). Its limiter starts
   full in each term it leads; its sliding bound has a 250 ms margin, and a
   member whose admission spent longer than that on the network asks again
   instead of sending, so no window of the period holds more than N sends.
9. **Secrets** ([ADR 0178](../adr/0178-secrets-in-a-cluster-of-several-shards.md)).
   Shard 0's node holds the secrets and is the only one that asks the secret
   backends. With several shards, a built-in version that `secret set` or
   `secret delete` writes is a configuration epoch (`SecretVersion.epoch`),
   copied to every shard by item 5 as a `SecretLink` is. A turn on another
   shard uses the version its epoch names: the value is in the member's copy
   of shard 0's store (§5), checked against the record's hash. The values
   of external backends, versions that are not epochs, and a version that
   this member's copy lacks are asked of shard 0's leader (`/secret`), which
   answers for the asking turn's epoch, until `[secrets] fetch_timeout`. A
   turn's record, messages and calls are scrubbed with the values it used
   before they leave its node; a turn run again scrubs with the versions its
   records name.
10. **Connections** ([ADR 0180](../adr/0180-connections-and-foreign-calls-in-a-cluster.md)).
   The hub of shard 0's node holds every WebSocket and SSE connection; the
   open's turn, the row and every input are the owner's shard's. A
   connection's inputs go to the shard's leader in order (`/run/<s>`), each
   until it is answered, and the shard runs each once: a frame by its incoming
   seq, the close by the row. A committed turn's frames and closes go to the
   hub with the LSN of their record (`/connections`), which takes a record once
   per connection; a delivery that failed, and a new leader of the shard, make
   the node ask the hub what it has and send the rest from its log. A
   `send-now` is sent once, and a lost answer is an unknown outcome (I17). The
   hub's session names its process: the node closes what a new gateway does
   not hold, with the cause `restart`, before that gateway's connections open.
   `GET /v1/connections` merges every shard's page after the same id.
11. **Foreign actors** run on the member that leads shard 0 (ADR 0180). Calls
   from the other shards' actors go there (`/foreign`), until the call's
   effect timeout. Between members the encoded request and answer must
   each fit in 64 MiB, including headers and protobuf framing. The caller
   checks the request before sending it. If the answer is too large,
   shard 0 sends only the `too-large` error. A caller that receives an
   oversized answer from an older member records the same `too_large`
   effect status (#1741). The sandbox has already run in either case.
12. **Privacy and erasure** ([ADR 0181](../adr/0181-privacy-mode-and-erasure-in-a-cluster.md)).
   The keystore is shard 0's; the nodes of other shards read their member's
   copy of it (§5) and seal only under keys that shard 0's leader has granted
   them (`/privacy/0`). The leader makes the key, commits `ClusterMeta{keys}`
   so that a majority has it, and answers with that entry's LSN, which the
   asking member waits for. It grants nothing to a shard whose epoch is older
   than the subject's erasure. Messages, calls and answers between shards
   carry their sender's commit of shard 0, which a receiver that lacks a key
   waits for, and their sender's newest erasure epoch, which is their
   provenance (ADR 0123). `PrivacyMode` and `Erasure` are copied by item 5
   under the node's erasure fence; each node then scrubs its shard and takes
   the snapshot that follows. An erasure is checked on every shard first.
   `kronik privacy status` and `reseal` ask every shard (`/privacy/<s>`). A
   node of a shard above 0 starts once shard 0's leader has confirmed that the
   member's copy has every key granted.
13. **`kronik cluster leave`** marks the member removed on shard 0. The
    member hands each shard it leads to an active voter that has every
    committed entry and is staying in the cluster, if possible one that is
    not drained. If none can take over, the leader keeps changing membership
    one member at a time.
    It never hands over to another departing voter (#1827), and removes
    one only with a majority ready in the next configuration. Even as the
    sole voter it adds learners from the book and promotes a learner
    that has caught up (#1739). Only a new leader can remove the
    departing leader from the group. The command waits for
    that removal to commit on every shard (#1540). Once the member is out
    of a group it stops hearing its leader, so each poll asks the remaining
    members for `/status` in parallel (#1738). Each member answers once for
    all its shards. Only a shard's own leader in the highest term seen for
    that shard can confirm the removal. Its configuration must include the
    leader as a voter, omit the departing member from both lists and have
    a configuration index no higher than its commit index. A missing
    answer, an empty group or a follower's older copy on the leader of
    shard 0 cannot confirm a removal. Each poll starts with every shard
    unconfirmed. A learner may stop hearing shard 0 before it learns of its
    own retirement. A committed `/remove` reply or shard 0's leader
    reporting the id `REMOVED` also lets it begin handover; neither
    substitutes for the per-shard checks.
14. **`kronik node drain`** ([ADR 0201](../adr/0201-drain-a-member-for-maintenance.md))
    moves the leaderships off a member that comes back with the same id. The
    drained member goes on voting and replicating. Once a second it hands
    each shard it leads to an active voter that has every committed entry and
    neither leaves nor is drained, shard 0 last. The shards that prefer it as
    their leader are shared among the voters that stay, by shard id, until
    the drain ends. It declines a shard from a member that stays, which has
    not read the drain yet. The command is refused when a shard would have
    nobody to take it over. It succeeds after two rounds of `/status` in a row
    in which no member sees the drained one lead, every member that answers
    has read the drain and every shard has a leader.

15. **Engines** ([ADR 0203](../adr/0203-each-shard-admits-an-engine-on-its-own-check.md)).
    A shard's node starts on a log that another engine wrote only with the
    passing report of that shard's own check, in the shard's directory, and
    then appends `EngineUpgrade` to the shard's log before its first turn
    (M6 §7). Shard 0's refusal stops the member. Above shard 0 the member
    gives the shard up, stays out of its group for five seconds and follows
    it again, and asks again each time it leads it. `kronik upgrade check`
    replays every shard's log on its own, in continuous mode: an input from
    another shard starts from its recording, a call to another shard gets
    its recorded answer, and nothing is delivered to another shard, whose
    own check replays it.

### Off-host recovery after loss of every member disk

With multiple shards, `[ship]` must name the same fresh prefix on every
member. Before claiming that prefix with `cluster.json`, shard 0's leader
waits for its in-memory membership book to cover the committed log. It
takes the pinned actors from that book, not the `members` file, whose
save can lag behind routing.

Each shard's leader ships its committed prefix and dependencies, and its
successor publishes in a separate term directory. `cluster status` reports
off-host coverage by shard. The scalar `ship` in `GET /v1/health` and
`kronik_ship_behind_seconds` on shard 0 are not cluster coverage.

`restore` uses the independently kept master key and the bucket, never a
member directory. It closes the shipped positions under the dependencies
of ADR 0217. An unreceived message goes again from its sender; an unsafe
request in its causal tree with no surviving result gets `outcome-unknown`
even if this would have been the first attempt. A cut before a required
base or erasure is not a recovery point. Bootstrap a new cluster over the
restored histories with `cluster init`, not a restart of any lost voter.
See [ADR 0233](../adr/0233-off-host-cluster-recovery.md).

## 9. Not covered yet

- `cluster init --shards N` with N above 1 refuses a node whose retention
  has deleted the start of its log: the other shards' configuration and the
  actors to keep on shard 0 are read from it (ADR 0179).
- A follower's copies of a subject's blobs written while privacy mode was
  `off` stay plain after `kronik privacy reseal`, which reseals the
  leader's store; `privacy reseal` on a new leader reseals them. Blobs that
  only a follower still holds are collected once it leads the shard.
- A shard that can no longer delete a subject's rows when it copies the
  erasure (`ERASURE_BLOCKED`, checked before on every shard) holds the
  barrier until it can, with an error in its leader's log. While shard 0 has
  no leader, a turn that needs a key its shard has not used in this term
  waits, and a shard above 0 that changed leaders does not start (ADR 0181).
- With more than one shard, [deployment watches](m11-watch.md) are
  refused with `NOT_IMPLEMENTED` (#2235).
- A send or resend that another shard runs is checked there against the
  caller's token only (ADR 0186): a browser session's logout and a fleet
  binding are checked by shard 0 before each try, not by that shard. A
  member that has not written a token's revocation yet, outside the
  majority that the revocation waited for, accepts the token until it
  has. Likewise a member that has not heard of shard 0's new term yet still
  runs a request of the former leader (#1995).
- A fleet enrollment does not follow shard 0: its client key and bearer stay
  on the member that enrolled, and the next leader needs an enrollment of its
  own (ADR 0105, amendment 2026-12-18).
- A request for an actor whose shard another member leads carries its body
  whole over the cluster port: the leader of shard 0 holds it in memory,
  and a body over 63 MiB is `PAYLOAD_TOO_LARGE` whatever the kind's upload
  size (#1327). Streaming it to that member is not built.
- With more than one shard, `kronik fork create` and `kronik propose`
  save consistent [cuts](../adr/0217-cluster-replay-windows.md) and
  [distribute replay](../adr/0218-distributed-cluster-replay.md). A
  [single diff](m3-fork.md#4-comparison) groups changes across shards and
  evaluates policy once. `kronik promote` checks every shard, even when
  shard 0 is idle. See [ADR 0220](../adr/0220-cluster-proposals.md).
  Saved shard-0-only proposals keep their warnings and cannot switch a
  cluster. Rollback by replay stages the replayed state on each shard and
  records the decision on shard 0 ([ADR 0234](../adr/0234-cluster-rebase.md)).
- An older multi-shard installation's `[ship]` covered shard 0 alone
  (#1185). A legacy bucket without the other shards cannot restore them.
- Clients of WebSocket and SSE connections connect to the member that leads
  shard 0: a follower's gateway forwards neither upgrades nor streams, and a
  change of that leader closes every connection. A foreign actor's `/data`
  stays on the member that ran it.
- An engine change is admitted shard by shard (item 15), and `kronik
  upgrade roll` changes the members one at a time, with health checks and a
  rollback (M19, #2003, ADR 0212). Members do not tell each other their
  engines, so a leader can hand a shard to a member that refuses it, and
  `kronik cluster status` does not show a shard whose leader refuses it.
- Placing the votes does not limit storage to the voters: every member
  still replicates every shard.
- The simulator runs Raft groups (`kronik-sim/tests/cluster.rs`), the
  shards' nodes with their outboxes and barrier (`tests/shards.rs`) and the
  connections of every shard (`tests/shard_connections.rs`) separately: 16,
  8 and 8 seeds in `cargo test`, 200 of each in `scripts/ci.sh dst` and
  1,000 in the `nightly` workflow's `cluster-sim` job
  (`scripts/cluster-sim.sh`; ADR 0168, amendment 2026-12-08, #1195); the
  whole member runtime is tested on real machines, and its copy of the secret
  store also by `kronik/tests/cluster_secrets.rs`, with three members on one.
  The checks of `scripts/cluster-*.py` repeat in the `cluster` job of the
  `nightly` workflow, each against a cluster of its own of three members in
  containers on one runner (`scripts/cluster-docker.py`); the run's `cluster`
  artifact keeps each script's output and every member's journal. On real
  machines they run by hand, and so does `scripts/cluster-m16.py`, which
  checks the brief's criteria that the others do not (§10).
- `scripts/verify-cluster-migration.py`, in `scripts/ci.sh ts`, makes the
  data that the published v0.1.0 binary wrote into member 1 of three on one
  machine, with 16 shards. The released log stays an unchanged prefix of
  shard 0's, its turns read the same under their ids on member 1 and on the
  member that leads shard 0 after it, and its actors stay on shard 0 (#2005).
  It passed with a release build of d2927f44 (v0.7.0-dev) on 2026-12-19.
  Accepting the criterion is the maintainers' decision.

## 10. On three VPSs

The brief's eight criteria were checked on 2026-12-20 with a release build of
42f2a162 (v0.7.0-dev, engine `kronik-0.7.0-dev+wasmtime-50.0.5`) on three
VPSs (#2009). Each VPS has 4 vCPUs and 8 GB, one runs Ubuntu 26.04 and two
Debian 13, and each ran one member in a Debian 13 container with systemd, the
root service, a network namespace of its own and its data on the VPS's disk:
other work used the VPSs' own service meanwhile. The VPSs reach each other in
about 1 ms over a private network, and the machine that ran the scripts
reached them in about 25 ms. Each run got a cluster of 16 shards of its own,
formed as the operations guide's "A cluster" says, with the guests, limits and
grants of `scripts/cluster-docker.py`.

| Criterion | Check | Result |
| --- | --- | --- |
| Three nodes form a cluster; actors over the shards | `cluster-m16.py`, `distribution` | Twice: the shards led 6, 5 and 5 by the members; 48 counters on all 16 shards, at least 12 on each member's |
| A node killed under load: nothing acknowledged lost; turns in progress resumed from the replicated `TurnBegin` | `cluster-m16.py`, `failover`; `cluster-failover.py`, `cluster-retention.py`, `cluster-privacy.py`, `cluster-secrets.py`, `cluster-connections.py` | Twice: forwards at 20/s while a member that led five shards and then the leader of shard 0 were killed and kept down for 20 s, 1,346 and 1,441 forwards, each answered once and each sender's and receiver's counter right. The three fetches held in progress at each kill (12 in all) each arrived again from another member with the same `idempotency-key`, and each ran in one turn. The other scripts passed |
| Messages between shards exactly once when the leader changes in a delivery | the same forwards; `cluster-partition.py`; `cluster-slow-call.py` | Exactly once in every run. The partition test ran four times with 2,000 forwards: in the first, one attempt of 2,503 waited 3.05 s, over its 3 s bound, for a `NOT_LEADER` that the new leader of shard 0 gave for shard 8, whose leader had not changed (a connection that never opened, below); the others' longest waits were 1.03, 1.13 and 1.76 s |
| Two kinds switched at one epoch | `cluster-m16.py`, `epoch` | Four promotes of `counter` and `notes` under load on 14 to 16 shards each: the last turn of the old code of either kind began 125, 419, 275 and 396 ms before the first of the new |
| Logical time with a leader 30 s behind | `cluster-m16.py`, `clock` | One member's clock 30.2 s behind while it led all 16 shards, then 29.8 s ahead and drained: 2,546 forwards and 5,188 turns, no actor's logical time back, no receipt before its sending |
| `--rate 2/s` across three nodes | `cluster-m16.py`, `rate` | Twice: 30 fetches from counters on every member's shards arrived from all three, at most 2 in any 1 s, 1.61 a second |
| Partitions, clock jumps and broken disks on real VMs | `cluster-partition.py`; `clock`; `disk`; after `failover`, `clock` and `disk`, the logs | Above, and: writes failed for 35 s on the disk of the member that led shard 0 and five more; it stopped with "fatal storage failure", was repaired with fsck and caught up; 1,100 forwards exactly once. Every member's copies of every shard's log matched at the 4,481, 4,787, 13,866 and 3,645 LSNs that they shared. The simulator's half runs in CI (§9) |
| A v0.1 node becomes a member, its history unchanged | `verify-cluster-migration.py` (#2005) | Passed with the same build, on one machine as the script does |

`cluster-lists.py` and `cluster-leave.py` passed as well. The partition
test's slow wait was a connection that never opened (#2125). Each container's
connections left its VPS with the VPS's Tailscale address and their own
source port, and a connection on the port where Tailscale's daemon serves its
peer API had its SYN-ACK answered with a reset before it reached the member,
retransmissions included, until the 3 s connect timeout. About one
connection in 28,000 gets that port. Since ADR 0172's amendment of
2026-12-20, a handshake without an answer after a second is raced from a new
socket. On the same VPSs, with each member's ephemeral ports narrowed around
that port, four partition runs met it six times and had longest waits of
1.09 to 1.79 s. Not covered: the
members ran in containers, not as the VPSs' own service; nothing measured
throughput (M32); and no diagnosis yet explains a `kronik propose` that, in
development on one machine with the
short retention of `cluster-docker.py`, stopped following its proposal with
`SECRET_UNAVAILABLE` while the proposal ran on (`cluster-m16.py` follows it
again with `kronik proposal wait`). Accepting M16 is the maintainers'
decision.

The release build of v0.7.0 (engine `kronik-0.7.0+wasmtime-50.0.5`) passed
the checks again on three VPSs on 2026-12-21 and 2026-12-22 (#2406):
`cluster-m16.py`'s default checks, `clock` and `disk`, and
`cluster-partition.py`, `cluster-slow-call.py`, `cluster-failover.py`,
`cluster-lists.py`, `cluster-secrets.py`, `cluster-connections.py`,
`cluster-retention.py`, `cluster-privacy.py` and `cluster-leave.py`. In
`rate`, 30 fetches arrived from all three members, at most 2 in any 1 s; in
`epoch`, the last turn of the old code began 431 and 195 ms before the first
of the new in its two switches. A drill of fleet credentials and webhooks ran
on the same cluster: the 167 events acknowledged before the leader of shard 0
was killed were sent again with the same IDs, the 15 pending deliveries
arrived from the new leader, with no gap, and revoked fleet credentials were
answered 401 by every member.
