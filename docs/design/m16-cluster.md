# M16 replicated log and membership

Status: design for M16; phase A (shard 0, §1–§7) is built. It builds on [m1-core](m1-core.md),
[m2-effects](m2-effects.md) and [m6-storage](m6-storage.md), and on the
build brief's M16 section. The decisions, with their alternatives, are
[ADR 0168](../adr/0168-raft-of-our-own-on-kroniks-log.md) (the Raft
implementation and the log as its log) and
[ADR 0169](../adr/0169-a-leader-runs-the-whole-node.md) (what a leader
runs, how a follower serves, and the order the brief's M16 is built in) and
[ADR 0170](../adr/0170-a-follower-fetches-what-its-entries-need.md) (code,
keys and secrets a follower fetches before it writes).

How this design upholds the invariants it touches:

| Invariant | How |
| --- | --- |
| I4 | The log stays the truth. A replica's `state.db` is derived from its own copy of the log, which holds the same entries at the same LSNs. |
| I14 | `TurnBegin` resolves only when a majority has fsynced it, so an effect never runs before a new leader could re-run its turn. |
| I15 | Logical time's high-water mark is in the log; a new leader starts from it, whatever its clock says. |
| I16 | The segment format is unchanged. Three record kinds are added (50–52); a single-node log never holds them. |

## 1. Groups

A cluster runs Raft groups. Each has a log in Kronik's segment format, and
its leader is the only replica that appends.

- **Shard groups**: shard 0 is the log a single node has always had
  (`<data>/branches/main/log`), so a v0.1 node is shard 0 and its turn ids
  stay valid. Shards above 0 are §8.
- **The cluster's own records**: the members, their addresses and labels
  (`ClusterMeta`) and the configurations (`ClusterConfig`). In phase A they
  are entries of shard 0's log, whose leader is the one member that changes
  anything (ADR 0169). A metadata group of its own comes with shards above
  0, when no shard's leader speaks for the whole cluster. A member keeps
  the members it has read from the log in `<data>/cluster/members`, with
  the LSN it covers.

Every member is a voter or a learner of every group, so a group has at most
as many replicas as the cluster has members; three members give the
brief's three replicas.

## 2. Raft

The core is `kronik-cluster::raft`: a pure state machine without I/O, clock
or entry bytes (ADR 0168). Pre-vote, check-quorum, leases on votes,
leadership transfer, learners and single-voter membership changes. A
replica persists its group's state file (`<data>/cluster/shard-0.state`:
term, vote, the runs of equal terms, the configurations, the compaction
base; checksummed), written to a temporary file, fsynced and renamed.

Entries are Kronik records. Their terms are not in the envelope: a leader's
first entry of its term is a `ClusterTerm` record, the core keeps the runs
of equal terms, and `raft.state` persists them before the entries they
describe, and a replica rebuilds them from the log when the file is
older. Entries a node wrote before it became a cluster have term 0.

`ClusterConfig` records carry the voters and learners of a group. A
configuration takes effect when a replica appends it.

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
leader's log disagrees. It never cuts a committed entry: that is
`STORAGE_CORRUPT`.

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
address, which forwards each request to the leader's gateway and answers
`NOT_LEADER` when no leader is known or the leader cannot be reached. The
API socket and the API's listener are the leader's alone;
`kronik cluster status` works on every member over the cluster port.

Some of what the log's entries need lives outside the log, so a follower
fetches it from the leader that sent the entries before it writes them
(ADR 0170). An entry is then never on a majority of logs without what a
new leader needs to run it:

- the code of a `Deployment` (`code/<hash>.wasm`, checked against its
  hash);
- the privacy keystore, up to the revision the leader stamps on every
  append (the keystore is outside the log so that erasure can destroy keys,
  I7); a follower installs the leader's backup as `kronik restore` does,
  which also carries erasures;
- the secret store after a `SecretVersion` or `SecretLink`, whose values are
  encrypted under the master key every member shares.

A follower's `state.db` is not kept current: a new leader replays the log
from its last snapshot as any start does.

## 6. Membership

- `kronik cluster init` makes a data directory, new or a single node's, the
  first member: a cluster id, member id 1, a cluster CA, the member's
  certificate, the token key, and a one-voter configuration for shard 0.
- `kronik cluster token` prints a join token: the cluster id, the issuing
  member's address, an expiry and the CA's SHA-256, with a keyed BLAKE3
  hash under the token key.
- `kronik cluster join <token>` dials the address in the token, checks the
  member's certificate against the token's CA hash, and presents the token.
  A follower answers with the leader's address. The leader gives the joiner
  the next member id, signs its certificate, records it (`ClusterMeta`),
  adds it as a learner and sends it the CA, the token key and the master
  key (only a `[keys] source = "file"` master key can be sent). When a
  learner has caught up, the leader promotes it to voter, one at a time.
- `kronik cluster status` prints what `GET /v1/cluster/status` answers.
- `kronik cluster leave` (not built yet) will hand the member's leadership
  to another, remove it from the configuration and mark it removed.

## 7. Transport

HTTP/2 over TLS 1.3 with mutual authentication, on `[cluster] listen`
(default `0.0.0.0:7480`). Each member's certificate is signed by the
cluster CA and carries its member id as the serial number; a peer is the
member its certificate names, whatever its messages say. Only `POST /join`
is served without a client certificate, and it needs a valid token. Raft
messages travel in batches (`POST /raft`), one connection per pair of
members. The other member paths are `/status`, `/code/<hash>`, `/keystore`
and `/secrets` (§5).

## 8. Shards (not built yet)

The brief distributes actors over 256 shards by a hash of `kind/key`, each a
Raft group whose leader runs its turns. That needs, beyond §1–§7: a node per
shard on its leader, routing of gateway and API requests to the shard of
their actor, the outbox and inbox between shards, the epoch barrier for
configuration, and cluster-wide rate limits. Shard 0 alone is the first step
(ADR 0169).

## 9. Not covered yet

- Snapshot install: a member catches up from the leader's log, so a member
  that joins, or comes back, after the leader's retention deleted segments
  it needs cannot catch up. Followers run no retention.
- Blobs, API tokens and the other stores outside the log are not
  replicated; a cluster does not serve blobs, and tokens are the leader's.
- `kronik cluster leave`, removing a member, and rootless members.
- Shards above 0 (§8), and with them the metadata group, cross-shard
  outboxes, the epoch barrier and cluster-wide rate limits (with one shard,
  one member runs every turn and the node's own limits are the cluster's).
- Cluster tests in the simulator (`kronik-sim`); the group's tests run
  three replicas in memory, and failover is tested on real machines.
