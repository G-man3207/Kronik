# M16 replicated log and membership

Status: design for M16, being built. It builds on [m1-core](m1-core.md),
[m2-effects](m2-effects.md) and [m6-storage](m6-storage.md), and on the
build brief's M16 section. The decisions, with their alternatives, are
[ADR 0168](../adr/0168-raft-of-our-own-on-kroniks-log.md) (the Raft
implementation and the log as its log) and
[ADR 0169](../adr/0169-a-leader-runs-the-whole-node.md) (what a leader
runs, how a follower serves, and the order the brief's M16 is built in).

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

- **Metadata group**: the members, their addresses and labels (`ClusterMeta`
  records). Its log is `<data>/cluster/meta/log`, branch `meta`.
- **Shard groups**: shard 0 is the log a single node has always had
  (`<data>/branches/main/log`), so a v0.1 node is shard 0 and its turn ids
  stay valid. Shards above 0 are §8.

Every member is a voter or a learner of every group, so a group has at most
as many replicas as the cluster has members; three members give the
brief's three replicas.

## 2. Raft

The core is `kronik-cluster::raft`: a pure state machine without I/O, clock
or entry bytes (ADR 0168). Pre-vote, check-quorum, leases on votes,
leadership transfer, learners and single-voter membership changes. A
replica persists `raft.state` (term, vote, the runs of equal terms, the
configurations, the compaction base) beside its log, written to a temporary
file, fsynced and renamed.

Entries are Kronik records. Their terms are not in the envelope: a leader's
first entry of its term is a `ClusterTerm` record, the core keeps the runs
of equal terms, and `raft.state` persists them before the entries they
describe. Entries a node wrote before it joined a cluster have term 0.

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

A follower replicates the groups and serves:

- its gateway, which forwards each request to the leader's gateway;
- `GET /v1/cluster/status` and `/healthz` on its own API; every other API
  request answers `NOT_LEADER` with the leader's address;
- an applier that keeps its `state.db` close to the commit index, so that a
  failover replays little.

## 6. Membership

- `kronik cluster init` makes a data directory, new or a single node's, the
  first member: a cluster id, member id 1, a cluster CA, the member's
  certificate, and one-voter configurations for both groups.
- `kronik cluster token` prints a join token: the cluster id, an expiry, the
  CA's SHA-256 and an HMAC under the cluster key.
- `kronik cluster join <address> --token <token>` dials the member at
  `<address>`, checks its certificate against the token's CA hash, and
  presents the token. The metadata leader gives it the next member id, signs
  its certificate, adds it as a learner to every group and sends it the CA,
  the cluster key and the master key. When a learner has caught up, the
  leader promotes it to voter, one at a time.
- `kronik cluster leave` hands the member's leaderships to others, removes
  it from every group and marks it removed in the metadata group.
- `kronik cluster status` prints what `GET /v1/cluster/status` answers.

## 7. Transport

HTTP/2 over TLS 1.3 with mutual authentication, on `[cluster] listen`
(default `0.0.0.0:7480`). Each member's certificate is signed by the
cluster CA and names its member id; a peer is the member its certificate
names, and a removed member is refused. Only `POST /join` is served without
a client certificate, and it needs a valid token. Raft messages travel in
batches (`POST /raft`), one connection per pair of members.

## 8. Shards (not built yet)

The brief distributes actors over 256 shards by a hash of `kind/key`, each a
Raft group whose leader runs its turns. That needs, beyond §1–§7: a node per
shard on its leader, routing of gateway and API requests to the shard of
their actor, the outbox and inbox between shards, the epoch barrier for
configuration, and cluster-wide rate limits. Shard 0 alone is the first step
(ADR 0169).

## 9. Not covered yet

- Log compaction under a follower: retention keeps every segment while the
  cluster runs, and a member that joins needs the whole log (no snapshot
  install yet).
- Secrets, the keystore and blobs written after a member joined are not
  replicated; a cluster runs without privacy mode, secrets and blobs until
  they are.
