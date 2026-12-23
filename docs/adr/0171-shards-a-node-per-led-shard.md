# 0171. Shards: a node per led shard, outboxes and an epoch barrier

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-11-30)
- **Date:** 2026-11-30, amended 2026-12-04 (what is still refused; snapshot
  install) and 2026-12-08 (reason and dry run of the membership commands,
  accepted by the maintainers)

## Context

The build brief's M16 spreads actors over shards (256 by default, by a hash
of `kind/key`), each a Raft group whose leader runs its turns. It also asks
for messages between shards that arrive exactly once across a leader change,
a deployment of several types that switches at one epoch on every shard,
logical time that does not go back under clock skew, a `--rate` held for the
whole cluster, and `kronik cluster leave`. Phase A (ADR 0169, 0170) made
shard 0 a replicated log whose leader runs the whole node. The invariants
of a node (the log is the truth, exactly-once turns, deterministic replay)
must hold per shard and across them.

## Decision

1. **Shard map.** `kronik cluster init --shards N` (default 256, fixed for
   the cluster's life) writes the count and the actors the node already has
   (`ClusterShards`, `ClusterPinned`) to shard 0's log. An actor's shard is
   the first 8 bytes of BLAKE3(`kind/key`), little endian, modulo N; a
   pinned actor stays on shard 0 with its history. A node made before shards
   has one shard and keeps everything it had.
2. **Placement.** Every member replicates every shard. Shard `s > 0` keeps
   its data in `<data>/shards/<s>/` and its Raft state in
   `<data>/cluster/shard-<s>.state`. Its preferred leader is the `s mod n`-th
   voter; a leader hands a shard to it once that member is caught up, at
   most one move a second. Shard 0 does not move by preference: the member
   that loses it restarts (ADR 0169).
3. **A node per led shard.** The member that leads shard `s > 0` runs a
   `kronik_sched::Node` on the shard's directory, with the group as its log
   writer, sharing the process's Wasm engine, code store and turn permits.
   It runs on a scoped environment: losing the shard stops the node as a
   crash would (its tasks are dropped, later file operations fail, running
   ones finish), and the group opens again from disk as a follower. The
   other shards keep running. Turn ids of these shards are
   `<branch>:<shard>:<lsn>`.
4. **Messages.** A message to an actor of another shard stays in the
   sender's mailbox until the receiving shard's leader answers that the turn
   that took it has committed, or that it had (the receiver deduplicates on
   the message id, as a node does for its own messages). The sender then
   writes `OutboxDelivered`, which deletes the row and its pin. The
   sender's charge lasts until its next turn (ADR 0119). A sender that
   restarts, or a new leader of the sender's shard, sends the rows again.
   The message carries the sender's logical time, which the receiver's
   turn does not go below.
5. **Calls and root inputs** to another shard's actor go to its leader at
   once. A call is retried until its effect timeout; a call already
   answered returns its recorded outcome. An operator message has no such
   deduplication: if it may have reached the leader, `kronik send` does
   not send it again (ADR 0173, amended for #1170 and #1237). A refusal
   before the turn was queued is not that case.
6. **Configuration.** Configuration is written on shard 0 as on a node.
   The leader of every other shard copies each configuration record from
   shard 0's committed log into its own, in order, under its turn gate's
   switch lock, and reports the LSN to the leader of shard 0, which writes
   `ClusterBarrier{epoch, lsns}` once every shard holds the epoch. A shard
   starts a turn only when its configuration epoch is the barrier's: no
   turn starts with a new epoch while another shard can still start one
   with the old. Turns in progress finish, as during a deploy on one node.
   The request that made the change answers once the barrier has
   committed, at most 10 s later.
7. **Rate limits.** With several shards, a grant's `--rate` is paced by the
   leader of shard 0 for the whole cluster: a node asks it for each send.
   Its limiter starts full in each term it leads, and the margin on its
   sliding bound is 250 ms; a member whose admission took longer than that
   on the network asks again instead of sending. A wait is cut at 5 s and
   asked again, inside the cluster port's request timeout. A rate change
   is not a restart: discard the old window and wait one interval at the
   new pace. This applies a lower rate immediately without making a raised
   rate wait on a superseded grant's floor. An unchanged rate keeps its
   window.
8. **Leaving.** `kronik cluster leave` marks the member removed on shard 0;
   it then hands over every shard it leads, and each shard's leader takes
   it out of the group.
9. **API.** The API is the leader of shard 0's. Reads of an actor of
   another shard (its state, history and timers) and of a turn of another
   shard go to that shard's leader, scrubbed of shard 0's secrets.
10. **Initial limits with several shards.** Unlike a `--shards 1` cluster,
    a cluster with several shards originally returned `NOT_IMPLEMENTED`
    for secrets, privacy mode, erasure and state rebases. Shards above 0
    had no blobs, foreign actors, snapshots or retention, and served no
    WebSocket or SSE connections. Each limit had an issue (#1069–#1078,
    listed in the design's §9). Secrets
    work since [ADR 0178](0178-secrets-in-a-cluster-of-several-shards.md)
    (#1069), and shards above 0 have snapshots and retention since
    [ADR 0179](0179-a-follower-copies-its-leaders-snapshots.md) (#1072).
    Connections and foreign calls reach their actors since
    [ADR 0180](0180-connections-and-foreign-calls-in-a-cluster.md) (#1075).
    Privacy mode and erasure work since
    [ADR 0181](0181-privacy-mode-and-erasure-in-a-cluster.md) (#1070).
    Shards above 0 have blob stores since
    [ADR 0175](0175-blobs-and-tokens-reach-a-majority.md) (#1073).
    [ADR 0234](0234-cluster-rebase.md) added state rebases across shards
    (#1071).

## Alternatives

- **One Raft group with a leader per actor range.** Fewer groups, but a
  leader change would move many actors at once and the log would no longer
  be one shard's truth.
- **Placing each shard on three members.** Less disk per member with many
  members; kept for later, since three to five members replicate
  everything anyway.
- **A two-phase commit for messages between shards.** The outbox reuses the
  node's own mailbox and dedup, needs no coordinator and survives the
  crash of either side.
- **A barrier that waits for every shard's turns in progress.** Stronger,
  but a long turn on one shard would hold every shard's new turns.
- **A token bucket per member, with the rate divided by the members.**
  Simple, but a member that is idle wastes its share, and a change of
  membership changes every share.

## Consequences

- The cluster tests in `kronik-sim` run three shards on simulated disks
  with crashes, torn and lost writes, failing fsyncs, lost and duplicated
  calls and ±30 s clock jumps (`tests/shards.rs`), next to the Raft tests
  (`tests/cluster.rs`). Their nodes' links do not pace: the limits of point 7
  have unit tests with a stepped clock (`crates/kronik/src/cluster.rs`,
  #1109), over all members' sends at once and one limit at a time.
- A shard's leadership change costs a node start: the replay from its last
  applied LSN.
- Every member holds every shard's data. Snapshot install and placement on
  fewer members come with M18's work on catch-up (the install exists since
  ADR 0179; the placement is M17's: amendment 2026-12-04).
- Lists in the API (actors, dead letters, events) and `kronik propose`
  originally covered only shard 0. ADR 0176 (#1074) extended the lists to
  every shard and [ADR 0220](0220-cluster-proposals.md) did the same for
  proposals.

## Amendment (2026-12-04): remaining limits with several shards

Of the limits in point 10, only the one on state rebases remained (#1071).
[ADR 0234](0234-cluster-rebase.md) lifted that restriction:
`kronik rollback --by-replay` now creates one proposal for all shards.
On promotion, each shard stages its own state and shard 0 records the
decision to switch.

The other features already worked: secrets (ADR 0178), privacy mode and
erasure (ADR 0181), snapshots and retention on every shard (ADR 0179),
connections and foreign calls (ADR 0180), and blobs on every shard
([ADR 0175](0175-blobs-and-tokens-reach-a-majority.md)). Foreign actors
still run only on the member that leads shard 0, and the other shards'
actors call them there (ADR 0180).

Snapshot install did not wait for M18: a follower fetches its leader's
snapshots and installs one when the leader's log starts after what it
needs ([ADR 0179](0179-a-follower-copies-its-leaders-snapshots.md),
#1072). Placement on fewer members is M17's (the design's §9); every member
still holds every shard's data.

## Amendment (2026-12-08): reason and dry run of the membership commands

Decided by the maintainers on 2026-12-08
([#1196](https://github.com/G-man3207/Kronik/issues/1196)).

I12 asks every mutation for a required reason and a dry run. `kronik cluster
init`, `join` and `leave` had neither, and nothing exempted them. The
exemption of `restore` and `upgrade check` (offline, no log record) does not
fit them: each ends in records of the cluster's log. They are also among the
least reversible commands: `init` fixes the shard count for the cluster's
life, and a member that leaves does not come back under its id.

Now:

1. `init`, `join` and `leave` require `--reason`. A missing or blank one
   fails with `REASON_REQUIRED` before anything is written or sent. They
   support `--dry-run`, which checks what the command would check, prints
   the plan and writes nothing:
   - `init`: the shard count, member 1's addresses, how many actors stay on
     shard 0, the files it would write and the records it would append.
   - `join`: the token's form and expiry, an empty data directory, the
     master key's path, and a TLS handshake with the token's address against
     the token's CA. It does not ask the leader to add the member, and the
     token stays unused.
   - `leave`: the shards that have the member and the ones it leads, which
     it would hand over first, as its daemon reports them.
2. `ClusterMember` gets `Audit audit = 6`: the reason, the wall time, and
   as the token id `unix:uid=<n>` of the user who ran the command, as for a
   caller of the local API socket. The record that adds a member and the
   one that marks it removed carry their own command's audit. `init` writes
   member 1's record, with its audit, to the node's log next to the shard
   map; until now member 1 was only in the `members` file, and `--shards 1`
   appended nothing. Adding a field is the compatible change (I16); a
   compatibility fixture shows that a record without it still decodes.
3. The audit export gives each such record a line, with the actions
   `cluster.init`, `cluster.join` and `cluster.leave`, so membership changes
   appear in `kronik audit` and the audit sinks. The other cluster records
   stay bookkeeping with no line of their own. `events.schema.json` and the
   table of M28's design get the new kind.
4. The CLI reference lists the three commands among the mutations.

This blocks the acceptance of M16. The alternatives were an ADR that
exempts the commands, rejected because the exemption would cover the
commands that need the guards most and break I12's promise to agents that
every mutation has both, and a dry run with no reason, rejected because
the history would still not say why a member was added or removed.
