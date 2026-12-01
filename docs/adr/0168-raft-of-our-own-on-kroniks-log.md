# 0168. A Raft of our own, on Kronik's own log

- **Status:** Accepted (decided under the maintainers' delegation of the
  cluster track, 2026-11-30)
- **Date:** 2026-11-30

## Context

M16 asks for the Raft library to be chosen in an ADR, "for example openraft
or raft-rs". The cluster has a metadata group and a group per shard, 256 by
default, so a member hosts hundreds of groups. Three constraints decide:

- **Determinism.** The daemon does its I/O through `Env`, and the simulator
  runs it on Kronik's own executor with virtual time (ADR 0004). Clippy
  forbids the clock, task spawning and sleeps outside `Env`.
- **The log.** Kronik's segment log is the truth (I4), with recovery,
  retention, shipping, forks and an exact format (I16). "Commit means that a
  majority has fsynced" should cost one fsync per replica, not two.
- **Dependencies.** `cargo deny` refuses duplicated crates and known
  advisories (ADR 0163).

## Decision

Kronik has its own Raft core, `kronik-cluster::raft`: a deterministic state
machine without I/O, clock or entry bytes, driven by ticks and messages. It
implements leader election with pre-vote and check-quorum, leases on votes,
log replication with pipelining and conflict hints, the commit rule for the
leader's own term with a first entry per term, leadership transfer,
learners and single-voter membership changes (proposed only after the
leader's first entry committed).

Kronik's segment log is the Raft log. An entry is a Kronik record at its
LSN; a follower writes the leader's envelopes byte for byte. Terms live in
`raft.state` as runs of equal terms, and every leader starts its term with a
`ClusterTerm` record. Nothing in the segment format changes.

Verification: a seeded simulation of groups of three and five replicas with
delays, loss, duplication, asymmetric partitions and crashes that lose
unsynced entries checks election safety, log matching and that a committed
entry never changes, after every step, and that every replica commits
everything once the faults stop. It runs about 3,400 seeds in a few
minutes; planted bugs (Figure 8's commit rule, votes without the up-to-date
check, a forgotten vote) each fail it.

## Alternatives

- **openraft.** Spawns its own tasks and reads its own clock through an
  async runtime trait with static methods, which neither `Env` nor the
  simulator provides; one `Raft` per group with its own timers and tasks
  for 257 groups; and its log store is a second log beside Kronik's, with a
  second fsync per entry.
- **raft-rs.** A state machine like ours and well proven, but its codec is
  rust-protobuf 2 (RUSTSEC-2024-0437) or prost 0.11 (a duplicate of the
  workspace's 0.14), and it brings slog. Its storage trait reads entries
  synchronously, while Kronik's log is read through `Env`.
- **A second log for Raft, applied into Kronik's.** Simpler to bolt on, but
  every entry is fsynced twice and the two logs must be kept consistent.

## Consequences

The consensus code is Kronik's to maintain, and its correctness rests on the
simulation and on the protocol being the paper's. The simulation runs in the
crate's tests; `KRONIK_RAFT_SEED` re-runs one seed. Multi-group batching,
snapshots and the network are the drivers' concern, not the core's.
Revisit if a library appears that runs on `Env` and on Kronik's log.
