# 0168. A Raft of our own, on Kronik's own log

- **Status:** Accepted (decided under the [maintainers' delegation of the
  cluster track](https://github.com/G-man3207/Kronik/wiki/Project-status#milestones),
  2026-11-30)
- **Date:** 2026-11-30, amended 2026-12-03 (the seeds and the planted bugs of
  the verification), 2026-12-05 (when a follower saves its state),
  2026-12-07 (a reseal's new envelopes), 2026-12-08 (membership changes in
  the simulation; the group simulation's seeds, a planted bug and failing
  fetches), 2026-12-09 (what a heartbeat commits; a reseal's old
  envelopes on their way), 2026-12-15 (the full fault grid), 2026-12-19
  (a transfer holds the writer's batch), 2026-12-21 (catch-up reads) and
  2026-12-22 (entry cache ownership)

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
everything once the faults stop. The crate's tests run 486 seeds each of
three and five replicas. Planted bugs (Figure 8's commit rule,
votes without the up-to-date check, a forgotten vote) each fail it, also in
the tests ([amendment](#amendment-2026-12-03-the-planted-bugs-run-with-the-tests)).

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

## Amendment 2026-12-03: the planted bugs run with the tests

The verification said that about 3,400 seeds ran. The tests ran 729, and the
planted bugs were checked once, by hand, with the first version of the core
(#1109). They are now behind `cfg(test)` in the core, and
`the_simulation_catches_planted_bugs` fails unless some seed of three replicas
breaks the property that each must break. The search originally stopped at
3,400 seeds:

| Planted bug | Broken property | First seed | Of the first 1,000 |
| --- | --- | --- | --- |
| Figure 8's commit rule | a committed entry changes | 454 | 2 |
| Votes without the up-to-date check | a committed entry changes | 1 | 517 |
| Votes without the up-to-date check | log matching | 137 | 28 |
| A forgotten vote (a second vote in a term) | election safety | 3 | 218 |

A run counts for the first property it breaks, so each check of the simulation
has a bug that only it reports first: without one of them, the test fails.

A vote that only a restart forgets is another bug, and the simulation hardly
finds it: 3 of 20,000 seeds of three replicas and none of 5,000 of five, since
the voter has to crash and come back between the votes for two candidates of
one term. `a_restarted_replica_keeps_its_vote` checks it directly.

A replica that leads without the committed entries that its followers have
compacted away, which only a planted bug makes, gets into an exchange of
appends and refusals that no heartbeat paces. The simulation fails at 1,000
packets in flight instead of running on; correct replicas reach about 300.

## Amendment 2026-12-05: a follower saves its state when an append changes it

The context asks that a commit "cost one fsync per replica, not two". A
follower did not meet it (#1189): the core marked its state changed for every
append with entries, so the driver rewrote `raft.state` (a temporary file, its
fsync, a rename and the directory's fsync) before it wrote and fsynced the
entries. An append changes the state only when it replaces a suffix, starts a
run or carries a configuration. The core now asks for a save in those cases
only, as a leader's reservation already did, and the entries of a run that the
state names cost a follower their own fsync and no other.

Measured on a cluster of one shard and three members (KVM guests with four
vCPUs, about 1 ms apart): for 500 turns sent one after another, a follower made
1,010 `fdatasync`, 508 `fsync` and 507 `rename` calls before the change, and
506, 5 and 4 after it. Traced by name over 500 more turns, the renames were 501
of `shard-0.state` and 5 of `members` before, and 4 of `members` after (the
book of #1175). A turn's median through the leader's gateway went from 5.7 to
6.1 ms down to 4.6 to 5.3 ms, in five runs that alternated the two builds on
the same cluster.

The mark on every append also did something that the code did not say. A crash
between the save of a state and the write of the entries it describes, or
between a truncation and the save of the state without the cut entries, leaves
a state that names runs and configurations past the end of its log. A start
dropped them from memory only: the file kept them until the next save, which a
follower's first append brought. Without that save, entries of an earlier term
that are written there start no run, and the start after them reads them under
the run that was lost. `Raft::new` now counts what it drops as a change, so the
driver saves the state again before it writes anything.

The simulation hardly finds a start that keeps such a state: its followers
cut, save and write in one step, so only a leader that lost what it had not
fsynced starts on one. With the mark where an append changes the state and none
at the start, 1 of 20,000 seeds of three replicas (3822; the tests run 486) and
none of 6,000 of five fails, on an append that names an entry with another
term. `a_state_saved_ahead_of_its_log_is_saved_again_before_entries_follow`
checks it directly, from a cut that was not followed by its save, and
`a_follower_persists_its_state_only_when_an_append_changes_it` checks which
appends save the state.

## Amendment 2026-12-07: a reseal's leader sends the new envelopes

A privacy reseal rewrites a closed segment in place (#1254). A follower
still stores the leader's envelopes byte for byte, and a committed entry's
LSN does not move, but the envelopes are the ones in the file after that
rewrite. The group's reader and entry cache drop that segment before the
reseal returns, so a follower that does not already have it is sent the
file. One that stored the old envelopes does not ask again.

## Amendment 2026-12-08: membership changes in the simulation

The verification promised a simulation of groups of three and five
replicas, and its groups never changed their membership (#1190). Their
leaders now also change it at random steps among the faults: a learner
added, a learner promoted, a voter removed or a learner removed, one at a
time, among the voters and spare replicas that start empty. A removed
replica keeps its log and can be added again. The same three checks run
after every step, and once the faults stop every member of the leader's
configuration commits everything. The tests originally ran 243 seeds of
three voters and two spares, and 243 of four voters and a spare; every kind
of change commits in some seed of each.

The simulation's leaders do not remove themselves, as the member's planner
never does (`next_membership` skips the leader; a member that leaves hands
its shards over first, ADR 0171). When they could, seed 8 of three voters
and two spares had no leader after the faults: a leader that removes
itself and loses its leadership before the change commits holds the
longest log, does not campaign, since it is no voter of its own latest
configuration, and refuses its vote to the voters it left, whose logs are
shorter. While they need its vote, as two voters always do, the group has
no leader. The core still accepts such a change, and
`membership_changes_one_voter_at_a_time` makes one without faults.

The two guards of a change (none while one is uncommitted, none before an
entry of the leader's term has committed) are planted bugs too. Ongaro's
counterexample to single-server changes without the second guard starts
from four voters, and none of 3,400 seeds of three voters and two spares
loses a committed entry to it, so the runs of both bugs start with four
voters and a spare.

| Planted bug | Broken property | First seed | Of the first 1,000 |
| --- | --- | --- | --- |
| A change while another is uncommitted | a committed entry changes | 8 | 25 |
| A change before the leader's first entry has committed | a committed entry changes | 325 | 1 |

Deleting the second guard failed neither simulation's first 243 seeds,
since its first failure was at seed 325, so the test
`a_leader_changes_the_membership_once_ready_and_one_change_at_a_time`
checks both guards directly: deleting either one fails it. Deleting the
first also fails both simulations.

`kronik cluster leave` (ADR 0171 point 8) is checked on real members by
`scripts/cluster-leave.py`, which the nightly `cluster` job runs: the member
that leads shard 0, and with it shards above 0, leaves under load on every
shard, no acknowledged increment is lost or applied twice, and the members
that stay replicate every shard. Its first runs found that the command did
not return, for that member as for one that led only shards above 0: a
member that shard 0 has taken out hears no leader of it, and its daemon
waited for one until the command gave up. It now asks the other members,
and `a_member_that_leaves_is_told_once_every_shard_took_it_out` leaves a
member of four shards in the crate tests.

## Amendment 2026-12-08: the group simulation's seeds, a planted bug and failing fetches

The simulation of Raft groups on simulated disks (`kronik-sim`'s
`tests/cluster.rs`, the group driver with its log, `raft.state` and torn
tails), like those of the shards' nodes (`tests/shards.rs`) and of their
connections (`tests/shard_connections.rs`), ran the same 16, 8 and 8 seeds
on every run, and nothing ran more (#1195). `KRONIK_SIM_SEEDS=A..B` now
gives each a range, and `scripts/cluster-sim.sh` splits one across
processes: `scripts/ci.sh dst` runs seeds 0..200 of each, and the
`nightly` workflow's `cluster-sim` job 0..1000. `cargo test` still runs the
16, 8 and 8. The first run of 1,000 seeds each found one failure, which
fails without this change too: in seed 715 of `tests/shard_connections.rs`
a connection's client sent 13 frames and 10 ran (#1408). The eleventh
frame's turn failed on its shard without a record, and the client's close,
already queued behind it, reached the actor as a `client` close, which says
that every frame ran. Since #1408 that close is `unavailable` (ADR 0180,
amendment of 2026-12-09), the simulation allows an `unavailable` close
after fewer frames than the client sent, and the job no longer fails on
seed 715.

The group simulation has a planted bug as the core's has: with
`kronik_log::Mutation::AckBeforeFsync`, a replica's append returns before
its fsync, which its next append does. A majority's answers then do not
mean that a majority has the entry on disk, and
`planted_a_replica_that_answers_before_its_fsync_loses_an_acknowledged_entry` fails
unless one of the first 16 seeds reports an acknowledged entry that the
logs do not hold. The first is seed 2; 143 of the first 1,000 do.

Its followers also fetch before they write (ADR 0170): 5 % of fetches fail
at once, and 10 % take 1 to 400 ms, of which 30 % then fail; a seed fails
about a hundred. A failed fetch drops the append, the leader sends it
again, and the checks are unchanged. The group driver's
`a_follower_whose_fetch_fails_writes_nothing_until_a_resend_succeeds`
checks the rule directly, through both of the driver's paths for a failed
fetch: the followers write nothing and the entry does not commit until a
resend's fetch succeeds.

The cluster simulations hash no trace, so a seed is not run twice to check
determinism as the DST harness's are.

## Amendment 2026-12-09: a heartbeat commits through an entry of the leader's term

A follower took the commit index of a heartbeat from the index alone (#1412).
The leader sends at most its match point for that follower, and a match point
can predate a replaced disk or an older copy. A follower that came back with
entries of another term at those indexes committed them, and the append that
replaces them then failed as `CommittedConflict`, which stops the group, again
after every restart. In the paper a follower's commit index moves only on an
append whose previous entry matches.

A heartbeat now carries the term of the leader's entry at the commit index it
sends, and a follower commits through that index only when its own entry there
has that term: by log matching, the whole prefix is then the leader's. With
another term there, or a shorter log, it keeps its commit index, and the
appends that the heartbeat's reply brings replace the suffix above it. A leader
that no longer holds the term of the match point (compacted: the follower needs
a snapshot) sends a commit index of 0, which commits nothing.

The term travels in the message's `term2` field, which heartbeats left empty,
so the frame keeps version 1. A heartbeat from an older leader has none, which
reads as 0: until that leader is upgraded, its newer followers commit through
its heartbeats only within history of term 0, and otherwise learn the commit
index from its appends. An older follower ignores the term and commits as
before.

The simulation never made that state, since a crash loses an unsynced tail,
which is a shorter prefix of the same log.
`a_heartbeat_does_not_commit_a_suffix_of_another_term` steps it directly, and
`a_member_restored_with_entries_of_another_term_catches_up` restores a member
of three from such a copy under the leader that had matched its old log. Both
fail without the change.

## Amendment 2026-12-09: a reseal's old envelopes stay off the wire

The reseal of the amendment of 2026-12-07 renamed the new segment over the old
one and then had the group drop that segment from its reader and entry cache
(#1414). A send the driver had started before the drop still read the old
envelopes, and appends of them already queued on a member's link were posted
after the rename. A follower that lacked the segment stored them, and Raft,
which matches index and term but not bytes, did not send the range again: its
log and the leader's file differed at committed LSNs.

The new image is now written and fsynced beside the segment first
(`prepare_segment_rewrite`), and the group puts it in place
(`Group::replace_segment`):

1. The driver fences the segment's LSNs. It sends none of them until the fence
   is lifted, and an append that reaches into them goes without them; the
   follower's answer to the next heartbeat asks again.
2. The outbox recalls the appends of those LSNs (`Outbox::recall`): the
   transport drops the ones still waiting on a member's link, and waits until
   a frame on its way with one of them is answered or dropped.
3. The new image is renamed over the segment, and the directory fsynced.
4. The driver forgets the segment's reader and cache entries and lifts the
   fence, so the next append of those LSNs reads the new file.

The rename does not run on the driver, which would hold the group for a
directory's fsync; the fence gives the same order. A replacement dropped
before the rename lifts its fence and leaves what a crash there leaves: the
segment is still the old image, the next start or reseal pass drops the fix
the reseal journaled, and a reseal rewrites the segment again (m8-privacy
§8). A follower that stored the old envelopes before the fence keeps them, as
before. The recall waits for one frame per member at most,
which a member that does not answer holds for up to the transport's request
timeout of 10 seconds; the group's other entries go on meanwhile. A frame
without those LSNs, such as the heartbeats on their way to a member that is
down, does not hold it.

`a_segment_is_replaced_only_after_a_send_that_read_it_has_gone` holds the
leader's driver inside a read of the segment while a reseal starts, and
`appends_queued_before_a_segment_is_replaced_are_recalled` leaves the
segment's appends on a link. Both fail with the rename before the drop.
`a_recall_drops_waiting_appends_and_waits_for_the_frame_on_its_way` checks
the transport's part.

## Amendment 2026-12-09: a TimeoutNow is for its transfer only

A leadership transfer sends `TimeoutNow` once its target has the leader's
whole log, refuses new entries, and gives the transfer up after an election
timeout (#1416). The message named neither the log nor the transfer, and the
target campaigned on it whenever it arrived. A member's link carries every
shard's messages to that member one frame at a time, and a large frame on its
way, or one the `TimeoutNow` shared with other shards' appends, held it past
the transfer. By then the leader had gone on appending: the target's forced
vote raised the term, the leader stepped down inside its lease, and the target
lost the election to the logs that had the new entries. The node of a shard's
leader stops there, and the member that led shard 0 exits (ADR 0169).

A `TimeoutNow` is now valid only for the transfer that sent it:

1. It carries the leader's last index, in the message's `index` field, which
   it left empty, so the frame keeps version 1. The target campaigns only
   while its own log ends there: a leader appends again only after it has
   given the transfer up. A `TimeoutNow` from an older leader has no index,
   which reads as 0, and its target campaigns as before.
2. A leader that gives a transfer up withdraws the `TimeoutNow` that still
   waits on the member's link (`Outbox::withdraw_timeout_now`), before it can
   append again.
3. A `TimeoutNow` goes in a frame of its own. A frame on its way therefore
   holds it where it can still be withdrawn, and the frame that carries it
   is small.
4. A forced vote overrides the lease of a leader only for the transfer that
   leader makes now. A follower cannot tell whether the transfer still runs
   and hears every forced vote, as before.

Point 1 alone does not do it: messages on a link keep their order, so a
`TimeoutNow` that waited reaches its target ahead of the entries appended
after the transfer, and the target's log still ends at its index. The target
then raises its term, and the leader steps down on the next answer that
carries it, whether or not it heard the vote (point 4). What remains is a
`TimeoutNow` whose frame is on its way when the transfer ends, which the
target gets one small frame's trip later; the Raft thesis (§3.10) accepts that
such a transfer can cost an extra election.

`a_target_campaigns_only_on_a_timeout_now_that_names_its_last_index`,
`a_leader_takes_a_forced_vote_only_from_its_transfer_target` and
`a_timeout_now_held_past_an_aborted_transfer_does_not_depose_the_leader` step
the core, and the group driver's
`a_given_up_transfer_withdraws_its_waiting_timeout_now` holds the
`TimeoutNow` on a link that keeps its order: without the withdrawal the leader
is elected again, two terms later.
`a_timeout_now_waits_to_go_alone_and_can_be_withdrawn` checks the transport's
part.

## Amendment 2026-12-15: the full fault grid

The partition rate is the highest digit of the seed (#1880). Only seed
243 of the first 243 uses 40‰ instead of 10‰. The short-append, five-replica
and both membership simulations now run the same 486 seeds as the fixed
three-replica group. Each rate sees every combination of batch size,
election timeout, loss, delay and crash rate. Each planted bug must fail
within that grid: seed 325 now catches a change before the leader is ready
in the four-voter simulation itself.

Each membership simulation also requires a sole voter to promote a second
voter ([ADR 0189](0189-a-sole-voter-waits-for-the-second.md))
before the faults stop. A reservation counts only if the committed entry at
its index matches it. A timeout can leave another entry at that index.

## Amendment 2026-12-19: a transfer holds the writer's batch

A leader takes no new entries during a transfer, and goes on if it gives the
transfer up ("a TimeoutNow is for its transfer only", above). With a node
running it could not go on: the group refused the writer's next batch, a
refused writer stops, and the group stops with it (ADR 0169). On a busy shard
that batch comes within milliseconds, often before the target has the last
entries, its `TimeoutNow` or the leader's vote. The shard then had no leader
until an election, and a transfer that came to nothing cost the leader its
node, on shard 0 its process. The members avoided it by asking for a transfer
only while the target had the leader's whole log, which a look once a second
rarely finds under load (#1999). A drain of two shards at about 330 turns a
second (a debug build, three members on one machine) took 19 seconds: ten
until the first handover began, and three without a leader after it.

1. The group driver holds a batch that the writer reserves during a transfer.
   The batch is refused when the leadership goes, and reserved when the
   leader gives the transfer up. What the writer wrote before commits
   meanwhile. It applies and answers that while its batch waits, so a turn
   that has committed is not in doubt when the batch is refused. A proposal
   that does not go through a writer is refused and fails alone, as before.
2. A transfer that is asked for while one is under way is ignored. Starting
   over each time would hold the batch for as long as the target lags.
3. A member asks for a transfer once the target has every committed entry.
   The transfer waits for the entries in flight.
4. A voter that was asked and did not take the shard over is passed over for
   ten seconds. Each try can hold the shard's appends for an election timeout,
   and a member looks once a second: a target that cannot take over would
   stop a busy shard for most of the time. A member that has to give the
   shard up asks another voter meanwhile.

The same drain now takes 3.2 seconds, and each of its handovers 20 to 50
milliseconds. `a_leader_hands_over_while_its_writer_appends` hands a batch to
a leader whose target lacks an entry, while time stands still.
`a_writers_batch_goes_on_once_the_transfer_is_given_up` asks for the transfer
at every tick.

## Amendment 2026-12-21: resume a follower's catch-up at a verified offset

On a miss in the leader's entry cache, each append of up to 512 entries
checked the segment again from its header (#2376). The reader now remembers
the next LSN and byte offset together. Only complete, consecutive entries
with valid CRCs advance the offset. An entry left for the next append by
the byte limit stays at that offset. A request further ahead checks every
intervening entry; a request behind it starts again at the header.

The reader still holds at most one closed image. In the active segment
only the verified prefix is stable: the reader keeps its position, not
the bytes, and reads ahead from there up to the file length it sees on
each request. A roll starts a new read of the closed image. A truncation,
snapshot install or reseal drops the corresponding position with the
image. No index is written to the log or allocated per entry.

## Amendment 2026-12-22: cache a group's own batches

A follower used to cache slices of the incoming frame. A small entry
could keep several other groups' appends in memory while only its own
length counted against the cache limit (#2561).

The follower now caches slices of the buffer it writes to its log, with
only the entries it had to append. A leader already has its writer's
batch. Both evict a batch as a unit, including when a truncation or a
segment rewrite touches only part of it: a surviving slice would keep
the whole allocation alive. A batch larger than the group's budget
bypasses the cache. A miss still reads from the log.
