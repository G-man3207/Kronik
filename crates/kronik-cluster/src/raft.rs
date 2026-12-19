//! The Raft core (ADR 0168): one consensus group as a deterministic state
//! machine without I/O, clock or entry data. The driver feeds it ticks and
//! messages, reserves indexes for the leader's records, persists what it
//! asks for and sends what it emits. Entry bytes never pass through here: a
//! message names a range of entries and the driver attaches their bytes.
//!
//! Beyond the Raft paper: pre-vote and check-quorum (a partitioned node
//! does not disrupt a healthy leader, and a leader that cannot reach a
//! majority steps down), leader leases on votes, leadership transfer, and
//! single-server membership changes that a leader proposes only after an
//! entry of its own term has committed.
//!
//! The driver's contract, for every call that returns:
//!
//! 1. If [`Step::Write`] says so, durably truncate the log from its index.
//! 2. Persist [`Raft::take_persistent`] when it returns `Some`, durably.
//! 3. Write the entries [`Step::Write`] names (from the message that
//!    carried them), durably, then call [`Raft::local_persisted`].
//! 4. Only then send [`Raft::take_messages`].
//!
//! A leader's own records are reserved by [`Raft::propose`]; the driver
//! persists [`Raft::take_persistent`] before it writes them, and reports
//! their fsync through [`Raft::local_persisted`]. Messages may name a
//! leader's entries before its own fsync: the leader counts itself only
//! after it. The exception is the addition of a second voter: while
//! [`Raft::waiting_for_promotion`], keep the reserved entry in memory only.
//! On timeout a new term's first entry replaces it at the same index.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type NodeId = u64;
pub type Term = u64;
pub type Index = u64;

/// What survives a restart besides the entries. Small: it grows by one run
/// per term that wrote entries and by one item per configuration change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Persistent {
    pub term: Term,
    pub vote: Option<NodeId>,
    /// `(first index, term)` of each run of entries that share a term,
    /// ascending. Entries before the first run, such as the history of a
    /// node that was not yet a cluster member, have term 0.
    pub runs: Vec<(Index, Term)>,
    /// `(index, membership)` of each configuration, ascending. Index 0 is
    /// the configuration a group was created with; every later one is an
    /// entry.
    pub configs: Vec<(Index, Membership)>,
    /// Entries up to `base.0` are compacted away; `base.1` is the term of
    /// entry `base.0`.
    pub base: (Index, Term),
}

impl Persistent {
    /// The term of entry `i`, which the log holds or held last.
    pub fn term_of(&self, i: Index) -> Term {
        let at = self.runs.partition_point(|(start, _)| *start <= i);
        at.checked_sub(1)
            .and_then(|k| self.runs.get(k))
            .map_or(0, |(_, t)| *t)
    }
}

/// What a snapshot stands for: the entries through `index`, which is of
/// `term`, and the configuration they leave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Base {
    pub index: Index,
    pub term: Term,
    pub membership: Membership,
}

/// Who replicates a group: voters elect and count for commit; learners
/// only receive entries, until a change promotes them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Membership {
    pub voters: BTreeSet<NodeId>,
    pub learners: BTreeSet<NodeId>,
}

impl Membership {
    pub fn voters(voters: impl IntoIterator<Item = NodeId>) -> Membership {
        Membership {
            voters: voters.into_iter().collect(),
            learners: BTreeSet::new(),
        }
    }

    /// Voters and learners.
    pub fn members(&self) -> BTreeSet<NodeId> {
        self.voters.union(&self.learners).copied().collect()
    }
}

/// Settings of one group. Ticks are the driver's unit of time.
#[derive(Debug, Clone)]
pub struct Config {
    pub id: NodeId,
    pub follower_only: bool,
    /// A follower that hears nothing from a leader for between this and
    /// twice this many ticks starts an election.
    pub election_ticks: u32,
    /// A leader sends heartbeats this often.
    pub heartbeat_ticks: u32,
    /// Entries per append message.
    pub max_append_entries: u64,
    /// Append messages in flight per follower.
    pub max_inflight: usize,
    /// Seeds the randomized election timeout.
    pub seed: u64,
}

impl Config {
    pub fn new(id: NodeId, seed: u64) -> Config {
        Config {
            id,
            follower_only: false,
            election_ticks: 10,
            heartbeat_ticks: 1,
            max_append_entries: 512,
            max_inflight: 64,
            seed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// The term in the envelope is the term the sender would campaign in.
    PreVote {
        last_index: Index,
        last_term: Term,
    },
    PreVoteReply {
        granted: bool,
    },
    Vote {
        last_index: Index,
        last_term: Term,
        /// Sent after a leadership transfer: voters ignore their lease.
        force: bool,
    },
    VoteReply {
        granted: bool,
    },
    /// Entries `prev_index + 1 ..= prev_index + terms.len()`; the driver
    /// attaches their bytes. `probe` is echoed in the reply: a leader that
    /// has reset a follower's progress ignores an older one. `matched` is
    /// this follower's match point when the append was sent, also echoed.
    Append {
        prev_index: Index,
        prev_term: Term,
        terms: Vec<Term>,
        /// The configurations among those entries.
        configs: Vec<(Index, Membership)>,
        commit: Index,
        probe: u64,
        matched: Index,
    },
    /// `ok`: the follower's log matches through `index`. Otherwise the
    /// append after `index` was refused and `hint` is the next index the
    /// leader should try. `probe` and `matched` are the append's, echoed.
    AppendReply {
        ok: bool,
        index: Index,
        hint: Index,
        probe: u64,
        matched: Index,
    },
    /// `commit` is at most the follower's match point, and `commit_term`
    /// the term of the leader's entry there: a follower commits through it
    /// only when its own entry there has that term. `commit` 0 commits
    /// nothing.
    Heartbeat {
        commit: Index,
        commit_term: Term,
    },
    HeartbeatReply,
    /// The leader hands its leadership to the receiver, whose log it has
    /// matched through `last_index`, its own last entry. The receiver
    /// campaigns only while its log still ends there: a leader appends again
    /// only after it gave the transfer up (#1416). An older leader names no
    /// index (0), and its target campaigns as before.
    TimeoutNow {
        last_index: Index,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub from: NodeId,
    pub to: NodeId,
    pub term: Term,
    pub msg: Msg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

/// What a step asks the driver to write, in this order: truncate, persist,
/// write `from ..= to` from the message's entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    None,
    Write {
        truncate: Option<Index>,
        entries: Option<(Index, Index)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RaftError {
    #[error("not the leader; the leader is {0:?}")]
    NotLeader(Option<NodeId>),
    #[error("leadership is being transferred")]
    Transferring,
    #[error("a configuration change is still uncommitted")]
    ConfigPending,
    #[error(
        "a configuration change adds or removes more than one voter, or makes a voter a learner too"
    )]
    ConfigTooLarge,
    #[error("an entry of this leader's term has not committed yet")]
    NotReady,
    #[error("{0} is not a voter")]
    NotVoter(NodeId),
    /// The leader asked to replace a committed entry: the logs disagree
    /// about history that a majority already holds. Storage is damaged or
    /// a node was restored from an old copy; nothing was changed.
    #[error("STORAGE_CORRUPT: the leader rewrites committed entry {0}")]
    CommittedConflict(Index),
}

#[derive(Debug, Clone)]
struct Progress {
    next: Index,
    matched: Index,
    /// Probing for the match point: one message at a time.
    probing: bool,
    /// A probe is in flight.
    paused: bool,
    /// Last index of each append in flight while replicating.
    inflight: VecDeque<Index>,
    /// Heard from since the last quorum check.
    active: bool,
    /// The follower needs entries the log no longer holds. It is probed at
    /// the log's base with each heartbeat, until it has installed a snapshot
    /// that reaches it.
    needs_snapshot: bool,
    /// Replies are believed only when they carry this, once it is non-zero.
    /// It becomes non-zero when the match point is reset: a reply from
    /// before that still names the old log.
    probe: u64,
}

impl Progress {
    fn new(next: Index) -> Progress {
        Progress {
            next,
            matched: 0,
            probing: true,
            paused: false,
            inflight: VecDeque::new(),
            active: false,
            needs_snapshot: false,
            probe: 0,
        }
    }
}

/// A follower's replication state as the leader sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStatus {
    pub id: NodeId,
    pub matched: Index,
    pub next: Index,
    pub active: bool,
    pub needs_snapshot: bool,
}

/// Only the sole voter proposing a second has this reservation. Never infer
/// it from a log on restart: an unknown commit index is not proof that a
/// configuration did not commit.
struct Promotion {
    voter: NodeId,
    acknowledged: bool,
}

pub struct Raft {
    cfg: Config,
    p: Persistent,
    dirty: bool,
    last: Index,
    persisted: Index,
    commit: Index,
    role: Role,
    leader: Option<NodeId>,
    votes: BTreeMap<NodeId, bool>,
    progress: BTreeMap<NodeId, Progress>,
    elapsed: u32,
    heartbeat_elapsed: u32,
    timeout: u32,
    rng: u64,
    out: Vec<Envelope>,
    transfer: Option<NodeId>,
    promotion: Option<Promotion>,
    /// The first entry of this leader's term, for the driver to write.
    noop: Option<Index>,
    term_start: Index,
    #[cfg(test)]
    planted: Option<Planted>,
}

/// A deliberate bug, which the simulation must find (ADR 0168).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Planted {
    /// A leader commits an entry of an earlier term by counting replicas
    /// (the Raft paper's Figure 8).
    CommitsEarlierTerms,
    /// A voter does not ask whether the candidate's log is up to date.
    VotesForAnyLog,
    /// A voter does not record its vote: it votes again in the same term.
    ForgetsItsVote,
    /// A leader changes the membership while a change is uncommitted.
    ChangesWhilePending,
    /// A leader changes the membership before an entry of its term commits.
    ChangesBeforeReady,
}

impl Raft {
    /// A replica whose log holds entries through `last`, of which at least
    /// `committed` are known to be committed (an applied index).
    pub fn new(cfg: Config, mut p: Persistent, last: Index, committed: Index) -> Raft {
        // Persisted ahead of entries that a crash then lost, or not saved
        // again after entries were cut. The state is saved again without
        // them before anything is written there: entries that start no run
        // and carry no configuration ask for no save, and a start after them
        // would take what is dropped here for theirs.
        let named = p.runs.len() + p.configs.len();
        p.runs.retain(|(i, _)| *i <= last);
        p.configs.retain(|(i, _)| *i <= last);
        let rng = cfg.seed ^ 0x9e37_79b9_7f4a_7c15 ^ cfg.id.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let mut raft = Raft {
            dirty: p.runs.len() + p.configs.len() != named,
            last,
            persisted: last,
            // Only committed entries are compacted.
            commit: committed.max(p.base.0).min(last),
            p,
            role: Role::Follower,
            leader: None,
            votes: BTreeMap::new(),
            progress: BTreeMap::new(),
            elapsed: 0,
            heartbeat_elapsed: 0,
            timeout: cfg.election_ticks,
            rng: rng | 1,
            out: Vec::new(),
            transfer: None,
            promotion: None,
            noop: None,
            term_start: 0,
            #[cfg(test)]
            planted: None,
            cfg,
        };
        raft.reset_timeout();
        raft
    }

    pub fn id(&self) -> NodeId {
        self.cfg.id
    }
    pub fn term(&self) -> Term {
        self.p.term
    }
    /// Whether this leader hands its leadership over now.
    pub fn transferring(&self) -> bool {
        self.transfer.is_some()
    }

    pub fn role(&self) -> Role {
        self.role
    }
    pub fn leader(&self) -> Option<NodeId> {
        self.leader
    }
    /// The leader while this replica has heard from it within an election
    /// timeout (a leader, while check-quorum keeps it one): where requests
    /// for the group can go now.
    pub fn live_leader(&self) -> Option<NodeId> {
        self.leader.filter(|_| self.in_lease())
    }
    pub fn commit(&self) -> Index {
        self.commit
    }
    pub fn last_index(&self) -> Index {
        self.last
    }
    pub fn persistent(&self) -> &Persistent {
        &self.p
    }

    /// The latest configuration in the log.
    pub fn membership(&self) -> Membership {
        self.p
            .configs
            .last()
            .map(|(_, m)| m.clone())
            .unwrap_or_default()
    }

    /// The index of the latest configuration in the log: it has committed
    /// once [`Raft::commit`] reaches it.
    pub fn membership_index(&self) -> Index {
        self.p.configs.last().map_or(0, |(i, _)| *i)
    }

    /// The voters of the latest configuration in the log.
    pub fn voters(&self) -> BTreeSet<NodeId> {
        self.p
            .configs
            .last()
            .map(|(_, m)| m.voters.clone())
            .unwrap_or_default()
    }

    /// Whether this leader has committed an entry of its own term, so that
    /// its commit index covers everything before its election.
    pub fn leader_ready(&self) -> bool {
        self.role == Role::Leader && self.commit >= self.term_start
    }

    /// The first index of this leader's term.
    pub fn term_start(&self) -> Index {
        self.term_start
    }

    /// The term of entry `i`, while the log holds it.
    pub fn term_at(&self, i: Index) -> Option<Term> {
        if i == self.p.base.0 {
            return Some(self.p.base.1);
        }
        if i < self.p.base.0 || i > self.last {
            return None;
        }
        Some(self.run_term(i))
    }

    fn run_term(&self, i: Index) -> Term {
        self.p.term_of(i)
    }

    fn last_term(&self) -> Term {
        self.term_at(self.last).unwrap_or(0)
    }

    /// The configurations among entries `lo ..= hi`.
    pub fn configs_in(&self, lo: Index, hi: Index) -> Vec<(Index, Membership)> {
        self.p
            .configs
            .iter()
            .filter(|(i, _)| *i >= lo && *i <= hi)
            .cloned()
            .collect()
    }

    pub fn peers(&self) -> Vec<PeerStatus> {
        self.progress
            .iter()
            .map(|(id, pr)| PeerStatus {
                id: *id,
                matched: pr.matched,
                next: pr.next,
                active: pr.active,
                needs_snapshot: pr.needs_snapshot,
            })
            .collect()
    }

    /// The persistent state, once after each change: also after a start on
    /// a state that named entries the log lacks ([`Raft::new`]).
    pub fn take_persistent(&mut self) -> Option<Persistent> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        Some(self.p.clone())
    }

    pub fn take_messages(&mut self) -> Vec<Envelope> {
        std::mem::take(&mut self.out)
    }

    /// The index of this leader's first entry, once, for the driver to
    /// write (Kronik writes a `ClusterTerm` record there).
    pub fn take_noop(&mut self) -> Option<Index> {
        self.noop.take()
    }

    fn quorum(&self) -> usize {
        self.voters().len() / 2 + 1
    }

    fn can_campaign(&self) -> bool {
        !self.cfg.follower_only && self.voters().contains(&self.cfg.id)
    }

    fn next_random(&mut self) -> u64 {
        // xorshift64*: deterministic per node and group.
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn reset_timeout(&mut self) {
        let span = u64::from(self.cfg.election_ticks.max(1));
        let jitter = self.next_random() % span;
        self.timeout = self.cfg.election_ticks.max(1) + jitter as u32;
        self.elapsed = 0;
    }

    fn set_term(&mut self, term: Term) {
        if term != self.p.term {
            self.p.term = term;
            self.p.vote = None;
            self.dirty = true;
        }
    }

    /// The driver must hold this entry out of the local log until the
    /// second voter has fsynced it. No other entry can follow it meanwhile.
    pub fn waiting_for_promotion(&self) -> bool {
        self.promotion.as_ref().is_some_and(|p| !p.acknowledged)
    }

    fn drop_reservation(&mut self) {
        if self.waiting_for_promotion() {
            // The leader was ready before proposing, so the reservation
            // starts no term run. No other entry could follow it.
            self.p.configs.pop();
            self.last -= 1;
            self.persisted = self.persisted.min(self.last);
            self.dirty = true;
            self.out.clear();
        }
        self.promotion = None;
    }

    fn become_follower(&mut self, term: Term, leader: Option<NodeId>) {
        self.drop_reservation();
        self.set_term(term);
        self.role = Role::Follower;
        self.leader = leader;
        self.votes.clear();
        self.progress.clear();
        self.transfer = None;
        self.noop = None;
        self.reset_timeout();
    }

    fn send(&mut self, to: NodeId, term: Term, msg: Msg) {
        self.out.push(Envelope {
            from: self.cfg.id,
            to,
            term,
            msg,
        });
    }

    /// Advances time by one tick.
    pub fn tick(&mut self) {
        match self.role {
            Role::Leader => {
                if self.waiting_for_promotion() && self.elapsed + 1 >= self.cfg.election_ticks {
                    // The learner may have the entry even though its reply
                    // never arrived. Reusing the index in this term would
                    // match that entry, and its delayed replies (#1828).
                    self.drop_reservation();
                    self.campaign(false, false);
                    return;
                }
                self.heartbeat_elapsed += 1;
                if self.heartbeat_elapsed >= self.cfg.heartbeat_ticks {
                    self.heartbeat_elapsed = 0;
                    self.broadcast_heartbeat();
                }
                self.elapsed += 1;
                if self.elapsed >= self.cfg.election_ticks {
                    self.elapsed = 0;
                    self.transfer = None;
                    if !self.quorum_active() {
                        let term = self.p.term;
                        self.become_follower(term, None);
                    }
                }
            }
            _ => {
                self.elapsed += 1;
                if self.elapsed >= self.timeout && self.can_campaign() {
                    self.campaign(true, false);
                }
            }
        }
    }

    fn quorum_active(&mut self) -> bool {
        let voters = self.voters();
        let me = self.cfg.id;
        let mut active = usize::from(voters.contains(&me));
        for (id, pr) in self.progress.iter_mut() {
            if voters.contains(id) && pr.active {
                active += 1;
            }
            pr.active = false;
        }
        // The old sole voter suffices until both fsyncs complete.
        self.promotion.is_some() || active > voters.len() / 2
    }

    /// Starts an election: a pre-vote round first unless `pre` is false.
    fn campaign(&mut self, pre: bool, force: bool) {
        self.reset_timeout();
        self.leader = None;
        self.votes.clear();
        self.votes.insert(self.cfg.id, true);
        let (last_index, last_term) = (self.last, self.last_term());
        let term = if pre {
            self.role = Role::PreCandidate;
            self.p.term + 1
        } else {
            self.role = Role::Candidate;
            let term = self.p.term + 1;
            self.set_term(term);
            self.p.vote = Some(self.cfg.id);
            self.dirty = true;
            term
        };
        if self.votes_won() {
            self.won(pre);
            return;
        }
        for peer in self.voters() {
            if peer == self.cfg.id {
                continue;
            }
            let msg = if pre {
                Msg::PreVote {
                    last_index,
                    last_term,
                }
            } else {
                Msg::Vote {
                    last_index,
                    last_term,
                    force,
                }
            };
            self.send(peer, term, msg);
        }
    }

    fn votes_won(&self) -> bool {
        let voters = self.voters();
        self.votes
            .iter()
            .filter(|(id, granted)| **granted && voters.contains(id))
            .count()
            >= self.quorum()
    }

    fn votes_lost(&self) -> bool {
        let voters = self.voters();
        self.votes
            .iter()
            .filter(|(id, granted)| !**granted && voters.contains(id))
            .count()
            >= self.quorum()
    }

    fn won(&mut self, pre: bool) {
        if pre {
            self.campaign(false, false);
        } else {
            self.become_leader();
        }
    }

    fn become_leader(&mut self) {
        self.role = Role::Leader;
        self.leader = Some(self.cfg.id);
        self.votes.clear();
        self.transfer = None;
        self.elapsed = 0;
        self.heartbeat_elapsed = 0;
        let next = self.last + 1;
        self.progress = self
            .membership()
            .members()
            .into_iter()
            .filter(|id| *id != self.cfg.id)
            .map(|id| (id, Progress::new(next)))
            .collect();
        // Every leader starts its term with an entry of its own: committing
        // it commits everything before it (Raft §5.4.2).
        let first = self.reserve(1);
        self.term_start = first;
        self.noop = Some(first);
        self.broadcast_append();
        self.maybe_commit();
    }

    fn reserve(&mut self, n: u64) -> Index {
        let first = self.last + 1;
        if self.p.runs.last().map(|(_, t)| *t) != Some(self.p.term) {
            self.p.runs.push((first, self.p.term));
            self.dirty = true;
        }
        self.last += n;
        first
    }

    /// Reserves `n` entries of this leader's term; returns the first index.
    /// The driver persists [`Raft::take_persistent`] before it writes them.
    pub fn propose(&mut self, n: u64) -> Result<Index, RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader(self.leader));
        }
        if self.transfer.is_some() {
            return Err(RaftError::Transferring);
        }
        if self.waiting_for_promotion() {
            return Err(RaftError::ConfigPending);
        }
        let first = self.reserve(n);
        self.broadcast_append();
        Ok(first)
    }

    /// Reserves one entry that changes the membership to `next`: voters by
    /// at most one, learners freely. It takes effect on append. The sole
    /// voter holds a second voter's promotion for its ack before writing it.
    pub fn propose_config(&mut self, next: Membership) -> Result<Index, RaftError> {
        self.check_config(&next)?;
        let voters = self.voters();
        if voters.len() == 1 && voters.contains(&self.cfg.id) && next.voters.len() == 2 {
            let voter = next
                .voters
                .difference(&voters)
                .next()
                .copied()
                .ok_or(RaftError::ConfigTooLarge)?;
            self.promotion = Some(Promotion {
                voter,
                acknowledged: false,
            });
            // Give the append a full timeout regardless of the previous
            // quorum check. Heartbeats alone never extend this deadline.
            self.elapsed = 0;
        }
        let at = self.reserve(1);
        let members = next.members();
        self.p.configs.push((at, next));
        self.dirty = true;
        for id in &members {
            if *id != self.cfg.id && !self.progress.contains_key(id) {
                self.progress.insert(*id, Progress::new(at));
            }
        }
        self.progress.retain(|id, _| members.contains(id));
        self.broadcast_append();
        self.maybe_commit();
        Ok(at)
    }

    /// Whether [`Raft::propose_config`] would accept `next` now.
    pub fn check_config(&self, next: &Membership) -> Result<(), RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader(self.leader));
        }
        if self.transfer.is_some() {
            return Err(RaftError::Transferring);
        }
        let ready = self.leader_ready();
        #[cfg(test)]
        let ready = ready || self.planted == Some(Planted::ChangesBeforeReady);
        if !ready {
            return Err(RaftError::NotReady);
        }
        let pending = self.p.configs.last().is_some_and(|(i, _)| *i > self.commit);
        #[cfg(test)]
        let pending = pending && self.planted != Some(Planted::ChangesWhilePending);
        if pending {
            return Err(RaftError::ConfigPending);
        }
        if self.voters().symmetric_difference(&next.voters).count() > 1
            || next.voters.is_empty()
            || !next.voters.is_disjoint(&next.learners)
        {
            return Err(RaftError::ConfigTooLarge);
        }
        Ok(())
    }

    /// The local fsynced index.
    pub fn persisted(&self) -> Index {
        self.persisted
    }

    /// Hands leadership to `to` once its log has caught up.
    pub fn transfer_leadership(&mut self, to: NodeId) -> Result<(), RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader(self.leader));
        }
        if to == self.cfg.id {
            return Ok(());
        }
        if self.promotion.is_some() {
            return Err(RaftError::ConfigPending);
        }
        if !self.voters().contains(&to) {
            return Err(RaftError::NotVoter(to));
        }
        self.transfer = Some(to);
        self.elapsed = 0;
        let caught_up = self
            .progress
            .get(&to)
            .is_some_and(|pr| pr.matched == self.last);
        if caught_up {
            let (term, last_index) = (self.p.term, self.last);
            self.send(to, term, Msg::TimeoutNow { last_index });
        } else {
            self.send_append(to);
        }
        Ok(())
    }

    /// The driver's fsync of entries through `index` completed.
    pub fn local_persisted(&mut self, index: Index) {
        if index > self.persisted && index <= self.last {
            self.persisted = index;
        }
        if self.role == Role::Leader {
            self.maybe_commit();
        }
    }

    /// The driver sent an append to `to` only through `sent`, short of the
    /// `named` the core gave it: the entries after `sent` did not fit one
    /// message (#1413). The follower's cursor and that append's in-flight
    /// mark move back to `sent`, so its success is followed by the entries
    /// after it, not by an append past what it holds (#1541). An append to
    /// `to` named after this one starts past `named` already: then nothing
    /// changes, and that append's refusal probes back.
    pub fn sent_through(&mut self, to: NodeId, named: Index, sent: Index) {
        let Some(pr) = self.progress.get_mut(&to) else {
            return;
        };
        // A probe's success sets the cursor from the match point itself.
        if pr.probing || sent >= named || pr.inflight.back() != Some(&named) {
            return;
        }
        pr.inflight.pop_back();
        pr.inflight.push_back(sent);
        pr.next = sent + 1;
    }

    fn maybe_commit(&mut self) {
        let voters = self.voters();
        let mut matched: Vec<Index> = voters
            .iter()
            .map(|id| {
                if *id == self.cfg.id {
                    self.persisted
                } else {
                    self.progress.get(id).map_or(0, |pr| pr.matched)
                }
            })
            .collect();
        if matched.is_empty() {
            return;
        }
        matched.sort_unstable_by(|a, b| b.cmp(a));
        let Some(&n) = matched.get(voters.len() / 2) else {
            return;
        };
        let own_term = self.term_at(n) == Some(self.p.term);
        #[cfg(test)]
        let own_term = own_term || self.planted == Some(Planted::CommitsEarlierTerms);
        if n > self.commit && own_term {
            self.commit = n;
            if n >= self.membership_index() {
                self.promotion = None;
            }
            // A leader that a committed configuration removed steps down.
            if !voters.contains(&self.cfg.id)
                && self
                    .p
                    .configs
                    .last()
                    .is_some_and(|(i, _)| *i <= self.commit)
            {
                let term = self.p.term;
                self.become_follower(term, None);
                return;
            }
            let ids: Vec<NodeId> = self.progress.keys().copied().collect();
            for id in ids {
                if let Some(pr) = self.progress.get(&id)
                    && !pr.probing
                    && pr.inflight.is_empty()
                {
                    self.send_append(id);
                }
            }
        }
    }

    fn broadcast_append(&mut self) {
        let ids: Vec<NodeId> = self.progress.keys().copied().collect();
        for id in ids {
            self.send_append(id);
        }
    }

    fn broadcast_heartbeat(&mut self) {
        let term = self.p.term;
        let msgs: Vec<(NodeId, Index)> = self
            .progress
            .iter_mut()
            .map(|(id, pr)| {
                pr.paused = false;
                (*id, pr.matched)
            })
            .collect();
        for (id, matched) in msgs {
            // A match point the log no longer holds the term of (compacted
            // away: the follower needs a snapshot) commits nothing.
            let at = self.commit.min(matched);
            let (commit, commit_term) = self.term_at(at).map_or((0, 0), |t| (at, t));
            self.send(
                id,
                term,
                Msg::Heartbeat {
                    commit,
                    commit_term,
                },
            );
        }
    }

    fn send_append(&mut self, to: NodeId) {
        let term = self.p.term;
        let (base, last, commit) = (self.p.base.0, self.last, self.commit);
        let max = self.cfg.max_append_entries;
        let max_inflight = self.cfg.max_inflight;
        let Some(pr) = self.progress.get_mut(&to) else {
            return;
        };
        if (pr.probing && pr.paused) || (!pr.probing && pr.inflight.len() >= max_inflight) {
            return;
        }
        if pr.next <= base {
            pr.next = base + 1;
            pr.probing = true;
            pr.inflight.clear();
            pr.needs_snapshot = true;
        }
        let prev_index = pr.next.saturating_sub(1);
        // Nothing to write before the follower has a snapshot.
        let max = if pr.needs_snapshot { 0 } else { max };
        let Some(prev_term) = self.term_at(prev_index) else {
            return;
        };
        let n = last.saturating_sub(prev_index).min(max);
        let terms: Vec<Term> = (prev_index + 1..=prev_index + n)
            .map(|i| self.run_term(i))
            .collect();
        let configs = self.configs_in(prev_index + 1, prev_index + n);
        let (probe, matched) = self
            .progress
            .get(&to)
            .map_or((0, 0), |pr| (pr.probe, pr.matched));
        if let Some(pr) = self.progress.get_mut(&to) {
            if pr.probing {
                pr.paused = true;
            } else if n > 0 {
                pr.next = prev_index + n + 1;
                pr.inflight.push_back(prev_index + n);
            }
        }
        self.send(
            to,
            term,
            Msg::Append {
                prev_index,
                prev_term,
                terms,
                configs,
                commit,
                probe,
                matched,
            },
        );
    }

    fn in_lease(&self) -> bool {
        self.leader.is_some() && self.elapsed < self.cfg.election_ticks
    }

    /// Handles one message. See the module comment for what the driver does
    /// with the result.
    pub fn step(&mut self, env: Envelope) -> Result<Step, RaftError> {
        let Envelope {
            from,
            to: _,
            term,
            msg,
        } = env;
        if term > self.p.term {
            match &msg {
                Msg::PreVote { .. } => {
                    if self.in_lease() {
                        return Ok(Step::None);
                    }
                }
                Msg::PreVoteReply { granted: true } => {}
                // Within the lease only a transfer's forced vote is heard. A
                // follower cannot tell whether the leader still makes that
                // transfer; the leader hears it only from the target of the
                // transfer it makes now, so a `TimeoutNow` held on the wire
                // past the transfer does not depose it (#1416).
                Msg::Vote { force, .. }
                    if self.in_lease()
                        && !(*force
                            && (self.role != Role::Leader || self.transfer == Some(from))) =>
                {
                    return Ok(Step::None);
                }
                Msg::Append { .. } | Msg::Heartbeat { .. } | Msg::TimeoutNow { .. } => {
                    self.become_follower(term, Some(from));
                }
                _ => self.become_follower(term, None),
            }
        } else if term < self.p.term {
            let mine = self.p.term;
            match msg {
                // A stale leader learns the term and steps down.
                Msg::Append { probe, matched, .. } => self.send(
                    from,
                    mine,
                    Msg::AppendReply {
                        ok: false,
                        index: 0,
                        hint: 0,
                        probe,
                        matched,
                    },
                ),
                Msg::Heartbeat { .. } => self.send(
                    from,
                    mine,
                    Msg::AppendReply {
                        ok: false,
                        index: 0,
                        hint: 0,
                        probe: 0,
                        matched: 0,
                    },
                ),
                Msg::PreVote { .. } => {
                    self.send(from, mine, Msg::PreVoteReply { granted: false });
                }
                _ => {}
            }
            return Ok(Step::None);
        }
        match msg {
            Msg::PreVote {
                last_index,
                last_term,
            } => {
                let granted = term > self.p.term && self.up_to_date(last_index, last_term);
                let reply_term = if granted { term } else { self.p.term };
                self.send(from, reply_term, Msg::PreVoteReply { granted });
            }
            Msg::Vote {
                last_index,
                last_term,
                ..
            } => {
                let free =
                    self.p.vote == Some(from) || (self.p.vote.is_none() && self.leader.is_none());
                let granted = free && self.up_to_date(last_index, last_term);
                if granted {
                    self.p.vote = Some(from);
                    #[cfg(test)]
                    if self.planted == Some(Planted::ForgetsItsVote) {
                        self.p.vote = None;
                    }
                    self.dirty = true;
                    self.reset_timeout();
                }
                let reply_term = self.p.term;
                self.send(from, reply_term, Msg::VoteReply { granted });
            }
            Msg::PreVoteReply { granted } => {
                if self.role == Role::PreCandidate && term == self.p.term + 1 {
                    self.count_vote(from, granted, true);
                }
            }
            Msg::VoteReply { granted } => {
                if self.role == Role::Candidate {
                    self.count_vote(from, granted, false);
                }
            }
            Msg::Append {
                prev_index,
                prev_term,
                terms,
                configs,
                commit,
                probe,
                matched,
            } => {
                if self.role != Role::Follower || self.leader != Some(from) {
                    self.become_follower(term, Some(from));
                }
                self.elapsed = 0;
                return self.handle_append(
                    from, prev_index, prev_term, &terms, configs, commit, probe, matched,
                );
            }
            Msg::Heartbeat {
                commit,
                commit_term,
            } => {
                if self.role != Role::Follower || self.leader != Some(from) {
                    self.become_follower(term, Some(from));
                }
                self.elapsed = 0;
                // The leader sends at most its match point for this log,
                // which can predate a replaced disk or an older copy. An
                // entry of the leader's term there makes the whole prefix
                // the leader's (log matching), as an append's previous
                // entry does; another term, or no entry, commits nothing,
                // and the appends replace that suffix (#1412).
                if commit > self.commit && self.term_at(commit) == Some(commit_term) {
                    self.commit = commit;
                }
                let t = self.p.term;
                self.send(from, t, Msg::HeartbeatReply);
            }
            Msg::AppendReply {
                ok,
                index,
                hint,
                probe,
                matched,
            } => {
                if self.role == Role::Leader {
                    self.handle_append_reply(from, ok, index, hint, probe, matched);
                }
            }
            Msg::HeartbeatReply => {
                if self.role == Role::Leader {
                    let last = self.last;
                    if let Some(pr) = self.progress.get_mut(&from) {
                        // Quiet for an election timeout: it may have come
                        // back with a shorter log than the one matched.
                        // One append checks; a refusal below the match
                        // point resets it.
                        let quiet = !pr.active;
                        pr.active = true;
                        pr.paused = false;
                        if pr.matched < last {
                            // Appends in flight may have been lost: free a
                            // slot, so the next one goes out and a gap is
                            // refused and probed.
                            pr.inflight.pop_front();
                            self.send_append(from);
                        } else if quiet {
                            self.send_append(from);
                        }
                    }
                }
            }
            Msg::TimeoutNow { last_index } => {
                // The leader's log when it sent this. A log that ends
                // elsewhere has had entries since, which a leader appends only
                // after it gave the transfer up (#1416).
                let current = last_index == self.last || last_index == 0;
                if current && self.can_campaign() && self.role != Role::Leader {
                    self.campaign(false, true);
                }
            }
        }
        Ok(Step::None)
    }

    fn up_to_date(&self, last_index: Index, last_term: Term) -> bool {
        #[cfg(test)]
        if self.planted == Some(Planted::VotesForAnyLog) {
            return true;
        }
        (last_term, last_index) >= (self.last_term(), self.last)
    }

    fn count_vote(&mut self, from: NodeId, granted: bool, pre: bool) {
        self.votes.insert(from, granted);
        if self.votes_won() {
            self.won(pre);
        } else if self.votes_lost() {
            let term = self.p.term;
            self.become_follower(term, None);
        }
    }

    /// The first entry this log lacks or holds with another term. A fetch
    /// can prepare for a possible truncation here; only `step` decides it.
    pub(crate) fn write_from(&self, prev_index: Index, terms: &[Term]) -> Option<Index> {
        terms.iter().enumerate().find_map(|(k, t)| {
            let i = prev_index + 1 + k as u64;
            (i > self.p.base.0 && (i > self.last || self.run_term(i) != *t)).then_some(i)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_append(
        &mut self,
        from: NodeId,
        prev_index: Index,
        prev_term: Term,
        terms: &[Term],
        configs: Vec<(Index, Membership)>,
        commit: Index,
        probe: u64,
        matched: Index,
    ) -> Result<Step, RaftError> {
        let term = self.p.term;
        let end = prev_index + terms.len() as u64;
        if prev_index > self.last {
            self.send(
                from,
                term,
                Msg::AppendReply {
                    ok: false,
                    index: prev_index,
                    hint: self.last + 1,
                    probe,
                    matched,
                },
            );
            return Ok(Step::None);
        }
        if prev_index >= self.p.base.0 {
            let mine = self.term_at(prev_index).unwrap_or(0);
            if mine != prev_term {
                // Skip the whole conflicting term, but never below the
                // committed entries.
                let start = self
                    .p
                    .runs
                    .iter()
                    .rev()
                    .find(|(i, t)| *i <= prev_index && *t == mine)
                    .map_or(self.p.base.0 + 1, |(i, _)| *i);
                let hint = start.max(self.commit + 1).min(prev_index).max(1);
                self.send(
                    from,
                    term,
                    Msg::AppendReply {
                        ok: false,
                        index: prev_index,
                        hint,
                        probe,
                        matched,
                    },
                );
                return Ok(Step::None);
            }
        }
        let write_from = self.write_from(prev_index, terms);
        let mut truncate = None;
        let mut entries = None;
        // The state is saved before the entries only when they change it: the
        // entries of a run it names cost their own fsync and no other.
        if let Some(from_i) = write_from {
            if from_i <= self.last {
                if from_i <= self.commit {
                    return Err(RaftError::CommittedConflict(from_i));
                }
                truncate = Some(from_i);
                self.p.runs.retain(|(i, _)| *i < from_i);
                self.p.configs.retain(|(i, _)| *i < from_i);
                self.last = from_i - 1;
                self.persisted = self.persisted.min(self.last);
                self.dirty = true;
            }
            for (k, t) in terms.iter().enumerate() {
                let i = prev_index + 1 + k as u64;
                if i < from_i {
                    continue;
                }
                if self.p.runs.last().map(|(_, rt)| *rt) != Some(*t) && self.run_term(i) != *t {
                    self.p.runs.push((i, *t));
                    self.dirty = true;
                }
            }
            for (i, v) in configs {
                if i >= from_i {
                    self.p.configs.push((i, v));
                    self.dirty = true;
                }
            }
            self.last = end;
            entries = Some((from_i, end));
        }
        let to = commit.min(end);
        if to > self.commit {
            self.commit = to;
        }
        self.send(
            from,
            term,
            Msg::AppendReply {
                ok: true,
                index: end,
                hint: 0,
                probe,
                matched,
            },
        );
        if truncate.is_none() && entries.is_none() {
            return Ok(Step::None);
        }
        Ok(Step::Write { truncate, entries })
    }

    fn handle_append_reply(
        &mut self,
        from: NodeId,
        ok: bool,
        index: Index,
        hint: Index,
        probe: u64,
        sent: Index,
    ) {
        let (last, base) = (self.last, self.p.base.0);
        let Some(pr) = self.progress.get_mut(&from) else {
            return;
        };
        pr.active = true;
        // A reply from before a reset still describes the log the follower
        // no longer has. Believing it would put the match point back.
        if pr.probe != 0 && probe != pr.probe {
            return;
        }
        if ok {
            if index > pr.matched {
                pr.matched = index;
            }
            pr.needs_snapshot &= pr.matched < base;
            if pr.next <= index {
                pr.next = index + 1;
            }
            while pr.inflight.front().is_some_and(|i| *i <= index) {
                pr.inflight.pop_front();
            }
            if pr.probing {
                pr.probing = false;
                pr.paused = false;
                pr.inflight.clear();
                pr.next = pr.matched + 1;
            }
            let caught_up = pr.matched == last;
            if caught_up
                && let Some(p) = &mut self.promotion
                && p.voter == from
            {
                p.acknowledged = true;
            }
            self.maybe_commit();
            if self.role != Role::Leader {
                return;
            }
            if self.transfer == Some(from) && caught_up {
                let (term, last_index) = (self.p.term, self.last);
                self.send(from, term, Msg::TimeoutNow { last_index });
            }
            if !caught_up {
                self.send_append(from);
            }
        } else {
            // A refusal below the match point, or of an earlier probe, is
            // stale. A refusal of an append sent at or below the match
            // point means the follower does not have that prefix: its disk
            // was replaced, or it came back from an older copy. A refusal
            // of a later append is a follower that has not caught up yet,
            // which probing back already handles; dropping the match point
            // there would discard a prefix the follower has. Keeping the
            // old match point probes that same index forever, so it is
            // dropped and the next probe starts at the follower's hint.
            // Replies from before the drop carry the old probe and are
            // ignored above.
            if index < pr.matched || (pr.probing && index + 1 != pr.next) {
                return;
            }
            if hint > 0 && hint <= pr.matched && sent > 0 && index <= sent {
                pr.matched = 0;
                pr.probe = pr.probe.saturating_add(1).max(1);
            }
            pr.probing = true;
            pr.paused = false;
            pr.inflight.clear();
            pr.next = hint.min(index).max(pr.matched + 1).max(1);
            // It lacks entries that are gone: the next probe, at the base,
            // goes with the next heartbeat.
            pr.needs_snapshot = pr.next <= base;
            if pr.needs_snapshot {
                pr.next = base + 1;
                pr.paused = true;
                return;
            }
            self.send_append(from);
        }
    }

    /// Records that entries through `index` are compacted away; `term` is the
    /// term of entry `index`. Only committed entries can be compacted.
    pub fn compact(&mut self, index: Index) {
        if index <= self.p.base.0 || index > self.commit {
            return;
        }
        let term = self.run_term(index);
        self.p.base = (index, term);
        let keep = self.p.runs.partition_point(|(i, _)| *i <= index);
        if keep > 1 {
            self.p.runs.drain(..keep - 1);
        }
        self.dirty = true;
    }

    /// The log's base, and the configuration there.
    pub fn base(&self) -> Base {
        let (index, term) = self.p.base;
        let at = self.p.configs.iter().rev().find(|(i, _)| *i <= index);
        Base {
            index,
            term,
            membership: at.map(|(_, m)| m.clone()).unwrap_or_default(),
        }
    }

    /// Whether this log lacks entry `index` of `term`, which a leader
    /// committed, and so needs the snapshot that stands for it. A log that
    /// holds the entry learns of the commit from the leader instead.
    pub fn lacks(&self, index: Index, term: Term) -> bool {
        self.role != Role::Leader && index > self.commit && self.term_at(index) != Some(term)
    }

    /// Takes a snapshot of what a leader committed in place of the log
    /// ([`Raft::lacks`]): the driver replaces its entries, of which none
    /// after the commit index can have committed (a majority holds
    /// `base.index`, which this log does not).
    pub fn install(&mut self, base: Base) {
        let Base {
            index,
            term,
            membership,
        } = base;
        self.p.base = (index, term);
        self.p.runs = vec![(index, term)];
        self.p.configs = vec![(index, membership)];
        self.last = index;
        self.persisted = index;
        self.commit = index;
        self.dirty = true;
    }
}

#[cfg(test)]
mod tests;
