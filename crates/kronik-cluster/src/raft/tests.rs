//! A seeded simulation of whole groups: a network that delays, drops,
//! duplicates, reorders and partitions, replicas that crash and lose what
//! they had not fsynced, and the Raft safety properties checked after every
//! step. Re-run one seed with `KRONIK_RAFT_SEED=<n>`.

use super::*;
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        self.below(1000) < per_mille
    }
}

/// One entry: its term and a payload unique across the run.
type Entry = (Term, u64);

struct Replica {
    raft: Option<Raft>,
    seed: u64,
    saved: Persistent,
    log: Vec<Entry>,
    /// The fsynced prefix of `log`; a crash keeps only this much.
    durable: Index,
    /// A promotion in the send buffer, not eligible for local fsync yet.
    staged: Option<(Index, Term)>,
    commit_seen: Index,
}

struct Packet {
    at: u64,
    env: Envelope,
    data: Vec<Entry>,
}

struct Sim {
    rng: Rng,
    now: u64,
    nodes: BTreeMap<NodeId, Replica>,
    net: Vec<Packet>,
    cut: BTreeSet<(NodeId, NodeId)>,
    leaders: BTreeMap<Term, NodeId>,
    committed: BTreeMap<Index, Entry>,
    next_payload: u64,
    drop_per_mille: u64,
    max_delay: u64,
    proposing: bool,
    /// Per-mille chances per step of a crash and of a partition change.
    crash_per_mille: u64,
    cut_per_mille: u64,
    /// Per-mille chance per step that a replica compacts its log.
    compact_per_mille: u64,
    /// How many snapshots were installed, when replicas install them.
    installs: Option<u64>,
    planted: Option<Planted>,
    /// Leaders change the membership now and then ([`changed`]).
    changes: bool,
    /// A sole voter's reserved promotions, by index and unique entry (#1828).
    promotions: Vec<(Index, Entry)>,
    /// Appends now and then go short of what the core named, as a driver
    /// sends them when the entries do not fit one message (#1541).
    short: bool,
}

fn cfg(id: NodeId, seed: u64) -> Config {
    let mut c = Config::new(id, seed);
    // Small batches and short timeouts make more elections and more
    // partially replicated terms per run.
    c.max_append_entries = [1, 2, 4][(seed % 3) as usize];
    c.max_inflight = 3;
    c.election_ticks = [4, 6, 10][(seed / 3 % 3) as usize];
    c
}

impl Sim {
    fn new(seed: u64, ids: &[NodeId]) -> Sim {
        let voters: BTreeSet<NodeId> = ids.iter().copied().collect();
        let mut nodes = BTreeMap::new();
        for &id in ids {
            let saved = Persistent {
                configs: vec![(0, Membership::voters(voters.clone()))],
                ..Persistent::default()
            };
            let raft = Raft::new(cfg(id, seed), saved.clone(), 0, 0);
            nodes.insert(
                id,
                Replica {
                    raft: Some(raft),
                    seed,
                    saved,
                    log: Vec::new(),
                    durable: 0,
                    staged: None,
                    commit_seen: 0,
                },
            );
        }
        Sim {
            rng: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            now: 0,
            nodes,
            net: Vec::new(),
            cut: BTreeSet::new(),
            leaders: BTreeMap::new(),
            committed: BTreeMap::new(),
            next_payload: 1,
            drop_per_mille: [0, 50, 200][(seed / 9 % 3) as usize],
            max_delay: [2, 4, 8][(seed / 27 % 3) as usize],
            proposing: true,
            crash_per_mille: [5, 20, 60][(seed / 81 % 3) as usize],
            cut_per_mille: [10, 40][(seed / 243 % 2) as usize],
            compact_per_mille: 0,
            installs: None,
            planted: None,
            changes: false,
            promotions: Vec::new(),
            short: false,
        }
    }

    /// Adds replicas that start empty and without a configuration: they
    /// never campaign until a configuration that names them reaches them.
    fn spares(&mut self, seed: u64, ids: &[NodeId]) {
        for &id in ids {
            self.nodes.insert(
                id,
                Replica {
                    raft: Some(Raft::new(cfg(id, seed), Persistent::default(), 0, 0)),
                    seed,
                    saved: Persistent::default(),
                    log: Vec::new(),
                    durable: 0,
                    staged: None,
                    commit_seen: 0,
                },
            );
        }
    }

    /// Plants `bug` in every replica, also after it restarts.
    fn plant(&mut self, bug: Planted) {
        self.planted = Some(bug);
        for raft in self.nodes.values_mut().filter_map(|r| r.raft.as_mut()) {
            raft.planted = Some(bug);
        }
    }

    /// Persists, writes and sends what `id`'s core asked for.
    fn drive(&mut self, id: NodeId, step: Step, data: &[Entry], first: Index) {
        let Some(rep) = self.nodes.get_mut(&id) else {
            return;
        };
        let Some(raft) = rep.raft.as_mut() else {
            return;
        };
        // The simulated log includes the leader's send buffer. Discard only
        // that reservation if the leader gave up before the learner's ack.
        if let Some((at, term)) = rep.staged.take()
            && (raft.term() != term || raft.role() != Role::Leader)
        {
            assert_eq!(rep.log.len() as Index, at);
            assert!(rep.durable < at);
            rep.log.pop();
        }
        if raft.waiting_for_promotion() {
            rep.staged = Some((raft.last_index(), raft.term()));
        }
        if let Step::Write { truncate, entries } = step {
            if let Some(t) = truncate {
                rep.log.truncate((t - 1) as usize);
                rep.durable = rep.durable.min(t - 1);
            }
            if let Some(p) = raft.take_persistent() {
                rep.saved = p;
            }
            if let Some((lo, hi)) = entries {
                assert_eq!(rep.log.len() as u64 + 1, lo, "write must follow the log");
                for i in lo..=hi {
                    rep.log.push(data[(i - first) as usize]);
                }
                rep.durable = hi;
                raft.local_persisted(hi);
            }
        }
        if let Some(p) = raft.take_persistent() {
            rep.saved = p;
        }
        if let Some(at) = raft.take_noop() {
            assert_eq!(rep.log.len() as u64 + 1, at);
            let payload = self.next_payload;
            self.next_payload += 1;
            rep.log.push((raft.term(), payload));
        }
        assert_eq!(
            rep.log.len() as u64,
            raft.last_index(),
            "core and log disagree on {id}"
        );
        let out = raft.take_messages();
        let commit = raft.commit();
        let leader_term = (raft.role() == Role::Leader).then(|| raft.term());
        let log = rep.log.clone();
        for mut env in out {
            if let Msg::Append {
                prev_index,
                terms,
                configs,
                ..
            } = &mut env.msg
                && self.short
                && terms.len() > 1
                && self.rng.chance(500)
            {
                let named = *prev_index + terms.len() as u64;
                let sent = *prev_index + 1 + self.rng.below(terms.len() as u64 - 1);
                terms.truncate((sent - *prev_index) as usize);
                configs.retain(|(i, _)| *i <= sent);
                raft.sent_through(env.to, named, sent);
            }
            let data = match &env.msg {
                Msg::Append {
                    prev_index, terms, ..
                } => (0..terms.len())
                    .map(|k| log[(*prev_index as usize) + k])
                    .collect(),
                _ => Vec::new(),
            };
            if let Msg::Append {
                prev_index, terms, ..
            } = &env.msg
            {
                assert!(
                    terms.is_empty() || *prev_index >= raft.base().index,
                    "{id} sends compacted entries"
                );
                for (k, t) in terms.iter().enumerate() {
                    assert_eq!(
                        *t,
                        data[k].0,
                        "append names entry {} with another term",
                        prev_index + 1 + k as u64
                    );
                }
            }
            let delay = 1 + self.rng.below(self.max_delay);
            self.net.push(Packet {
                at: self.now + delay,
                env,
                data,
            });
        }
        if let Some(t) = leader_term {
            let prev = self.leaders.insert(t, id);
            assert!(
                prev.is_none() || prev == Some(id),
                "two leaders in term {t}: {prev:?} and {id}"
            );
        }
        self.check_commit(id, commit);
    }

    fn check_commit(&mut self, id: NodeId, commit: Index) {
        let Some(rep) = self.nodes.get_mut(&id) else {
            return;
        };
        assert!(
            commit <= rep.log.len() as u64,
            "{id} commits {commit} past its log"
        );
        let from = rep.commit_seen.min(commit);
        for i in from + 1..=commit {
            let e = rep.log[(i - 1) as usize];
            match self.committed.get(&i) {
                Some(c) => assert_eq!(*c, e, "{id} committed another entry at {i}"),
                None => {
                    self.committed.insert(i, e);
                }
            }
        }
        rep.commit_seen = rep.commit_seen.max(commit);
    }

    fn check_logs(&self) {
        let logs: Vec<(&NodeId, &Vec<Entry>)> =
            self.nodes.iter().map(|(id, r)| (id, &r.log)).collect();
        for (a, la) in &logs {
            for (b, lb) in &logs {
                if a >= b {
                    continue;
                }
                let n = la.len().min(lb.len());
                // Log matching: the last index where both hold the same
                // term implies identical prefixes.
                if let Some(k) = (0..n).rev().find(|&k| la[k].0 == lb[k].0) {
                    assert_eq!(
                        la[..=k],
                        lb[..=k],
                        "logs of {a} and {b} diverge before {}",
                        k + 1
                    );
                }
            }
        }
    }

    fn step(&mut self) {
        self.now += 1;
        assert!(self.net.len() < 1_000, "the replicas flood the network");
        let mut due = Vec::new();
        let mut keep = Vec::new();
        for p in self.net.drain(..) {
            if p.at <= self.now {
                due.push(p)
            } else {
                keep.push(p)
            }
        }
        self.net = keep;
        while !due.is_empty() {
            let k = self.rng.below(due.len() as u64) as usize;
            let p = due.swap_remove(k);
            if self.cut.contains(&(p.env.from, p.env.to)) || self.rng.chance(self.drop_per_mille) {
                continue;
            }
            if self.rng.chance(20) {
                self.net.push(Packet {
                    at: self.now + 1 + self.rng.below(self.max_delay),
                    env: p.env.clone(),
                    data: p.data.clone(),
                });
            }
            let to = p.env.to;
            let first = match &p.env.msg {
                Msg::Append { prev_index, .. } => prev_index + 1,
                _ => 0,
            };
            let step = {
                let Some(raft) = self.nodes.get_mut(&to).and_then(|r| r.raft.as_mut()) else {
                    continue;
                };
                raft.step(p.env)
                    .expect("a correct leader never rewrites a committed entry")
            };
            self.drive(to, step, &p.data, first);
        }
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            if let Some(raft) = self.nodes.get_mut(&id).and_then(|r| r.raft.as_mut()) {
                raft.tick();
            } else {
                continue;
            }
            self.drive(id, Step::None, &[], 0);
            self.leader_work(id);
            self.snapshots(id);
        }
        self.check_logs();
    }

    /// Compaction now and then, and the pull of a snapshot by a follower
    /// that a leader it can reach no longer has the entries for. The logs
    /// here stay whole; a leader must not send what it compacted.
    fn snapshots(&mut self, id: NodeId) {
        if self.rng.chance(self.compact_per_mille)
            && let Some(rep) = self.nodes.get_mut(&id)
            && let Some(raft) = rep.raft.as_mut()
        {
            raft.compact(raft.commit());
            if let Some(p) = raft.take_persistent() {
                rep.saved = p;
            }
        }
        if self.installs.is_none() || !self.rng.chance(100) {
            return;
        }
        let Some((base, log)) = self.nodes.iter().find_map(|(l, r)| {
            let raft = r.raft.as_ref()?;
            let reachable = !self.cut.contains(&(*l, id)) && !self.cut.contains(&(id, *l));
            let member = raft.membership().members().contains(&id);
            (*l != id && reachable && member && raft.role() == Role::Leader)
                .then(|| (raft.base(), r.log.clone()))
        }) else {
            return;
        };
        let Some(rep) = self.nodes.get_mut(&id) else {
            return;
        };
        if let Some(raft) = rep.raft.as_mut()
            && raft.lacks(base.index, base.term)
        {
            rep.log = log[..base.index as usize].to_vec();
            rep.durable = base.index;
            raft.install(base);
            self.installs = self.installs.map(|n| n + 1);
            self.drive(id, Step::None, &[], 0);
        }
    }

    /// A leader proposes now and then, and changes the membership now and
    /// then when changes are on; its own fsync lags.
    fn leader_work(&mut self, id: NodeId) {
        let propose = self.rng.chance(300) && self.proposing;
        let n = 1 + self.rng.below(3);
        let fsync = self.rng.chance(500);
        let change = self.changes && self.proposing && self.rng.chance(30);
        let ids: Vec<NodeId> = match change {
            true => self.nodes.keys().copied().collect(),
            false => Vec::new(),
        };
        let Some(rep) = self.nodes.get_mut(&id) else {
            return;
        };
        let Some(raft) = rep.raft.as_mut() else {
            return;
        };
        if raft.role() != Role::Leader {
            return;
        }
        if propose && let Ok(first) = raft.propose(n) {
            if let Some(p) = raft.take_persistent() {
                rep.saved = p;
            }
            assert_eq!(rep.log.len() as u64 + 1, first);
            for _ in 0..n {
                rep.log.push((raft.term(), self.next_payload));
                self.next_payload += 1;
            }
        }
        // Refusals (not ready, a change pending) are the core's to make.
        if change
            && let Some(next) = changed(&mut self.rng, id, &raft.membership(), &ids)
            && let Ok(at) = raft.propose_config(next)
        {
            if let Some(p) = raft.take_persistent() {
                rep.saved = p;
            }
            assert_eq!(rep.log.len() as u64 + 1, at);
            let entry = (raft.term(), self.next_payload);
            if raft.waiting_for_promotion() {
                self.promotions.push((at, entry));
            }
            rep.log.push(entry);
            self.next_payload += 1;
        }
        if fsync {
            rep.durable = rep.log.len() as u64 - u64::from(raft.waiting_for_promotion());
            raft.local_persisted(rep.durable);
        }
        self.drive(id, Step::None, &[], 0);
    }

    fn crash(&mut self, id: NodeId) {
        if let Some(rep) = self.nodes.get_mut(&id) {
            rep.raft = None;
            rep.staged = None;
            rep.log.truncate(rep.durable as usize);
        }
    }

    /// Unlike a crash this loses the fsynced log, term and vote as well.
    /// Fence the identity: even `heal` must not restart it. Leave packets
    /// on the wire and the history of leaders and commits in the oracle.
    fn lose_disk(&mut self, id: NodeId) {
        self.nodes.remove(&id).expect("lost an existing disk");
    }

    /// Propose the next configuration on a settled leader. The normal
    /// simulation steps do the replication and the leader's delayed fsync.
    fn configure(&mut self, leader: NodeId, next: Membership) -> Index {
        let rep = self.nodes.get_mut(&leader).unwrap();
        let raft = rep.raft.as_mut().unwrap();
        let at = raft.propose_config(next).unwrap();
        assert_eq!(rep.log.len() as Index + 1, at);
        rep.log.push((raft.term(), self.next_payload));
        self.next_payload += 1;
        self.drive(leader, Step::None, &[], 0);
        at
    }

    fn restart(&mut self, id: NodeId) {
        if let Some(rep) = self.nodes.get_mut(&id)
            && rep.raft.is_none()
        {
            rep.seed = rep.seed.wrapping_add(1);
            let last = rep.log.len() as u64;
            let mut raft = Raft::new(cfg(id, rep.seed), rep.saved.clone(), last, 0);
            raft.planted = self.planted;
            rep.raft = Some(raft);
            rep.durable = last;
        }
    }

    fn faults(&mut self) {
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        let pick = ids[self.rng.below(ids.len() as u64) as usize];
        let r = self.rng.below(1000);
        let (c, k) = (self.crash_per_mille, self.cut_per_mille);
        if r < c {
            self.crash(pick);
        } else if r < 3 * c {
            self.restart(pick);
        } else if r < 3 * c + k / 2 {
            let other = ids[self.rng.below(ids.len() as u64) as usize];
            if other != pick {
                self.cut.insert((pick, other));
                if self.rng.chance(700) {
                    self.cut.insert((other, pick));
                }
            }
        } else if r < 3 * c + k {
            for &o in &ids {
                if o != pick {
                    self.cut.insert((pick, o));
                    self.cut.insert((o, pick));
                }
            }
        } else if r < 3 * c + 3 * k {
            self.cut.clear();
        }
    }

    fn heal(&mut self) {
        self.cut.clear();
        self.drop_per_mille = 0;
        // Liveness needs messages much faster than election timeouts.
        self.max_delay = 1;
        self.proposing = false;
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            self.restart(id);
        }
    }

    fn leader(&self) -> Option<NodeId> {
        self.nodes
            .iter()
            .find(|(_, r)| r.raft.as_ref().is_some_and(|x| x.role() == Role::Leader))
            .map(|(id, _)| *id)
    }

    /// After healing, a leader appears and every member of its configuration
    /// commits all of it.
    fn converge(&mut self, seed: u64) {
        self.heal();
        for _ in 0..2000 {
            self.step();
            if let Some(l) = self.leader() {
                let rl = &self.nodes[&l];
                let raft = rl.raft.as_ref().expect("leader is up");
                let target = raft.last_index();
                let members = raft.membership().members();
                if raft.commit() == target
                    && self
                        .nodes
                        .iter()
                        .filter(|(id, _)| members.contains(id))
                        .all(|(_, r)| r.raft.as_ref().is_some_and(|x| x.commit() == target))
                {
                    return;
                }
            }
        }
        for (id, r) in &self.nodes {
            let x = r.raft.as_ref().expect("up");
            eprintln!(
                "{id}: {:?} term {} last {} commit {} leader {:?} persisted {} durable {} peers {:?} configs {:?}",
                x.role(),
                x.term(),
                x.last_index(),
                x.commit(),
                x.leader(),
                x.persisted,
                r.durable,
                x.peers(),
                x.persistent().configs
            );
        }
        panic!("seed {seed}: no convergence after healing");
    }
}

// Batch size, election timeout, loss, delay and crashes each take three
// values. The partition rate is the high digit: the first 243 seeds see
// the higher rate only once. Run a whole period in every simulation.
const GRID_SIZE: u64 = 3 * 3 * 3 * 3 * 3 * 2;

fn seeds() -> std::ops::RangeInclusive<u64> {
    match std::env::var("KRONIK_RAFT_SEED") {
        Ok(s) => {
            let seed = s.parse().expect("KRONIK_RAFT_SEED is a number");
            seed..=seed
        }
        Err(_) => 1..=GRID_SIZE,
    }
}

/// One seed's faults over `ids`, then their end, with `bug` planted.
fn run(seed: u64, ids: &[NodeId], bug: Option<Planted>) -> Sim {
    faults_then_converge(Sim::new(seed, ids), seed, bug)
}

/// As [`run`], with `spares` beside the voters `ids`, and leaders that
/// change the membership among them all.
fn run_changing(seed: u64, ids: &[NodeId], spares: &[NodeId], bug: Option<Planted>) -> Sim {
    let mut sim = Sim::new(seed, ids);
    sim.spares(seed, spares);
    sim.changes = true;
    faults_then_converge(sim, seed, bug)
}

fn faults_then_converge(mut sim: Sim, seed: u64, bug: Option<Planted>) -> Sim {
    if let Some(bug) = bug {
        sim.plant(bug);
    }
    sim.compact_per_mille = [0, 10, 100][(seed % 3) as usize];
    sim.installs = Some(0);
    for _ in 0..1500 {
        sim.faults();
        sim.step();
    }
    // Count only promotions committed before healing. A timed-out
    // reservation can leave a different entry committed at the same index.
    sim.promotions
        .retain(|(at, entry)| sim.committed.get(at) == Some(entry));
    sim.converge(seed);
    sim
}

/// One change of `m` among `ids` that the leader `me` makes, one voter at
/// most: a learner added, a learner promoted, a voter removed or a learner
/// removed. A removed replica keeps its log and can be added again. As with
/// a member's planner (`next_membership`), a leader does not remove itself:
/// one that did and lost its leadership before the change committed holds
/// the longest log, does not campaign, and refuses its vote to the voters it
/// left, and while they need it the group has no leader (ADR 0168).
fn changed(rng: &mut Rng, me: NodeId, m: &Membership, ids: &[NodeId]) -> Option<Membership> {
    let outside: BTreeSet<NodeId> = ids
        .iter()
        .copied()
        .filter(|id| !m.members().contains(id))
        .collect();
    let mut next = m.clone();
    match rng.below(4) {
        0 => {
            next.learners.insert(pick(rng, &outside)?);
        }
        1 => {
            let l = pick(rng, &m.learners)?;
            next.learners.remove(&l);
            next.voters.insert(l);
        }
        2 => {
            let others = m.voters.iter().copied().filter(|v| *v != me).collect();
            next.voters.remove(&pick(rng, &others)?);
        }
        3 => {
            next.learners.remove(&pick(rng, &m.learners)?);
        }
        _ => return None,
    }
    Some(next)
}

fn pick(rng: &mut Rng, from: &BTreeSet<NodeId>) -> Option<NodeId> {
    let k = rng.below(from.len() as u64) as usize;
    from.iter().nth(k).copied()
}

/// What changed from `a` to `b`, as [`changed`] names it.
fn change_of(a: &Membership, b: &Membership) -> &'static str {
    if b.learners.difference(&a.members()).next().is_some() {
        "learner added"
    } else if b.voters.difference(&a.voters).next().is_some() {
        "learner promoted"
    } else if a.voters.difference(&b.voters).next().is_some() {
        "voter removed"
    } else if a.learners.difference(&b.learners).next().is_some() {
        "learner removed"
    } else {
        "none"
    }
}

#[test]
fn three_replicas_stay_safe_under_faults_and_converge() {
    let mut installs = 0;
    for seed in seeds() {
        let sim = run(seed, &[1, 2, 3], None);
        assert!(!sim.committed.is_empty(), "seed {seed}: nothing committed");
        installs += sim.installs.unwrap_or(0);
    }
    assert!(
        installs > 0 || std::env::var("KRONIK_RAFT_SEED").is_ok(),
        "no replica installed a snapshot"
    );
}

/// Appends go short of what the core named and the driver moves the
/// cursor back to what it sent (#1541): still safe, and still converging.
#[test]
fn short_appends_stay_safe_under_faults_and_converge() {
    for seed in seeds() {
        let mut sim = Sim::new(seed, &[1, 2, 3]);
        sim.short = true;
        faults_then_converge(sim, seed, None);
    }
}

#[test]
fn five_replicas_stay_safe_under_faults_and_converge() {
    for seed in seeds() {
        run(seed, &[1, 2, 3, 4, 5], None);
    }
}

/// Leaders change the membership at random steps among the crashes, losses
/// and partitions, with the checks of the fixed groups (#1190): three voters
/// and two spares, and four voters and a spare, where a change before the
/// leader's first entry has committed can lose a committed entry (the planted
/// bugs). Every kind of change commits in some seed of each.
#[test]
fn membership_changes_stay_safe_under_faults_and_converge() {
    changes_stay_safe(&[1, 2, 3], &[4, 5]);
}

#[test]
fn membership_changes_of_four_voters_stay_safe_under_faults_and_converge() {
    changes_stay_safe(&[1, 2, 3, 4], &[5]);
}

fn changes_stay_safe(ids: &[NodeId], spares: &[NodeId]) {
    let mut changes = BTreeMap::<&str, usize>::new();
    for seed in seeds() {
        let sim = run_changing(seed, ids, spares, None);
        *changes.entry("second voter promoted").or_default() += sim.promotions.len();
        let leader = sim.leader().expect("a leader after converging");
        let raft = sim.nodes[&leader].raft.as_ref().expect("up");
        for w in raft.persistent().configs.windows(2) {
            *changes.entry(change_of(&w[0].1, &w[1].1)).or_default() += 1;
        }
    }
    eprintln!("committed changes: {changes:?}");
    for kind in [
        "learner added",
        "learner promoted",
        "second voter promoted",
        "voter removed",
        "learner removed",
    ] {
        assert!(
            changes.get(kind).is_some_and(|&n| n > 0) || std::env::var("KRONIK_RAFT_SEED").is_ok(),
            "no seed committed a {kind}: {changes:?}"
        );
    }
}

/// A simulation that a known bug passes checks nothing: for each safety
/// property it checks, a seed in the normal grid must break it (ADR 0168).
/// The scan ends at the first one; Figure 8's is the 454th.
#[test]
fn the_simulation_catches_planted_bugs() {
    for (bug, broken) in [
        (Planted::CommitsEarlierTerms, "committed another entry"),
        (Planted::VotesForAnyLog, "committed another entry"),
        (Planted::VotesForAnyLog, "diverge before"),
        (Planted::ForgetsItsVote, "two leaders in term"),
        (Planted::ChangesWhilePending, "committed another entry"),
        (Planted::ChangesBeforeReady, "committed another entry"),
    ] {
        // Ongaro's counterexample to a change before the leader's first
        // entry has committed starts from four voters: none of 3,400 seeds
        // of three voters and two spares loses a committed entry to it.
        let sim = |seed| match bug {
            Planted::ChangesWhilePending | Planted::ChangesBeforeReady => {
                run_changing(seed, &[1, 2, 3, 4], &[5], Some(bug))
            }
            _ => run(seed, &[1, 2, 3], Some(bug)),
        };
        let caught = (1..=GRID_SIZE).any(|seed| {
            let Err(panic) = std::panic::catch_unwind(|| sim(seed)) else {
                return false;
            };
            let what = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or_default();
            eprintln!("{bug:?}: seed {seed}: {what}");
            what.contains(broken)
        });
        assert!(caught, "no seed of {bug:?}: {broken}");
    }
}

/// A leader changes the membership only once an entry of its term has
/// committed, and not while a change is uncommitted: the core's checks at the
/// moment of the proposal, which hold when the leadership or the pending
/// change moved after the member's planner looked (#1190).
#[test]
fn a_leader_changes_the_membership_once_ready_and_one_change_at_a_time() {
    let saved = Persistent {
        configs: vec![(0, Membership::voters([1]))],
        ..Persistent::default()
    };
    let mut raft = Raft::new(cfg(1, 43), saved, 0, 0);
    while raft.role() != Role::Leader {
        raft.tick();
    }
    let learner = Membership {
        voters: [1].into(),
        learners: [2].into(),
    };
    // Its first entry is reserved and not yet fsynced.
    assert_eq!(
        raft.propose_config(learner.clone()),
        Err(RaftError::NotReady)
    );
    raft.local_persisted(1);
    assert_eq!(raft.propose_config(learner), Ok(2));
    let promoted = Membership::voters([1, 2]);
    assert_eq!(raft.check_config(&promoted), Err(RaftError::ConfigPending));
    raft.local_persisted(2);
    assert_eq!(raft.propose_config(promoted), Ok(3));
    // Neither another change nor an ordinary record can follow the held
    // reservation until the second voter acknowledges it.
    assert!(raft.waiting_for_promotion());
    assert_eq!(raft.propose(1), Err(RaftError::ConfigPending));
    assert_eq!(raft.commit(), 2);
    assert_eq!(
        raft.propose_config(Membership::voters([1])),
        Err(RaftError::ConfigPending)
    );
}

/// A sole leader and a caught-up learner, just as the planner promotes it.
fn promoting_second_voter() -> Raft {
    let p = Persistent {
        configs: vec![(
            0,
            Membership {
                voters: [1].into(),
                learners: [2].into(),
            },
        )],
        ..Persistent::default()
    };
    let mut raft = Raft::new(Config::new(1, 1), p, 0, 0);
    while raft.role() != Role::Leader {
        raft.tick();
    }
    assert_eq!(raft.take_noop(), Some(1));
    raft.local_persisted(1);
    raft.step(success(1)).unwrap();
    raft.take_messages();
    assert_eq!(raft.propose_config(Membership::voters([1, 2])), Ok(2));
    assert_eq!(appends(&mut raft), [(1, 1)]);
    raft
}

/// #1828: activity, votes and replies through the old log are not an ack
/// of the promotion. Even a delayed success cannot match the reused LSN.
#[test]
fn a_silent_second_voter_does_not_strand_the_leader() {
    for responsive in [false, true] {
        let mut raft = promoting_second_voter();
        for _ in 0..2 * raft.cfg.election_ticks {
            if responsive {
                for msg in [Msg::HeartbeatReply, Msg::VoteReply { granted: true }] {
                    raft.step(Envelope { msg, ..success(1) }).unwrap();
                }
                raft.step(success(1)).unwrap();
            }
            raft.tick();
        }
        assert_eq!(raft.role(), Role::Leader);
        assert_eq!(raft.voters(), [1].into());
        assert_eq!(raft.membership().learners, [2].into());
        assert_eq!(raft.membership_index(), 0);
        assert_eq!(raft.take_noop(), Some(2));
        assert_eq!(raft.term_at(2), Some(2));
        raft.step(success(2)).unwrap();
        assert_eq!(raft.peers()[0].matched, 0);
        raft.local_persisted(2);
        assert_eq!(raft.propose(1), Ok(3));
        raft.local_persisted(3);
        assert_eq!(raft.commit(), 3);
        assert_eq!(raft.check_config(&Membership::voters([1, 2])), Ok(()));
    }
}

#[test]
fn a_restart_discards_only_an_unwritten_promotion() {
    let mut raft = promoting_second_voter();
    let state = raft.take_persistent().unwrap();
    // The state is persisted before the envelope, but until the learner's
    // ack arrives the sole voter's durable log ends at the previous entry.
    let mut before = Raft::new(Config::new(1, 1), state.clone(), 1, 0);
    for _ in 0..2 * before.cfg.election_ticks {
        before.tick();
    }
    assert_eq!(before.take_noop(), Some(2));
    before.local_persisted(2);
    assert_eq!(before.commit(), 2);
    assert_eq!(before.voters(), [1].into());

    // Conversely, never infer a pending promotion from a low applied
    // index. A configuration on disk may already have committed.
    let mut after = Raft::new(Config::new(1, 1), state, 2, 0);
    for _ in 0..4 * after.cfg.election_ticks {
        after.tick();
    }
    assert_ne!(after.role(), Role::Leader);
    assert_eq!(after.voters(), [1, 2].into());
    assert_eq!(after.last_index(), 2);
}

#[test]
fn an_acknowledged_second_voter_is_required_from_then_on() {
    let mut raft = promoting_second_voter();
    for _ in 1..raft.cfg.election_ticks {
        raft.tick();
    }
    raft.step(success(2)).unwrap();
    assert_eq!(raft.commit(), 1);
    raft.local_persisted(2);
    assert_eq!(raft.commit(), 2);
    assert_eq!(raft.propose(1), Ok(3));
    raft.local_persisted(3);
    for _ in 0..2 * raft.cfg.election_ticks {
        raft.tick();
    }
    assert_ne!(raft.role(), Role::Leader);
    assert_eq!(raft.voters(), [1, 2].into());
    assert_eq!(raft.commit(), 2);
    assert_eq!(raft.last_index(), 3);
}

/// A vote is persisted before its answer goes out and holds after a restart.
/// The simulation hardly finds a vote that only a restart forgets: the voter
/// has to crash between the votes for two candidates of one term.
#[test]
fn a_restarted_replica_keeps_its_vote() {
    let vote = |from| Envelope {
        from,
        to: 1,
        term: 1,
        msg: Msg::Vote {
            last_index: 0,
            last_term: 0,
            force: false,
        },
    };
    let answer = |raft: &mut Raft, from| {
        raft.step(vote(from)).expect("a vote is answered");
        let out = raft.take_messages();
        assert_eq!(out.len(), 1);
        matches!(out[0].msg, Msg::VoteReply { granted: true })
    };
    let saved = Persistent {
        term: 1,
        configs: vec![(0, Membership::voters([1, 2, 3]))],
        ..Persistent::default()
    };
    let mut raft = Raft::new(cfg(1, 31), saved, 0, 0);
    assert!(answer(&mut raft, 2), "the first candidate's vote");
    let saved = raft.take_persistent().expect("a vote is persisted");
    assert_eq!((saved.term, saved.vote), (1, Some(2)));
    let mut raft = Raft::new(cfg(1, 32), saved, 0, 0);
    assert!(!answer(&mut raft, 3), "a second vote in the term");
    assert!(answer(&mut raft, 2), "the same vote again");
}

/// An append of `terms` after `prev`, from the leader of `term`.
fn append(
    from: NodeId,
    term: Term,
    prev: (Index, Term),
    terms: &[Term],
    configs: Vec<(Index, Membership)>,
) -> Envelope {
    Envelope {
        from,
        to: 2,
        term,
        msg: Msg::Append {
            prev_index: prev.0,
            prev_term: prev.1,
            terms: terms.to_vec(),
            configs,
            commit: 0,
            probe: 0,
            matched: 0,
        },
    }
}

/// A heartbeat from the leader of `term`.
fn heartbeat(from: NodeId, term: Term) -> Envelope {
    Envelope {
        from,
        to: 2,
        term,
        msg: Msg::Heartbeat {
            commit: 0,
            commit_term: 0,
        },
    }
}

/// What a follower's driver is asked to write for an append.
fn write(truncate: Option<Index>, entries: (Index, Index)) -> Result<Step, RaftError> {
    Ok(Step::Write {
        truncate,
        entries: Some(entries),
    })
}

/// The driver's save, before it writes: the state the core asks to have
/// saved replaces `saved`. Whether it asked.
fn save(raft: &mut Raft, saved: &mut Persistent) -> bool {
    raft.take_persistent().map(|p| *saved = p).is_some()
}

/// A follower's state is saved before the entries it describes, and only
/// when an append changed it: the entries of a run that the state names
/// already cost their own fsync and no other (#1189).
#[test]
fn a_follower_persists_its_state_only_when_an_append_changes_it() {
    let voters = Membership::voters([1, 2, 3]);
    let saved = Persistent {
        configs: vec![(0, voters.clone())],
        ..Persistent::default()
    };
    let mut raft = Raft::new(cfg(2, 31), saved, 0, 0);
    // A new leader's heartbeat: the term is saved with it, so what the
    // appends after it ask for is their own.
    let hears = |raft: &mut Raft, from, term| {
        raft.step(heartbeat(from, term)).expect("a heartbeat");
        let saved = raft.take_persistent().expect("a new term is persisted");
        assert_eq!(saved.term, term);
    };

    hears(&mut raft, 1, 1);
    let step = raft.step(append(1, 1, (0, 0), &[1, 1], Vec::new()));
    assert_eq!(step, write(None, (1, 2)));
    let saved = raft.take_persistent().expect("a term's first entries");
    assert_eq!(saved.runs, [(1, 1)]);

    // More of the same term change nothing that is saved.
    let step = raft.step(append(1, 1, (2, 1), &[1, 1], Vec::new()));
    assert_eq!(step, write(None, (3, 4)));
    assert_eq!(raft.take_persistent(), None, "entries of a run it holds");

    // Member 3 leads term 2, and its first entry starts the next run. Only
    // this member gets it: member 3 loses it with what it had not fsynced.
    hears(&mut raft, 3, 2);
    let step = raft.step(append(3, 2, (4, 1), &[2], Vec::new()));
    assert_eq!(step, write(None, (5, 5)));
    let saved = raft.take_persistent().expect("a new term's first entry");
    assert_eq!(saved.runs, [(1, 1), (5, 2)]);

    // Member 1 leads term 3 with an entry 5 that it wrote as term 1's leader:
    // this member's entry 5 goes with its run, and no run starts.
    hears(&mut raft, 1, 3);
    let step = raft.step(append(1, 3, (4, 1), &[1], Vec::new()));
    assert_eq!(step, write(Some(5), (5, 5)));
    let saved = raft.take_persistent().expect("a truncation");
    assert_eq!(saved.runs, [(1, 1)]);

    let step = raft.step(append(1, 3, (5, 1), &[3], Vec::new()));
    assert_eq!(step, write(None, (6, 6)));
    let saved = raft.take_persistent().expect("a new term's first entry");
    assert_eq!(saved.runs, [(1, 1), (6, 3)]);
    let learner = Membership {
        voters: [1, 2, 3].into(),
        learners: [4].into(),
    };
    let step = raft.step(append(1, 3, (6, 3), &[3], vec![(7, learner.clone())]));
    assert_eq!(step, write(None, (7, 7)));
    let saved = raft.take_persistent().expect("a configuration");
    assert_eq!(saved.configs, [(0, voters), (7, learner)]);
    assert_eq!(saved.runs, [(1, 1), (6, 3)]);
    assert_eq!(raft.take_persistent(), None, "once after each change");
}

/// A member that stops after it cut a suffix of its log, and before it saved
/// the state without it, starts on a state that names a run past the end of
/// its log. It saves the state again before it writes: the entries that
/// follow can be of an earlier term and start no run, and the start after
/// them must not read them under the run that was cut (#1189).
#[test]
fn a_state_saved_ahead_of_its_log_is_saved_again_before_entries_follow() {
    let voters = Membership::voters([1, 2, 3]);
    let mut saved = Persistent {
        configs: vec![(0, voters.clone())],
        ..Persistent::default()
    };
    let mut raft = Raft::new(cfg(2, 37), saved.clone(), 0, 0);
    // Entries 1 to 5 of term 1. Then 6 and 7 of term 2, which only this
    // member keeps: member 3 led it and lost what it had not fsynced.
    let step = raft.step(append(1, 1, (0, 0), &[1; 5], Vec::new()));
    assert_eq!(step, write(None, (1, 5)));
    save(&mut raft, &mut saved);
    let step = raft.step(append(3, 2, (5, 1), &[2, 2], Vec::new()));
    assert_eq!(step, write(None, (6, 7)));
    save(&mut raft, &mut saved);
    // Member 1 leads term 3 with entries 6 and 7 that it wrote as term 1's
    // leader. This member hears of the term, cuts its log for them, and
    // stops before it saves the state without the cut entries.
    raft.step(heartbeat(1, 3)).expect("a heartbeat");
    save(&mut raft, &mut saved);
    let step = raft.step(append(1, 3, (5, 1), &[1, 1], Vec::new()));
    assert_eq!(step, write(Some(6), (6, 7)));
    assert_eq!((saved.term, &saved.runs[..]), (3, &[(1, 1), (6, 2)][..]));

    let mut raft = Raft::new(cfg(2, 38), saved.clone(), 5, 0);
    assert!(save(&mut raft, &mut saved), "a start that dropped a run");
    assert_eq!(saved.runs, [(1, 1)]);
    let step = raft.step(append(1, 3, (5, 1), &[1, 1], Vec::new()));
    assert_eq!(step, write(None, (6, 7)));
    assert!(!save(&mut raft, &mut saved), "entries of a run it holds");
    let raft = Raft::new(cfg(2, 39), saved.clone(), 7, 0);
    assert_eq!((raft.term_at(6), raft.term_at(7)), (Some(1), Some(1)));

    // A configuration that was saved for an entry that was not written goes
    // the same way,
    saved.configs.push((8, Membership::voters([1, 2, 3, 4])));
    let mut raft = Raft::new(cfg(2, 40), saved.clone(), 7, 0);
    assert!(
        save(&mut raft, &mut saved),
        "a start that dropped a configuration"
    );
    assert_eq!(
        (raft.membership(), &saved.configs[..]),
        (voters.clone(), &[(0, voters)][..])
    );
    // and a state that names nothing past its log asks for no save.
    let mut raft = Raft::new(cfg(2, 41), saved.clone(), 7, 0);
    assert!(
        !save(&mut raft, &mut saved),
        "a state that its log bears out"
    );
}

#[test]
fn a_single_voter_leads_and_commits_alone() {
    let mut sim = Sim::new(7, &[1]);
    for _ in 0..50 {
        sim.step();
    }
    sim.proposing = false;
    for _ in 0..20 {
        sim.step();
    }
    let r = sim.nodes[&1].raft.as_ref().expect("up");
    assert_eq!(r.role(), Role::Leader);
    assert_eq!(r.commit(), r.last_index());
}

#[test]
fn a_follower_only_voter_votes_but_never_campaigns() {
    let saved = Persistent {
        configs: vec![(0, Membership::voters([1, 2, 3]))],
        ..Persistent::default()
    };
    let mut config = cfg(2, 7);
    config.follower_only = true;
    let mut raft = Raft::new(config, saved, 0, 0);
    raft.step(heartbeat(1, 1)).unwrap();
    raft.take_messages();
    raft.step(Envelope {
        from: 1,
        to: 2,
        term: 1,
        msg: Msg::TimeoutNow { last_index: 0 },
    })
    .unwrap();
    assert_eq!(raft.live_leader(), Some(1));
    for _ in 0..3 * raft.cfg.election_ticks {
        raft.tick();
    }
    assert_eq!(raft.live_leader(), None);
    assert_eq!((raft.role(), raft.term()), (Role::Follower, 1));
    assert!(raft.take_messages().is_empty());
    raft.step(Envelope {
        from: 3,
        to: 2,
        term: 2,
        msg: Msg::Vote {
            last_index: 0,
            last_term: 0,
            force: false,
        },
    })
    .unwrap();
    assert_eq!(raft.take_persistent().unwrap().vote, Some(3));
    assert_eq!(
        raft.take_messages()[0].msg,
        Msg::VoteReply { granted: true }
    );
}

#[test]
fn an_isolated_follower_does_not_disrupt_the_leader() {
    let mut sim = Sim::new(11, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    for _ in 0..100 {
        sim.step();
    }
    let leader = sim.leader().expect("a leader");
    let term = sim.nodes[&leader].raft.as_ref().expect("up").term();
    let other = *sim
        .nodes
        .keys()
        .find(|id| **id != leader)
        .expect("a follower");
    for &o in &[1, 2, 3] {
        if o != other {
            sim.cut.insert((other, o));
            sim.cut.insert((o, other));
        }
    }
    for _ in 0..300 {
        sim.step();
    }
    sim.cut.clear();
    for _ in 0..100 {
        sim.step();
    }
    // Pre-vote kept the isolated node from raising the term.
    let r = sim.nodes[&leader].raft.as_ref().expect("up");
    assert_eq!(r.role(), Role::Leader);
    assert_eq!(r.term(), term);
}

#[test]
fn a_leader_that_loses_its_majority_steps_down() {
    let mut sim = Sim::new(13, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    for _ in 0..100 {
        sim.step();
    }
    let leader = sim.leader().expect("a leader");
    for &o in &[1, 2, 3] {
        if o != leader {
            sim.cut.insert((leader, o));
            sim.cut.insert((o, leader));
        }
    }
    for _ in 0..60 {
        sim.step();
    }
    assert_ne!(
        sim.nodes[&leader].raft.as_ref().expect("up").role(),
        Role::Leader,
        "check-quorum must depose a minority leader"
    );
}

#[test]
fn leadership_transfers_to_a_caught_up_follower() {
    let mut sim = Sim::new(17, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    for _ in 0..100 {
        sim.step();
    }
    let leader = sim.leader().expect("a leader");
    let target = *sim
        .nodes
        .keys()
        .find(|id| **id != leader)
        .expect("a follower");
    sim.nodes
        .get_mut(&leader)
        .and_then(|r| r.raft.as_mut())
        .expect("up")
        .transfer_leadership(target)
        .expect("transfer starts");
    sim.drive(leader, Step::None, &[], 0);
    for _ in 0..60 {
        sim.step();
    }
    assert_eq!(sim.leader(), Some(target));
}

#[test]
fn membership_changes_one_voter_at_a_time() {
    let mut sim = Sim::new(19, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    sim.proposing = false;
    // Node 4 starts empty and without a configuration: it never campaigns
    // until a configuration that names it reaches it.
    sim.nodes.insert(
        4,
        Replica {
            raft: Some(Raft::new(cfg(4, 19), Persistent::default(), 0, 0)),
            seed: 19,
            saved: Persistent::default(),
            log: Vec::new(),
            durable: 0,
            staged: None,
            commit_seen: 0,
        },
    );
    for _ in 0..100 {
        sim.step();
    }
    let leader = sim.leader().expect("a leader");
    let add: BTreeSet<NodeId> = [1, 2, 3, 4].into();
    let raft = sim
        .nodes
        .get_mut(&leader)
        .and_then(|r| r.raft.as_mut())
        .expect("up");
    let two = Membership::voters([1, 2, 4, 5]);
    assert_eq!(raft.propose_config(two), Err(RaftError::ConfigTooLarge));
    raft.propose_config(Membership::voters(add.clone()))
        .expect("add 4");
    let at = raft.last_index();
    let term = sim.nodes[&leader].raft.as_ref().expect("up").term();
    sim.nodes
        .get_mut(&leader)
        .expect("leader")
        .log
        .push((term, 0));
    sim.drive(leader, Step::None, &[], 0);
    for _ in 0..200 {
        sim.step();
    }
    for r in sim.nodes.values() {
        let raft = r.raft.as_ref().expect("up");
        assert_eq!(raft.voters(), add);
        assert!(raft.commit() >= at);
    }
    // Remove the leader itself: it steps down once that commits.
    let leader = sim.leader().expect("a leader");
    let without: BTreeSet<NodeId> = add.iter().copied().filter(|id| *id != leader).collect();
    let raft = sim
        .nodes
        .get_mut(&leader)
        .and_then(|r| r.raft.as_mut())
        .expect("up");
    raft.propose_config(Membership::voters(without.clone()))
        .expect("remove the leader");
    let term = raft.term();
    sim.nodes
        .get_mut(&leader)
        .expect("leader")
        .log
        .push((term, 0));
    sim.drive(leader, Step::None, &[], 0);
    for _ in 0..300 {
        sim.step();
    }
    let now = sim.leader().expect("a new leader");
    assert_ne!(now, leader);
    assert_eq!(sim.nodes[&now].raft.as_ref().expect("up").voters(), without);
}

#[test]
fn history_before_the_cluster_has_term_zero_and_replicates() {
    let mut saved = Persistent {
        configs: vec![(0, Membership::voters([1]))],
        ..Persistent::default()
    };
    saved.runs.clear();
    let mut sim = Sim::new(23, &[1]);
    sim.drop_per_mille = 0;
    sim.proposing = false;
    {
        let rep = sim.nodes.get_mut(&1).expect("node 1");
        rep.log = (1..=5).map(|p| (0, 1000 + p)).collect();
        rep.durable = 5;
        rep.saved = saved.clone();
        rep.raft = Some(Raft::new(cfg(1, 23), saved, 5, 5));
    }
    sim.nodes.insert(
        2,
        Replica {
            raft: Some(Raft::new(cfg(2, 23), Persistent::default(), 0, 0)),
            seed: 23,
            saved: Persistent::default(),
            log: Vec::new(),
            durable: 0,
            staged: None,
            commit_seen: 0,
        },
    );
    for _ in 0..50 {
        sim.step();
    }
    let raft = sim
        .nodes
        .get_mut(&1)
        .and_then(|r| r.raft.as_mut())
        .expect("up");
    assert_eq!(raft.role(), Role::Leader);
    assert_eq!(raft.term_at(5), Some(0));
    assert_eq!(raft.term_at(6), Some(raft.term()));
    raft.propose_config(Membership::voters([1, 2]))
        .expect("add 2");
    let term = raft.term();
    sim.nodes.get_mut(&1).expect("node 1").log.push((term, 0));
    sim.drive(1, Step::None, &[], 0);
    for _ in 0..200 {
        sim.step();
    }
    let a = &sim.nodes[&1].log;
    let b = &sim.nodes[&2].log;
    assert_eq!(a, b);
    assert_eq!(
        b[..5],
        (1..=5).map(|p| (0, 1000 + p)).collect::<Vec<_>>()[..]
    );
}

#[test]
fn a_learner_catches_up_without_counting_and_is_promoted() {
    let mut sim = Sim::new(29, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    sim.proposing = false;
    let empty = |id| Replica {
        raft: Some(Raft::new(cfg(id, 29), Persistent::default(), 0, 0)),
        seed: 29,
        saved: Persistent::default(),
        log: Vec::new(),
        durable: 0,
        staged: None,
        commit_seen: 0,
    };
    sim.nodes.insert(4, empty(4));
    for _ in 0..100 {
        sim.step();
    }
    let leader = sim.leader().expect("a leader");
    let with_learner = Membership {
        voters: [1, 2, 3].into(),
        learners: [4].into(),
    };
    let raft = sim
        .nodes
        .get_mut(&leader)
        .and_then(|r| r.raft.as_mut())
        .expect("up");
    let both = Membership {
        voters: [1, 2, 3].into(),
        learners: [3].into(),
    };
    assert_eq!(raft.propose_config(both), Err(RaftError::ConfigTooLarge));
    raft.propose_config(with_learner.clone())
        .expect("add learner 4");
    let term = raft.term();
    sim.nodes
        .get_mut(&leader)
        .expect("leader")
        .log
        .push((term, 0));
    sim.drive(leader, Step::None, &[], 0);
    // The learner is down: the voters still commit without it.
    sim.crash(4);
    sim.proposing = true;
    for _ in 0..100 {
        sim.step();
    }
    sim.proposing = false;
    let raft = sim.nodes[&leader].raft.as_ref().expect("up");
    assert!(raft.commit() > 0 && raft.membership() == with_learner);
    // It catches up when it comes back, and never campaigns as a learner.
    sim.restart(4);
    for _ in 0..200 {
        sim.step();
    }
    let commit = sim.nodes[&leader].raft.as_ref().expect("up").commit();
    let l = sim.nodes[&4].raft.as_ref().expect("up");
    assert_eq!(l.commit(), commit);
    assert_eq!(l.role(), Role::Follower);
    let leader = sim.leader().expect("a leader");
    let raft = sim
        .nodes
        .get_mut(&leader)
        .and_then(|r| r.raft.as_mut())
        .expect("up");
    let promotion = raft
        .propose_config(Membership::voters([1, 2, 3, 4]))
        .expect("promote 4");
    assert!(!raft.waiting_for_promotion());
    let term = raft.term();
    sim.nodes
        .get_mut(&leader)
        .expect("leader")
        .log
        .push((term, 0));
    // Three voters still form a majority of four. Even a silent fourth
    // cannot cause a committed change to be discarded (#1828).
    sim.crash(4);
    sim.drive(leader, Step::None, &[], 0);
    for _ in 0..100 {
        sim.step();
    }
    assert_eq!(
        sim.nodes[&leader].raft.as_ref().unwrap().commit(),
        promotion
    );
    sim.restart(4);
    for _ in 0..100 {
        sim.step();
    }
    for r in sim.nodes.values() {
        assert_eq!(r.raft.as_ref().expect("up").voters(), [1, 2, 3, 4].into());
    }
}

#[test]
fn a_follower_hears_its_leader_for_one_election_timeout() {
    // Requests go only to a leader heard from within an election timeout
    // (#1077): one cut off from this replica is not one to wait for.
    let p = Persistent {
        configs: vec![(0, Membership::voters([1, 2, 3]))],
        ..Persistent::default()
    };
    let mut r = Raft::new(Config::new(2, 7), p, 0, 0);
    assert_eq!(r.live_leader(), None);
    let heartbeat = Envelope {
        from: 1,
        to: 2,
        term: 1,
        msg: Msg::Heartbeat {
            commit: 0,
            commit_term: 0,
        },
    };
    r.step(heartbeat.clone()).expect("a heartbeat");
    assert_eq!(r.live_leader(), Some(1));
    for _ in 1..r.cfg.election_ticks {
        r.tick();
    }
    assert_eq!(r.live_leader(), Some(1), "heard within the timeout");
    r.tick();
    assert_eq!(r.live_leader(), None, "silent for a whole election timeout");
    r.step(heartbeat).expect("a heartbeat");
    assert_eq!(r.live_leader(), Some(1));
}

/// A follower that was away past compaction is probed at the leader's base,
/// once per heartbeat and without entries, until it has installed a snapshot;
/// then the entries after the base follow.
#[test]
fn a_follower_past_compaction_catches_up_from_a_snapshot() {
    let mut sim = Sim::new(5, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    sim.max_delay = 1;
    sim.proposing = false;
    while sim.leader().is_none() {
        sim.step();
    }
    let l = sim.leader().unwrap();
    let away = (1..=3).find(|id| *id != l).unwrap();
    sim.crash(away);
    sim.proposing = true;
    for _ in 0..100 {
        sim.step();
    }
    sim.proposing = false;
    for _ in 0..20 {
        sim.step();
    }
    assert_eq!(sim.leader(), Some(l));
    let base = {
        let raft = sim.nodes.get_mut(&l).unwrap().raft.as_mut().unwrap();
        raft.compact(raft.commit() - 3);
        raft.base()
    };
    assert!(base.index > 10, "{base:?}");
    // Back with an old log and no snapshot yet: it hears the leader, which
    // probes once per heartbeat, and writes nothing.
    sim.restart(away);
    let state = |sim: &Sim, id: NodeId| {
        let r = sim.nodes[&id].raft.as_ref().unwrap();
        (r.commit(), r.last_index(), r.term())
    };
    let (_, last, term) = state(&sim, l);
    let had = state(&sim, away).1;
    assert!(had < base.index);
    let mut probes = 0;
    for _ in 0..50 {
        sim.step();
        let to_away = sim.net.iter().filter(|p| p.env.to == away);
        probes += to_away
            .filter(|p| matches!(p.env.msg, Msg::Append { .. }))
            .count();
    }
    assert!((10..=60).contains(&probes), "{probes} probes");
    assert_eq!(state(&sim, away).1, had);
    assert!(
        sim.nodes[&l]
            .raft
            .as_ref()
            .unwrap()
            .peers()
            .iter()
            .any(|p| p.id == away && p.needs_snapshot)
    );
    sim.installs = Some(0);
    for _ in 0..200 {
        sim.step();
    }
    assert_eq!(sim.installs, Some(1));
    assert_eq!(state(&sim, l), (last, last, term));
    assert_eq!(state(&sim, away), (last, last, term));
    let peers = sim.nodes[&l].raft.as_ref().unwrap().peers();
    assert!(peers.iter().all(|p| !p.needs_snapshot));
}

fn matched(sim: &Sim, leader: NodeId, id: NodeId) -> Index {
    sim.nodes[&leader]
        .raft
        .as_ref()
        .expect("leader up")
        .peers()
        .into_iter()
        .find(|p| p.id == id)
        .expect("peer")
        .matched
}

fn last_of(sim: &Sim, id: NodeId) -> Index {
    sim.nodes[&id].raft.as_ref().expect("up").last_index()
}

fn drop_links(sim: &mut Sim, id: NodeId) {
    sim.net.retain(|p| p.env.from != id && p.env.to != id);
}

/// Settle a leader and give one other member a full copy of its log.
fn caught_up_member(seed: u64) -> (Sim, NodeId, NodeId) {
    let mut sim = Sim::new(seed, &[1, 2, 3]);
    sim.drop_per_mille = 0;
    sim.max_delay = 1;
    sim.proposing = false;
    while sim.leader().is_none() {
        sim.step();
    }
    let leader = sim.leader().unwrap();
    let other = (1..=3).find(|id| *id != leader).unwrap();
    sim.proposing = true;
    for _ in 0..100 {
        sim.step();
    }
    sim.proposing = false;
    for _ in 0..50 {
        sim.step();
    }
    assert_eq!(sim.leader(), Some(leader));
    assert!(last_of(&sim, leader) > 10);
    assert_eq!(last_of(&sim, other), last_of(&sim, leader));
    assert_eq!(matched(&sim, leader, other), last_of(&sim, leader));
    (sim, leader, other)
}

/// Appends addressed to `id` sitting in the network.
fn appends_to(sim: &Sim, id: NodeId) -> usize {
    sim.net
        .iter()
        .filter(|p| p.env.to == id && matches!(p.env.msg, Msg::Append { .. }))
        .count()
}

/// #1869: A and C commit E while B is down. C loses its disk. The only
/// way to admit a replacement is through a majority of the old voters,
/// so B has E before the replacement can vote. `drive` checks for two
/// leaders in a term and conflicting commits throughout, including after
/// the loss of C's stable storage.
#[test]
fn a_lost_voters_replacement_cannot_elect_a_leader_without_the_commit() {
    for seed in seeds() {
        let (mut sim, a, c) = caught_up_member(seed);
        let b = (1..=3).find(|&id| id != a && id != c).unwrap();
        sim.crash(b);
        let before = sim.nodes[&b].durable;
        sim.proposing = true;
        for _ in 0..50 {
            sim.step();
        }
        sim.proposing = false;
        let e = sim.nodes[&a].raft.as_ref().unwrap().commit();
        let entry = sim.committed[&e];
        assert!(before < e && e <= sim.nodes[&c].durable);
        sim.lose_disk(c);
        sim.restart(b);

        // If A fails before the surviving majority can remove C, B must
        // wait. An empty C with the old id could elect B here.
        sim.crash(a);
        for _ in 0..50 {
            sim.step();
            assert_eq!(sim.leader(), None, "seed {seed}");
        }
        sim.converge(seed);
        assert_eq!(sim.leader(), Some(a));
        sim.configure(a, Membership::voters([a, b]));
        sim.converge(seed);
        assert_eq!(sim.nodes[&b].log[e as usize - 1], entry);

        // Leave the replacement offline until the join commits. Stop A
        // again before the new learner has received even one entry.
        let mut next = Membership::voters([a, b]);
        next.learners.insert(4);
        let joined = sim.configure(a, next);
        for _ in 0..50 {
            sim.step();
        }
        assert!(sim.nodes[&b].commit_seen >= joined);
        sim.spares(seed, &[4]);
        sim.crash(a);
        for _ in 0..50 {
            sim.step();
            assert_eq!(sim.leader(), None, "seed {seed}");
        }
        sim.converge(seed);
        let leader = sim.leader().unwrap();
        // Convergence checks the learner's commit. Its acknowledgement
        // may still be on the wire.
        for _ in 0..10 {
            if matched(&sim, leader, 4) >= joined {
                break;
            }
            sim.step();
        }
        assert!(matched(&sim, leader, 4) >= joined, "seed {seed}");
        sim.configure(leader, Membership::voters([a, b, 4]));
        sim.converge(seed);
        sim.crash(leader);
        for _ in 0..100 {
            sim.step();
        }
        let successor = sim.leader().expect("the two remaining voters can elect");
        assert_eq!(sim.nodes[&successor].log[e as usize - 1], entry);
        assert_eq!(sim.nodes[&4].log[e as usize - 1], entry);
    }
}

/// Low-level probe regression only: an empty log under the same id is
/// not a safe recovery procedure. With the leader held fixed, even a
/// follower that lost its log must get it back without an election.
/// A reply from before that reset must not restore the match
/// point, and the probes in flight stay bounded (#1184).
#[test]
fn a_member_that_rejoins_with_an_empty_log_catches_up() {
    let (mut sim, leader, lost) = caught_up_member(5);
    let term = sim.nodes[&leader].raft.as_ref().unwrap().term();
    let old = last_of(&sim, leader);
    sim.crash(lost);
    {
        let rep = sim.nodes.get_mut(&lost).unwrap();
        rep.log.clear();
        rep.durable = 0;
        rep.saved = Persistent::default();
        rep.commit_seen = 0;
    }
    drop_links(&mut sim, lost);
    sim.restart(lost);
    // The first 30 steps stand in for the entry a join records, which is
    // what makes the leader send. The match point is 0 only until the new
    // log is acked.
    let mut saw_reset = false;
    let mut max_appends = 0;
    let mut armed = false;
    for step in 0..500 {
        sim.proposing = step < 30;
        sim.step();
        max_appends = max_appends.max(appends_to(&sim, lost));
        let has = last_of(&sim, lost);
        let saw = matched(&sim, leader, lost);
        let same = sim.leader() == Some(leader)
            && sim.nodes[&leader].raft.as_ref().unwrap().term() == term;
        if saw == 0 && !saw_reset && same {
            saw_reset = true;
            // A success from the old log, still in flight or replayed.
            let stale = {
                let raft = sim.nodes.get_mut(&leader).unwrap().raft.as_mut().unwrap();
                raft.step(Envelope {
                    from: lost,
                    to: leader,
                    term,
                    msg: Msg::AppendReply {
                        ok: true,
                        index: old,
                        hint: 0,
                        probe: 0,
                        matched: 0,
                    },
                })
                .expect("stale reply")
            };
            sim.drive(leader, stale, &[], 0);
            assert_eq!(
                matched(&sim, leader, lost),
                0,
                "a reply from before the reset restored the match point"
            );
        }
        let saw = matched(&sim, leader, lost);
        if saw <= has {
            armed = true;
        }
        if armed {
            assert!(
                saw <= has,
                "leader matched {saw} but the member holds {has}"
            );
        }
        if has == last_of(&sim, leader) && saw == has && sim.leader() == Some(leader) {
            break;
        }
    }
    assert!(last_of(&sim, leader) > old, "the leader wrote nothing new");
    assert!(saw_reset, "the match point was never dropped");
    assert!(
        max_appends <= 32,
        "{max_appends} appends in flight to the rejoined member"
    );
    assert_eq!(sim.leader(), Some(leader), "the leader changed");
    assert_eq!(sim.nodes[&leader].raft.as_ref().unwrap().term(), term);
    assert_eq!(last_of(&sim, lost), last_of(&sim, leader));
    assert_eq!(matched(&sim, leader, lost), last_of(&sim, leader));
}

/// A member restored from an older copy of its disk, with no new entry on
/// the leader, is probed from the next heartbeat it answers and catches up
/// from the same leader (#1184).
#[test]
fn a_member_restored_from_a_shorter_log_catches_up() {
    let (mut sim, leader, lost) = caught_up_member(9);
    let term = sim.nodes[&leader].raft.as_ref().unwrap().term();
    let full = last_of(&sim, leader);
    sim.crash(lost);
    {
        let rep = sim.nodes.get_mut(&lost).unwrap();
        let keep = (rep.log.len() / 2).max(1);
        rep.log.truncate(keep);
        rep.durable = keep as u64;
        rep.commit_seen = rep.commit_seen.min(keep as u64);
    }
    drop_links(&mut sim, lost);
    sim.restart(lost);
    assert!(last_of(&sim, lost) < full);
    sim.proposing = false;
    let mut max_appends = 0;
    for _ in 0..400 {
        sim.step();
        max_appends = max_appends.max(appends_to(&sim, lost));
        if last_of(&sim, lost) == full && matched(&sim, leader, lost) == full {
            break;
        }
    }
    assert_eq!(last_of(&sim, leader), full, "the leader wrote a new entry");
    assert_eq!(sim.leader(), Some(leader));
    assert_eq!(sim.nodes[&leader].raft.as_ref().unwrap().term(), term);
    assert_eq!(last_of(&sim, lost), full);
    assert_eq!(matched(&sim, leader, lost), full);
    assert!(
        max_appends <= 32,
        "{max_appends} appends in flight to the restored member"
    );
}

/// A heartbeat commits a follower's log only through an entry of the term
/// the leader's has there. The leader's match point can predate a replaced
/// disk or an older copy: committing the follower's own suffix under it made
/// the append that replaces that suffix a `CommittedConflict`, which stops
/// the group (#1412).
#[test]
fn a_heartbeat_does_not_commit_a_suffix_of_another_term() {
    let saved = Persistent {
        term: 3,
        runs: vec![(1, 1), (9, 2)],
        configs: vec![(0, Membership::voters([1, 2, 3]))],
        ..Persistent::default()
    };
    let mut raft = Raft::new(cfg(2, 41), saved, 10, 8);
    let beat = |commit, commit_term| Envelope {
        from: 1,
        to: 2,
        term: 3,
        msg: Msg::Heartbeat {
            commit,
            commit_term,
        },
    };
    raft.step(beat(10, 3)).expect("a heartbeat");
    assert_eq!(
        raft.commit(),
        8,
        "entries 9 and 10 are term 2 here, 3 there"
    );
    raft.step(beat(9, 3)).expect("a heartbeat");
    assert_eq!(raft.commit(), 8);
    assert_eq!(
        raft.step(append(1, 3, (8, 1), &[3, 3], Vec::new())),
        write(Some(9), (9, 10)),
        "the leader's entries replace the uncommitted suffix"
    );
    raft.local_persisted(10);
    assert_eq!(raft.commit(), 8);
    raft.step(beat(12, 3)).expect("a heartbeat");
    assert_eq!(raft.commit(), 8, "a commit index past this log");
    raft.step(beat(10, 3)).expect("a heartbeat");
    assert_eq!(raft.commit(), 10, "the leader's entries, once matched");
}

/// A member restored from a copy whose entries have an older term than the
/// leader's at the same indexes, under the leader that matched its old log:
/// its heartbeats do not commit that copy, and the leader's appends replace
/// it (#1412).
#[test]
fn a_member_restored_with_entries_of_another_term_catches_up() {
    let (mut sim, leader, lost) = caught_up_member(9);
    let term = sim.nodes[&leader].raft.as_ref().unwrap().term();
    let full = last_of(&sim, leader);
    sim.crash(lost);
    {
        let rep = sim.nodes.get_mut(&lost).unwrap();
        for e in rep.log.iter_mut() {
            *e = (term - 1, 0);
        }
        rep.saved.runs = vec![(1, term - 1)];
        rep.commit_seen = 0;
    }
    drop_links(&mut sim, lost);
    sim.restart(lost);
    assert_eq!(last_of(&sim, lost), full);
    sim.proposing = false;
    for _ in 0..400 {
        sim.step();
        if sim.nodes[&lost].log == sim.nodes[&leader].log
            && sim.nodes[&lost].raft.as_ref().unwrap().commit() == full
        {
            break;
        }
    }
    assert_eq!(sim.leader(), Some(leader));
    assert_eq!(sim.nodes[&leader].raft.as_ref().unwrap().term(), term);
    assert_eq!(last_of(&sim, leader), full, "the leader wrote a new entry");
    assert_eq!(sim.nodes[&lost].log, sim.nodes[&leader].log);
    assert_eq!(sim.nodes[&lost].raft.as_ref().unwrap().commit(), full);
}

/// A `TimeoutNow` names the leader's last index, and its target campaigns
/// only while its own log ends there: one that has the entries the leader
/// appended after it gave the transfer up does not (#1416).
#[test]
fn a_target_campaigns_only_on_a_timeout_now_that_names_its_last_index() {
    let saved = Persistent {
        term: 3,
        runs: vec![(1, 3)],
        configs: vec![(0, Membership::voters([1, 2, 3]))],
        ..Persistent::default()
    };
    let now = |last_index| Envelope {
        from: 1,
        to: 2,
        term: 3,
        msg: Msg::TimeoutNow { last_index },
    };
    let mut raft = Raft::new(cfg(2, 43), saved.clone(), 10, 10);
    for stale in [9, 11] {
        assert_eq!(raft.step(now(stale)), Ok(Step::None));
        assert_eq!((raft.role(), raft.term()), (Role::Follower, 3), "{stale}");
        assert!(raft.take_messages().is_empty(), "{stale}");
    }
    assert_eq!(raft.step(now(10)), Ok(Step::None));
    assert_eq!((raft.role(), raft.term()), (Role::Candidate, 4));
    let votes = raft.take_messages();
    assert_eq!(votes.len(), 2);
    assert!(votes.iter().all(|v| v.term == 4
        && v.msg
            == Msg::Vote {
                last_index: 10,
                last_term: 3,
                force: true,
            }));
    // An older leader names no index: its target campaigns as before.
    let mut raft = Raft::new(cfg(2, 44), saved, 10, 10);
    raft.step(now(0)).expect("a TimeoutNow");
    assert_eq!((raft.role(), raft.term()), (Role::Candidate, 4));
}

/// A forced vote overrides a leader's lease only for the transfer that leader
/// is making: one from a target whose transfer it gave up, or from another
/// voter, leaves it leading in its term (#1416).
#[test]
fn a_leader_takes_a_forced_vote_only_from_its_transfer_target() {
    let (mut sim, leader, target) = caught_up_member(13);
    let other = (1..=3).find(|id| *id != leader && *id != target).unwrap();
    let raft = sim.nodes.get_mut(&leader).unwrap().raft.as_mut().unwrap();
    let (term, last) = (raft.term(), raft.last_index());
    raft.take_messages();
    let vote = |from| Envelope {
        from,
        to: leader,
        term: term + 1,
        msg: Msg::Vote {
            last_index: last,
            last_term: term,
            force: true,
        },
    };
    let (from_target, from_other) = (vote(target), vote(other));
    assert_eq!(raft.step(from_target.clone()), Ok(Step::None));
    assert_eq!(
        (raft.role(), raft.term()),
        (Role::Leader, term),
        "no transfer"
    );
    raft.transfer_leadership(other).expect("a transfer");
    raft.step(from_target.clone()).expect("a vote");
    assert_eq!(
        (raft.role(), raft.term()),
        (Role::Leader, term),
        "a transfer to another voter"
    );
    raft.transfer_leadership(target).expect("a transfer");
    raft.step(from_other).expect("a vote");
    assert_eq!((raft.role(), raft.term()), (Role::Leader, term));
    raft.take_messages();
    raft.step(from_target).expect("a vote");
    assert_eq!((raft.role(), raft.term()), (Role::Follower, term + 1));
    assert_eq!(
        raft.take_messages()
            .into_iter()
            .map(|m| (m.to, m.msg))
            .collect::<Vec<_>>(),
        vec![(target, Msg::VoteReply { granted: true })]
    );
}

/// The issue's sequence: a transfer's `TimeoutNow` is held on the link past
/// the leader's election timeout, the leader gives the transfer up and
/// appends, and the `TimeoutNow` then reaches its target, which has that
/// entry. The target does not campaign, and the leader keeps its term (#1416).
#[test]
fn a_timeout_now_held_past_an_aborted_transfer_does_not_depose_the_leader() {
    let (mut sim, leader, target) = caught_up_member(17);
    let (term, last) = {
        let raft = sim.nodes.get_mut(&leader).unwrap().raft.as_mut().unwrap();
        raft.transfer_leadership(target).expect("a transfer");
        (raft.term(), raft.last_index())
    };
    sim.drive(leader, Step::None, &[], 0);
    let mut held = Vec::new();
    let mut hold = |sim: &mut Sim| {
        let (now, rest) = sim
            .net
            .drain(..)
            .partition(|p| matches!(p.env.msg, Msg::TimeoutNow { .. }));
        sim.net = rest;
        held.extend(now.into_iter().map(|p: Packet| p.env));
    };
    hold(&mut sim);
    // Proposals are refused until the transfer is given up.
    sim.proposing = true;
    while last_of(&sim, leader) == last {
        sim.step();
        hold(&mut sim);
    }
    sim.proposing = false;
    for _ in 0..20 {
        sim.step();
        hold(&mut sim);
    }
    let raft = sim.nodes[&leader].raft.as_ref().unwrap();
    assert_eq!((raft.role(), raft.term()), (Role::Leader, term));
    assert!(!raft.transferring());
    assert_eq!(last_of(&sim, target), raft.last_index());
    assert!(!held.is_empty());
    for env in held {
        assert_eq!(env.msg, Msg::TimeoutNow { last_index: last });
        let raft = sim.nodes.get_mut(&target).unwrap().raft.as_mut().unwrap();
        let step = raft.step(env).expect("a TimeoutNow");
        sim.drive(target, step, &[], 0);
    }
    for _ in 0..50 {
        sim.step();
    }
    assert_eq!(sim.leader(), Some(leader));
    assert_eq!(sim.nodes[&leader].raft.as_ref().unwrap().term(), term);
}

/// Node 1 leading node 2, which holds the leader's first entry: replicating,
/// not probing.
fn leader_of_two() -> Raft {
    let p = Persistent {
        configs: vec![(0, Membership::voters([1, 2]))],
        ..Persistent::default()
    };
    let mut raft = Raft::new(Config::new(1, 1), p, 0, 0);
    while raft.role() != Role::PreCandidate {
        raft.tick();
    }
    for msg in [
        Msg::PreVoteReply { granted: true },
        Msg::VoteReply { granted: true },
    ] {
        raft.step(Envelope {
            from: 2,
            to: 1,
            term: 1,
            msg,
        })
        .unwrap();
    }
    assert_eq!(raft.role(), Role::Leader);
    raft.step(success(1)).unwrap();
    raft.take_messages();
    raft
}

/// Node 2's success through `index`.
fn success(index: Index) -> Envelope {
    Envelope {
        from: 2,
        to: 1,
        term: 1,
        msg: Msg::AppendReply {
            ok: true,
            index,
            hint: 0,
            probe: 0,
            matched: 0,
        },
    }
}

/// The ranges `(prev_index, entries)` of the appends `raft` sends.
fn appends(raft: &mut Raft) -> Vec<(Index, usize)> {
    raft.take_messages()
        .into_iter()
        .filter_map(|env| match env.msg {
            Msg::Append {
                prev_index, terms, ..
            } => Some((prev_index, terms.len())),
            _ => None,
        })
        .collect()
}

fn next_of(raft: &Raft, id: NodeId) -> Index {
    raft.peers().into_iter().find(|p| p.id == id).unwrap().next
}

/// An append the driver sends short of what the core named, because the
/// rest did not fit one message, leaves the follower's cursor after what it
/// sent: the success is followed by the entries after it, not by an append
/// past the follower's log that it refuses (#1541).
#[test]
fn a_short_append_leaves_the_cursor_after_what_was_sent() {
    let mut raft = leader_of_two();
    raft.propose(20).unwrap();
    assert_eq!(appends(&mut raft), [(1, 20)]);
    raft.sent_through(2, 21, 6);
    assert_eq!(next_of(&raft, 2), 7);
    raft.step(success(6)).unwrap();
    assert_eq!(appends(&mut raft), [(6, 15)]);
    // A stale success of an older range does not rewind the newer append.
    raft.step(success(3)).unwrap();
    assert_eq!(next_of(&raft, 2), 22);

    // A newer append to the follower is queued behind the short one: it
    // starts past what was named, and the cursor stays with it.
    let mut raft = leader_of_two();
    raft.propose(20).unwrap();
    raft.propose(5).unwrap();
    assert_eq!(appends(&mut raft), [(1, 20), (21, 5)]);
    raft.sent_through(2, 21, 6);
    assert_eq!(next_of(&raft, 2), 27);
}
