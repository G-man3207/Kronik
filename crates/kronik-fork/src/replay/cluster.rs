//! Cluster forks. Delivery and execution have different orders (ADR 0216).

mod calls;
pub mod distributed;

pub(super) use calls::Call;
use std::collections::{BTreeSet, VecDeque};

use kronik_blob::{BlobMeta, BlobStore, Space};
use kronik_runtime::CodeStore;
use kronik_store::db::MailboxRow;

use super::*;
use crate::cluster::{ClusterWindow, Cut};
use crate::diff::DiffOptions;
use crate::index::ShardView;

/// The verified window and code shared by both modes. No live dispatch capability.
pub struct ClusterReplay {
    pub(crate) setups: Vec<Arc<ReplaySetup>>,
    pub(crate) code: crate::diff::Code,
    pub(crate) start: Cut,
    snapshot_timeouts: crate::cluster::Timeouts,
    pub(crate) end_shortened: bool,
    pub(crate) routing: ShardView,
    positions: Vec<Vec<(u64, Lsn)>>,
    saved: crate::cluster::Saved,
    privacy_stamp: blake3::Hash,
    proposed: Vec<(String, CodeHash, u32)>,
}

/// A continuous result, one per shard in shard number order.
pub struct ShardResult {
    pub shard: u32,
    pub index: Arc<ProductionIndex>,
    pub store: Arc<Store>,
    pub turns: Vec<ForkTurn>,
    pub skipped: Vec<Lsn>,
}

/// One discarded overlay across all shards, including an inherited tree.
pub struct ClusterTree {
    pub root: String,
    /// Production shard and LSN of the root, or an inherited tree's anchor.
    pub anchor: (u32, Lsn),
    pub shards: Vec<Vec<ForkTurn>>,
}

impl ClusterWindow {
    /// Replay with the kinds at the cut, substituting `new` on every shard.
    pub fn into_replay(
        self,
        fork: &str,
        code: &CodeStore,
        new: &[(String, ForkKind)],
        secrets: Option<Arc<SecretStore>>,
        blobs: impl Fn(u32) -> Option<Arc<BlobStore>>,
    ) -> Result<ClusterReplay, ReplayError> {
        if matches!(fork, "." | ".." | "main")
            || kronik_proto::validate_source_branch(fork).is_err()
        {
            return Err(ReplayError::Host("invalid cluster fork name".into()));
        }
        let mut proposed = Vec::with_capacity(new.len());
        for (name, kind) in new {
            if kind.program.hash() != kind.hash {
                return Err(ReplayError::Host("cluster component hash mismatch".into()));
            }
            proposed.push((name.clone(), kind.hash, kind.schema_version));
        }
        let routing = ShardView {
            shard: 0,
            count: self.shards.len() as u32,
            pinned: self.pinned,
        };
        let mut inventory: Option<crate::diff::Code> = None;
        let mut setups = Vec::new();
        let mut positions = Vec::new();
        for (i, index) in self.shards.into_iter().enumerate() {
            let shard = i as u32;
            let at = index.fork_lsn;
            let kinds =
                crate::fork_kinds(&index, at, |h| code.get(h).map_err(|e| e.to_string()), new)?;
            if let Some(first) = &inventory {
                if first.before != kinds.before || first.after != kinds.after {
                    return Err(ReplayError::Unavailable(
                        "inconsistent cluster code at cut".into(),
                    ));
                }
            } else {
                inventory = Some(crate::diff::Code {
                    before: kinds.before,
                    after: kinds.after,
                });
            }
            let config = crate::config_at(&index, at);
            let mut times = Vec::new();
            for c in index.records.iter().filter(|c| c.lsn > at) {
                if let Record::TurnRecord(t) = &c.record
                    && times
                        .last()
                        .is_none_or(|&(time, _)| t.logical_time_ms > time)
                {
                    times.push((t.logical_time_ms, c.lsn));
                }
            }
            positions.push(times);
            let mut setup = ReplaySetup::recorded(
                fork.into(),
                Arc::new(index),
                kinds.kinds,
                config,
                secrets.clone(),
            );
            setup.privacy = crate::privacy::ForkPrivacy {
                sealer: setup.index.sealer.clone(),
                no_pii: setup.index.no_pii,
            };
            setup.cluster = Some(ShardView {
                shard,
                ..routing.clone()
            });
            setup.blobs = blobs(shard);
            setup.blob_floor = setup.blobs.as_ref().map(|b| b.leases().floor("fork", at));
            setups.push(Arc::new(setup));
        }
        Ok(ClusterReplay {
            setups,
            code: inventory.ok_or_else(|| ReplayError::Host("empty cluster window".into()))?,
            start: self.start,
            snapshot_timeouts: self.snapshot_timeouts,
            end_shortened: self.end.shortened,
            routing,
            positions,
            saved: self.saved,
            privacy_stamp: self.privacy_stamp,
            proposed,
        })
    }
}

type DeliveryOrder = (u64, u32, Lsn, u32);

pub(super) struct Send {
    pub(super) order: DeliveryOrder,
    pub(super) pending: Pending,
}

impl Send {
    fn inherited(from: u32, m: &MailboxRow) -> Result<Self, ReplayError> {
        let Some(pb::input::Kind::Message(input)) = &m.input.kind else {
            return Err(ReplayError::Unavailable(
                "invalid pending cluster message".into(),
            ));
        };
        let ordinal = m
            .causal_key
            .path
            .iter()
            .rev()
            .nth(usize::from(
                input.source() == pb::MessageSource::Compensation,
            ))
            .ok_or_else(|| ReplayError::Unavailable("missing sender ordinal".into()))?
            .ordinal;
        let time = input.sent_logical_time_ms;
        Ok(Self {
            order: (time, from, m.lsn, ordinal),
            pending: Pending {
                actor: m.to.clone(),
                input: m.input.clone(),
                key: m.causal_key.clone(),
                time,
                subject: body_subject(input.msg.as_ref()),
                sql: false,
                personal: true,
                unverified: false,
            },
        })
    }
}

struct Receipt {
    lsn: Lsn,
    sender: usize,
    parent: Lsn,
}

impl Receipt {
    fn is_parent(&self, shard: usize, order: &[u64], queued: &Queued) -> bool {
        self.sender == shard
            && match queued {
                Queued::Caller(lsn) => *lsn == self.parent,
                _ => order[0] == self.parent,
            }
    }
}

struct Shard {
    runner: Arc<Runner>,
    receipts: VecDeque<Receipt>,
    last: Lsn,
    assigned: bool,
    journal: Option<Vec<distributed::Change>>,
}

#[derive(Default)]
struct Tree {
    inputs: Vec<(usize, Vec<u64>, Box<Pending>)>,
    sends: Vec<Send>,
}

type Edge = (usize, usize);

impl Shard {
    fn new(runner: Arc<Runner>) -> Self {
        Self {
            last: runner.setup.index.fork_lsn,
            runner,
            receipts: VecDeque::new(),
            assigned: true,
            journal: None,
        }
    }

    fn first(&self) -> Lsn {
        let queued = lock(&self.runner.queue)
            .first_key_value()
            .map_or(Lsn::MAX, |(k, _)| k[0]);
        self.receipts.front().map_or(queued, |r| queued.min(r.lsn))
    }

    fn ack(&mut self, destination: u32, id: String) -> Result<(), ReplayError> {
        let ack = pb::OutboxDelivered {
            shard: destination,
            message_ids: vec![id],
        };
        self.note(|| distributed::Action::Ack(ack.clone()));
        apply_ack(&self.runner.store, ack)
    }

    fn finish(
        &mut self,
        input: &pb::MessageInput,
        actor: &pb::ActorRef,
        committed: bool,
    ) -> Result<(), ReplayError> {
        self.note(|| {
            distributed::Action::Finish(Box::new(distributed::Finish {
                input: pb::MessageInput {
                    source: input.source,
                    message_id: input.message_id.clone(),
                    compensates: input.compensates.clone(),
                    ..Default::default()
                },
                actor: actor.clone(),
                committed,
            }))
        });
        self.runner
            .store
            .db()
            .finish_fork_call(input, actor, committed)?;
        Ok(())
    }

    fn note(&mut self, action: impl FnOnce() -> distributed::Action) {
        if let Some(journal) = &mut self.journal {
            journal.push(distributed::Change {
                after: self.runner.store.applied.get(),
                action: Some(action()),
            });
        }
    }
}

fn apply_ack(store: &Store, ack: pb::OutboxDelivered) -> Result<(), ReplayError> {
    store.apply(&[Committed {
        lsn: store.applied.get() + 1,
        pos: Position {
            segment: 0,
            offset: 0,
        },
        record: Record::OutboxDelivered(ack),
    }])?;
    Ok(())
}

fn staged_parts(
    turns: &[ForkTurn],
    journal: Vec<distributed::Change>,
) -> Result<Vec<pb::state_rebase::Part>, ReplayError> {
    use pb::rebase_delivery::Action;
    use pb::state_rebase::Part;

    let turn = |t: &ForkTurn| {
        Part::Turn(pb::RebasedTurn {
            fork_lsn: t.lsn,
            record: Some(t.record.clone()),
        })
    };
    let mut parts = Vec::with_capacity(turns.len() + journal.len());
    let mut turns = turns.iter().peekable();
    for change in journal {
        let action = match change.action {
            Some(distributed::Action::Ack(ack)) => Action::Ack(ack),
            Some(distributed::Action::Finish(f)) => Action::Finish(pb::RebaseFinish {
                input: Some(f.input),
                actor: Some(f.actor),
                committed: f.committed,
            }),
            Some(distributed::Action::Erase(_)) => continue,
            None => return Err(ReplayError::Host("missing replay journal action".into())),
        };
        while let Some(t) = turns.next_if(|t| t.lsn <= change.after) {
            parts.push(turn(t));
        }
        parts.push(Part::Delivery(pb::RebaseDelivery {
            action: Some(action),
        }));
    }
    parts.extend(turns.map(turn));
    Ok(parts)
}

impl ClusterReplay {
    pub(crate) fn for_rebase(mut self) -> Self {
        for setup in self.setups.iter_mut().filter_map(Arc::get_mut) {
            setup.rebase = true;
            setup.simulators = Arc::default();
        }
        self
    }

    /// Keep the scrubbed records for main before comparison masks the diff's copy.
    pub(crate) async fn rebase(
        &self,
        options: &DiffOptions,
    ) -> Result<
        (
            Vec<ClusterTree>,
            Vec<ShardResult>,
            Vec<Vec<pb::state_rebase::Part>>,
        ),
        ReplayError,
    > {
        self.check_cluster_options(options)?;
        if !options.mode.continuous() || self.setups.iter().any(|s| !s.rebase || s.index.no_pii) {
            return Err(ReplayError::Host(
                "rebase requires continuous replay on unmasked histories".into(),
            ));
        }
        let trees = if options.mode.isolated() {
            self.sampled(options.sample).await?
        } else {
            Vec::new()
        };
        let mut staged = Vec::with_capacity(self.setups.len());
        let shards = self.on_coordinator(Some(&mut staged)).await?;
        Ok((trees, shards, staged))
    }

    fn stores(&self) -> Result<Vec<Arc<Store>>, ReplayError> {
        self.setups
            .iter()
            .map(|setup| {
                let store = cursor(&setup.index)?;
                advance(&store, &setup.index, setup.index.fork_lsn)?;
                Ok(store)
            })
            .collect()
    }

    fn shards(&self, stores: &[Arc<Store>], tree: Option<(&str, u32, Lsn)>) -> Vec<Shard> {
        let mut shards = Vec::new();
        for (i, setup) in self.setups.iter().enumerate() {
            let index = &setup.index;
            let prefix = match tree {
                Some((_, shard, lsn)) => format!("{}:{i}:r{shard}-{lsn}.", setup.fork),
                None => format!("{}:{i}:", setup.fork),
            };
            let runner = Runner::new(
                setup.clone(),
                stores[i].clone(),
                prefix,
                tree.is_some(),
                stores[i].applied.get(),
            );
            let mut receipts = VecDeque::new();
            let mut reserve = |c: &Committed| {
                if c.lsn <= index.fork_lsn {
                    return;
                }
                let Record::TurnRecord(t) = &c.record else {
                    return;
                };
                let Some(pb::input::Kind::Message(m)) =
                    t.input.as_ref().and_then(|input| input.kind.as_ref())
                else {
                    return;
                };
                if !matches!(
                    m.source(),
                    pb::MessageSource::Actor
                        | pb::MessageSource::Compensation
                        | pb::MessageSource::Call
                ) {
                    return;
                }
                let Some(sender) = m.sender.as_ref() else {
                    return;
                };
                let sender = self.routing.owner(&ActorRef::from_pb(sender)) as usize;
                if sender == i {
                    return;
                }
                let Some(mut key) = t.causal_key.clone() else {
                    return;
                };
                key.path.pop();
                if m.source() == pb::MessageSource::Compensation {
                    key.path.pop();
                }
                let mut sender = sender;
                let parent = loop {
                    let Some((lsn, caller)) = self.setups[sender].index.turn(&key) else {
                        break 0;
                    };
                    if m.source() != pb::MessageSource::Call
                        || !matches!(caller.input.as_ref().and_then(|input| input.kind.as_ref()),
                            Some(pb::input::Kind::Message(msg)) if msg.source() == pb::MessageSource::Call)
                    {
                        break lsn;
                    }
                    let Some(actor) = key.path.pop().and_then(|s| s.actor) else {
                        break lsn;
                    };
                    sender = self.routing.owner(&ActorRef::from_pb(&actor)) as usize;
                };
                receipts.push_back(Receipt {
                    lsn: runner.start_at(c.lsn),
                    sender,
                    parent,
                });
            };
            if let Some((root, ..)) = tree {
                for &lsn in index.tree_lsns(root).unwrap_or_default() {
                    if let Some(c) = index.record(lsn) {
                        reserve(c);
                    }
                }
            } else {
                index.records.iter().for_each(reserve);
                for (lsn, subject, version) in &index.erasures {
                    if *lsn > index.fork_lsn {
                        lock(&runner.queue)
                            .insert(vec![*lsn], Queued::Erasure(subject.clone(), *version));
                    }
                }
            }
            if !index.call_starts.is_empty() {
                receipts.make_contiguous().sort_unstable_by_key(|r| r.lsn);
            }
            shards.push(Shard {
                receipts,
                ..Shard::new(runner)
            });
        }
        shards
    }

    fn prepare(&self, shards: &mut [Shard]) -> Result<Vec<Send>, ReplayError> {
        for (i, shard) in shards.iter_mut().enumerate() {
            let unacked: BTreeSet<_> = self
                .start
                .unacknowledged
                .iter()
                .filter(|(s, _)| *s as usize == i)
                .map(|(_, id)| id.as_str())
                .collect();
            if !unacked.is_empty() {
                let mailbox = shard.runner.store.db().mailbox()?;
                for row in mailbox {
                    if unacked.contains(row.message_id.as_str()) {
                        shard.ack(self.routing.owner(&row.to), row.message_id)?;
                    }
                }
            }
        }
        self.inherited(shards)
    }

    async fn cumulative(
        &self,
        shards: &mut [Shard],
        mut sends: Vec<Send>,
    ) -> Result<Option<Edge>, ReplayError> {
        for (i, shard) in shards.iter_mut().enumerate() {
            if !shard.assigned {
                shard.receipts.clear();
                lock(&shard.runner.queue).clear();
                continue;
            }
            let index = &self.setups[i].index;
            for r in &index.roots {
                shard.runner.push(vec![r.lsn], root_pending(r));
            }
            shard.runner.queue_pending()?;
        }
        sends.retain(|s| shards[s.order.1 as usize].assigned);
        self.run(shards, sends).await
    }

    /// Run all roots against cumulative fork state.
    pub async fn continuous(&self) -> Result<Vec<ShardResult>, ReplayError> {
        self.on_coordinator(None).await
    }

    async fn on_coordinator(
        &self,
        mut staged: Option<&mut Vec<Vec<pb::state_rebase::Part>>>,
    ) -> Result<Vec<ShardResult>, ReplayError> {
        let stores = self.stores()?;
        let mut shards = self.shards(&stores, None);
        if staged.is_some() {
            for shard in &mut shards {
                shard.journal = Some(Vec::new());
            }
        }
        let sends = self.prepare(&mut shards)?;
        self.cumulative(&mut shards, sends).await?;
        let mut results = Vec::with_capacity(shards.len());
        for (i, s) in shards.into_iter().enumerate() {
            let turns = std::mem::take(&mut *lock(&s.runner.turns));
            if let (Some(staged), Some(journal)) = (&mut staged, s.journal) {
                staged.push(staged_parts(&turns, journal)?);
            }
            results.push(ShardResult {
                shard: i as u32,
                index: s.runner.setup.index.clone(),
                store: s.runner.store.clone(),
                turns,
                skipped: std::mem::take(&mut *lock(&s.runner.skipped)),
            });
        }
        Ok(results)
    }

    fn trees(
        &self,
        stores: &[Arc<Store>],
        fraction: f64,
    ) -> Result<BTreeMap<(u64, String), Tree>, ReplayError> {
        let selected = (fraction < 1.0).then(|| {
            let roots = self.setups.iter().flat_map(|s| &s.index.roots);
            crate::sample::select(roots, &self.setups[0].fork, fraction)
                .into_iter()
                .map(|r| r.causal_key.root.as_str())
                .collect::<BTreeSet<_>>()
        });
        let mut trees = BTreeMap::<(u64, String), Tree>::new();
        let mut shards = Vec::with_capacity(stores.len());
        for (i, setup) in self.setups.iter().enumerate() {
            let index = &setup.index;
            for r in &index.roots {
                if selected
                    .as_ref()
                    .is_some_and(|s| !s.contains(r.causal_key.root.as_str()))
                {
                    continue;
                }
                trees
                    .entry((r.logical_time_ms, r.causal_key.root.clone()))
                    .or_default()
                    .inputs
                    .push((i, vec![r.lsn], Box::new(root_pending(r))));
            }
            let runner = Runner::new(
                setup.clone(),
                stores[i].clone(),
                String::new(),
                true,
                index.fork_lsn,
            );
            runner.queue_pending()?;
            for (order, queued) in std::mem::take(&mut *lock(&runner.queue)) {
                if let Queued::Turn(p) = queued {
                    trees
                        .entry((0, p.key.root.clone()))
                        .or_default()
                        .inputs
                        .push((i, order, p));
                }
            }
            shards.push(Shard::new(runner));
        }
        for send in self.inherited(&mut shards)? {
            trees
                .entry((0, send.pending.key.root.clone()))
                .or_default()
                .sends
                .push(send);
        }
        Ok(trees)
    }

    fn anchor(&self, root: &str, tree: &Tree) -> Result<(u32, Lsn), ReplayError> {
        self.setups
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.index.root_turn_lsn(root).map(|lsn| (i as u32, lsn)))
            .or_else(|| tree.sends.first().map(|s| (s.order.1, s.order.2)))
            .or_else(|| {
                tree.inputs
                    .first()
                    .map(|(i, order, _)| (*i as u32, order[0]))
            })
            .ok_or_else(|| ReplayError::Host("empty cluster tree".into()))
    }

    /// Replay each root, including its remote descendants, on disposable overlays.
    pub async fn isolated(&self) -> Result<Vec<ClusterTree>, ReplayError> {
        self.sampled(1.0).await
    }

    pub(crate) async fn sampled(&self, fraction: f64) -> Result<Vec<ClusterTree>, ReplayError> {
        self.isolated_on(0, 1, fraction).await
    }

    async fn isolated_on(
        &self,
        lane: usize,
        width: usize,
        fraction: f64,
    ) -> Result<Vec<ClusterTree>, ReplayError> {
        let stores = self.stores()?;
        let trees = self.trees(&stores, fraction)?;
        let mut results = Vec::new();
        for ((time, root), tree) in trees.into_iter().skip(lane).step_by(width) {
            if results.len() % 64 == 63 {
                tokio::task::yield_now().await;
            }
            for (setup, store) in self.setups.iter().zip(&stores) {
                let mut through = store.applied.get();
                while time > 0
                    && let Some(c) = setup.index.record(through + 1)
                {
                    match &c.record {
                        Record::TurnBegin(b) if b.logical_time_ms >= time => break,
                        Record::TurnRecord(t) if t.logical_time_ms >= time => break,
                        _ => through = c.lsn,
                    }
                }
                advance(store, &setup.index, through)?;
            }
            let anchor = self.anchor(&root, &tree)?;
            let mut shards = self.shards(&stores, Some((&root, anchor.0, anchor.1)));
            for (i, order, p) in tree.inputs {
                let runner = &shards[i].runner;
                if let Some(pb::input::Kind::Timer(t)) = &p.input.kind {
                    lock(&runner.timers).insert((p.actor.clone(), t.timer_id), order.clone());
                }
                runner.push(order, *p);
            }
            let applied = stores
                .iter()
                .map(|s| s.overlay_begin())
                .collect::<Result<Vec<_>, _>>()?;
            let res = self.run(&mut shards, tree.sends).await;
            for (s, at) in stores.iter().zip(applied) {
                s.overlay_rollback(at)?;
            }
            res?;
            results.push(ClusterTree {
                root,
                anchor,
                shards: shards
                    .into_iter()
                    .map(|s| std::mem::take(&mut *lock(&s.runner.turns)))
                    .collect(),
            });
        }
        Ok(results)
    }

    async fn run(
        &self,
        shards: &mut [Shard],
        mut sends: Vec<Send>,
    ) -> Result<Option<Edge>, ReplayError> {
        let mut delivered = BTreeSet::new();
        let mut calls = calls::Calls::new();
        let mut pending = BTreeMap::new();
        let mut steps = 0u8;
        loop {
            steps = steps.wrapping_add(1);
            if steps == 0 || self.setups[0].rebase {
                tokio::task::yield_now().await;
            }
            for send in sends.drain(..) {
                let to = self.routing.owner(&send.pending.actor) as usize;
                if !shards[to].assigned {
                    return Ok(Some((send.order.1 as usize, to)));
                }
                pending.entry(send.order).or_insert(send.pending);
            }
            let mut ready = None;
            let mut waiting = false;
            for (i, shard) in shards.iter().enumerate() {
                let queue = lock(&shard.runner.queue);
                let head = queue.first_key_value();
                if let Some(r) = shard.receipts.front()
                    && head.is_none_or(|(k, _)| k.as_slice() > [r.lsn].as_slice())
                    && !head.is_some_and(|(k, q)| r.is_parent(i, k, q))
                {
                    waiting = true;
                    let first = if r.sender == i {
                        head.map_or(Lsn::MAX, |(k, _)| k[0])
                    } else {
                        shards[r.sender].first()
                    };
                    if pending.is_empty() && first.min(calls.first(r.sender)) > r.parent {
                        ready = Some((None, false, std::cmp::Reverse(i)));
                        break;
                    }
                    continue;
                }
                if let Some((order, queued)) = head {
                    let (time, input) = match queued {
                        Queued::Turn(p) => {
                            let time = shard
                                .runner
                                .matched(&p.key, &p.actor)
                                .map_or(p.time, |(_, t)| t.logical_time_ms);
                            (Some(time), Some(&p.input))
                        }
                        Queued::Caller(lsn) => {
                            let index = &shard.runner.setup.index;
                            let Some(Record::TurnRecord(t)) = index.record(*lsn).map(|c| &c.record)
                            else {
                                return Err(ReplayError::Host("missing cluster caller".into()));
                            };
                            (Some(t.logical_time_ms), t.input.as_ref())
                        }
                        _ => (None, None),
                    };
                    if order[0] >= calls.first(i) && !calls.is_callee(input) {
                        continue;
                    }
                    let new_send = order.get(1) == Some(&u64::MAX) && order.get(3) == Some(&1);
                    let candidate = (time, new_send, std::cmp::Reverse(i));
                    if ready.is_none_or(|old| candidate < old) {
                        ready = Some(candidate);
                    }
                }
            }
            if let Some(entry) = pending.first_entry()
                && ready.is_none_or(|(time, new, _)| {
                    time.is_none_or(|t| (entry.key().0, false) < (t, new))
                })
            {
                let (order, pending) = entry.remove_entry();
                self.deliver(shards, Send { order, pending }, &mut delivered)
                    .await?;
                continue;
            }
            let Some((_, _, std::cmp::Reverse(i))) = ready else {
                return if waiting || calls.stalled() {
                    Err(ReplayError::Unavailable(
                        "unresolved cluster receive order".into(),
                    ))
                } else {
                    Ok(None)
                };
            };
            let shard = &mut shards[i];
            let runner = &shard.runner;
            let next = {
                let mut queue = lock(&runner.queue);
                if let Some(r) = shard.receipts.front()
                    && queue.first_key_value().is_none_or(|(k, q)| {
                        k.as_slice() >= [r.lsn].as_slice() && !r.is_parent(i, k, q)
                    })
                {
                    let lsn = r.lsn;
                    shard.receipts.pop_front();
                    if !queue.contains_key([lsn].as_slice()) {
                        continue;
                    }
                }
                queue.pop_first()
            };
            if let Some(next) = next {
                if matches!(next.1, Queued::Erasure(..)) {
                    shard.note(|| distributed::Action::Erase(next.0[0]));
                }
                if let Some(edge) = calls.step(self, shards, i, next, &mut sends).await? {
                    return Ok(Some(edge));
                }
            }
        }
    }

    async fn deliver(
        &self,
        shards: &mut [Shard],
        send: Send,
        delivered: &mut BTreeSet<String>,
    ) -> Result<(), ReplayError> {
        let (_, from, ..) = send.order;
        let mut p = send.pending;
        let i = self.routing.owner(&p.actor) as usize;
        let dest = &shards[i];
        let runner = &dest.runner;
        let Some(pb::input::Kind::Message(m)) = &p.input.kind else {
            return Err(ReplayError::Unavailable("missing cluster message".into()));
        };
        if !delivered.insert(m.message_id.clone()) {
            return Ok(());
        }
        if runner.store.db().delivery(&m.message_id)?.is_some() {
            if from as usize != i {
                shards[from as usize].ack(i as u32, m.message_id.clone())?;
            }
            return Ok(());
        }
        if m.source() == pb::MessageSource::Call {
            let Some((_, recorded)) = runner.matched(&p.key, &p.actor) else {
                shards[from as usize].finish(m, &p.actor.to_pb(), false)?;
                return Ok(());
            };
            if recorded.random_seed.is_empty()
                && let Some(outcome) = &recorded.outcome
                && outcome.kind() != pb::OutcomeKind::Committed
            {
                p.time = recorded.logical_time_ms;
                lock(&runner.unrun).insert(
                    causal::encode(&p.key),
                    (outcome.error_code.clone(), outcome.message.clone()),
                );
            }
        }
        self.enqueue(shards, from as usize, p, [1, delivered.len() as u64])
            .await
    }

    async fn enqueue(
        &self,
        shards: &[Shard],
        from: usize,
        mut p: Pending,
        [kind, sequence]: [u64; 2],
    ) -> Result<(), ReplayError> {
        let i = self.routing.owner(&p.actor) as usize;
        let dest = &shards[i];
        let runner = &dest.runner;
        let time = p.time;
        let order = if let Some((at, recorded)) = runner.matched(&p.key, &p.actor) {
            if runner.start_at(at) <= dest.last || recorded.logical_time_ms < time {
                return Err(ReplayError::Unavailable(
                    "non-causal cluster receive position".into(),
                ));
            }
            vec![at]
        } else {
            if runner.setup.rebase && kind == 1 {
                return Ok(());
            }
            let positions = &self.positions[i];
            let at = positions
                .get(positions.partition_point(|&(t, _)| t <= time))
                .map_or(runner.setup.index.to_lsn, |&(_, l)| l - 1);
            if at < dest.last {
                return Err(ReplayError::Unavailable(
                    "cluster send arrived past its position".into(),
                ));
            }
            vec![at, u64::MAX, time, kind, sequence]
        };
        if i != from
            && let Some(pb::input::Kind::Message(m)) = &mut p.input.kind
        {
            if runner.setup.rebase && m.source() == pb::MessageSource::Call {
                m.remote_call = true;
            }
            if let Some(msg) = &m.msg {
                for blob in &msg.blobs {
                    self.copy_blob(from, i, blob).await?;
                }
            }
        }
        runner.push(order, p);
        Ok(())
    }

    async fn copy_blob(
        &self,
        from: usize,
        to: usize,
        blob: &pb::BlobRef,
    ) -> Result<(), ReplayError> {
        let dest = &self.setups[to];
        let Some(store) = &dest.blobs else {
            return Err(ReplayError::BlobMissing(blob.hash.clone()));
        };
        let space = Space::Fork(dest.fork.clone());
        let missing = |e: kronik_blob::BlobError| ReplayError::BlobMissing(e.to_string());
        let meta = BlobMeta::from_pb(blob).map_err(missing)?;
        if store
            .contains(&Space::Main, &meta.id)
            .await
            .map_err(missing)?
            || store.contains(&space, &meta.id).await.map_err(missing)?
        {
            return Ok(());
        }
        let Some(source) = &self.setups[from].blobs else {
            return Err(ReplayError::BlobMissing(blob.hash.clone()));
        };
        let src = if source.contains(&space, &meta.id).await.map_err(missing)? {
            &space
        } else {
            &Space::Main
        };
        let lease = store.leases().take("fork");
        store
            .import(&Space::Scratch(source.root(src)), &space, &meta, &lease)
            .await
            .map_err(missing)
    }
}
