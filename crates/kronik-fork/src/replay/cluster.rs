//! One member's cluster fork. Delivery and execution have different orders (ADR 0216).

mod calls;

pub(super) use calls::Call;
use std::collections::{BTreeSet, VecDeque};

use kronik_blob::{BlobMeta, BlobStore, Space};
use kronik_runtime::CodeStore;
use kronik_store::db::MailboxRow;

use super::*;
use crate::cluster::{ClusterWindow, Cut};
use crate::index::ShardView;

/// The verified window and code shared by both modes. No live dispatch capability.
pub struct ClusterReplay {
    setups: Vec<Arc<ReplaySetup>>,
    start: Cut,
    routing: ShardView,
    positions: Vec<Vec<(u64, Lsn)>>,
}

/// A continuous result, one per shard in shard number order.
pub struct ShardResult {
    pub index: Arc<ProductionIndex>,
    pub store: Arc<Store>,
    pub turns: Vec<ForkTurn>,
    pub skipped: Vec<Lsn>,
}

/// One discarded overlay across all shards, including an inherited tree.
pub struct ClusterTree {
    pub root: String,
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
        let routing = ShardView {
            shard: 0,
            count: self.shards.len() as u32,
            pinned: self.pinned,
        };
        let mut setups = Vec::new();
        let mut positions = Vec::new();
        for (i, index) in self.shards.into_iter().enumerate() {
            let shard = i as u32;
            let at = index.fork_lsn;
            let kinds =
                crate::fork_kinds(&index, at, |h| code.get(h).map_err(|e| e.to_string()), new)?;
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
            start: self.start,
            routing,
            positions,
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

struct Shard {
    runner: Arc<Runner>,
    receipts: VecDeque<Receipt>,
    last: Lsn,
}

impl Shard {
    fn first(&self) -> Lsn {
        let queued = lock(&self.runner.queue)
            .first_key_value()
            .map_or(Lsn::MAX, |(k, _)| k[0]);
        self.receipts.front().map_or(queued, |r| queued.min(r.lsn))
    }

    fn ack(&self, destination: u32, id: String) -> Result<(), ReplayError> {
        let store = &self.runner.store;
        store.apply(&[Committed {
            lsn: store.applied.get() + 1,
            pos: Position {
                segment: 0,
                offset: 0,
            },
            record: Record::OutboxDelivered(pb::OutboxDelivered {
                shard: destination,
                message_ids: vec![id],
            }),
        }])?;
        Ok(())
    }
}

impl ClusterReplay {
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

    fn shards(&self, stores: &[Arc<Store>], tree: Option<&str>) -> Vec<Shard> {
        let mut shards = Vec::new();
        for (i, setup) in self.setups.iter().enumerate() {
            let index = &setup.index;
            let prefix = match tree {
                Some(root) => format!("{}:{i}:r{root}.", setup.fork),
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
                    lsn: c.lsn,
                    sender,
                    parent,
                });
            };
            if let Some(root) = tree {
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
            shards.push(Shard {
                runner,
                receipts,
                last: index.fork_lsn,
            });
        }
        shards
    }

    /// Run all roots against cumulative fork state.
    pub async fn continuous(&self) -> Result<Vec<ShardResult>, ReplayError> {
        let stores = self.stores()?;
        let mut shards = self.shards(&stores, None);
        for (i, shard) in shards.iter().enumerate() {
            let index = &self.setups[i].index;
            for r in &index.roots {
                shard.runner.push(vec![r.lsn], root_pending(r));
            }
            shard.runner.queue_pending(index.fork_lsn)?;
            let unacked: BTreeSet<_> = self
                .start
                .unacknowledged
                .iter()
                .filter(|(s, _)| *s as usize == i)
                .map(|(_, id)| id.as_str())
                .collect();
            if !unacked.is_empty() {
                let mailbox = stores[i].db().mailbox()?;
                for row in mailbox {
                    if unacked.contains(row.message_id.as_str()) {
                        shard.ack(self.routing.owner(&row.to), row.message_id)?;
                    }
                }
            }
        }
        self.run(&mut shards, self.inherited(&stores)?).await?;
        Ok(shards
            .into_iter()
            .map(|s| ShardResult {
                index: s.runner.setup.index.clone(),
                store: s.runner.store.clone(),
                turns: std::mem::take(&mut *lock(&s.runner.turns)),
                skipped: std::mem::take(&mut *lock(&s.runner.skipped)),
            })
            .collect())
    }

    /// Replay each root, including its remote descendants, on disposable overlays.
    pub async fn isolated(&self) -> Result<Vec<ClusterTree>, ReplayError> {
        #[derive(Default)]
        struct Tree {
            inputs: Vec<(usize, Vec<u64>, Box<Pending>)>,
            sends: Vec<Send>,
        }
        let stores = self.stores()?;
        let mut trees = BTreeMap::<(u64, String), Tree>::new();
        for (i, setup) in self.setups.iter().enumerate() {
            let index = &setup.index;
            for r in &index.roots {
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
            runner.queue_pending(index.fork_lsn)?;
            for (order, queued) in std::mem::take(&mut *lock(&runner.queue)) {
                if let Queued::Turn(p) = queued {
                    trees
                        .entry((0, p.key.root.clone()))
                        .or_default()
                        .inputs
                        .push((i, order, p));
                }
            }
        }
        for send in self.inherited(&stores)? {
            trees
                .entry((0, send.pending.key.root.clone()))
                .or_default()
                .sends
                .push(send);
        }
        let mut results = Vec::new();
        for ((time, root), tree) in trees {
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
            let mut shards = self.shards(&stores, Some(&root));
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
                shards: shards
                    .into_iter()
                    .map(|s| std::mem::take(&mut *lock(&s.runner.turns)))
                    .collect(),
            });
        }
        Ok(results)
    }

    async fn run(&self, shards: &mut [Shard], mut sends: Vec<Send>) -> Result<(), ReplayError> {
        let mut delivered = BTreeSet::new();
        let mut calls = calls::Calls::new();
        let mut pending = BTreeMap::new();
        loop {
            for send in sends.drain(..) {
                pending.entry(send.order).or_insert(send.pending);
            }
            let mut ready = None;
            let mut waiting = false;
            for (i, shard) in shards.iter().enumerate() {
                let queue = lock(&shard.runner.queue);
                let head = queue.first_key_value();
                if let Some(r) = shard.receipts.front()
                    && head.is_none_or(|(k, _)| k.as_slice() > [r.lsn].as_slice())
                    && !(r.sender == i && head.is_some_and(|(k, _)| k[0] == r.parent))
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
                    if order[0] >= calls.first(i) && !calls.is_callee(queued) {
                        continue;
                    }
                    let time = match queued {
                        Queued::Turn(p) => Some(
                            shard
                                .runner
                                .matched(&p.key, &p.actor)
                                .map_or(p.time, |(_, t)| t.logical_time_ms),
                        ),
                        _ => None,
                    };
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
                    Ok(())
                };
            };
            let shard = &mut shards[i];
            let runner = &shard.runner;
            let next = {
                let mut queue = lock(&runner.queue);
                if let Some(r) = shard.receipts.front()
                    && queue.first_key_value().is_none_or(|(k, _)| {
                        k.as_slice() >= [r.lsn].as_slice() && !(r.sender == i && k[0] == r.parent)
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
                calls.step(self, shards, i, next, &mut sends).await?;
            }
        }
    }

    async fn deliver(
        &self,
        shards: &[Shard],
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
                shards[from as usize].runner.store.db().finish_fork_call(
                    m,
                    &p.actor.to_pb(),
                    false,
                )?;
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
        p: Pending,
        [kind, sequence]: [u64; 2],
    ) -> Result<(), ReplayError> {
        let i = self.routing.owner(&p.actor) as usize;
        let dest = &shards[i];
        let runner = &dest.runner;
        let time = p.time;
        let order = if let Some((at, recorded)) = runner.matched(&p.key, &p.actor) {
            if at <= dest.last || recorded.logical_time_ms < time {
                return Err(ReplayError::Unavailable(
                    "non-causal cluster receive position".into(),
                ));
            }
            vec![at]
        } else {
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
            && let Some(pb::input::Kind::Message(m)) = &p.input.kind
            && let Some(msg) = &m.msg
        {
            for blob in &msg.blobs {
                self.copy_blob(from, i, blob).await?;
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
