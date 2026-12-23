use super::*;
use tokio::sync::{mpsc, oneshot};

pub(in crate::replay) struct Call {
    pending: Pending,
    reply: oneshot::Sender<ForkTurn>,
}

impl Call {
    pub(in crate::replay) async fn execute(
        dispatch: &ReplayDispatch,
        pending: Pending,
    ) -> Result<ForkTurn, ReplayError> {
        let closed = || ReplayError::Unavailable("cluster call scheduler stopped".into());
        let ReplayDispatch::Cluster(tx) = dispatch else {
            return Err(ReplayError::Unavailable(
                "missing cluster call scheduler".into(),
            ));
        };
        let (reply, result) = oneshot::channel();
        tx.send(Self { pending, reply }).map_err(|_| closed())?;
        result.await.map_err(|_| closed())
    }
}

impl ClusterReplay {
    /// A timeout can straddle the cut. Inherit only a call the cut's caller
    /// actually made, and only if the destination subsequently ran or closed it.
    pub(super) fn inherited(&self, shards: &mut [Shard]) -> Result<Vec<Send>, ReplayError> {
        let mut pending = self
            .start
            .pending
            .iter()
            .map(|(from, row)| Send::inherited(*from, row))
            .collect::<Result<Vec<_>, _>>()?;
        let mut switches = Vec::with_capacity(shards.len());
        for shard in shards.iter() {
            let switch = shard.runner.store.db().last_rebase()?;
            switches.push(switch.map_or(0, |(lsn, _)| lsn));
        }
        for (i, setup) in self.setups.iter().enumerate() {
            let records = &setup.index.records;
            let first = records.partition_point(|c| c.lsn <= switches[i]);
            for c in &records[first..] {
                let Record::TurnRecord(t) = &c.record else {
                    continue;
                };
                let Some(pb::input::Kind::Message(m)) =
                    t.input.as_ref().and_then(|input| input.kind.as_ref())
                else {
                    continue;
                };
                let received = c.lsn <= setup.index.fork_lsn;
                if m.source() != pb::MessageSource::Call
                    && !(received && m.source() == pb::MessageSource::Compensation)
                {
                    continue;
                }
                let (Some(key), Some(sender), Some(actor)) = (&t.causal_key, &m.sender, &t.actor)
                else {
                    continue;
                };
                let from = self.routing.owner(&ActorRef::from_pb(sender));
                if from as usize == i {
                    continue;
                }
                let shard = &mut shards[from as usize];
                if m.source() == pb::MessageSource::Compensation {
                    let (actor, committed) = resolution(t)?;
                    shard.finish(m, actor, committed)?;
                    continue;
                }
                let source = &self.setups[from as usize].index;
                let mut parent = key.clone();
                let Some(step) = parent.path.pop() else {
                    continue;
                };
                let (lsn, timeout, unverified) = if let Some((lsn, caller)) = source.turn(&parent) {
                    if lsn > source.fork_lsn {
                        continue;
                    }
                    let timeout = caller
                        .effects
                        .iter()
                        .any(|e| e.ordinal == step.ordinal && e.timed_out_call());
                    (lsn, timeout, source.erased_turns.contains(&lsn))
                } else if let Some(call) = self.snapshot_timeouts.get(&(i, c.lsn)) {
                    (call.caller_lsn, true, call.erased)
                } else {
                    continue;
                };
                if lsn <= switches[from as usize] {
                    continue;
                }
                if received {
                    if timeout {
                        let (actor, committed) = resolution(t)?;
                        shard.finish(m, actor, committed)?;
                        if let Some(send) = released(&shard.runner.store, from, t, m)? {
                            pending.push(send);
                        }
                    }
                    continue;
                }
                if !timeout || m.message_id != causal::message_id(&parent, step.ordinal) {
                    return Err(ReplayError::Unavailable(
                        "unpaired call at cluster cut".into(),
                    ));
                }
                let time = m.sent_logical_time_ms;
                pending.push(Send {
                    order: (time, from, lsn, step.ordinal),
                    pending: Pending {
                        actor: ActorRef::from_pb(actor),
                        input: pb::Input {
                            kind: Some(pb::input::Kind::Message(m.clone())),
                        },
                        key: key.clone(),
                        time,
                        subject: body_subject(m.msg.as_ref()),
                        sql: false,
                        personal: true,
                        unverified,
                    },
                });
            }
        }
        Ok(pending)
    }
}

/// The guest remains suspended inside its gate, not on a worker or a live RPC.
struct Step {
    shard: usize,
    at: Lsn,
    commit: Lsn,
    run: Caller,
}

pub(super) struct Calls {
    tx: mpsc::UnboundedSender<Call>,
    rx: mpsc::UnboundedReceiver<Call>,
    waiting: HashMap<String, (Step, oneshot::Sender<ForkTurn>)>,
    suspended: HashMap<(usize, Lsn), Caller>,
    sequence: u64,
}

impl Calls {
    pub(super) fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            tx,
            rx,
            waiting: HashMap::new(),
            suspended: HashMap::new(),
            sequence: 0,
        }
    }

    pub(super) fn first(&self, shard: usize) -> Lsn {
        self.waiting
            .values()
            .filter(|(step, _)| step.shard == shard)
            .map(|(step, _)| step.at)
            .min()
            .unwrap_or(Lsn::MAX)
    }

    pub(super) fn is_callee(&self, input: Option<&pb::Input>) -> bool {
        matches!(input.and_then(|input| input.kind.as_ref()), Some(pb::input::Kind::Message(m))
            if self.waiting.contains_key(&m.message_id))
    }

    pub(super) fn stalled(&self) -> bool {
        !self.waiting.is_empty() || !self.suspended.is_empty()
    }

    pub(super) async fn step(
        &mut self,
        replay: &ClusterReplay,
        shards: &mut [Shard],
        i: usize,
        (order, queued): (Vec<u64>, Queued),
        sends: &mut Vec<Send>,
    ) -> Result<Option<Edge>, ReplayError> {
        let at = order[0];
        let (commit, suspended) = match queued {
            Queued::Caller(lsn) => (lsn, self.suspended.remove(&(i, lsn))),
            _ => (at, None),
        };
        let run = suspended.unwrap_or_else(|| {
            let dispatch = ReplayDispatch::Cluster(self.tx.clone());
            Box::pin(shards[i].runner.clone().step(order, queued, dispatch))
        });
        let mut step = Step {
            shard: i,
            at,
            commit,
            run,
        };
        loop {
            let i = step.shard;
            let runner = &shards[i].runner;
            let result = tokio::select! {
                biased;
                result = runner.poll_caller(step.at, &mut step.run) => result?,
                Some(call) = self.rx.recv() => {
                    let p = call.pending;
                    let Some(pb::input::Kind::Message(m)) = &p.input.kind else {
                        return Err(ReplayError::Unavailable("missing call input".into()));
                    };
                    let to = replay.routing.owner(&p.actor) as usize;
                    if !shards[to].assigned {
                        return Ok(Some((i, to)));
                    }
                    if self.waiting.insert(m.message_id.clone(), (step, call.reply)).is_some() {
                        return Err(ReplayError::Unavailable("duplicate active cluster call".into()));
                    }
                    self.sequence += 1;
                    replay.enqueue(shards, i, p, [2, self.sequence]).await?;
                    return Ok(None);
                }
            };
            shards[i].last = shards[i].last.max(step.at);
            sends.append(&mut lock(&runner.outgoing));
            let turn = match result {
                ControlFlow::Continue(next) => {
                    self.suspended.insert((i, step.commit), step.run);
                    lock(&runner.queue).insert(vec![next], Queued::Caller(step.commit));
                    return Ok(None);
                }
                ControlFlow::Break(Some(turn)) => turn,
                ControlFlow::Break(None) => return Ok(None),
            };
            let Some(pb::input::Kind::Message(m)) = turn
                .record
                .input
                .as_ref()
                .and_then(|input| input.kind.as_ref())
            else {
                return Ok(None);
            };
            let Some(sender) = &m.sender else {
                return Ok(None);
            };
            let from = replay.routing.owner(&ActorRef::from_pb(sender)) as usize;
            if i == from {
                return Ok(None);
            }
            match m.source() {
                pb::MessageSource::Call => {
                    if let Some((caller, reply)) = self.waiting.remove(&m.message_id) {
                        let mut refs = Vec::new();
                        kronik_proto::blobs::outcome(turn.record.outcome.as_ref(), &mut refs);
                        for blob in refs {
                            replay.copy_blob(i, from, blob).await?;
                        }
                        reply.send(turn).map_err(|_| {
                            ReplayError::Unavailable("cluster caller stopped".into())
                        })?;
                        step = caller;
                        continue;
                    }
                    let (actor, committed) = resolution(&turn.record)?;
                    shards[from].finish(m, actor, committed)?;
                    let store = &shards[from].runner.store;
                    if let Some(mut send) = released(store, from as u32, &turn.record, m)? {
                        send.pending.unverified = turn.erased;
                        send.pending.sql = turn.sql;
                        sends.push(send);
                    }
                }
                pb::MessageSource::Actor | pb::MessageSource::Compensation => {
                    shards[from].ack(i as u32, m.message_id.clone())?;
                    if m.source() == pb::MessageSource::Compensation {
                        let (actor, committed) = resolution(&turn.record)?;
                        shards[from].finish(m, actor, committed)?;
                    }
                }
                _ => {}
            }
            return Ok(None);
        }
    }
}

fn released(
    store: &Store,
    from: u32,
    t: &pb::TurnRecord,
    m: &pb::MessageInput,
) -> Result<Option<Send>, ReplayError> {
    let Some(row) = store
        .db()
        .released_compensation(&m.message_id, store.applied.get())?
    else {
        return Ok(None);
    };
    let mut send = Send::inherited(from, &row)?;
    send.order.0 = t.logical_time_ms;
    send.pending.time = t.logical_time_ms;
    Ok(Some(send))
}

fn resolution(t: &pb::TurnRecord) -> Result<(&pb::ActorRef, bool), ReplayError> {
    let actor = t
        .actor
        .as_ref()
        .ok_or_else(|| ReplayError::Unavailable("missing remote actor".into()))?;
    let committed = t
        .outcome
        .as_ref()
        .is_some_and(|o| o.kind() == pb::OutcomeKind::Committed);
    Ok((actor, committed))
}
