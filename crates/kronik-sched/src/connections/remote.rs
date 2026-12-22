//! Connections of actors on other shards (M16, ADR 0180): the gateway's hub
//! holds every connection of the cluster, and the node of the owner's shard
//! reaches it through [`ClusterLink::gateway`].
//!
//! A connection's inputs go from the hub to the owner's shard in order
//! (`node/cluster.rs`), which runs each once by its incoming seq. What its
//! turns send goes the other way through the shard node's [`Edge`]: each
//! turn's operations with the LSN of its record, which the hub takes once
//! per connection. The log is the outbox: a delivery that fails, and a new
//! leader of the shard, make the edge ask the hub what it has and send it
//! the rest from the records. The hub's session names its process, so a
//! new gateway is noticed: the connections it does not hold are closed.

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::oneshot;

use super::*;
use crate::erasure::Born;
use crate::node::cluster::ClusterLink;
use crate::node::store_err;

/// How often a node in step with the gateway, with connections open, checks
/// that the gateway is the same one.
const CHECK_EVERY: Duration = Duration::from_secs(1);
/// How long an open waits for its shard's node to be in step with the
/// gateway that sent it.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_FIRST: Duration = Duration::from_millis(20);
/// How many turns of an owner one read of the index gives.
const HISTORY_PAGE: usize = 200;
/// How many ids one question about connections names.
const IDS: usize = 4096;

/// What a shard's node asks the hub of the gateway.
#[derive(Clone, PartialEq, prost::Message)]
pub struct GatewayCall {
    /// The hub's session as the caller knows it; empty: any.
    #[prost(string, tag = "1")]
    pub session: String,
    #[prost(oneof = "Ask", tags = "2, 3, 4, 5, 6")]
    pub ask: Option<Ask>,
}

impl GatewayCall {
    /// How long the hub may take over the call: a send-now's timeout.
    pub fn wait(&self) -> Duration {
        match &self.ask {
            Some(Ask::SendNow(s)) => Duration::from_millis(s.timeout_ms),
            _ => Duration::ZERO,
        }
    }
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Ask {
    /// Which of these connections the hub holds, and what it has of them.
    #[prost(message, tag = "2")]
    Held(Ids),
    /// A committed turn's operations.
    #[prost(message, tag = "3")]
    Deliver(Box<Deliver>),
    /// The hub has everything the records up to an LSN send these.
    #[prost(message, tag = "4")]
    InStep(InStep),
    #[prost(message, tag = "5")]
    SendNow(SendNow),
    /// What the API shows of these connections.
    #[prost(message, tag = "6")]
    Stats(Ids),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ids {
    #[prost(string, repeated, tag = "1")]
    pub connections: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Deliver {
    #[prost(message, optional, tag = "1")]
    pub owner: Option<pb::ActorRef>,
    /// The turn record's.
    #[prost(uint64, tag = "2")]
    pub lsn: u64,
    /// The open the turn settled, if it was one, without its request.
    #[prost(message, optional, tag = "3")]
    pub open: Option<pb::ConnectionInput>,
    /// The open turn's outcome: its kind and, for an accept, its subject.
    #[prost(message, optional, tag = "4")]
    pub outcome: Option<pb::Outcome>,
    #[prost(message, repeated, tag = "5")]
    pub ops: Vec<pb::ConnectionOp>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct InStep {
    #[prost(uint64, tag = "1")]
    pub lsn: u64,
    #[prost(message, repeated, tag = "2")]
    pub connections: Vec<Held>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SendNow {
    #[prost(string, tag = "1")]
    pub connection: String,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(message, optional, tag = "3")]
    pub frame: Option<pb::Frame>,
    #[prost(uint64, tag = "4")]
    pub timeout_ms: u64,
}

/// A connection the hub holds, and what it has of its owner's records.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Held {
    #[prost(string, tag = "1")]
    pub connection: String,
    /// The last record whose operations it has.
    #[prost(uint64, tag = "2")]
    pub lsn: u64,
    /// The seq after its last buffered frame.
    #[prost(uint64, tag = "3")]
    pub next_seq: u64,
    /// Its open has not settled here.
    #[prost(bool, tag = "4")]
    pub opening: bool,
    /// Its close input is on its way to the owner.
    #[prost(bool, tag = "5")]
    pub leaving: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Stats {
    #[prost(string, tag = "1")]
    pub connection: String,
    #[prost(uint64, tag = "2")]
    pub frames_written: u64,
    #[prost(uint64, tag = "3")]
    pub queued_frames: u64,
    #[prost(uint64, tag = "4")]
    pub queued_bytes: u64,
    #[prost(bool, tag = "5")]
    pub open: bool,
}

/// The hub's answer to a [`GatewayCall`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct GatewayAnswer {
    #[prost(string, tag = "1")]
    pub session: String,
    /// The call named another session: nothing was done.
    #[prost(bool, tag = "2")]
    pub stale: bool,
    #[prost(message, repeated, tag = "3")]
    pub held: Vec<Held>,
    /// Connections of a delivery the hub does not hold.
    #[prost(string, repeated, tag = "4")]
    pub lost: Vec<String>,
    /// A send-now's status: 0 sent, 1 closed, 2 timed out.
    #[prost(uint32, tag = "5")]
    pub sent: u32,
    #[prost(message, repeated, tag = "6")]
    pub stats: Vec<Stats>,
}

impl From<Stats> for LiveStats {
    fn from(s: Stats) -> LiveStats {
        LiveStats {
            frames_written: s.frames_written,
            queued_frames: s.queued_frames,
            queued_bytes: usize::try_from(s.queued_bytes).unwrap_or(usize::MAX),
            open: s.open,
        }
    }
}

impl Hub {
    /// This hub's name among the gateways that hold a cluster's
    /// connections, one after the other.
    pub fn session(&self) -> Result<&str, ApiError> {
        if let Some(session) = self.session.get() {
            return Ok(session);
        }
        let session = kronik_core::ids::random_id(&self.env)?;
        Ok(self.session.get_or_init(|| session))
    }

    /// The owner of `conn`, while this node holds it.
    pub fn owner(&self, conn: &str) -> Option<ActorRef> {
        lock(&self.inner).live.get(conn).map(|l| l.owner.clone())
    }

    /// How many connections past their open turn this node holds for
    /// `kind`.
    pub fn open_of_kind(&self, kind: &str) -> u64 {
        lock(&self.inner)
            .open
            .iter()
            .filter(|((k, _), _)| k == kind)
            .map(|(_, n)| *n as u64)
            .sum()
    }

    /// Answers a shard's node about the connections of its actors.
    pub async fn answer(&self, call: GatewayCall) -> Result<GatewayAnswer, ApiError> {
        let mut out = GatewayAnswer {
            session: self.session()?.to_owned(),
            ..GatewayAnswer::default()
        };
        if !call.session.is_empty() && call.session != out.session {
            out.stale = true;
            return Ok(out);
        }
        match call.ask {
            Some(Ask::Held(ids)) => out.held = self.held(&ids.connections),
            Some(Ask::Deliver(d)) => out.lost = self.deliver_remote(*d),
            Some(Ask::InStep(step)) => self.in_step(step),
            Some(Ask::SendNow(s)) => {
                let timeout = Duration::from_millis(s.timeout_ms);
                let status = match s.frame {
                    Some(frame) => self.send_now(&s.connection, s.seq, frame, timeout).await,
                    None => SendNowStatus::Closed,
                };
                out.sent = match status {
                    SendNowStatus::Ok => 0,
                    SendNowStatus::Timeout => 2,
                    _ => 1,
                };
            }
            Some(Ask::Stats(ids)) => {
                for connection in ids.connections {
                    if let Some(s) = self.live_stats(&connection) {
                        out.stats.push(Stats {
                            connection,
                            frames_written: s.frames_written,
                            queued_frames: s.queued_frames,
                            queued_bytes: s.queued_bytes as u64,
                            open: s.open,
                        });
                    }
                }
            }
            None => {}
        }
        Ok(out)
    }

    fn held(&self, ids: &[String]) -> Vec<Held> {
        let inner = lock(&self.inner);
        ids.iter()
            .filter_map(|id| {
                let held = Held {
                    connection: id.clone(),
                    ..Held::default()
                };
                match inner.live.get(id) {
                    Some(live) => Some(Held {
                        lsn: live.delivered_lsn,
                        next_seq: live.delivered_seq,
                        opening: live.state == State::Opening,
                        ..held
                    }),
                    None => inner.leaving.contains(id).then_some(Held {
                        leaving: true,
                        ..held
                    }),
                }
            })
            .collect()
    }

    /// A turn record's operations, each connection's once: a record sent
    /// again (after a lost answer, by a new leader) changes nothing for a
    /// connection that has it. Returns the targets this hub does not hold.
    fn deliver_remote(&self, d: Deliver) -> Vec<String> {
        let _one = lock(&self.delivering);
        let Some(owner) = d.owner.as_ref().map(ActorRef::from_pb) else {
            return Vec::new();
        };
        let mut lost = Vec::new();
        let gone = |inner: &Inner, id: &String| {
            !inner.live.contains_key(id) && !inner.leaving.contains(id)
        };
        if let (Some(open), Some(outcome)) = (&d.open, &d.outcome) {
            if lock(&self.inner).live.contains_key(&open.connection) {
                self.settle_open(&owner, open, outcome);
            }
            if gone(&lock(&self.inner), &open.connection) {
                lost.push(open.connection.clone());
            }
        }
        let mut ops = d.ops;
        {
            let inner = lock(&self.inner);
            for op in &mut ops {
                // A send names a seq per connection, a close none.
                let send = matches!(op.op, Some(pb::connection_op::Op::Send(_)));
                let (mut connections, mut seqs) = (Vec::new(), Vec::new());
                for (i, id) in op.connections.drain(..).enumerate() {
                    if gone(&inner, &id) {
                        lost.push(id);
                        continue;
                    }
                    if inner
                        .live
                        .get(&id)
                        .is_none_or(|l| l.delivered_lsn >= d.lsn || l.owner != owner)
                    {
                        continue;
                    }
                    if send {
                        seqs.push(op.seqs.get(i).copied().unwrap_or_default());
                    }
                    connections.push(id);
                }
                (op.connections, op.seqs) = (connections, seqs);
            }
        }
        self.deliver(&owner, &ops);
        {
            let mut inner = lock(&self.inner);
            let opened = d.open.iter().map(|o| (&o.connection, None));
            let sent = ops.iter().flat_map(|op| {
                (op.connections.iter().enumerate()).map(|(i, id)| (id, op.seqs.get(i).copied()))
            });
            for (id, seq) in opened.chain(sent) {
                if let Some(live) = inner.live.get_mut(id) {
                    live.delivered_lsn = live.delivered_lsn.max(d.lsn);
                    if let Some(seq) = seq {
                        live.delivered_seq = live.delivered_seq.max(seq.saturating_add(1));
                    }
                }
            }
        }
        lost.sort();
        lost.dedup();
        lost
    }

    fn in_step(&self, step: InStep) {
        let mut inner = lock(&self.inner);
        for c in step.connections {
            if let Some(live) = inner.live.get_mut(&c.connection) {
                live.delivered_lsn = live.delivered_lsn.max(step.lsn);
                live.delivered_seq = live.delivered_seq.max(c.next_seq);
            }
        }
    }

    /// Until the shard of `conn`'s owner has its close input, the connection
    /// counts as held, so that the shard does not close it for a lost
    /// gateway meanwhile.
    pub(super) fn leave_with(&self, conn: &str, done: oneshot::Receiver<CloseResult>) {
        if !lock(&self.inner).leaving.contains(conn) {
            return;
        }
        let Some(hub) = self.me.upgrade() else { return };
        let conn = conn.to_owned();
        drop(self.env.spawn("connection-leaving", async move {
            let _ = done.await;
            lock(&hub.inner).leaving.remove(&conn);
        }));
    }
}

/// What a close input's turn gives.
type CloseResult = Result<crate::TurnResult, ApiError>;

/// A shard node's side of the gateway's hub.
pub(crate) struct Edge {
    link: Arc<dyn ClusterLink>,
    /// The session this node is in step with: the hub has what every record
    /// applied here sends its connections, or a delivery of it is on its way.
    session: Mutex<Option<String>>,
    /// Deliveries hold it shared, getting in step alone: what the records
    /// send again goes before what later turns send.
    gate: tokio::sync::RwLock<()>,
    /// Somebody needs this node in step.
    wanted: AtomicBool,
    wake: Notify,
    in_step: Notify,
}

impl Edge {
    pub fn new(link: Arc<dyn ClusterLink>) -> Edge {
        Edge {
            link,
            session: Mutex::new(None),
            gate: tokio::sync::RwLock::new(()),
            wanted: AtomicBool::new(false),
            wake: Notify::new(),
            in_step: Notify::new(),
        }
    }

    fn session(&self) -> Option<String> {
        lock(&self.session).clone()
    }

    /// Not in step with the gateway: [`Edge::run`] catches up.
    fn out_of_step(&self) {
        *lock(&self.session) = None;
        self.want();
    }

    fn want(&self) {
        self.wanted.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    /// Waits until this node is in step with the gateway `session`, which
    /// sent an open: what the gateway before it held is closed first (M24
    /// §4.8).
    pub async fn ready(&self, env: &Env, session: &str) -> Result<(), ApiError> {
        let deadline = env.clock.monotonic() + READY_TIMEOUT;
        let mut pause = Duration::ZERO;
        loop {
            match self.session() {
                Some(s) if s == session => return Ok(()),
                // Another one: this node has not noticed the new gateway,
                // or the open is an old one's.
                Some(_) => {
                    env.clock.sleep(pause).await;
                    pause = (pause * 2).clamp(RETRY_FIRST, CHECK_EVERY);
                    self.out_of_step();
                }
                None => {}
            }
            let left = deadline.saturating_sub(env.clock.monotonic());
            if left.is_zero() {
                return Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the shard's node does not reach the gateway that holds the connection",
                ));
            }
            self.stepped(env, left).await;
        }
    }

    /// A committed turn's operations, and the open it settled, to the hub.
    /// Frames that do not get there are in the log and go when the node is
    /// in step again. An accept's answer waits until this delivery lands: the
    /// client is not told it is open while the hub has not settled it (#1239).
    /// A refusal or a failed open is tried once: it holds no slot the
    /// gateway keeps for it, and its actor's next inputs do not wait for the
    /// hub (#1431). Each try sends the tombstone of a value of a subject whose
    /// erasure began after `born`, the turn's provenance: the erasure can
    /// finish while the delivery waits (#1549).
    pub async fn deliver(
        &self,
        node: &Node,
        owner: &ActorRef,
        lsn: u64,
        open: Option<(&pb::ConnectionInput, &pb::Outcome)>,
        ops: &[pb::ConnectionOp],
        born: Born,
    ) {
        let accept = open.is_some_and(|(_, o)| {
            o.kind == pb::OutcomeKind::Committed as i32
                && matches!(o.output, Some(pb::outcome::Output::Accept(_)))
        });
        if accept {
            while !self.deliver_now(node, owner, lsn, open, ops, born).await {
                self.stepped(node.env(), READY_TIMEOUT).await;
            }
        } else {
            let _ = self.deliver_now(node, owner, lsn, open, ops, born).await;
        }
    }

    /// Whether the hub has the operations.
    async fn deliver_now(
        &self,
        node: &Node,
        owner: &ActorRef,
        lsn: u64,
        open: Option<(&pb::ConnectionInput, &pb::Outcome)>,
        ops: &[pb::ConnectionOp],
        born: Born,
    ) -> bool {
        let _shared = self.gate.read().await;
        let Some(session) = self.session() else {
            self.want();
            return false;
        };
        let mut call = delivery(owner, lsn, open, ops);
        lock(&node.erasure_marks).tombstone_connection_ops(born, &mut call.ops);
        match self.ask(session, Ask::Deliver(Box::new(call))).await {
            Ok(answer) => {
                // Nobody waits for an open the hub has given up: its client
                // left, or its answer was lost.
                let abandoned = |id: &String| open.is_some_and(|(o, _)| o.connection == *id);
                let (opened, lost): (Vec<_>, Vec<_>) = answer.lost.into_iter().partition(abandoned);
                node.close_lost(&opened, pb::CloseCause::Abandoned);
                node.close_lost(&lost, pb::CloseCause::Restart);
                true
            }
            Err(e) => {
                tracing::debug!(owner = %owner, lsn, error = %e.message, "a turn's frames did not reach the gateway");
                self.out_of_step();
                false
            }
        }
    }

    /// Waits until this node is in step with a gateway, at most `wait`.
    async fn stepped(&self, env: &Env, wait: Duration) {
        let stepped = self.in_step.notified();
        tokio::pin!(stepped);
        stepped.as_mut().enable();
        if self.session().is_none() {
            self.want();
            let _ = env.timeout(wait, stepped).await;
        }
    }

    /// A send-now through the hub: at most once (I17). One that did not
    /// reach it within `timeout` was not sent.
    pub async fn send_now(
        &self,
        env: &Env,
        conn: &str,
        seq: u64,
        frame: pb::Frame,
        timeout: Duration,
    ) -> SendNowStatus {
        let deadline = env.clock.monotonic() + timeout;
        loop {
            let left = deadline.saturating_sub(env.clock.monotonic());
            if left.is_zero() {
                return SendNowStatus::Unreachable;
            }
            let Some(session) = self.session() else {
                self.stepped(env, left).await;
                continue;
            };
            let call = SendNow {
                connection: conn.to_owned(),
                seq,
                frame: Some(frame.clone()),
                timeout_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX),
            };
            match self.ask(session, Ask::SendNow(call)).await {
                Ok(answer) => {
                    return match answer.sent {
                        0 => SendNowStatus::Ok,
                        2 => SendNowStatus::Timeout,
                        _ => SendNowStatus::Closed,
                    };
                }
                // It did not get there: again once in step.
                Err(e) if e.code == ErrorCode::NotLeader => self.out_of_step(),
                Err(_) => {
                    self.out_of_step();
                    return SendNowStatus::Unknown;
                }
            }
        }
    }

    /// `call` to the hub of `session`; `NOT_LEADER` when it did not get
    /// there, or the hub is another.
    async fn ask(&self, session: String, ask: Ask) -> Result<GatewayAnswer, ApiError> {
        let call = GatewayCall {
            session,
            ask: Some(ask),
        };
        let answer = self.link.gateway(call).await?;
        if answer.stale {
            return Err(ApiError::new(
                ErrorCode::NotLeader,
                "another gateway holds the cluster's connections now",
            ));
        }
        Ok(answer)
    }

    /// What the hub knows of `ids`, for the API.
    pub async fn stats(&self, ids: &[String]) -> HashMap<String, LiveStats> {
        let mut out = HashMap::new();
        for ids in ids.chunks(IDS) {
            let ids = Ids {
                connections: ids.to_vec(),
            };
            if let Ok(answer) = self.ask(String::new(), Ask::Stats(ids)).await {
                out.extend(
                    (answer.stats.into_iter()).map(|s| (s.connection.clone(), LiveStats::from(s))),
                );
            }
        }
        out
    }

    /// Gets and keeps the node in step with the gateway, as long as it has
    /// connections open or somebody needs it.
    pub async fn run(node: Weak<Node>) {
        let mut retry = RETRY_FIRST;
        loop {
            let Some(n) = node.upgrade() else { return };
            let Some(edge) = n.edge().cloned() else {
                return;
            };
            let env = n.env().clone();
            let checked = edge.check(&n).await;
            let shard = n.shard();
            drop(n);
            match checked {
                Ok(()) => {
                    retry = RETRY_FIRST;
                    let _ = env.timeout(CHECK_EVERY, edge.wake.notified()).await;
                }
                Err(e) => {
                    tracing::debug!(shard, error = %e.message, "not in step with the gateway");
                    edge.want();
                    env.clock.sleep(retry).await;
                    retry = (retry * 2).min(CHECK_EVERY);
                }
            }
        }
    }

    async fn check(&self, node: &Node) -> Result<(), ApiError> {
        if !self.wanted.swap(false, Ordering::AcqRel) {
            if !node.store().db().any_open_connection().map_err(store_err)? {
                return Ok(());
            }
            // The gateway may be another since.
            if let Some(session) = self.session()
                && let Err(e) = self.ask(session, Ask::Held(Ids::default())).await
            {
                self.out_of_step();
                tracing::debug!(shard = node.shard(), error = %e.message, "the gateway does not answer, or is another");
            }
        }
        if self.session().is_none() {
            let _alone = self.gate.write().await;
            let session = self.catch_up(node).await?;
            *lock(&self.session) = Some(session);
            self.in_step.notify_waiters();
        }
        Ok(())
    }

    /// Brings the hub what the applied records send the connections it
    /// holds, and closes those it does not. Returns the hub's session.
    async fn catch_up(&self, node: &Node) -> Result<String, ApiError> {
        let applied = node.applied_lsn();
        let rows = node.store().db().open_connections().map_err(store_err)?;
        let mut session = String::new();
        let mut held = HashMap::new();
        // One question at least: it names the session.
        let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
        let mut chunks = ids.chunks(IDS);
        loop {
            let chunk = Ids {
                connections: chunks.next().unwrap_or_default().to_vec(),
            };
            let last = chunk.connections.len() < IDS;
            let answer = self.ask(session, Ask::Held(chunk)).await?;
            session = answer.session;
            held.extend(answer.held.into_iter().map(|h| (h.connection.clone(), h)));
            if last {
                break;
            }
        }
        let mut lost = Vec::new();
        let mut behind: BTreeMap<String, (ActorRef, u64)> = BTreeMap::new();
        let mut in_step = InStep {
            lsn: applied,
            connections: Vec::new(),
        };
        for row in rows {
            let Some(h) = held.get(&row.id) else {
                lost.push(row.id);
                continue;
            };
            if h.leaving {
                continue;
            }
            if h.opening || h.next_seq != row.next_seq || row.closing_lsn.is_some_and(|c| c > h.lsn)
            {
                let after = h.lsn.max(row.opened_lsn.saturating_sub(1));
                behind
                    .entry(row.actor.to_string())
                    .and_modify(|(_, from)| *from = (*from).min(after))
                    .or_insert((row.actor, after));
            }
            in_step.connections.push(Held {
                connection: row.id,
                next_seq: row.next_seq,
                ..Held::default()
            });
        }
        for (owner, after) in behind.into_values() {
            lost.extend(self.send_again(node, &session, &owner, after).await?);
        }
        if !in_step.connections.is_empty() {
            self.ask(session.clone(), Ask::InStep(in_step)).await?;
        }
        node.close_lost(&lost, pb::CloseCause::Restart);
        Ok(session)
    }

    /// The operations of `owner`'s records after LSN `after`, in order.
    async fn send_again(
        &self,
        node: &Node,
        session: &str,
        owner: &ActorRef,
        after: u64,
    ) -> Result<Vec<String>, ApiError> {
        let mut turns = Vec::new();
        let mut before = None;
        'pages: loop {
            let page = node
                .store()
                .db()
                .history(&owner.kind, &owner.key, before, HISTORY_PAGE)
                .map_err(store_err)?;
            for t in &page {
                if t.lsn <= after {
                    break 'pages;
                }
                turns.push((t.lsn, t.pos));
            }
            match page.last() {
                Some(t) if page.len() == HISTORY_PAGE => before = Some(t.lsn),
                _ => break,
            }
        }
        let mut lost = Vec::new();
        for (lsn, pos) in turns.into_iter().rev() {
            let record = node
                .reader()
                .read_at(pos)
                .await
                .map_err(|e| ApiError::new(ErrorCode::StorageCorrupt, e.to_string()))?
                .record;
            let Some(t) = record.turn() else { continue };
            let outcome = t.outcome.clone().unwrap_or_default();
            let open = conn::input(t.input.as_ref())
                .filter(|c| matches!(c.event, Some(pb::connection_input::Event::Open(_))))
                .map(|c| (c, &outcome));
            if open.is_none() && t.connection_ops.is_empty() {
                continue;
            }
            let mut call = delivery(owner, lsn, open, &t.connection_ops);
            // Counted when the turn's own delivery was tried.
            for op in &mut call.ops {
                op.dropped.clear();
            }
            catch_up_ops(node, lsn, &mut call.ops)?;
            let answer = self
                .ask(session.to_owned(), Ask::Deliver(Box::new(call)))
                .await?;
            lost.extend(answer.lost);
        }
        Ok(lost)
    }
}

/// The operations of the record at `lsn` as a catch-up sends them to the
/// hub. The live turn handed the hub its operations before they were
/// sealed: the hub gets the same plaintext, or the tombstone of a subject
/// erased since. That is a value whose key is gone, and, as at each try of
/// the live delivery, any value of a subject whose erasure this node knows
/// of and the record predates: one in clear (privacy mode off), and one
/// whose key still opens it because the erasure has not deleted the keys
/// yet (#1670). A value that does not open is not sent as an empty frame;
/// the catch-up fails and is tried again.
pub(crate) fn catch_up_ops(
    node: &Node,
    lsn: u64,
    ops: &mut [pb::ConnectionOp],
) -> Result<(), ApiError> {
    let mut unreadable = None;
    kronik_proto::sealables::connection_ops_mut(ops, &mut |s| {
        if let Err(e) = node.sealer().unseal_sent(s) {
            unreadable.get_or_insert(e);
        }
    });
    if let Some(e) = unreadable {
        return Err(ApiError::new(
            ErrorCode::Internal,
            format!("the operations of the record at LSN {lsn}: {e}"),
        ));
    }
    lock(&node.erasure_marks).tombstone_connection_ops(Born::Lsn(lsn), ops);
    Ok(())
}

/// A [`Deliver`] of the record at `lsn`: its open without the request, and
/// of the outcome what settles it.
fn delivery(
    owner: &ActorRef,
    lsn: u64,
    open: Option<(&pb::ConnectionInput, &pb::Outcome)>,
    ops: &[pb::ConnectionOp],
) -> Deliver {
    let (open, outcome) = match open {
        None => (None, None),
        Some((input, outcome)) => {
            let output = match &outcome.output {
                Some(pb::outcome::Output::Accept(a)) => {
                    let subject = a.subject.clone().or_else(|| conn::input_subject(input));
                    Some(pb::outcome::Output::Accept(pb::ConnectionAccept {
                        subject,
                        ..Default::default()
                    }))
                }
                _ => None,
            };
            let input = pb::ConnectionInput {
                connection: input.connection.clone(),
                protocol: input.protocol,
                route: input.route.clone(),
                ..Default::default()
            };
            let outcome = pb::Outcome {
                kind: outcome.kind,
                output,
                ..Default::default()
            };
            (Some(input), Some(outcome))
        }
    };
    Deliver {
        owner: Some(owner.to_pb()),
        lsn,
        open,
        outcome,
        ops: ops.to_vec(),
    }
}
