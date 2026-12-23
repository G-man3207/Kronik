use std::collections::{HashMap, VecDeque};

use kronik_core::causal;
use kronik_core::ids::ActorRef;
use kronik_log::LogError;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_store::StateDb;

use super::{
    ApiError, Boundary, ClusterHistory, Lsn, Point, Start, internal, invalid, unavailable,
};

#[derive(Default)]
struct Timeline {
    head: Lsn,
    base: Lsn,
    floor: Lsn,
    rebase: Option<(Lsn, Lsn)>,
    deployment: Option<(Lsn, u64)>,
    erasure: Lsn,
    times: Vec<(Lsn, u64)>,
    roots: Vec<(Lsn, u64)>,
    epochs: Vec<(Lsn, u64)>,
    dependents: Vec<(Lsn, usize, Lsn)>,
    receipts: HashMap<String, (usize, Lsn)>,
}

fn at(marks: &[(Lsn, u64)], lsn: Lsn) -> u64 {
    let n = marks.partition_point(|&(pos, _)| pos <= lsn);
    marks[..n].last().map_or(0, |&(_, value)| value)
}

fn mark(marks: &mut Vec<(Lsn, u64)>, lsn: Lsn, time: u64) {
    if marks.last().is_none_or(|&(_, last)| time > last) {
        marks.push((lsn, time));
    }
}

impl Timeline {
    fn before(&self, marks: &[(Lsn, u64)], limit: u64) -> Lsn {
        let n = marks.partition_point(|&(_, value)| value <= limit);
        marks
            .get(n)
            .map_or(self.head, |&(lsn, _)| lsn.saturating_sub(1))
    }

    fn requires(&mut self, prerequisite: Lsn, dependent: usize, pos: Lsn) {
        self.dependents.push((prerequisite, dependent, pos));
    }
}

#[derive(Default)]
struct Transit {
    sent: Option<Lsn>,
    received: Option<Lsn>,
    ack: Option<Lsn>,
    reply: Option<Lsn>,
    call: bool,
    held: bool,
    timeout_erased: Option<bool>,
}

type Messages = HashMap<(usize, String), Transit>;
type Arrivals = Vec<(usize, usize, String, Lsn)>;
type HeldCompensations = HashMap<(usize, String), String>;

pub(super) enum Source {
    Member,
    Backup,
}

pub(super) struct Plan {
    lines: Vec<Timeline>,
    timeouts: Vec<((usize, Lsn), super::Timeout)>,
}

impl Plan {
    pub(super) async fn read(
        history: &ClusterHistory<'_>,
        source: Source,
    ) -> Result<Self, ApiError> {
        if !(2..=kronik_proto::MAX_SHARD_COUNT).contains(&history.shards)
            || history.cluster_id.is_empty()
        {
            return Err(invalid("expected a multi-shard cluster history"));
        }
        let mut lines = (0..history.shards)
            .map(|shard| {
                let head = (history.committed)(shard)
                    .ok_or_else(|| unavailable(format!("shard {shard}: missing commit index")))?;
                Ok(Timeline {
                    head,
                    ..Timeline::default()
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        let mut outgoing = Vec::with_capacity(lines.len());
        let mut arrivals = Arrivals::new();
        let mut snapshots = Vec::new();
        let mut barriers = Vec::new();
        let mut receipts = Vec::new();
        for (i, line) in lines.iter_mut().enumerate() {
            let mut messages = Messages::new();
            let first_arrival = arrivals.len();
            let data = history.data_at(i as u32);
            let reader = history.reader(&data);
            let starts = reader.starts().await.map_err(internal)?;
            if starts.is_empty() {
                return Err(unavailable(format!("shard {i}: missing main log")));
            }
            let rebase =
                kronik_sched::snapshots::last_rebase_at(&data, "main").map_err(internal)?;
            let base = crate::pick_base(&data, "main", line.head, true, rebase)?;
            let mut open = HashMap::new();
            let mut last = 0;
            snapshots.push(if let Some(base) = base {
                let db = read_snapshot(&base)?;
                line.base = base.lsn;
                line.rebase = db.last_rebase().map_err(internal)?;
                line.times
                    .push((line.base, db.time_hwm().map_err(internal)?));
                line.epochs
                    .push((line.base, db.config_epoch().map_err(internal)?));
                for t in db.open_turns().map_err(internal)? {
                    open.insert(t.execution_id, t.lsn);
                }
                match source {
                    Source::Backup => {
                        if db.has_actor_turn_before(starts[0]).map_err(internal)? {
                            return Err(unavailable(format!(
                                "shard {i}: cannot verify cross-shard dependencies of turns before retained LSN {}",
                                starts[0]
                            )));
                        }
                        last = starts[0] - 1;
                        None
                    }
                    Source::Member => {
                        last = line.base;
                        for row in db.mailbox().map_err(internal)? {
                            let to = history.owner(&row.to) as usize;
                            if to != i {
                                messages.entry((to, row.message_id)).or_default().sent = Some(row.lsn);
                            }
                        }
                        Some(db)
                    }
                }
            } else {
                None
            });
            let mut held = HeldCompensations::new();
            reader
                .read_buffered_while(&starts, last + 1, None, line.head, |c| {
                    if c.lsn != last + 1 {
                        return Err(LogError::Corrupt(format!(
                            "shard {i}: missing log records after {last}"
                        )));
                    }
                    last = c.lsn;
                    if let Some((_, switch)) = c.record.rebase_switch() {
                        line.rebase = Some((last, switch.base_lsn));
                        line.deployment = None;
                        messages.clear();
                        arrivals.truncate(first_arrival);
                        held.clear();
                        open.clear();
                    }
                    if last > line.base
                        && let Some(epoch) = kronik_sched::copied_epoch(&c.record)
                    {
                        line.epochs.push((last, epoch));
                    }
                    match c.record {
                        Record::Deployment(d) => line.deployment = Some((last, d.epoch)),
                        Record::TurnBegin(b) => {
                            mark(&mut line.times, last, b.logical_time_ms);
                            open.insert(b.execution_id, last);
                        }
                        Record::TurnRecord(t) => {
                            mark(&mut line.times, last, t.logical_time_ms);
                            if causal::is_root_input(&t) {
                                mark(&mut line.roots, last, t.logical_time_ms);
                            }
                            if let Some(begin) = open.remove(&t.execution_id) {
                                line.requires(last, i, begin);
                            }
                            turn(history, &mut messages, &mut arrivals, &mut held, i, last, t)?;
                        }
                        Record::CallReceipt(r) => {
                            let fence = r.state() == pb::call_receipt::State::Fence;
                            if r.shard >= history.shards
                                || (r.shard as usize == i) != fence
                                || r.callee
                                    .as_ref()
                                    .is_none_or(|a| history.owner(&ActorRef::from_pb(a)) != r.shard)
                            {
                                return Err(LogError::Corrupt("wrong call receipt shard".into()));
                            }
                            let to = r.shard as usize;
                            if !fence {
                                receipts.push((to, r.lsn, i, last));
                            }
                            if r.state() == pb::call_receipt::State::Committed
                                && let Some(id) = held.remove(&(to, r.call_message_id))
                            {
                                messages.entry((to, id)).or_default().sent = Some(last);
                            }
                        }
                        Record::OutboxDelivered(ack) => {
                            if ack.shard >= history.shards {
                                return Err(LogError::Corrupt("unknown outbox destination".into()));
                            }
                            for id in ack.message_ids {
                                messages
                                    .entry((ack.shard as usize, id))
                                    .or_default()
                                    .ack
                                    .get_or_insert(last);
                            }
                        }
                        Record::ClusterMeta(m) => match m.change {
                            Some(pb::cluster_meta::Change::Barrier(b)) => barriers.push((last, b)),
                            Some(pb::cluster_meta::Change::Shards(s))
                                if s.count != history.shards =>
                            {
                                return Err(LogError::Corrupt("wrong cluster shard count".into()));
                            }
                            _ => {}
                        },
                        Record::Erasure(e) => {
                            line.erasure = last;
                            if history
                                .privacy
                                .sealer
                                .erasure_floor(&e.subject)
                                .ok()
                                .flatten()
                                < Some(e.key_version)
                            {
                                return Err(LogError::Corrupt(
                                    "incomplete replay erasure history".into(),
                                ));
                            }
                        }
                        _ => {}
                    }
                    Ok(true)
                })
                .await
                .map_err(internal)?;
            if last != line.head {
                return Err(unavailable(format!(
                    "shard {i}: main log ends before committed LSN {}",
                    line.head
                )));
            }
            if let Some((switch, base)) = line.rebase
                && (switch > line.base || matches!(source, Source::Backup))
            {
                snapshots[i] = None;
                let pending = switched_mailbox(history, i, switch, base).await?;
                for row in pending {
                    let to = history.owner(&row.to) as usize;
                    messages.entry((to, row.message_id)).or_default().sent = Some(switch);
                }
            }
            for ((to, _), id) in held {
                messages.entry((to, id)).or_default().held = true;
            }
            outgoing.push(messages);
            if let Some(begin) = open.into_values().min() {
                line.requires(Lsn::MAX, i, begin);
            }
            let cutoff =
                kronik_sched::snapshots::history_cutoff(at(&line.times, last), history.history);
            line.floor = line.base;
            if let Some((_, first)) = line.times.first()
                && *first < cutoff
            {
                line.floor = line.times[line.times.partition_point(|&(_, t)| t < cutoff)].0;
            }
            if let Some((switch, _)) = line.rebase {
                line.floor = line.floor.max(switch);
            }
        }
        for (shard, lsn, caller, receipt) in receipts {
            lines[shard].requires(lsn, caller, receipt);
        }
        for (lsn, barrier) in barriers {
            if barrier.lsns.len() != lines.len() {
                return Err(unavailable("incomplete configuration barrier"));
            }
            for (i, pos) in barrier.lsns.into_iter().enumerate() {
                lines[i].requires(pos, 0, lsn);
            }
        }
        let mut timeouts = Vec::new();
        for (from, to, id, lsn) in arrivals {
            outgoing[from]
                .entry((to, id))
                .or_default()
                .received
                .get_or_insert(lsn);
        }
        let messages = outgoing.into_iter().enumerate().flat_map(|(from, sends)| {
            sends
                .into_iter()
                .map(move |((to, id), m)| (from, to, id, m))
        });
        for (from, to, id, message) in messages {
            let mut received = message.received;
            if received.is_none()
                && let Some(db) = &snapshots[to]
            {
                received = db.delivery(&id).map_err(internal)?;
                let at_switch = lines[to]
                    .rebase
                    .is_some_and(|(switch, _)| switch == lines[to].base);
                if received.is_none() && message.sent.is_some() && !message.call && !at_switch {
                    return Err(unavailable(format!(
                        "shard {to}: delivery history was compacted"
                    )));
                }
            }
            if let Some(lsn) = received {
                if message.sent.is_none() && !message.held && snapshots[from].is_some() {
                    return Err(unavailable(format!(
                        "shard {from}: missing retained sender history"
                    )));
                }
                lines[from].requires(message.sent.unwrap_or(Lsn::MAX), to, lsn);
                if !message.call {
                    lines[from].receipts.insert(id, (to, lsn));
                } else if let (Some(erased), Some(caller_lsn)) =
                    (message.timeout_erased, message.sent)
                {
                    timeouts.push((
                        (to, lsn),
                        super::Timeout {
                            from,
                            caller_lsn,
                            erased,
                        },
                    ));
                }
            }
            if let Some(ack) = message.ack {
                lines[to].requires(received.unwrap_or(Lsn::MAX), from, ack);
            }
            if let Some(reply) = message.reply
                && let Some(sent) = message.sent
            {
                if reply != 0 && received.is_some_and(|lsn| lsn != reply) {
                    return Err(unavailable("call reply refers to a different callee turn"));
                }
                lines[to].requires(received.unwrap_or(Lsn::MAX), from, sent);
            }
        }
        for line in &mut lines {
            line.dependents.sort_unstable();
        }
        Ok(Self { lines, timeouts })
    }

    pub(super) fn snapshot_timeouts(&self, shards: &[super::ProductionIndex]) -> super::Timeouts {
        self.timeouts
            .iter()
            .copied()
            .filter(|&((to, lsn), call)| {
                call.caller_lsn < shards[call.from].first_lsn()
                    && (shards[to].first_lsn()..=shards[to].to_lsn).contains(&lsn)
            })
            .collect()
    }

    pub(super) fn consumed(&self, sender: usize, id: &str, cut: &Boundary) -> bool {
        self.lines[sender]
            .receipts
            .get(id)
            .is_some_and(|&(to, lsn)| cut.positions[to] >= lsn)
    }

    pub(super) fn erasure(&self, i: usize) -> Lsn {
        self.lines[i].erasure
    }

    pub(super) fn rebase(&self, i: usize) -> Option<(Lsn, Lsn)> {
        self.lines[i].rebase
    }

    fn point(&self, point: Point) -> Result<Vec<Lsn>, ApiError> {
        let time = match point {
            Point::Head => return Ok(self.lines.iter().map(|line| line.head).collect()),
            Point::Time(ms) => ms,
            Point::Lsn(lsn) => {
                let zero = &self.lines[0];
                if !(zero.floor..=zero.head).contains(&lsn) {
                    return Err(invalid("shard 0 LSN outside retained committed history"));
                }
                at(&zero.times, lsn)
            }
        };
        let mut positions: Vec<_> = self
            .lines
            .iter()
            .map(|line| line.before(&line.times, time))
            .collect();
        if let Point::Lsn(lsn) = point {
            positions[0] = lsn;
        }
        Ok(positions)
    }

    fn close(&self, mut positions: Vec<Lsn>) -> Result<Boundary, ApiError> {
        let mut shortened = false;
        let mut queue: VecDeque<_> = (0..self.lines.len()).collect();
        let mut remaining: Vec<_> = self
            .lines
            .iter()
            .map(|line| line.dependents.len())
            .collect();
        loop {
            while let Some(i) = queue.pop_front() {
                let line = &self.lines[i];
                if !(line.floor..=line.head).contains(&positions[i]) {
                    return Err(invalid(format!(
                        "shard {i}: cut outside retained committed history"
                    )));
                }
                while remaining[i] > 0 {
                    let (required, other, dependent) = line.dependents[remaining[i] - 1];
                    if required <= positions[i] {
                        break;
                    }
                    remaining[i] -= 1;
                    if positions[other] >= dependent {
                        positions[other] = dependent - 1;
                        shortened = true;
                        queue.push_back(other);
                    }
                }
            }
            let epoch = self
                .lines
                .iter()
                .zip(&positions)
                .map(|(line, &pos)| at(&line.epochs, pos))
                .min()
                .unwrap_or(0);
            for (i, line) in self.lines.iter().enumerate() {
                let limit = line.before(&line.epochs, epoch);
                if positions[i] > limit {
                    positions[i] = limit;
                    shortened = true;
                    queue.push_back(i);
                }
            }
            if queue.is_empty() {
                return Ok(Boundary {
                    positions,
                    shortened,
                });
            }
        }
    }

    pub(super) fn end(&self, to: Point) -> Result<Boundary, ApiError> {
        self.close(self.point(to)?)
    }

    /// The shard whose head is furthest ahead of `verified` in the logical
    /// time of root inputs, and by how many ms; `None` when no gap allows a
    /// switch: the head's cut is not closed, or an erasure or another
    /// configuration epoch came after a verified position.
    pub(super) fn gap(&self, verified: &Boundary) -> Result<Option<(u32, u64)>, ApiError> {
        if self.end(Point::Head)?.shortened {
            return Ok(None);
        }
        let mut widest = (0, 0);
        for (shard, (line, &pos)) in (0..).zip(self.lines.iter().zip(&verified.positions)) {
            if pos == line.head {
                continue;
            }
            if line.erasure > pos || at(&line.epochs, pos) != at(&line.epochs, line.head) {
                return Ok(None);
            }
            let behind = at(&line.roots, line.head).saturating_sub(at(&line.roots, pos));
            if behind > widest.1 {
                widest = (shard, behind);
            }
        }
        Ok(Some(widest))
    }

    pub(super) fn select(&self, start: Start, to: Point) -> Result<(Boundary, Boundary), ApiError> {
        let end = self.end(to)?;
        let start = match start {
            Start::At(point) => self.close(self.point(point)?)?,
            Start::BeforeDeployment(epoch) => {
                let mut positions = Vec::with_capacity(self.lines.len());
                for (i, line) in self.lines.iter().enumerate() {
                    let Some((lsn, latest)) = line.deployment else {
                        return Err(invalid(format!(
                            "shard {i}: deployment {epoch} is missing from retained history"
                        )));
                    };
                    if latest != epoch || lsn > end.positions[i] {
                        return Err(invalid(format!(
                            "shard {i}: deployment {epoch} must be the newest code change in the closed window"
                        )));
                    }
                    positions.push(lsn - 1);
                }
                let start = self.close(positions)?;
                for (i, line) in self.lines.iter().enumerate() {
                    if at(&line.epochs, start.positions[i]) != epoch - 1 {
                        return Err(invalid(format!(
                            "shard {i}: the consistent cut would lose the configuration before deployment {epoch}"
                        )));
                    }
                }
                start
            }
            Start::Window(ms) => {
                let newest = self
                    .lines
                    .iter()
                    .zip(&end.positions)
                    .map(|(line, &pos)| at(&line.roots, pos))
                    .max()
                    .unwrap_or(0);
                let threshold = newest.saturating_sub(ms);
                let mut shortened = false;
                let positions = self
                    .lines
                    .iter()
                    .zip(&end.positions)
                    .map(|(line, &pos)| {
                        let n = line.times.partition_point(|&(_, t)| t < threshold);
                        let before = line
                            .times
                            .get(n)
                            .map_or(pos, |&(lsn, _)| pos.min(lsn.saturating_sub(1)));
                        shortened |= before < line.floor;
                        before.max(line.floor)
                    })
                    .collect();
                let mut start = self.close(positions)?;
                start.shortened |= shortened;
                start
            }
        };
        ordered(&start, &end)?;
        Ok((start, end))
    }

    pub(super) fn verify(&self, start: &Boundary, end: &Boundary) -> Result<(), ApiError> {
        ordered(start, end)?;
        for cut in [start, end] {
            if self.close(cut.positions.clone())?.shortened {
                return Err(invalid("saved replay boundary is no longer consistent"));
            }
        }
        Ok(())
    }
}

/// The switch is a new starting state, not a series of production turns.
/// A follower may have the committed switch but no snapshot of it yet.
async fn switched_mailbox(
    history: &ClusterHistory<'_>,
    shard: usize,
    switch: Lsn,
    base: Lsn,
) -> Result<Vec<kronik_store::db::MailboxEntry>, ApiError> {
    let data = history.data_at(shard as u32);
    let snapshot = crate::pick_base(&data, "main", switch, false, Some((switch, base)))?;
    let remote = |to: &ActorRef| history.owner(to) as usize != shard;
    if let Some(snapshot) = &snapshot
        && snapshot.lsn == switch
    {
        return read_snapshot(snapshot)?
            .mailbox_entries(remote)
            .map_err(internal);
    }
    let mut index =
        super::ProductionIndex::load_from(&history.reader(&data), snapshot, switch, switch)
            .await
            .map_err(internal)?;
    index.sealer = history.privacy.sealer.clone();
    let store = super::cursor(&index).map_err(internal)?;
    super::advance(&store, &index, switch).map_err(internal)?;
    if store.applied.get() != switch {
        return Err(unavailable("missing committed rebase switch"));
    }
    store.db().mailbox_entries(remote).map_err(internal)
}

fn read_snapshot(base: &crate::index::Base) -> Result<StateDb, ApiError> {
    let conn = rusqlite::Connection::open_with_flags(
        base.dir.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(internal)?;
    let db = StateDb::read_only(conn).map_err(internal)?;
    if db.applied_lsn().map_err(internal)? != base.lsn {
        return Err(unavailable("snapshot LSN mismatch"));
    }
    Ok(db)
}

fn ordered(start: &Boundary, end: &Boundary) -> Result<(), ApiError> {
    if start
        .positions
        .iter()
        .zip(&end.positions)
        .any(|(s, e)| s > e)
    {
        return Err(invalid("fork point is after replay end"));
    }
    Ok(())
}

fn turn(
    history: &ClusterHistory<'_>,
    messages: &mut Messages,
    arrivals: &mut Arrivals,
    held: &mut HeldCompensations,
    i: usize,
    lsn: Lsn,
    mut t: pb::TurnRecord,
) -> Result<(), LogError> {
    let owner = |actor: &pb::ActorRef| history.owner(&ActorRef::from_pb(actor)) as usize;
    if t.actor.as_ref().is_none_or(|actor| owner(actor) != i) {
        return Err(LogError::Corrupt(format!(
            "turn does not belong to shard {i}"
        )));
    }
    let erased = t.effects.iter().any(pb::EffectRecord::timed_out_call)
        && crate::index::read_erased(&mut t, history.privacy);
    if let Some(pb::input::Kind::Message(m)) = t.input.and_then(|input| input.kind)
        && matches!(
            m.source(),
            pb::MessageSource::Actor | pb::MessageSource::Compensation | pb::MessageSource::Call
        )
    {
        let from = m
            .sender
            .as_ref()
            .map(owner)
            .ok_or_else(|| LogError::Corrupt("missing message sender".into()))?;
        if from != i {
            arrivals.push((from, i, m.message_id, lsn));
        }
    }
    let key = t
        .causal_key
        .as_ref()
        .ok_or_else(|| LogError::Corrupt("missing turn causal key".into()))?;
    let committed = t
        .outcome
        .as_ref()
        .is_some_and(|o| o.kind() == pb::OutcomeKind::Committed);
    for m in if committed {
        t.messages
    } else {
        t.compensations
    } {
        if let Some(to) = m.to.as_ref().map(owner)
            && to != i
        {
            if !committed
                && t.effects
                    .iter()
                    .any(|e| e.ordinal == m.ordinal && e.timed_out_call())
            {
                held.insert((to, causal::message_id(key, m.ordinal)), m.message_id);
            } else {
                messages.entry((to, m.message_id)).or_default().sent = Some(lsn);
            }
        }
    }
    for e in t.effects.iter().filter(|e| e.kind == "actor.call") {
        let Some(target) = e
            .target
            .strip_prefix("actor:")
            .and_then(|s| ActorRef::parse(s).ok())
        else {
            continue;
        };
        let to = history.owner(&target) as usize;
        if to == i {
            continue;
        }
        let id = causal::message_id(key, e.ordinal);
        let call = messages.entry((to, id)).or_default();
        call.sent = Some(lsn);
        call.call = true;
        call.timeout_erased = e.timed_out_call().then_some(erased);
        if let Some(source) = &e.callee_source {
            if source.shard.is_some_and(|shard| shard as usize != to) || source.branch != "main" {
                return Err(LogError::Corrupt("wrong callee history".into()));
            }
            call.reply = Some(source.lsn);
        } else if e.successful_call() {
            call.reply = Some(0);
        }
    }
    Ok(())
}
