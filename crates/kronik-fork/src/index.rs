//! The production side of a replay (docs/design/m3-fork.md §3.1-§3.2):
//! main's records up to the end of the window, its root inputs, and its
//! turns by causal key.

use std::collections::{BTreeMap, BTreeSet};

use kronik_core::causal;
use kronik_core::error::ErrorCode;
use kronik_core::ids::{ActorRef, Lsn};
use kronik_log::{Committed, LogError, LogReader};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_store::StateDb;

/// A root input of the window.
#[derive(Debug, Clone)]
pub struct RootInput {
    /// The root turn's `TurnRecord`.
    pub lsn: Lsn,
    /// The first record of its tree: the root turn's `TurnBegin` when it
    /// wrote one (a turn with calls does, and its callees commit before
    /// its own record), else `lsn`; never at or before the fork point.
    pub start_lsn: Lsn,
    pub actor: ActorRef,
    pub causal_key: pb::CausalKey,
    pub input: pb::Input,
    pub logical_time_ms: u64,
    /// `<kind> <input label>`: the sampling stratum and the causes group.
    pub stratum: String,
    pub subject: Option<String>,
}

/// `METHOD /route` for HTTP, `message <name>` or `timer <name>`, and
/// `connection <open|frame|close> <WEBSOCKET|SSE> /route` for a connection
/// input (M24): never the connection id or a frame's data.
pub fn input_label(input: Option<&pb::Input>) -> String {
    match input.and_then(|i| i.kind.as_ref()) {
        Some(pb::input::Kind::Http(h)) => {
            // Never the raw path: it can hold user data (ADR 0023).
            let route = if h.route.is_empty() {
                "(no route)"
            } else {
                h.route.as_str()
            };
            format!("{} {route}", h.method)
        }
        Some(pb::input::Kind::Message(m)) => {
            format!("message {}", m.msg.as_ref().map_or("", |m| m.name.as_str()))
        }
        Some(pb::input::Kind::Timer(t)) => {
            format!("timer {}", t.msg.as_ref().map_or("", |m| m.name.as_str()))
        }
        Some(pb::input::Kind::Migrate(m)) => format!("migrate {}", m.to_schema_version),
        Some(pb::input::Kind::Connection(c)) => {
            let event = match &c.event {
                Some(pb::connection_input::Event::Open(_)) => "open",
                Some(pb::connection_input::Event::Frame(_)) => "frame",
                Some(pb::connection_input::Event::Close(_)) => "close",
                None => "(no event)",
            };
            let route = if c.route.is_empty() {
                "(no route)"
            } else {
                c.route.as_str()
            };
            format!(
                "connection {event} {} {route}",
                kronik_proto::connection::protocol_method(c.protocol)
            )
        }
        None => String::new(),
    }
}

/// One shard of a cluster of several, for a replay of that shard's log alone
/// (`kronik upgrade check`, ADR 0203): which actors are its own. Only a
/// continuous replay reads it.
#[derive(Debug, Clone)]
pub struct ShardView {
    pub shard: u32,
    /// The cluster's number of shards.
    pub count: u32,
    /// The actors that stay on shard 0 whatever their hash (`ClusterPinned`).
    pub pinned: std::sync::Arc<BTreeSet<ActorRef>>,
}

impl ShardView {
    pub(crate) fn owner(&self, actor: &ActorRef) -> u32 {
        if self.pinned.contains(actor) {
            0
        } else {
            kronik_core::ids::shard_of(actor, self.count)
        }
    }

    /// Whether `actor` is this shard's.
    pub fn holds(&self, actor: &ActorRef) -> bool {
        self.owner(actor) == self.shard
    }

    /// Whether `turn` ran an input that an actor of another shard sent: a
    /// message, a call or a compensation. Its sender's turn is in that
    /// shard's log, so this log's replay starts from the recorded input, as
    /// from a root input.
    pub fn arrived(&self, turn: &pb::TurnRecord) -> bool {
        let Some(pb::input::Kind::Message(m)) = turn.input.as_ref().and_then(|i| i.kind.as_ref())
        else {
            return false;
        };
        turn.actor.is_some()
            && m.sender
                .as_ref()
                .is_some_and(|sender| !self.holds(&ActorRef::from_pb(sender)))
    }
}

/// Whether a replay starts `turn` from its recorded input: a root input, or
/// with `shard` an input that arrived from another shard.
pub fn starts_replay(turn: &pb::TurnRecord, shard: Option<&ShardView>) -> bool {
    causal::is_root_input(turn) || shard.is_some_and(|s| s.arrived(turn))
}

/// A snapshot a replay starts from instead of LSN 1 (m6-storage §3).
#[derive(Debug, Clone)]
pub struct Base {
    pub lsn: Lsn,
    pub dir: std::path::PathBuf,
    /// The snapshot's configuration records (deployments, grants, limits,
    /// foreign actors, secret links), in LSN order.
    pub config: Vec<(Lsn, Record)>,
    /// The turns open at the snapshot, by execution id. The records after
    /// it do not hold their `TurnBegin`.
    open_turns: Vec<(String, ActorRef)>,
}

impl Base {
    /// Reads the configuration and open turns a snapshot's `state.db` holds.
    pub fn open(lsn: Lsn, dir: std::path::PathBuf) -> Result<Base, kronik_store::StoreError> {
        let conn = rusqlite::Connection::open_with_flags(
            dir.join("state.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let db = StateDb::read_only(conn)?;
        let mut config: Vec<(Lsn, Record)> = db
            .deployments()?
            .into_iter()
            .map(|(lsn, deployment)| (lsn, Record::Deployment(deployment)))
            .collect();
        config.extend(db.config_records()?);
        config.sort_by_key(|(lsn, _)| *lsn);
        let open_turns = db
            .open_turns()?
            .into_iter()
            .map(|t| (t.execution_id, t.actor))
            .collect();
        Ok(Base {
            lsn,
            dir,
            config,
            open_turns,
        })
    }
}

/// A configuration record as replay sees it: a rebase switch counts as its
/// deployment (M13). A secret link is one, as it is in the store's
/// `config_records` that a base snapshot is read from: a fork sees the links
/// in force at its fork point, whether they were made before its base
/// snapshot or after it.
fn config_view(r: &Record) -> Option<Record> {
    match r {
        Record::Deployment(_)
        | Record::Grant(_)
        | Record::Limits(_)
        | Record::ForeignActor(_)
        | Record::PrivacyMode(_)
        | Record::SimulatorConfig(_)
        | Record::SecretLink(_) => Some(r.clone()),
        Record::SecretVersion(v) if v.epoch > 0 => Some(r.clone()),
        _ => r
            .rebase_switch()
            .and_then(|(_, sw)| sw.deployment.clone())
            .map(Record::Deployment),
    }
}

pub(crate) fn read_erased(t: &mut pb::TurnRecord, privacy: &crate::privacy::ForkPrivacy) -> bool {
    let mut read = t.outcome.as_ref().is_some_and(|o| {
        // It ran across an erasure, on rows that the replay
        // does not have at its place (ADR 0159).
        o.error_code == ErrorCode::SubjectErased.as_str()
    });
    kronik_proto::sealables::input_mut(t.input.as_mut(), &mut |s| {
        read |= privacy.opens_erased(s);
    });
    for e in &mut t.effects {
        kronik_proto::sealables::effect_mut(e, &mut |s| {
            read |= privacy.opens_erased(s);
        });
    }
    read
}

/// Main's history for one replay.
pub struct ProductionIndex {
    pub fork_lsn: Lsn,
    pub to_lsn: Lsn,
    /// The snapshot the records continue, if any.
    pub base: Option<Base>,
    /// Every record `first_lsn..=to_lsn`, in LSN order (index = lsn -
    /// first_lsn); `first_lsn` is the base snapshot's LSN + 1, else 1.
    pub records: std::sync::Arc<Vec<Committed>>,
    /// Turn records by causal key encoding -> lsn.
    turns: BTreeMap<Vec<u8>, Lsn>,
    /// Turn LSNs by root id, in LSN order.
    trees: BTreeMap<String, Vec<Lsn>>,
    /// Caller commit LSN to the first synchronous callee commit in its call chain.
    pub(crate) call_starts: BTreeMap<Lsn, Lsn>,
    /// Last prefix that does not split a synchronous call chain.
    closed_lsn: Lsn,
    pub roots: Vec<RootInput>,
    root_time_highs: std::sync::OnceLock<Vec<(u64, usize)>>,
    /// Turn LSNs whose guest read a value whose subject was erased: in its
    /// input, or in an effect's request or response. Identity replay cannot
    /// verify such a turn against its input; it reports it as unverifiable
    /// instead of divergent (S-16, ADR 0109).
    pub erased_turns: BTreeSet<Lsn>,
    /// For a turn whose guest read no erased value but whose own outputs
    /// (state writes, messages, timers, its reply, SQL changes) hold values of
    /// subjects erased since, those subjects. The turn is replayed and
    /// compared like any other, except for those subjects' values, which no
    /// one can read again (ADR 0109 point 9).
    pub erased_outputs: BTreeMap<Lsn, BTreeSet<String>>,
    /// For each turn of [`ProductionIndex::erased_turns`], the ordinals of the
    /// effects whose recorded request was erased. Such a request cannot be
    /// rebuilt from the revealed input, so replay serves the recording.
    pub erased_effects: BTreeMap<Lsn, BTreeSet<u32>>,
    /// Per actor, (lsn, subject, untagged) in log order for SQL changesets
    /// whose subjects were erased. The store skips them, so the actor's
    /// database lacks rows production had until the subject's
    /// `Erasure` deleted them ([`ProductionIndex::sql_gap`]; ADR 0109).
    /// `untagged`: the engine that recorded it let a subject's turn write a
    /// table without `_subject` ([`crate::taint::subject_rows_may_be_untagged`]),
    /// whose rows the erasure does not delete.
    pub erased_sql: BTreeMap<String, Vec<(Lsn, String, bool)>>,
    /// (lsn, subject, key version) of the `Erasure` records, in LSN order.
    pub erasures: Vec<(Lsn, String, u32)>,
    /// Opens production's sealed SQL changesets when a cursor applies them
    /// (M8); plain unless the index was revealed for a fork.
    pub sealer: std::sync::Arc<kronik_privacy::sealer::Sealer>,
    /// Set by [`ProductionIndex::reveal`] for a `--no-pii` fork. The cursor
    /// rewrites snapshot rows, and pseudonymizes changesets as it applies
    /// them, skipping `_subject` by name.
    pub no_pii: bool,
    /// One snapshot image for every cursor of this index (#197).
    pub(crate) snapshot: std::sync::OnceLock<std::sync::Arc<kronik_store::snapshot::SnapshotImage>>,
    /// Set for the log of one shard of several ([`ProductionIndex::load_shard`]):
    /// `roots` then holds the inputs that arrived from other shards too, and
    /// nothing is sent to or run on an actor of another shard.
    pub shard: Option<ShardView>,
    /// The causal keys of the roots that arrived from another shard.
    arrived: BTreeSet<Vec<u8>>,
}

impl ProductionIndex {
    /// Reads main's log up to `to_lsn` and indexes the window
    /// `(fork_lsn, to_lsn]`, continuing the snapshot `base` (its LSN at
    /// most `fork_lsn`): only records after it are read.
    pub async fn load_from(
        reader: &LogReader,
        base: Option<Base>,
        fork_lsn: Lsn,
        to_lsn: Lsn,
    ) -> Result<ProductionIndex, LogError> {
        Self::load_shard(reader, base, fork_lsn, to_lsn, None).await
    }

    /// [`ProductionIndex::load_from`] for the log of `shard`, one of several.
    pub async fn load_shard(
        reader: &LogReader,
        base: Option<Base>,
        fork_lsn: Lsn,
        to_lsn: Lsn,
        shard: Option<ShardView>,
    ) -> Result<ProductionIndex, LogError> {
        let first = base.as_ref().map_or(1, |b| b.lsn + 1);
        // The LSN span is not the record count: reserving it allocates the
        // retained log before a single record is read (#197).
        let mut records = Vec::new();
        if to_lsn >= first {
            reader
                .read(first, to_lsn, |c| {
                    records.push(c);
                    Ok(())
                })
                .await?;
        }
        if let Some(c) = records.first()
            && c.lsn != first
        {
            return Err(LogError::Corrupt(format!(
                "replay needs the log from lsn {first}, but it starts at {}",
                c.lsn
            )));
        }
        Ok(ProductionIndex::from_shared(
            std::sync::Arc::new(records),
            base,
            fork_lsn,
            to_lsn,
            shard,
        ))
    }

    /// Whether `actor` is another shard's: the replay of this shard's log
    /// neither sends to it nor runs it.
    pub fn elsewhere(&self, actor: &ActorRef) -> bool {
        self.shard.as_ref().is_some_and(|s| !s.holds(actor))
    }

    /// Whether `key` is the turn of an input that arrived from another shard.
    pub fn arrived(&self, key: &pb::CausalKey) -> bool {
        !self.arrived.is_empty() && self.arrived.contains(&causal::encode(key))
    }

    /// What this shard's actors sent that a leader of another shard took,
    /// after `after`, in log order: the replay's store drops the rows there,
    /// as production's did.
    pub fn deliveries(&self, after: Lsn) -> impl Iterator<Item = &Committed> {
        self.records
            .iter()
            .filter(move |c| c.lsn > after && c.lsn <= self.to_lsn)
            .filter(|c| self.shard.is_some() && matches!(c.record, Record::OutboxDelivered(_)))
    }

    /// The first LSN of `records`.
    pub fn first_lsn(&self) -> Lsn {
        self.base.as_ref().map_or(1, |b| b.lsn + 1)
    }

    pub fn from_records(records: Vec<Committed>, fork_lsn: Lsn, to_lsn: Lsn) -> ProductionIndex {
        ProductionIndex::from_shared(std::sync::Arc::new(records), None, fork_lsn, to_lsn, None)
    }

    fn from_shared(
        records: std::sync::Arc<Vec<Committed>>,
        base: Option<Base>,
        fork_lsn: Lsn,
        to_lsn: Lsn,
        shard: Option<ShardView>,
    ) -> ProductionIndex {
        let mut turns = BTreeMap::new();
        let mut trees: BTreeMap<String, Vec<Lsn>> = BTreeMap::new();
        let mut call_starts = BTreeMap::new();
        let mut roots = Vec::new();
        let mut arrived = BTreeSet::new();
        let mut begins: BTreeMap<Vec<u8>, (Lsn, Option<Lsn>)> = BTreeMap::new();
        let mut older: BTreeMap<String, (ActorRef, Option<Lsn>)> = base
            .iter()
            .flat_map(|b| b.open_turns.iter().cloned())
            .map(|(execution_id, actor)| (execution_id, (actor, None)))
            .collect();
        let mut erasures = Vec::new();
        for c in records.iter().take_while(|c| c.lsn <= to_lsn) {
            if let Record::Erasure(e) = &c.record {
                erasures.push((c.lsn, e.subject.clone(), e.key_version));
            }
            if let Record::TurnBegin(b) = &c.record
                && let Some(key) = &b.causal_key
            {
                begins.entry(causal::encode(key)).or_insert((c.lsn, None));
            }
            let Record::TurnRecord(t) = &c.record else {
                continue;
            };
            older.remove(&t.execution_id);
            let Some(key) = &t.causal_key else { continue };
            let encoded = causal::encode(key);
            let begin = begins.remove(&encoded);
            turns.insert(encoded, c.lsn);
            trees.entry(key.root.clone()).or_default().push(c.lsn);
            if c.lsn > fork_lsn
                && matches!(t.input.as_ref().and_then(|i| i.kind.as_ref()),
                    Some(pb::input::Kind::Message(m)) if m.source() == pb::MessageSource::Call)
            {
                let mut parent = key.clone();
                let caller = parent.path.pop().and_then(|step| step.actor);
                if let Some((_, first)) = begins.get_mut(&causal::encode(&parent)) {
                    first.get_or_insert(c.lsn);
                } else if let Some(caller) = caller.as_ref().map(ActorRef::from_pb)
                    && let Some((_, first)) = older.values_mut().find(|(a, _)| *a == caller)
                {
                    first.get_or_insert(c.lsn);
                }
            }
            if c.lsn > fork_lsn
                && let Some(actor) = &t.actor
            {
                for effect in &t.effects {
                    if effect.kind != "actor.call" || effect.timed_out_call() {
                        continue;
                    }
                    let child = causal::child(key, &ActorRef::from_pb(actor), effect.ordinal);
                    if let Some(&callee) = turns.get(&causal::encode(&child))
                        && callee > fork_lsn
                    {
                        let first = call_starts.get(&callee).copied().unwrap_or(callee);
                        call_starts.insert(c.lsn, first);
                        break;
                    }
                }
            }
            if c.lsn <= fork_lsn || !starts_replay(t, shard.as_ref()) {
                continue;
            }
            if !key.path.is_empty() {
                arrived.insert(causal::encode(key));
            }
            let input = t.input.clone().unwrap_or_default();
            let Some(actor) = t.actor.as_ref().map(ActorRef::from_pb) else {
                continue;
            };
            let subject = match &input.kind {
                Some(pb::input::Kind::Message(m)) => m
                    .msg
                    .as_ref()
                    .and_then(|m| m.body.as_ref())
                    .and_then(|b| b.subject.clone()),
                // The gateway's `subject_from` tags the body and every
                // header with the request's subject (M8 §11).
                Some(pb::input::Kind::Http(h)) => h.subject().map(str::to_owned),
                // M24 §4.10: the connection's subject, from the recorded
                // input, as the node derives the turn's default subject.
                Some(pb::input::Kind::Connection(c)) => kronik_proto::connection::input_subject(c),
                _ => None,
            };
            let start_lsn = begin.map_or(c.lsn, |(lsn, _)| lsn).max(fork_lsn + 1);
            roots.push(RootInput {
                lsn: c.lsn,
                start_lsn,
                stratum: format!("{} {}", actor.kind, input_label(Some(&input))),
                actor,
                causal_key: key.clone(),
                logical_time_ms: t.logical_time_ms,
                input,
                subject,
            });
        }
        let mut closed_lsn = to_lsn;
        let open = begins.into_values().filter_map(|(_, first)| first);
        let older = older.into_values().filter_map(|(_, first)| first);
        if let Some(first) = open.chain(older).min() {
            closed_lsn = first - 1;
            for (&caller, &callee) in call_starts.iter().rev() {
                if caller <= closed_lsn {
                    break;
                }
                closed_lsn = closed_lsn.min(callee - 1);
            }
        }
        ProductionIndex {
            fork_lsn,
            to_lsn,
            base,
            records,
            turns,
            trees,
            call_starts,
            closed_lsn,
            roots,
            root_time_highs: std::sync::OnceLock::new(),
            erased_turns: BTreeSet::new(),
            erased_outputs: BTreeMap::new(),
            erased_effects: BTreeMap::new(),
            erased_sql: BTreeMap::new(),
            erasures,
            sealer: std::sync::Arc::new(kronik_privacy::sealer::Sealer::plain()),
            no_pii: false,
            snapshot: std::sync::OnceLock::new(),
            shard,
            arrived,
        }
    }

    /// A callee's writes can affect every later input. Leave the whole
    /// suffix for catch-up, not just the turns of its incomplete tree.
    pub(crate) fn close_calls(&mut self) {
        if self.closed_lsn == self.to_lsn {
            return;
        }
        let mut records = std::mem::take(&mut self.records);
        std::sync::Arc::make_mut(&mut records)
            .truncate((self.closed_lsn - self.base_lsn()) as usize);
        let mut prefix = Self::from_shared(
            records,
            self.base.take(),
            self.fork_lsn,
            self.closed_lsn,
            self.shard.take(),
        );
        prefix.sealer = self.sealer.clone();
        prefix.no_pii = self.no_pii;
        prefix.erased_turns = std::mem::take(&mut self.erased_turns);
        prefix.erased_outputs = std::mem::take(&mut self.erased_outputs);
        prefix.erased_effects = std::mem::take(&mut self.erased_effects);
        prefix.erased_sql = std::mem::take(&mut self.erased_sql);
        prefix.erased_turns.split_off(&(self.closed_lsn + 1));
        prefix.erased_outputs.split_off(&(self.closed_lsn + 1));
        prefix.erased_effects.split_off(&(self.closed_lsn + 1));
        prefix.erased_sql.retain(|_, changes| {
            changes.truncate(changes.partition_point(|e| e.0 <= self.closed_lsn));
            !changes.is_empty()
        });
        *self = prefix;
    }

    /// Shows the index's user data as the fork may see it (M8 §5, §9):
    /// root inputs, recorded effects and turn records are revealed in place
    /// (plaintext, or pseudonyms for `--no-pii`). Subject-tagged SQL
    /// changesets stay sealed for `--no-pii`: the cursor's store unseals
    /// them and pseudonymizes text and blob cells, skipping `_subject` by
    /// name, before it writes them.
    pub fn reveal(&mut self, privacy: &crate::privacy::ForkPrivacy) {
        self.sealer = privacy.sealer.clone();
        self.no_pii = privacy.no_pii;
        for c in std::sync::Arc::make_mut(&mut self.records) {
            match &mut c.record {
                Record::TurnRecord(t) => {
                    // Before it is replaced by `[erased]`: an erased value
                    // the guest read (its input, an effect's request or
                    // response) means no replay can reproduce what it read,
                    // so the turn is unverifiable (S-16, ADR 0109). Erased
                    // values only among its outputs leave the rest of the
                    // turn comparable (ADR 0109 point 9).
                    let read = read_erased(t, privacy);
                    let mut outputs = BTreeSet::new();
                    kronik_proto::sealables::turn_mut(t, &mut |s| {
                        if let Some(subject) = &s.subject
                            && privacy.opens_erased(s)
                        {
                            outputs.insert(subject.clone());
                        }
                    });
                    if read {
                        self.erased_turns.insert(c.lsn);
                    } else if !outputs.is_empty() {
                        self.erased_outputs.insert(c.lsn, outputs);
                    }
                    let effects: BTreeSet<u32> = t
                        .effects
                        .iter()
                        .filter(|e| {
                            e.request
                                .as_ref()
                                .is_some_and(|request| privacy.opens_erased(request))
                        })
                        .map(|e| e.ordinal)
                        .collect();
                    if !effects.is_empty() {
                        self.erased_effects.insert(c.lsn, effects);
                    }
                    let mut erased = t
                        .sql_changes
                        .iter()
                        .filter_map(|c| c.changeset.as_ref())
                        .filter_map(|cs| cs.subject.as_ref().filter(|_| privacy.opens_erased(cs)))
                        .peekable();
                    if erased.peek().is_some() {
                        let actor = t
                            .actor
                            .as_ref()
                            .map(|a| format!("{}/{}", a.kind, a.key))
                            .unwrap_or_default();
                        let untagged =
                            crate::taint::subject_rows_may_be_untagged(&t.engine_version);
                        self.erased_sql
                            .entry(actor)
                            .or_default()
                            .extend(erased.map(|subject| (c.lsn, subject.clone(), untagged)));
                    }
                    privacy.reveal_turn(t);
                }
                Record::TurnBegin(b) => {
                    if let Some(i) = b.input.as_mut() {
                        privacy.reveal_input(i);
                    }
                }
                Record::EffectResult(e) => {
                    if let Some(e) = e.effect.as_mut() {
                        privacy.reveal_effect(e);
                    }
                }
                _ => {}
            }
        }
        for r in &mut self.roots {
            privacy.reveal_input(&mut r.input);
        }
    }

    /// This index continued to `to_lsn`: only the records after its end
    /// are read and revealed (a rebase's last round inside the pause,
    /// m13-rebase §4). `self` must have been revealed with `privacy`.
    pub async fn extended(
        &self,
        reader: &LogReader,
        to_lsn: Lsn,
        privacy: &crate::privacy::ForkPrivacy,
    ) -> Result<ProductionIndex, LogError> {
        let from = self.to_lsn + 1;
        let mut more = Vec::new();
        if to_lsn >= from {
            reader
                .read(from, to_lsn, |c| {
                    more.push(c);
                    Ok(())
                })
                .await?;
        }
        if let Some(c) = more.first()
            && c.lsn != from
        {
            return Err(LogError::Corrupt(format!(
                "replay needs the log from lsn {from}, but it continues at {}",
                c.lsn
            )));
        }
        let mut tail = ProductionIndex::from_records(more, self.fork_lsn, to_lsn);
        tail.reveal(privacy);
        // shortcut: copies the window's records once per extension; chunked
        // records would avoid it if long windows make the last round slow.
        let mut records = (*self.records).clone();
        records.extend(std::sync::Arc::unwrap_or_clone(tail.records));
        let mut index = ProductionIndex::from_shared(
            std::sync::Arc::new(records),
            self.base.clone(),
            self.fork_lsn,
            to_lsn,
            self.shard.clone(),
        );
        index.sealer = privacy.sealer.clone();
        index.no_pii = privacy.no_pii;
        index.erased_turns = self.erased_turns.clone();
        index.erased_turns.extend(tail.erased_turns);
        index.erased_outputs = self.erased_outputs.clone();
        index.erased_outputs.extend(tail.erased_outputs);
        index.erased_effects = self.erased_effects.clone();
        index.erased_effects.extend(tail.erased_effects);
        index.erased_sql = self.erased_sql.clone();
        for (actor, changes) in tail.erased_sql {
            if let Some(previous) = index.erased_sql.get_mut(&actor) {
                previous.extend(changes);
            } else {
                index.erased_sql.insert(actor, changes);
            }
        }
        Ok(index)
    }

    /// The LSN of the snapshot the records continue (0 without one): a
    /// store's state written at or below it is the snapshot's, the rest the
    /// replay's.
    pub fn base_lsn(&self) -> Lsn {
        self.base.as_ref().map_or(0, |b| b.lsn)
    }

    /// Whether, at production position `at`, the replay's database of
    /// `actor` lacks rows production had: an erased subject's changeset was
    /// skipped before `at`, and that subject's `Erasure`, which deleted the
    /// rows in production too, comes after it (ADR 0109). `untagged`: the
    /// database has a table without `_subject`. Only a changeset an engine
    /// before ADR 0005 §6 option B recorded can hold rows of such a table
    /// (from then on a subject's turn cannot write one), which the erasure
    /// left in production: for it the gap stays. Every other changeset's
    /// gap ends at the erasure, whatever tables the database has.
    pub fn sql_gap(&self, actor: &str, at: Lsn, untagged: bool) -> bool {
        self.erased_sql
            .get(actor)
            .into_iter()
            .flatten()
            .take_while(|(lsn, _, _)| {
                #[cfg(test)]
                tests::VISITS.set(tests::VISITS.get() + 1);
                *lsn < at
            })
            .any(|(lsn, subject, old_engine)| {
                (untagged && *old_engine)
                    || self
                        .erasures
                        .iter()
                        .find(|(e, s, _)| s == subject && e > lsn)
                        .is_none_or(|(e, _, _)| at < *e)
            })
    }

    /// Whether an erased subject's changeset of `actor` was skipped at all.
    pub fn has_erased_sql(&self, actor: &str) -> bool {
        self.erased_sql.contains_key(actor)
    }

    /// The production turns below `key` in its causal tree (messages,
    /// calls, timers and compensations it caused, and theirs), in LSN order.
    pub fn below(&self, key: &pb::CausalKey) -> Vec<(Lsn, &pb::TurnRecord)> {
        self.trees
            .get(&key.root)
            .into_iter()
            .flatten()
            .filter_map(|l| match &self.record(*l)?.record {
                Record::TurnRecord(t) => Some((*l, t)),
                _ => None,
            })
            .filter(|(_, t)| {
                t.causal_key
                    .as_ref()
                    .is_some_and(|k| k.path.len() > key.path.len() && k.path.starts_with(&key.path))
            })
            .collect()
    }

    pub fn record(&self, lsn: Lsn) -> Option<&Committed> {
        lsn.checked_sub(self.first_lsn())
            .and_then(|i| self.records.get(i as usize))
    }

    pub(crate) fn call_start(&self, lsn: Lsn) -> Lsn {
        self.call_starts.get(&lsn).copied().unwrap_or(lsn)
    }

    /// The production turn with this causal key.
    pub fn turn(&self, key: &pb::CausalKey) -> Option<(Lsn, &pb::TurnRecord)> {
        let lsn = *self.turns.get(&causal::encode(key))?;
        match &self.record(lsn)?.record {
            Record::TurnRecord(t) => Some((lsn, t)),
            _ => None,
        }
    }

    /// The production turns of a root input's causal tree within the window,
    /// in LSN order.
    pub fn tree(&self, root: &RootInput) -> Vec<(Lsn, &pb::TurnRecord)> {
        self.trees
            .get(&root.causal_key.root)
            .into_iter()
            .flatten()
            .filter(|l| **l >= root.start_lsn)
            .filter_map(|l| match &self.record(*l)?.record {
                Record::TurnRecord(t) => Some((*l, t)),
                _ => None,
            })
            .collect()
    }

    /// Every turn LSN of a causal tree, in LSN order.
    pub fn tree_lsns(&self, root: &str) -> Option<&[Lsn]> {
        self.trees.get(root).map(Vec::as_slice)
    }

    /// The root input's own turn (empty causal path), not a consequence.
    pub fn root_turn_lsn(&self, root: &str) -> Option<Lsn> {
        self.trees.get(root)?.iter().copied().find(|&l| {
            let Some(c) = self.record(l) else {
                return false;
            };
            let Record::TurnRecord(t) = &c.record else {
                return false;
            };
            t.causal_key.as_ref().is_some_and(|k| k.path.is_empty())
        })
    }

    /// Every configuration record with its LSN up to `upto`: the base
    /// snapshot's, then the window's, in LSN order.
    pub fn config_records(&self, upto: Lsn) -> Vec<(Lsn, Record)> {
        let base = self
            .base
            .iter()
            .flat_map(|b| b.config.iter())
            .filter(|(l, _)| *l <= upto)
            .cloned();
        let window = self
            .records
            .iter()
            .filter(|c| c.lsn <= upto)
            .filter_map(|c| config_view(&c.record).map(|r| (c.lsn, r)));
        base.chain(window).collect()
    }

    /// Each kind's code as of `upto` (the last deployment of each kind).
    pub fn kinds_at(&self, upto: Lsn) -> BTreeMap<String, pb::KindVersion> {
        let mut kinds = BTreeMap::new();
        let base = self
            .base
            .iter()
            .flat_map(|b| b.config.iter())
            .filter(|(l, _)| *l <= upto)
            .map(|(_, r)| r);
        let after = self
            .records
            .iter()
            .filter(|c| c.lsn <= upto)
            .filter_map(|c| match c.record.rebase_switch() {
                Some(_) => config_view(&c.record),
                None => matches!(c.record, Record::Deployment(_)).then(|| c.record.clone()),
            });
        let base: Vec<Record> = base.cloned().collect();
        for r in base.iter().cloned().chain(after) {
            if let Record::Deployment(d) = &r {
                for k in &d.kinds {
                    kinds.insert(k.kind.clone(), k.clone());
                }
            }
        }
        kinds
    }

    /// The first root in LSN order whose logical time is at least `due`.
    /// Logical times can repeat or go backwards across actors (ADR 0006).
    pub fn first_root_at_or_after(&self, due: u64) -> Option<&RootInput> {
        let highs = self.root_time_highs.get_or_init(|| {
            let mut highs = Vec::new();
            for (i, root) in self.roots.iter().enumerate() {
                if highs
                    .last()
                    .is_none_or(|&(time, _)| root.logical_time_ms > time)
                {
                    highs.push((root.logical_time_ms, i));
                }
            }
            highs
        });
        if due > highs.last()?.0 {
            return None;
        }
        let pos = highs.partition_point(|&(time, _)| time < due);
        self.roots.get(highs[pos].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::ForkPrivacy;
    use kronik_core::env::Env;
    use kronik_log::encode_entry;
    use kronik_privacy::sealer::erased_value;
    use kronik_runtime::ENGINE_VERSION;

    thread_local! {
        pub(super) static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn write(lsn: Lsn, actor: &str, subject: &str, engine: &str) -> Record {
        Record::TurnRecord(pb::TurnRecord {
            actor: Some(ActorRef::parse(actor).unwrap().to_pb()),
            causal_key: Some(causal::root(lsn.to_string())),
            engine_version: engine.into(),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    source: pb::MessageSource::Operator as i32,
                    msg: Some(pb::Message {
                        name: "add".into(),
                        body: Some(pb::Sealable::new_plain(None, b"")),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            sql_changes: vec![pb::SqlChangeset {
                changeset: Some(pb::Sealable {
                    subject: Some(subject.into()),
                    value: Some(pb::sealable::Value::Sealed(erased_value(1))),
                }),
            }],
            ..Default::default()
        })
    }

    fn erase(subject: &str) -> Record {
        Record::Erasure(pb::Erasure {
            epoch: 1,
            subject: subject.into(),
            key_version: 1,
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn erased_sql_lookups_stay_with_the_actor_across_index_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = kronik_log::segment_header("main", 1);
        for lsn in 1..=10_000 {
            encode_entry(
                lsn,
                &write(lsn, "notes/a", "u:1", ENGINE_VERSION),
                &mut bytes,
            );
        }
        encode_entry(10_001, &erase("u:1"), &mut bytes);
        let old = write(10_002, "notes/a", "u:2", "kronik-0.4.1");
        encode_entry(10_002, &old, &mut bytes);
        let other = write(10_003, "notes/c", "u:2", ENGINE_VERSION);
        encode_entry(10_003, &other, &mut bytes);
        encode_entry(10_004, &erase("u:2"), &mut bytes);
        std::fs::write(dir.path().join(kronik_log::segment_name(1)), bytes).unwrap();

        let env = Env::real(tokio::runtime::Handle::current());
        let reader = LogReader::new(env, dir.path().to_owned(), "main");
        let privacy = ForkPrivacy::plain();
        let mut first = ProductionIndex::load_from(&reader, None, 0, 10_001)
            .await
            .unwrap();
        first.reveal(&privacy);
        assert_eq!(first.erased_sql["notes/a"].len(), 10_000);
        let extended = first.extended(&reader, 10_004, &privacy).await.unwrap();
        for index in [&first, &extended] {
            VISITS.set(0);
            assert!(!index.has_erased_sql("notes/b"));
            assert!(!index.sql_gap("notes/b", 10_000, false));
            assert_eq!(VISITS.get(), 0);
            assert!(index.has_erased_sql("notes/a"));
            assert!(!index.sql_gap("notes/a", 1, false));
            assert!(index.sql_gap("notes/a", 10_000, false));
            assert!(!index.sql_gap("notes/a", 10_001, true));
            assert!(VISITS.get() > 0);
        }
        assert!(!extended.sql_gap("notes/a", 10_002, false));
        assert!(extended.sql_gap("notes/a", 10_003, false));
        assert!(!extended.sql_gap("notes/a", 10_004, false));
        assert!(extended.sql_gap("notes/a", 10_004, true));
        assert!(extended.has_erased_sql("notes/c"));
        assert!(!extended.sql_gap("notes/c", 10_004, true));
    }
}
