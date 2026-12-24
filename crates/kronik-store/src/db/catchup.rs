//! Startup catch-up (docs/perf.md): [`CatchupRows`] collects what a run of
//! simple turns adds to `state.db` without the database, and
//! [`StateDb::apply_rows`] writes it in one transaction.

use kronik_core::ids::Lsn;
use kronik_log::Committed;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;
use rusqlite::params;

use super::{StateDb, blobs, corrupt, i};
use crate::StoreError;

struct ActorAcc {
    schema_version: i64,
    set_schema: bool,
    first_lsn: i64,
    last_lsn: i64,
    turns: i64,
}

#[derive(Default)]
struct KvAcc {
    lsn: i64,
    op: KvOp,
}

#[derive(Default)]
enum KvOp {
    #[default]
    Del,
    Set {
        value: Vec<u8>,
        subject: Option<String>,
        sealed: bool,
    },
}

/// Whether [`CatchupRows`] materializes every row this turn's record writes.
///
/// The pattern names every `TurnRecord` field and has no `..`: adding a field
/// fails the build here until it is classified. A field is either materialized
/// by [`CatchupRows::push`] (`execution_id`, `actor`, `engine_version`,
/// `causal_key`, `logical_time_ms`, `outcome`, `writes`, `schema_version`), not
/// a row of `state.db` (`code_hash`, `random_seed`, `fuel_used`,
/// `config_epoch`, `memory_peak_bytes`, `duration_us`), or rejected below
/// because the full apply path materializes it (`input` unless it is a plain
/// HTTP input, `effects`, `messages`, `timers`, `compensations`, `sql_changes`,
/// `sql_schema`, `connection_ops`). `released_logical_time_ms` only orders the
/// mailbox rows of messages and compensations, which such a record has none of.
///
/// `blob_refs` is classified by [`CatchupRows::push`] instead: it rejects every
/// record that references a blob, wherever the reference is.
fn simple_http(t: &pb::TurnRecord) -> bool {
    let pb::TurnRecord {
        execution_id: _,
        actor: _,
        code_hash: _,
        engine_version: _,
        causal_key: _,
        logical_time_ms: _,
        random_seed: _,
        input,
        effects,
        writes: _,
        messages,
        timers,
        outcome: _,
        fuel_used: _,
        sql_changes,
        compensations,
        sql_schema,
        blob_refs: _,
        config_epoch: _,
        memory_peak_bytes: _,
        schema_version: _,
        duration_us: _,
        connection_ops,
        released_logical_time_ms: _,
    } = t;
    messages.is_empty()
        && connection_ops.is_empty()
        && timers.is_empty()
        && compensations.is_empty()
        && effects.is_empty()
        && sql_changes.is_empty()
        && sql_schema.is_empty()
        && matches!(
            input.as_ref().and_then(|i| i.kind.as_ref()),
            Some(pb::input::Kind::Http(h)) if h.idempotency_key.is_empty() && h.idempotency_header.is_none()
        )
}

/// A `turn_index` row of [`CatchupRows`]; `actor` indexes its actors.
struct CatchupTurn {
    lsn: i64,
    actor: usize,
    segment: i64,
    offset: i64,
    outcome: i32,
}

/// An `open_turns` row: a turn begin whose record is not in the run.
struct CatchupOpen {
    execution_id: String,
    lsn: i64,
    kind: String,
    key: String,
    segment: i64,
    offset: i64,
}

/// What a run of simple turns (HTTP input without an idempotency key; no
/// effects, messages, timers or SQL) adds to `state.db`, built record by
/// record without the database. Startup replay builds it where it decodes
/// the records and drops each record right away (docs/perf.md);
/// [`StateDb::apply_rows`] writes it.
pub struct CatchupRows {
    /// Records up to here are skipped (`state.db` has them).
    applied: Lsn,
    /// The run is `first..=last`; empty when `last < first`.
    first: Lsn,
    last: Lsn,
    max_time: u64,
    engine: Option<String>,
    /// Per segment: its start, the run's last LSN in it, and the newest
    /// logical time of the run up to that record.
    segments: Vec<(u64, Lsn, u64)>,
    actors: Vec<(String, String, ActorAcc)>,
    /// kind -> key -> index in `actors`.
    actor_ix: std::collections::HashMap<String, std::collections::HashMap<String, usize>>,
    /// Per actor: key -> index in `kvs`.
    kv_ix: Vec<std::collections::HashMap<String, usize>>,
    turns: Vec<CatchupTurn>,
    trees: Vec<(String, i64)>,
    /// The last write per `(actor, key)`.
    kvs: Vec<(usize, String, KvAcc)>,
    /// Turn begins; `None` once their record is in the run too.
    open: Vec<Option<CatchupOpen>>,
    /// Execution id -> index in `open`.
    open_ix: std::collections::HashMap<String, usize>,
    /// Execution ids of turn records whose begin is not in the run, end to
    /// end; `closing_ends` splits them.
    closing: String,
    closing_ends: Vec<usize>,
    pub(super) plain: Option<super::PlainCounts>,
}

impl CatchupRows {
    /// An empty run after `applied`.
    pub fn new(applied: Lsn) -> CatchupRows {
        CatchupRows {
            applied,
            first: applied + 1,
            last: applied,
            max_time: 0,
            engine: None,
            segments: Vec::new(),
            actors: Vec::new(),
            actor_ix: Default::default(),
            kv_ix: Vec::new(),
            turns: Vec::new(),
            trees: Vec::new(),
            kvs: Vec::new(),
            open: Vec::new(),
            open_ix: Default::default(),
            closing: String::new(),
            closing_ends: Vec::new(),
            plain: None,
        }
    }

    /// The rows of `records`, or `None` when one of them is not a simple
    /// turn (apply those with [`StateDb::apply`]).
    pub fn of(records: &[Committed], applied: Lsn) -> Result<Option<CatchupRows>, StoreError> {
        let mut rows = CatchupRows::new(applied);
        for c in records {
            if !rows.push(c)? {
                return Ok(None);
            }
        }
        Ok(Some(rows))
    }

    /// Like [`Self::push`] for node recovery, including the log's plaintext index.
    pub fn push_log(&mut self, c: &mut Committed) -> Result<bool, StoreError> {
        let accepted = self.push(c)?;
        if accepted && c.lsn > self.applied {
            self.plain.get_or_insert_default().add(c);
        }
        Ok(accepted)
    }

    /// Adds the next record. `false` when it is not a simple turn: the rows
    /// are then incomplete and the records must be applied instead.
    pub fn push(&mut self, c: &Committed) -> Result<bool, StoreError> {
        match &c.record {
            Record::TurnRecord(t) if simple_http(t) => {}
            Record::TurnBegin(_) => {}
            _ => return Ok(false),
        }
        // The rows keep no blob index: a record with a blob goes to the
        // applier.
        if blobs::references_blobs(&c.record) {
            return Ok(false);
        }
        if c.lsn <= self.applied {
            return Ok(true);
        }
        if self.last >= self.first && c.lsn != self.last + 1 {
            return Err(corrupt(format!(
                "applier expected lsn {}, got {}",
                self.last + 1,
                c.lsn
            )));
        }
        if self.last < self.first {
            self.first = c.lsn;
        }
        let lsn = i(c.lsn);
        match &c.record {
            Record::TurnRecord(t) => {
                self.time_and_engine(t.logical_time_ms, &t.engine_version);
                let actor = t
                    .actor
                    .as_ref()
                    .ok_or_else(|| corrupt("turn record without actor"))?;
                let outcome = t
                    .outcome
                    .as_ref()
                    .ok_or_else(|| corrupt("turn record without outcome"))?;
                let committed = outcome.kind == pb::OutcomeKind::Committed as i32;
                // A turn that begins and ends in the run never touches
                // `open_turns`.
                let begun = if self.open_ix.is_empty() {
                    None
                } else {
                    self.open_ix.remove(&t.execution_id)
                };
                match begun {
                    Some(o) => {
                        if let Some(slot) = self.open.get_mut(o) {
                            *slot = None;
                        }
                    }
                    None => {
                        self.closing.push_str(&t.execution_id);
                        self.closing_ends.push(self.closing.len());
                    }
                }
                let a = self.actor_index(&actor.kind, &actor.key, lsn);
                if let Some((_, _, acc)) = self.actors.get_mut(a) {
                    if committed {
                        acc.schema_version = i64::from(t.schema_version);
                        acc.set_schema = true;
                    }
                    acc.last_lsn = lsn;
                    acc.turns += 1;
                }
                self.turns.push(CatchupTurn {
                    lsn,
                    actor: a,
                    segment: i(c.pos.segment),
                    offset: i(c.pos.offset),
                    outcome: outcome.kind,
                });
                if let Some(k) = &t.causal_key {
                    self.trees.push((k.root.clone(), lsn));
                }
                if committed {
                    for w in &t.writes {
                        self.write(a, lsn, w)?;
                    }
                }
            }
            Record::TurnBegin(t) => {
                self.time_and_engine(t.logical_time_ms, &t.engine_version);
                let a = t
                    .actor
                    .as_ref()
                    .ok_or_else(|| corrupt("turn begin without actor"))?;
                self.open_ix.insert(t.execution_id.clone(), self.open.len());
                self.open.push(Some(CatchupOpen {
                    execution_id: t.execution_id.clone(),
                    lsn,
                    kind: a.kind.clone(),
                    key: a.key.clone(),
                    segment: i(c.pos.segment),
                    offset: i(c.pos.offset),
                }));
            }
            _ => {}
        }
        self.last = c.lsn;
        match self.segments.last_mut() {
            Some(s) if s.0 == c.pos.segment => *s = (s.0, c.lsn, self.max_time),
            _ => self.segments.push((c.pos.segment, c.lsn, self.max_time)),
        }
        Ok(true)
    }

    fn time_and_engine(&mut self, time: u64, engine: &str) {
        self.max_time = self.max_time.max(time);
        if engine.is_empty() {
            self.engine = None;
        } else if self.engine.as_deref() != Some(engine) {
            self.engine = Some(engine.to_owned());
        }
    }

    fn actor_index(&mut self, kind: &str, key: &str, lsn: i64) -> usize {
        if let Some(&a) = self.actor_ix.get(kind).and_then(|keys| keys.get(key)) {
            return a;
        }
        let a = self.actors.len();
        self.actors.push((
            kind.to_owned(),
            key.to_owned(),
            ActorAcc {
                schema_version: 0,
                set_schema: false,
                first_lsn: lsn,
                last_lsn: lsn,
                turns: 0,
            },
        ));
        self.kv_ix.push(Default::default());
        self.actor_ix
            .entry(kind.to_owned())
            .or_default()
            .insert(key.to_owned(), a);
        a
    }

    fn write(&mut self, a: usize, lsn: i64, w: &pb::StateWrite) -> Result<(), StoreError> {
        let op = if w.op == pb::StateOp::Set as i32 {
            let v = w
                .value
                .as_ref()
                .ok_or_else(|| corrupt("state write without value"))?;
            let (value, sealed) = match &v.value {
                Some(pb::sealable::Value::Plain(b)) => (b.clone(), false),
                Some(pb::sealable::Value::Sealed(s)) => (s.encode_to_vec(), true),
                None => return Err(corrupt("state write with empty value")),
            };
            KvOp::Set {
                value,
                subject: v.subject.clone(),
                sealed,
            }
        } else {
            KvOp::Del
        };
        let row = KvAcc { lsn, op };
        let keys = self
            .kv_ix
            .get_mut(a)
            .ok_or_else(|| corrupt("catch-up row without its actor"))?;
        match keys.get(w.key.as_str()) {
            Some(&k) => {
                if let Some(slot) = self.kvs.get_mut(k) {
                    slot.2 = row;
                }
            }
            None => {
                keys.insert(w.key.clone(), self.kvs.len());
                self.kvs.push((a, w.key.clone(), row));
            }
        }
        Ok(())
    }

    /// The last LSN of the run, `None` when it is empty.
    pub fn last_lsn(&self) -> Option<Lsn> {
        (self.last >= self.first).then_some(self.last)
    }

    fn actor(&self, i: usize) -> Result<(&str, &str), StoreError> {
        self.actors
            .get(i)
            .map(|(kind, key, _)| (kind.as_str(), key.as_str()))
            .ok_or_else(|| corrupt("catch-up row without its actor"))
    }
}

impl StateDb {
    /// Writes [`CatchupRows`] in one transaction with `applied_lsn` and
    /// `time_hwm`: the end state of [`StateDb::apply`] of their records. In
    /// a bulk replay the `trees` rows wait for [`StateDb::end_bulk_replay`].
    pub fn apply_rows(&mut self, rows: CatchupRows) -> Result<(), StoreError> {
        if rows.last < rows.first {
            return Ok(());
        }
        let applied = self.catchup_applied()?;
        if rows.first != applied + 1 {
            return Err(corrupt(format!(
                "applier expected lsn {}, got {}",
                applied + 1,
                rows.first
            )));
        }
        let hwm = self.time_hwm()?;
        let tx = super::CachedSavepoint::begin(&self.conn)?;
        // With both tables empty, no turn record has an open turn or effect
        // to delete. Cached: continuous replay applies every turn on its own
        // (#611).
        let open_rows: bool = tx
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM open_turns) OR EXISTS (SELECT 1 FROM open_effects)",
            )?
            .query_row([], |r| r.get(0))?;
        if open_rows {
            let mut del_turn =
                tx.prepare_cached("DELETE FROM open_turns WHERE execution_id = ?1")?;
            let mut del_effects =
                tx.prepare_cached("DELETE FROM open_effects WHERE execution_id = ?1")?;
            let mut start = 0;
            for &end in &rows.closing_ends {
                let id = rows.closing.get(start..end).unwrap_or_default();
                let turns = del_turn.execute([id])?;
                let effects = del_effects.execute([id])?;
                if turns != 0 || effects != 0 {
                    blobs::unpin_execution(&tx, id)?;
                }
                start = end;
            }
        }
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO open_turns (execution_id, lsn, kind, key, segment, offset) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for o in rows.open.iter().flatten() {
                st.execute(params![
                    o.execution_id,
                    o.lsn,
                    o.kind,
                    o.key,
                    o.segment,
                    o.offset
                ])?;
            }
        }
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO turn_index (lsn, kind, key, segment, offset, outcome) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for t in &rows.turns {
                let (kind, key) = rows.actor(t.actor)?;
                st.execute(params![t.lsn, kind, key, t.segment, t.offset, t.outcome])?;
            }
        }
        if !self.bulk {
            let mut st =
                tx.prepare_cached("INSERT OR IGNORE INTO trees (root, lsn) VALUES (?1, ?2)")?;
            for (root, lsn) in &rows.trees {
                st.execute(params![root, lsn])?;
            }
        }
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO actors (kind, key, schema_version, first_lsn, last_lsn, turns, sql) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0) \
                 ON CONFLICT (kind, key) DO UPDATE SET \
                   schema_version = CASE WHEN ?7 THEN excluded.schema_version ELSE schema_version END, \
                   last_lsn = excluded.last_lsn, turns = turns + excluded.turns, \
                   sql = max(sql, excluded.sql)",
            )?;
            for (kind, key, a) in &rows.actors {
                st.execute(params![
                    kind,
                    key,
                    a.schema_version,
                    a.first_lsn,
                    a.last_lsn,
                    a.turns,
                    a.set_schema
                ])?;
                blobs::settle_charges(&tx, kind, key, a.last_lsn)?;
            }
        }
        {
            let mut set = tx.prepare_cached(
                "INSERT INTO kv (kind, key, k, value, subject, lsn, sealed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT (kind, key, k) DO UPDATE SET value = excluded.value, \
                 subject = excluded.subject, lsn = excluded.lsn, sealed = excluded.sealed",
            )?;
            let mut del =
                tx.prepare_cached("DELETE FROM kv WHERE kind = ?1 AND key = ?2 AND k = ?3")?;
            for (actor, k, row) in &rows.kvs {
                let (kind, key) = rows.actor(*actor)?;
                match &row.op {
                    KvOp::Set {
                        value,
                        subject,
                        sealed,
                    } => set.execute(params![kind, key, k, value, subject, row.lsn, sealed])?,
                    KvOp::Del => del.execute(params![kind, key, k])?,
                };
            }
        }
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (start) DO UPDATE SET last_lsn = excluded.last_lsn, \
                 last_time_ms = excluded.last_time_ms",
            )?;
            for &(start, last_lsn, time) in &rows.segments {
                st.execute(params![i(start), i(last_lsn), i(time.max(hwm))])?;
            }
            let mut st = tx.prepare_cached("UPDATE meta SET v = ?2 WHERE k = ?1")?;
            st.execute(params!["applied_lsn", i(rows.last)])?;
            st.execute(params!["time_hwm", i(rows.max_time.max(hwm))])?;
        }
        if let Some(counts) = rows.plain {
            counts.write(&tx, rows.last)?;
        }
        if let Some(e) = &rows.engine {
            tx.prepare_cached("INSERT OR REPLACE INTO meta (k, v) VALUES ('engine_version', ?1)")?
                .execute([e])?;
        }
        tx.commit()?;
        if self.bulk {
            self.catchup_lsn = Some(rows.last);
            self.trees_pending.extend(rows.trees);
        }
        Ok(())
    }
}
