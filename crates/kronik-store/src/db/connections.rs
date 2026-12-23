//! Long-lived connections in `state.db` (M24,
//! docs/design/m24-connections.md §6.5): the `connections` and
//! `connection_history` rows, the applier rule of a turn record on them,
//! and the queries over them.

use kronik_core::ids::Lsn;
use kronik_log::Position;
use kronik_proto::log::v1 as pb;
use rusqlite::{Connection, OptionalExtension, params};

use super::{StateDb, blob_source, blobs, corrupt, dead_letter_insert, http_subject, i};
use crate::StoreError;

/// A long-lived connection that its owner accepted (M24,
/// docs/design/m24-connections.md §6.5): a row of `connections` from the
/// accepting open turn on, while it is live, and of `connection_history`
/// once its close input is applied (ADR 0114, amended 2026-11-13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRow {
    pub id: String,
    /// The owner: the actor whose open turn accepted the connection.
    pub actor: kronik_core::ids::ActorRef,
    /// `ConnectionProtocol`.
    pub protocol: i32,
    pub route: String,
    /// The connection's subject: the accept's, else the request's.
    pub subject: Option<String>,
    pub opened_lsn: Lsn,
    /// The first committed close operation of the owner.
    pub closing_lsn: Option<Lsn>,
    /// The close input's turn.
    pub closed_lsn: Option<Lsn>,
    /// `CloseCause` and the close code, from the close input.
    pub cause: Option<i32>,
    pub code: Option<u32>,
    /// Frame inputs recorded (resends not counted).
    pub frames_in: u64,
    /// The next outgoing seq: frames handed over so far.
    pub next_seq: u64,
    /// From the close input, when known.
    pub frames_written: Option<u64>,
    pub restart_after_lsn: Option<Lsn>,
}

impl ConnectionRow {
    /// Neither closing nor closed.
    pub fn open(&self) -> bool {
        self.closing_lsn.is_none() && self.closed_lsn.is_none()
    }
}

const CONNECTION_COLUMNS: &str = "id, kind, key, protocol, route, subject, opened_lsn, \
     closing_lsn, closed_lsn, cause, code, frames_in, next_seq, frames_written, restart_after_lsn";

fn connection_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionRow> {
    let opt = |i: usize| -> rusqlite::Result<Option<u64>> {
        Ok(r.get::<_, Option<i64>>(i)?.map(|v| v as u64))
    };
    Ok(ConnectionRow {
        id: r.get(0)?,
        actor: kronik_core::ids::ActorRef {
            kind: r.get(1)?,
            key: r.get(2)?,
        },
        protocol: r.get(3)?,
        route: r.get(4)?,
        subject: r.get(5)?,
        opened_lsn: r.get::<_, i64>(6)? as u64,
        closing_lsn: opt(7)?,
        closed_lsn: opt(8)?,
        cause: r.get(9)?,
        code: r.get::<_, Option<i64>>(10)?.map(|c| c as u32),
        frames_in: r.get::<_, i64>(11)? as u64,
        next_seq: r.get::<_, i64>(12)? as u64,
        frames_written: opt(13)?,
        restart_after_lsn: opt(14)?,
    })
}

/// Which connections [`StateDb::connections`] lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Without a close input (open or closing).
    Open,
    Closed,
    All,
}

impl ConnectionState {
    fn list_sql(self, kind: &str, key: Option<&str>) -> String {
        let source = match self {
            Self::Open => "connections",
            Self::Closed => "connection_history",
            Self::All => "(SELECT * FROM connections UNION ALL SELECT * FROM connection_history)",
        };
        let kind = if kind.is_empty() {
            ""
        } else {
            " AND kind = ?2"
        };
        let key = if key.is_some() { " AND key = ?3" } else { "" };
        format!(
            "SELECT {CONNECTION_COLUMNS}, segment, offset FROM {source} \
             LEFT JOIN (SELECT lsn, segment, offset FROM turn_index) ON lsn = opened_lsn \
             WHERE id > ?1{kind}{key} ORDER BY id LIMIT ?4"
        )
    }
}

/// A turn record's effect on the `connections` table (M24 §6.5), in this
/// order: an accepted open inserts the row; every OK or OUTCOME_UNKNOWN
/// `connection.send-now`
/// advances its target's `next_seq` by one, also in failed turns; a
/// committed record's live SEND targets advance it and its CLOSE sets
/// `closing_lsn`; a frame input (not a resend) counts in `frames_in`; a
/// close input closes the row whatever its turn's outcome and moves it to
/// `connection_history`. Every update names the turn's actor as the owner:
/// a record cannot move another actor's row (ADR 0114), and an id without
/// such a live row (an operation's `dropped` targets) is ignored. A failed
/// frame or close turn is a dead letter, and a resend marks the dead letter
/// it resends.
///
/// A send-now advances by one, never to its recorded seq: its request may
/// be sealed, and production applies sealed records while a fork applies
/// revealed ones, so both must take the same path. The host gives a
/// turn's OK send-now frames to one connection consecutive seqs from
/// `next_seq`, so the two agree.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_connections(
    tx: &Connection,
    lsn: i64,
    kind: &str,
    key: &str,
    t: &pb::TurnRecord,
    input: &pb::Input,
    outcome: &pb::Outcome,
    committed: bool,
) -> Result<(), StoreError> {
    use pb::connection_input::Event;
    let conn_input = match &input.kind {
        Some(pb::input::Kind::Connection(c)) => Some(c),
        _ => None,
    };
    // 1. An accepted open.
    if let Some(c) = conn_input
        && let Some(Event::Open(open)) = &c.event
        && committed
        && let Some(pb::outcome::Output::Accept(accept)) = &outcome.output
    {
        let subject = accept.subject.as_deref().or_else(|| {
            open.request
                .as_ref()
                .and_then(|h| http_subject(&h.headers, h.body.as_ref()))
        });
        tx.prepare_cached(
            "INSERT OR IGNORE INTO connections (id, kind, key, protocol, route, subject, opened_lsn) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?
        .execute(params![c.connection, kind, key, c.protocol, c.route, subject, lsn])?;
    }
    // 2. Frames sent now, also by a turn that then failed.
    for e in &t.effects {
        // An OUTCOME_UNKNOWN send-now may have reached its client with its
        // seq, so it keeps it like an OK one.
        let took_seq = e.status == pb::EffectStatus::Ok as i32
            || e.status == pb::EffectStatus::OutcomeUnknown as i32;
        if e.kind != "connection.send-now" || !took_seq {
            continue;
        }
        let Some(id) = e.target.strip_prefix("connection:") else {
            continue;
        };
        tx.prepare_cached(
            "UPDATE connections SET next_seq = next_seq + 1 \
             WHERE id = ?1 AND kind = ?2 AND key = ?3",
        )?
        .execute(params![id, kind, key])?;
    }
    // 3. The buffered operations of a committed turn.
    if committed {
        for op in &t.connection_ops {
            match &op.op {
                Some(pb::connection_op::Op::Send(_)) => {
                    let mut advance = tx.prepare_cached(
                        "UPDATE connections SET next_seq = max(next_seq, ?4) \
                         WHERE id = ?1 AND kind = ?2 AND key = ?3",
                    )?;
                    for (id, seq) in op.connections.iter().zip(&op.seqs) {
                        advance.execute(params![id, kind, key, i(seq.saturating_add(1))])?;
                    }
                }
                Some(pb::connection_op::Op::Close(_)) => {
                    for id in &op.connections {
                        tx.prepare_cached(
                            "UPDATE connections SET closing_lsn = ?4 \
                             WHERE id = ?1 AND kind = ?2 AND key = ?3 AND closing_lsn IS NULL",
                        )?
                        .execute(params![id, kind, key, lsn])?;
                    }
                }
                None => return Err(corrupt("a connection operation without op")),
            }
        }
    }
    let Some(c) = conn_input else {
        return Ok(());
    };
    match &c.event {
        // 4. An incoming frame.
        Some(Event::Frame(_)) => {
            if c.resend_of.is_empty() {
                tx.prepare_cached(
                    "UPDATE connections SET frames_in = frames_in + 1 \
                     WHERE id = ?1 AND kind = ?2 AND key = ?3",
                )?
                .execute(params![c.connection, kind, key])?;
            }
        }
        // 5. The close, whatever the turn's outcome: the live row gets the
        // close's facts and moves to `connection_history`, in this
        // transaction (ADR 0114, amended). A resent close finds no live
        // row and changes nothing.
        Some(Event::Close(close)) => {
            let moved = tx
                .prepare_cached(
                    "UPDATE connections SET closed_lsn = ?4, cause = ?5, code = ?6, \
                     frames_written = ?7, restart_after_lsn = ?8 \
                     WHERE id = ?1 AND kind = ?2 AND key = ?3",
                )?
                .execute(params![
                    c.connection,
                    kind,
                    key,
                    lsn,
                    close.cause,
                    close.code,
                    close
                        .frames_written_known
                        .then_some(i(close.frames_written)),
                    (close.restart_after_lsn > 0).then_some(i(close.restart_after_lsn)),
                ])?;
            if moved > 0 {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO connection_history SELECT * FROM connections \
                     WHERE id = ?1",
                )?
                .execute([&c.connection])?;
                tx.prepare_cached("DELETE FROM connections WHERE id = ?1")?
                    .execute([&c.connection])?;
            }
        }
        Some(Event::Open(_)) | None => {}
    }
    if let Some(of) = kronik_core::ids::TurnId::parse(&c.resend_of) {
        tx.prepare_cached(
            "UPDATE dead_letters SET resent_as = ?2 WHERE lsn = ?1 AND resent_as IS NULL",
        )?
        .execute(params![i(of.lsn), lsn])?;
        blobs::unpin(
            tx,
            blob_source::DEAD_LETTER,
            &i(of.lsn).to_string(),
            lsn as Lsn,
        )?;
    }
    // A failed frame or close turn is a dead letter; a failed open is not
    // (its client got the error). Any client can make its owner fail, so
    // only the newest MAX_CONNECTION_DEAD_LETTERS of them are kept, node-wide
    // (review M5); the turns themselves stay in the log and in history.
    if !committed && matches!(c.event, Some(Event::Frame(_) | Event::Close(_))) {
        dead_letter_insert(tx, lsn, kind, key, input, outcome)?;
        tx.prepare_cached("INSERT INTO connection_dead_letters (lsn) VALUES (?1)")?
            .execute([lsn])?;
        let held: i64 = tx
            .prepare_cached("SELECT count(*) FROM connection_dead_letters")?
            .query_row([], |r| r.get(0))?;
        let over = held - MAX_CONNECTION_DEAD_LETTERS;
        if over > 0 {
            tx.prepare_cached(
                "DELETE FROM dead_letters WHERE lsn IN \
                 (SELECT lsn FROM connection_dead_letters ORDER BY lsn LIMIT ?1)",
            )?
            .execute([over])?;
            tx.prepare_cached(
                "DELETE FROM connection_dead_letters WHERE lsn IN \
                 (SELECT lsn FROM connection_dead_letters ORDER BY lsn LIMIT ?1)",
            )?
            .execute([over])?;
            blobs::prune_orphan_pins(tx, blob_source::DEAD_LETTER, Some(lsn as Lsn))?;
        }
    }
    Ok(())
}

/// How many dead letters of connection inputs (failed frame and close
/// turns) state.db keeps, node-wide; the oldest go first (M24, review M5).
pub const MAX_CONNECTION_DEAD_LETTERS: i64 = 10_000;

impl StateDb {
    /// A live connection's row (M24): what a turn reads (ADR 0114,
    /// amended). `None` when no live connection has the id.
    pub fn connection(&self, id: &str) -> Result<Option<ConnectionRow>, StoreError> {
        Ok(self
            .conn
            .prepare_cached(&format!(
                "SELECT {CONNECTION_COLUMNS} FROM connections WHERE id = ?1"
            ))?
            .query_row([id], connection_row)
            .optional()?)
    }

    /// A connection's row, live or closed, for the API and history; a
    /// closed one until retention's base passes its close.
    pub fn connection_any(&self, id: &str) -> Result<Option<ConnectionRow>, StoreError> {
        if let Some(row) = self.connection(id)? {
            return Ok(Some(row));
        }
        Ok(self
            .conn
            .prepare_cached(&format!(
                "SELECT {CONNECTION_COLUMNS} FROM connection_history WHERE id = ?1"
            ))?
            .query_row([id], connection_row)
            .optional()?)
    }

    /// The live connections, in id order: the ones a restart closes (M24
    /// §4.8).
    pub fn open_connections(&self) -> Result<Vec<ConnectionRow>, StoreError> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {CONNECTION_COLUMNS} FROM connections ORDER BY id"
        ))?;
        let rows = st.query_map([], connection_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Connections in id order after `after` (empty: from the start), at
    /// most `limit`: those of one owner or one kind when given, and live
    /// ones, closed ones (until retention's base passes their close) or
    /// all. The opening turn's position is absent after retention removes it.
    pub fn connections(
        &self,
        owner: Option<(&str, Option<&str>)>,
        state: ConnectionState,
        after: &str,
        limit: usize,
    ) -> Result<Vec<(ConnectionRow, Option<Position>)>, StoreError> {
        let (kind, key) = owner.unwrap_or_default();
        let mut st = self.conn.prepare_cached(&state.list_sql(kind, key))?;
        let rows = st.query_map(
            params![after, kind, key, i64::try_from(limit).unwrap_or(i64::MAX)],
            |r| {
                let pos = match r.get::<_, Option<i64>>(15)? {
                    Some(segment) => Some(Position {
                        segment: segment as u64,
                        offset: r.get::<_, i64>(16)? as u64,
                    }),
                    None => None,
                };
                Ok((connection_row(r)?, pos))
            },
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn any_open_connection(&self) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM connections)")?
            .query_row([], |r| r.get(0))?)
    }

    /// How many live connections `kind` holds (deploy's warning, M24
    /// §2.6).
    pub fn open_connection_count(&self, kind: &str) -> Result<u64, StoreError> {
        let n: i64 = self
            .conn
            .prepare_cached("SELECT count(*) FROM connections WHERE kind = ?1")?
            .query_row([kind], |r| r.get(0))?;
        Ok(n as u64)
    }
}

#[test]
fn filtered_connection_pages_seek_by_kind_or_owner_and_id() {
    let db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
    for (state, searches) in [
        (ConnectionState::Open, 1),
        (ConnectionState::Closed, 1),
        (ConnectionState::All, 2),
    ] {
        for (key, range) in [
            (None, "kind=? AND id>?"),
            (Some("lobby"), "kind=? AND key=? AND id>?"),
        ] {
            let sql = state.list_sql("room", key);
            let plan = crate::search_plan(&db.conn, &sql, params!["c-1", "room", key, 10]);
            assert_eq!(
                plan.iter().filter(|s| s.contains(range)).count(),
                searches,
                "{plan:?}"
            );
            assert!(!plan.iter().any(|s| s.contains("TEMP B-TREE")), "{plan:?}");
        }
    }
}
