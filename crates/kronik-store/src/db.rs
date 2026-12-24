//! `state.db`: the materialized state of one branch, derived from the log.
//!
//! Every applied batch of records is one SQLite transaction that also
//! advances `applied_lsn`, so after a crash the applier resumes at the first
//! record it had not applied. Durability is not needed here (the log is the
//! truth), only atomicity: WAL with `synchronous=NORMAL`.

use kronik_core::ids::Lsn;
use kronik_log::{Committed, Position};
use kronik_privacy::sealer::Sealer;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use pb::call_receipt::State as CallState;
use pb::state_rebase::Part as RebasePart;
use prost::Message as _;
use rusqlite::{Connection, OptionalExtension, params};

use crate::StoreError;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID;
INSERT OR IGNORE INTO meta VALUES ('format', 1), ('applied_lsn', 0), ('time_hwm', 0), ('config_epoch', 0);
CREATE TABLE IF NOT EXISTS actors (
  kind TEXT NOT NULL, key TEXT NOT NULL, schema_version INTEGER NOT NULL,
  first_lsn INTEGER NOT NULL, last_lsn INTEGER NOT NULL, turns INTEGER NOT NULL,
  sql INTEGER NOT NULL,
  PRIMARY KEY (kind, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kv (
  kind TEXT NOT NULL, key TEXT NOT NULL, k TEXT NOT NULL,
  value BLOB NOT NULL, subject TEXT, lsn INTEGER NOT NULL,
  sealed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (kind, key, k)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS turn_index (
  lsn INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL,
  segment INTEGER NOT NULL, offset INTEGER NOT NULL, outcome INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mailbox (
  message_id TEXT PRIMARY KEY, to_kind TEXT NOT NULL, to_key TEXT NOT NULL,
  lsn INTEGER NOT NULL, ordinal INTEGER NOT NULL, input BLOB NOT NULL, causal BLOB NOT NULL,
  subject TEXT, released_ms INTEGER);
CREATE INDEX IF NOT EXISTS mailbox_order ON mailbox (lsn, ordinal);
CREATE TABLE IF NOT EXISTS deliveries (
  message_id TEXT PRIMARY KEY, lsn INTEGER NOT NULL, outcome BLOB,
  subject TEXT, from_mailbox INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ingress_keys (
  kind TEXT NOT NULL, key TEXT NOT NULL, idem_key TEXT NOT NULL,
  request_hash BLOB NOT NULL, lsn INTEGER NOT NULL, logical_time_ms INTEGER NOT NULL,
  outcome BLOB NOT NULL, subject TEXT,
  owner TEXT GENERATED ALWAYS AS (kind || char(31) || key || char(31) || idem_key) VIRTUAL,
  PRIMARY KEY (kind, key, idem_key)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ingress_keys_time ON ingress_keys (logical_time_ms);
CREATE TABLE IF NOT EXISTS dead_letters (
  lsn INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, input BLOB NOT NULL,
  error_code TEXT NOT NULL, message TEXT NOT NULL, resent_as INTEGER, subject TEXT,
  owner TEXT GENERATED ALWAYS AS (CAST(lsn AS TEXT)) VIRTUAL);
CREATE TABLE IF NOT EXISTS deployments (
  epoch INTEGER PRIMARY KEY, lsn INTEGER NOT NULL, record BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS config_records (
  lsn INTEGER PRIMARY KEY, epoch INTEGER NOT NULL, kind INTEGER NOT NULL, record BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS open_turns (
  execution_id TEXT PRIMARY KEY, lsn INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
  segment INTEGER NOT NULL, offset INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS open_effects (
  execution_id TEXT NOT NULL, ordinal INTEGER NOT NULL, record BLOB NOT NULL,
  request_subject TEXT, response_subject TEXT,
  PRIMARY KEY (execution_id, ordinal)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS timers (
  kind TEXT NOT NULL, key TEXT NOT NULL, timer_id INTEGER NOT NULL, due_ms INTEGER NOT NULL,
  msg BLOB NOT NULL, causal BLOB NOT NULL, lsn INTEGER NOT NULL,
  subject TEXT,
  owner TEXT GENERATED ALWAYS AS (kind || char(31) || key || char(31) || timer_id) VIRTUAL,
  PRIMARY KEY (kind, key, timer_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS timers_due ON timers (due_ms);
CREATE TABLE IF NOT EXISTS orphans (
  call_message_id TEXT PRIMARY KEY, callee_kind TEXT NOT NULL, callee_key TEXT NOT NULL,
  callee_turn TEXT NOT NULL, caller_kind TEXT NOT NULL, caller_key TEXT NOT NULL,
  caller_lsn INTEGER NOT NULL, compensation_id TEXT, resolved_lsn INTEGER) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS orphans_resolved ON orphans (resolved_lsn);
CREATE INDEX IF NOT EXISTS pending_compensations ON orphans (caller_lsn)
  WHERE resolved_lsn IS NULL AND compensation_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS remote_resolutions (
  call_message_id TEXT PRIMARY KEY, turn_id TEXT NOT NULL) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS forget_resolution AFTER DELETE ON orphans BEGIN
  DELETE FROM remote_resolutions WHERE call_message_id = OLD.call_message_id;
END;
CREATE TABLE IF NOT EXISTS remote_outcomes (
  call_message_id TEXT NOT NULL, compensation INTEGER NOT NULL, lsn INTEGER NOT NULL,
  state INTEGER NOT NULL, PRIMARY KEY (call_message_id, compensation)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS waiting_callees (
  call_message_id TEXT PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS timed_out_calls (
  call_message_id TEXT PRIMARY KEY, caller_kind TEXT NOT NULL, caller_key TEXT NOT NULL,
  caller_lsn INTEGER NOT NULL, compensation_id TEXT, released_lsn INTEGER) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS held_compensations ON timed_out_calls (compensation_id)
  WHERE released_lsn IS NOT caller_lsn;
CREATE INDEX IF NOT EXISTS late_compensations ON timed_out_calls (released_lsn)
  WHERE released_lsn > caller_lsn;
CREATE TABLE IF NOT EXISTS kinds (
  kind TEXT PRIMARY KEY, code_hash BLOB NOT NULL, schema_version INTEGER NOT NULL,
  epoch INTEGER NOT NULL, lsn INTEGER NOT NULL, version BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS policies (
  epoch INTEGER PRIMARY KEY, lsn INTEGER NOT NULL, record BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  lsn INTEGER PRIMARY KEY, proposal_id TEXT NOT NULL, record BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS approvals_proposal ON approvals (proposal_id);
CREATE TABLE IF NOT EXISTS trees (
  root TEXT NOT NULL, lsn INTEGER NOT NULL, PRIMARY KEY (root, lsn)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS segments (
  start INTEGER PRIMARY KEY, last_lsn INTEGER NOT NULL, last_time_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS plain_log (
  subject TEXT NOT NULL, segment INTEGER NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (subject, segment)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS plain_log_segment ON plain_log (segment);
CREATE TABLE IF NOT EXISTS erasures (
  subject TEXT PRIMARY KEY, key_version INTEGER NOT NULL, lsn INTEGER NOT NULL,
  epoch INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sql_subjects (
  subject TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
  PRIMARY KEY (subject, kind, key)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sql_subjects_actor ON sql_subjects (kind, key);
CREATE TABLE IF NOT EXISTS secret_versions (
  name TEXT NOT NULL, version INTEGER NOT NULL CHECK(version > 0 AND version <= 9007199254740991),
  phase INTEGER NOT NULL, record BLOB NOT NULL,
  PRIMARY KEY (name, version)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS secret_highwater (
  name TEXT PRIMARY KEY, version INTEGER NOT NULL CHECK(version > 0 AND version <= 9007199254740991)
  ) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS secret_format (
  id INTEGER PRIMARY KEY CHECK(id = 1), floor INTEGER NOT NULL CHECK(floor IN (0, 4294967295)),
  record BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS secret_links (
  name TEXT PRIMARY KEY, generation INTEGER NOT NULL, epoch INTEGER NOT NULL,
  record BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS secret_link_history (
  name TEXT NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL,
  record BLOB NOT NULL, PRIMARY KEY (name, generation)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS connections (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL, key TEXT NOT NULL,
  protocol INTEGER NOT NULL,
  route TEXT NOT NULL,
  subject TEXT,
  opened_lsn INTEGER NOT NULL,
  closing_lsn INTEGER,
  closed_lsn INTEGER,
  cause INTEGER, code INTEGER,
  frames_in INTEGER NOT NULL DEFAULT 0,
  next_seq INTEGER NOT NULL DEFAULT 0,
  frames_written INTEGER,
  restart_after_lsn INTEGER);
DROP INDEX IF EXISTS connections_owner;
CREATE INDEX IF NOT EXISTS connections_kind_id ON connections (kind, id);
CREATE INDEX IF NOT EXISTS connections_owner_id ON connections (kind, key, id);
CREATE TABLE IF NOT EXISTS connection_history (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL, key TEXT NOT NULL,
  protocol INTEGER NOT NULL,
  route TEXT NOT NULL,
  subject TEXT,
  opened_lsn INTEGER NOT NULL,
  closing_lsn INTEGER,
  closed_lsn INTEGER,
  cause INTEGER, code INTEGER,
  frames_in INTEGER NOT NULL DEFAULT 0,
  next_seq INTEGER NOT NULL DEFAULT 0,
  frames_written INTEGER,
  restart_after_lsn INTEGER);
DROP INDEX IF EXISTS connection_history_owner;
CREATE INDEX IF NOT EXISTS connection_history_kind_id ON connection_history (kind, id);
CREATE INDEX IF NOT EXISTS connection_history_owner_id ON connection_history (kind, key, id);
CREATE INDEX IF NOT EXISTS connection_history_closed ON connection_history (closed_lsn);
CREATE TABLE IF NOT EXISTS connection_dead_letters (lsn INTEGER PRIMARY KEY);
";

/// One row of `actors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorRow {
    pub kind: String,
    pub key: String,
    pub schema_version: u32,
    pub first_lsn: Lsn,
    pub last_lsn: Lsn,
    pub turns: u64,
    pub sql: bool,
}

/// One row of `kv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvRow {
    pub k: String,
    /// The plain bytes, or an encoded `Sealed` when `sealed`.
    pub value: Vec<u8>,
    pub subject: Option<String>,
    pub lsn: Lsn,
    pub sealed: bool,
}

impl KvRow {
    /// The value as the log recorded it.
    pub fn sealable(&self) -> Result<pb::Sealable, StoreError> {
        sealable_of(self.value.clone(), self.subject.clone(), self.sealed)
    }
}

fn sealable_of(
    value: Vec<u8>,
    subject: Option<String>,
    sealed: bool,
) -> Result<pb::Sealable, StoreError> {
    let value = if sealed {
        pb::sealable::Value::Sealed(
            pb::Sealed::decode(value.as_slice())
                .map_err(|e| corrupt(format!("a sealed state value: {e}")))?,
        )
    } else {
        pb::sealable::Value::Plain(value)
    };
    Ok(pb::Sealable {
        subject,
        value: Some(value),
    })
}

/// A turn of an actor's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnRef {
    pub lsn: Lsn,
    pub pos: Position,
}

/// A timed-out call of a failed caller whose callee's turn is not applied
/// yet (#30, `timed_out_calls` with no release).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingCall {
    pub call_message_id: String,
    pub caller: kronik_core::ids::ActorRef,
    /// The caller's failed record.
    pub caller_lsn: Lsn,
    /// Absent in snapshots that predate cross-shard call recovery.
    pub callee: Option<kronik_core::ids::ActorRef>,
}

/// The last release visited in the mailbox. A late compensation sorts
/// after all u32 send ordinals without re-sorting the mailbox index.
#[derive(Default)]
pub struct MailboxCursor {
    lsn: i64,
    ordinal: i64,
}

/// What the scheduler needs to order a pending message with its receiver's timers.
pub struct MailboxEntry {
    pub message_id: String,
    pub to: kronik_core::ids::ActorRef,
    pub released_ms: u64,
}

/// A committed message not yet consumed by its receiver.
#[derive(Debug, Clone, PartialEq)]
pub struct MailboxRow {
    pub message_id: String,
    pub to: kronik_core::ids::ActorRef,
    pub input: pb::Input,
    /// The causal key of the receiving turn.
    pub causal_key: pb::CausalKey,
    /// The lsn of the sending turn.
    pub lsn: Lsn,
    /// The releasing record's `released_logical_time_ms` (#1653). Older
    /// records and recomputed turns give `None`, so the sent time applies.
    pub released_ms: Option<u64>,
}

/// A saved ingress response.
#[derive(Debug, Clone, PartialEq)]
pub struct IngressRow {
    pub request_hash: Vec<u8>,
    pub lsn: Lsn,
    pub logical_time_ms: u64,
    pub outcome: pb::Outcome,
}

/// One dead letter.
#[derive(Debug, Clone, PartialEq)]
pub struct DeadLetterRow {
    pub lsn: Lsn,
    pub actor: kronik_core::ids::ActorRef,
    pub input: pb::Input,
    pub error_code: String,
    pub message: String,
    pub resent_as: Option<Lsn>,
}

/// A `TurnBegin` without a turn record.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenTurn {
    pub execution_id: String,
    pub lsn: Lsn,
    pub actor: kronik_core::ids::ActorRef,
    pub pos: Position,
}

/// A pending timer.
#[derive(Debug, Clone, PartialEq)]
pub struct TimerRow {
    pub actor: kronik_core::ids::ActorRef,
    pub timer_id: u64,
    pub due_ms: u64,
    pub msg: pb::Message,
    /// The causal key of the turn the timer fires.
    pub causal_key: pb::CausalKey,
    /// The lsn of the scheduling turn.
    pub lsn: Lsn,
}

/// A change made by a call whose caller then failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanRow {
    pub call_message_id: String,
    pub callee: kronik_core::ids::ActorRef,
    pub callee_turn: String,
    pub caller: kronik_core::ids::ActorRef,
    pub caller_lsn: Lsn,
    pub compensation_id: Option<String>,
    pub resolved_lsn: Option<Lsn>,
    /// The latest remote compensation attempt, including a failed resend.
    pub remote_attempt: Option<String>,
}

/// A kind's current code.
#[derive(Debug, Clone, PartialEq)]
pub struct KindRow {
    pub version: pb::KindVersion,
    pub epoch: u64,
    pub lsn: Lsn,
}

pub struct StateDb {
    conn: Connection,
    /// While a snapshot pins the WAL, whether to truncate it when the reader closes.
    snapshot_checkpoint: std::cell::Cell<Option<bool>>,
    /// Opens SQL changesets and the headers of saved responses at apply.
    pub(super) sealer: std::sync::Arc<Sealer>,
    /// Startup catch-up: `trees` rows go to an unindexed stage and
    /// `turn_index_actor` is dropped until [`StateDb::end_bulk_replay`].
    bulk: bool,
    trees_pending: Vec<(String, i64)>,
    /// Applied LSN of an in-progress catch-up. Not written until the
    /// buffered `turn_index` load commits, so a crash replays.
    catchup_lsn: Option<Lsn>,
    overlay: std::cell::Cell<bool>,
    /// Only a rebase shadow applies staged deliveries and skips LSNs.
    /// Count them with their effects, not when they are read from the log.
    shadow_deliveries: Option<u64>,
    /// (subject, actor, LSN) of deferred deletes that committed before this
    /// database applied the erasure at that LSN: the erasure drops the
    /// actor from `sql_subjects` instead of keeping it (#1562).
    erased_early: Vec<(String, String, Lsn)>,
}

mod blobs;
pub use blobs::{BlobPin, BlobRow, PinDrift, source as blob_source};
mod catchup;
pub use catchup::CatchupRows;
mod connections;
pub use connections::{ConnectionRow, ConnectionState, MAX_CONNECTION_DEAD_LETTERS};
mod control;
mod plain;
pub(crate) use plain::PlainCounts;
mod sealables;
pub use sealables::{SubjectKeys, note_key, note_sealed, plain_subjects, sealed_keys};
mod secrets;

fn corrupt(msg: impl Into<String>) -> StoreError {
    StoreError::Corrupt(msg.into())
}

pub(crate) fn decode<M: prost::Message + Default>(
    bytes: &[u8],
    what: &str,
) -> Result<M, StoreError> {
    M::decode(bytes).map_err(|e| corrupt(format!("{what} in state.db: {e}")))
}

fn i(v: u64) -> i64 {
    v as i64
}

/// Outside the HTTP header alphabet so a literal key cannot alias the digest.
fn credential_index(sealer: &Sealer, key: &str) -> Option<String> {
    sealer
        .keyed_hash("kronik credential ingress key v1", &[key.as_bytes()])
        .map(|hash| format!("\x1f{}", kronik_proto::hex(&hash)))
}

/// The `meta` key behind [`StateDb::rerun_unavailable_starts`].
fn rerun_unavailable_key(branch: &str, execution_id: &str) -> String {
    format!("rerun-unavailable:{branch}:{execution_id}")
}

const ACTORS_AFTER: &str = "SELECT kind, key, schema_version, first_lsn, last_lsn, turns, sql \
    FROM actors WHERE (kind, key) > (?1, ?2) ORDER BY kind, key LIMIT ?3";
const ACTORS_OF_KIND: &str = "SELECT kind, key, schema_version, first_lsn, last_lsn, turns, sql \
    FROM actors WHERE kind = ?1 AND key > ?2 ORDER BY key LIMIT ?3";
const ACTOR_TIMERS: &str = "SELECT msg, causal, lsn, kind, key, timer_id, due_ms FROM timers \
    WHERE kind = ?1 AND key = ?2 ORDER BY due_ms, timer_id";

macro_rules! orphan_history {
    ($filter:literal) => {
        concat!(
            "SELECT call_message_id, callee_kind, callee_key, callee_turn, caller_kind, caller_key, \
             caller_lsn, compensation_id, resolved_lsn, turn_id FROM orphans \
             LEFT JOIN remote_resolutions USING (call_message_id) ",
            $filter,
            " ORDER BY caller_lsn, call_message_id"
        )
    };
}

const UNRESOLVED_ORPHANS: &str = orphan_history!("WHERE resolved_lsn IS NULL");
const NEW_COMPENSATIONS: &str = "SELECT call_message_id, callee_kind, callee_key, compensation_id, turn_id, caller_lsn \
     FROM orphans INDEXED BY pending_compensations LEFT JOIN remote_resolutions USING (call_message_id) \
     WHERE resolved_lsn IS NULL AND compensation_id IS NOT NULL AND caller_lsn > ?1 \
     UNION ALL \
     SELECT t.call_message_id, o.callee_kind, o.callee_key, o.compensation_id, NULL, t.caller_lsn \
     FROM timed_out_calls t CROSS JOIN orphans o USING (call_message_id) \
     WHERE t.released_lsn > t.caller_lsn AND t.released_lsn > ?1 AND t.caller_lsn <= ?1 \
     AND o.resolved_lsn IS NULL AND o.compensation_id IS NOT NULL \
     ORDER BY caller_lsn, call_message_id";

/// Deletes [`StateDb::compact`] runs under the store lock, and the probes
/// that decide whether the hourly pass must run them. Tests explain these,
/// so a scan cannot return unnoticed (#162, #196). The `trees` delete is the
/// exception: it scans, and runs only when a segment went (#981).
const COMPACT_TREES: &str = "DELETE FROM trees WHERE lsn < ?1";
const COMPACT_INGRESS: &str = "DELETE FROM ingress_keys WHERE logical_time_ms < ?1";
const COMPACT_DELIVERIES: &str =
    "DELETE FROM deliveries WHERE lsn < ?1 AND (from_mailbox OR outcome IS NOT NULL)";
const COMPACT_ORPHANS: &str = "DELETE FROM orphans WHERE resolved_lsn < ?1";
const INGRESS_BEFORE: &str = "SELECT 1 FROM ingress_keys WHERE logical_time_ms < ?1 LIMIT 1";
const DELIVERIES_BEFORE: &str =
    "SELECT 1 FROM deliveries WHERE lsn < ?1 AND (from_mailbox OR outcome IS NOT NULL) LIMIT 1";

/// Statements a `state.db` connection keeps prepared, more than the store
/// has. rusqlite's default of 16 is fewer than one apply and replay turn
/// use, so every `prepare_cached` missed and compiled its SQL again
/// (isolated replay ran at a fifth of its speed, #611).
const STATEMENT_CACHE: usize = 256;

/// A savepoint whose statements come from the statement cache. rusqlite's
/// `Savepoint` runs `SAVEPOINT` and `RELEASE` through `execute_batch`,
/// which compiles them again for every batch, and a replay applies one
/// batch per turn (#611). Rolls back when dropped without `commit`, as
/// rusqlite's does.
pub(crate) struct CachedSavepoint<'c> {
    conn: &'c Connection,
    open: bool,
}

impl<'c> CachedSavepoint<'c> {
    pub(crate) fn begin(conn: &'c Connection) -> Result<Self, StoreError> {
        conn.prepare_cached("SAVEPOINT kronik_batch")?.execute([])?;
        Ok(CachedSavepoint { conn, open: true })
    }

    pub(crate) fn commit(mut self) -> Result<(), StoreError> {
        self.conn
            .prepare_cached("RELEASE kronik_batch")?
            .execute([])?;
        self.open = false;
        Ok(())
    }
}

impl Drop for CachedSavepoint<'_> {
    fn drop(&mut self) {
        if self.open {
            for sql in ["ROLLBACK TO kronik_batch", "RELEASE kronik_batch"] {
                let _ = self
                    .conn
                    .prepare_cached(sql)
                    .and_then(|mut s| s.execute([]));
            }
        }
    }
}

impl std::ops::Deref for CachedSavepoint<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn
    }
}

impl StateDb {
    /// Prepares `conn` (WAL, NORMAL) and creates the schema.
    pub fn open(conn: Connection) -> Result<StateDb, StoreError> {
        // `journal_mode` returns a row; in-memory databases report "memory".
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        // H11: freed cells and pages are zeroed, so an erased row leaves no
        // copy in the file (the WAL is truncated after an erasure).
        conn.execute_batch(
            "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = OFF; PRAGMA secure_delete = ON;",
        )?;
        conn.execute_batch(SCHEMA)?;
        // Development builds after v0.5.0 indexed `trees` by LSN (#162). The
        // index was as large as the table, so every snapshot copied it, and
        // retention's delete was no faster with it; no release had it (#981).
        conn.execute_batch("DROP INDEX IF EXISTS trees_lsn;")?;
        conn.execute_batch(blobs::SCHEMA)?;
        blobs::migrate(&conn)?;
        // M8: `kv.sealed` says whether `value` is an encoded `Sealed`
        // (privacy mode) or the plain bytes; older databases gain it.
        let has_sealed: bool = conn.query_row(
            "SELECT count(*) > 0 FROM pragma_table_info('kv') WHERE name = 'sealed'",
            [],
            |r| r.get(0),
        )?;
        if !has_sealed {
            conn.execute_batch("ALTER TABLE kv ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0")?;
        }
        // #1070: a value another shard sent predates an erasure by its epoch;
        // older databases, all of one shard, gain the column.
        let has_epoch: bool = conn.query_row(
            "SELECT count(*) > 0 FROM pragma_table_info('erasures') WHERE name = 'epoch'",
            [],
            |r| r.get(0),
        )?;
        if !has_epoch {
            conn.execute_batch("ALTER TABLE erasures ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0")?;
        }
        // #1653: when a queued message was released, which orders it against
        // its receiver's overdue timers at start. Older databases gain it
        // NULL: their rows are ordered by the message's sent time.
        let has_released: bool = conn.query_row(
            "SELECT count(*) > 0 FROM pragma_table_info('mailbox') WHERE name = 'released_ms'",
            [],
            |r| r.get(0),
        )?;
        if !has_released {
            conn.execute_batch("ALTER TABLE mailbox ADD COLUMN released_ms INTEGER")?;
        }
        add_queued_subjects(&conn, false)?;
        sealables::index_effects(&conn, false)?;
        add_subject_columns(&conn)?;
        let has_from_mailbox: bool = conn.query_row(
            "SELECT count(*) > 0 FROM pragma_table_info('deliveries') WHERE name = 'from_mailbox'",
            [],
            |r| r.get(0),
        )?;
        if !has_from_mailbox {
            conn.execute_batch(
                "ALTER TABLE deliveries ADD COLUMN from_mailbox INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        ensure_subject_indexes(&conn)?;
        conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
        let db = StateDb {
            conn,
            snapshot_checkpoint: std::cell::Cell::new(None),
            sealer: std::sync::Arc::new(Sealer::plain()),
            bulk: false,
            trees_pending: Vec::new(),
            catchup_lsn: None,
            overlay: std::cell::Cell::new(false),
            shadow_deliveries: None,
            erased_early: Vec::new(),
        };
        if !db.file_path().is_empty() {
            // Actor history (`history`) on every node; in-memory replay
            // stores do not serve it. A bulk replay drops and rebuilds it.
            db.conn.execute_batch(
                "CREATE INDEX IF NOT EXISTS turn_index_actor ON turn_index (kind, key, lsn);",
            )?;
        }
        Ok(db)
    }

    /// A file `state.db` holding `blob`, for the shared-snapshot test.
    #[cfg(test)]
    pub fn write_blob_db(path: &std::path::Path, blob: &[u8]) -> Result<(), StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        }
        let db = StateDb::open(Connection::open(path)?)?;
        db.conn.execute(
            "INSERT INTO kv (kind, key, k, value, subject, lsn, sealed) \
             VALUES ('t', 'k', 'b', ?1, NULL, 1, 0)",
            [blob],
        )?;
        db.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    }

    /// The blob [`Self::write_blob_db`] stored.
    #[cfg(test)]
    pub fn blob_for_test(&self) -> Result<Vec<u8>, StoreError> {
        Ok(self.conn.query_row(
            "SELECT value FROM kv WHERE kind = 't' AND key = 'k' AND k = 'b'",
            [],
            |r| r.get(0),
        )?)
    }

    /// Reads a caller-owned consistent copy without initializing or migrating it.
    /// This does not certify its source coverage or consumer compatibility.
    pub fn read_only(conn: Connection) -> Result<StateDb, StoreError> {
        if !conn.is_readonly("main")? {
            return Err(corrupt("A state snapshot connection must be read-only"));
        }
        Ok(StateDb {
            conn,
            snapshot_checkpoint: std::cell::Cell::new(None),
            sealer: std::sync::Arc::new(Sealer::plain()),
            bulk: false,
            trees_pending: Vec::new(),
            catchup_lsn: None,
            overlay: std::cell::Cell::new(false),
            shadow_deliveries: None,
            erased_early: Vec::new(),
        })
    }

    fn stage_exists(&self) -> Result<bool, StoreError> {
        let n: i64 = self.conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'trees_stage'",
            [],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// The database file, empty for an in-memory database and for a shared
    /// snapshot cursor (`kcow…`), which has no durable file.
    fn file_path(&self) -> String {
        let path: String = self
            .conn
            .query_row(
                "SELECT file FROM pragma_database_list WHERE name = 'main'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        if path.is_empty() || path.starts_with("kcow") {
            String::new()
        } else {
            path
        }
    }

    /// Writes the bulk replay's applied LSN.
    fn load_turn_index(&mut self) -> Result<(), StoreError> {
        if let Some(lsn) = self.catchup_lsn.take() {
            self.conn
                .execute("UPDATE meta SET v = ?1 WHERE k = 'applied_lsn'", [i(lsn)])?;
        }
        Ok(())
    }

    /// Drops the scattered indexes a long startup replay would maintain row
    /// by row and turns journaling off (docs/perf.md). The live applier
    /// never enters this mode. A file-backed database first writes a
    /// durable marker beside itself; while it exists the file may be torn
    /// or partly applied, and the next start discards it and rebuilds it
    /// from the snapshot and the log ([`crate::snapshot::discard_interrupted_bulk_replay`]).
    pub fn begin_bulk_replay(&mut self) -> Result<(), StoreError> {
        if self.bulk {
            return Ok(());
        }
        let from = self.applied_lsn()?;
        let path = self.file_path();
        if !path.is_empty() {
            crate::snapshot::write_bulk_marker(std::path::Path::new(&path), from)?;
        }
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let _: String = self
            .conn
            .query_row("PRAGMA journal_mode = OFF", [], |r| r.get(0))?;
        self.conn.execute_batch(
            "PRAGMA synchronous = OFF;
             PRAGMA cache_size = -262144;
             PRAGMA temp_store = MEMORY;
             PRAGMA threads = 2;
             DROP INDEX IF EXISTS turn_index_actor;
             CREATE TABLE IF NOT EXISTS trees_stage (
               root TEXT NOT NULL, lsn INTEGER NOT NULL
             );",
        )?;
        self.catchup_lsn = Some(from);
        let _ = self.conn.cache_flush();
        self.bulk = true;
        Ok(())
    }

    /// Sorted bulk-load of staged `trees` rows, then the secondary index.
    pub fn end_bulk_replay(&mut self) -> Result<(), StoreError> {
        self.finish_bulk()?;
        self.bulk = false;
        Ok(())
    }

    /// Ends a bulk replay that failed: journaling back on, but neither the
    /// applied LSN of the catch-up rows nor the marker's removal is
    /// written. With journaling off, a failed batch may have left rows
    /// behind, so the next start must discard this file and rebuild it
    /// ([`crate::snapshot::discard_interrupted_bulk_replay`]).
    pub fn abort_bulk_replay(&mut self) -> Result<(), StoreError> {
        if !self.bulk {
            return Ok(());
        }
        self.bulk = false;
        self.catchup_lsn = None;
        self.trees_pending = Vec::new();
        if self.file_path().is_empty() {
            return Ok(());
        }
        self.restore_journal()
    }

    /// WAL and the live applier's settings again, after a bulk replay.
    fn restore_journal(&mut self) -> Result<(), StoreError> {
        let mut switched = false;
        for _ in 0..50 {
            match self
                .conn
                .query_row("PRAGMA journal_mode = WAL", [], |r| r.get::<_, String>(0))
            {
                Ok(mode) if mode.eq_ignore_ascii_case("wal") || mode == "memory" => {
                    switched = true;
                    break;
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        if !switched {
            return Err(corrupt("could not restore WAL after catch-up"));
        }
        self.conn
            .execute_batch("PRAGMA synchronous = NORMAL; PRAGMA cache_size = -2000;")?;
        Ok(())
    }

    fn finish_bulk(&mut self) -> Result<(), StoreError> {
        let path: String = self
            .conn
            .query_row(
                "SELECT file FROM pragma_database_list WHERE name = 'main'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        if path.is_empty() || path.starts_with("kcow") {
            // An in-memory replay store (kronik-fork's cursors, production
            // and continuous stores). Its journal is "off", so it takes the
            // `CatchupRows` path, which writes `time_hwm` and `segments`
            // like a file-backed store. The `trees` rows of simple turns are
            // dropped: fork code reads actors, kv, timers and configuration
            // from these stores, takes causal trees from the production
            // index, and times from the recording or the wall clock.
            self.trees_pending = Vec::new();
            self.load_turn_index()?;
            if self.stage_exists()? {
                self.conn.execute_batch(
                    "INSERT OR IGNORE INTO trees (root, lsn)
                     SELECT root, lsn FROM trees_stage ORDER BY root, lsn;
                     DROP TABLE trees_stage;",
                )?;
            }
            return Ok(());
        }
        self.conn.busy_timeout(std::time::Duration::from_secs(60))?;
        // Beside state.db, not in /dev/shm: that is often small (64 MiB in a
        // container) and the scratch holds every staged row.
        let trees_path = format!("{path}-trees");
        let trees = std::mem::take(&mut self.trees_pending);
        // A plain thread, not Env::spawn: a pure function of the staged
        // rows into a scratch database, joined before its result is read,
        // so the outcome does not depend on scheduling (ADR 0004's opt-out;
        // unreachable from kronik-sim, whose stores are in-memory).
        let trees_build = {
            let dst = trees_path.clone();
            #[allow(clippy::disallowed_methods)]
            std::thread::spawn(move || build_trees_db(&dst, trees))
        };
        self.load_turn_index()?;
        // `temp_store = FILE` lets the sorter spill runs and sort them on
        // `threads` workers; an in-memory sort is single-threaded and slower.
        self.conn.execute_batch(
            "PRAGMA cache_size = -1048576;
             PRAGMA temp_store = FILE;
             CREATE INDEX IF NOT EXISTS turn_index_actor ON turn_index (kind, key, lsn);",
        )?;
        trees_build
            .join()
            .map_err(|_| corrupt("trees build thread panicked"))??;
        if std::path::Path::new(&trees_path).exists() {
            let escaped = trees_path.replace('\'', "''");
            self.conn.execute_batch(&format!(
                "ATTACH '{escaped}' AS trees_build;
                 CREATE TABLE trees_new (
                   root TEXT NOT NULL, lsn INTEGER NOT NULL,
                   PRIMARY KEY (root, lsn)
                 ) WITHOUT ROWID;
                 -- The same table shape on both sides: SQLite copies the
                 -- rows without decoding them.
                 INSERT INTO trees_new SELECT * FROM trees_build.trees;
                 INSERT OR IGNORE INTO trees_new (root, lsn)
                 SELECT root, lsn FROM trees;
                 DROP TABLE trees;
                 ALTER TABLE trees_new RENAME TO trees;
                 DETACH trees_build;"
            ))?;
            let _ = std::fs::remove_file(&trees_path);
        }
        // Turns the normal path applied during the replay staged theirs.
        if self.stage_exists()? {
            self.conn.execute_batch(
                "INSERT OR IGNORE INTO trees (root, lsn) SELECT root, lsn FROM trees_stage;
                 DROP TABLE trees_stage;",
            )?;
        }
        let _ = self.conn.cache_flush();
        self.restore_journal()?;
        crate::snapshot::remove_bulk_marker(std::path::Path::new(&path))
    }

    fn meta(&self, k: &str) -> Result<u64, StoreError> {
        let v: i64 = self
            .conn
            .prepare_cached("SELECT v FROM meta WHERE k = ?1")?
            .query_row([k], |r| r.get(0))?;
        Ok(v as u64)
    }

    /// Starts an overlay: everything applied until `overlay_rollback` is
    /// discarded then (isolated replay, docs/design/m3-fork.md §3.3).
    pub fn overlay_begin(&self) -> Result<(), StoreError> {
        self.overlay.set(true);
        self.conn
            .prepare_cached("SAVEPOINT kronik_overlay")?
            .execute([])?;
        Ok(())
    }

    pub fn overlay_rollback(&self) -> Result<(), StoreError> {
        self.overlay.set(false);
        for sql in ["ROLLBACK TO kronik_overlay", "RELEASE kronik_overlay"] {
            self.conn.prepare_cached(sql)?.execute([])?;
        }
        Ok(())
    }

    /// BEGIN alone does not pin a WAL view. Read its LSN before releasing the writer.
    pub(crate) fn pin_snapshot(&self, lsn: Lsn) -> Result<Option<Connection>, StoreError> {
        let path = self.file_path();
        if path.is_empty() || !self.conn.is_autocommit() {
            return Ok(None);
        }
        let reader = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        reader.execute_batch("BEGIN")?;
        let pinned: i64 =
            reader.query_row("SELECT v FROM meta WHERE k = 'applied_lsn'", [], |r| {
                r.get(0)
            })?;
        if pinned as Lsn != lsn {
            return Err(StoreError::Busy(
                "the snapshot reader is not at the applied LSN".into(),
            ));
        }
        self.snapshot_checkpoint.set(Some(false));
        Ok(Some(reader))
    }

    pub(crate) fn finish_snapshot_read(&self) {
        if self.snapshot_checkpoint.take() == Some(true) {
            self.checkpoint();
        }
    }

    /// A consistent, compact copy of `state.db` at `path` (replaced):
    /// `VACUUM INTO` copies live rows only, never free pages (H11).
    pub fn backup_to(&self, path: &std::path::Path) -> Result<(), StoreError> {
        crate::snapshot::vacuum_into(&self.conn, path)
    }

    /// Truncates the WAL after an erasure (H11): with `secure_delete` the
    /// deleted rows are zeroed in their pages, and no older page copy
    /// stays in the WAL. Skipped in an overlay and in a bulk replay
    /// (journal off), where there is no WAL to clear.
    pub fn checkpoint(&self) {
        #[cfg(test)]
        assert!(
            !crate::apply_lock_held(),
            "state.db WAL checkpoint ran under the apply lock"
        );
        if !self.bulk && self.conn.is_autocommit() {
            if self.snapshot_checkpoint.get().is_some() {
                self.snapshot_checkpoint.set(Some(true));
            } else {
                checkpoint_truncate(&self.conn, "state.db");
            }
        }
    }

    /// The connection, for read-only whole-database work (state hash).
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn applied_lsn(&self) -> Result<Lsn, StoreError> {
        self.meta("applied_lsn")
    }

    pub fn time_hwm(&self) -> Result<u64, StoreError> {
        self.meta("time_hwm")
    }

    pub fn config_epoch(&self) -> Result<u64, StoreError> {
        self.meta("config_epoch")
    }

    /// Applies a batch of consecutive records in one transaction. Records at
    /// or below `applied_lsn` are skipped. SQL changes are applied to the
    /// actor databases by the caller before this runs.
    pub fn apply(&mut self, batch: &[Committed]) -> Result<(), StoreError> {
        self.apply_keeping(batch, &[], None)
    }

    /// [`Self::apply`], keeping the `sql_subjects` row of each (subject,
    /// actor) in `keep` whose actor delete has not committed. A crash then
    /// still finds the actor (#1277).
    pub(crate) fn apply_keeping(
        &mut self,
        batch: &[Committed],
        keep: &[(String, String)],
        plain: Option<PlainCounts>,
    ) -> Result<(), StoreError> {
        if self.bulk
            && let Some(mut rows) = CatchupRows::of(batch, self.catchup_applied()?)?
        {
            rows.plain = plain;
            return self.apply_rows(rows);
        }
        let mut applied = self.applied_lsn()?;
        let mut hwm = self.time_hwm()?;
        let epoch_before = self.config_epoch()?;
        let mut epoch = epoch_before;
        let mut shadow_deliveries = self.shadow_deliveries;
        let tx = CachedSavepoint::begin(&self.conn)?;
        // Per segment: the last LSN and logical time applied (retention).
        let mut segments: std::collections::BTreeMap<u64, (Lsn, u64)> = Default::default();
        // The engine that wrote the newest turn (m6-storage §7).
        let mut engine: Option<&str> = None;
        // A turn that begins and ends in this batch never needs `open_turns`
        // or `open_effects`: the insert and the delete would cancel. A turn
        // that began in an earlier batch has its rows there, and its record
        // deletes them (chaos at cc2cd52: startup cuts batches at segments
        // and every 131 072 records).
        let closed: std::collections::HashSet<&str> = if self.bulk {
            let begun: std::collections::HashSet<&str> = batch
                .iter()
                .filter_map(|c| match &c.record {
                    Record::TurnBegin(t) if c.lsn > applied => Some(t.execution_id.as_str()),
                    _ => None,
                })
                .collect();
            batch
                .iter()
                .filter_map(|c| match &c.record {
                    Record::TurnRecord(t) if begun.contains(t.execution_id.as_str()) => {
                        Some(t.execution_id.as_str())
                    }
                    _ => None,
                })
                .collect()
        } else {
            std::collections::HashSet::new()
        };
        for c in batch {
            if c.lsn <= applied {
                continue;
            }
            if c.lsn != applied + 1 && shadow_deliveries.is_none() {
                return Err(corrupt(format!(
                    "applier expected lsn {}, got {}",
                    applied + 1,
                    c.lsn
                )));
            }
            // The blob index (M26 §5.2): every reference, and the pins of
            // open turns and saved responses.
            let closed_here = match &c.record {
                Record::TurnBegin(t) => closed.contains(t.execution_id.as_str()),
                Record::EffectResult(e) => closed.contains(e.execution_id.as_str()),
                _ => false,
            };
            blobs::apply(&tx, c.lsn, &c.record, closed_here)?;
            match &c.record {
                Record::TurnRecord(t) => {
                    hwm = hwm.max(t.logical_time_ms);
                    engine = Some(&t.engine_version);
                    apply_turn(
                        &tx,
                        c,
                        t,
                        self.bulk,
                        closed.contains(t.execution_id.as_str()),
                        &self.sealer,
                    )?;
                }
                Record::TurnBegin(t) => {
                    hwm = hwm.max(t.logical_time_ms);
                    engine = Some(&t.engine_version);
                    if !closed.contains(t.execution_id.as_str()) {
                        let a = t
                            .actor
                            .as_ref()
                            .ok_or_else(|| corrupt("turn begin without actor"))?;
                        tx.prepare_cached(
                            "INSERT OR REPLACE INTO open_turns (execution_id, lsn, kind, key, segment, offset) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        )?
                        .execute(params![
                            t.execution_id,
                            i(c.lsn),
                            a.kind,
                            a.key,
                            i(c.pos.segment),
                            i(c.pos.offset)
                        ])?;
                    }
                }
                Record::EffectResult(e) => {
                    if !closed.contains(e.execution_id.as_str()) {
                        let rec = e
                            .effect
                            .as_ref()
                            .ok_or_else(|| corrupt("effect result without effect"))?;
                        tx.prepare_cached(
                            "INSERT OR REPLACE INTO open_effects \
                             (execution_id, ordinal, record, request_subject, response_subject) \
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                        )?
                        .execute(params![
                            e.execution_id, rec.ordinal, rec.encode_to_vec(),
                            sealables::plain_subject(rec.request.as_ref()),
                            sealables::plain_subject(rec.response.as_ref())
                        ])?;
                    }
                }
                Record::Deployment(d) => {
                    epoch = epoch.max(d.epoch);
                    apply_deployment(&tx, c.lsn, d)?;
                }
                Record::Grant(g) => {
                    epoch = epoch.max(g.epoch);
                    config_insert(&tx, c.lsn, g.epoch, &c.record)?;
                }
                Record::Limits(l) => {
                    epoch = epoch.max(l.epoch);
                    config_insert(&tx, c.lsn, l.epoch, &c.record)?;
                }
                Record::Policy(p) => {
                    epoch = epoch.max(p.epoch);
                    tx.prepare_cached(
                        "INSERT OR REPLACE INTO policies (epoch, lsn, record) VALUES (?1, ?2, ?3)",
                    )?
                    .execute(params![
                        i(p.epoch),
                        i(c.lsn),
                        p.encode_to_vec()
                    ])?;
                }
                Record::Approval(a) => {
                    tx.prepare_cached(
                        "INSERT OR REPLACE INTO approvals (lsn, proposal_id, record) VALUES (?1, ?2, ?3)",
                    )?
                    .execute(params![i(c.lsn), a.proposal_id, a.encode_to_vec()])?;
                }
                Record::PrivacyMode(p) => {
                    epoch = epoch.max(p.epoch);
                    config_insert(&tx, c.lsn, p.epoch, &c.record)?;
                }
                Record::ForeignActor(f) => {
                    epoch = epoch.max(f.epoch);
                    config_insert(&tx, c.lsn, f.epoch, &c.record)?;
                }
                Record::SimulatorConfig(m) => {
                    epoch = epoch.max(m.epoch);
                    config_insert(&tx, c.lsn, m.epoch, &c.record)?;
                }
                Record::SecretVersion(m) => {
                    c.record.validate().map_err(|e| corrupt(e.to_string()))?;
                    // In a cluster of several shards an active built-in
                    // version is a configuration epoch (M16, ADR 0178).
                    if secrets::apply_secret_version(&tx, m)? && m.epoch > 0 {
                        epoch = epoch.max(m.epoch);
                        config_insert(&tx, c.lsn, m.epoch, &c.record)?;
                    }
                }
                Record::SecretLink(m) => {
                    c.record.validate().map_err(|e| corrupt(e.to_string()))?;
                    if secrets::apply_secret_link(&tx, m, epoch)? {
                        epoch = m.epoch;
                        config_insert(&tx, c.lsn, m.epoch, &c.record)?;
                    }
                }
                Record::Erasure(e) => {
                    epoch = epoch.max(e.epoch);
                    // The erasure operation on state.db (§6.3): the
                    // subject's state values and saved responses and dead
                    // letters go with its keys; its queued bodies become
                    // tombstones.
                    // An actor whose delete committed before this apply is
                    // not kept: nothing else would drop it (#1562).
                    let kept: Vec<&str> = keep
                        .iter()
                        .filter(|(s, a)| {
                            *s == e.subject
                                && !self
                                    .erased_early
                                    .iter()
                                    .any(|(es, ea, l)| es == s && ea == a && *l == c.lsn)
                        })
                        .map(|(_, a)| a.as_str())
                        .collect();
                    erase_rows(&tx, &e.subject, e.key_version, Some(c.lsn), &kept)?;
                    // Its blobs are erased too; the node deletes their files
                    // (M26 §9.3).
                    blobs::erase_blobs(&tx, &e.subject, e.key_version, c.lsn)?;
                    tx.prepare_cached(
                        "INSERT OR REPLACE INTO erasures (subject, key_version, lsn, epoch) VALUES (?1, ?2, ?3, ?4)",
                    )?
                    .execute(rusqlite::params![
                        e.subject,
                        e.key_version,
                        c.lsn as i64,
                        i(e.epoch)
                    ])?;
                }
                Record::EngineUpgrade(u) => {
                    epoch = epoch.max(u.epoch);
                    engine = Some(&u.to_engine_version);
                }
                Record::AuditEvent(event) if event.operation.is_some() => {
                    control::apply_control_operation(&tx, c.lsn, event)?;
                }
                Record::AuditEvent(event) if kronik_proto::control::is_control_action(&event.action) => {
                    return Err(corrupt("control authority requires a typed audit operation"));
                }
                Record::BranchCreated(_)
                | Record::SnapshotMarker(_)
                | Record::GuardTriggered(_)
                // Ordinary free audit events do not publish control authority.
                | Record::AuditEvent(_)
                | Record::ClusterTerm(_)
                | Record::ClusterConfig(_)
                | Record::ClusterMeta(_) => {}
                Record::CallReceipt(r) => apply_call_receipt(&tx, i(c.lsn), r)?,
                Record::OutboxDelivered(o) => ack_outbox(&tx, c.lsn, o)?,
                Record::StateRebase(r) => match &r.part {
                    Some(RebasePart::Turn(_)) => {}
                    Some(RebasePart::Delivery(d)) => {
                        if let Some(count) = &mut shadow_deliveries {
                            apply_rebase_delivery(&tx, c.lsn, d)?;
                            *count += 1;
                        }
                    }
                    Some(RebasePart::Prepare(_)) => {
                        c.record.validate().map_err(|e| corrupt(e.to_string()))?;
                        if let Some(vote) = self.prepared_rebase()? {
                            if vote != *r {
                                return Err(corrupt("conflicting rebase prepare"));
                            }
                        } else {
                            tx.execute(
                                "INSERT INTO meta (k, v) VALUES ('prepared_rebase', ?1)",
                                [r.encode_to_vec()],
                            )?;
                        }
                    }
                    Some(RebasePart::Abort(true)) => {
                        if self.prepared_rebase()?.is_some_and(|p| p.rebase_id == r.rebase_id) {
                            tx.execute("DELETE FROM meta WHERE k = 'prepared_rebase'", [])?;
                        }
                    }
                    Some(RebasePart::Switch(_)) => {
                        return Err(corrupt(format!(
                            "the StateRebase switch at lsn {} needs its shadow",
                            c.lsn
                        )));
                    }
                    _ => return Err(corrupt("invalid StateRebase part")),
                },
            }
            applied = c.lsn;
            segments.insert(c.pos.segment, (c.lsn, hwm));
        }
        for (start, (last_lsn, last_time)) in segments {
            tx.prepare_cached(
                "INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (start) DO UPDATE SET last_lsn = excluded.last_lsn, \
                 last_time_ms = excluded.last_time_ms",
            )?
            .execute(params![i(start), i(last_lsn), i(last_time)])?;
        }
        if let Some(counts) = plain {
            counts.write(&tx, applied)?;
        }
        {
            let mut st = tx.prepare_cached("UPDATE meta SET v = ?2 WHERE k = ?1")?;
            st.execute(params!["applied_lsn", i(applied)])?;
            st.execute(params!["time_hwm", i(hwm)])?;
            if epoch != epoch_before {
                st.execute(params!["config_epoch", i(epoch)])?;
            }
        }
        if let Some(e) = engine.filter(|e| !e.is_empty()) {
            tx.prepare_cached("INSERT OR REPLACE INTO meta (k, v) VALUES ('engine_version', ?1)")?
                .execute([e])?;
        }
        tx.commit()?;
        self.shadow_deliveries = shadow_deliveries;
        self.erased_early.retain(|(_, _, lsn)| *lsn > applied);
        if self.bulk {
            // A bulk window mixes this path with the counter-style
            // catch-up path, which advances `catchup_lsn`. This path
            // advances the `applied_lsn` meta itself, so it must move
            // `catchup_lsn` along too: `end_bulk_replay` writes
            // `catchup_lsn` back as `applied_lsn`, and a stale value would
            // rewind the meta to where the window started.
            self.catchup_lsn = Some(self.catchup_lsn.map_or(applied, |c| c.max(applied)));
        }
        Ok(())
    }
    /// What an `Erasure` of `subject` through `key_version` does to
    /// state.db (its kv values, ingress keys and dead letters deleted, saved
    /// call outcomes and queued timer and message bodies tombstoned),
    /// outside a record: a rebase shadow after its staged turns (M13), and
    /// a fork's continuous replay at the erasure's place. `lsn` is that
    /// place: a dead letter's blob keeps counting against its sender until
    /// the sender's next turn, as an `Erasure` record does (ADR 0119).
    /// `keep`: actors ("kind/key") that stay in `sql_subjects` for the
    /// subject because their delete waits for an open turn, so a stop
    /// still finds them.
    pub fn erase_subject_rows(
        &self,
        subject: &str,
        key_version: u32,
        lsn: Lsn,
        keep: &[String],
    ) -> Result<(), StoreError> {
        let keep: Vec<&str> = keep.iter().map(String::as_str).collect();
        erase_rows(&self.conn, subject, key_version, Some(lsn), &keep)?;
        blobs::erase_blobs(&self.conn, subject, key_version, lsn)?;
        Ok(())
    }

    /// The LSN of the newest `Erasure` applied.
    pub fn last_erasure_lsn(&self) -> Result<Option<Lsn>, StoreError> {
        let v: Option<i64> = self
            .conn
            .query_row("SELECT max(lsn) FROM erasures", [], |r| r.get(0))?;
        Ok(v.map(|v| v as Lsn))
    }

    /// A rebase shadow applies only its turns, deliveries and erasures.
    pub(crate) fn begin_rebase_shadow(&mut self) {
        self.shadow_deliveries = Some(0);
    }

    /// The local vote, until a matching abort or switch is applied.
    pub fn prepared_rebase(&self) -> Result<Option<pb::StateRebase>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT v FROM meta WHERE k = 'prepared_rebase'")?;
        let mut rows = st.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let bytes = row
            .get_ref(0)?
            .as_blob()
            .map_err(|e| corrupt(format!("prepared rebase in state.db: {e}")))?;
        let vote: pb::StateRebase = decode(bytes, "prepared rebase")?;
        if !matches!(vote.part, Some(RebasePart::Prepare(_))) {
            return Err(corrupt("invalid prepared rebase in state.db"));
        }
        Ok(Some(vote))
    }

    /// Only a cluster switch fences deliveries. A pre-cluster switch on
    /// shard zero must not make it disagree with the other senders.
    pub fn rebase_epoch(&self) -> Result<u64, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT v FROM meta WHERE k = 'rebase_epoch'")?
            .query_row([], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0) as u64)
    }

    /// The newest StateRebase switch: (its LSN, its base LSN).
    pub fn last_rebase(&self) -> Result<Option<(Lsn, Lsn)>, StoreError> {
        let get = |k: &str| -> Result<Option<i64>, StoreError> {
            Ok(self
                .conn
                .query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
                .optional()?)
        };
        Ok(match (get("rebase_lsn")?, get("rebase_base")?) {
            (Some(r), Some(b)) => Some((r as Lsn, b as Lsn)),
            _ => None,
        })
    }

    /// The actors with a turn in `turn_index` in `(base, before)`. After a
    /// switch at `before` with base `base` these are the actors it replaced:
    /// its rebased turns are in `turn_index` too.
    pub fn turn_actors(&self, base: Lsn, before: Lsn) -> Result<Vec<(String, String)>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT DISTINCT kind, key FROM turn_index WHERE lsn > ?1 AND lsn < ?2")?;
        let rows = st.query_map(params![i(base), i(before)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The actors a switch replaces (docs/design/m13-rebase.md section 3):
    /// main's turns in `(base, before)`, and the shadow's actors written
    /// after `base`.
    pub fn rebase_actors(
        &self,
        shadow: &StateDb,
        base: Lsn,
        before: Lsn,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let mut out: std::collections::BTreeSet<_> =
            self.turn_actors(base, before)?.into_iter().collect();
        let mut st = shadow
            .conn
            .prepare("SELECT kind, key FROM actors WHERE last_lsn > ?1")?;
        let rows = st.query_map([i(base)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for r in rows {
            out.insert(r?);
        }
        Ok(out.into_iter().collect())
    }

    pub(crate) fn check_switch(
        &self,
        c: &Committed,
        sw: &pb::RebaseSwitch,
        shadow: &StateDb,
    ) -> Result<(), StoreError> {
        if shadow.shadow_deliveries.unwrap_or(0) != sw.deliveries {
            return Err(corrupt(
                "the rebase shadow has not applied the named deliveries",
            ));
        }
        if let Some(vote) = self.prepared_rebase()?
            && (c.record.rebase_switch().map(|(id, _)| id) != Some(vote.rebase_id.as_str())
                || !matches!(&vote.part, Some(RebasePart::Prepare(p)) if p == sw))
        {
            return Err(corrupt("rebase switch does not match the prepared vote"));
        }
        Ok(())
    }

    /// Applies a StateRebase switch at `c` with `shadow` (ADR 0017): the
    /// affected actors' rows (with their connections), the mailbox,
    /// deliveries, dead letters and
    /// orphans become the shadow's, the rebased turns join `turn_index`, and
    /// the switch's deployment is recorded; in one transaction with
    /// `applied_lsn`.
    pub fn apply_switch(
        &mut self,
        c: &Committed,
        sw: &pb::RebaseSwitch,
        shadow: &StateDb,
        actors: &[(String, String)],
    ) -> Result<(), StoreError> {
        let applied = self.applied_lsn()?;
        if c.lsn <= applied {
            return Ok(());
        }
        if c.lsn != applied + 1 {
            return Err(corrupt(format!(
                "applier expected lsn {}, got {}",
                applied + 1,
                c.lsn
            )));
        }
        self.check_switch(c, sw, shadow)?;
        let deployment = sw
            .deployment
            .as_ref()
            .ok_or_else(|| corrupt("a StateRebase switch without deployment"))?;
        let hwm = self.time_hwm()?.max(shadow.time_hwm()?);
        let base = i(sw.base_lsn);
        let tx = self.conn.savepoint()?;
        tx.execute("DELETE FROM meta WHERE k = 'prepared_rebase'", [])?;
        for (kind, key) in actors {
            // M24: the connections the rebased actors hold, and held, are
            // the shadow's.
            for table in [
                "actors",
                "kv",
                "timers",
                "connections",
                "connection_history",
                "sql_subjects",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE kind = ?1 AND key = ?2"),
                    params![kind, key],
                )?;
                copy_rows(
                    &shadow.conn,
                    &tx,
                    table,
                    "kind = ?1 AND key = ?2",
                    params![kind, key],
                )?;
            }
        }
        // The held compensations of timed-out calls (#30) go with the
        // mailbox they are held in.
        for table in [
            "mailbox",
            "dead_letters",
            "connection_dead_letters",
            "orphans",
            "timed_out_calls",
            "waiting_callees",
            "remote_outcomes",
            "remote_resolutions",
        ] {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
            copy_rows(&shadow.conn, &tx, table, "1", [])?;
        }
        tx.execute("DELETE FROM deliveries WHERE lsn > ?1", [base])?;
        copy_rows(&shadow.conn, &tx, "deliveries", "lsn > ?1", [base])?;
        copy_rows(
            &shadow.conn,
            &tx,
            "turn_index",
            "lsn BETWEEN ?1 AND ?2",
            params![i(sw.first_turn_lsn), i(sw.last_turn_lsn)],
        )?;
        blobs::apply_switch(&shadow.conn, &tx, actors, base)?;
        apply_deployment(&tx, c.lsn, deployment)?;
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'plain_lsn' AND v = ?2",
            params![i(c.lsn), i(applied)],
        )?;
        {
            let mut st = tx.prepare_cached("INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)")?;
            st.execute(params!["applied_lsn", i(c.lsn)])?;
            st.execute(params!["time_hwm", i(hwm)])?;
            st.execute(params!["config_epoch", i(deployment.epoch)])?;
            st.execute(params!["rebase_lsn", i(c.lsn)])?;
            st.execute(params!["rebase_base", base])?;
            if !deployment.verified_shards.is_empty() {
                st.execute(params!["rebase_epoch", i(deployment.epoch)])?;
            }
        }
        tx.prepare_cached(
            "INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (?1, ?2, ?3) \
             ON CONFLICT (start) DO UPDATE SET last_lsn = excluded.last_lsn, \
             last_time_ms = excluded.last_time_ms",
        )?
        .execute(params![i(c.pos.segment), i(c.lsn), i(hwm)])?;
        tx.commit()?;
        if self.bulk {
            self.catchup_lsn = Some(self.catchup_lsn.map_or(c.lsn, |l| l.max(c.lsn)));
        }
        Ok(())
    }

    /// The LSN a bulk replay has applied: the catch-up rows of an in-memory
    /// database reach `applied_lsn` only at the end.
    fn catchup_applied(&self) -> Result<Lsn, StoreError> {
        let db_lsn = self.applied_lsn()?;
        Ok(self.catchup_lsn.unwrap_or(db_lsn).max(db_lsn))
    }

    /// The recorded engine version, or `None` before one is recorded. A batch
    /// whose newest turn or engine upgrade has an empty version leaves it unchanged.
    pub fn engine_version(&self) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT v FROM meta WHERE k = 'engine_version'")?
            .query_row([], |r| r.get(0))
            .optional()?)
    }

    pub fn kv_get(&self, kind: &str, key: &str, k: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT value FROM kv WHERE kind = ?1 AND key = ?2 AND k = ?3")?
            .query_row([kind, key, k], |r| r.get(0))
            .optional()?)
    }

    /// One state value for a guest's read: a plain value without its subject
    /// (the guest doesn't see it, so off mode reads what it read before
    /// M8), a sealed one with the subject that names its key.
    pub fn kv_get_for_guest(
        &self,
        kind: &str,
        key: &str,
        k: &str,
    ) -> Result<Option<pb::Sealable>, StoreError> {
        let row: Option<(Vec<u8>, Option<String>, bool)> = self
            .conn
            .prepare_cached(
                "SELECT value, CASE WHEN sealed THEN subject END, sealed FROM kv \
                 WHERE kind = ?1 AND key = ?2 AND k = ?3",
            )?
            .query_row([kind, key, k], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        row.map(|(v, s, sealed)| sealable_of(v, s, sealed))
            .transpose()
    }

    /// One state value with the LSN of the record that wrote it (a fork
    /// tells a value its base snapshot holds from one its replay wrote).
    pub fn kv_get_written(
        &self,
        kind: &str,
        key: &str,
        k: &str,
    ) -> Result<Option<(pb::Sealable, Lsn)>, StoreError> {
        let row: Option<(Vec<u8>, Option<String>, bool, i64)> = self
            .conn
            .prepare_cached(
                "SELECT value, subject, sealed, lsn FROM kv WHERE kind = ?1 AND key = ?2 AND k = ?3",
            )?
            .query_row([kind, key, k], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        row.map(|(v, s, sealed, lsn)| Ok((sealable_of(v, s, sealed)?, lsn as Lsn)))
            .transpose()
    }

    /// The keys that start with `prefix`, in order. It stops at the first key
    /// that takes the list past `max_keys` keys or `max_bytes` bytes of keys,
    /// and returns that key too: the caller holds at most one key more than
    /// its cap, and can tell that the prefix matches more (#1315).
    pub fn kv_keys(
        &self,
        kind: &str,
        key: &str,
        prefix: &str,
        max_keys: usize,
        max_bytes: usize,
    ) -> Result<Vec<String>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT k FROM kv WHERE kind = ?1 AND key = ?2 AND k >= ?3 ORDER BY k",
        )?;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for k in st.query_map([kind, key, prefix], |r| r.get::<_, String>(0))? {
            let k = k?;
            if !k.starts_with(prefix) {
                break;
            }
            bytes = bytes.saturating_add(k.len());
            out.push(k);
            if out.len() > max_keys || bytes > max_bytes {
                break;
            }
        }
        Ok(out)
    }

    pub fn kv_list(&self, kind: &str, key: &str) -> Result<Vec<KvRow>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT k, value, subject, lsn, sealed FROM kv WHERE kind = ?1 AND key = ?2 ORDER BY k",
        )?;
        let rows = st.query_map([kind, key], |r| {
            Ok(KvRow {
                k: r.get(0)?,
                value: r.get(1)?,
                subject: r.get(2)?,
                lsn: r.get::<_, i64>(3)? as u64,
                sealed: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn actor(&self, kind: &str, key: &str) -> Result<Option<ActorRow>, StoreError> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT kind, key, schema_version, first_lsn, last_lsn, turns, sql \
                 FROM actors WHERE kind = ?1 AND key = ?2",
            )?
            .query_row([kind, key], actor_row)
            .optional()?)
    }

    /// Actors in (kind, key) order after `after`, optionally of one kind.
    pub fn actors(
        &self,
        kind: Option<&str>,
        after: Option<(&str, &str)>,
        limit: usize,
    ) -> Result<Vec<ActorRow>, StoreError> {
        let (after_kind, after_key) = after.unwrap_or_default();
        let (sql, kind, key) = match kind {
            None => (ACTORS_AFTER, after_kind, after_key),
            Some(k) if k < after_kind => return Ok(Vec::new()),
            Some(k) if k == after_kind => (ACTORS_OF_KIND, k, after_key),
            Some(k) => (ACTORS_OF_KIND, k, ""),
        };
        let mut st = self.conn.prepare_cached(sql)?;
        let rows = st.query_map(params![kind, key, limit as i64], actor_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The actor's turns, newest first, below `before`.
    pub fn history(
        &self,
        kind: &str,
        key: &str,
        before: Option<Lsn>,
        limit: usize,
    ) -> Result<Vec<TurnRef>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT lsn, segment, offset FROM turn_index \
             WHERE kind = ?1 AND key = ?2 AND lsn < ?3 ORDER BY lsn DESC LIMIT ?4",
        )?;
        let rows = st.query_map(
            params![
                kind,
                key,
                i(before.unwrap_or(i64::MAX as u64)),
                limit as i64
            ],
            turn_ref,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn turn(&self, lsn: Lsn) -> Result<Option<TurnRef>, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT lsn, segment, offset FROM turn_index WHERE lsn = ?1")?
            .query_row([i(lsn)], turn_ref)
            .optional()?)
    }
    /// Applied turns in `first..=last`.
    pub fn turn_count(&self, first: Lsn, last: Lsn) -> Result<u64, StoreError> {
        let n: i64 = self
            .conn
            .prepare_cached("SELECT COUNT(*) FROM turn_index WHERE lsn >= ?1 AND lsn <= ?2")?
            .query_row([i(first), i(last)], |row| row.get(0))?;
        u64::try_from(n).map_err(|_| corrupt("a negative turn count"))
    }

    /// An open `TurnBegin` at exactly `lsn`, if that begin has not closed.
    pub fn open_turn(&self, lsn: Lsn) -> Result<Option<TurnRef>, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT lsn, segment, offset FROM open_turns WHERE lsn = ?1")?
            .query_row([i(lsn)], turn_ref)
            .optional()?)
    }

    /// The newest turn at or below `at_most`: a completed turn, or an open
    /// one (a `TurnBegin` not yet closed).
    pub fn latest_turn_at(&self, at_most: Lsn) -> Result<Option<TurnRef>, StoreError> {
        // An LSN is one record, so it is in one of the two tables only.
        Ok(self
            .conn
            .prepare_cached(
                "SELECT lsn, segment, offset FROM turn_index WHERE lsn <= ?1 \
                 UNION ALL \
                 SELECT lsn, segment, offset FROM open_turns WHERE lsn <= ?1 \
                 ORDER BY lsn DESC LIMIT 1",
            )?
            .query_row([i(at_most)], turn_ref)
            .optional()?)
    }

    /// The oldest turn strictly after `after`: a completed turn, or an open one.
    pub fn earliest_turn_after(&self, after: Lsn) -> Result<Option<TurnRef>, StoreError> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT lsn, segment, offset FROM turn_index WHERE lsn > ?1 \
                 UNION ALL \
                 SELECT lsn, segment, offset FROM open_turns WHERE lsn > ?1 \
                 ORDER BY lsn ASC LIMIT 1",
            )?
            .query_row([i(after)], turn_ref)
            .optional()?)
    }

    pub fn has_actor_turn_before(&self, before: Lsn) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM actors WHERE first_lsn < ?1)",
            [i(before)],
            |r| r.get(0),
        )?)
    }

    pub fn collect_pending_roots(
        &self,
        roots: &mut std::collections::BTreeSet<String>,
        pending: impl Fn(&str) -> bool,
    ) -> Result<(), StoreError> {
        let mut st = self.conn.prepare(
            "SELECT causal, message_id FROM mailbox UNION ALL SELECT causal, NULL FROM timers",
        )?;
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            if let Some(id) = row
                .get_ref(1)?
                .as_str_or_null()
                .map_err(|e| corrupt(format!("mailbox id in state.db: {e}")))?
                && !pending(id)
            {
                continue;
            }
            let bytes = row
                .get_ref(0)?
                .as_blob()
                .map_err(|e| corrupt(format!("pending causal key in state.db: {e}")))?;
            let key: pb::CausalKey = decode(bytes, "pending causal key")?;
            if key.root.is_empty() {
                return Err(corrupt("empty pending causal root"));
            }
            roots.insert(key.root);
        }
        Ok(())
    }

    /// Every pending message, ordered by the record that released it.
    /// A compensation held for a timed-out call waits until the callee
    /// commits (#30), then follows that turn's own messages (#1745).
    pub fn mailbox(&self) -> Result<Vec<MailboxRow>, StoreError> {
        let mut out = Vec::new();
        self.scan_mailbox(
            &mut MailboxCursor::default(),
            usize::MAX,
            |_| true,
            |row| {
                out.push(row);
                true
            },
        )?;
        Ok(out)
    }

    /// Recover the local queues in one pass. Only records without a release
    /// time need their input, for the sender's logical time (#1653).
    pub fn mailbox_entries(
        &self,
        mut include: impl FnMut(&kronik_core::ids::ActorRef) -> bool,
    ) -> Result<Vec<MailboxEntry>, StoreError> {
        let mut out = Vec::new();
        self.visit_mailbox(
            &mut MailboxCursor::default(),
            usize::MAX,
            true,
            |to, row| {
                if include(&to) {
                    let released_ms = match row.get::<_, Option<i64>>(5)? {
                        Some(ms) => ms as u64,
                        None => {
                            let bytes = mailbox_blob(row, 6)?;
                            match decode::<pb::Input>(bytes, "mailbox input")?.kind {
                                Some(pb::input::Kind::Message(m)) => m.sent_logical_time_ms,
                                _ => 0,
                            }
                        }
                    };
                    out.push(MailboxEntry {
                        message_id: row.get(0)?,
                        to,
                        released_ms,
                    });
                }
                Ok(true)
            },
        )?;
        Ok(out)
    }

    /// Visits up to `limit` headers after `cursor`, loading only selected
    /// messages. A row `take` declines starts the next page. Returns true
    /// at the end of the mailbox as it stands now.
    pub fn scan_mailbox(
        &self,
        cursor: &mut MailboxCursor,
        limit: usize,
        mut include: impl FnMut(&kronik_core::ids::ActorRef) -> bool,
        mut take: impl FnMut(MailboxRow) -> bool,
    ) -> Result<bool, StoreError> {
        self.visit_mailbox(cursor, limit, false, |to, row| {
            Ok(!include(&to) || take(self.mailbox_message(&row.get::<_, String>(0)?)?))
        })
    }

    fn visit_mailbox(
        &self,
        cursor: &mut MailboxCursor,
        limit: usize,
        release_times: bool,
        mut visit: impl FnMut(
            kronik_core::ids::ActorRef,
            &rusqlite::Row<'_>,
        ) -> Result<bool, StoreError>,
    ) -> Result<bool, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT message_id, to_kind, to_key, lsn AS release_lsn, ordinal AS release_ordinal, \
                    CASE WHEN ?4 THEN released_ms END, \
                    CASE WHEN ?4 AND released_ms IS NULL THEN input END \
             FROM mailbox WHERE (lsn, ordinal) > (?1, ?2) AND NOT EXISTS ( \
                 SELECT 1 FROM timed_out_calls WHERE compensation_id = mailbox.message_id \
                 AND released_lsn IS NOT caller_lsn) \
             UNION ALL \
             SELECT m.message_id, m.to_kind, m.to_key, t.released_lsn, ?3, \
                    CASE WHEN ?4 THEN m.released_ms END, \
                    CASE WHEN ?4 AND m.released_ms IS NULL THEN m.input END \
             FROM timed_out_calls t JOIN mailbox m ON m.message_id = t.compensation_id \
             WHERE t.released_lsn > t.caller_lsn AND t.released_lsn >= ?1 + (?2 = ?3) \
             ORDER BY release_lsn, release_ordinal",
        )?;
        let mut rows = st.query(params![cursor.lsn, cursor.ordinal, i64::MAX, release_times])?;
        for _ in 0..limit {
            let Some(r) = rows.next()? else {
                return Ok(true);
            };
            let to = kronik_core::ids::ActorRef {
                kind: r.get(1)?,
                key: r.get(2)?,
            };
            if !visit(to, r)? {
                return Ok(false);
            }
            cursor.lsn = r.get(3)?;
            cursor.ordinal = r.get(4)?;
        }
        Ok(false)
    }

    /// Loads a pending message by id, including for a delivery retry.
    pub fn mailbox_message(&self, id: &str) -> Result<MailboxRow, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT message_id, to_kind, to_key, input, causal, lsn, released_ms \
             FROM mailbox WHERE message_id = ?1",
        )?;
        let mut rows = st.query([id])?;
        mailbox_row(rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?)
    }

    /// The compensation of the timed-out call `call_message_id` that the
    /// record at `lsn` released for delivery (#30): the caller's failed turn
    /// when the callee's had committed before it, else the callee's turn.
    /// The node that applied `lsn` delivers it, once.
    pub fn released_compensation(
        &self,
        call_message_id: &str,
        lsn: Lsn,
    ) -> Result<Option<MailboxRow>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT m.message_id, m.to_kind, m.to_key, m.input, m.causal, m.lsn, m.released_ms \
             FROM timed_out_calls t JOIN mailbox m ON m.message_id = t.compensation_id \
             WHERE t.call_message_id = ?1 AND t.released_lsn = ?2",
        )?;
        let mut rows = st.query(params![call_message_id, i(lsn)])?;
        rows.next()?.map(mailbox_row).transpose()
    }

    /// Apply the remote half of a fork call to the caller's overlay. Only
    /// the destination records a delivery; the caller owns the hold and orphan.
    pub fn finish_fork_call(
        &mut self,
        input: &pb::MessageInput,
        actor: &pb::ActorRef,
        committed: bool,
    ) -> Result<(), StoreError> {
        let lsn = i(self.applied_lsn()?);
        let tx = self.conn.savepoint()?;
        finish_fork_call(&tx, lsn, input, actor, committed)?;
        tx.commit()?;
        Ok(())
    }

    /// The timed-out calls of failed callers still waiting for their
    /// callee's turn (#30), in the order of their callers' records: their
    /// compensations, if any, are held.
    pub fn waiting_timed_out_calls(&self) -> Result<Vec<WaitingCall>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT call_message_id, caller_kind, caller_key, caller_lsn, kind, key \
             FROM timed_out_calls LEFT JOIN waiting_callees USING (call_message_id) \
             WHERE released_lsn IS NULL ORDER BY caller_lsn, call_message_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(WaitingCall {
                call_message_id: r.get(0)?,
                caller: kronik_core::ids::ActorRef {
                    kind: r.get(1)?,
                    key: r.get(2)?,
                },
                caller_lsn: r.get::<_, i64>(3)? as Lsn,
                callee: match r.get(4)? {
                    Some(kind) => Some(kronik_core::ids::ActorRef {
                        kind,
                        key: r.get(5)?,
                    }),
                    None => None,
                },
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The turn that consumed `message_id`, if any.
    pub fn delivery(&self, message_id: &str) -> Result<Option<Lsn>, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT lsn FROM deliveries WHERE message_id = ?1")?
            .query_row([message_id], |r| r.get::<_, i64>(0))
            .optional()?
            .map(|v| v as u64))
    }

    pub fn ingress(
        &self,
        kind: &str,
        key: &str,
        idem_key: &str,
    ) -> Result<Option<IngressRow>, StoreError> {
        let row = self
            .conn
            .prepare_cached(
                "SELECT request_hash, lsn, logical_time_ms, outcome FROM ingress_keys \
                 WHERE kind = ?1 AND key = ?2 AND idem_key IN (?3, ?4) ORDER BY lsn DESC LIMIT 1",
            )?
            .query_row(
                params![
                    kind,
                    key,
                    idem_key,
                    credential_index(&self.sealer, idem_key)
                ],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(request_hash, lsn, t, outcome)| {
            Ok(IngressRow {
                request_hash,
                lsn: lsn as u64,
                logical_time_ms: t as u64,
                outcome: decode(&outcome, "ingress outcome")?,
            })
        })
        .transpose()
    }

    pub fn dead_letters(&self, after: Lsn, limit: usize) -> Result<Vec<DeadLetterRow>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT lsn, kind, key, input, error_code, message, resent_as FROM dead_letters \
             WHERE lsn > ?1 ORDER BY lsn LIMIT ?2",
        )?;
        let rows = st.query_map(params![i(after), limit as i64], dead_letter_raw)?;
        rows.map(|r| dead_letter(r?)).collect()
    }

    pub fn dead_letter(&self, lsn: Lsn) -> Result<Option<DeadLetterRow>, StoreError> {
        let raw = self
            .conn
            .prepare_cached(
                "SELECT lsn, kind, key, input, error_code, message, resent_as FROM dead_letters \
                 WHERE lsn = ?1",
            )?
            .query_row([i(lsn)], dead_letter_raw)
            .optional()?;
        raw.map(dead_letter).transpose()
    }

    pub fn deployments(&self) -> Result<Vec<(Lsn, pb::Deployment)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT lsn, record FROM deployments ORDER BY epoch")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (lsn, bytes) = row?;
            out.push((lsn as u64, decode(&bytes, "deployment")?));
        }
        Ok(out)
    }

    pub fn kinds(&self) -> Result<Vec<KindRow>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT version, epoch, lsn FROM kinds ORDER BY kind")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (v, epoch, lsn) = row?;
            out.push(KindRow {
                version: decode(&v, "kind version")?,
                epoch: epoch as u64,
                lsn: lsn as u64,
            });
        }
        Ok(out)
    }

    /// The LSN of the record that made configuration epoch `epoch`: a
    /// `Deployment`, `Policy`, `Erasure` or configuration record.
    pub fn epoch_lsn(&self, epoch: u64) -> Result<Option<Lsn>, StoreError> {
        let lsn: Option<i64> = self.conn.query_row(
            "SELECT max(lsn) FROM (SELECT lsn FROM deployments WHERE epoch = ?1 \
             UNION ALL SELECT lsn FROM config_records WHERE epoch = ?1 \
             UNION ALL SELECT lsn FROM policies WHERE epoch = ?1 \
             UNION ALL SELECT lsn FROM erasures WHERE epoch = ?1)",
            [i(epoch)],
            |r| r.get(0),
        )?;
        Ok(lsn.map(|l| l as Lsn))
    }

    /// Grant, Limits, PrivacyMode, ForeignActor, SimulatorConfig and
    /// SecretLink records, and the SecretVersion records that are epochs,
    /// with their LSN, in log order.
    pub fn config_records(&self) -> Result<Vec<(Lsn, Record)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT lsn, kind, record FROM config_records ORDER BY lsn")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as Lsn,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (lsn, kind, bytes) = row?;
            out.push((
                lsn,
                Record::decode(kind as u8, &bytes)
                    .map_err(|e| corrupt(format!("config record in state.db: {e}")))?,
            ));
        }
        Ok(out)
    }

    /// Records for rebuilding `ConfigHistory`, including deployments, in LSN order.
    pub fn config_history(&self) -> Result<Vec<(Lsn, Record)>, StoreError> {
        let mut records = self.config_records()?;
        records.extend(
            self.deployments()?
                .into_iter()
                .map(|(lsn, deployment)| (lsn, Record::Deployment(deployment))),
        );
        records.sort_by_key(|(lsn, _)| *lsn);
        Ok(records)
    }

    /// The policy in force: the `Policy` record with the highest epoch.
    pub fn policy(&self) -> Result<Option<(Lsn, pb::Policy)>, StoreError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .prepare_cached("SELECT lsn, record FROM policies ORDER BY epoch DESC LIMIT 1")?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        row.map(|(lsn, b)| {
            pb::Policy::decode(b.as_slice())
                .map(|p| (lsn as u64, p))
                .map_err(|e| corrupt(format!("policy record in state.db: {e}")))
        })
        .transpose()
    }

    /// Applied segments: (start LSN, last LSN, last logical time), by start.
    pub fn segments(&self) -> Result<Vec<(Lsn, Lsn, u64)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT start, last_lsn, last_time_ms FROM segments ORDER BY start")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as Lsn,
                r.get::<_, i64>(1)? as Lsn,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Whether an ingress key is older than `before_ms`. `ingress_keys_time`
    /// makes this a search, not a scan (#162).
    pub fn has_ingress_before(&self, before_ms: u64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached(INGRESS_BEFORE)?
            .query_row([i(before_ms)], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Deletes the saved ingress responses older than `ttl_ms` before the
    /// state's time high-water mark, as compaction does, and the pins of
    /// their blobs (#1563). That delete is not a log record: a rebuild from
    /// the log inserts the rows and pins again, and the node runs this after
    /// it, and before it copies a snapshot. At one applied LSN the mark is
    /// fixed, so the result is the same however often it runs.
    pub fn expire_ingress(&mut self, ttl_ms: u64) -> Result<(), StoreError> {
        self.expire_ingress_before(self.time_hwm()?.saturating_sub(ttl_ms))
    }

    pub(crate) fn expire_ingress_before(&mut self, before: u64) -> Result<(), StoreError> {
        if !self.has_ingress_before(before)? {
            return Ok(());
        }
        let tx = self.conn.savepoint()?;
        tx.execute(COMPACT_INGRESS, params![i(before)])?;
        blobs::prune_orphan_pins(&tx, blobs::source::INGRESS_KEY, None)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether a local receipt or saved call outcome is below `before`.
    /// The partial index excludes receipts another shard can still retry.
    pub fn has_deliveries_before(&self, before: Lsn) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached(DELIVERIES_BEFORE)?
            .query_row([i(before)], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Compaction (m6-storage §5): forgets index rows of LSNs below
    /// `first_lsn` (their segments are gone), ingress keys older than
    /// `ingress_before_ms`, local receipts and saved call outcomes below the
    /// history floor, and orphans resolved below it (#2054). A message that
    /// did not consume a local mailbox row keeps its receipt (#2259).
    /// A delivery an open turn began before stays, so a re-run can still
    /// find the saved answer (ADR 0120, ADR 0157). The deletes search (#162, #196),
    /// except the one of `trees`, which runs only when a `segments` row goes.
    /// `trees` is ordered by its random root, so a time range is scattered
    /// over the whole table either way; an index on its LSN was as large as
    /// the table and made the delete no faster (#981). A row a crash leaves
    /// below `first_lsn` goes with the next segment and meanwhile joins no
    /// `turn_index` row, so `tree` does not return it.
    pub fn compact(&mut self, first_lsn: Lsn, ingress_before_ms: u64) -> Result<(), StoreError> {
        let deliveries_before = self.delivery_delete_before(first_lsn)?;
        let tx = self.conn.savepoint()?;
        tx.execute("DELETE FROM plain_log WHERE segment < ?1", [i(first_lsn)])?;
        tx.execute(
            "DELETE FROM turn_index WHERE lsn < ?1",
            params![i(first_lsn)],
        )?;
        let segments_went = tx.execute(
            "DELETE FROM segments WHERE last_lsn < ?1",
            params![i(first_lsn)],
        )? > 0;
        if segments_went {
            tx.execute(COMPACT_TREES, params![i(first_lsn)])?;
        }
        // M24: closed connections whose close is below the retention base
        // (ADR 0114, amended); turns never read them, so this changes no
        // turn's outcome, and the live `connections` stay.
        tx.execute(
            "DELETE FROM connection_history WHERE closed_lsn < ?1",
            params![i(first_lsn)],
        )?;
        tx.execute(COMPACT_INGRESS, params![i(ingress_before_ms)])?;
        tx.execute(COMPACT_DELIVERIES, params![i(deliveries_before)])?;
        tx.execute(COMPACT_ORPHANS, params![i(first_lsn)])?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes the orphans resolved below `first_lsn`, the log's first LSN,
    /// as compaction does. That delete is not a log record: a snapshot
    /// copied before its pass compacted, or a crash between a segment's
    /// delete and the compaction, leaves them, so the node runs this at
    /// start, after the replay (#2054).
    pub fn expire_orphans(&self, first_lsn: Lsn) -> Result<(), StoreError> {
        self.conn
            .prepare_cached(COMPACT_ORPHANS)?
            .execute(params![i(first_lsn)])?;
        Ok(())
    }

    /// `deliveries` rows with `lsn` strictly below this are past the history
    /// floor and no open turn began before them (ADR 0120 pin 5).
    fn delivery_delete_before(&self, floor: Lsn) -> Result<Lsn, StoreError> {
        let earliest: Option<i64> =
            self.conn
                .query_row("SELECT min(lsn) FROM open_turns", [], |r| r.get(0))?;
        Ok(match earliest {
            Some(lsn) if (lsn as u64) < floor => (lsn as u64).saturating_add(1),
            _ => floor,
        })
    }

    /// At most `limit` turns of a causal tree (root id) on one side of
    /// `lsn`, nearest first: below it newest first, above it oldest first.
    /// The query walks the tree's own rows from `lsn`, so its cost is that
    /// of the rows it returns, not of the tree (#2052).
    pub fn tree_beside(
        &self,
        root: &str,
        lsn: Lsn,
        above: bool,
        limit: usize,
    ) -> Result<Vec<TurnRef>, StoreError> {
        let mut st = self.conn.prepare_cached(if above {
            "SELECT t.lsn, t.segment, t.offset FROM trees r CROSS JOIN turn_index t \
             ON t.lsn = r.lsn WHERE r.root = ?1 AND r.lsn > ?2 ORDER BY r.lsn LIMIT ?3"
        } else {
            "SELECT t.lsn, t.segment, t.offset FROM trees r CROSS JOIN turn_index t \
             ON t.lsn = r.lsn WHERE r.root = ?1 AND r.lsn < ?2 ORDER BY r.lsn DESC LIMIT ?3"
        })?;
        let rows = st.query_map(params![root, i(lsn), limit as i64], turn_ref)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The `limit` oldest turns of actor `kind`/`key` in a causal tree
    /// (root id).
    pub fn tree_first_of(
        &self,
        root: &str,
        kind: &str,
        key: &str,
        limit: usize,
    ) -> Result<Vec<TurnRef>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT t.lsn, t.segment, t.offset FROM trees r CROSS JOIN turn_index t \
             ON t.lsn = r.lsn WHERE r.root = ?1 AND t.kind = ?2 AND t.key = ?3 \
             ORDER BY r.lsn LIMIT ?4",
        )?;
        let rows = st.query_map(params![root, kind, key, limit as i64], turn_ref)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The approvals (and approval requests) of a proposal, in log order.
    pub fn approvals(&self, proposal_id: &str) -> Result<Vec<(Lsn, pb::Approval)>, StoreError> {
        self.approvals_after(proposal_id, 0)
    }

    /// Approvals and requests of this proposal strictly after `after`, in log order.
    pub fn approvals_after(
        &self,
        proposal_id: &str,
        after: Lsn,
    ) -> Result<Vec<(Lsn, pb::Approval)>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT lsn, record FROM approvals WHERE proposal_id = ?1 AND lsn > ?2 ORDER BY lsn",
        )?;
        let rows = st.query_map(params![proposal_id, i(after)], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (lsn, b) = row?;
            out.push((
                lsn as u64,
                pb::Approval::decode(b.as_slice())
                    .map_err(|e| corrupt(format!("approval record in state.db: {e}")))?,
            ));
        }
        Ok(out)
    }

    /// Every subject with an applied `Erasure` record and the highest key
    /// version it erased (docs/design/m8-privacy.md §6.1: recovery compares
    /// this with the keystore's erasures).
    pub fn erasures(&self) -> Result<Vec<(String, u32)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT subject, key_version FROM erasures")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Every subject with an applied `Erasure` record: the last key version
    /// it erased, the record's LSN and its epoch (0 before the epoch was
    /// kept). A value of the subject recorded at a lower LSN, or sent by
    /// another shard that had not applied the epoch, predates the erasure
    /// (docs/design/m8-privacy.md §6.8).
    pub fn erasure_records(&self) -> Result<Vec<(String, u32, Lsn, u64)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT subject, key_version, lsn, epoch FROM erasures")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, i64>(2)? as Lsn,
                r.get::<_, i64>(3)? as u64,
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The earliest applied erasure's LSN, if any. `pick_base` will not go
    /// back past it (docs/design/m8-privacy.md §6.6).
    pub fn erasure_floor(&self) -> Result<Option<Lsn>, StoreError> {
        let min: Option<i64> = self
            .conn
            .query_row("SELECT min(lsn) FROM erasures", [], |r| r.get(0))?;
        Ok(min.map(|v| v as u64))
    }

    /// After a segment rewrite (docs/design/m8-privacy.md §8): the new
    /// offsets of that segment's records, and the rows its rewritten turns
    /// (`turns`, by LSN; a rebased turn of a `StateRebase` record too) still
    /// own, in one transaction: `kv` values, queued timer and message bodies
    /// (`timers`, `mailbox`), saved ingress and call responses, dead-letter
    /// inputs, including a failed connection frame or close. A row is
    /// updated only when its `lsn` is still the turn's, so a later write is
    /// left; rows an erasure deleted or tombstoned stay so.
    /// `effects`: the rewritten effect results (execution id, effect), whose
    /// copies in `open_effects` a turn still open would hand to its guest
    /// on a re-run.
    pub fn fix_reseal(
        &mut self,
        segment: Lsn,
        offsets: &[(Lsn, u64)],
        turns: &[(Lsn, pb::TurnRecord)],
        effects: &[(String, pb::EffectRecord)],
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM plain_log WHERE segment = ?1", [i(segment)])?;
        for (execution_id, effect) in effects {
            sealables::update_effect(&tx, execution_id, effect.ordinal, effect)?;
        }
        for (lsn, offset) in offsets {
            tx.execute(
                "UPDATE turn_index SET offset = ?1 WHERE lsn = ?2 AND segment = ?3",
                params![*offset as i64, *lsn as i64, segment as i64],
            )?;
            tx.execute(
                "UPDATE open_turns SET offset = ?1 WHERE lsn = ?2 AND segment = ?3",
                params![*offset as i64, *lsn as i64, segment as i64],
            )?;
        }
        for (lsn, t) in turns {
            let lsn = i(*lsn);
            let Some(actor) = &t.actor else { continue };
            for w in t.writes.iter().filter(|w| w.op == pb::StateOp::Set as i32) {
                let Some(v) = &w.value else { continue };
                let (bytes, sealed) = match &v.value {
                    Some(pb::sealable::Value::Plain(b)) => (b.clone(), false),
                    Some(pb::sealable::Value::Sealed(s)) => (s.encode_to_vec(), true),
                    None => continue,
                };
                tx.execute(
                    "UPDATE kv SET value = ?1, subject = ?2, sealed = ?3 \
                     WHERE kind = ?4 AND key = ?5 AND k = ?6 AND lsn = ?7",
                    params![bytes, v.subject, sealed, actor.kind, actor.key, w.key, lsn],
                )?;
            }
            // Queued work the turn left: the bodies its pending timers and
            // undelivered messages carry, rebuilt the way `apply_turn` wrote
            // them, so a timer that fires after an erasure meets the sealed
            // (or tombstoned) body and fails with SUBJECT_ERASED (issue #31).
            if let (Some(outcome), Some(parent)) = (&t.outcome, &t.causal_key) {
                if outcome.kind == pb::OutcomeKind::Committed as i32 {
                    for op in &t.timers {
                        let Some(msg) = op.msg.as_ref() else { continue };
                        if op.kind != pb::TimerOpKind::Schedule as i32 {
                            continue;
                        }
                        tx.execute(
                            "UPDATE timers SET msg = ?1, subject = ?6 \
                             WHERE kind = ?2 AND key = ?3 AND timer_id = ?4 AND lsn = ?5",
                            params![
                                msg.encode_to_vec(),
                                actor.kind,
                                actor.key,
                                op.timer_id as i64,
                                lsn,
                                message_subject(msg)
                            ],
                        )?;
                    }
                    for m in &t.messages {
                        let input = message_input(
                            pb::MessageSource::Actor,
                            actor,
                            m,
                            t.logical_time_ms,
                            "",
                        );
                        tx.execute(
                            "UPDATE mailbox SET input = ?1, subject = ?4 \
                             WHERE message_id = ?2 AND lsn = ?3",
                            params![
                                input.encode_to_vec(),
                                m.message_id,
                                lsn,
                                input_subject(&input)
                            ],
                        )?;
                    }
                } else {
                    for m in &t.compensations {
                        let compensates = kronik_core::causal::message_id(parent, m.ordinal);
                        let input = message_input(
                            pb::MessageSource::Compensation,
                            actor,
                            m,
                            t.logical_time_ms,
                            &compensates,
                        );
                        tx.execute(
                            "UPDATE mailbox SET input = ?1, subject = ?4 \
                             WHERE message_id = ?2 AND lsn = ?3",
                            params![
                                input.encode_to_vec(),
                                m.message_id,
                                lsn,
                                input_subject(&input)
                            ],
                        )?;
                    }
                }
            }
            let (Some(input), Some(outcome)) = (&t.input, &t.outcome) else {
                continue;
            };
            match &input.kind {
                Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Call as i32 => {
                    tx.execute(
                        "UPDATE deliveries SET outcome = ?1 \
                         WHERE message_id = ?2 AND lsn = ?3 AND subject IS NOT NULL",
                        params![outcome.encode_to_vec(), m.message_id, lsn],
                    )?;
                }
                Some(
                    pb::input::Kind::Message(_)
                    | pb::input::Kind::Timer(_)
                    | pb::input::Kind::Connection(_),
                ) => {
                    tx.execute(
                        "UPDATE dead_letters SET input = ?1 WHERE lsn = ?2",
                        params![input.encode_to_vec(), lsn],
                    )?;
                }
                Some(pb::input::Kind::Http(h)) => {
                    let Some(key) = self
                        .sealer
                        .ingress_key(h)
                        .map_err(|e| corrupt(e.to_string()))?
                    else {
                        continue;
                    };
                    tx.execute(
                        "UPDATE ingress_keys SET outcome = ?1 \
                         WHERE kind = ?2 AND key = ?3 AND idem_key IN (?4, ?6) AND lsn = ?5",
                        params![
                            outcome.encode_to_vec(),
                            actor.kind,
                            actor.key,
                            key,
                            lsn,
                            credential_index(&self.sealer, &key)
                        ],
                    )?;
                }
                _ => {}
            }
        }
        tx.commit()?;
        // The plain copies are gone from the pages; clear the WAL's too.
        self.checkpoint();
        Ok(())
    }

    /// (epoch, lsn) of every Grant, Limits and ForeignActor record.
    pub fn config_record_lsns(&self) -> Result<Vec<(u64, u64)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT epoch, lsn FROM config_records ORDER BY lsn")?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// `TurnBegin`s without a turn record, in log order.
    pub fn open_turns(&self) -> Result<Vec<OpenTurn>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT execution_id, lsn, kind, key, segment, offset FROM open_turns ORDER BY lsn",
        )?;
        let rows = st.query_map([], |r| {
            Ok(OpenTurn {
                execution_id: r.get(0)?,
                lsn: r.get::<_, i64>(1)? as u64,
                actor: kronik_core::ids::ActorRef {
                    kind: r.get(2)?,
                    key: r.get(3)?,
                },
                pos: Position {
                    segment: r.get::<_, i64>(4)? as u64,
                    offset: r.get::<_, i64>(5)? as u64,
                },
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The recorded effect results of an open turn, by ordinal.
    pub fn open_effects(&self, execution_id: &str) -> Result<Vec<pb::EffectRecord>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT record FROM open_effects WHERE execution_id = ?1 ORDER BY ordinal",
        )?;
        let rows = st.query_map([execution_id], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode(&row?, "open effect")?);
        }
        Ok(out)
    }

    /// How many starts the re-run of the open turn `execution_id` has ended
    /// with `UNAVAILABLE`.
    ///
    /// It is bookkeeping for the start bound, not materialized state: a
    /// `state.db` rebuilt from the log starts at zero, and the `meta` table
    /// keeps it out of the state hash. Keys are per branch, so a fork's copy
    /// of `state.db` does not spend its parent's starts.
    pub fn rerun_unavailable_starts(
        &self,
        branch: &str,
        execution_id: &str,
    ) -> Result<u32, StoreError> {
        let row: Option<i64> = self
            .conn
            .prepare_cached("SELECT v FROM meta WHERE k = ?1")?
            .query_row([rerun_unavailable_key(branch, execution_id)], |r| r.get(0))
            .optional()?;
        Ok(row.unwrap_or(0).clamp(0, i64::from(u32::MAX)) as u32)
    }

    /// Counts this start's exhausted `UNAVAILABLE` re-run of the open turn
    /// `execution_id` and returns how many starts have now ended that way.
    pub fn note_rerun_unavailable(
        &self,
        branch: &str,
        execution_id: &str,
    ) -> Result<u32, StoreError> {
        self.conn
            .prepare_cached(
                "INSERT INTO meta (k, v) VALUES (?1, 1) \
                 ON CONFLICT(k) DO UPDATE SET v = v + 1",
            )?
            .execute([rerun_unavailable_key(branch, execution_id)])?;
        self.rerun_unavailable_starts(branch, execution_id)
    }

    /// Drops the start count of an open turn that ended (committed or failed).
    pub fn clear_rerun_unavailable(
        &self,
        branch: &str,
        execution_id: &str,
    ) -> Result<(), StoreError> {
        self.conn
            .prepare_cached("DELETE FROM meta WHERE k = ?1")?
            .execute([rerun_unavailable_key(branch, execution_id)])?;
        Ok(())
    }

    /// Drops this branch's start counts of turns that are no longer open
    /// (the turn ended after its count was written, or its last process
    /// stopped before the cleanup ran). Called once at a start.
    pub fn clear_stale_rerun_unavailable(&self, branch: &str) -> Result<(), StoreError> {
        let prefix = format!("rerun-unavailable:{branch}:");
        let open: std::collections::HashSet<String> = self
            .open_turns()?
            .into_iter()
            .map(|turn| turn.execution_id)
            .collect();
        // `substr`, not `LIKE`: a branch name is not a pattern.
        let mut st = self
            .conn
            .prepare("SELECT k FROM meta WHERE substr(k, 1, ?1) = ?2")?;
        let keys: Vec<String> = st
            .query_map(
                params![
                    i64::try_from(prefix.len()).unwrap_or(i64::MAX),
                    prefix.as_str()
                ],
                |r| r.get(0),
            )?
            .collect::<Result<_, _>>()?;
        drop(st);
        let mut del = self.conn.prepare_cached("DELETE FROM meta WHERE k = ?1")?;
        for key in keys {
            if key
                .strip_prefix(&prefix)
                .is_none_or(|execution_id| !open.contains(execution_id))
            {
                del.execute([key])?;
            }
        }
        Ok(())
    }

    /// An incoming call's durable decision, independent of the saved reply's lifetime.
    pub fn remote_outcome(
        &self,
        id: &str,
        compensation: bool,
    ) -> Result<Option<(Lsn, CallState)>, StoreError> {
        let row: Option<(i64, i32)> = self.conn.prepare_cached(
            "SELECT lsn, state FROM remote_outcomes WHERE call_message_id = ?1 AND compensation = ?2",
        )?.query_row(params![id, compensation], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        row.map(|(lsn, state)| {
            Ok((
                lsn as Lsn,
                CallState::try_from(state).map_err(|_| corrupt("unknown remote outcome"))?,
            ))
        })
        .transpose()
    }

    /// Older snapshots have only deliveries and the dead letter resend chain.
    pub fn probe_call(
        &self,
        id: &str,
        compensation: &str,
    ) -> Result<Option<(Lsn, CallState)>, StoreError> {
        if let Some(result) = self.remote_outcome(id, !compensation.is_empty())? {
            return Ok(Some(result));
        }
        if compensation.is_empty() {
            return Ok(self.call_outcome(id)?.map(|(lsn, o)| {
                (
                    lsn,
                    if call_outcome_committed(&o) {
                        CallState::Committed
                    } else {
                        CallState::Failed
                    },
                )
            }));
        }
        let Some(mut lsn) = self.delivery(compensation)? else {
            return Ok(None);
        };
        let mut next = self
            .conn
            .prepare_cached("SELECT resent_as FROM dead_letters WHERE lsn = ?1")?;
        loop {
            match next
                .query_row([i(lsn)], |r| r.get::<_, Option<i64>>(0))
                .optional()?
            {
                None => return Ok(Some((lsn, CallState::Compensated))),
                Some(None) => return Ok(Some((lsn, CallState::DeadLetter))),
                Some(Some(n)) if n > i(lsn) => lsn = n as Lsn,
                _ => return Err(corrupt("invalid compensation resend chain")),
            }
        }
    }

    /// The saved outcome of the call turn that consumed `message_id`.
    pub fn call_outcome(&self, message_id: &str) -> Result<Option<(Lsn, pb::Outcome)>, StoreError> {
        let row = self
            .conn
            .prepare_cached("SELECT lsn, outcome FROM deliveries WHERE message_id = ?1")?
            .query_row([message_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .optional()?;
        match row {
            Some((lsn, Some(bytes))) => Ok(Some((lsn as u64, decode(&bytes, "call outcome")?))),
            _ => Ok(None),
        }
    }

    pub fn timer_pending(&self, kind: &str, key: &str, id: u64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM timers WHERE kind = ?1 AND key = ?2 AND timer_id = ?3")?
            .query_row(params![kind, key, id as i64], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Whether `id` is still the schedule that was fired at `due_ms`.
    /// A cancel, or a later schedule of the same id, is not.
    pub fn timer_pending_at(
        &self,
        kind: &str,
        key: &str,
        id: u64,
        due_ms: u64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT 1 FROM timers WHERE kind = ?1 AND key = ?2 AND timer_id = ?3 AND due_ms = ?4",
            )?
            .query_row(params![kind, key, id as i64, i(due_ms)], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// The message, causal key and scheduling LSN if this schedule is still pending.
    pub fn timer_at(
        &self,
        kind: &str,
        key: &str,
        id: u64,
        due_ms: u64,
    ) -> Result<Option<(pb::Message, pb::CausalKey, Lsn)>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT msg, causal, lsn FROM timers \
             WHERE kind = ?1 AND key = ?2 AND timer_id = ?3 AND due_ms = ?4",
        )?;
        let mut rows = st.query(params![kind, key, id as i64, i(due_ms)])?;
        rows.next()?.map(timer_payload).transpose()
    }

    /// Visits pending timers in deadline order without loading their payloads.
    /// Returns the number of timers visited.
    pub fn scan_timer_deadlines(
        &self,
        mut visit: impl FnMut(kronik_core::ids::ActorRef, u64, u64),
    ) -> Result<usize, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT kind, key, timer_id, due_ms FROM timers ORDER BY due_ms, kind, key, timer_id",
        )?;
        let mut rows = st.query([])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let actor = kronik_core::ids::ActorRef {
                kind: row.get(0)?,
                key: row.get(1)?,
            };
            let id = row.get::<_, i64>(2)? as u64;
            let due_ms = row.get::<_, i64>(3)? as u64;
            visit(actor, id, due_ms);
            count += 1;
        }
        Ok(count)
    }

    /// Pending timers, earliest first; of one actor when given.
    pub fn timers(&self, actor: Option<(&str, &str)>) -> Result<Vec<TimerRow>, StoreError> {
        let mut st;
        let mut rows = match actor {
            None | Some(("", _)) => {
                st = self.conn.prepare_cached(
                    "SELECT msg, causal, lsn, kind, key, timer_id, due_ms FROM timers \
                     ORDER BY due_ms, kind, key, timer_id",
                )?;
                st.query([])?
            }
            Some((kind, key)) => {
                st = self.conn.prepare_cached(ACTOR_TIMERS)?;
                st.query([kind, key])?
            }
        };
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let (msg, causal_key, lsn) = timer_payload(row)?;
            out.push(TimerRow {
                actor: kronik_core::ids::ActorRef {
                    kind: row.get(3)?,
                    key: row.get(4)?,
                },
                timer_id: row.get::<_, i64>(5)? as u64,
                due_ms: row.get::<_, i64>(6)? as u64,
                msg,
                causal_key,
                lsn,
            });
        }
        Ok(out)
    }

    /// Orphaned changes; only unresolved ones unless `all`.
    pub fn orphans(&self, all: bool) -> Result<Vec<OrphanRow>, StoreError> {
        let mut st = self.conn.prepare_cached(if all {
            orphan_history!("")
        } else {
            UNRESOLVED_ORPHANS
        })?;
        let rows = st.query_map([], |r| {
            Ok(OrphanRow {
                call_message_id: r.get(0)?,
                callee: kronik_core::ids::ActorRef {
                    kind: r.get(1)?,
                    key: r.get(2)?,
                },
                callee_turn: r.get(3)?,
                caller: kronik_core::ids::ActorRef {
                    kind: r.get(4)?,
                    key: r.get(5)?,
                },
                caller_lsn: r.get::<_, i64>(6)? as u64,
                compensation_id: r.get(7)?,
                resolved_lsn: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                remote_attempt: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Visits unresolved compensations released after `through`, including
    /// late decisions for older callers. Returns the new applied position.
    pub fn scan_compensations(
        &self,
        through: Lsn,
        mut visit: impl FnMut(kronik_core::ids::ActorRef, String, String, Option<String>),
    ) -> Result<Lsn, StoreError> {
        let mut st = self.conn.prepare_cached(NEW_COMPENSATIONS)?;
        let mut rows = st.query([i(through)])?;
        while let Some(row) = rows.next()? {
            let callee = kronik_core::ids::ActorRef {
                kind: row.get(1)?,
                key: row.get(2)?,
            };
            visit(callee, row.get(0)?, row.get(3)?, row.get(4)?);
        }
        self.applied_lsn()
    }

    /// Actors with SQL state ("kind/key").
    pub fn sql_actors(&self) -> Result<Vec<String>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT kind, key FROM actors WHERE sql = 1 ORDER BY kind, key")?;
        let rows = st.query_map([], |r| {
            Ok(format!(
                "{}/{}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// `actor`'s queued deletes of `subject` committed, the last at `lsn`:
    /// the actor ("kind/key") leaves `sql_subjects` for that subject. If
    /// this database has not applied that erasure yet, the erasure drops
    /// the actor instead, after any turn of its batch indexed it again
    /// (#1562).
    pub(crate) fn forget_sql_subject(
        &mut self,
        subject: &str,
        actor: &str,
        lsn: Lsn,
    ) -> Result<(), StoreError> {
        if self.applied_lsn()? < lsn {
            self.erased_early
                .push((subject.to_owned(), actor.to_owned(), lsn));
            return Ok(());
        }
        self.conn
            .prepare_cached(SQL_SUBJECT_FORGET)?
            .execute(params![subject, actor])?;
        Ok(())
    }

    /// Actors recorded as having rows of `subject` ("kind/key"). A search
    /// on `sql_subjects`, not a scan of every SQL actor (#196).
    pub(crate) fn sql_actors_for_subject(&self, subject: &str) -> Result<Vec<String>, StoreError> {
        let mut st = self.conn.prepare_cached(SQL_SUBJECT_ACTORS)?;
        let rows = st.query_map([subject], |r| {
            Ok(format!(
                "{}/{}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// `(kind, key)` of every SQL actor, for the one-time subject backfill.
    pub(crate) fn sql_actor_refs(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT kind, key FROM actors WHERE sql = 1 ORDER BY kind, key")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Sets `subject` on the queued timers and mailbox rows that have none,
    /// from their bodies: rows that a release without the column queued
    /// after this one had filled it (#1005).
    pub(crate) fn refill_queued_subjects(&self) -> Result<(), StoreError> {
        sealables::index_effects(&self.conn, true)?;
        add_queued_subjects(&self.conn, true)
    }

    pub(crate) fn sql_subjects_ready(&self) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM meta WHERE k = 'sql_subjects'")?
            .query_row([], |_| Ok(()))
            .optional()?
            .is_some())
    }

    pub(crate) fn mark_sql_subjects_ready(&self) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('sql_subjects', 1)",
            [],
        )?;
        Ok(())
    }

    pub(crate) fn note_actor_subjects(
        &self,
        kind: &str,
        key: &str,
        subjects: &[String],
    ) -> Result<(), StoreError> {
        let mut st = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO sql_subjects (subject, kind, key) VALUES (?1, ?2, ?3)",
        )?;
        for subject in subjects {
            st.execute(params![subject, kind, key])?;
        }
        Ok(())
    }

    /// Whether any turn of `kind` exists (a deploy over history needs
    /// verification).
    pub fn kind_has_history(&self, kind: &str) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM actors WHERE kind = ?1 LIMIT 1")?
            .query_row([kind], |_| Ok(()))
            .optional()?
            .is_some())
    }
}

fn timer_payload(row: &rusqlite::Row<'_>) -> Result<(pb::Message, pb::CausalKey, Lsn), StoreError> {
    let blob = |col| {
        row.get_ref(col)?
            .as_blob()
            .map_err(|e| corrupt(format!("timer in state.db: {e}")))
    };
    Ok((
        decode(blob(0)?, "timer message")?,
        decode(blob(1)?, "timer causal key")?,
        row.get::<_, i64>(2)? as Lsn,
    ))
}

fn actor_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ActorRow> {
    Ok(ActorRow {
        kind: r.get(0)?,
        key: r.get(1)?,
        schema_version: r.get::<_, i64>(2)? as u32,
        first_lsn: r.get::<_, i64>(3)? as u64,
        last_lsn: r.get::<_, i64>(4)? as u64,
        turns: r.get::<_, i64>(5)? as u64,
        sql: r.get::<_, i64>(6)? != 0,
    })
}

fn turn_ref(r: &rusqlite::Row<'_>) -> rusqlite::Result<TurnRef> {
    Ok(TurnRef {
        lsn: r.get::<_, i64>(0)? as u64,
        pos: Position {
            segment: r.get::<_, i64>(1)? as u64,
            offset: r.get::<_, i64>(2)? as u64,
        },
    })
}

type DeadLetterRaw = (i64, String, String, Vec<u8>, String, String, Option<i64>);

fn dead_letter_raw(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeadLetterRaw> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn dead_letter(raw: DeadLetterRaw) -> Result<DeadLetterRow, StoreError> {
    let (lsn, kind, key, input, error_code, message, resent_as) = raw;
    Ok(DeadLetterRow {
        lsn: lsn as u64,
        actor: kronik_core::ids::ActorRef { kind, key },
        input: decode(&input, "dead letter input")?,
        error_code,
        message,
        resent_as: resent_as.map(|v| v as u64),
    })
}

/// Actors that have written a subject's SQL rows. Erasure opens these,
/// not every SQL actor (#196). A later delete of the rows leaves the
/// entry: opening an actor that no longer has the subject deletes nothing.
fn note_sql_subjects(
    tx: &Connection,
    kind: &str,
    key: &str,
    t: &pb::TurnRecord,
) -> Result<(), StoreError> {
    for change in &t.sql_changes {
        let Some(subject) = change
            .changeset
            .as_ref()
            .and_then(crate::sql::changeset_subject)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        tx.prepare_cached(
            "INSERT OR IGNORE INTO sql_subjects (subject, kind, key) VALUES (?1, ?2, ?3)",
        )?
        .execute(params![subject, kind, key])?;
    }
    Ok(())
}

fn apply_turn(
    tx: &Connection,
    c: &Committed,
    t: &pb::TurnRecord,
    bulk: bool,
    skip_open: bool,
    sealer: &Sealer,
) -> Result<(), StoreError> {
    let lsn = i(c.lsn);
    let actor = t
        .actor
        .as_ref()
        .ok_or_else(|| corrupt("turn record without actor"))?;
    let (kind, key) = (actor.kind.as_str(), actor.key.as_str());
    let outcome = t
        .outcome
        .as_ref()
        .ok_or_else(|| corrupt("turn record without outcome"))?;
    let committed = outcome.kind == pb::OutcomeKind::Committed as i32;
    let has_sql = !t.sql_changes.is_empty() || !t.sql_schema.is_empty();

    tx.prepare_cached(
        "INSERT INTO actors (kind, key, schema_version, first_lsn, last_lsn, turns, sql) \
         VALUES (?1, ?2, ?3, ?4, ?4, 1, ?5) \
         ON CONFLICT (kind, key) DO UPDATE SET \
           schema_version = CASE WHEN ?6 THEN excluded.schema_version ELSE schema_version END, \
           last_lsn = excluded.last_lsn, turns = turns + 1, sql = max(sql, excluded.sql)",
    )?
    .execute(params![
        kind,
        key,
        if committed { t.schema_version } else { 0 },
        lsn,
        committed && has_sql,
        committed
    ])?;
    if committed {
        note_sql_subjects(tx, kind, key, t)?;
    }
    blobs::settle_charges(tx, kind, key, lsn)?;
    tx.prepare_cached(
        "INSERT INTO turn_index (lsn, kind, key, segment, offset, outcome) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        lsn,
        kind,
        key,
        i(c.pos.segment),
        i(c.pos.offset),
        outcome.kind
    ])?;
    if let Some(k) = &t.causal_key {
        if bulk {
            tx.prepare_cached("INSERT INTO trees_stage (root, lsn) VALUES (?1, ?2)")?
                .execute(params![k.root, lsn])?;
        } else {
            tx.prepare_cached("INSERT OR IGNORE INTO trees (root, lsn) VALUES (?1, ?2)")?
                .execute(params![k.root, lsn])?;
        }
    }

    if committed {
        apply_committed_turn(tx, lsn, kind, key, actor, t)?;
    } else {
        apply_failed_turn(tx, lsn, kind, key, actor, t)?;
    }

    apply_turn_input(tx, lsn, actor, t, outcome, committed, sealer)?;
    if !skip_open {
        tx.prepare_cached("DELETE FROM open_turns WHERE execution_id = ?1")?
            .execute([&t.execution_id])?;
        tx.prepare_cached("DELETE FROM open_effects WHERE execution_id = ?1")?
            .execute([&t.execution_id])?;
    }
    Ok(())
}

/// The rows a committed turn writes: its state writes, its messages and
/// its timer operations.
fn apply_committed_turn(
    tx: &Connection,
    lsn: i64,
    kind: &str,
    key: &str,
    actor: &pb::ActorRef,
    t: &pb::TurnRecord,
) -> Result<(), StoreError> {
    let mut set = tx.prepare_cached(
        "INSERT INTO kv (kind, key, k, value, subject, lsn, sealed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT (kind, key, k) DO UPDATE SET value = excluded.value, \
         subject = excluded.subject, lsn = excluded.lsn, sealed = excluded.sealed",
    )?;
    let mut del = tx.prepare_cached("DELETE FROM kv WHERE kind = ?1 AND key = ?2 AND k = ?3")?;
    for w in &t.writes {
        if w.op == pb::StateOp::Set as i32 {
            let v = w
                .value
                .as_ref()
                .ok_or_else(|| corrupt("state write without value"))?;
            let (bytes, sealed) = match &v.value {
                Some(pb::sealable::Value::Plain(b)) => (b.clone(), false),
                Some(pb::sealable::Value::Sealed(s)) => (s.encode_to_vec(), true),
                None => return Err(corrupt("state write with empty value")),
            };
            set.execute(params![kind, key, w.key, bytes, v.subject, lsn, sealed])?;
        } else {
            del.execute(params![kind, key, w.key])?;
        }
    }
    let parent_key = t
        .causal_key
        .as_ref()
        .ok_or_else(|| corrupt("turn record without causal key"))?;
    let sender = kronik_core::ids::ActorRef::from_pb(actor);
    for m in &t.messages {
        let input = message_input(pb::MessageSource::Actor, actor, m, t.logical_time_ms, "");
        let causal = kronik_core::causal::child(parent_key, &sender, m.ordinal);
        mailbox_insert(tx, m, lsn, &input, &causal, t.released_logical_time_ms)?;
    }
    let mut schedule = tx.prepare_cached(
        "INSERT OR REPLACE INTO timers \
         (kind, key, timer_id, due_ms, msg, causal, lsn, subject) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    let mut cancel =
        tx.prepare_cached("DELETE FROM timers WHERE kind = ?1 AND key = ?2 AND timer_id = ?3")?;
    for op in &t.timers {
        if op.kind == pb::TimerOpKind::Schedule as i32 {
            let msg = op
                .msg
                .as_ref()
                .ok_or_else(|| corrupt("timer without message"))?;
            let causal = kronik_core::causal::child(parent_key, &sender, op.ordinal);
            schedule.execute(params![
                kind,
                key,
                op.timer_id as i64,
                i(op.due_ms),
                msg.encode_to_vec(),
                causal.encode_to_vec(),
                lsn,
                message_subject(msg)
            ])?;
            blobs::pin_timer(tx, kind, key, op.timer_id as i64, msg, lsn)?;
        } else {
            cancel.execute(params![kind, key, op.timer_id as i64])?;
            blobs::unpin_timer(tx, kind, key, op.timer_id as i64, lsn)?;
        }
    }
    Ok(())
}

/// The orphans, timed-out calls and compensations of a failed turn.
fn apply_failed_turn(
    tx: &Connection,
    lsn: i64,
    kind: &str,
    key: &str,
    actor: &pb::ActorRef,
    t: &pb::TurnRecord,
) -> Result<(), StoreError> {
    // A failed turn: every call whose callee committed becomes an orphan
    // until its compensation succeeds, and that compensation is
    // delivered. A call that timed out (#30) is such a call once its
    // callee's turn commits, which the callee may do before this record
    // or after it: before, it is decided here from `deliveries`; after,
    // the call waits in `timed_out_calls`, its compensation held in the
    // mailbox, until the callee's turn is applied
    // ([`resolve_timed_out_call`]).
    let parent_key = t
        .causal_key
        .as_ref()
        .ok_or_else(|| corrupt("turn record without causal key"))?;
    let caller = kronik_core::ids::ActorRef::from_pb(actor);
    // The compensations of timed-out calls whose callee's turn failed:
    // nothing changed, so there is nothing to compensate.
    let mut dropped = std::collections::BTreeSet::new();
    for e in &t.effects {
        let timed_out = e.timed_out_call();
        if !timed_out && !e.successful_call() {
            continue;
        }
        // Routing never reads user data: the callee is the plain target
        // (`actor:<kind>/<key>`) and the call's message id derives from
        // the causal key. The payloads may be sealed (privacy mode) or
        // unreadable; the callee's turn id is then unknown.
        let Some(to) = e
            .target
            .strip_prefix("actor:")
            .and_then(|t| kronik_core::ids::ActorRef::parse(t).ok())
        else {
            // Not a call this node can route; nothing to compensate.
            continue;
        };
        let call_message_id = kronik_core::causal::message_id(parent_key, e.ordinal);
        let compensation = t
            .compensations
            .iter()
            .find(|m| m.ordinal == e.ordinal)
            .map(|m| m.message_id.clone());
        let callee_turn = if timed_out {
            match call_committed(tx, &call_message_id)? {
                // Decided now: an orphan; its compensation is delivered by
                // whoever wrote this record (`released_lsn`).
                Some(true) => {
                    if compensation.is_some() {
                        timed_out_call_insert(
                            tx,
                            &call_message_id,
                            kind,
                            key,
                            lsn,
                            compensation.as_deref(),
                            Some(lsn),
                        )?;
                    }
                    String::new()
                }
                Some(false) => {
                    dropped.insert(e.ordinal);
                    continue;
                }
                None => {
                    tx.prepare_cached(
                        "INSERT OR REPLACE INTO waiting_callees VALUES (?1, ?2, ?3)",
                    )?
                    .execute(params![call_message_id, to.kind, to.key])?;
                    timed_out_call_insert(
                        tx,
                        &call_message_id,
                        kind,
                        key,
                        lsn,
                        compensation.as_deref(),
                        None,
                    )?;
                    continue;
                }
            }
        } else {
            let turn_id = pb::CallEffectResponse::decode(
                e.response
                    .as_ref()
                    .and_then(pb::Sealable::plain)
                    .unwrap_or_default(),
            )
            .map(|r| r.turn_id)
            .unwrap_or_default();
            // An erased answer carries no response body, but its
            // committed callee is the effect's source (ADR 0124).
            if !turn_id.is_empty() {
                turn_id
            } else {
                e.callee_source
                    .as_ref()
                    .map(|source| {
                        kronik_core::ids::TurnId::on(
                            source.branch.clone(),
                            source.shard.unwrap_or(0),
                            source.lsn,
                        )
                        .to_string()
                    })
                    .unwrap_or_default()
            }
        };
        orphan_insert(
            tx,
            &call_message_id,
            &to,
            &callee_turn,
            kind,
            key,
            lsn,
            compensation.as_deref(),
        )?;
    }
    for m in &t.compensations {
        if dropped.contains(&m.ordinal) {
            continue;
        }
        let to =
            m.to.as_ref()
                .ok_or_else(|| corrupt("compensation without target"))?;
        let callee = kronik_core::ids::ActorRef::from_pb(to);
        let compensates = kronik_core::causal::message_id(parent_key, m.ordinal);
        let input = message_input(
            pb::MessageSource::Compensation,
            actor,
            m,
            t.logical_time_ms,
            &compensates,
        );
        let causal = kronik_core::causal::compensation(parent_key, &caller, m.ordinal, &callee);
        mailbox_insert(tx, m, lsn, &input, &causal, t.released_logical_time_ms)?;
    }
    Ok(())
}

/// What the turn's input consumes or saves: its connection, the queued
/// message or timer it ran, its delivery, dead letter or idempotent
/// response.
fn apply_turn_input(
    tx: &Connection,
    lsn: i64,
    actor: &pb::ActorRef,
    t: &pb::TurnRecord,
    outcome: &pb::Outcome,
    committed: bool,
    sealer: &Sealer,
) -> Result<(), StoreError> {
    let (kind, key) = (actor.kind.as_str(), actor.key.as_str());
    let input = t
        .input
        .as_ref()
        .ok_or_else(|| corrupt("turn record without input"))?;
    connections::apply_connections(tx, lsn, kind, key, t, input, outcome, committed)?;
    match &input.kind {
        Some(pb::input::Kind::Message(m)) => {
            let source =
                pb::MessageSource::try_from(m.source).unwrap_or(pb::MessageSource::Unspecified);
            if matches!(
                source,
                pb::MessageSource::Actor
                    | pb::MessageSource::Compensation
                    | pb::MessageSource::Call
            ) {
                let call = source == pb::MessageSource::Call;
                let from_mailbox = if call {
                    false
                } else {
                    let removed = tx
                        .prepare_cached("DELETE FROM mailbox WHERE message_id = ?1")?
                        .execute([&m.message_id])?;
                    blobs::unpin(tx, blob_source::MAILBOX, &m.message_id, lsn as Lsn)?;
                    removed != 0
                };
                if call && m.remote_call {
                    let state = if committed {
                        CallState::Committed
                    } else {
                        CallState::Failed
                    };
                    save_remote_outcome(tx, &m.message_id, false, lsn, state)?;
                } else if source == pb::MessageSource::Compensation && !from_mailbox {
                    let state = if committed {
                        CallState::Compensated
                    } else {
                        CallState::DeadLetter
                    };
                    save_remote_outcome(tx, &m.compensates, true, lsn, state)?;
                }
                let saved = call.then(|| outcome.encode_to_vec());
                let subject = outcome_subject(outcome).filter(|_| call);
                tx.prepare_cached(
                     "INSERT OR IGNORE INTO deliveries \
                      (message_id, lsn, outcome, subject, from_mailbox) VALUES (?1, ?2, ?3, ?4, ?5)",
                 )?
                 .execute(params![m.message_id, lsn, saved, subject, from_mailbox])?;
                if call {
                    blobs::pin_delivery(tx, &m.message_id, outcome, lsn)?;
                }
                if call {
                    resolve_timed_out_call(
                        tx,
                        &m.message_id,
                        kind,
                        key,
                        lsn,
                        committed,
                        t.released_logical_time_ms,
                    )?;
                }
            }
            finish_compensation(tx, m, lsn, committed)?;
            if source == pb::MessageSource::DeadLetterResend
                && let Some(of) = kronik_core::ids::TurnId::parse(&m.resend_of)
            {
                tx.prepare_cached(
                    "UPDATE dead_letters SET resent_as = ?2 WHERE lsn = ?1 AND resent_as IS NULL",
                )?
                .execute(params![i(of.lsn), lsn])?;
                // The resend's record references the same blobs.
                blobs::unpin(
                    tx,
                    blob_source::DEAD_LETTER,
                    &i(of.lsn).to_string(),
                    lsn as Lsn,
                )?;
            }
        }
        Some(pb::input::Kind::Timer(tm)) => {
            // A fire deletes the row only when it is still the schedule that
            // was taken. A later schedule of the same id has a new due.
            let deleted = tx
                .prepare_cached(
                    "DELETE FROM timers WHERE kind = ?1 AND key = ?2 AND timer_id = ?3 \
                     AND due_ms = ?4",
                )?
                .execute(params![kind, key, tm.timer_id as i64, i(tm.due_ms)])?;
            if deleted > 0 {
                blobs::unpin_timer(tx, kind, key, tm.timer_id as i64, lsn)?;
            }
        }
        Some(pb::input::Kind::Http(h)) => {
            let Some(mut idem) = sealer.ingress_key(h).map_err(|e| corrupt(e.to_string()))? else {
                return Ok(());
            };
            if let Some(index) = h.idempotency_header
                && let Some(header) = h.headers.get(index as usize)
                && kronik_core::http::credential_header(&header.name)
                && matches!(
                    header.value.as_ref().and_then(|s| s.value.as_ref()),
                    Some(pb::sealable::Value::Sealed(_))
                )
            {
                idem = credential_index(sealer, &idem)
                    .ok_or_else(|| corrupt("missing key for credential ingress index"))?;
            }
            blobs::pin_ingress(tx, lsn as Lsn, actor, &idem, outcome)?;
            tx.prepare_cached(
                "INSERT OR REPLACE INTO ingress_keys \
                 (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome, subject) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                kind,
                key,
                idem,
                h.request_hash,
                lsn,
                i(t.logical_time_ms),
                outcome.encode_to_vec(),
                outcome_subject(outcome).or_else(|| input_subject(input))
            ])?;
        }
        _ => {}
    }
    if let Some((_, failure)) = t.dead_letter_input() {
        dead_letter_insert(tx, lsn, kind, key, input, failure)?;
    }
    Ok(())
}

/// The input a delivered message or compensation becomes; replay builds the same one.
pub fn message_input(
    source: pb::MessageSource,
    sender: &pb::ActorRef,
    m: &pb::OutboundMessage,
    sent: u64,
    compensates: &str,
) -> pb::Input {
    pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: source as i32,
            sender: Some(sender.clone()),
            msg: m.msg.clone(),
            message_id: m.message_id.clone(),
            sent_logical_time_ms: sent,
            compensates: compensates.to_owned(),
            ..Default::default()
        })),
    }
}

/// A zero release time leaves the mailbox row ordered by its sent time.
fn mailbox_release_ms(released: u64) -> Option<i64> {
    (released > 0).then(|| i(released))
}

/// `released`: the record's `released_logical_time_ms`, 0 for none.
fn mailbox_insert(
    tx: &Connection,
    m: &pb::OutboundMessage,
    lsn: i64,
    input: &pb::Input,
    causal: &pb::CausalKey,
    released: u64,
) -> Result<(), StoreError> {
    let to =
        m.to.as_ref()
            .ok_or_else(|| corrupt("message without target"))?;
    tx.prepare_cached(
        "INSERT INTO mailbox \
         (message_id, to_kind, to_key, lsn, ordinal, input, causal, subject, released_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?
    .execute(params![
        m.message_id,
        to.kind,
        to.key,
        lsn,
        m.ordinal,
        input.encode_to_vec(),
        causal.encode_to_vec(),
        input_subject(input),
        mailbox_release_ms(released)
    ])?;
    blobs::pin_message(tx, &m.message_id, input, lsn)?;
    Ok(())
}

fn mailbox_blob<'a>(row: &'a rusqlite::Row<'_>, col: usize) -> Result<&'a [u8], StoreError> {
    row.get_ref(col)?
        .as_blob()
        .map_err(|e| corrupt(format!("mailbox in state.db: {e}")))
}

fn mailbox_row(row: &rusqlite::Row<'_>) -> Result<MailboxRow, StoreError> {
    Ok(MailboxRow {
        message_id: row.get(0)?,
        to: kronik_core::ids::ActorRef {
            kind: row.get(1)?,
            key: row.get(2)?,
        },
        input: decode(mailbox_blob(row, 3)?, "mailbox input")?,
        causal_key: decode(mailbox_blob(row, 4)?, "mailbox causal key")?,
        lsn: row.get::<_, i64>(5)? as Lsn,
        released_ms: row.get::<_, Option<i64>>(6)?.map(|ms| ms as u64),
    })
}

/// Whether the callee's turn of the call `call_message_id` committed: `None`
/// while no turn of it is applied.
fn call_committed(tx: &Connection, call_message_id: &str) -> Result<Option<bool>, StoreError> {
    let saved: Option<Option<Vec<u8>>> = tx
        .prepare_cached("SELECT outcome FROM deliveries WHERE message_id = ?1")?
        .query_row([call_message_id], |r| r.get(0))
        .optional()?;
    Ok(saved.map(|outcome| {
        outcome.is_none_or(|bytes| {
            pb::Outcome::decode(bytes.as_slice()).is_ok_and(|o| call_outcome_committed(&o))
        })
    }))
}

/// Whether a saved call answer is a committed callee outcome. A v0.5.0
/// erasure replaced the answer with its `SUBJECT_ERASED` failure, which was
/// still a committed callee's turn and must keep counting as one (ADR 0124);
/// from this release on the erasure tombstones the answer and keeps
/// `OutcomeKind::Committed`.
fn call_outcome_committed(o: &pb::Outcome) -> bool {
    o.kind == pb::OutcomeKind::Committed as i32
        || (o.kind == pb::OutcomeKind::Failed as i32
            && o.error_code == kronik_core::error::ErrorCode::SubjectErased.as_str()
            && o.message == ERASED_CALL_RESPONSE
            && o.output.is_none())
}

// One orphans row's columns, in their order: naming them would only repeat
// the table's schema.
#[allow(clippy::too_many_arguments)]
fn orphan_insert(
    tx: &Connection,
    call_message_id: &str,
    callee: &kronik_core::ids::ActorRef,
    callee_turn: &str,
    caller_kind: &str,
    caller_key: &str,
    caller_lsn: i64,
    compensation: Option<&str>,
) -> Result<(), StoreError> {
    tx.prepare_cached(
        "INSERT OR IGNORE INTO orphans (call_message_id, callee_kind, callee_key, callee_turn, \
         caller_kind, caller_key, caller_lsn, compensation_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?
    .execute(params![
        call_message_id,
        callee.kind,
        callee.key,
        callee_turn,
        caller_kind,
        caller_key,
        caller_lsn,
        compensation
    ])?;
    Ok(())
}

/// A failed caller's timed-out call (#30): waiting for its callee's turn
/// (`released_lsn` NULL; its compensation is held in the mailbox), or with
/// its compensation released at `released_lsn` for the node to deliver.
fn timed_out_call_insert(
    tx: &Connection,
    call_message_id: &str,
    caller_kind: &str,
    caller_key: &str,
    caller_lsn: i64,
    compensation: Option<&str>,
    released_lsn: Option<i64>,
) -> Result<(), StoreError> {
    tx.prepare_cached(
        "INSERT OR REPLACE INTO timed_out_calls (call_message_id, caller_kind, caller_key, \
         caller_lsn, compensation_id, released_lsn) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        call_message_id,
        caller_kind,
        caller_key,
        caller_lsn,
        compensation,
        released_lsn
    ])?;
    Ok(())
}

/// An acknowledgement removes the sender's mailbox rows and pins, with
/// charges lasting until its next turn, just like local delivery.
fn ack_outbox(tx: &Connection, lsn: Lsn, ack: &pb::OutboxDelivered) -> Result<(), StoreError> {
    let mut del = tx.prepare_cached("DELETE FROM mailbox WHERE message_id = ?1")?;
    for id in &ack.message_ids {
        del.execute(params![id])?;
        blobs::unpin(tx, blob_source::MAILBOX, id, lsn)?;
    }
    Ok(())
}

fn apply_rebase_delivery(
    tx: &Connection,
    lsn: Lsn,
    delivery: &pb::RebaseDelivery,
) -> Result<(), StoreError> {
    use pb::rebase_delivery::Action;
    match &delivery.action {
        Some(Action::Ack(ack)) => ack_outbox(tx, lsn, ack),
        Some(Action::Finish(f)) => finish_fork_call(
            tx,
            i(lsn),
            f.input
                .as_ref()
                .ok_or_else(|| corrupt("missing rebase call input"))?,
            f.actor
                .as_ref()
                .ok_or_else(|| corrupt("missing rebase callee"))?,
            f.committed,
        ),
        None => Err(corrupt("missing rebase delivery action")),
    }
}

fn finish_fork_call(
    tx: &Connection,
    lsn: i64,
    input: &pb::MessageInput,
    actor: &pb::ActorRef,
    committed: bool,
) -> Result<(), StoreError> {
    if input.source() == pb::MessageSource::Call {
        resolve_timed_out_call(
            tx,
            &input.message_id,
            &actor.kind,
            &actor.key,
            lsn,
            committed,
            0,
        )
    } else {
        finish_compensation(tx, input, lsn, committed)
    }
}

fn save_remote_outcome(
    tx: &Connection,
    id: &str,
    compensation: bool,
    lsn: i64,
    state: CallState,
) -> Result<(), StoreError> {
    tx.prepare_cached("INSERT INTO remote_outcomes VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![id, compensation, lsn, state as i32])?;
    Ok(())
}

fn apply_call_receipt(tx: &Connection, lsn: i64, r: &pb::CallReceipt) -> Result<(), StoreError> {
    let id = &r.call_message_id;
    let turn = kronik_core::ids::TurnId::on("main", r.shard, r.lsn);
    match r.state() {
        CallState::Fence => save_remote_outcome(tx, id, false, lsn, CallState::NotRun)?,
        CallState::NotRun | CallState::Failed | CallState::Committed => {
            let actor = r.callee.as_ref().ok_or_else(|| corrupt("missing callee"))?;
            let committed = r.state() == CallState::Committed;
            resolve_timed_out_call(tx, id, &actor.kind, &actor.key, lsn, committed, 0)?;
            if committed {
                tx.prepare_cached(
                    "UPDATE orphans SET callee_turn = ?2 WHERE call_message_id = ?1",
                )?
                .execute(params![id, turn.to_string()])?;
            }
        }
        CallState::Compensated | CallState::DeadLetter => {
            tx.prepare_cached("DELETE FROM timed_out_calls WHERE call_message_id = ?1")?
                .execute([id])?;
            tx.prepare_cached("INSERT OR REPLACE INTO remote_resolutions VALUES (?1, ?2)")?
                .execute(params![id, turn.to_string()])?;
            if r.state() == CallState::Compensated {
                tx.prepare_cached(
                    "UPDATE orphans SET resolved_lsn = ?2 WHERE call_message_id = ?1",
                )?
                .execute(params![id, lsn])?;
            }
        }
        CallState::Unspecified => return Err(corrupt("missing call receipt state")),
    }
    Ok(())
}

fn finish_compensation(
    tx: &Connection,
    m: &pb::MessageInput,
    lsn: i64,
    committed: bool,
) -> Result<(), StoreError> {
    if m.compensates.is_empty() {
        return Ok(());
    }
    if m.source() == pb::MessageSource::DeadLetterResend {
        let state = if committed {
            CallState::Compensated
        } else {
            CallState::DeadLetter
        };
        tx.prepare_cached(
            "UPDATE remote_outcomes SET lsn = ?2, state = ?3 \
             WHERE call_message_id = ?1 AND compensation = 1",
        )?
        .execute(params![m.compensates, lsn, state as i32])?;
    }
    // A compensation that ran, committed or not, has been delivered:
    // nothing of its timed-out call is left to wait for.
    if m.source() == pb::MessageSource::Compensation {
        tx.prepare_cached("DELETE FROM timed_out_calls WHERE call_message_id = ?1")?
            .execute([&m.compensates])?;
    }
    if committed {
        tx.prepare_cached(
            "UPDATE orphans SET resolved_lsn = ?2 WHERE call_message_id = ?1 AND resolved_lsn IS NULL",
        )?
        .execute(params![m.compensates, lsn])?;
    }
    Ok(())
}

/// The callee's turn of a call whose caller failed after the call timed out
/// (#30). A committed turn makes the call an orphan and releases its
/// compensation for delivery, at its record's `released` time (#1653; 0 for
/// none); a failed one changed nothing, so its held compensation is dropped.
fn resolve_timed_out_call(
    tx: &Connection,
    call_message_id: &str,
    callee_kind: &str,
    callee_key: &str,
    lsn: i64,
    committed: bool,
    released: u64,
) -> Result<(), StoreError> {
    let waiting: Option<(String, String, i64, Option<String>)> = tx
        .prepare_cached(
            "SELECT caller_kind, caller_key, caller_lsn, compensation_id FROM timed_out_calls \
             WHERE call_message_id = ?1 AND released_lsn IS NULL",
        )?
        .query_row([call_message_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    let Some((caller_kind, caller_key, caller_lsn, compensation)) = waiting else {
        return Ok(());
    };
    tx.prepare_cached("DELETE FROM waiting_callees WHERE call_message_id = ?1")?
        .execute([call_message_id])?;
    if committed {
        let callee = kronik_core::ids::ActorRef {
            kind: callee_kind.to_owned(),
            key: callee_key.to_owned(),
        };
        orphan_insert(
            tx,
            call_message_id,
            &callee,
            "",
            &caller_kind,
            &caller_key,
            caller_lsn,
            compensation.as_deref(),
        )?;
        if let Some(compensation) = &compensation {
            tx.prepare_cached(
                "UPDATE timed_out_calls SET released_lsn = ?2 WHERE call_message_id = ?1",
            )?
            .execute(params![call_message_id, lsn])?;
            // Even a callee with no release time replaces the caller's
            // provisional time on the held row (#1763).
            tx.prepare_cached("UPDATE mailbox SET released_ms = ?2 WHERE message_id = ?1")?
                .execute(params![compensation, mailbox_release_ms(released)])?;
            return Ok(());
        }
    } else if let Some(compensation) = &compensation {
        tx.prepare_cached("DELETE FROM mailbox WHERE message_id = ?1")?
            .execute([compensation])?;
        blobs::unpin(tx, blob_source::MAILBOX, compensation, lsn as Lsn)?;
    }
    tx.prepare_cached("DELETE FROM timed_out_calls WHERE call_message_id = ?1")?
        .execute([call_message_id])?;
    Ok(())
}

fn dead_letter_insert(
    tx: &Connection,
    lsn: i64,
    kind: &str,
    key: &str,
    input: &pb::Input,
    outcome: &pb::Outcome,
) -> Result<(), StoreError> {
    tx.prepare_cached(
        "INSERT INTO dead_letters (lsn, kind, key, input, error_code, message, subject) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        lsn,
        kind,
        key,
        input.encode_to_vec(),
        outcome.error_code,
        outcome.message,
        input_subject(input)
    ])?;
    blobs::pin_dead_letter(tx, lsn, kind, key, input)?;
    if matches!(input.kind, Some(pb::input::Kind::Connection(_))) {
        connections::track_dead_letter(tx, lsn)?;
    }
    Ok(())
}

fn http_subject<'a>(headers: &'a [pb::Header], body: Option<&'a pb::Body>) -> Option<&'a str> {
    let body = match body {
        Some(pb::Body {
            value: Some(pb::body::Value::Inline(s)),
        }) => s.subject.as_deref(),
        _ => None,
    };
    body.or_else(|| kronik_proto::http::header_subject(headers))
}

/// The subject of an outcome's reply or HTTP response (the runtime tags
/// all of it with the turn's subject at the end).
fn outcome_subject(o: &pb::Outcome) -> Option<&str> {
    match &o.output {
        Some(pb::outcome::Output::Reply(m)) => m.body.as_ref()?.subject.as_deref(),
        Some(pb::outcome::Output::Http(h)) => http_subject(&h.headers, h.body.as_ref()),
        // M24: an open turn's accept; its header values carry the turn's
        // default subject.
        Some(pb::outcome::Output::Accept(a)) => kronik_proto::http::header_subject(&a.headers),
        None => None,
    }
}

/// The subject of a timer or message body: the only sealable those rows carry.
fn message_subject(msg: &pb::Message) -> Option<&str> {
    msg.body.as_ref()?.subject.as_deref()
}

/// The subject of an input's body (message, timer) or request; for a
/// connection input (M24), of its request, frame data or close reason.
fn input_subject(input: &pb::Input) -> Option<&str> {
    let msg = match &input.kind {
        Some(pb::input::Kind::Http(h)) => return h.subject(),
        Some(pb::input::Kind::Message(m)) => m.msg.as_ref(),
        Some(pb::input::Kind::Timer(t)) => t.msg.as_ref(),
        Some(pb::input::Kind::Connection(c)) => return connection_subject(c),
        _ => None,
    };
    msg?.body.as_ref()?.subject.as_deref()
}

fn connection_subject(c: &pb::ConnectionInput) -> Option<&str> {
    use pb::connection_input::Event;
    match &c.event {
        Some(Event::Open(o)) => {
            let h = o.request.as_ref()?;
            http_subject(&h.headers, h.body.as_ref())
        }
        Some(Event::Frame(f)) => f.frame.as_ref()?.data.as_ref()?.subject.as_deref(),
        Some(Event::Close(close)) => close.reason.as_ref()?.subject.as_deref(),
        None => None,
    }
}

/// The message of a v0.5.0 saved call answer whose values an erasure replaced
/// with `SUBJECT_ERASED`: stored in `state.db`, so these words never change.
/// Current erasures keep the committed kind and the tombstoned reply instead
/// (ADR 0124); [`call_outcome_committed`] and the scheduler still read this
/// shape.
pub const ERASED_CALL_RESPONSE: &str = "the call's response belonged to an erased subject";

/// What a saved call answer of an erased subject becomes when its bytes
/// cannot be decoded: a committed reply whose body is the erasure's
/// tombstone, never a failed turn. The callee did commit; the caller's
/// answer and any compensation it owes must still know that (ADR 0124).
fn erased_call_outcome(key_version: u32, subject: &str) -> Vec<u8> {
    pb::Outcome {
        kind: pb::OutcomeKind::Committed as i32,
        output: Some(pb::outcome::Output::Reply(pb::Message {
            body: Some(pb::Sealable {
                subject: Some(subject.into()),
                value: Some(erased_value(key_version)),
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode_to_vec()
}

/// The tombstoned form of a saved call answer, keeping its committed kind and
/// its shape: a replay reads the same `SUBJECT_ERASED` call error, and
/// `call_committed` still knows the callee's turn stood (ADR 0124).
fn tombstoned_call_outcome(
    bytes: &[u8],
    subject: &str,
    key_version: u32,
) -> Result<Option<Vec<u8>>, StoreError> {
    let mut outcome: pb::Outcome = decode(bytes, "call outcome")?;
    let mut hit = false;
    kronik_proto::sealables::outcome_mut(Some(&mut outcome), &mut |s| {
        if s.subject.as_deref() == Some(subject) {
            s.value = Some(erased_value(key_version));
            hit = true;
        }
    });
    if !hit {
        return Ok(None);
    }
    // The callee's turn stood: the answer is not a failure, only gone.
    outcome.kind = pb::OutcomeKind::Committed as i32;
    outcome.error_code.clear();
    outcome.message.clear();
    Ok(Some(outcome.encode_to_vec()))
}

/// What a queued value of an erased subject becomes: a tombstone of its
/// erased key version that opens as erased whatever the keystore holds
/// ([`kronik_privacy::sealer::erased_value`]; reseal keeps it as it is).
fn erased_value(key_version: u32) -> pb::sealable::Value {
    pb::sealable::Value::Sealed(kronik_privacy::sealer::erased_value(key_version))
}

/// Replaces every value of `subject` with [`erased_value`]; whether any was.
fn tombstone(subject: &str, key_version: u32) -> impl FnMut(&mut pb::Sealable) -> bool + '_ {
    move |s: &mut pb::Sealable| {
        if s.subject.as_deref() != Some(subject) {
            return false;
        }
        let tomb = erased_value(key_version);
        if s.value.as_ref() == Some(&tomb) {
            return false;
        }
        s.value = Some(tomb);
        true
    }
}

/// The erasure operation on state.db's user data (§6.3), live, on rebuild
/// and for erasures applied before these tables had a subject. Deletes of
/// `kv`, `ingress_keys` and `dead_letters` use the subject indexes. Queued
/// timer and mailbox bodies are tombstoned through their subject column,
/// not by decoding every queued body. The row stays, so its turn still
/// runs, meets an erased input and becomes a `SUBJECT_ERASED` dead letter
/// instead of handing the value to the guest and sealing it again under a
/// new key version (issue #31). So do the subject's values in the recorded
/// effects of turns still open, which a re-run would hand to its guest.
/// `lsn`: the erasure's place. A pin that counted against an actor's quota
/// keeps counting until that actor's next turn ([`blobs::unpin`]). `None`
/// is the migration of rows erased before these tables had a subject.
fn erase_rows(
    tx: &Connection,
    subject: &str,
    key_version: u32,
    lsn: Option<Lsn>,
    keep: &[&str],
) -> Result<(), StoreError> {
    for sql in SUBJECT_DELETES {
        tx.prepare_cached(sql)?.execute([subject])?;
    }
    for source in [blob_source::INGRESS_KEY, blob_source::DEAD_LETTER] {
        blobs::prune_orphan_pins(tx, source, lsn)?;
    }
    tx.prepare_cached(
        "DELETE FROM connection_dead_letters WHERE lsn NOT IN (SELECT lsn FROM dead_letters)",
    )?
    .execute([])?;
    // A saved call answer keeps the callee's commit: only its values of the
    // subject become the erasure's tombstone. A caller that fails after the
    // call still owes the orphan and the compensation (ADR 0124).
    let saved: Vec<(String, Vec<u8>)> = tx
        .prepare_cached(DELIVERIES_SUBJECT)?
        .query_map([subject], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (message_id, bytes) in saved {
        let outcome = tombstoned_call_outcome(&bytes, subject, key_version)
            .ok()
            .flatten()
            .unwrap_or_else(|| erased_call_outcome(key_version, subject));
        tx.prepare_cached(
            "UPDATE deliveries SET outcome = ?2, subject = NULL WHERE message_id = ?1",
        )?
        .execute(params![message_id, outcome])?;
    }
    let mut f = tombstone(subject, key_version);
    let timers: Vec<(String, String, i64, Vec<u8>)> = tx
        .prepare_cached(TIMER_SUBJECT_PROBE)?
        .query_map([subject], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    for (kind, key, id, bytes) in timers {
        let mut msg: pb::Message = decode(&bytes, "timer message")?;
        let mut hit = false;
        kronik_proto::sealables::message_mut(Some(&mut msg), &mut |s| hit |= f(s));
        if hit {
            tx.prepare_cached(
                "UPDATE timers SET msg = ?4 WHERE kind = ?1 AND key = ?2 AND timer_id = ?3",
            )?
            .execute(params![kind, key, id, msg.encode_to_vec()])?;
        }
    }
    let queued: Vec<(String, Vec<u8>)> = tx
        .prepare_cached(MAILBOX_SUBJECT_PROBE)?
        .query_map([subject], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, bytes) in queued {
        let mut input: pb::Input = decode(&bytes, "mailbox input")?;
        let mut hit = false;
        kronik_proto::sealables::input_mut(Some(&mut input), &mut |s| hit |= f(s));
        if hit {
            tx.prepare_cached("UPDATE mailbox SET input = ?2 WHERE message_id = ?1")?
                .execute(params![id, input.encode_to_vec()])?;
        }
    }
    let recorded: Vec<(String, i64, Vec<u8>)> = tx
        .prepare_cached("SELECT execution_id, ordinal, record FROM open_effects")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (id, ordinal, bytes) in recorded {
        let mut effect: pb::EffectRecord = decode(&bytes, "open effect")?;
        let mut hit = false;
        kronik_proto::sealables::effect_mut(&mut effect, &mut |s| hit |= f(s));
        if hit {
            sealables::update_effect(tx, &id, ordinal, &effect)?;
        }
    }
    // Every actor leaves the index but one in `keep`, whose delete waits
    // for an open turn. That one leaves once its delete commits (#1562).
    if keep.is_empty() {
        tx.prepare_cached(SQL_SUBJECT_CLEAR)?.execute([subject])?;
    } else {
        let indexed: Vec<String> = tx
            .prepare_cached(SQL_SUBJECT_ACTORS)?
            .query_map([subject], |r| {
                Ok(format!(
                    "{}/{}",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?
                ))
            })?
            .collect::<Result<_, _>>()?;
        for actor in indexed.iter().filter(|a| !keep.contains(&a.as_str())) {
            tx.prepare_cached(SQL_SUBJECT_FORGET)?
                .execute(params![subject, actor])?;
        }
    }
    Ok(())
}

/// A deferred SQL delete keeps its actor indexed until it commits (#1562).
/// The same entry can also be a new write after the erasure. Only return
/// (actor, subject, erasure LSN) when no turn could have written it since.
/// The turn whose delete failed can itself be in the index as failed. Use
/// that history only if retention still covers the interval (#1757).
pub(crate) fn unfulfilled_sql_erasures(
    conn: &Connection,
) -> Result<Vec<(String, String, Lsn)>, StoreError> {
    // Snapshots from before the subject index also predate deferred deletes.
    if !conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'sql_subjects')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(Vec::new());
    }
    let mut st = conn.prepare(
        "SELECT s.kind || '/' || s.key, e.subject, e.lsn \
         FROM erasures e CROSS JOIN sql_subjects s USING (subject) \
         JOIN actors a USING (kind, key) \
         WHERE a.last_lsn <= e.lsn OR (\
           (SELECT min(lsn) FROM turn_index) <= e.lsn + 1 AND NOT EXISTS (\
             SELECT 1 FROM turn_index t WHERE t.kind = s.kind AND t.key = s.key \
             AND t.lsn > e.lsn AND t.outcome = ?1)) \
         ORDER BY e.lsn",
    )?;
    let rows = st.query_map([pb::OutcomeKind::Committed as i32], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as Lsn))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// H9: databases from before `subject` on `deliveries`, `ingress_keys`
/// and `dead_letters` gain the column, filled from the stored blobs, and
/// lose the rows of subjects erased before (one transaction).
fn add_subject_columns(conn: &Connection) -> Result<(), StoreError> {
    let has: bool = conn.query_row(
        "SELECT count(*) > 0 FROM pragma_table_info('dead_letters') WHERE name = 'subject'",
        [],
        |r| r.get(0),
    )?;
    if has {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "ALTER TABLE deliveries ADD COLUMN subject TEXT;
         ALTER TABLE ingress_keys ADD COLUMN subject TEXT;
         ALTER TABLE dead_letters ADD COLUMN subject TEXT;",
    )?;
    let outcome = |b: &[u8]| -> Result<Option<String>, StoreError> {
        let o: pb::Outcome = decode(b, "saved outcome")?;
        Ok(outcome_subject(&o).map(str::to_owned))
    };
    backfill(
        &tx,
        "SELECT message_id, outcome FROM deliveries WHERE outcome IS NOT NULL",
        "UPDATE deliveries SET subject = ?2 WHERE message_id = ?1",
        1,
        outcome,
    )?;
    backfill(
        &tx,
        "SELECT kind, key, idem_key, outcome FROM ingress_keys",
        "UPDATE ingress_keys SET subject = ?4 WHERE kind = ?1 AND key = ?2 AND idem_key = ?3",
        3,
        outcome,
    )?;
    backfill(
        &tx,
        "SELECT lsn, input FROM dead_letters",
        "UPDATE dead_letters SET subject = ?2 WHERE lsn = ?1",
        1,
        |b| {
            let input: pb::Input = decode(b, "dead letter input")?;
            Ok(input_subject(&input).map(str::to_owned))
        },
    )?;
    let erased: Vec<(String, u32)> = tx
        .prepare("SELECT subject, key_version FROM erasures")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (s, v) in &erased {
        erase_rows(&tx, s, *v, None, &[])?;
    }
    tx.commit()?;
    Ok(())
}

/// Statements [`erase_rows`] uses for a subject's indexed deletes. Tests
/// explain these, so a scan cannot return unnoticed.
const SUBJECT_DELETES: &[&str] = &[
    "DELETE FROM kv WHERE subject = ?1",
    "DELETE FROM ingress_keys WHERE subject = ?1",
    "DELETE FROM dead_letters WHERE subject = ?1",
];

const TIMER_SUBJECT_PROBE: &str = "SELECT kind, key, timer_id, msg FROM timers WHERE subject = ?1";

const MAILBOX_SUBJECT_PROBE: &str = "SELECT message_id, input FROM mailbox WHERE subject = ?1";

const DELIVERIES_SUBJECT: &str =
    "SELECT message_id, outcome FROM deliveries WHERE subject = ?1 AND outcome IS NOT NULL";

const SQL_SUBJECT_ACTORS: &str = "SELECT kind, key FROM sql_subjects WHERE subject = ?1";

const SQL_SUBJECT_CLEAR: &str = "DELETE FROM sql_subjects WHERE subject = ?1";

const SQL_SUBJECT_FORGET: &str =
    "DELETE FROM sql_subjects WHERE subject = ?1 AND kind || '/' || key = ?2";

/// `timers.subject` and `mailbox.subject` name the queued body's subject so
/// an erasure tombstones that subject's rows. Added on open to a database
/// from before the column; not part of the state hash (the body already is).
/// `refill`: also where the column exists, for the rows without a subject
/// that a release without the column queued since (#1005).
fn add_queued_subjects(conn: &Connection, refill: bool) -> Result<(), StoreError> {
    add_queued_subject(
        conn,
        refill,
        "timers",
        "SELECT kind, key, timer_id, msg FROM timers",
        "UPDATE timers SET subject = ?4 WHERE kind = ?1 AND key = ?2 AND timer_id = ?3",
        3,
        |b| {
            let msg: pb::Message = decode(b, "timer message")?;
            Ok(message_subject(&msg).map(str::to_owned))
        },
    )?;
    add_queued_subject(
        conn,
        refill,
        "mailbox",
        "SELECT message_id, input FROM mailbox",
        "UPDATE mailbox SET subject = ?2 WHERE message_id = ?1",
        1,
        |b| {
            let input: pb::Input = decode(b, "mailbox input")?;
            Ok(input_subject(&input).map(str::to_owned))
        },
    )
}

fn add_queued_subject(
    conn: &Connection,
    refill: bool,
    table: &str,
    select: &str,
    update: &str,
    keys: usize,
    subject: impl Fn(&[u8]) -> Result<Option<String>, StoreError>,
) -> Result<(), StoreError> {
    let has: bool = conn.query_row(
        "SELECT count(*) > 0 FROM pragma_table_info(?1) WHERE name = 'subject'",
        [table],
        |r| r.get(0),
    )?;
    if has && !refill {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    if !has {
        tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN subject TEXT;"))?;
    }
    let select = format!("{select} WHERE subject IS NULL");
    backfill(&tx, &select, update, keys, subject)?;
    tx.commit()?;
    Ok(())
}

fn ensure_subject_indexes(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS kv_subject ON kv (subject);
         CREATE INDEX IF NOT EXISTS ingress_keys_subject ON ingress_keys (subject);
         CREATE INDEX IF NOT EXISTS dead_letters_subject ON dead_letters (subject);
         CREATE INDEX IF NOT EXISTS timers_subject ON timers (subject);
         CREATE INDEX IF NOT EXISTS mailbox_subject ON mailbox (subject);
         CREATE INDEX IF NOT EXISTS deliveries_subject ON deliveries (subject);
         DROP INDEX IF EXISTS deliveries_lsn;
         CREATE INDEX IF NOT EXISTS deliveries_expirable ON deliveries (lsn)
           WHERE from_mailbox OR outcome IS NOT NULL;",
    )?;
    Ok(())
}

/// Sets `subject` on each row `select` returns: its first `keys` columns
/// identify it (`update`'s first parameters), the next is the blob.
fn backfill(
    tx: &Connection,
    select: &str,
    update: &str,
    keys: usize,
    subject: impl Fn(&[u8]) -> Result<Option<String>, StoreError>,
) -> Result<(), StoreError> {
    let rows: Vec<(Vec<rusqlite::types::Value>, Vec<u8>)> = tx
        .prepare(select)?
        .query_map([], |r| {
            let key = (0..keys).map(|i| r.get(i)).collect::<Result<Vec<_>, _>>()?;
            Ok((key, r.get(keys)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut up = tx.prepare(update)?;
    for (mut key, blob) in rows {
        if let Some(s) = subject(&blob)? {
            key.push(rusqlite::types::Value::Text(s));
            up.execute(rusqlite::params_from_iter(key))?;
        }
    }
    Ok(())
}

/// `wal_checkpoint(TRUNCATE)` after an erasure (H11). The deletes are
/// committed already, so a failure is logged, not returned.
pub(crate) fn checkpoint_truncate(conn: &Connection, what: &str) {
    match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(0) => {}
        Ok(_) => tracing::warn!(db = what, "the WAL checkpoint after an erasure was blocked"),
        Err(e) => tracing::warn!(db = what, error = %e, "WAL checkpoint after an erasure failed"),
    }
}

fn config_insert(tx: &Connection, lsn: Lsn, epoch: u64, record: &Record) -> Result<(), StoreError> {
    tx.prepare_cached(
        "INSERT INTO config_records (lsn, epoch, kind, record) VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![i(lsn), i(epoch), record.kind(), record.encode()])?;
    Ok(())
}

/// Copies the rows of `table` matching `filter` from `src` into `dst` (same
/// schema), replacing rows with the same key. Generated columns are computed
/// by `dst` and are neither read nor inserted.
fn copy_rows(
    src: &Connection,
    dst: &Connection,
    table: &str,
    filter: &str,
    args: impl rusqlite::Params,
) -> Result<(), StoreError> {
    let cols: Vec<String> = src
        .prepare("SELECT name FROM pragma_table_xinfo(?1) WHERE hidden = 0 ORDER BY cid")?
        .query_map([table], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let cols = cols.join(", ");
    let mut read = src.prepare(&format!("SELECT {cols} FROM {table} WHERE {filter}"))?;
    let n = read.column_count();
    let marks = vec!["?"; n].join(", ");
    let mut write = dst.prepare(&format!(
        "INSERT OR REPLACE INTO {table} ({cols}) VALUES ({marks})"
    ))?;
    let mut rows = read.query(args)?;
    while let Some(row) = rows.next()? {
        let values = (0..n)
            .map(|k| row.get::<_, rusqlite::types::Value>(k))
            .collect::<Result<Vec<_>, _>>()?;
        write.execute(rusqlite::params_from_iter(values))?;
    }
    Ok(())
}

fn apply_deployment(tx: &Connection, lsn: Lsn, d: &pb::Deployment) -> Result<(), StoreError> {
    tx.prepare_cached("INSERT INTO deployments (epoch, lsn, record) VALUES (?1, ?2, ?3)")?
        .execute(params![i(d.epoch), i(lsn), d.encode_to_vec()])?;
    let mut st = tx.prepare_cached(
        "INSERT OR REPLACE INTO kinds (kind, code_hash, schema_version, epoch, lsn, version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for k in &d.kinds {
        st.execute(params![
            k.kind,
            k.code_hash,
            k.schema_version,
            i(d.epoch),
            i(lsn),
            k.encode_to_vec()
        ])?;
    }
    Ok(())
}

fn build_trees_db(path: &str, rows: Vec<(String, i64)>) -> Result<(), StoreError> {
    let _ = std::fs::remove_file(path);
    if rows.is_empty() {
        return Ok(());
    }
    // The first 8 bytes, big-endian, order like the string: most
    // comparisons never touch the heap.
    let mut rows: Vec<(u64, String, i64)> = rows
        .into_iter()
        .map(|(root, lsn)| {
            let mut p = [0u8; 8];
            let n = root.len().min(8);
            p[..n].copy_from_slice(&root.as_bytes()[..n]);
            (u64::from_be_bytes(p), root, lsn)
        })
        .collect();
    rows.sort_unstable();
    let conn = rusqlite::Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF;
         CREATE TABLE trees (
           root TEXT NOT NULL, lsn INTEGER NOT NULL, PRIMARY KEY (root, lsn)
         ) WITHOUT ROWID;",
    )?;
    let tx = conn.unchecked_transaction()?;
    {
        let mut st = tx.prepare("INSERT INTO trees VALUES (?1, ?2)")?;
        for (_, root, lsn) in &rows {
            st.execute(params![root, lsn])?;
        }
    }
    tx.commit()?;
    conn.close().map_err(|(_, e)| StoreError::from(e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::committed;

    #[test]
    fn read_only_state_copy_reads_committed_wal_without_mutating_source() {
        let original = tempfile::tempdir().unwrap();
        let source_path = original.path().join("state.db");
        let source_wal = original.path().join("state.db-wal");
        let source = StateDb::open(Connection::open(&source_path).unwrap()).unwrap();
        source
            .conn
            .execute_batch("PRAGMA wal_autocheckpoint = 0")
            .unwrap();
        source
            .conn
            .execute("UPDATE meta SET v = 7 WHERE k = 'applied_lsn'", [])
            .unwrap();
        let original_db = std::fs::read(&source_path).unwrap();
        let original_wal = std::fs::read(&source_wal).unwrap();
        let staged = tempfile::tempdir().unwrap();
        let staged_path = staged.path().join("state.db");
        std::fs::copy(&source_path, &staged_path).unwrap();
        std::fs::copy(&source_wal, staged.path().join("state.db-wal")).unwrap();
        let connection =
            Connection::open_with_flags(&staged_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let reader = StateDb::read_only(connection).unwrap();
        assert_eq!(reader.applied_lsn().unwrap(), 7);
        assert!(
            reader
                .conn
                .execute("UPDATE meta SET v = 8 WHERE k = 'applied_lsn'", [],)
                .is_err()
        );
        assert_eq!(reader.applied_lsn().unwrap(), 7);
        drop(reader);
        assert_eq!(std::fs::read(&source_path).unwrap(), original_db);
        assert_eq!(std::fs::read(&source_wal).unwrap(), original_wal);
        assert!(StateDb::read_only(Connection::open_in_memory().unwrap()).is_err());
    }

    /// #1315: the key list stops one key past either cap, so a caller never
    /// reads the whole set to learn that it is over.
    #[test]
    fn kv_keys_stops_one_key_past_its_caps() {
        let db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        for k in ["a1", "a2", "a3", "a4", "b1"] {
            db.conn
                .execute(
                    "INSERT INTO kv (kind, key, k, value, lsn) VALUES ('counter', 'a', ?1, x'00', 0)",
                    [k],
                )
                .unwrap();
        }
        let keys = |prefix, max_keys, max_bytes| {
            db.kv_keys("counter", "a", prefix, max_keys, max_bytes)
                .unwrap()
        };
        assert_eq!(keys("a", 4, 8), ["a1", "a2", "a3", "a4"]);
        assert_eq!(keys("", 9, 99), ["a1", "a2", "a3", "a4", "b1"]);
        assert_eq!(keys("a", 2, 99), ["a1", "a2", "a3"]);
        assert_eq!(keys("a", 9, 5), ["a1", "a2", "a3"]);
        assert!(keys("c", 0, 0).is_empty());
    }

    fn actor() -> Option<pb::ActorRef> {
        Some(pb::ActorRef {
            kind: "counter".into(),
            key: "a".into(),
        })
    }

    fn causal(root: &str) -> Option<pb::CausalKey> {
        Some(pb::CausalKey {
            root: root.into(),
            path: vec![],
        })
    }

    fn http_input() -> Option<pb::Input> {
        Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput::default())),
        })
    }

    fn message_input() -> Option<pb::Input> {
        Some(pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::Operator as i32,
                ..Default::default()
            })),
        })
    }

    fn begin(exec: &str, root: &str, input: Option<pb::Input>) -> Record {
        Record::TurnBegin(pb::TurnBegin {
            execution_id: exec.into(),
            actor: actor(),
            causal_key: causal(root),
            input,
            ..Default::default()
        })
    }

    fn turn(exec: &str, root: &str, input: Option<pb::Input>) -> Record {
        Record::TurnRecord(pb::TurnRecord {
            execution_id: exec.into(),
            actor: actor(),
            causal_key: causal(root),
            input,
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn turn_with_effects(exec: &str, root: &str) -> Record {
        let mut t = turn(exec, root, http_input());
        let Record::TurnRecord(r) = &mut t else {
            unreachable!("turn() builds a TurnRecord");
        };
        r.effects.push(pb::EffectRecord::default());
        t
    }

    /// Issue #1176: a kind has history from its first applied turn on, and
    /// only that kind. A direct deploy over it answers `VERIFY_REQUIRED`.
    #[test]
    fn a_kind_has_history_from_its_first_turn() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        assert!(!db.kind_has_history("counter").unwrap());
        db.apply(&[
            committed(1, begin("e1", "r1", message_input())),
            committed(2, turn("e1", "r1", message_input())),
        ])
        .unwrap();
        assert!(db.kind_has_history("counter").unwrap());
        assert!(!db.kind_has_history("notes").unwrap());
    }

    /// Review H1/H2 (v0.1): a failed turn whose successful call has a
    /// sealed request (privacy mode) or bytes that no longer decode (the old
    /// byte-level scrub) is applied: the orphan comes from the plain target
    /// and the derived message id, never from the payload. Data directories
    /// with such records start again.
    #[test]
    fn a_failed_turns_call_with_unreadable_payloads_is_applied() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        let mut t = turn("e1", "r1", message_input());
        let Record::TurnRecord(r) = &mut t else {
            unreachable!("turn() builds a TurnRecord");
        };
        r.outcome = Some(pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            ..Default::default()
        });
        let sealed = Some(pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed::default())),
        });
        let garbage = Some(pb::Sealable::new_plain(None, vec![0x0e, 0xff, 0x16, 0x07]));
        for (ordinal, request) in [(1, sealed), (2, garbage)] {
            r.effects.push(pb::EffectRecord {
                ordinal,
                kind: "actor.call".into(),
                target: format!("actor:counter/b{ordinal}"),
                status: pb::EffectStatus::Ok as i32,
                request: request.clone(),
                response: request,
                ..Default::default()
            });
        }
        db.apply(&[
            committed(1, begin("e1", "r1", message_input())),
            committed(2, t),
        ])
        .unwrap();
        let orphans = db.orphans(false).unwrap();
        assert_eq!(orphans.len(), 2, "{orphans:?}");
        let parent = causal("r1").unwrap();
        for (o, ordinal) in orphans.iter().zip([1u32, 2]) {
            assert_eq!(o.callee.key, format!("b{ordinal}"));
            assert_eq!(
                o.call_message_id,
                kronik_core::causal::message_id(&parent, ordinal)
            );
            assert_eq!(o.callee_turn, "");
        }
    }

    /// The failed caller turn of a call that timed out, with a compensation
    /// when `compensate`, and the callee's turn of that call (#30).
    fn timed_out_caller(root: &str, compensate: bool) -> (Record, String, Record) {
        let parent = causal(root).unwrap();
        let call_id = kronik_core::causal::message_id(&parent, 1);
        let callee = pb::ActorRef {
            kind: "counter".into(),
            key: "b".into(),
        };
        let compensations = if compensate {
            let key = kronik_core::causal::compensation(
                &parent,
                &kronik_core::ids::ActorRef::from_pb(&callee),
                1,
                &kronik_core::ids::ActorRef::from_pb(&callee),
            );
            vec![pb::OutboundMessage {
                to: Some(callee.clone()),
                msg: Some(pb::Message {
                    name: "undo".into(),
                    body: Some(pb::Sealable::new_plain(None, Vec::new())),
                    ..Default::default()
                }),
                ordinal: 1,
                message_id: kronik_core::causal::causal_id(&key),
            }]
        } else {
            Vec::new()
        };
        let caller = Record::TurnRecord(pb::TurnRecord {
            execution_id: format!("{root}-caller"),
            actor: actor(),
            causal_key: Some(parent.clone()),
            input: message_input(),
            effects: vec![pb::EffectRecord {
                ordinal: 1,
                kind: "actor.call".into(),
                target: "actor:counter/b".into(),
                status: pb::EffectStatus::Timeout as i32,
                error: "CALL_TIMEOUT".into(),
                ..Default::default()
            }],
            compensations,
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Failed as i32,
                ..Default::default()
            }),
            ..Default::default()
        });
        let callee_turn = |committed: bool| {
            Record::TurnRecord(pb::TurnRecord {
                execution_id: format!("{root}-callee"),
                actor: Some(callee.clone()),
                causal_key: Some(kronik_core::causal::child(
                    &parent,
                    &kronik_core::ids::ActorRef::from_pb(&actor().unwrap()),
                    1,
                )),
                input: Some(pb::Input {
                    kind: Some(pb::input::Kind::Message(pb::MessageInput {
                        source: pb::MessageSource::Call as i32,
                        sender: actor(),
                        message_id: call_id.clone(),
                        msg: Some(pb::Message {
                            name: "increment".into(),
                            body: Some(pb::Sealable::new_plain(None, Vec::new())),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })),
                }),
                outcome: Some(pb::Outcome {
                    kind: if committed {
                        pb::OutcomeKind::Committed
                    } else {
                        pb::OutcomeKind::Failed
                    } as i32,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        let callee = callee_turn(root.ends_with("ok"));
        (caller, call_id, callee)
    }

    #[test]
    fn remote_call_decisions_outlive_the_reply_and_release_only_committed_changes() {
        for (root, state) in [
            ("remote-ok", CallState::Committed),
            ("remote-failed", CallState::Failed),
        ] {
            let (caller, id, mut callee) = timed_out_caller(root, true);
            let input = callee.turn_mut().unwrap().input.as_mut().unwrap();
            let Some(pb::input::Kind::Message(m)) = &mut input.kind else {
                panic!()
            };
            m.remote_call = true;
            let mut receiver = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
            receiver.apply(&[committed(1, callee)]).unwrap();
            receiver.compact(2, 0).unwrap();
            assert!(receiver.call_outcome(&id).unwrap().is_none());
            assert_eq!(receiver.probe_call(&id, "").unwrap(), Some((1, state)));

            let mut sender = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
            sender.apply(&[committed(1, caller)]).unwrap();
            let receipt = pb::CallReceipt {
                call_message_id: id,
                callee: Some(pb::ActorRef {
                    kind: "counter".into(),
                    key: "b".into(),
                }),
                shard: 1,
                lsn: 1,
                state: state as i32,
            };
            sender
                .apply(&[committed(2, Record::CallReceipt(receipt))])
                .unwrap();
            assert!(sender.waiting_timed_out_calls().unwrap().is_empty());
            let expected = usize::from(state == CallState::Committed);
            assert_eq!(sender.orphans(false).unwrap().len(), expected);
            assert_eq!(sender.mailbox().unwrap().len(), expected);
        }
    }

    #[test]
    fn a_rebased_remote_call_releases_its_compensation_at_the_local_finish() {
        let (caller, id, callee) = timed_out_caller("remote-ok", true);
        let actor = callee.turn().unwrap().actor.clone();
        let receipt = Record::CallReceipt(pb::CallReceipt {
            call_message_id: id.clone(),
            callee: actor.clone(),
            shard: 1,
            lsn: 92,
            state: CallState::Failed as i32,
        });
        let finish = pb::RebaseFinish {
            input: Some(pb::MessageInput {
                source: pb::MessageSource::Call as i32,
                message_id: id.clone(),
                ..Default::default()
            }),
            actor,
            committed: true,
        };
        let rebase = |part| {
            Record::StateRebase(pb::StateRebase {
                rebase_id: "r-1".into(),
                part: Some(part),
            })
        };
        let records = [
            committed(1, caller),
            committed(2, receipt),
            committed(
                3,
                rebase(RebasePart::Delivery(pb::RebaseDelivery {
                    action: Some(pb::rebase_delivery::Action::Finish(finish)),
                })),
            ),
            committed(
                4,
                rebase(RebasePart::Switch(pb::RebaseSwitch {
                    base_lsn: 1,
                    deliveries: 1,
                    deployment: Some(pb::Deployment {
                        epoch: 2,
                        cause: pb::DeploymentCause::Rollback as i32,
                        verified_shards: vec![2, 92],
                        verified_through_lsn: 2,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            ),
        ];
        let main = crate::Store::memory().unwrap();
        main.apply(&records[..3]).unwrap();
        assert!(main.db().mailbox().unwrap().is_empty());
        main.apply_with(&records[3..], &mut |c| {
            let (id, sw) = c.record.rebase_switch().unwrap();
            crate::rebase::shadow_for(id, sw, c.lsn, None, &records, main.sealer_arc())
        })
        .unwrap();
        let db = main.db();
        assert!(db.waiting_timed_out_calls().unwrap().is_empty());
        let released = db.released_compensation(&id, 3).unwrap().unwrap();
        assert_eq!(db.mailbox().unwrap(), [released]);
        assert_eq!(db.orphans(false).unwrap()[0].call_message_id, id);
    }

    #[test]
    fn actor_pages_seek_past_the_cursor_even_late_in_one_kind() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn
            .execute_batch(
                "WITH RECURSIVE keys(n) AS (VALUES(0) UNION ALL \
                 SELECT n + 1 FROM keys WHERE n < 4095) \
                 INSERT INTO actors SELECT 'counter', printf('%04d', n), 1, 1, 1, 1, 0 FROM keys; \
                 INSERT INTO actors VALUES ('room', 'a', 1, 1, 1, 1, 0);",
            )
            .unwrap();
        for sql in [ACTORS_AFTER, ACTORS_OF_KIND] {
            crate::search_plan(&db.conn, sql, params!["counter", "4000", 8]);
        }
        db.conn.progress_handler(1_000, Some(|| true)).unwrap();
        for kind in [None, Some("counter")] {
            for (after, first) in [("0000", "0001"), ("4000", "4001")] {
                let page = db.actors(kind, Some(("counter", after)), 8).unwrap();
                assert_eq!(page.len(), 8);
                assert_eq!(page[0].key, first);
            }
        }
        let after = Some(("counter", "4094"));
        let page = db.actors(None, after, 2).unwrap();
        assert_eq!(page[0].key, "4095");
        assert_eq!(page[1].kind, "room");
        assert_eq!(db.actors(Some("counter"), after, 2).unwrap(), page[..1]);
        assert_eq!(db.actors(Some("room"), after, 2).unwrap(), page[1..]);
        assert!(
            db.actors(Some("counter"), Some(("room", "a")), 2)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn actor_timers_seek_by_owner_and_break_deadline_ties_by_id() {
        let db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let plan = crate::search_plan(&db.conn, ACTOR_TIMERS, ["counter", "a"]);
        assert!(
            plan.iter().any(|s| s.contains("kind=? AND key=?")),
            "{plan:?}"
        );
        db.conn
            .execute_batch(
                "INSERT INTO timers (kind, key, timer_id, due_ms, msg, causal, lsn) VALUES \
                 ('counter', 'a', 1, 30, x'', x'', 1), ('counter', 'a', 3, 10, x'', x'', 2), \
                 ('counter', 'b', 4, 10, x'', x'', 3), ('counter', 'a', 2, 10, x'', x'', 4);",
            )
            .unwrap();
        let ids = |actor| {
            db.timers(actor)
                .unwrap()
                .into_iter()
                .map(|t| t.timer_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(Some(("counter", "a"))), [2, 3, 1]);
        assert_eq!(ids(None), [2, 3, 4, 1]);
    }

    /// One page does not sort the sending turn's entire fanout or
    /// decode the bodies for other shards.
    #[test]
    fn a_mailbox_page_reads_only_its_share_of_a_large_turn() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn
            .execute_batch(
                "WITH RECURSIVE sends(n) AS (VALUES(0) UNION ALL \
                 SELECT n + 1 FROM sends WHERE n < 4095) \
                 INSERT INTO mailbox (message_id, to_kind, to_key, lsn, ordinal, input, causal) \
                 SELECT 'm' || n, 'counter', CASE WHEN n = 17 THEN 'sink' ELSE 'other' END, \
                 1, n, CASE WHEN n = 17 THEN x'' ELSE x'ff' END, x'' FROM sends",
            )
            .unwrap();
        db.conn.progress_handler(10_000, Some(|| true)).unwrap();
        let mut cursor = MailboxCursor::default();
        let mut ids = Vec::new();
        for _ in 0..2 {
            db.scan_mailbox(
                &mut cursor,
                16,
                |to| to.key == "sink",
                |row| {
                    ids.push(row.message_id);
                    true
                },
            )
            .unwrap();
        }
        assert_eq!(ids, ["m17"]);
    }

    #[test]
    fn mailbox_pages_follow_release_order_across_a_held_compensation() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let (caller, call_id, mut callee) = timed_out_caller("after-ok", true);
        let Record::TurnRecord(t) = &mut callee else {
            unreachable!()
        };
        for ordinal in [0, 1, u32::MAX] {
            t.messages.push(pb::OutboundMessage {
                message_id: format!("m{ordinal}"),
                to: t.actor.clone(),
                msg: Some(pb::Message::default()),
                ordinal,
            });
        }
        db.apply(&[committed(1, caller)]).unwrap();
        let mut cursor = MailboxCursor::default();
        assert!(
            db.scan_mailbox(&mut cursor, 1, |_| true, |_| panic!("still held"))
                .unwrap()
        );
        db.apply(&[committed(2, callee)]).unwrap();
        let compensation = db.released_compensation(&call_id, 2).unwrap().unwrap();
        let mut seen = Vec::new();
        for _ in 0..4 {
            assert!(
                !db.scan_mailbox(
                    &mut cursor,
                    1,
                    |_| true,
                    |row| {
                        seen.push((row.message_id, row.lsn));
                        true
                    },
                )
                .unwrap()
            );
        }
        assert_eq!(
            seen,
            [
                ("m0".into(), 2),
                ("m1".into(), 2),
                (format!("m{}", u32::MAX), 2),
                (compensation.message_id, 1),
            ]
        );
        assert!(
            db.scan_mailbox(&mut cursor, 1, |_| true, |_| panic!("duplicate"))
                .unwrap()
        );
    }

    /// #30: a call that timed out is an orphan, and its compensation is
    /// delivered, exactly when its callee's turn commits: whether that turn
    /// is applied before the failed caller's record or after it. A callee
    /// turn that failed changed nothing: no orphan, no compensation. While
    /// the callee's turn is not applied, the compensation is held.
    #[test]
    fn a_timed_out_call_is_an_orphan_once_its_callee_commits() {
        for (callee_first, root, compensate) in [
            (false, "after-ok", true),
            (true, "before-ok", true),
            (false, "after-failed", true),
            (true, "before-failed", true),
            (false, "plain-ok", false),
        ] {
            let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
            let (mut caller, call_id, mut callee) = timed_out_caller(root, compensate);
            for (record, at) in [(&mut caller, 10), (&mut callee, 20)] {
                if let Record::TurnRecord(t) = record {
                    t.released_logical_time_ms = at;
                }
            }
            let ok = root.ends_with("ok");
            let (first, second) = if callee_first {
                (callee.clone(), caller.clone())
            } else {
                (caller.clone(), callee.clone())
            };
            db.apply(&[committed(1, first)]).unwrap();
            if !callee_first {
                // The caller came first: nothing is known yet, nothing goes out.
                assert!(db.orphans(true).unwrap().is_empty(), "{root}");
                assert!(db.mailbox().unwrap().is_empty(), "{root}: held");
                assert!(db.released_compensation(&call_id, 1).unwrap().is_none());
            }
            db.apply(&[committed(2, second)]).unwrap();
            let orphans = db.orphans(true).unwrap();
            let mailbox = db.mailbox().unwrap();
            if !ok {
                assert!(orphans.is_empty(), "{root}: {orphans:?}");
                assert!(mailbox.is_empty(), "{root}: {mailbox:?}");
                let left: i64 = db
                    .conn
                    .query_row("SELECT count(*) FROM timed_out_calls", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(left, 0, "{root}");
                continue;
            }
            assert_eq!(orphans.len(), 1, "{root}");
            let o = &orphans[0];
            assert_eq!(o.call_message_id, call_id, "{root}");
            assert_eq!(o.callee.to_string(), "counter/b", "{root}");
            assert_eq!(o.caller_lsn, if callee_first { 2 } else { 1 }, "{root}");
            assert_eq!(o.compensation_id.is_some(), compensate, "{root}");
            if !compensate {
                assert!(mailbox.is_empty(), "{root}");
                continue;
            }
            assert_eq!(mailbox.len(), 1, "{root}: released");
            // The record that released it delivers it: the later one, 2, at
            // that record's release time.
            assert_eq!(
                mailbox[0].released_ms,
                Some(if callee_first { 10 } else { 20 }),
                "{root}"
            );
            let released = db.released_compensation(&call_id, 2).unwrap();
            assert_eq!(
                released.map(|r| r.message_id),
                o.compensation_id.clone(),
                "{root}"
            );
            assert!(db.released_compensation(&call_id, 1).unwrap().is_none());
            // The compensation's turn resolves the orphan and the wait.
            let Some(pb::input::Kind::Message(m)) = &mailbox[0].input.kind else {
                panic!("{root}: a compensation is a message");
            };
            assert_eq!(m.compensates, call_id, "{root}");
            let mut done = turn(
                &format!("{root}-comp"),
                root,
                mailbox[0].input.clone().into(),
            );
            if let Record::TurnRecord(t) = &mut done {
                t.actor = Some(pb::ActorRef {
                    kind: "counter".into(),
                    key: "b".into(),
                });
            }
            db.apply(&[committed(3, done)]).unwrap();
            assert!(db.mailbox().unwrap().is_empty(), "{root}");
            assert_eq!(db.orphans(false).unwrap().len(), 0, "{root}: resolved");
            assert!(db.released_compensation(&call_id, 2).unwrap().is_none());
        }
    }

    /// #1763: the base snapshot holds the caller's compensation. The callee
    /// releases it on main and again in the shadow, where the recomputed
    /// turn has no release time.
    #[test]
    fn a_recomputed_callee_clears_the_callers_release_time() {
        let main = crate::Store::memory().unwrap();
        let (mut caller, call_id, callee) = timed_out_caller("rebase-ok", true);
        let failed = caller.turn_mut().unwrap();
        failed.logical_time_ms = 3;
        failed.released_logical_time_ms = 10;
        main.apply(&[committed(1, caller)]).unwrap();
        assert!(main.db().mailbox().unwrap().is_empty());
        let base = tempfile::tempdir().unwrap();
        main.snapshot_to(base.path()).unwrap();

        let Record::TurnRecord(mut callee) = callee else {
            unreachable!()
        };
        callee.logical_time_ms = 15;
        callee.released_logical_time_ms = 20;
        let original = committed(2, Record::TurnRecord(callee.clone()));
        callee.released_logical_time_ms = 0;
        let rebased = |part| {
            Record::StateRebase(pb::StateRebase {
                rebase_id: "r-1".into(),
                part: Some(part),
            })
        };
        let staged = pb::state_rebase::Part::Turn(pb::RebasedTurn {
            fork_lsn: 1,
            record: Some(callee),
        });
        let records = [original, committed(3, rebased(staged))];
        main.apply(&records).unwrap();
        assert_eq!(main.db().mailbox().unwrap()[0].released_ms, Some(20));

        let switch = pb::state_rebase::Part::Switch(pb::RebaseSwitch {
            base_lsn: 1,
            first_turn_lsn: 3,
            last_turn_lsn: 3,
            turns: 1,
            deployment: Some(pb::Deployment {
                epoch: 2,
                cause: pb::DeploymentCause::Rollback as i32,
                ..Default::default()
            }),
            ..Default::default()
        });
        main.apply_with(&[committed(4, rebased(switch))], &mut |c| {
            let (id, sw) = c.record.rebase_switch().unwrap();
            crate::rebase::shadow_for(
                id,
                sw,
                c.lsn,
                Some((1, base.path())),
                &records,
                main.sealer_arc(),
            )
        })
        .unwrap();
        let mailbox = main.db().mailbox().unwrap();
        assert_eq!(mailbox.len(), 1);
        assert_eq!(mailbox[0].released_ms, None);
        assert_eq!(
            main.db().released_compensation(&call_id, 3).unwrap(),
            mailbox.into_iter().next()
        );
    }

    /// #80/ADR 0124: a callee committed, then its subject was erased, then
    /// the caller's failed record was applied. The saved answer is the
    /// tombstone now, but the callee still committed: the call is an orphan
    /// and the compensation it held is released, not dropped as a failed
    /// callee's.
    #[test]
    fn an_erased_saved_answer_keeps_a_failed_callers_compensation() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let (caller, call_id, mut callee) = timed_out_caller("erased-ok", true);
        let Record::TurnRecord(callee_turn) = &mut callee else {
            unreachable!()
        };
        callee_turn.outcome = Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Reply(pb::Message {
                name: "reply".into(),
                body: tagged("user:2", "NEEDLE"),
                ..Default::default()
            })),
            ..Default::default()
        });
        let erasure = Record::Erasure(pb::Erasure {
            subject: "user:2".into(),
            key_version: 1,
            ..Default::default()
        });
        db.apply(&[committed(1, callee), committed(2, erasure)])
            .unwrap();
        // The erasure tombstoned the saved answer without withdrawing the
        // callee's commit.
        let (_, saved) = db.call_outcome(&call_id).unwrap().unwrap();
        assert_eq!(saved.kind, pb::OutcomeKind::Committed as i32);
        assert!(call_outcome_committed(&saved));
        assert!(matches!(
            saved.output,
            Some(pb::outcome::Output::Reply(message))
                if message.body.as_ref().is_some_and(kronik_privacy::sealer::is_erased)
        ));

        db.apply(&[committed(3, caller)]).unwrap();
        let orphans = db.orphans(false).unwrap();
        assert_eq!(orphans.len(), 1, "{orphans:?}");
        assert_eq!(orphans[0].call_message_id, call_id);
        assert_eq!(orphans[0].callee.to_string(), "counter/b");
        assert_eq!(orphans[0].caller_lsn, 3);
        assert!(orphans[0].compensation_id.is_some(), "{orphans:?}");
        let released = db
            .released_compensation(&call_id, 3)
            .unwrap()
            .expect("the held compensation is released for the committed callee");
        assert_eq!(
            Some(&released.message_id),
            orphans[0].compensation_id.as_ref()
        );
        assert_eq!(
            db.mailbox()
                .unwrap()
                .iter()
                .map(|m| &m.message_id)
                .collect::<Vec<_>>(),
            vec![&released.message_id]
        );
    }

    #[test]
    fn config_history_interleaves_deployments_with_other_records_in_log_order() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let deployment = |epoch| {
            Record::Deployment(pb::Deployment {
                epoch,
                ..Default::default()
            })
        };
        let limits = Record::Limits(pb::Limits {
            epoch: 2,
            kind: "counter".into(),
            ..Default::default()
        });
        db.apply(&[
            committed(1, deployment(1)),
            committed(2, limits.clone()),
            committed(3, deployment(3)),
        ])
        .unwrap();
        assert_eq!(
            db.config_history().unwrap(),
            [(1, deployment(1)), (2, limits), (3, deployment(3))]
        );
    }

    /// #1070: a shard knows the epoch of each erasure it has, which a value
    /// from another shard is compared with; a `state.db` from before the
    /// column opens with epoch 0.
    #[test]
    fn an_erasure_keeps_its_epoch() {
        let erasure = |subject: &str, epoch| {
            Record::Erasure(pb::Erasure {
                subject: subject.into(),
                key_version: 1,
                epoch,
                ..Default::default()
            })
        };
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE erasures (subject TEXT PRIMARY KEY, key_version INTEGER NOT NULL, \
             lsn INTEGER NOT NULL) WITHOUT ROWID; \
             INSERT INTO erasures VALUES ('user:old', 2, 0);",
        )
        .unwrap();
        let mut db = StateDb::open(conn).unwrap();
        let old = ("user:old".to_owned(), 2, 0, 0);
        assert_eq!(db.erasure_records().unwrap(), vec![old.clone()]);

        db.apply(&[
            committed(1, erasure("user:1", 4)),
            committed(2, erasure("user:1", 6)),
        ])
        .unwrap();
        assert_eq!(
            db.erasure_records().unwrap(),
            vec![("user:1".to_owned(), 1, 2, 6), old]
        );
        assert_eq!(db.epoch_lsn(6).unwrap(), Some(2));
        assert_eq!(db.epoch_lsn(5).unwrap(), None);
        assert_eq!(db.config_epoch().unwrap(), 6);
    }

    /// An unreadable saved answer cannot keep plaintext or a failure: the
    /// erasure replaces it with a committed tombstone, so a caller that
    /// fails afterwards still owes the orphan (ADR 0124).
    #[test]
    fn an_erasure_replaces_an_unreadable_saved_answer_with_a_commit() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        db.conn
            .execute(
                "INSERT INTO deliveries (message_id, lsn, outcome, subject) \
                 VALUES ('unreadable', 0, x'00ff', 'user:1')",
                [],
            )
            .unwrap();
        db.apply(&[committed(
            1,
            Record::Erasure(pb::Erasure {
                subject: "user:1".into(),
                key_version: 2,
                ..Default::default()
            }),
        )])
        .unwrap();
        let (_, o) = db.call_outcome("unreadable").unwrap().unwrap();
        assert_eq!(o.kind, pb::OutcomeKind::Committed as i32);
        assert!(call_outcome_committed(&o));
        let Some(pb::outcome::Output::Reply(message)) = o.output else {
            panic!("the fallback did not keep a reply: {o:?}");
        };
        let body = message.body.unwrap();
        assert_eq!(body.value, Some(erased_value(2)));
        assert!(kronik_privacy::sealer::is_erased(&body));
    }

    /// A bulk window that mixes simple catch-up batches (counter-style
    /// HTTP turns) with normal-path batches (a message turn, a turn with
    /// an effect) must leave `applied_lsn` at the highest applied LSN,
    /// not rewind it to where the window started, and the store must
    /// accept the next consecutive batch afterwards. On an in-memory
    /// database the catch-up path defers all writes until
    /// `end_bulk_replay`, and the window covers the same records.
    #[test]
    fn bulk_replay_keeps_applied_lsn_monotonic_across_mixed_batches() {
        let dir = tempfile::tempdir().unwrap();
        for (kind, conn) in [
            (
                "file",
                Connection::open(dir.path().join("state.db")).unwrap(),
            ),
            ("memory", Connection::open_in_memory().unwrap()),
        ] {
            let mut db = StateDb::open(conn).unwrap();
            db.begin_bulk_replay().unwrap();
            // Simple batch: the counter-style catch-up path advances only
            // `catchup_lsn` (plus, on a file-backed database, the meta).
            db.apply(&[
                committed(1, begin("e1", "r1", http_input())),
                committed(2, turn("e1", "r1", http_input())),
            ])
            .unwrap();
            // Non-simple batch: a message-input turn and a turn with an
            // effect take the normal apply path.
            db.apply(&[
                committed(3, begin("e2", "r2", message_input())),
                committed(4, turn("e2", "r2", message_input())),
                committed(5, begin("e3", "r3", http_input())),
                committed(6, turn_with_effects("e3", "r3")),
            ])
            .unwrap();
            db.end_bulk_replay().unwrap();
            assert_eq!(db.applied_lsn().unwrap(), 6, "{kind}");
            db.apply(&[
                committed(7, begin("e4", "r4", http_input())),
                committed(8, turn("e4", "r4", http_input())),
            ])
            .unwrap();
            assert_eq!(db.applied_lsn().unwrap(), 8, "{kind}");
        }
    }

    /// Chaos at cc2cd52: a bulk replay whose batch ends between a turn's
    /// begin and its record (startup cuts batches at 131 072 records and
    /// at every segment) kept the finished turn in `open_turns` and
    /// `open_effects`, so the start re-ran it and sent its effect again.
    #[test]
    fn bulk_replay_closes_turns_begun_in_an_earlier_batch() {
        let effect = |exec: &str, ordinal: u32| {
            Record::EffectResult(pb::EffectResult {
                execution_id: exec.into(),
                effect: Some(pb::EffectRecord {
                    ordinal,
                    ..Default::default()
                }),
            })
        };
        let batches = [
            vec![
                committed(1, begin("e1", "r1", message_input())),
                committed(2, effect("e1", 0)),
                committed(3, begin("e2", "r2", message_input())),
                committed(4, turn("e2", "r2", message_input())),
            ],
            vec![
                committed(5, effect("e1", 1)),
                committed(6, turn("e1", "r1", message_input())),
            ],
            // Catch-up rows path for e3's begin, normal path for its record.
            vec![committed(7, begin("e3", "r3", http_input()))],
            vec![committed(8, turn("e3", "r3", message_input()))],
            vec![committed(9, begin("e4", "r4", http_input()))],
            vec![committed(10, begin("e5", "r5", message_input()))],
            vec![
                committed(10, begin("e5", "r5", message_input())),
                committed(11, effect("e5", 0)),
                committed(12, turn("e5", "r5", message_input())),
            ],
        ];
        let dir = tempfile::tempdir().unwrap();
        let open =
            |name: &str| StateDb::open(Connection::open(dir.path().join(name)).unwrap()).unwrap();
        let mut normal = open("normal.db");
        let mut bulk = open("bulk.db");
        bulk.begin_bulk_replay().unwrap();
        for b in &batches {
            normal.apply(b).unwrap();
            bulk.apply(b).unwrap();
        }
        bulk.end_bulk_replay().unwrap();
        for table in ["open_turns", "open_effects"] {
            assert_eq!(rows_of(&bulk, table), rows_of(&normal, table), "{table}");
        }
        let open_turns = bulk.open_turns().unwrap();
        assert_eq!(
            open_turns
                .iter()
                .map(|t| t.execution_id.as_str())
                .collect::<Vec<_>>(),
            ["e4"]
        );
        assert_eq!(rows_of(&bulk, "open_effects"), Vec::<String>::new());
    }

    fn rows_of(db: &StateDb, table: &str) -> Vec<String> {
        let mut st = db.conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let n = st.column_count();
        let mut rows: Vec<String> = st
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .map(|r| format!("{:?}", r.unwrap()))
            .collect();
        rows.sort();
        rows
    }

    /// A bulk replay's catch-up rows leave `state.db` as the normal apply
    /// path does: turns that begin in one run and end in the next, a begin
    /// left open, the last write of a key winning, a delete, per-segment
    /// times and the engine version.
    #[test]
    fn catchup_rows_match_the_normal_apply() {
        let write = |key: &str, value: Option<&[u8]>| pb::StateWrite {
            op: if value.is_some() {
                pb::StateOp::Set as i32
            } else {
                pb::StateOp::Delete as i32
            },
            key: key.into(),
            value: value.map(|v| pb::Sealable::new_plain(None, v.to_vec())),
        };
        let turn_at = |exec: &str, key: &str, time: u64, writes: Vec<pb::StateWrite>| {
            let mut t = turn(exec, exec, http_input());
            let Record::TurnRecord(r) = &mut t else {
                unreachable!("turn() builds a TurnRecord");
            };
            r.actor = Some(pb::ActorRef {
                kind: "counter".into(),
                key: key.into(),
            });
            r.logical_time_ms = time;
            r.engine_version = format!("engine-{time}");
            r.schema_version = time as u32;
            // Not rows: the two paths must ignore them alike.
            r.code_hash = vec![time as u8; 32];
            r.random_seed = vec![time.wrapping_add(1) as u8; 32];
            r.fuel_used = time;
            r.config_epoch = 2;
            r.memory_peak_bytes = time * 2;
            r.duration_us = time * 3;
            r.writes = writes;
            t
        };
        let at = |lsn: u64, segment: u64, record: Record| Committed {
            lsn,
            pos: Position {
                segment,
                offset: lsn * 10,
            },
            record,
        };
        let runs = [
            vec![
                at(1, 1, begin("e1", "e1", http_input())),
                at(2, 1, turn_at("e2", "a", 20, vec![write("n", Some(b"1"))])),
                at(
                    3,
                    1,
                    turn_at(
                        "e3",
                        "b",
                        10,
                        vec![write("n", Some(b"7")), write("m", None)],
                    ),
                ),
            ],
            vec![
                at(4, 1, turn("e1", "e1", http_input())),
                at(5, 4, begin("e5", "e5", http_input())),
                at(6, 4, turn_at("e6", "a", 30, vec![write("n", Some(b"2"))])),
                at(7, 4, turn_at("e7", "a", 25, vec![write("n", Some(b"3"))])),
                // A failed turn: its schema version and writes are not state.
                at(
                    8,
                    4,
                    with_outcome(
                        turn_at("e8", "a", 40, vec![write("n", Some(b"4"))]),
                        pb::Outcome {
                            kind: pb::OutcomeKind::Failed as i32,
                            error_code: "TURN_FAILED".into(),
                            ..Default::default()
                        },
                    ),
                ),
            ],
        ];
        let dir = tempfile::tempdir().unwrap();
        let open = |name: &str| {
            let db = StateDb::open(Connection::open(dir.path().join(name)).unwrap()).unwrap();
            db.conn
                .execute(
                    "INSERT INTO kv (kind, key, k, value, lsn) VALUES ('counter', 'b', 'm', x'00', 0)",
                    [],
                )
                .unwrap();
            db
        };
        let mut normal = open("normal.db");
        for run in &runs {
            normal.apply(run).unwrap();
        }
        let mut bulk = open("bulk.db");
        bulk.begin_bulk_replay().unwrap();
        for run in &runs {
            let rows = CatchupRows::of(run, bulk.catchup_applied().unwrap())
                .unwrap()
                .unwrap();
            bulk.apply_rows(rows).unwrap();
        }
        bulk.end_bulk_replay().unwrap();
        for table in [
            "actors",
            "kv",
            "turn_index",
            "open_turns",
            "open_effects",
            "trees",
            "segments",
            "meta",
        ] {
            assert_eq!(rows_of(&bulk, table), rows_of(&normal, table), "{table}");
        }
        assert_eq!(bulk.applied_lsn().unwrap(), 8);
        assert_eq!(rows_of(&bulk, "open_turns").len(), 1);
        assert_eq!(
            bulk.conn
                .query_row(
                    "SELECT schema_version FROM actors WHERE kind = 'counter' AND key = 'a'",
                    [],
                    |r| r.get::<_, u32>(0)
                )
                .unwrap(),
            25
        );
        assert_eq!(
            bulk.kv_get("counter", "a", "n").unwrap(),
            Some(b"3".to_vec())
        );
    }

    #[test]
    fn catchup_preserves_the_stored_engine_when_the_last_version_is_empty() {
        let record = |lsn, version: &str| {
            let id = format!("e{lsn}");
            let Record::TurnRecord(mut t) = turn(&id, &id, http_input()) else {
                unreachable!("turn() builds a TurnRecord");
            };
            t.engine_version = version.into();
            committed(lsn, Record::TurnRecord(t))
        };
        let mut normal = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let mut catchup = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let empty_begin = committed(6, begin("e6", "e6", http_input()));
        for (batch, expected) in [
            ([record(1, "A"), record(2, "")], None),
            ([record(3, ""), record(4, "B")], Some("B")),
            ([record(5, "A"), empty_begin], Some("B")),
        ] {
            normal.apply(&batch).unwrap();
            let rows = CatchupRows::of(&batch, catchup.applied_lsn().unwrap())
                .unwrap()
                .unwrap();
            catchup.apply_rows(rows).unwrap();
            assert_eq!(normal.engine_version().unwrap().as_deref(), expected);
            assert_eq!(catchup.engine_version().unwrap().as_deref(), expected);
        }
    }

    /// A record the full apply path materializes must never take the catch-up
    /// path, which writes no rows for these fields. The exhaustive pattern in
    /// [`simple_http`] makes a new `TurnRecord` field a build error until it is
    /// classified here or as materialized by [`CatchupRows::push`].
    #[test]
    fn catchup_rejects_a_turn_the_full_apply_materializes() {
        let base = || match turn("e1", "r1", http_input()) {
            Record::TurnRecord(t) => t,
            _ => unreachable!("turn() builds a TurnRecord"),
        };
        fn input(kind: pb::input::Kind) -> Option<pb::Input> {
            Some(pb::Input { kind: Some(kind) })
        }
        type Reject = fn(&mut pb::TurnRecord);
        let rejected: &[(&str, Reject)] = &[
            ("effects", |t| t.effects.push(pb::EffectRecord::default())),
            ("messages", |t| {
                t.messages.push(pb::OutboundMessage::default())
            }),
            ("timers", |t| t.timers.push(pb::TimerOp::default())),
            ("compensations", |t| {
                t.compensations.push(pb::OutboundMessage::default())
            }),
            ("sql_changes", |t| {
                t.sql_changes.push(pb::SqlChangeset::default())
            }),
            ("sql_schema", |t| {
                t.sql_schema.push(pb::SqlSchemaChange::default())
            }),
            ("connection_ops", |t| {
                t.connection_ops.push(pb::ConnectionOp::default())
            }),
            ("blob_refs", |t| {
                t.blob_refs.push(pb::BlobRefOp {
                    blob: Some(pb::BlobRef::default()),
                    ..Default::default()
                })
            }),
            ("HTTP idempotency key", |t| {
                t.input = input(pb::input::Kind::Http(pb::HttpInput {
                    idempotency_key: "k".into(),
                    ..Default::default()
                }))
            }),
            ("message input", |t| t.input = message_input()),
            ("timer input", |t| {
                t.input = input(pb::input::Kind::Timer(pb::TimerInput::default()))
            }),
            ("connection input", |t| {
                t.input = input(pb::input::Kind::Connection(pb::ConnectionInput::default()))
            }),
            ("migrate input", |t| {
                t.input = input(pb::input::Kind::Migrate(pb::MigrateInput::default()))
            }),
            ("no input", |t| t.input = None),
        ];
        let some = [committed(1, Record::TurnRecord(base()))];
        assert!(CatchupRows::of(&some, 0).unwrap().is_some());
        for (what, reject) in rejected {
            let mut t = base();
            reject(&mut t);
            let records = [committed(1, Record::TurnRecord(t))];
            assert!(
                CatchupRows::of(&records, 0).unwrap().is_none(),
                "catch-up accepted a turn whose {what} the full path applies"
            );
        }
    }

    fn tagged(subject: &str, text: &str) -> Option<pb::Sealable> {
        Some(pb::Sealable::new_plain(Some(subject.into()), text))
    }

    fn message(source: pb::MessageSource, id: &str, subject: &str) -> Option<pb::Input> {
        Some(pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: source as i32,
                message_id: id.into(),
                msg: Some(pb::Message {
                    name: "m".into(),
                    body: tagged(subject, "body"),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
    }
    /// A turn of `exec` for `subject` that schedules timer `id` and sends one
    /// message to `counter/b` (message id `"{exec}-m"`), both with the body
    /// `tagged(subject, "NEEDLE")`.
    fn scheduling_turn(exec: &str, subject: &str, id: u64) -> pb::TurnRecord {
        let Record::TurnRecord(mut t) = turn(
            exec,
            exec,
            message(pb::MessageSource::Operator, exec, subject),
        ) else {
            unreachable!("turn() builds a TurnRecord");
        };
        let msg = || {
            Some(pb::Message {
                name: "store".into(),
                body: tagged(subject, "NEEDLE"),
                ..Default::default()
            })
        };
        t.timers.push(pb::TimerOp {
            kind: pb::TimerOpKind::Schedule as i32,
            timer_id: id,
            due_ms: 1_000,
            msg: msg(),
            ordinal: 0,
        });
        t.messages.push(pb::OutboundMessage {
            to: Some(pb::ActorRef {
                kind: "counter".into(),
                key: "b".into(),
            }),
            msg: msg(),
            ordinal: 1,
            message_id: format!("{exec}-m"),
        });
        t
    }

    fn with_outcome(mut r: Record, outcome: pb::Outcome) -> Record {
        if let Record::TurnRecord(t) = &mut r {
            t.outcome = Some(outcome);
        }
        r
    }

    fn reply(subject: &str) -> pb::Outcome {
        pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Reply(pb::Message {
                body: tagged(subject, "reply"),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn indexed_plain(db: &StateDb) -> std::collections::BTreeSet<String> {
        let subjects = [
            "user:1".to_owned(),
            "user:2".to_owned(),
            "absent".to_owned(),
        ]
        .into();
        let indexed = db.pending_plain(&subjects).unwrap().into_iter().collect();
        assert_eq!(plain_subjects(&db.conn).unwrap(), indexed);
        indexed
    }

    #[test]
    fn privacy_probes_have_a_fixed_instruction_budget_with_unrelated_rows() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn.execute_batch(
            "CREATE TEMP TABLE noise AS WITH RECURSIVE n(i) AS (
                VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 4096
             ) SELECT i, 'other:' || i AS subject FROM n;
             INSERT INTO plain_log SELECT subject, i, 1 FROM noise;
             INSERT INTO kv SELECT 'k','a',i,x'',subject,i,0 FROM noise;
             INSERT INTO mailbox (message_id,to_kind,to_key,lsn,ordinal,input,causal,subject)
               SELECT i,'k','a',i,0,x'',x'',subject FROM noise;
             INSERT INTO timers (kind,key,timer_id,due_ms,msg,causal,lsn,subject)
               SELECT 'k','a',i,0,x'',x'',i,subject FROM noise;
             INSERT INTO deliveries (message_id,lsn,outcome,subject) SELECT i,i,x'',subject FROM noise;
             INSERT INTO dead_letters (lsn,kind,key,input,error_code,message,subject)
               SELECT i,'k','a',x'','X','',subject FROM noise;
             INSERT INTO ingress_keys (kind,key,idem_key,request_hash,lsn,logical_time_ms,outcome,subject)
               SELECT 'k','a',i,x'',i,0,x'',subject FROM noise;
             INSERT INTO open_effects SELECT 'e',i,x'',subject,subject FROM noise;
             INSERT INTO blobs SELECT i,0,subject,0,i,i,0,NULL FROM noise;",
        ).unwrap();
        db.conn.progress_handler(1000, Some(|| true)).unwrap();
        assert!(
            db.pending_plain(&["absent".into()].into())
                .unwrap()
                .is_empty()
        );
        assert_eq!(db.plain_values_of("absent").unwrap(), 0);
        assert_eq!(db.plain_values_of("other:42").unwrap(), 1);
        assert!(db.erased_subject_blobs().unwrap().is_empty());
    }

    #[test]
    fn plain_log_counts_follow_batch_retries_bulk_replay_reseal_and_retention() {
        let store = crate::Store::memory().unwrap();
        let entry = |lsn, segment| {
            let id = format!("t{lsn}");
            let mut c = committed(
                lsn,
                with_outcome(turn(&id, &id, http_input()), reply("user:1")),
            );
            c.pos.segment = segment;
            c
        };
        let mut batch = [entry(1, 1), entry(2, 1), entry(3, 3)];
        store.apply_log(&mut batch).unwrap();
        store.apply_log(&mut batch).unwrap();
        let mut rows = CatchupRows::new(3);
        assert!(rows.push_log(&mut entry(4, 4)).unwrap());
        store.apply_catchup(rows).unwrap();
        let mut db = store.db();
        assert_eq!(db.plain_values_of("user:1").unwrap(), 4);
        db.compact(3, 0).unwrap();
        assert_eq!(db.plain_values_of("user:1").unwrap(), 2);
        db.fix_reseal(3, &[], &[], &[]).unwrap();
        assert_eq!(db.plain_values_of("user:1").unwrap(), 1);
    }

    #[test]
    fn legacy_open_effects_index_both_plain_subjects() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE open_effects (execution_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
            record BLOB NOT NULL, PRIMARY KEY (execution_id, ordinal)) WITHOUT ROWID;",
        )
        .unwrap();
        let effect = pb::EffectRecord {
            request: tagged("user:1", "request"),
            response: tagged("user:2", "response"),
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO open_effects VALUES ('e', 0, ?1)",
            [effect.encode_to_vec()],
        )
        .unwrap();
        let mut db = StateDb::open(conn).unwrap();
        assert_eq!(indexed_plain(&db).len(), 2);
        db.apply(&[committed(
            1,
            Record::Erasure(pb::Erasure {
                subject: "user:1".into(),
                ..Default::default()
            }),
        )])
        .unwrap();
        assert_eq!(indexed_plain(&db), ["user:2".into()].into());
    }

    /// H9: an erasure deletes the subject's dead letters and saved ingress
    /// responses and tombstones its saved call responses; another
    /// subject's rows stay.
    #[test]
    fn erasure_reaches_saved_responses_and_dead_letters() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        let failed = pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            error_code: "TURN_FAILED".into(),
            ..Default::default()
        };
        let op = pb::MessageSource::Operator;
        let idem = Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                idempotency_key: "k1".into(),
                ..Default::default()
            })),
        });
        let batch = [
            with_outcome(turn("e1", "r1", message(op, "a", "user:1")), failed.clone()),
            with_outcome(turn("e2", "r2", message(op, "b", "user:2")), failed),
            with_outcome(turn("e3", "r3", idem), reply("user:1")),
            with_outcome(
                turn("e4", "r4", message(pb::MessageSource::Call, "c1", "user:1")),
                reply("user:1"),
            ),
            Record::Erasure(pb::Erasure {
                subject: "user:1".into(),
                key_version: 1,
                ..Default::default()
            }),
        ];
        let batch: Vec<_> = batch
            .into_iter()
            .enumerate()
            .map(|(i, r)| committed(i as u64 + 1, r))
            .collect();
        db.apply(&batch[..4]).unwrap();
        assert_eq!(indexed_plain(&db).len(), 2);
        assert_eq!(db.dead_letters(0, 10).unwrap().len(), 2);
        assert!(db.ingress("counter", "a", "k1").unwrap().is_some());
        db.apply(&batch[4..]).unwrap();
        assert_eq!(indexed_plain(&db), ["user:2".to_owned()].into());
        let dl = db.dead_letters(0, 10).unwrap();
        assert_eq!(dl.iter().map(|d| d.lsn).collect::<Vec<_>>(), vec![2]);
        assert!(db.ingress("counter", "a", "k1").unwrap().is_none());
        // The call stays delivered; a repeat gets the tombstone, not a rerun,
        // and the callee's commit is still in the saved answer (ADR 0124).
        assert_eq!(db.delivery("c1").unwrap(), Some(4));
        let (lsn, o) = db.call_outcome("c1").unwrap().unwrap();
        assert_eq!(lsn, 4);
        assert_eq!(o.kind, pb::OutcomeKind::Committed as i32);
        assert!(o.error_code.is_empty());
        assert!(call_outcome_committed(&o));
        let Some(pb::outcome::Output::Reply(message)) = o.output else {
            panic!("the saved answer lost its reply: {o:?}");
        };
        let body = message.body.unwrap();
        assert_eq!(body.subject.as_deref(), Some("user:1"));
        assert!(
            kronik_privacy::sealer::is_erased(&body),
            "the saved answer is not the tombstone: {body:?}"
        );
    }

    /// Issue #31: a reseal seals the bodies a rewritten turn left queued
    /// (timers and undelivered messages), the completeness scan names a
    /// subject while one of its values in state.db is plain, and an erasure
    /// tombstones the subject's queued bodies, plain ones too, so the turn
    /// that would hand one to a guest meets an erased input instead.
    #[test]
    fn queued_bodies_are_resealed_and_erased() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        let (t1, t2) = (
            scheduling_turn("e1", "user:1", 1),
            scheduling_turn("e2", "user:2", 2),
        );
        db.apply(&[
            committed(1, Record::TurnRecord(t1.clone())),
            committed(2, Record::TurnRecord(t2)),
        ])
        .unwrap();
        assert_eq!(
            indexed_plain(&db),
            ["user:1".to_owned(), "user:2".to_owned()].into()
        );
        let queued = |db: &StateDb| -> (pb::Sealable, pb::Sealable) {
            let timer = db
                .timers(None)
                .unwrap()
                .into_iter()
                .find(|t| t.timer_id == 1)
                .unwrap();
            let mail = db
                .mailbox()
                .unwrap()
                .into_iter()
                .find(|m| m.message_id == "e1-m")
                .unwrap();
            let Some(pb::input::Kind::Message(m)) = mail.input.kind else {
                panic!("not a message: {mail:?}");
            };
            (timer.msg.body.unwrap(), m.msg.and_then(|m| m.body).unwrap())
        };
        // Reseal rewrites e1 with sealed bodies; the rows it still owns follow.
        let sealed = pb::Sealed {
            key_version: 1,
            nonce: vec![1; 24],
            ciphertext: vec![2; 8],
        };
        let mut resealed = t1;
        kronik_proto::sealables::turn_mut(&mut resealed, &mut |s| {
            if s.subject.as_deref() == Some("user:1") {
                s.value = Some(pb::sealable::Value::Sealed(sealed.clone()));
            }
        });
        db.fix_reseal(0, &[], &[(1, resealed)], &[]).unwrap();
        let (timer, mail) = queued(&db);
        for v in [&timer, &mail] {
            assert_eq!(
                v.value,
                Some(pb::sealable::Value::Sealed(sealed.clone())),
                "{v:?}"
            );
        }
        assert_eq!(indexed_plain(&db), ["user:2".to_owned()].into());
        // Erasing user:2 (no key: version 0) tombstones its plain bodies and
        // leaves user:1's.
        db.apply(&[committed(
            3,
            Record::Erasure(pb::Erasure {
                subject: "user:2".into(),
                key_version: 0,
                ..Default::default()
            }),
        )])
        .unwrap();
        assert!(indexed_plain(&db).is_empty());
        let timer = db
            .timers(None)
            .unwrap()
            .into_iter()
            .find(|t| t.timer_id == 2)
            .unwrap();
        assert_eq!(timer.msg.body.unwrap().value, Some(erased_value(0)));
        let mail = db
            .mailbox()
            .unwrap()
            .into_iter()
            .find(|m| m.message_id == "e2-m")
            .unwrap();
        let Some(pb::input::Kind::Message(m)) = mail.input.kind else {
            panic!("not a message: {mail:?}");
        };
        assert_eq!(
            m.msg.and_then(|m| m.body).unwrap().value,
            Some(erased_value(0))
        );
        assert_eq!(queued(&db), (timer_or(&sealed), timer_or(&sealed)));
        // The tombstone opens as erased whatever the keystore holds.
        let tomb = pb::Sealable {
            subject: Some("user:2".into()),
            value: Some(erased_value(0)),
        };
        let opened = kronik_privacy::sealer::Sealer::plain().open(&tomb);
        assert!(
            matches!(opened, kronik_privacy::sealer::Opened::Erased { .. }),
            "{opened:?}"
        );
    }

    /// Issue #188: a failed connection frame or close is stored in
    /// `dead_letters` with its input. Reseal rewrites that input to the
    /// sealed record, so `plain_subjects` (what `privacy status` counts in
    /// `state.db`) no longer names the subject for that row alone.
    #[test]
    fn connection_dead_letters_are_resealed() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        let failed = pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            error_code: "TURN_FAILED".into(),
            ..Default::default()
        };
        let connection = |subject: &str, event: pb::connection_input::Event| pb::Input {
            kind: Some(pb::input::Kind::Connection(pb::ConnectionInput {
                connection: format!("c-{subject}"),
                event: Some(event),
                ..Default::default()
            })),
        };
        let frame = connection(
            "user:1",
            pb::connection_input::Event::Frame(pb::ConnectionFrame {
                seq: 0,
                frame: Some(pb::Frame {
                    data: tagged("user:1", "FRAMEPLAIN"),
                    ..Default::default()
                }),
            }),
        );
        let close = connection(
            "user:2",
            pb::connection_input::Event::Close(pb::ConnectionClose {
                cause: pb::CloseCause::Client as i32,
                reason: tagged("user:2", "CLOSEPLAIN"),
                ..Default::default()
            }),
        );
        let turn_of = |exec: &str, input: pb::Input| match with_outcome(
            turn(exec, exec, Some(input)),
            failed.clone(),
        ) {
            Record::TurnRecord(t) => t,
            _ => unreachable!("turn() builds a TurnRecord"),
        };
        let frame_turn = turn_of("e1", frame);
        let close_turn = turn_of("e2", close);
        db.apply(&[
            committed(1, Record::TurnRecord(frame_turn.clone())),
            committed(2, Record::TurnRecord(close_turn.clone())),
        ])
        .unwrap();
        assert_eq!(
            indexed_plain(&db),
            ["user:1".to_owned(), "user:2".to_owned()].into()
        );
        let sealed = pb::Sealed {
            key_version: 1,
            nonce: vec![1; 24],
            ciphertext: vec![2; 8],
        };
        let reseal = |mut t: pb::TurnRecord| {
            kronik_proto::sealables::turn_mut(&mut t, &mut |s| {
                if s.subject.is_some() {
                    s.value = Some(pb::sealable::Value::Sealed(sealed.clone()));
                }
            });
            t
        };
        let resealed_frame = reseal(frame_turn);
        let resealed_close = reseal(close_turn);
        let stored = |db: &StateDb, lsn| db.dead_letter(lsn).unwrap().unwrap().input;
        let close_before = stored(&db, 2);
        db.fix_reseal(0, &[], &[(1, resealed_frame.clone())], &[])
            .unwrap();
        assert_eq!(
            stored(&db, 1),
            resealed_frame.input.clone().unwrap(),
            "the frame dead letter is not the resealed record"
        );
        assert_eq!(
            stored(&db, 2),
            close_before,
            "the close was rewritten early"
        );
        assert_eq!(indexed_plain(&db), ["user:2".to_owned()].into());
        db.fix_reseal(0, &[], &[(2, resealed_close.clone())], &[])
            .unwrap();
        assert_eq!(stored(&db, 2), resealed_close.input.clone().unwrap());
        assert!(indexed_plain(&db).is_empty());
    }

    /// Issue #72: the recorded effects of a turn still open hold a plain
    /// value of a subject (privacy mode off). An erasure tombstones it in
    /// `open_effects`, so a re-run cannot hand it to the guest, and a reseal
    /// that rewrites the effect result rewrites the row too.
    #[test]
    fn open_effects_are_erased_and_resealed() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        let effect = |subject: &str, ordinal: u32| pb::EffectRecord {
            ordinal,
            kind: "http.fetch".into(),
            response: tagged(subject, "NEEDLE"),
            ..Default::default()
        };
        let result = |exec: &str, e: pb::EffectRecord| {
            Record::EffectResult(pb::EffectResult {
                execution_id: exec.into(),
                effect: Some(e),
            })
        };
        db.apply(&[
            committed(1, begin("e1", "r1", message_input())),
            committed(2, result("e1", effect("user:1", 1))),
            committed(3, result("e1", effect("user:2", 2))),
        ])
        .unwrap();
        assert_eq!(
            indexed_plain(&db),
            ["user:1".to_owned(), "user:2".to_owned()].into()
        );
        let mut resealed = effect("user:2", 2);
        let sealed = pb::Sealed {
            key_version: 1,
            nonce: vec![1; 24],
            ciphertext: vec![2; 8],
        };
        resealed.response.as_mut().unwrap().value =
            Some(pb::sealable::Value::Sealed(sealed.clone()));
        db.fix_reseal(0, &[], &[], &[("e1".to_owned(), resealed)])
            .unwrap();
        db.apply(&[committed(
            4,
            Record::Erasure(pb::Erasure {
                subject: "user:1".into(),
                key_version: 0,
                ..Default::default()
            }),
        )])
        .unwrap();
        let rows = db.open_effects("e1").unwrap();
        assert_eq!(
            rows.iter()
                .map(|e| e.response.as_ref().unwrap().value.clone().unwrap())
                .collect::<Vec<_>>(),
            [erased_value(0), pb::sealable::Value::Sealed(sealed)]
        );
        assert!(indexed_plain(&db).is_empty());
    }

    fn timer_or(sealed: &pb::Sealed) -> pb::Sealable {
        pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(sealed.clone())),
        }
    }

    /// H9: a database from before the `subject` columns gains them, filled
    /// from the blobs, and loses the rows of subjects erased before.
    #[test]
    fn old_databases_gain_subjects_and_lose_erased_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE dead_letters (
               lsn INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, input BLOB NOT NULL,
               error_code TEXT NOT NULL, message TEXT NOT NULL, resent_as INTEGER);
             CREATE TABLE ingress_keys (
               kind TEXT NOT NULL, key TEXT NOT NULL, idem_key TEXT NOT NULL,
               request_hash BLOB NOT NULL, lsn INTEGER NOT NULL, logical_time_ms INTEGER NOT NULL,
               outcome BLOB NOT NULL,
               PRIMARY KEY (kind, key, idem_key)) WITHOUT ROWID;
             CREATE TABLE deliveries (
               message_id TEXT PRIMARY KEY, lsn INTEGER NOT NULL, outcome BLOB) WITHOUT ROWID;
             CREATE TABLE erasures (
               subject TEXT PRIMARY KEY, key_version INTEGER NOT NULL, lsn INTEGER NOT NULL) WITHOUT ROWID;
             INSERT INTO erasures VALUES ('user:1', 1, 9);",
        )
        .unwrap();
        let op = pb::MessageSource::Operator;
        for (lsn, subject) in [(1, "user:1"), (2, "user:2")] {
            conn.execute(
                "INSERT INTO dead_letters VALUES (?1, 'counter', 'a', ?2, 'X', '', NULL)",
                params![lsn, message(op, "m", subject).unwrap().encode_to_vec()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ingress_keys VALUES ('counter', 'a', ?1, x'', ?2, 0, ?3)",
                params![subject, lsn, reply(subject).encode_to_vec()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO deliveries VALUES (?1, ?2, ?3)",
                params![subject, lsn, reply(subject).encode_to_vec()],
            )
            .unwrap();
        }
        let db = StateDb::open(conn).unwrap();
        let subjects = |sql: &str| -> Vec<Option<String>> {
            let mut st = db.conn.prepare(sql).unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let two = vec![Some("user:2".to_owned())];
        assert_eq!(subjects("SELECT subject FROM dead_letters"), two);
        assert_eq!(subjects("SELECT subject FROM ingress_keys"), two);
        assert_eq!(
            subjects("SELECT subject FROM deliveries ORDER BY lsn"),
            vec![None, Some("user:2".to_owned())]
        );
        let (_, o) = db.call_outcome("user:1").unwrap().unwrap();
        assert_eq!(o.kind, pb::OutcomeKind::Committed as i32);
        assert!(call_outcome_committed(&o));
        let Some(pb::outcome::Output::Reply(message)) = o.output else {
            panic!("the migrated answer lost its reply: {o:?}");
        };
        assert!(
            kronik_privacy::sealer::is_erased(message.body.as_ref().unwrap()),
            "{:?}",
            message.body
        );
    }

    /// Issue #161: subject deletes and queued-body tombstones use an index.
    /// A large unrelated kv table and mailbox are not scanned to erase one
    /// subject.
    #[test]
    #[allow(clippy::disallowed_methods)] // the bound is wall time, not logical time
    fn erasure_subject_probes_search_instead_of_scanning() {
        let conn = Connection::open_in_memory().unwrap();
        let mut db = StateDb::open(conn).unwrap();
        db.apply(&[
            committed(1, Record::TurnRecord(scheduling_turn("e1", "user:1", 1))),
            committed(2, Record::TurnRecord(scheduling_turn("e2", "user:2", 2))),
        ])
        .unwrap();
        {
            let tx = db.conn.unchecked_transaction().unwrap();
            {
                let mut kv = tx
                    .prepare(
                        "INSERT INTO kv (kind, key, k, value, subject, lsn, sealed) \
                         VALUES ('counter', 'a', ?1, x'00', 'other', 1, 0)",
                    )
                    .unwrap();
                let mut mail = tx
                    .prepare(
                        "INSERT INTO mailbox \
                         (message_id, to_kind, to_key, lsn, ordinal, input, causal, subject) \
                         VALUES (?1, 'counter', 'z', 1, 0, x'', x'', 'other')",
                    )
                    .unwrap();
                for n in 0..20_000 {
                    kv.execute([format!("k{n}")]).unwrap();
                    mail.execute([format!("other-{n}")]).unwrap();
                }
            }
            tx.commit().unwrap();
        }
        for sql in super::SUBJECT_DELETES
            .iter()
            .copied()
            .chain([super::TIMER_SUBJECT_PROBE, super::MAILBOX_SUBJECT_PROBE])
        {
            crate::assert_search(&db.conn, sql, "user:1");
        }
        let before = crate::snapshot::hash_for_test(&db, &["timers", "mailbox"]);
        db.conn
            .execute("UPDATE timers SET subject = 'rewritten'", [])
            .unwrap();
        db.conn
            .execute(
                "UPDATE mailbox SET subject = 'rewritten' WHERE message_id IN ('e1-m', 'e2-m')",
                [],
            )
            .unwrap();
        assert_eq!(
            crate::snapshot::hash_for_test(&db, &["timers", "mailbox"]),
            before,
            "the subject column is an index probe, not part of the state hash"
        );
        db.conn
            .execute(
                "UPDATE timers SET subject = 'user:1' WHERE timer_id = 1",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE timers SET subject = 'user:2' WHERE timer_id = 2",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE mailbox SET subject = 'user:1' WHERE message_id = 'e1-m'",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE mailbox SET subject = 'user:2' WHERE message_id = 'e2-m'",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO kv (kind, key, k, value, subject, lsn, sealed) \
                 VALUES ('counter', 'a', 'mine', x'01', 'user:1', 1, 0)",
                [],
            )
            .unwrap();
        let started = std::time::Instant::now();
        db.apply(&[committed(
            3,
            Record::Erasure(pb::Erasure {
                subject: "user:1".into(),
                key_version: 0,
                ..Default::default()
            }),
        )])
        .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "erasing one subject over 20 000 unrelated rows took {elapsed:?}"
        );
        let kept: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM mailbox WHERE subject = 'other'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, 20_000);
        let gone: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM kv WHERE subject = 'user:1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(gone, 0);
    }

    /// A database from before `timers.subject` and `mailbox.subject` gains
    /// them, filled from the stored bodies, and `mailbox.released_ms`, NULL:
    /// its message is ordered by its sent time (#1653).
    #[test]
    fn queued_subject_columns_migrate_old_databases() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE timers (
               kind TEXT NOT NULL, key TEXT NOT NULL, timer_id INTEGER NOT NULL,
               due_ms INTEGER NOT NULL, msg BLOB NOT NULL, causal BLOB NOT NULL,
               lsn INTEGER NOT NULL,
               PRIMARY KEY (kind, key, timer_id)) WITHOUT ROWID;
             CREATE TABLE mailbox (
               message_id TEXT PRIMARY KEY, to_kind TEXT NOT NULL, to_key TEXT NOT NULL,
               lsn INTEGER NOT NULL, ordinal INTEGER NOT NULL, input BLOB NOT NULL,
               causal BLOB NOT NULL);",
        )
        .unwrap();
        let msg = pb::Message {
            body: tagged("user:9", "old"),
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO timers VALUES ('counter', 'a', 3, 0, ?1, x'', 1)",
            [msg.encode_to_vec()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO mailbox VALUES ('m9', 'counter', 'b', 1, 0, ?1, x'')",
            [message(pb::MessageSource::Actor, "m9", "user:9")
                .unwrap()
                .encode_to_vec()],
        )
        .unwrap();
        let db = StateDb::open(conn).unwrap();
        let timer: String = db
            .conn
            .query_row("SELECT subject FROM timers", [], |r| r.get(0))
            .unwrap();
        let mail: String = db
            .conn
            .query_row("SELECT subject FROM mailbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!((timer, mail), ("user:9".into(), "user:9".into()));
        let rows = db.mailbox().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].message_id.as_str(), rows[0].released_ms),
            ("m9", None)
        );
        crate::assert_search(&db.conn, super::TIMER_SUBJECT_PROBE, "user:1");
        crate::assert_search(&db.conn, super::MAILBOX_SUBJECT_PROBE, "user:1");
    }
    /// Issue #162: the retention deletes search (except the one of `trees`,
    /// #981), and they delete only the rows below the bound.
    #[test]
    fn compaction_range_deletes_search_and_keep_newer_rows() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        for sql in [
            super::COMPACT_INGRESS,
            super::COMPACT_DELIVERIES,
            super::COMPACT_ORPHANS,
            super::INGRESS_BEFORE,
            super::DELIVERIES_BEFORE,
        ] {
            crate::assert_search(&db.conn, sql, 1);
        }
        crate::assert_search(&db.conn, super::DELIVERIES_SUBJECT, "user:1");
        db.conn
            .execute_batch(
                "INSERT INTO trees (root, lsn) VALUES ('a', 1), ('a', 5), ('b', 9);
                 INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (1, 4, 0);
                 INSERT INTO ingress_keys
                   (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome)
                 VALUES ('counter', 'a', 'old', x'', 1, 10, x''),
                        ('counter', 'a', 'new', x'', 2, 100, x'');
                 INSERT INTO deliveries (message_id, lsn, outcome, subject)
                 VALUES ('old', 1, x'', 'user:1'), ('new', 9, x'', 'user:1');",
            )
            .unwrap();
        assert!(db.has_ingress_before(50).unwrap());
        assert!(!db.has_ingress_before(10).unwrap());
        assert!(db.has_deliveries_before(5).unwrap());
        assert!(!db.has_deliveries_before(1).unwrap());
        db.compact(5, 50).unwrap();
        let lsns: Vec<i64> = db
            .conn
            .prepare("SELECT lsn FROM trees ORDER BY lsn")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(lsns, [5, 9]);
        let times: Vec<i64> = db
            .conn
            .prepare("SELECT logical_time_ms FROM ingress_keys")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(times, [100]);
        let kept: Vec<String> = db
            .conn
            .prepare("SELECT message_id FROM deliveries")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kept, ["new".to_owned()]);
    }

    /// Issue #981: the `trees` delete scans, so a compaction runs it only when
    /// a `segments` row goes: not for an expired ingress key alone, and once
    /// a segment went, also after a crash left its rows (the row stays until
    /// a compaction commits).
    #[test]
    fn compaction_deletes_trees_only_when_a_segment_went() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn
            .execute_batch(
                "INSERT INTO trees (root, lsn) VALUES ('a', 1), ('a', 5), ('b', 9);
                 INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (5, 9, 0);",
            )
            .unwrap();
        let lsns = |db: &StateDb| -> Vec<i64> {
            db.conn
                .prepare("SELECT lsn FROM trees ORDER BY lsn")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        db.compact(5, 0).unwrap();
        assert_eq!(lsns(&db), [1, 5, 9], "no segment went");
        db.conn
            .execute(
                "INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (1, 4, 0)",
                [],
            )
            .unwrap();
        db.compact(5, 0).unwrap();
        assert_eq!(lsns(&db), [5, 9]);
        assert_eq!(db.segments().unwrap(), [(5, 9, 0)]);
    }

    #[test]
    fn compaction_forgets_only_messages_consumed_from_this_mailbox() {
        use pb::MessageSource::{Actor, Compensation};

        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let send = scheduling_turn("send", "user:1", 1);
        let receive = |id, source| turn(id, id, message(source, id, "user:1"));
        db.apply(&[
            committed(1, Record::TurnRecord(send)),
            committed(2, receive("send-m", Actor)),
            committed(3, receive("remote", Actor)),
            committed(4, receive("compensation", Compensation)),
        ])
        .unwrap();
        assert_eq!(db.delivery("send-m").unwrap(), Some(2));
        assert!(db.has_deliveries_before(5).unwrap());
        db.compact(5, 0).unwrap();
        assert_eq!(db.delivery("send-m").unwrap(), None);
        assert_eq!(db.delivery("remote").unwrap(), Some(3));
        assert_eq!(db.delivery("compensation").unwrap(), Some(4));
        assert!(!db.has_deliveries_before(5).unwrap());
    }

    #[test]
    fn upgrading_keeps_receipts_of_unknown_origin_but_expires_calls() {
        let old = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        old.conn
            .execute_batch(
                "DROP INDEX deliveries_expirable;
                 ALTER TABLE deliveries DROP COLUMN from_mailbox;
                 CREATE INDEX deliveries_lsn ON deliveries (lsn);
                 INSERT INTO deliveries VALUES ('message', 1, NULL, NULL), ('call', 2, x'', NULL);",
            )
            .unwrap();
        let hash = crate::snapshot::hash_for_test(&old, &["deliveries"]);
        let mut db = StateDb::open(old.conn).unwrap();
        assert_eq!(crate::snapshot::hash_for_test(&db, &["deliveries"]), hash);
        assert!(db.has_deliveries_before(3).unwrap());
        db.compact(3, 0).unwrap();
        assert_eq!(db.delivery("call").unwrap(), None);
        assert_eq!(db.delivery("message").unwrap(), Some(1));
        assert!(!db.has_deliveries_before(3).unwrap());
    }

    /// Issue #196: deliveries below the floor go, except one an open turn
    /// began before (a re-run may repeat that call).
    #[test]
    fn compaction_keeps_a_delivery_an_open_turn_may_repeat() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn
            .execute_batch(
                "INSERT INTO open_turns (execution_id, lsn, kind, key, segment, offset) \
                 VALUES ('e', 4, 'notes', 'n', 1, 0);
                 INSERT INTO deliveries (message_id, lsn, outcome, subject) \
                 VALUES ('before', 2, x'', 'user:1'), ('at', 4, x'', 'user:1'), \
                        ('after', 6, x'', 'user:1');",
            )
            .unwrap();
        db.compact(8, 0).unwrap();
        let ids: Vec<String> = db
            .conn
            .prepare("SELECT message_id FROM deliveries")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(ids, ["after".to_owned()]);
    }

    #[test]
    fn recovery_seeks_only_new_compensations_regardless_of_retained_history() {
        let db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        crate::search_plan(&db.conn, UNRESOLVED_ORPHANS, []);
        crate::assert_search(&db.conn, NEW_COMPENSATIONS, 5);
        db.conn
            .execute_batch(
                "INSERT INTO orphans VALUES \
                 ('local', 'counter', 'a', 'main:1', 'counter', 'b', 2, 'c1', NULL), \
                 ('remote', 'counter', 'one', 'main:1:3', 'counter', 'b', 6, 'c2', NULL); \
                 INSERT INTO remote_resolutions VALUES ('remote', 'main:1:7');",
            )
            .unwrap();
        let steps = || {
            let mut st = db.conn.prepare(NEW_COMPENSATIONS).unwrap();
            let ids = st
                .query_map([5], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(ids, ["remote"]);
            st.get_status(rusqlite::StatementStatus::VmStep)
        };
        let before = steps();
        db.conn
            .execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 4096) \
                 INSERT INTO orphans SELECT 'old' || i, 'counter', 'a', '', 'counter', 'b', \
                 6, 'done' || i, 7 FROM n;",
            )
            .unwrap();
        assert_eq!(steps(), before);
        db.conn
            .execute_batch(
                "INSERT INTO orphans SELECT 'none' || call_message_id, 'counter', 'a', '', \
                 'counter', 'b', 6, NULL, NULL FROM orphans WHERE resolved_lsn IS NOT NULL; \
                 INSERT INTO orphans SELECT 'local' || call_message_id, 'counter', 'a', '', \
                 'counter', 'b', 2, compensation_id, NULL FROM orphans WHERE resolved_lsn IS NOT NULL;",
            )
            .unwrap();
        assert_eq!(steps(), before);
        let mut seen = Vec::new();
        db.scan_compensations(5, |callee, id, compensation, attempt| {
            seen.push((callee.to_string(), id, compensation, attempt));
        })
        .unwrap();
        assert_eq!(
            seen,
            [(
                "counter/one".into(),
                "remote".into(),
                "c2".into(),
                Some("main:1:7".into())
            )]
        );
    }

    #[test]
    fn a_late_compensation_is_found_once_on_either_side_of_the_cursor() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let (caller, id, callee) = timed_out_caller("late-ok", true);
        db.apply(&[committed(1, caller)]).unwrap();
        let through = db
            .scan_compensations(0, |_, _, _, _| panic!("held"))
            .unwrap();
        db.apply(&[committed(2, callee)]).unwrap();
        for after in [0, through] {
            let mut ids = Vec::new();
            let end = db
                .scan_compensations(after, |_, id, _, _| ids.push(id))
                .unwrap();
            assert_eq!(ids, std::slice::from_ref(&id));
            db.scan_compensations(end, |_, _, _, _| panic!("duplicate"))
                .unwrap();
        }
    }

    /// Issue #2054: compaction and the start forget the orphans resolved
    /// below the floor, keep those resolved at or above it, and keep an
    /// unresolved one whatever its age.
    #[test]
    fn compaction_forgets_the_orphans_resolved_below_the_floor() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn
            .execute_batch(
                "INSERT INTO orphans (call_message_id, callee_kind, callee_key, callee_turn, \
                 caller_kind, caller_key, caller_lsn, resolved_lsn) VALUES \
                 ('unresolved', 'counter', 'c', 'main:1', 'counter', 'a', 2, NULL), \
                 ('below', 'counter', 'b', 'main:3', 'counter', 'a', 4, 7), \
                 ('at', 'counter', 'b', 'main:5', 'counter', 'a', 6, 8), \
                 ('above', 'counter', 'b', 'main:9', 'counter', 'a', 10, 11);",
            )
            .unwrap();
        let ids = |db: &StateDb| -> Vec<String> {
            db.orphans(true)
                .unwrap()
                .into_iter()
                .map(|o| o.call_message_id)
                .collect()
        };
        db.compact(8, 0).unwrap();
        assert_eq!(ids(&db), ["unresolved", "at", "above"]);
        db.expire_orphans(11).unwrap();
        assert_eq!(ids(&db), ["unresolved", "above"]);
        db.expire_orphans(12).unwrap();
        assert_eq!(ids(&db), ["unresolved"]);
    }

    /// Issue #322: one lookup selects from the completed and the open
    /// turns, up to `at_most` inclusive and strictly after `after`.
    #[test]
    fn turn_lookups_span_completed_and_open_turns() {
        let db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn
            .execute_batch(
                "INSERT INTO turn_index (lsn, kind, key, segment, offset, outcome) VALUES \
                 (2, 'notes', 'n', 1, 20, 0), (6, 'notes', 'n', 1, 60, 0);
                 INSERT INTO open_turns (execution_id, lsn, kind, key, segment, offset) \
                 VALUES ('e', 4, 'notes', 'n', 1, 40);",
            )
            .unwrap();
        let turn = |lsn: u64| {
            Some(TurnRef {
                lsn,
                pos: Position {
                    segment: 1,
                    offset: lsn * 10,
                },
            })
        };
        for (at_most, want) in [
            (1, None),
            (2, turn(2)),
            (3, turn(2)),
            (4, turn(4)),
            (5, turn(4)),
            (6, turn(6)),
            (7, turn(6)),
        ] {
            assert_eq!(
                db.latest_turn_at(at_most).unwrap(),
                want,
                "at_most {at_most}"
            );
        }
        for (after, want) in [
            (1, turn(2)),
            (2, turn(4)),
            (3, turn(4)),
            (4, turn(6)),
            (5, turn(6)),
            (6, None),
            (7, None),
        ] {
            assert_eq!(
                db.earliest_turn_after(after).unwrap(),
                want,
                "after {after}"
            );
        }
    }

    /// An existing database gains the compaction indexes on open, and loses
    /// the `trees_lsn` a development build created (#981).
    #[test]
    fn open_adds_compaction_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        {
            let db = StateDb::open(Connection::open(&path).unwrap()).unwrap();
            db.conn
                .execute_batch(
                    "CREATE INDEX trees_lsn ON trees (lsn); DROP INDEX ingress_keys_time; \
                     DROP INDEX orphans_resolved;",
                )
                .unwrap();
        }
        let db = StateDb::open(Connection::open(&path).unwrap()).unwrap();
        for sql in [
            super::COMPACT_INGRESS,
            super::INGRESS_BEFORE,
            super::COMPACT_ORPHANS,
        ] {
            crate::assert_search(&db.conn, sql, 1);
        }
        let trees_lsn: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'trees_lsn'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(trees_lsn, 0);
    }

    fn timer_fire(id: u64, due: u64) -> Option<pb::Input> {
        Some(pb::Input {
            kind: Some(pb::input::Kind::Timer(pb::TimerInput {
                timer_id: id,
                due_ms: due,
                ..Default::default()
            })),
        })
    }

    fn timer_pins(db: &StateDb, hash: &str) -> i64 {
        db.conn
            .query_row(
                "SELECT count(*) FROM blob_pins WHERE source = 2 AND hash = ?1",
                [hash],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// #228: a timer turn deletes the row only when its due time is still
    /// the one that fired. A later schedule of the same id stays, including
    /// its blob pin; the matching fire then removes both.
    #[test]
    fn a_stale_timer_fire_does_not_delete_the_replacement() {
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let msg = |name: &str, hash: &str| pb::Message {
            name: name.into(),
            body: Some(pb::Sealable::new_plain(None, name.as_bytes().to_vec())),
            blobs: vec![pb::BlobRef {
                hash: hash.into(),
                size: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let schedule = |exec: &str, due: u64, name: &str, hash: &str| {
            let mut t = turn(exec, exec, http_input());
            let Record::TurnRecord(r) = &mut t else {
                unreachable!("turn() builds a TurnRecord");
            };
            r.timers.push(pb::TimerOp {
                kind: pb::TimerOpKind::Schedule as i32,
                timer_id: 7,
                due_ms: due,
                msg: Some(msg(name, hash)),
                ordinal: 0,
            });
            t
        };
        db.apply(&[
            committed(1, schedule("old", 10, "old", "blob-old")),
            committed(2, schedule("new", 50, "new", "blob-new")),
        ])
        .unwrap();
        assert!(db.timer_pending("counter", "a", 7).unwrap());
        assert!(!db.timer_pending_at("counter", "a", 7, 10).unwrap());
        assert!(db.timer_pending_at("counter", "a", 7, 50).unwrap());
        db.apply(&[committed(3, turn("stale", "stale", timer_fire(7, 10)))])
            .unwrap();
        let row = db.timers(None).unwrap();
        assert_eq!(row.len(), 1);
        assert_eq!(row[0].timer_id, 7);
        assert_eq!(row[0].due_ms, 50);
        assert_eq!(row[0].msg.name, "new");
        assert_eq!(timer_pins(&db, "blob-new"), 1);
        assert_eq!(timer_pins(&db, "blob-old"), 0);
        db.apply(&[committed(4, turn("current", "current", timer_fire(7, 50)))])
            .unwrap();
        assert!(db.timers(None).unwrap().is_empty());
        assert_eq!(timer_pins(&db, "blob-new"), 0);
    }

    /// Counts the statements `db` compiles, savepoints included: SQLite
    /// authorizes a statement's actions when it compiles it.
    fn compilations(db: &mut StateDb) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        use rusqlite::hooks::{AuthContext, Authorization};
        let compiled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = compiled.clone();
        db.conn
            .authorizer(Some(move |_: AuthContext<'_>| {
                seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Authorization::Allow
            }))
            .unwrap();
        compiled
    }

    /// The counter's turn: it sets `count` of `counter/<key>` to `value`.
    fn counter_turn(exec: &str, key: &str, value: &[u8]) -> Record {
        let mut t = turn(exec, exec, http_input());
        let Record::TurnRecord(r) = &mut t else {
            unreachable!("turn() builds a TurnRecord");
        };
        r.actor = Some(pb::ActorRef {
            kind: "counter".into(),
            key: key.into(),
        });
        r.writes = vec![pb::StateWrite {
            op: pb::StateOp::Set as i32,
            key: "count".into(),
            value: Some(pb::Sealable::new_plain(None, value.to_vec())),
        }];
        t
    }

    /// #611: isolated replay applies production's next record, then the
    /// fork's turn in an overlay, once per root input. Each statement is
    /// compiled once: with a cache smaller than the cycle's statements, every
    /// cycle evicted and compiled them again.
    #[test]
    fn an_apply_and_overlay_cycle_compiles_no_statement_again() {
        use std::sync::atomic::Ordering;
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let compiled = compilations(&mut db);
        for n in 0..4u64 {
            // The first two cycles warm the cache.
            if n == 2 {
                compiled.store(0, Ordering::Relaxed);
            }
            let key = format!("k{n}");
            db.apply(&[committed(n + 1, counter_turn(&format!("p{n}"), &key, b"1"))])
                .unwrap();
            db.overlay_begin().unwrap();
            assert!(db.actor("counter", &key).unwrap().is_some());
            assert_eq!(
                db.kv_get("counter", &key, "count").unwrap().as_deref(),
                Some(&b"1"[..])
            );
            db.apply(&[committed(n + 2, counter_turn(&format!("f{n}"), &key, b"2"))])
                .unwrap();
            db.overlay_rollback().unwrap();
        }
        assert_eq!(compiled.load(Ordering::Relaxed), 0);
    }

    /// #611: continuous replay applies each fork turn on its own, in a bulk
    /// replay ([`StateDb::apply_rows`]). Each statement is compiled once: its
    /// probe for open turns was compiled again on every turn.
    #[test]
    fn a_bulk_replay_turn_by_turn_compiles_no_statement_again() {
        use std::sync::atomic::Ordering;
        let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.begin_bulk_replay().unwrap();
        let compiled = compilations(&mut db);
        for n in 0..4u64 {
            // The first two turns warm the cache.
            if n == 2 {
                compiled.store(0, Ordering::Relaxed);
            }
            db.apply(&[committed(
                n + 1,
                counter_turn(&format!("f{n}"), &format!("k{n}"), b"1"),
            )])
            .unwrap();
        }
        assert_eq!(compiled.load(Ordering::Relaxed), 0);
        db.end_bulk_replay().unwrap();
        assert_eq!(db.applied_lsn().unwrap(), 4);
        assert_eq!(
            db.kv_get("counter", "k3", "count").unwrap().as_deref(),
            Some(&b"1"[..])
        );
    }
}
