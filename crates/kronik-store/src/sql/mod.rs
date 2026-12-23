//! Per-actor SQL state (ADR 0005): one SQLite database per actor, changes
//! captured as per-subject changesets and applied after the turn record is
//! durable.

mod actor;
mod ffi;
mod rewrite;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};

#[cfg(test)]
pub(crate) use actor::FailTurnRelease;
pub(crate) use actor::connection_holds_subject;
pub use actor::{
    FileOpener, MemOpener, Rows, SqlActor, SqlError, SqlResult, SqliteOpener, TableRows, TurnOpts,
    TurnSql, actor_file, canonical_hash_raw,
};
pub(crate) use ffi::{CowShare, arm_cow_vfs, cow_vfs_name};
pub use rewrite::pseudonymize_changeset;

use kronik_core::sync::lock;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use rusqlite::types::Value;

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{operation}: {source}")]
    Sqlite {
        operation: Cow<'static, str>,
        source: rusqlite::Error,
    },
    #[error("changeset apply failed (rc {}): {detail}", .code.extended_code)]
    Conflict {
        code: rusqlite::ffi::Error,
        kind: i32,
        detail: String,
    },
    #[error("{0}")]
    Blocked(String),
    #[error("{0}")]
    Invalid(String),
}

impl ApplyError {
    fn sqlite(operation: impl Into<Cow<'static, str>>, source: rusqlite::Error) -> Self {
        Self::Sqlite {
            operation: operation.into(),
            source,
        }
    }

    pub fn is_constraint(&self) -> bool {
        matches!(self, Self::Blocked(_))
            || matches!(self, Self::Sqlite { source, .. }
                if source.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation))
    }

    pub(crate) fn is_storage(&self) -> bool {
        use rusqlite::ErrorCode::*;
        matches!(self, Self::Sqlite { source, .. } if matches!(
            source.sqlite_error_code(),
            Some(DiskFull | SystemIoFailure | CannotOpen | ReadOnly | DatabaseBusy | DatabaseLocked)
        ))
    }
}

impl From<rusqlite::Error> for ApplyError {
    fn from(source: rusqlite::Error) -> Self {
        Self::sqlite("SQLite", source)
    }
}

/// The id used for indexing, replay and privacy operations. A sealed value
/// keeps its key id. Older writers filed a blob under its debug spelling
/// (#1759); recover the id from the original bytes, not by parsing the tag.
pub(crate) fn changeset_subject(value: &pb::Sealable) -> Option<Cow<'_, str>> {
    let tag = value.subject.as_deref()?;
    if tag.starts_with("Blob([")
        && tag.ends_with("])")
        && let Some(pb::sealable::Value::Plain(cs)) = &value.value
        && let Some(id) = legacy_blob_subject(tag, cs)
    {
        return Some(Cow::Owned(id));
    }
    Some(Cow::Borrowed(tag))
}

/// The session stores positions, not column names. A literal text id such
/// as `Blob([65])` is possible too. Require the corresponding blob in every
/// row and never reinterpret a tag present as text in the row image.
fn legacy_blob_subject(tag: &str, cs: &[u8]) -> Option<String> {
    use ffi::{Op, Val};
    let mut subject = None;
    for change in ffi::changes(cs).ok()? {
        let image = match change.op {
            Op::Insert => change.new,
            Op::Delete => change.old,
            // Older writers already required text for the UPDATE lookup.
            Op::Update => return None,
        };
        let mut found = None;
        for cell in image.into_iter().flatten() {
            match cell {
                Val::Text(bytes) if bytes == tag.as_bytes() => return None,
                Val::Blob(bytes)
                    if bytes.len() <= kronik_proto::blobs::MAX_SUBJECT_BYTES
                        && format!("Blob({bytes:?})") == tag =>
                {
                    found = Some(bytes)
                }
                _ => {}
            }
        }
        subject = Some(found?);
    }
    String::from_utf8(subject?).ok().filter(|s| !s.is_empty())
}

/// Normalize plain SQL changesets before walking a record's sealable values.
/// The original log is unchanged until a reseal writes a sealed value or
/// tombstone under the recovered id.
pub fn repair_legacy_subjects(record: &mut Record) {
    if let Record::TurnRecord(turn) = record {
        for change in &mut turn.sql_changes {
            if let Some(value) = &mut change.changeset
                && let Some(Cow::Owned(subject)) = changeset_subject(value)
            {
                value.subject = Some(subject);
            }
        }
    }
}

/// One decoded row change of a changeset (behavior diffs).
#[derive(Debug, Clone, PartialEq)]
pub struct RowChange {
    pub table: String,
    /// `insert`, `update` or `delete`.
    pub op: &'static str,
    /// The primary-key values (from the new row for an insert).
    pub pk: Vec<Value>,
    /// Old values (update and delete; `None` for unchanged columns).
    pub old: Vec<Option<Value>>,
    /// New values (insert and update; `None` for unchanged columns).
    pub new: Vec<Option<Value>>,
}

fn value_of(v: ffi::Val) -> Value {
    match v {
        ffi::Val::Null => Value::Null,
        ffi::Val::Int(i) => Value::Integer(i),
        ffi::Val::Real(r) => Value::Real(r),
        ffi::Val::Text(t) => Value::Text(
            String::from_utf8(t)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        ),
        ffi::Val::Blob(b) => Value::Blob(b),
    }
}

/// Decodes a changeset into row changes, in changeset order.
pub fn changeset_rows(cs: &[u8]) -> Result<Vec<RowChange>, String> {
    let changes = ffi::changes(cs).map_err(|e| e.to_string())?;
    Ok(changes
        .into_iter()
        .map(|c| {
            let op = match c.op {
                ffi::Op::Insert => "insert",
                ffi::Op::Update => "update",
                ffi::Op::Delete => "delete",
            };
            let key_row = if op == "insert" { &c.new } else { &c.old };
            let pk =
                c.pk.iter()
                    .zip(key_row)
                    .filter(|(is_pk, _)| **is_pk)
                    .map(|(_, v)| v.clone().map_or(Value::Null, value_of))
                    .collect();
            RowChange {
                table: c.table,
                op,
                pk,
                old: c.old.into_iter().map(|v| v.map(value_of)).collect(),
                new: c.new.into_iter().map(|v| v.map(value_of)).collect(),
            }
        })
        .collect())
}

/// Open actor databases. Past `capacity`, the least recently used connection
/// that no caller holds is closed. The live pool ([`SqlPool::for_node`]) grows
/// that cap with the actors opened (ADR 0156). A miss opens outside this
/// mutex: one actor's `open` does not stall another's `get`.
pub struct SqlPool {
    pub(super) opener: Arc<dyn SqliteOpener>,
    inner: Arc<Mutex<PoolInner>>,
    /// Wakes a `get` waiting on another thread's open of the same actor.
    cv: Condvar,
    /// Set by [`crate::Store::open`] before any actor is opened.
    sql_cut: Mutex<Option<Arc<crate::SqlCut>>>,
}

#[derive(Default)]
struct PoolInner {
    tick: u64,
    capacity: usize,
    /// Grow `capacity` with the actors opened, up to this. `None` keeps the
    /// constructed capacity and evicts past it.
    retain_max: Option<usize>,
    open: HashMap<Arc<str>, u64>,
    idle: BTreeMap<u64, (Arc<str>, SharedActor)>,
    busy: HashMap<Arc<str>, SharedActor>,
    #[cfg(test)]
    eviction_visits: usize,
    /// Actors with an overlay savepoint, while an overlay is active.
    overlay: Option<std::collections::BTreeSet<String>>,
    /// Actors whose database is being opened outside this mutex.
    opening: HashSet<Arc<str>>,
}

type SharedActor = Arc<Mutex<SqlActor>>;

/// A pin on an actor database. The database reference drops before the
/// return to the pool, so the last pin can make it eligible for eviction.
#[derive(Clone)]
pub struct SqlLease {
    db: SharedActor,
    release: Release,
}

impl std::ops::Deref for SqlLease {
    type Target = Mutex<SqlActor>;

    fn deref(&self) -> &Self::Target {
        &self.db
    }
}

impl AsRef<Mutex<SqlActor>> for SqlLease {
    fn as_ref(&self) -> &Mutex<SqlActor> {
        &self.db
    }
}

#[derive(Clone)]
struct Release {
    pool: Weak<Mutex<PoolInner>>,
    name: Arc<str>,
}

impl Drop for Release {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut g = lock(&pool);
        let Some(db) = g.busy.get(&self.name) else {
            return;
        };
        if Arc::strong_count(db) != 1 {
            return;
        }
        // A queued erasure lives only on the connection: closing it would drop the delete (#1452).
        {
            let actor = lock(db);
            if actor.has_session() || !actor.conn.is_autocommit() || actor.erasure_deferred() {
                return;
            }
        }
        if let Some(entry) = g.busy.remove_entry(&self.name) {
            let tick = g.open[&self.name];
            g.idle.insert(tick, entry);
        }
    }
}

fn overlay_err(e: String) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
        Some(format!("overlay savepoint: {e}")),
    )
}

/// The soft open-file limit; `1 << 20` when it is unlimited.
fn open_file_soft_limit() -> usize {
    match rustix::process::getrlimit(rustix::process::Resource::Nofile).current {
        Some(soft) => usize::try_from(soft).unwrap_or(usize::MAX),
        None => 1 << 20, // RLIM_INFINITY
    }
}

/// Actors the live pool may keep. Two descriptors each (the database and its
/// WAL). Leave 1024 for the log, `state.db` and the listeners the open-file
/// budget already counts, and at least the old 256.
fn live_pool_cap() -> usize {
    let spare = open_file_soft_limit().saturating_sub(1024) / 2;
    spare.max(256)
}

impl SqlPool {
    pub fn new(opener: Arc<dyn SqliteOpener>, capacity: usize) -> SqlPool {
        SqlPool {
            opener,
            inner: Arc::new(Mutex::new(PoolInner {
                capacity: capacity.max(1),
                ..PoolInner::default()
            })),
            cv: Condvar::new(),
            sql_cut: Mutex::new(None),
        }
    }

    /// The live node's pool: 256 connections, growing with the actors opened
    /// until two descriptors per actor would leave fewer than 1024 (ADR 0156).
    pub fn for_node(opener: Arc<dyn SqliteOpener>) -> SqlPool {
        let pool = SqlPool::new(opener, 256);
        pool.retain_opened(live_pool_cap());
        pool
    }

    /// Keep every actor this pool opens, up to `max`. The constructed
    /// capacity stays the floor. A later call only raises the ceiling.
    pub(crate) fn retain_opened(&self, max: usize) {
        let mut g = lock(&self.inner);
        let max = max.max(g.capacity);
        g.retain_max = Some(g.retain_max.map_or(max, |had| had.max(max)));
    }

    pub(crate) fn set_sql_cut(&self, cut: Arc<crate::SqlCut>) {
        *lock(&self.sql_cut) = Some(cut);
    }

    fn bind_cut(&self, actor: &Arc<Mutex<SqlActor>>) {
        let Some(cut) = lock(&self.sql_cut).clone() else {
            return;
        };
        lock(actor).bind_sql_cut(cut);
    }

    fn lease(&self, name: &Arc<str>, db: &SharedActor) -> SqlLease {
        SqlLease {
            db: db.clone(),
            release: Release {
                pool: Arc::downgrade(&self.inner),
                name: name.clone(),
            },
        }
    }

    fn busy(&self) -> Vec<SqlLease> {
        lock(&self.inner)
            .busy
            .iter()
            .map(|(name, db)| self.lease(name, db))
            .collect()
    }

    /// An erasure is waiting for an open turn on some actor in this pool.
    pub(crate) fn erasure_deferred(&self) -> bool {
        self.busy().iter().any(|a| lock(a).erasure_deferred())
    }

    /// An erasure whose delete failed is queued on some actor in this pool,
    /// and no turn holds it: it waits for a retry, not for a turn (#1662).
    pub(crate) fn erasure_failed(&self) -> bool {
        self.busy().iter().any(|a| lock(a).erasure_failed())
    }

    /// Runs again the deletes that failed deferred erasures left queued on
    /// the actors of this pool, outside the apply lock as at a turn's end,
    /// and never inside a turn's open savepoint. Nothing else retries them on
    /// an actor that takes no turn, and no snapshot or state hash is cut
    /// while they are queued, so the snapshot interval calls this (#1662).
    /// Returns how many actors' deletes failed again.
    pub fn retry_deferred_erasures(&self) -> usize {
        let mut failed = 0;
        for actor in self.busy() {
            if let Err(e) = lock(&actor).retry_deferred_erasures() {
                tracing::warn!(
                    actor = %actor.release.name,
                    error = %e,
                    "a deferred erasure failed again; no snapshot is taken until it commits"
                );
                failed += 1;
            }
        }
        failed
    }

    fn available(&self, actor: &str) -> MutexGuard<'_, PoolInner> {
        let mut g = lock(&self.inner);
        while g.opening.contains(actor) {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g
    }

    fn checkout(&self, g: &mut PoolInner, actor: &str) -> Option<SqlLease> {
        let tick = g.open.get(actor)?;
        if let Some((name, db)) = g.idle.remove(tick) {
            g.busy.insert(name, db);
        }
        let (name, db) = g.busy.get_key_value(actor)?;
        Some(self.lease(name, db))
    }

    /// The database of `actor` ("kind/key"), opened (and created) on demand.
    pub fn get(&self, actor: &str) -> rusqlite::Result<SqlLease> {
        let mut g = self.available(actor);
        let lease = if let Some(lease) = self.checkout(&mut g, actor) {
            lease
        } else {
            let name: Arc<str> = actor.into();
            g.opening.insert(name.clone());
            drop(g);
            // Exclusive locking: a second open of the same file blocks until the
            // first connection closes. `opening` lets only one thread reach here.
            #[cfg(test)]
            assert!(
                !crate::apply_lock_held(),
                "SQL open of {actor} ran under the apply lock"
            );
            let opened = SqlActor::open(self.opener.as_ref(), actor);
            g = lock(&self.inner);
            g.opening.remove(actor);
            self.cv.notify_all();
            let db = Arc::new(Mutex::new(opened?));
            let lease = self.lease(&name, &db);
            g.busy.insert(name, db);
            lease
        };
        g.tick += 1;
        let tick = g.tick;
        g.open.insert(lease.release.name.clone(), tick);
        let result = self.finish(&mut g, actor, &lease.db);
        drop(g);
        result?;
        self.bind_cut(&lease.db);
        Ok(lease)
    }

    pub(crate) fn checkpoint_idle(
        &self,
        actor: &str,
        floor: u64,
    ) -> Result<u64, crate::StoreError> {
        let checkpoint = |db: &SqlActor, bytes| {
            if bytes == 0 || db.applied_lsn()? > floor || !db.checkpoint_durable()? {
                return Ok(0);
            }
            Ok(bytes)
        };
        let mut g = self.available(actor);
        if let Some(lease) = self.checkout(&mut g, actor) {
            drop(g);
            let db = lock(&lease);
            return checkpoint(&db, self.opener.wal_bytes(actor)?);
        }
        g.opening.insert(actor.into());
        drop(g);
        let result = (|| {
            let bytes = self.opener.wal_bytes(actor)?;
            if bytes == 0 {
                return Ok(0);
            }
            let db = SqlActor::open(self.opener.as_ref(), actor)?;
            checkpoint(&db, bytes)
        })();
        lock(&self.inner).opening.remove(actor);
        self.cv.notify_all();
        result
    }

    fn finish(
        &self,
        g: &mut PoolInner,
        actor: &str,
        a: &Arc<Mutex<SqlActor>>,
    ) -> rusqlite::Result<()> {
        if let Some(touched) = g.overlay.as_mut()
            && touched.insert(actor.to_owned())
        {
            lock(a).overlay_begin().map_err(overlay_err)?;
        }
        evict(g);
        Ok(())
    }

    /// Starts an overlay: every database used until `overlay_rollback`
    /// gets a savepoint that is rolled back then.
    pub fn overlay_begin(&self) {
        lock(&self.inner).overlay = Some(std::collections::BTreeSet::new());
    }

    pub fn overlay_rollback(&self) -> Result<(), String> {
        let open: Vec<_> = {
            let mut g = lock(&self.inner);
            let touched = g.overlay.take().unwrap_or_default();
            touched
                .iter()
                .filter_map(|k| self.checkout(&mut g, k))
                .collect()
        };
        for a in open {
            lock(&a).overlay_rollback()?;
        }
        Ok(())
    }

    /// Whether `actor` has a database (open or on disk) without creating one.
    pub fn exists(&self, actor: &str) -> bool {
        let g = lock(&self.inner);
        g.open.contains_key(actor) || self.opener.exists(actor)
    }

    /// A crash of the process that keeps the databases: every turn in
    /// progress is rolled back, as SQLite does when a connection dies.
    pub fn abort_turns(&self) {
        for db in self.busy() {
            lock(&db).abort_turn();
        }
    }

    /// Actors whose turn still has its savepoint open. Erasure must open
    /// these so the delete is deferred until the turn ends (#196). Names
    /// only: this does not create a database.
    pub(crate) fn open_sessions(&self) -> Vec<String> {
        self.busy()
            .into_iter()
            .filter(|db| lock(db).has_session())
            .map(|db| db.release.name.to_string())
            .collect()
    }
}

fn evict(g: &mut PoolInner) {
    if let Some(max) = g.retain_max
        && g.open.len() > g.capacity
    {
        g.capacity = g.open.len().min(max).max(g.capacity);
    }
    if g.overlay.is_some() {
        return;
    }
    while g.open.len() > g.capacity {
        #[cfg(test)]
        {
            g.eviction_visits += 1;
        }
        let Some((_, (name, _db))) = g.idle.pop_first() else {
            break;
        };
        g.open.remove(&name);
    }
}

#[cfg(test)]
mod tests;
