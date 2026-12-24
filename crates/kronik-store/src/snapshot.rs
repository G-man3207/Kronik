//! Snapshots of the materialized state (docs/design/m6-storage.md §2-§3,
//! §8): consistent copies of `state.db` and every actor database at one
//! LSN, their installation, and the state hash.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use kronik_core::ids::Lsn;
use kronik_core::sync::lock;
use kronik_log::Position;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, MAIN_DB};

use crate::sql::{SqlActor, actor_file};
use crate::{Store, StoreError};

/// Tables of `state.db` the state hash covers: materialized state, not the
/// derived indexes (`turn_index`, `trees`, positions of open turns).
const HASHED_TABLES: &[&str] = &[
    "actors",
    "kv",
    "timers",
    "mailbox",
    "deliveries",
    "ingress_keys",
    "dead_letters",
    "orphans",
    // Rows only: empty in every state from before it, whose hash it leaves.
    "timed_out_calls",
    "waiting_callees",
    "remote_outcomes",
    "remote_resolutions",
    "deployments",
    "kinds",
    "config_records",
    "policies",
    "approvals",
    "secret_versions",
    "secret_highwater",
    "secret_format",
    "secret_links",
    "secret_link_history",
    "connections",
    // M26: what actors hold. Rows only, so a state without blobs hashes as
    // before; and only who holds what ([`HASHED_COLUMNS`]).
    "blob_refs",
];

/// Tables hashed with some of their columns, in this order: a hold is the
/// state, not the LSN of the record that made it (M26 §5.3). `timers` and
/// `mailbox` omit `subject`: it is an index probe derived from the body,
/// which is already hashed, so an old snapshot's hash does not move when
/// the column is added on open. `mailbox` omits `released_ms` (#1653) too:
/// only a start reads it, and a database from before it, or rows a release
/// without it applied, hold NULL for the same records. The delivery's
/// `from_mailbox` is a compaction hint absent from older snapshots (#2259).
const HASHED_COLUMNS: &[(&str, &[&str])] = &[
    ("blob_refs", &["kind", "key", "hash"]),
    ("deliveries", &["message_id", "lsn", "outcome", "subject"]),
    (
        "timers",
        &["kind", "key", "timer_id", "due_ms", "msg", "causal", "lsn"],
    ),
    (
        "mailbox",
        &[
            "message_id",
            "to_kind",
            "to_key",
            "lsn",
            "ordinal",
            "input",
            "causal",
        ],
    ),
];

#[derive(Clone, Copy)]
enum HashScope {
    Integrity,
    Replay,
}

/// What `Store::snapshot_to` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCopy {
    pub lsn: Lsn,
    /// The logical time high-water mark of the copied state.
    pub logical_time_ms: u64,
    pub state_hash: String,
    /// Paths relative to the snapshot directory: `state.db`, `sql/...`.
    pub files: Vec<PathBuf>,
}

fn sqlite(e: rusqlite::Error) -> StoreError {
    StoreError::Sqlite(e)
}

/// Rows of `tables` in key order, type-tagged, into `h`.
/// The hash of `tables` of `db` (all hashed ones when empty), for tests of
/// what the state hash covers.
#[cfg(test)]
pub(crate) fn hash_for_test(db: &crate::db::StateDb, tables: &[&str]) -> String {
    assert!(tables.iter().all(|t| HASHED_TABLES.contains(t)));
    let mut h = blake3::Hasher::new();
    let tables = if tables.is_empty() {
        HASHED_TABLES
    } else {
        tables
    };
    hash_tables(db.conn(), tables, HashScope::Integrity, &mut h).unwrap();
    h.finalize().to_hex().to_string()
}

fn hash_query(conn: &Connection, table: &str) -> rusqlite::Result<Option<String>> {
    let mut info = conn.prepare("SELECT name, pk FROM pragma_table_info(?1) ORDER BY cid")?;
    let mut rows = info.query([table])?;
    let mut cols = Vec::new();
    let mut key = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        if row.get::<_, bool>(1)? {
            key.push(name.clone());
        }
        cols.push(name);
    }
    if cols.is_empty() {
        return Ok(None);
    }
    if let Some((_, some)) = HASHED_COLUMNS.iter().find(|(name, _)| *name == table) {
        cols = some.iter().map(|c| (*c).to_owned()).collect();
    }
    let order_len = if !key.is_empty() && cols.starts_with(&key) {
        key.len()
    } else {
        cols.len()
    };
    let order = (1..=order_len)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let select = cols
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(Some(format!(
        "SELECT {select} FROM \"{table}\" ORDER BY {order}"
    )))
}

fn hash_tables(
    conn: &Connection,
    tables: &[&str],
    scope: HashScope,
    h: &mut blake3::Hasher,
) -> rusqlite::Result<()> {
    for t in tables {
        if matches!(scope, HashScope::Replay) && *t == "ingress_keys" {
            continue;
        }
        let Some(sql) = hash_query(conn, t)? else {
            continue;
        };
        let mut st = conn.prepare(&sql)?;
        let n = st.column_count();
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            h.update(format!("row|{t}|").as_bytes());
            for i in 0..n {
                match row.get_ref(i)? {
                    ValueRef::Null => h.update(b"N;"),
                    ValueRef::Integer(v) => h.update(format!("I{v};").as_bytes()),
                    ValueRef::Real(v) => h.update(format!("R{:016x};", v.to_bits()).as_bytes()),
                    ValueRef::Text(b) => {
                        h.update(format!("T{}:", b.len()).as_bytes());
                        h.update(b)
                    }
                    ValueRef::Blob(b) => {
                        h.update(format!("B{}:", b.len()).as_bytes());
                        h.update(b)
                    }
                };
            }
            h.update(b"\n");
        }
    }
    Ok(())
}

/// A compact copy of the database at `path` (replaced). `VACUUM INTO`
/// writes live rows only, so free pages that held deleted rows never reach
/// a snapshot (H11); the logical content, and so the state hash, is equal.
///
/// The caller holds the database mutex. An actor turn's
/// `SAVEPOINT kronik_turn` is always rolled back, and its changeset is
/// applied only after saving any pending snapshot copy. `VACUUM INTO` refuses to
/// run inside a transaction, and the connection can be inside one (a turn
/// keeps its savepoint open between its statements, v0.1 re-review R1).
/// Then the copy is made from the committed state on disk instead: the
/// database and WAL files are copied while the caller holds the
/// connection's lock (actor databases use exclusive locking, so no other
/// connection can read them), and opening the copy keeps only committed
/// WAL frames.
pub(crate) fn vacuum_into(conn: &Connection, path: &Path) -> Result<(), StoreError> {
    let target = path
        .to_str()
        .ok_or_else(|| rusqlite::Error::InvalidPath(path.to_path_buf()))?;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    if conn.is_autocommit() {
        conn.execute("VACUUM INTO ?1", [target]).map_err(sqlite)?;
        return Ok(());
    }
    let Some(file) = conn.path().filter(|p| !p.is_empty()) else {
        return Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("an in-memory database inside a transaction cannot be copied".into()),
        )));
    };
    let staging = path.with_extension("committed");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(io)?;
    let copied = (|| {
        let db = staging.join("db");
        std::fs::copy(file, &db).map_err(io)?;
        let wal = format!("{file}-wal");
        if Path::new(&wal).exists() {
            std::fs::copy(&wal, staging.join("db-wal")).map_err(io)?;
        }
        let source = Connection::open(&db).map_err(sqlite)?;
        source.execute("VACUUM INTO ?1", [target]).map_err(sqlite)?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&staging);
    copied
}

impl SqlActor {
    /// A consistent, compact copy of this database ([`vacuum_into`]).
    pub fn backup_to(&self, path: &Path) -> Result<(), StoreError> {
        self.set_host();
        // `VACUUM INTO` attaches its target; guests may attach nothing.
        self.conn
            .set_limit(Limit::SQLITE_LIMIT_ATTACHED, 1)
            .map_err(sqlite)?;
        let copied = vacuum_into(&self.conn, path);
        self.conn
            .set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
            .map_err(sqlite)?;
        copied
    }

    /// The canonical hash of the committed rows. A running turn's open
    /// savepoint shows its rows on this connection, so then the hash comes
    /// from a [`vacuum_into`] copy next to the database, deleted after. The
    /// copy is named [`HASH_COPY_PREFIX`]`<file>.tmp`, never `*.db`, and
    /// [`sweep_hash_copies`] deletes one a crash left.
    pub fn committed_hash(&self) -> Result<String, StoreError> {
        let file = self.conn.path().filter(|p| !p.is_empty());
        // shortcut: an in-memory database (DST, forks) hashes live, a running
        // turn's rows included; give it a copy path if one ever needs this.
        let (Some(file), false) = (file, self.conn.is_autocommit()) else {
            return self.canonical_hash().map_err(sqlite);
        };
        let file = Path::new(file);
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        let copy = file.with_file_name(format!("{HASH_COPY_PREFIX}{name}.tmp"));
        self.backup_to(&copy)?;
        let hash = Connection::open(&copy)
            .and_then(|c| crate::sql::canonical_hash_raw(&c))
            .map_err(sqlite);
        let _ = std::fs::remove_file(&copy);
        hash
    }

    /// Replaces this database's content with the copy at `path`.
    pub fn restore_from(&mut self, path: &Path) -> Result<(), StoreError> {
        self.set_host();
        self.conn
            .restore(MAIN_DB, path, None::<fn(rusqlite::backup::Progress)>)
            .map_err(sqlite)?;
        self.reset_caches().map_err(sqlite)?;
        Ok(())
    }

    /// Replaces this database's content with `src`'s (a rebase switch, ADR
    /// 0017).
    pub fn copy_from(&mut self, src: &SqlActor) -> Result<(), StoreError> {
        self.set_host();
        src.set_host();
        {
            let backup =
                rusqlite::backup::Backup::new(&src.conn, &mut self.conn).map_err(sqlite)?;
            backup
                .run_to_completion(1024, std::time::Duration::ZERO, None)
                .map_err(sqlite)?;
        }
        self.reset_caches().map_err(sqlite)?;
        Ok(())
    }

    /// Drops every table and view but Kronik's own and sets the applied LSN
    /// to `lsn`, in one transaction (a rebase switch for an actor the old
    /// code gave no database).
    pub fn clear_at(&mut self, lsn: u64) -> Result<(), StoreError> {
        self.set_host();
        let tx = self.conn.transaction().map_err(sqlite)?;
        let objects: Vec<(String, String)> = {
            let mut st = tx
                .prepare(
                    "SELECT type, name FROM sqlite_schema WHERE type IN ('table', 'view') \
                     AND name NOT LIKE 'sqlite_%' AND name != '_kronik_meta'",
                )
                .map_err(sqlite)?;
            let rows = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sqlite)?;
            rows.collect::<Result<_, _>>().map_err(sqlite)?
        };
        for (kind, name) in objects {
            let kind = if kind == "view" { "VIEW" } else { "TABLE" };
            tx.execute_batch(&format!(
                "DROP {kind} IF EXISTS \"{}\"",
                name.replace('"', "\"\"")
            ))
            .map_err(sqlite)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO _kronik_meta (k, v) VALUES ('applied_lsn', ?1)",
            [lsn as i64],
        )
        .map_err(sqlite)?;
        tx.commit().map_err(sqlite)?;
        self.reset_caches().map_err(sqlite)?;
        Ok(())
    }

    /// Sets the database's applied LSN (a rebase switch replaced it at
    /// `lsn`).
    pub fn stamp_applied(&mut self, lsn: u64) -> Result<(), StoreError> {
        self.set_host();
        self.conn
            .execute(
                "INSERT OR REPLACE INTO _kronik_meta (k, v) VALUES ('applied_lsn', ?1)",
                [lsn as i64],
            )
            .map_err(sqlite)?;
        Ok(())
    }

    /// Raises the applied LSN to `to` when it is below `floor`: this
    /// database has no change since, so it is complete through `to`, which
    /// the caller knows because it holds the apply lock ([`Store::raise_idle_sql`]).
    /// Never lowers it. `None` when a turn has its savepoint open on this
    /// connection between its statements: the stamp would be rolled back
    /// with the turn, so the caller must try again. `None` too while a
    /// deferred erasure is queued: `state.db` has the erasure and this file
    /// still has its rows, so the stamp would skip the erasure (#1452).
    pub fn raise_applied(&mut self, floor: u64, to: u64) -> Result<Option<bool>, StoreError> {
        self.set_host();
        let applied = self.applied_lsn().map_err(sqlite)?;
        if applied >= floor || applied >= to {
            return Ok(Some(false));
        }
        if !self.conn.is_autocommit() || self.erasure_deferred() {
            return Ok(None);
        }
        self.stamp_applied(to)?;
        Ok(Some(true))
    }

    /// Makes what is committed durable: under `synchronous=NORMAL` a WAL is
    /// synced only when it is checkpointed. `false` when a turn is open on
    /// the connection and the checkpoint could not run.
    pub fn checkpoint_durable(&self) -> Result<bool, StoreError> {
        self.set_host();
        if !self.conn.is_autocommit() {
            return Ok(false);
        }
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .map_err(sqlite)?;
        Ok(busy == 0)
    }
}

/// Attempts to find a quiet cut for an integrity hash.
const HASH_RETRIES: usize = 128;

/// Attempts of [`copy_db`] at one database.
const COPY_RETRIES: usize = 8;

#[cfg(test)]
type CopyHook = Box<dyn Fn(&Path) -> std::io::Result<()>>;

#[cfg(test)]
thread_local! {
    static STATE_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DURING_STATE_COPY: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    static BEFORE_ACTOR_COPY: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
    static AFTER_STATE_COPY: std::cell::Cell<Option<fn(&Store)>> = const { std::cell::Cell::new(None) };
    /// Runs once inside `state_hash`, on the hashing thread, not under the apply lock.
    static STATE_HASH_HOOK: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
    /// Runs inside `copy_db` with the database's path, between its files.
    static COPY_DB_HOOK: std::cell::RefCell<Option<CopyHook>> =
        const { std::cell::RefCell::new(None) };
}

fn open_hash_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    Ok(conn)
}

fn legacy_actor_file(root: &Path, actor: &str) -> PathBuf {
    let h = blake3::hash(actor.as_bytes()).to_hex();
    let safe: String = actor
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
            _ => '~',
        })
        .collect();
    let dir = root.join(&h[..2]);
    if safe.len() > 235 {
        dir.join(format!("{}-{h}.db", &safe[..100]))
    } else {
        dir.join(format!("{safe}-{}.db", &h[..8]))
    }
}

fn legacy_sql_files(
    state: &Connection,
    root: &Path,
) -> Result<Option<BTreeMap<String, PathBuf>>, StoreError> {
    use std::os::unix::fs::MetadataExt;

    let version: i64 = state.query_row(
        "SELECT coalesce((SELECT v FROM meta WHERE k = 'sql_file_version'), 1)",
        [],
        |r| r.get(0),
    )?;
    match version {
        2 => return Ok(None),
        1 => {}
        _ => {
            return Err(StoreError::Corrupt(format!(
                "unknown SQL file version {version}"
            )));
        }
    }
    let mut files = BTreeMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut st = state.prepare("SELECT kind || '/' || key FROM actors WHERE sql = 1")?;
    for row in st.query_map([], |r| r.get::<_, String>(0))? {
        let name = row?;
        let old = legacy_actor_file(root, &name);
        let metadata = match std::fs::metadata(&old) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io(e)),
        };
        if !seen.insert((metadata.dev(), metadata.ino())) {
            return Err(StoreError::Corrupt(
                "multiple SQL actors share a legacy database; restore an earlier backup".into(),
            ));
        }
        if actor_file(root, &name).try_exists().map_err(io)? {
            return Err(StoreError::Corrupt(
                "an SQL actor has both a legacy and a current database".into(),
            ));
        }
        files.insert(name, old);
    }
    Ok(Some(files))
}

pub(crate) fn migrate_sql_files(state: &Connection, root: &Path) -> Result<(), StoreError> {
    let Some(files) = legacy_sql_files(state, root)? else {
        return Ok(());
    };
    for (name, old) in files {
        let conn = Connection::open_with_flags(&old, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        checkpoint_actor(&conn, &old)?;
        drop(conn);
        let new = actor_file(root, &name);
        std::fs::rename(&old, &new).map_err(io)?;
        if let Some(dir) = new.parent() {
            sync_path(dir)?;
        }
    }
    state.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('sql_file_version', 2)",
        [],
    )?;
    Ok(())
}

/// SQL actors from a `state.db` copy.
fn sql_actors_at(state: &Path) -> Result<Vec<String>, StoreError> {
    actor_names(&open_hash_db(state)?)
}

fn actor_names(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut st = conn
        .prepare("SELECT kind, key FROM actors WHERE sql = 1 ORDER BY kind, key")
        .map_err(sqlite)?;
    let rows = st.query_map([], |r| {
        Ok(format!(
            "{}/{}",
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// State hash from on-disk snapshot copies (not the live store).
fn hash_snapshot_at(dir: &Path, state: &Path, actors: &[String]) -> Result<String, StoreError> {
    #[cfg(test)]
    assert!(!crate::apply_lock_held());
    let mut h = blake3::Hasher::new();
    let conn = open_hash_db(state)?;
    hash_tables(&conn, HASHED_TABLES, HashScope::Integrity, &mut h).map_err(sqlite)?;
    for name in actors {
        let rel = actor_file(Path::new("sql"), name);
        let copy = open_hash_db(&dir.join(&rel))?;
        let hash = crate::sql::canonical_hash_raw(&copy).map_err(sqlite)?;
        h.update(format!("sql|{name}|{hash}\n").as_bytes());
    }
    Ok(format!("b3:{}", h.finalize().to_hex()))
}

pub(crate) struct SqlSnapshot {
    root: PathBuf,
    actors: BTreeMap<String, OnceLock<()>>,
    error: Mutex<Option<StoreError>>,
}

impl SqlSnapshot {
    fn copy(&self, store: &Store, name: &str, done: &OnceLock<()>) {
        done.get_or_init(|| {
            if lock(&self.error).is_some() {
                return;
            }
            if let Err(e) = self.backup(store, name) {
                *lock(&self.error) = Some(e);
            }
        });
    }

    fn backup(&self, store: &Store, name: &str) -> Result<(), StoreError> {
        #[cfg(test)]
        assert!(!crate::apply_lock_held());
        let dest = actor_file(&self.root, name);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let db = store.sql.get(name)?;
        lock(&db).backup_to(&dest)
    }
}

#[cfg(test)]
fn fire_state_hash_hook() {
    STATE_HASH_HOOK.with(|c| {
        if let Some(f) = c.take() {
            f();
        }
    });
}

/// Even epoch: no apply holds the lock. Spins while one does, without taking it.
fn wait_even_epoch(store: &Store) -> u64 {
    loop {
        let g = store.apply_epoch.load(Ordering::Acquire);
        if g & 1 == 0 {
            std::sync::atomic::fence(Ordering::Acquire);
            return g;
        }
        std::thread::yield_now();
    }
}

fn epoch_stable(store: &Store, g: u64) -> bool {
    std::sync::atomic::fence(Ordering::Acquire);
    store.apply_epoch.load(Ordering::Acquire) == g
}

/// An even apply epoch, a quiet deferred-erasure cut and the applied LSN
/// sampled inside them, or `None` while either is in progress.
fn hash_cut(store: &Store) -> Option<(u64, u64, Lsn)> {
    if store.sql.erasure_deferred() {
        return None;
    }
    let epoch = wait_even_epoch(store);
    let cut = store.sql_cut.sample()?;
    let lsn = store.applied.get();
    hash_cut_stable(store, epoch, cut).then_some((epoch, cut, lsn))
}

fn hash_cut_stable(store: &Store, epoch: u64, cut: u64) -> bool {
    !store.sql.erasure_deferred() && epoch_stable(store, epoch) && store.sql_cut.stable(cut)
}

fn hash_moved(store: &Store, waiting: bool) -> StoreError {
    if waiting {
        erasure_waits(store, "state hash")
    } else {
        StoreError::Busy("state hash: the applied state kept moving".into())
    }
}

/// The cut a snapshot or a state hash needs comes once the turn ends, or,
/// when the delete failed at the turn's end, once a retry commits it (#1662).
fn erasure_waits(store: &Store, what: &str) -> StoreError {
    StoreError::Busy(if store.sql.erasure_failed() {
        format!(
            "{what}: an erasure's deferred SQL delete failed and has not committed; it is \
             retried at each snapshot interval, and the daemon logs why it fails"
        )
    } else {
        format!(
            "{what}: an open SQL turn holds an erasure's deletes; retry once that turn has ended"
        )
    })
}

/// A staging directory under `sql/` so [`sweep_hash_copies`] removes one a crash left.
struct HashStaging(PathBuf);

impl HashStaging {
    fn create(state_db: &Path, reserve: u64) -> std::io::Result<Self> {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = state_db
            .parent()
            .unwrap_or(Path::new("."))
            .join("sql")
            .join(format!("{HASH_COPY_PREFIX}{}-{n}", std::process::id()));
        check_copy_space(&dir, 0, reserve)?;
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for HashStaging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check_copy_space(mut dir: &Path, bytes: u64, reserve: u64) -> std::io::Result<()> {
    if reserve == 0 {
        return Ok(());
    }
    let mut directory_blocks = 1;
    while !dir.try_exists()?
        && let Some(parent) = dir.parent()
    {
        dir = parent;
        directory_blocks += 1;
    }
    let fs = rustix::fs::statvfs(dir)?;
    let block = fs.f_frsize.max(1);
    let room = fs.f_bavail.saturating_mul(block).saturating_sub(reserve);
    let needed = bytes.div_ceil(block).saturating_add(directory_blocks);
    if needed > room / block {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            format!(
                "not enough space for the state copy: {room} bytes free above \
                 [log] disk_reserve ({reserve} bytes)"
            ),
        ));
    }
    Ok(())
}

/// Copies a database and its WAL or journal. Skips `-shm`: SQLite rebuilds it,
/// and a partial index would hide frames the copy should see.
///
/// A checkpoint needs no apply lock. One that empties the WAL between the two
/// copies would leave its pages in neither, so the copy is made again when
/// the WAL was emptied or begun again meanwhile.
fn copy_db(from: &Path, to: &Path, reserve: u64) -> std::io::Result<()> {
    let wal = with_suffix(from, "-wal");
    for _ in 0..COPY_RETRIES {
        let begun = wal_header(&wal)?;
        let mut complete = copy_private(std::fs::File::open(from)?, to, reserve)?;
        #[cfg(test)]
        COPY_DB_HOOK.with_borrow(|hook| hook.as_ref().map_or(Ok(()), |f| f(from)))?;
        for suffix in ["-wal", "-journal"] {
            match std::fs::File::open(with_suffix(from, suffix)) {
                Ok(src) => complete &= copy_private(src, &with_suffix(to, suffix), reserve)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        if wal_header(&wal)? == begun {
            if !complete {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            return Ok(());
        }
        for suffix in ["", "-wal", "-journal"] {
            match std::fs::remove_file(with_suffix(to, suffix)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
    }
    Err(std::io::Error::other(
        "the WAL was checkpointed during every copy",
    ))
}

/// The header of a WAL, whose salts change when the WAL begins again; `None`
/// when the WAL is missing or empty.
fn wal_header(wal: &Path) -> std::io::Result<Option<[u8; 32]>> {
    let mut header = [0; 32];
    match std::fs::File::open(wal).and_then(|mut f| f.read_exact(&mut header)) {
        Ok(()) => Ok(Some(header)),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl Store {
    pub(super) fn apply_lock_for<T: AsRef<str>>(
        &self,
        names: impl Iterator<Item = T> + Clone,
    ) -> crate::ApplyLock<'_> {
        let mut apply = self.apply_lock();
        if names.size_hint().1 == Some(0) {
            return apply;
        }
        while let Some(cut) = apply.snapshot.clone() {
            drop(apply);
            for name in names.clone() {
                if let Some(done) = cut.actors.get(name.as_ref()) {
                    cut.copy(self, name.as_ref(), done);
                }
            }
            apply = self.apply_lock();
            if apply
                .snapshot
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &cut))
            {
                break;
            }
        }
        apply
    }

    /// VACUUM cannot run in the pinned transaction. Compact its private backup
    /// after releasing the WAL, and never publish the backup's free pages.
    fn copy_pinned_state(&self, reader: Connection, path: &Path) -> Result<(), StoreError> {
        let stage = path.with_extension("committed");
        let raw = stage.join("db");
        #[cfg(not(test))]
        let progress = rusqlite::backup::NO_PROGRESS;
        #[cfg(test)]
        let progress = Some(|p: rusqlite::backup::Progress| {
            if p.remaining > 0
                && let Some(pause) = DURING_STATE_COPY.take()
            {
                pause();
            }
        });
        let backup = create_private(&stage).map(|()| reader.backup(MAIN_DB, &raw, progress));
        drop(reader);
        self.db().finish_snapshot_read();
        let backed_up = backup.map_err(io)?;
        let copied = (|| {
            backed_up?;
            vacuum_into(&Connection::open(raw)?, path)
        })();
        copied.and(std::fs::remove_dir_all(stage).map_err(io))
    }

    /// Copies `state.db` and every actor database at one applied LSN into
    /// `dir` (created). The apply lock covers pinning the state reader and
    /// registering the SQL actors. Each actor is copied once, by this pass
    /// or by the first writer to reach it, before that writer applies its batch.
    pub fn snapshot_to(&self, dir: &Path) -> Result<SnapshotCopy, StoreError> {
        self.snapshot_to_with_ingress_ttl(dir, None)
    }

    /// Like [`Self::snapshot_to`], expiring saved responses and their blob
    /// pins at the copied mark when the node supplies its ingress TTL.
    pub fn snapshot_to_with_ingress_ttl(
        &self,
        dir: &Path,
        ttl_ms: Option<u64>,
    ) -> Result<SnapshotCopy, StoreError> {
        std::fs::create_dir_all(dir.join("sql")).map_err(io)?;
        let state_path = dir.join("state.db");
        let (lsn, logical_time_ms, cut, reader) = {
            let mut apply = self.apply_lock();
            if apply.snapshot.is_some() {
                return Err(StoreError::Busy("a snapshot is already in progress".into()));
            }
            if self.sql.erasure_deferred() {
                return Err(erasure_waits(self, "snapshot"));
            }
            let mut db = self.db();
            let logical_time_ms = db.time_hwm()?;
            if let Some(ttl) = ttl_ms {
                db.expire_ingress_before(logical_time_ms.saturating_sub(ttl))?;
            }
            let lsn = self.applied.get();
            let cut = Arc::new(SqlSnapshot {
                root: dir.join("sql"),
                actors: db
                    .sql_actors()?
                    .into_iter()
                    .map(|n| (n, OnceLock::new()))
                    .collect(),
                error: Mutex::new(None),
            });
            let reader = db.pin_snapshot(lsn)?;
            if reader.is_none() {
                db.backup_to(&state_path)?;
            }
            *apply.snapshot = Some(cut.clone());
            (lsn, logical_time_ms, cut, reader)
        };
        if let Some(reader) = reader
            && let Err(e) = self.copy_pinned_state(reader, &state_path)
        {
            *lock(&cut.error) = Some(e);
        }
        #[cfg(test)]
        STATE_COPIES.with(|n| n.set(n.get() + 1));
        #[cfg(test)]
        if let Some(hook) = AFTER_STATE_COPY.take() {
            hook(self);
        }
        for (name, done) in &cut.actors {
            #[cfg(test)]
            BEFORE_ACTOR_COPY.with_borrow(|hook| {
                if let Some(f) = hook {
                    f();
                }
            });
            cut.copy(self, name, done);
        }
        self.apply_lock().snapshot.take();
        if let Some(e) = lock(&cut.error).take() {
            return Err(e);
        }
        drop(cut);
        if holds_erased_sql(dir)? {
            return Err(erasure_waits(self, "snapshot"));
        }
        let actors = sql_actors_at(&state_path)?;
        let state_hash = hash_snapshot_at(dir, &state_path, &actors)?;
        let mut files = Vec::with_capacity(actors.len() + 1);
        files.push(PathBuf::from("state.db"));
        files.extend(actors.iter().map(|name| actor_file(Path::new("sql"), name)));
        Ok(SnapshotCopy {
            lsn,
            logical_time_ms,
            state_hash,
            files,
        })
    }

    /// The state hash (m6-storage §8) at the applied LSN.
    ///
    /// A file-backed store hashes a private copy of the committed databases
    /// and does not hold the apply lock across that copy or the hash
    /// (ADR 0153). An in-memory store has no file to copy: it hashes the
    /// live connections and retries if an apply lands mid-hash.
    pub fn state_hash(&self) -> Result<String, StoreError> {
        self.state_hash_with_reserve(0).map(|(_, hash)| hash)
    }

    /// The applied LSN and its state hash, leaving `reserve` bytes free on the copy's file system.
    pub fn state_hash_with_reserve(&self, reserve: u64) -> Result<(Lsn, String), StoreError> {
        if self.cow.is_some() {
            return self.state_hash_consistent(HashScope::Integrity);
        }
        let path = {
            let db = self.db();
            db.conn()
                .path()
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
        };
        if let Some(path) = path {
            self.state_hash_from_files(&path, reserve)
        } else {
            // shortcut: in-memory (DST, forks) has no file; retry covers an apply.
            self.state_hash_consistent(HashScope::Integrity)
        }
    }

    /// The state of an in-memory replay cursor, excluding cached ingress
    /// replies. Replay runs recorded inputs, never gateway retries (ADR 0217).
    pub fn replay_state_hash(&self) -> Result<String, StoreError> {
        self.state_hash_consistent(HashScope::Replay)
            .map(|(_, hash)| hash)
    }

    fn state_hash_from_files(
        &self,
        state_path: &Path,
        reserve: u64,
    ) -> Result<(Lsn, String), StoreError> {
        let mut waiting = false;
        for _ in 0..HASH_RETRIES {
            #[cfg(test)]
            fire_state_hash_hook();
            let Some((epoch, cut, lsn)) = hash_cut(self) else {
                // `None` is also an apply or a delete in flight: only a
                // queued erasure is one waiting for a turn (#1459).
                waiting |= self.sql.erasure_deferred();
                std::thread::yield_now();
                continue;
            };
            if let Some(hash) = self.copy_and_hash(state_path, epoch, cut, reserve)? {
                return Ok((lsn, hash));
            }
            waiting |= self.sql.erasure_deferred();
        }
        Err(hash_moved(self, waiting))
    }

    /// Copies `state.db` and every actor database, then hashes the copies.
    /// `None` when an apply or a deferred erasure landed during the copy.
    fn copy_and_hash(
        &self,
        state_path: &Path,
        epoch: u64,
        cut: u64,
        reserve: u64,
    ) -> Result<Option<String>, StoreError> {
        let staging = HashStaging::create(state_path, reserve).map_err(StoreError::HashCopy)?;
        let dest_state = staging.0.join("state.db");
        copy_db(state_path, &dest_state, reserve).map_err(StoreError::HashCopy)?;
        let actors = sql_actors_at(&dest_state)?;
        for name in &actors {
            let src = self.actor_db_path(name)?;
            let dest = staging.0.join(actor_file(Path::new("sql"), name));
            copy_db(&src, &dest, reserve).map_err(StoreError::HashCopy)?;
        }
        if !hash_cut_stable(self, epoch, cut) {
            return Ok(None);
        }
        #[cfg(test)]
        if let Some(hook) = AFTER_STATE_COPY.take() {
            hook(self);
        }
        Ok(Some(hash_snapshot_at(&staging.0, &dest_state, &actors)?))
    }

    fn actor_db_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        let db = self.sql.get(name).map_err(sqlite)?;
        let guard = lock(&db);
        guard
            .conn
            .path()
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| StoreError::Corrupt(format!("actor {name} has no database file")))
    }

    fn state_hash_consistent(&self, scope: HashScope) -> Result<(Lsn, String), StoreError> {
        let mut waiting = false;
        for _ in 0..HASH_RETRIES {
            #[cfg(test)]
            fire_state_hash_hook();
            let Some((epoch, cut, lsn)) = hash_cut(self) else {
                // `None` is also an apply or a delete in flight: only a
                // queued erasure is one waiting for a turn (#1459).
                waiting |= self.sql.erasure_deferred();
                std::thread::yield_now();
                continue;
            };
            let hash = self.state_hash_locked(scope)?;
            #[cfg(test)]
            if let Some(hook) = AFTER_STATE_COPY.take() {
                hook(self);
            }
            if hash_cut_stable(self, epoch, cut) {
                return Ok((lsn, hash));
            }
            waiting |= self.sql.erasure_deferred();
        }
        Err(hash_moved(self, waiting))
    }

    fn state_hash_locked(&self, scope: HashScope) -> Result<String, StoreError> {
        let mut h = blake3::Hasher::new();
        hash_tables(self.db().conn(), HASHED_TABLES, scope, &mut h).map_err(sqlite)?;
        let actors = self.db().sql_actors()?;
        for name in actors {
            let db = self.sql.get(&name)?;
            let hash = lock(&db).committed_hash()?;
            h.update(format!("sql|{name}|{hash}\n").as_bytes());
        }
        Ok(format!("b3:{}", h.finalize().to_hex()))
    }

    /// An in-memory copy of a snapshot directory (replay cursors): its
    /// `state.db` and actor databases loaded into memory.
    pub fn open_snapshot_in_memory(dir: &Path) -> Result<std::sync::Arc<Store>, StoreError> {
        let mut conn = Connection::open_in_memory().map_err(sqlite)?;
        conn.restore(
            MAIN_DB,
            dir.join("state.db"),
            None::<fn(rusqlite::backup::Progress)>,
        )
        .map_err(sqlite)?;
        let root = dir.join("sql");
        let mut legacy = legacy_sql_files(&conn, &root)?.unwrap_or_default();
        let store = Store::open(
            conn,
            crate::sql::SqlPool::new(std::sync::Arc::new(crate::sql::MemOpener), usize::MAX),
        )?;
        let actors = store.db().sql_actors()?;
        for name in actors {
            let file = legacy
                .remove(&name)
                .unwrap_or_else(|| actor_file(&root, &name));
            let db = store.sql.get(&name)?;
            lock(&db).restore_from(&file)?;
        }
        Ok(store)
    }
}

static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(1);
static NEXT_CURSOR: AtomicU64 = AtomicU64::new(1);

/// One read-only image of a snapshot directory. Replay workers open cursors
/// on it; a page is copied only when that cursor writes (#197).
pub struct SnapshotImage {
    id: u64,
    share: std::sync::Arc<crate::sql::CowShare>,
    state: std::sync::Arc<[u8]>,
    actors: Vec<(String, std::sync::Arc<[u8]>)>,
    image_bytes: u64,
}

impl SnapshotImage {
    /// A consistent image of `dir`, including a WAL a raw file read would miss.
    pub fn load(dir: &Path) -> Result<SnapshotImage, StoreError> {
        let state = std::sync::Arc::<[u8]>::from(consistent_image(&dir.join("state.db"))?);
        let root = dir.join("sql");
        let conn = Connection::open_with_flags(
            dir.join("state.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let names = actor_names(&conn)?;
        let mut legacy = legacy_sql_files(&conn, &root)?.unwrap_or_default();
        let mut actors = Vec::with_capacity(names.len());
        let mut image_bytes = state.len() as u64;
        for name in names {
            let file = legacy
                .remove(&name)
                .unwrap_or_else(|| actor_file(&root, &name));
            let bytes = std::sync::Arc::<[u8]>::from(consistent_image(&file)?);
            image_bytes += bytes.len() as u64;
            actors.push((name, bytes));
        }
        Ok(SnapshotImage {
            id: NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed),
            share: std::sync::Arc::new(crate::sql::CowShare::new()),
            state,
            actors,
            image_bytes,
        })
    }

    /// Bytes of the shared image. Workers must not multiply this by their count.
    pub fn image_bytes(&self) -> u64 {
        self.image_bytes
    }

    /// Pages copied because a cursor wrote. Shared across every cursor of this image.
    pub fn private_bytes(&self) -> u64 {
        self.share.private_bytes()
    }

    /// A writable cursor. Its unmodified pages stay in [`Self::image_bytes`].
    pub fn open(&self) -> Result<std::sync::Arc<Store>, StoreError> {
        let tag = NEXT_CURSOR.fetch_add(1, Ordering::Relaxed);
        let state_path = format!("kcow{}c{tag}s", self.id);
        self.share.bind(&state_path, self.state.clone());
        let conn = Connection::open_with_flags_and_vfs(
            &state_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            crate::sql::cow_vfs_name(),
        )
        .map_err(sqlite)?;
        conn.execute_batch(
            "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=MEMORY; PRAGMA mmap_size=0;",
        )
        .map_err(sqlite)?;
        let opener = CowOpener {
            share: self.share.clone(),
            id: self.id,
            tag,
            actors: self.actors.iter().cloned().collect(),
        };
        Store::open_in(
            conn,
            crate::sql::SqlPool::new(std::sync::Arc::new(opener), usize::MAX),
            Some(self.share.clone()),
        )
    }
}

struct CowOpener {
    share: std::sync::Arc<crate::sql::CowShare>,
    id: u64,
    tag: u64,
    actors: std::collections::HashMap<String, std::sync::Arc<[u8]>>,
}

impl crate::sql::SqliteOpener for CowOpener {
    fn open(&self, actor: &str, vfs: &str) -> rusqlite::Result<Connection> {
        let path = format!(
            "kcow{}c{}a{}",
            self.id,
            self.tag,
            blake3::hash(actor.as_bytes()).to_hex()
        );
        // An actor created after the snapshot has no image. An empty
        // database is what an in-memory cursor opened for it.
        if let Some(bytes) = self.actors.get(actor) {
            self.share.bind(&path, bytes.clone());
        }
        crate::sql::arm_cow_vfs(vfs).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let conn = Connection::open_with_flags_and_vfs(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            vfs,
        )?;
        conn.execute_batch(
            "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=MEMORY; PRAGMA mmap_size=0;",
        )?;
        Ok(conn)
    }

    fn exists(&self, actor: &str) -> bool {
        self.actors.contains_key(actor)
    }
}

fn consistent_image(path: &Path) -> Result<Vec<u8>, StoreError> {
    let src = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite)?;
    let mut mem = Connection::open_in_memory().map_err(sqlite)?;
    {
        let backup = rusqlite::backup::Backup::new(&src, &mut mem).map_err(sqlite)?;
        backup
            .run_to_completion(64, std::time::Duration::ZERO, None)
            .map_err(sqlite)?;
    }
    mem.serialize(MAIN_DB)
        .map_err(sqlite)
        .map(|data| data.to_vec())
}

#[cfg(test)]
mod shared_image {
    use super::*;

    #[test]
    fn four_cursors_do_not_copy_the_snapshot_four_times() {
        let dir = tempfile::tempdir().unwrap();
        let blob = vec![0xABu8; 2 << 20];
        crate::db::StateDb::write_blob_db(&dir.path().join("state.db"), &blob).unwrap();
        let image = SnapshotImage::load(dir.path()).unwrap();
        assert!(image.image_bytes() >= blob.len() as u64);
        let cursors: Vec<_> = (0..4).map(|_| image.open().unwrap()).collect();
        for store in &cursors {
            assert_eq!(store.db().blob_for_test().unwrap(), blob);
        }
        let private = image.private_bytes();
        assert!(
            private < image.image_bytes(),
            "4 cursors copied the snapshot: private {private} image {}",
            image.image_bytes()
        );
    }
}

/// The subject keys the snapshot's state needs ([`crate::db::sealed_keys`]),
/// read without changing the snapshot.
pub fn sealed_keys(snapshot: &Path) -> Result<crate::db::SubjectKeys, StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    crate::db::sealed_keys(&conn)
}

/// The first log segment a start from `snapshot` needs before the
/// snapshot's own LSN: the one holding the `TurnBegin` of the oldest turn
/// open at the snapshot (its re-run reads the begin from the log). `None`
/// when no turn was open. Read without changing the snapshot.
pub fn open_turn_segment(snapshot: &Path) -> Result<Option<kronik_core::ids::Lsn>, StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let first: Option<i64> =
        conn.query_row("SELECT min(segment) FROM open_turns", [], |r| r.get(0))?;
    Ok(first.map(|segment| segment as kronik_core::ids::Lsn))
}

/// The turn open at `snapshot` whose `TurnBegin` is in the oldest segment
/// ([`open_turn_segment`]): that segment's first LSN and the turn's
/// execution id, which retention names when it keeps the segment for it.
/// `None` when no turn was open. Read without changing the snapshot.
pub fn oldest_open_turn(snapshot: &Path) -> Result<Option<(Lsn, String)>, StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut statement =
        conn.prepare("SELECT segment, execution_id FROM open_turns ORDER BY segment, lsn LIMIT 1")?;
    let mut rows = statement.query([])?;
    Ok(match rows.next()? {
        Some(row) => Some((row.get::<_, i64>(0)? as Lsn, row.get::<_, String>(1)?)),
        None => None,
    })
}

/// Gives a snapshot's state the positions that its records have in another
/// replica's log (M16): replicas hold the same records at the same LSNs, and
/// each rolls its segments on its own. Nothing else of the state names a
/// place in the log. The change is one transaction; dropped unfinished, it
/// leaves the state as it was.
pub struct Relocation {
    conn: Connection,
    /// The `TurnBegin`s of the turns open in the state, not yet met.
    open: std::collections::BTreeSet<Lsn>,
    /// The last record met of each segment.
    segments: std::collections::BTreeMap<Lsn, Lsn>,
}

impl Relocation {
    pub fn begin(state_db: &Path) -> Result<Relocation, StoreError> {
        let conn = Connection::open(state_db)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let open = conn
            .prepare("SELECT lsn FROM open_turns")?
            .query_map([], |r| Ok(r.get::<_, i64>(0)? as Lsn))?
            .collect::<Result<_, _>>()?;
        Ok(Relocation {
            conn,
            open,
            segments: Default::default(),
        })
    }

    /// The next record of the log, up to the snapshot's LSN, is at `pos`.
    pub fn record(&mut self, lsn: Lsn, pos: Position) -> Result<(), StoreError> {
        let at = [lsn as i64, pos.segment as i64, pos.offset as i64];
        self.conn
            .prepare_cached("UPDATE turn_index SET segment = ?2, offset = ?3 WHERE lsn = ?1")?
            .execute(at)?;
        if self.open.remove(&lsn) {
            self.conn
                .prepare_cached("UPDATE open_turns SET segment = ?2, offset = ?3 WHERE lsn = ?1")?
                .execute(at)?;
        }
        self.segments.insert(pos.segment, lsn);
        Ok(())
    }

    /// All records are met, the first of them `first`: turns before it are
    /// in no segment.
    pub fn finish(self, first: Lsn) -> Result<(), StoreError> {
        if let Some(lsn) = self.open.first() {
            return Err(StoreError::Corrupt(format!(
                "the snapshot needs the record at lsn {lsn}, where a turn open in it began, and \
                 the log does not hold it"
            )));
        }
        let conn = &self.conn;
        conn.execute("DELETE FROM turn_index WHERE lsn < ?1", [first as i64])?;
        // Until when a segment is in retention: the time of the first
        // segment of the snapshot's log that reaches as far, never earlier
        // than its own records'.
        let reached: Vec<(i64, i64)> = conn
            .prepare("SELECT last_lsn, last_time_ms FROM segments ORDER BY last_lsn")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        conn.execute("DELETE FROM segments", [])?;
        let mut insert = conn
            .prepare("INSERT INTO segments (start, last_lsn, last_time_ms) VALUES (?1, ?2, ?3)")?;
        for (start, last) in &self.segments {
            let last = *last as i64;
            let time = reached
                .iter()
                .find(|(lsn, _)| *lsn >= last)
                .or(reached.last())
                .map_or(0, |(_, time)| *time);
            insert.execute([*start as i64, last, time])?;
        }
        drop(insert);
        conn.execute_batch("COMMIT")?;
        Ok(())
    }
}

/// The erasures the snapshot's state knows, through their key versions, read
/// without changing the snapshot.
pub fn erasures(snapshot: &Path) -> Result<Vec<(String, u32)>, StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut statement = conn.prepare("SELECT subject, key_version FROM erasures")?;
    let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u32)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Whether an actor file still holds rows from before an erasure. An older
/// writer could stamp the file past a deferred delete (#1757). In that
/// case check only the indexed pairs with no possible later write: a
/// subject can come back with new rows (#1277, ADR 0123).
pub fn holds_erased_sql(snapshot: &Path) -> Result<bool, StoreError> {
    let state = Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let points = erasure_points(&state)?;
    if points.is_empty() {
        return Ok(false);
    }
    let root = snapshot.join("sql");
    let legacy = legacy_sql_files(&state, &root)?.unwrap_or_default();
    let mut pending = std::collections::BTreeMap::new();
    for (name, subject, _) in crate::db::unfulfilled_sql_erasures(&state)? {
        pending
            .entry(
                legacy
                    .get(&name)
                    .cloned()
                    .unwrap_or_else(|| actor_file(&root, &name)),
            )
            .or_insert_with(std::collections::BTreeSet::new)
            .insert(subject);
    }
    let mut held = false;
    for_each_db(&root, &mut |path| {
        if held {
            return Ok(());
        }
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(sqlite)?;
        let applied: i64 = conn
            .query_row(
                "SELECT v FROM _kronik_meta WHERE k = 'applied_lsn'",
                [],
                |r| r.get(0),
            )
            .map_err(sqlite)?;
        let applied = applied as Lsn;
        let queued = pending.get(path);
        for (subject, elsn) in &points {
            if *elsn <= applied && !queued.is_some_and(|subjects| subjects.contains(subject)) {
                continue;
            }
            if crate::sql::connection_holds_subject(&conn, subject).map_err(sqlite)? {
                held = true;
                return Ok(());
            }
        }
        Ok(())
    })?;
    Ok(held)
}

fn erasure_points(conn: &Connection) -> Result<Vec<(String, Lsn)>, StoreError> {
    let mut st = conn
        .prepare("SELECT subject, lsn FROM erasures")
        .map_err(sqlite)?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as Lsn)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The blobs the state in `state_db` roots (M26 §7: pinned, not erased; M26
/// adds holds), sorted, read without changing the file. A state from before
/// blobs has no blob tables and roots none.
pub fn state_blob_roots(
    state_db: &Path,
) -> Result<Vec<kronik_proto::log::v1::BlobRef>, StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        state_db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let has_tables: bool = conn.query_row(
        "SELECT count(*) = 2 FROM sqlite_schema WHERE type = 'table' AND name IN ('blobs', 'blob_pins')",
        [],
        |r| r.get(0),
    )?;
    if !has_tables {
        return Ok(Vec::new());
    }
    crate::db::StateDb::roots_of(&conn)
}

/// The code hashes the snapshot's `deployments` table names, as `<64 hex>`
/// strings (the name a `code/` object carries before `.wasm`), read without
/// changing the snapshot. A restore downloads these and the ones the
/// segments' deployment records name (m6-storage §6 step 3). The table
/// holds every deployment ever applied, so an older snapshot's set is
/// contained in a newer one's.
pub fn deployment_code_hashes(
    snapshot: &Path,
) -> Result<std::collections::BTreeSet<String>, StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut statement = conn.prepare("SELECT record FROM deployments")?;
    let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
    let mut out = std::collections::BTreeSet::new();
    for row in rows {
        let deployment: kronik_proto::log::v1::Deployment = crate::db::decode(&row?, "deployment")?;
        for kind in &deployment.kinds {
            let hash =
                kronik_core::ids::CodeHash::from_slice(&kind.code_hash).ok_or_else(|| {
                    StoreError::Corrupt(format!(
                        "a deployment of {} names a code hash that is not 32 bytes",
                        kind.kind
                    ))
                })?;
            out.insert(hash.hex());
        }
    }
    Ok(out)
}

/// Copies a snapshot's state into an empty staging directory in the live file layout.
pub fn stage_state(snapshot: &Path, stage: &Path) -> Result<(), StoreError> {
    let root = stage.join("sql");
    std::fs::create_dir_all(&root).map_err(io)?;
    let state = stage.join("state.db");
    std::fs::copy(snapshot.join("state.db"), &state).map_err(io)?;
    copy_tree(&snapshot.join("sql"), &root).map_err(io)?;
    let conn = Connection::open_with_flags(state, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.execute("DELETE FROM meta WHERE k = 'plain_lsn'", [])?;
    migrate_sql_files(&conn, &root)
}

/// Installs a snapshot directory as a branch's state: `state.db` and the
/// actor databases are copied into `branch_dir` (`state.db`, `sql/`),
/// replacing what is there. The daemon must not run on it. A snapshot whose
/// actor file is still behind an erasure is refused: stamping it would skip
/// the turns in between (#1277).
///
/// The copies are staged and fsynced, and their directories fsynced, before
/// the live tree is replaced. A failure before that directory fsync leaves
/// the previous `state.db`.
pub fn install(snapshot: &Path, branch_dir: &Path) -> Result<(), StoreError> {
    if holds_erased_sql(snapshot)? {
        return Err(StoreError::Corrupt(
            "snapshot install: an actor file still holds rows an erasure deletes".into(),
        ));
    }
    recover_interrupted_install(branch_dir)?;
    let stage = branch_dir.join(INSTALL_STAGE);
    #[cfg(test)]
    INSTALL_SYNCS.with(|s| s.borrow_mut().clear());
    let staged = (|| {
        stage_state(snapshot, &stage)?;
        stamp_installed(snapshot, &stage.join("sql"))?;
        for path in sync_order(&stage).map_err(io)? {
            sync_path(&path)?;
        }
        // The stage's name, before anything live is removed.
        sync_path(branch_dir)
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }
    publish_install(&stage, branch_dir)
}

/// A crash left these beside the live tree. Not state: a start opens
/// `state.db` and `sql/`.
const INSTALL_STAGE: &str = ".snapshot-install";
const INSTALL_ASIDE: &str = ".snapshot-install-old";

/// Puts back an actor tree [`install`] renamed aside and did not replace,
/// and deletes a stage or old tree a crash left. The stage holds actor rows
/// an erasure would not reach. Called before the store opens, including
/// when this start does not install.
pub fn recover_interrupted_install(branch_dir: &Path) -> Result<(), StoreError> {
    let sql = branch_dir.join("sql");
    let aside = branch_dir.join(INSTALL_ASIDE);
    if aside.exists() && !sql.exists() {
        std::fs::rename(&aside, &sql).map_err(io)?;
        sync_path(branch_dir)?;
        tracing::warn!("restored actor databases an interrupted snapshot install left aside");
    } else if aside.exists() {
        std::fs::remove_dir_all(&aside).map_err(io)?;
        sync_path(branch_dir)?;
    }
    let stage = branch_dir.join(INSTALL_STAGE);
    if stage.exists() {
        std::fs::remove_dir_all(&stage).map_err(io)?;
        sync_path(branch_dir)?;
        tracing::info!("deleted a snapshot install a crash left unfinished");
    }
    Ok(())
}

fn publish_install(stage: &Path, branch_dir: &Path) -> Result<(), StoreError> {
    // The old WAL is named for `state.db`. It must be durably gone before
    // the replacement takes that name, or the next open would replay it
    // into the snapshot's file.
    for name in ["state.db-wal", "state.db-shm"] {
        match std::fs::remove_file(branch_dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
            _ => {}
        }
    }
    sync_path(branch_dir)?;
    std::fs::rename(stage.join("state.db"), branch_dir.join("state.db")).map_err(io)?;
    let live_sql = branch_dir.join("sql");
    let aside = branch_dir.join(INSTALL_ASIDE);
    if live_sql.exists() {
        std::fs::rename(&live_sql, &aside).map_err(io)?;
    }
    if let Err(e) = std::fs::rename(stage.join("sql"), &live_sql) {
        if aside.exists() && !live_sql.exists() {
            let _ = std::fs::rename(&aside, &live_sql);
        }
        return Err(io(e));
    }
    sync_path(branch_dir)?;
    if aside.exists() {
        std::fs::remove_dir_all(&aside).map_err(io)?;
    }
    std::fs::remove_dir_all(stage).map_err(io)?;
    sync_path(branch_dir)
}

/// Every file under `dir` (breadth first), then each directory, children
/// first: the order in which to fsync a tree. Empty if `dir` does not exist.
pub fn sync_order(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if !dir.exists() {
        return Ok(files);
    }
    let mut dirs = vec![dir.to_path_buf()];
    let mut i = 0;
    while i < dirs.len() {
        let current = dirs[i].clone();
        for entry in std::fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                dirs.push(path);
            } else {
                files.push(path);
            }
        }
        i += 1;
    }
    dirs.reverse();
    files.extend(dirs);
    Ok(files)
}

fn sync_path(path: &Path) -> Result<(), StoreError> {
    #[cfg(test)]
    {
        if path.is_dir() && FAIL_INSTALL_DIR_SYNC.with(|c| c.get()) {
            return Err(io(std::io::Error::other(
                "injected failure before directory fsync",
            )));
        }
        INSTALL_SYNCS.with(|s| s.borrow_mut().push(path.to_path_buf()));
    }
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(io)
}

#[cfg(test)]
thread_local! {
    static INSTALL_SYNCS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static FAIL_INSTALL_DIR_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn install_syncs() -> Vec<PathBuf> {
    INSTALL_SYNCS.with(|s| s.borrow().clone())
}

#[cfg(test)]
struct FailInstallDirSync;

#[cfg(test)]
impl FailInstallDirSync {
    fn arm() -> Self {
        FAIL_INSTALL_DIR_SYNC.with(|c| c.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for FailInstallDirSync {
    fn drop(&mut self) {
        FAIL_INSTALL_DIR_SYNC.with(|c| c.set(false));
    }
}

/// A snapshot is a consistent cut: every actor database in it is complete
/// through the snapshot's LSN, however long ago its last change was. An
/// actor database's own applied LSN says only where its last change was
/// (`SqlActor::apply`), and `Store::replay_from` reads it as the point the
/// log is needed from, so the copies carry the cut: otherwise an idle actor
/// would send the start back to a log the snapshot replaced. An actor file
/// that still holds rows of a subject erased after its own applied LSN is
/// not that case: raising the marker would skip the erasure. The snapshot
/// itself is not touched (its manifest hashes the files).
fn stamp_installed(snapshot: &Path, sql: &Path) -> Result<(), StoreError> {
    let lsn = snapshot_lsn(snapshot)?;
    let points = erasure_points(&Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)?;
    for_each_db(sql, &mut |path| {
        let conn = Connection::open(path).map_err(sqlite)?;
        let applied: i64 = conn
            .query_row(
                "SELECT v FROM _kronik_meta WHERE k = 'applied_lsn'",
                [],
                |r| r.get(0),
            )
            .map_err(sqlite)?;
        let applied = applied as Lsn;
        if applied < lsn {
            for (subject, elsn) in &points {
                if *elsn <= applied {
                    continue;
                }
                if crate::sql::connection_holds_subject(&conn, subject).map_err(sqlite)? {
                    return Ok(());
                }
            }
        }
        conn.execute(
            "UPDATE _kronik_meta SET v = ?1 WHERE k = 'applied_lsn' AND v < ?1",
            [lsn as i64],
        )
        .map_err(sqlite)?;
        // The stamp is a WAL frame until it is checkpointed. The file
        // `install` fsyncs has to hold the cut: a power loss drops the WAL.
        checkpoint_actor(&conn, path)
    })
}

fn checkpoint_actor(conn: &Connection, path: &Path) -> Result<(), StoreError> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    if busy != 0 {
        return Err(StoreError::Corrupt(format!(
            "checkpoint of {} was busy",
            path.display()
        )));
    }
    Ok(())
}

/// The applied LSN of a snapshot's `state.db`: the LSN of its cut.
fn snapshot_lsn(snapshot: &Path) -> Result<Lsn, StoreError> {
    let conn = Connection::open_with_flags(
        snapshot.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(sqlite)?;
    let lsn: i64 = conn
        .query_row("SELECT v FROM meta WHERE k = 'applied_lsn'", [], |r| {
            r.get(0)
        })
        .map_err(sqlite)?;
    Ok(lsn as Lsn)
}

/// `f` for every actor database file (`*.db`) under `dir` (`<xx>/<file>.db`).
fn for_each_db(
    dir: &Path,
    f: &mut dyn FnMut(&Path) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for e in entries {
        let e = e.map_err(io)?;
        let path = e.path();
        if e.file_type().map_err(io)?.is_dir() {
            for_each_db(&path, f)?;
        } else if path.extension().is_some_and(|x| x == "db") {
            f(&path)?;
        }
    }
    Ok(())
}

/// What a branch directory's databases say about where the log must be
/// replayed from: what [`Store::replay_from`] computes once the store is
/// open, read before it opens (`prepare_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Markers {
    /// `state.db`'s applied LSN.
    pub state: Lsn,
    /// The lowest applied LSN of `state.db` and of the actor databases it
    /// lists. A listed database whose file is missing counts 0: the store
    /// would create it empty and replay from the start.
    pub lowest: Lsn,
    /// Actor databases that could not be read. Only in read-only mode, after
    /// a direct open and a private copy both failed. A successful plan treats
    /// this as unanswered and does not pass; the start never leaves one unread.
    pub unread: usize,
}

/// The [`Markers`] of `branch_dir`, or `None` when it has no `state.db`.
/// `log_first` is the first LSN the log holds: while it is 1 no database can
/// be behind it, and when `state.db` itself is behind it the start installs
/// a snapshot whatever the actor databases say, so in both cases they are not
/// read (`lowest` is then `state`) and a start that has nothing to repair
/// opens nothing extra. Read-only mode (`kronik upgrade check`, which may run
/// beside a daemon) does not wait for a database the daemon holds. It reads
/// that applied LSN from a private copy of the file and its WAL, without
/// taking the lock or writing the original. A database that still cannot be
/// read is counted in [`Markers::unread`] and is not treated as current.
/// `state.db`'s own applied LSN is never assumed: a missing or corrupt
/// `meta` row, or a file that cannot be read, is an error, not LSN 0 (#1946).
/// Only an incomplete schema with no tables or just an empty `meta` reads 0.
pub fn read_markers(
    branch_dir: &Path,
    read_only: bool,
    log_first: Option<Lsn>,
) -> Result<Option<Markers>, StoreError> {
    let state_db = branch_dir.join("state.db");
    match state_db.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
        Ok(_) => {}
    }
    let conn = Connection::open_with_flags(&state_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite)?;
    let state = match conn.query_row("SELECT v FROM meta WHERE k = 'applied_lsn'", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(v) => v as Lsn,
        Err(_) if holds_nothing(&conn)? => 0,
        Err(e) => return Err(sqlite(e)),
    };
    let first = log_first.unwrap_or(1);
    if first <= 1 || state + 1 < first {
        return Ok(Some(Markers {
            state,
            lowest: state,
            unread: 0,
        }));
    }
    let actors: Vec<String> =
        match conn.prepare("SELECT kind, key FROM actors WHERE sql = 1 ORDER BY kind, key") {
            Ok(mut st) => st
                .query_map([], |r| {
                    Ok(format!(
                        "{}/{}",
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?
                    ))
                })
                .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
                .map_err(sqlite)?,
            // A state database from before the actors table has no SQL actors.
            Err(_) => Vec::new(),
        };
    let mut out = Markers {
        state,
        lowest: state,
        unread: 0,
    };
    if actors.is_empty() {
        return Ok(Some(out));
    }
    let root = branch_dir.join("sql");
    let mut legacy = legacy_sql_files(&conn, &root)?.unwrap_or_default();
    for name in actors {
        let file = legacy
            .remove(&name)
            .unwrap_or_else(|| actor_file(&root, &name));
        if !file.exists() {
            out.lowest = 0;
            continue;
        }
        let flags = if read_only {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        let read = open_applied_lsn(&file, flags);
        match read {
            Ok(v) => out.lowest = out.lowest.min(v),
            // The daemon's exclusive lock refuses the direct open. Read the
            // same LSN from a private copy instead of waiting or ignoring it.
            Err(_) if read_only => match applied_lsn_from_private_copy(&file) {
                Some(v) => out.lowest = out.lowest.min(v),
                None => out.unread += 1,
            },
            Err(e) => return Err(sqlite(e)),
        }
    }
    Ok(Some(out))
}

/// A crash before the schema was complete can leave no tables or just an
/// empty `meta`. A row we cannot read is not an empty table.
fn holds_nothing(conn: &Connection) -> Result<bool, StoreError> {
    let entries: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
        .map_err(sqlite)?;
    match entries {
        0 => Ok(true),
        1 if conn.table_exists(None, "meta").map_err(sqlite)? => conn
            .query_row("SELECT NOT EXISTS(SELECT 1 FROM meta)", [], |r| r.get(0))
            .map_err(sqlite),
        _ => Ok(false),
    }
}

/// `applied_lsn` of an actor database, without waiting for a lock the caller
/// does not hold.
fn open_applied_lsn(file: &Path, flags: rusqlite::OpenFlags) -> rusqlite::Result<Lsn> {
    let conn = Connection::open_with_flags(file, flags)?;
    conn.busy_timeout(std::time::Duration::ZERO)?;
    // Closing checkpoints and fsyncs. This connection only reads the marker.
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    let v: i64 = conn.query_row(
        "SELECT v FROM _kronik_meta WHERE k = 'applied_lsn'",
        [],
        |r| r.get(0),
    )?;
    Ok(v as Lsn)
}

/// A directory removed on drop, mode `0700` where the platform allows it.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn create() -> Option<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..8 {
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("kronik-actor-lsn-{pid}-{n}"));
            if create_private(&dir).is_ok() {
                return Some(Self(dir));
            }
        }
        None
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(dir)
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Copies `src` to a new file `to`. On Unix the destination is created at
/// mode `0600` before any byte is written: an actor database holds plaintext
/// rows, and this copy must not be briefly world-readable.
/// Returns false if the source shrank, as a WAL can during a checkpoint.
fn copy_private(mut src: std::fs::File, to: &Path, reserve: u64) -> std::io::Result<bool> {
    let parent = to.parent().unwrap_or(Path::new("."));
    let mut remaining = src.metadata()?.len();
    check_copy_space(parent, remaining, reserve)?;
    std::fs::create_dir_all(parent)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut dest = opts.open(to)?;
    while remaining > 0 {
        let chunk = remaining.min(8 << 20);
        let copied = std::io::copy(&mut (&mut src).take(chunk), &mut dest)?;
        if copied < chunk {
            return Ok(false);
        }
        remaining -= copied;
        if remaining > 0 {
            check_copy_space(parent, remaining, reserve)?;
        }
    }
    Ok(true)
}

/// The applied LSN of `file` read without taking a lock another process holds.
///
/// Actor databases use WAL and `locking_mode=EXCLUSIVE`, so a second
/// connection cannot open the original while the daemon holds it, and the
/// latest `applied_lsn` may exist only in the WAL. The bytes are copied
/// (the lock is advisory and does not block a read) into a private directory
/// outside the data directory, opened there, and deleted. The `-shm` index
/// is not copied: it is the daemon's heap or a live shared mapping, and
/// SQLite rebuilds it from the WAL. A torn copy fails the open and the
/// caller must not treat the database as current. No path is returned.
fn applied_lsn_from_private_copy(file: &Path) -> Option<Lsn> {
    let dir = PrivateDir::create()?;
    let dest = dir.0.join("actor.db");
    copy_db(file, &dest, 0).ok()?;
    // Read-write so SQLite can recover the WAL into the copy only.
    open_applied_lsn(&dest, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).ok()
}

/// Copies the files under `from` into `to`, creating subdirectories; nothing if `from` is missing.
pub fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    if !from.exists() {
        return Ok(());
    }
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let dest = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            std::fs::create_dir_all(&dest)?;
            copy_tree(&e.path(), &dest)?;
        } else {
            std::fs::copy(e.path(), &dest)?;
        }
    }
    Ok(())
}

fn io(e: std::io::Error) -> StoreError {
    StoreError::Corrupt(format!("snapshot I/O: {e}"))
}

/// The file a bulk replay keeps beside `state.db` while that may be torn
/// or partly applied (journaling off, docs/perf.md).
fn bulk_marker(state_db: &Path) -> PathBuf {
    let mut name = state_db.as_os_str().to_owned();
    name.push("-bulk");
    PathBuf::from(name)
}

fn bulk_io(e: std::io::Error) -> StoreError {
    StoreError::Corrupt(format!("bulk replay marker I/O: {e}"))
}

fn sync_parent(path: &Path) -> Result<(), StoreError> {
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(bulk_io)?;
    }
    Ok(())
}

/// Writes the marker durably before a bulk replay turns journaling off.
pub(crate) fn write_bulk_marker(state_db: &Path, from: Lsn) -> Result<(), StoreError> {
    let marker = bulk_marker(state_db);
    let f = std::fs::File::create(&marker).map_err(bulk_io)?;
    std::io::Write::write_all(&mut &f, format!("bulk replay from lsn {from}\n").as_bytes())
        .map_err(bulk_io)?;
    f.sync_all().map_err(bulk_io)?;
    sync_parent(&marker)
}

/// Makes `state.db` durable, then removes the marker: the replay is done.
pub(crate) fn remove_bulk_marker(state_db: &Path) -> Result<(), StoreError> {
    std::fs::File::open(state_db)
        .and_then(|f| f.sync_all())
        .map_err(bulk_io)?;
    std::fs::remove_file(bulk_marker(state_db)).map_err(bulk_io)?;
    sync_parent(state_db)
}

/// The name prefix of [`SqlActor::committed_hash`]'s copies (and of their
/// staging directories and WAL files).
pub const HASH_COPY_PREFIX: &str = ".hash-copy-";

/// Before the node runs: deletes the [`HASH_COPY_PREFIX`] copies a crash
/// left under the actor databases' directory `sql` (`sql/<xx>/`, and a
/// staging directory an integrity hash left directly under `sql/`). They
/// hold an actor's rows, which an erasure would not reach. Returns how many.
pub fn sweep_hash_copies(sql: &Path) -> Result<usize, StoreError> {
    let mut swept = 0;
    let Ok(dirs) = std::fs::read_dir(sql) else {
        return Ok(0);
    };
    for dir in dirs {
        let dir = dir.map_err(io)?;
        if dir
            .file_name()
            .to_string_lossy()
            .starts_with(HASH_COPY_PREFIX)
        {
            remove_hash_copy(&dir)?;
            swept += 1;
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir.path()) else {
            continue;
        };
        for e in entries {
            let e = e.map_err(io)?;
            if !e
                .file_name()
                .to_string_lossy()
                .starts_with(HASH_COPY_PREFIX)
            {
                continue;
            }
            remove_hash_copy(&e)?;
            swept += 1;
        }
    }
    Ok(swept)
}

fn remove_hash_copy(e: &std::fs::DirEntry) -> Result<(), StoreError> {
    if e.file_type().map_err(io)?.is_dir() {
        std::fs::remove_dir_all(e.path()).map_err(io)
    } else {
        std::fs::remove_file(e.path()).map_err(io)
    }
}

/// Before `state.db` opens. When a bulk replay was interrupted (its marker
/// is there), removes `state.db` with its WAL and the replay's scratch file,
/// and the actor databases, then the marker: the start then installs the
/// newest snapshot and applies the log as for a missing `state.db` (I4).
/// Returns whether it did.
pub fn discard_interrupted_bulk_replay(branch_dir: &Path) -> Result<bool, StoreError> {
    let state = branch_dir.join("state.db");
    let marker = bulk_marker(&state);
    if !marker.exists() {
        return Ok(false);
    }
    for f in ["state.db", "state.db-wal", "state.db-shm", "state.db-trees"] {
        match std::fs::remove_file(branch_dir.join(f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(bulk_io(e)),
            _ => {}
        }
    }
    let sql = branch_dir.join("sql");
    if sql.exists() {
        std::fs::remove_dir_all(&sql).map_err(bulk_io)?;
    }
    sync_parent(&state)?;
    std::fs::remove_file(&marker).map_err(bulk_io)?;
    sync_parent(&state)?;
    Ok(true)
}

/// Removes `state.db` and the actor databases of a branch whose node does
/// not run, and what an install or an integrity hash left of them: the next
/// start rebuilds them from a snapshot and the log. An interrupted removal
/// is finished by that start.
pub fn discard_state(branch_dir: &Path) -> Result<(), StoreError> {
    recover_interrupted_install(branch_dir)?;
    let state = branch_dir.join("state.db");
    if !state.exists() && !branch_dir.join("sql").exists() {
        return Ok(());
    }
    mark_state(branch_dir)?;
    discard_interrupted_bulk_replay(branch_dir)?;
    Ok(())
}

/// Marks the state of a node that starts or runs, durably: once it does not,
/// [`discard_marked_state`] removes it, and a start begins without it.
pub fn mark_state(branch_dir: &Path) -> Result<(), StoreError> {
    let state = branch_dir.join("state.db");
    if bulk_marker(&state).exists() {
        return Ok(());
    }
    write_bulk_marker(&state, 0)
}

/// Takes the mark away.
pub fn unmark_state(branch_dir: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(bulk_marker(&branch_dir.join("state.db"))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(bulk_io(e)),
        _ => Ok(()),
    }
}

/// [`discard_state`], if the state is marked ([`mark_state`], or an
/// interrupted bulk replay). Returns whether it is.
pub fn discard_marked_state(branch_dir: &Path) -> Result<bool, StoreError> {
    let marked = bulk_marker(&branch_dir.join("state.db")).exists();
    if marked {
        discard_state(branch_dir)?;
        discard_interrupted_bulk_replay(branch_dir)?;
    }
    Ok(marked)
}

#[cfg(test)]
mod tests {
    //! The applied LSN of an actor database is where its last change was; an
    //! idle actor is complete through any later LSN.

    // A test measures a wait with the wall clock; this is not daemon code.
    #![allow(clippy::disallowed_methods)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use rusqlite::Connection;

    use super::*;
    use crate::sql::TurnOpts;
    use kronik_proto::log::v1 as pb;

    #[test]
    fn state_hash_scans_in_key_order_without_a_temporary_sort() {
        let db = crate::StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        let conn = db.conn();
        for table in HASHED_TABLES {
            let sql = hash_query(conn, table).unwrap().unwrap();
            let key: String = conn
                .query_row(
                    "SELECT group_concat(cid + 1, ', ' ORDER BY pk) \
                     FROM pragma_table_info(?1) WHERE pk > 0",
                    [table],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(sql.ends_with(&format!(" ORDER BY {key}")), "{sql}");
            let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            for detail in plan.query_map([], |r| r.get::<_, String>(3)).unwrap() {
                let detail = detail.unwrap();
                assert!(!detail.contains("TEMP B-TREE"), "{sql}: {detail}");
            }
        }
    }

    #[test]
    fn state_hash_matches_the_digest_from_sorting_all_columns() {
        let db = crate::StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "INSERT INTO mailbox VALUES
                   ('b', 'worker', 'y', 1, 0, x'01', x'02', NULL, 5),
                   ('a', 'worker', 'z', 2, 1, x'03', x'04', 's', 6);
                 INSERT INTO timers VALUES
                   ('worker', 'z', 10, 1, x'01', x'', 2, NULL),
                   ('worker', 'z', 2, 10, x'02', x'', 3, 's');
                 INSERT INTO deliveries VALUES ('a', 2, NULL, 's', 1);
                 INSERT INTO blob_refs VALUES ('worker', 'z', 'b', 1), ('worker', 'z', 'a', 2);",
            )
            .unwrap();
        assert_eq!(
            hash_for_test(&db, &[]),
            "76488aaed9cd8d56f6010755e1341cde298a7b328ef137d5d6be80442a0545e3"
        );
    }

    /// A follower's state from before an erasure goes whole, also when a
    /// crash cut the removal short (#1070).
    #[test]
    fn discarded_state_is_gone_after_a_crash_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        discard_state(dir.path()).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        let fill = || {
            std::fs::create_dir_all(path("sql/ab")).unwrap();
            for f in ["state.db", "state.db-wal", "state.db-shm", "sql/ab/x.db"] {
                std::fs::write(path(f), "a row").unwrap();
            }
        };
        fill();
        std::fs::create_dir(path("log")).unwrap();
        discard_state(dir.path()).unwrap();
        fill();
        std::fs::remove_file(path("state.db")).unwrap();
        discard_state(dir.path()).unwrap();
        // A removal that a crash cut short.
        fill();
        mark_state(dir.path()).unwrap();
        std::fs::remove_file(path("state.db")).unwrap();
        assert!(discard_marked_state(dir.path()).unwrap());
        assert!(!discard_marked_state(dir.path()).unwrap());
        fill();
        mark_state(dir.path()).unwrap();
        mark_state(dir.path()).unwrap();
        assert!(discard_marked_state(dir.path()).unwrap());
        mark_state(dir.path()).unwrap();
        assert!(discard_marked_state(dir.path()).unwrap());
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["log"]);
    }

    /// A store over files in `dir` (`state.db`, `sql/`), as the daemon opens
    /// one, with `actors` registered as SQL actors whose databases have the
    /// given applied LSNs, and the store itself applied through `applied`.
    fn store_with(dir: &Path, applied: Lsn, actors: &[(&str, u64)]) -> Arc<Store> {
        let store = crate::file_store(dir, 8);
        for (name, marker) in actors {
            let (kind, key) = name.split_once('/').unwrap();
            store
                .db()
                .conn()
                .execute(
                    "INSERT INTO actors (kind, key, schema_version, first_lsn, last_lsn, turns, sql) \
                     VALUES (?1, ?2, 0, 1, ?3, 1, 1)",
                    rusqlite::params![kind, key, *marker as i64],
                )
                .unwrap();
            let db = store.sql.get(name).unwrap();
            db.lock().unwrap().stamp_applied(*marker).unwrap();
        }
        store
            .db()
            .conn()
            .execute(
                "UPDATE meta SET v = ?1 WHERE k = 'applied_lsn'",
                [applied as i64],
            )
            .unwrap();
        store.applied.set(applied);
        store
    }

    fn marker_of(file: &Path) -> u64 {
        Connection::open(file)
            .unwrap()
            .query_row(
                "SELECT v FROM _kronik_meta WHERE k = 'applied_lsn'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap() as u64
    }

    #[test]
    fn a_released_snapshot_replays_and_installs_without_renaming_its_files() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path().join("snap");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/compatibility/v0.7.0/data/snapshots/main/00000000000000000065");
        std::fs::create_dir(&snap).unwrap();
        copy_tree(&fixture, &snap).unwrap();
        let old = snap.join("sql/df/notes~a-df924404.db");
        let bytes = std::fs::read(&old).unwrap();
        let expected = "b3:ae4f6f299a2bafebb6b256a9d157b2b54aa3ed60012c86a04747b66c9dbc71db";
        let memory = Store::open_snapshot_in_memory(&snap).unwrap();
        let cursor = SnapshotImage::load(&snap).unwrap().open().unwrap();
        let branch = dir.path().join("branch");
        install(&snap, &branch).unwrap();
        assert_eq!(marker_of(&actor_file(&branch.join("sql"), "notes/a")), 65);
        assert!(!branch.join("sql/df/notes~a-df924404.db").exists());
        let live = crate::file_store(&branch, 4);
        for store in [memory, cursor, live] {
            assert_eq!(store.state_hash().unwrap(), expected);
        }
        assert_eq!(std::fs::read(old).unwrap(), bytes);
    }

    #[test]
    fn migration_keeps_committed_wal_rows_and_resumes_after_a_rename() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sql");
        let long = format!("notes/{}", "k".repeat(256));
        let actors = [("notes/n0", 5), (long.as_str(), 90), ("a/done", 7)];
        let store = store_with(dir.path(), 100, &actors);
        store
            .db()
            .conn()
            .execute("DELETE FROM meta WHERE k = 'sql_file_version'", [])
            .unwrap();
        drop(store);
        for name in ["notes/n0", &long] {
            let new = actor_file(&root, name);
            let old = legacy_actor_file(&root, name);
            for suffix in ["", "-wal"] {
                std::fs::rename(with_suffix(&new, suffix), with_suffix(&old, suffix)).unwrap();
            }
        }
        let old = root.join("ec/notes~n0-ec100964.db");
        assert!(with_suffix(&old, "-wal").metadata().unwrap().len() > 0);
        let seen = read_markers(dir.path(), true, Some(4)).unwrap().unwrap();
        assert_eq!((seen.lowest, seen.unread), (5, 0));
        assert!(old.is_file());
        for _ in 0..2 {
            let store = crate::file_store(dir.path(), 4);
            assert_eq!(store.replay_from().unwrap(), 5);
            drop(store);
            for (name, lsn) in actors {
                assert_eq!(marker_of(&actor_file(&root, name)), lsn);
                assert!(!legacy_actor_file(&root, name).exists());
            }
        }
    }

    #[test]
    fn ambiguous_legacy_ownership_is_rejected_before_any_file_moves() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sql");
        let store = store_with(dir.path(), 10, &[("notes/a.b", 1), ("notes/aéb", 2)]);
        store
            .db()
            .conn()
            .execute("DELETE FROM meta WHERE k = 'sql_file_version'", [])
            .unwrap();
        drop(store);
        let a = legacy_actor_file(&root, "notes/a.b");
        let b = legacy_actor_file(&root, "notes/aéb");
        std::fs::rename(actor_file(&root, "notes/a.b"), &a).unwrap();
        std::fs::remove_file(actor_file(&root, "notes/aéb")).unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        let state = Connection::open(dir.path().join("state.db")).unwrap();
        let err = migrate_sql_files(&state, &root).unwrap_err();
        assert!(err.to_string().contains("share a legacy database"), "{err}");
        assert!(a.is_file() && b.is_file());
    }

    fn opts() -> TurnOpts {
        TurnOpts {
            seed: [1; 32],
            time_ms: 1,
            default_subject: None,
            migrate: true,
            sql_budget: 1_000_000,
            max_bytes: 0,
        }
    }

    /// Turns open in a snapshot read their `TurnBegin` from the log: it moves
    /// with the others, and a log without it is refused with the state as it
    /// was.
    #[test]
    fn a_relocation_moves_open_turns_and_needs_their_records() {
        let dir = tempfile::tempdir().unwrap();
        store_with(dir.path(), 9, &[])
            .snapshot_to(&dir.path().join("snapshot"))
            .unwrap();
        let path = dir.path().join("snapshot/state.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "INSERT INTO turn_index VALUES (3, 'k', 'a', 1, 30, 1), (8, 'k', 'a', 5, 80, 1); \
             INSERT INTO open_turns VALUES ('e', 7, 'k', 'a', 5, 70); \
             INSERT INTO segments VALUES (1, 4, 100), (5, 9, 200);",
        )
        .unwrap();
        drop(conn);
        let rows = |sql: &str| -> Vec<(i64, i64, i64)> {
            let conn = Connection::open(&path).unwrap();
            let mut st = conn.prepare(sql).unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let all = || {
            (
                rows("SELECT lsn, segment, offset FROM turn_index ORDER BY lsn"),
                rows("SELECT lsn, segment, offset FROM open_turns"),
                rows("SELECT start, last_lsn, last_time_ms FROM segments ORDER BY start"),
            )
        };
        let before = all();
        let walk = |from: Lsn| {
            let mut r = Relocation::begin(&path).unwrap();
            for lsn in from..=9 {
                let segment = if lsn < 9 { 4 } else { 9 };
                let offset = lsn * 1000;
                r.record(lsn, Position { segment, offset }).unwrap();
            }
            r.finish(from)
        };
        let e = walk(8).unwrap_err().to_string();
        assert!(e.contains("lsn 7"), "{e}");
        assert_eq!(all(), before);
        walk(4).unwrap();
        let (turns, open, segments) = all();
        assert_eq!(turns, [(8, 4, 8000)]);
        assert_eq!(open, [(7, 4, 7000)]);
        // The segment through 8 is as old as the one that reached 9 was.
        assert_eq!(segments, [(4, 8, 200), (9, 9, 200)]);
    }

    #[test]
    fn an_idle_actor_is_raised_and_nothing_else_is_touched() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(
            dir.path(),
            100,
            &[("a/idle", 5), ("b/recent", 90), ("c/ahead", 150)],
        );
        let hash = store.state_hash().unwrap();
        let out = store.raise_idle_sql(50, 2).unwrap();
        assert_eq!((out.checked, out.raised), (3, 1), "{out:?}");
        assert!(out.blocked.is_empty());
        let applied = |name: &str| {
            let db = store.sql.get(name).unwrap();
            db.lock().unwrap().applied_lsn().unwrap()
        };
        assert_eq!(applied("a/idle"), 100);
        // Above the floor already, so left as it was; never lowered.
        assert_eq!(applied("b/recent"), 90);
        assert_eq!(applied("c/ahead"), 150);
        assert_eq!(store.replay_from().unwrap(), 90);
        assert_eq!(store.raise_idle_sql(50, 2).unwrap().raised, 0);
        // The applied LSN of a database is not state: the hash of the state
        // (which skips `_kronik%`) does not move, so no format changes and a
        // binary without this code reads the raised value as it always did.
        assert_eq!(store.state_hash().unwrap(), hash);
    }

    /// The raise is a WAL frame under `synchronous=NORMAL`, synced only when
    /// the WAL is checkpointed. Retention deletes the log after the raise
    /// returns, so the raise must already be in the database file: a copy of
    /// that file alone (no WAL, as after a power loss) must hold it.
    #[test]
    fn a_raise_is_in_the_database_file_when_it_returns() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5)]);
        store.raise_idle_sql(50, 64).unwrap();
        let file = actor_file(&dir.path().join("sql"), "a/idle");
        let copy = dir.path().join("only-the-file.db");
        std::fs::copy(&file, &copy).unwrap();
        assert_eq!(marker_of(&copy), 100);
    }

    #[test]
    fn a_database_with_a_turn_open_is_waited_for_and_then_blocks_the_pass() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5), ("b/idle", 6)]);
        {
            // A turn keeps its savepoint open between its statements.
            let db = store.sql.get("a/idle").unwrap();
            db.lock().unwrap().begin_turn(&opts()).unwrap();
            let out = store.raise_idle_sql(50, 64).unwrap();
            assert_eq!(out.blocked, ["a/idle"], "{out:?}");
            assert_eq!(out.raised, 1, "the other database is raised: {out:?}");
            // The stamp did not slip into the turn: it would be rolled back.
            assert_eq!(db.lock().unwrap().applied_lsn().unwrap(), 5);
            db.lock().unwrap().end_turn(false).unwrap();
        }
        let out = store.raise_idle_sql(50, 64).unwrap();
        assert!(out.blocked.is_empty(), "{out:?}");
        assert_eq!(out.raised, 1);
    }

    #[test]
    fn a_missing_database_blocks_the_pass_and_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5)]);
        drop(store);
        let file = actor_file(&dir.path().join("sql"), "a/idle");
        std::fs::remove_file(&file).unwrap();
        let store = crate::file_store(dir.path(), 8);
        let out = store.raise_idle_sql(50, 64).unwrap();
        assert_eq!(out.blocked, ["a/idle"], "{out:?}");
        assert!(!file.exists(), "stamping must not invent an empty database");
    }

    /// ADR 0005 §7: the WAL of a database that has not changed since `floor`
    /// goes, into the file; the others keep theirs, and nothing else moves.
    #[test]
    fn the_wal_of_an_idle_actor_is_emptied() {
        let dir = tempfile::tempdir().unwrap();
        // Room for one: the idle actor's connection was closed long ago.
        let store = crate::file_store(dir.path(), 1);
        let create = "CREATE TABLE notes (body TEXT)";
        store.apply(&[crate::sql_turn(1, "idle", create)]).unwrap();
        store.apply(&[crate::sql_turn(2, "busy", create)]).unwrap();
        let file = |key: &str| actor_file(&dir.path().join("sql"), &format!("notes/{key}"));
        let wal = |key: &str| {
            let wal = with_suffix(&file(key), "-wal");
            std::fs::metadata(wal).unwrap().len()
        };
        let (idle, busy) = (wal("idle"), wal("busy"));
        assert!(idle > 0 && busy > 0);
        let hash = store.state_hash().unwrap();
        let locks = crate::apply_lock_acquires();
        assert_eq!(store.checkpoint_idle("notes/idle", 1).unwrap(), idle);
        assert_eq!(store.checkpoint_idle("notes/busy", 1).unwrap(), 0);
        assert_eq!(crate::apply_lock_acquires(), locks);
        assert_eq!((wal("idle"), wal("busy")), (0, busy));
        // What was in the WAL is in the file: a copy of the file alone has it.
        let copy = dir.path().join("only-the-file.db");
        std::fs::copy(file("idle"), &copy).unwrap();
        assert_eq!(marker_of(&copy), 1);
        assert_eq!(store.state_hash().unwrap(), hash);
        assert_eq!(store.replay_from().unwrap(), 1);
        assert_eq!(store.checkpoint_idle("notes/idle", 2).unwrap(), 0);
        store
            .apply(&[crate::sql_turn(3, "idle", "CREATE TABLE more (body TEXT)")])
            .unwrap();
        assert!(wal("idle") > 0);
    }

    /// A turn that is open on the database keeps its WAL, and the turn's
    /// savepoint; a missing database is not created.
    #[test]
    fn an_open_turn_keeps_its_wal_and_a_missing_database_stays_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 8);
        store
            .apply(&[crate::sql_turn(1, "a", "CREATE TABLE notes (body TEXT)")])
            .unwrap();
        {
            let db = store.sql.get("notes/a").unwrap();
            db.lock().unwrap().begin_turn(&opts()).unwrap();
            db.lock()
                .unwrap()
                .execute("CREATE TABLE more (body TEXT)", &[])
                .unwrap();
            assert_eq!(store.checkpoint_idle("notes/a", 1).unwrap(), 0);
            let turn = db.lock().unwrap().end_turn(true).unwrap();
            assert_eq!(turn.ddl, ["CREATE TABLE more (body TEXT)"]);
        }
        assert!(store.checkpoint_idle("notes/a", 1).unwrap() > 0);
        assert_eq!(store.checkpoint_idle("notes/none", 1).unwrap(), 0);
        assert!(!actor_file(&dir.path().join("sql"), "notes/none").exists());
    }

    #[test]
    fn an_actor_copy_failure_stops_the_first_state_hash_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 1, &[("notes/a", 1)]);
        let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = attempts.clone();
        COPY_DB_HOOK.set(Some(Box::new(move |path| {
            if path.ends_with("state.db") {
                return Ok(());
            }
            count.set(count.get() + 1);
            Err(std::io::ErrorKind::StorageFull.into())
        })));
        let err = store.state_hash().unwrap_err();
        COPY_DB_HOOK.set(None);
        assert!(
            matches!(err, StoreError::HashCopy(e) if e.kind() == std::io::ErrorKind::StorageFull)
        );
        assert_eq!(attempts.get(), 1);
        assert_eq!(sweep_hash_copies(&dir.path().join("sql")).unwrap(), 0);
    }

    /// Checkpoints run outside the apply lock, so the apply epoch does not
    /// move with one: an integrity copy that overlaps it must still hold
    /// every committed page.
    #[test]
    fn a_checkpoint_during_an_integrity_copy_does_not_move_the_hash() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 8);
        store
            .apply(&[crate::sql_turn(1, "a", "CREATE TABLE notes (body TEXT)")])
            .unwrap();
        let file = actor_file(&dir.path().join("sql"), "notes/a");
        let wal_len = |db: &Path| std::fs::metadata(with_suffix(db, "-wal")).unwrap().len();
        assert!(wal_len(&file) > 0, "the schema is in the WAL");
        assert!(wal_len(&dir.path().join("state.db")) > 0);
        let before = store.state_hash().unwrap();
        let s = store.clone();
        COPY_DB_HOOK.set(Some(Box::new(move |path| {
            if path.file_name().is_some_and(|n| n == "state.db") {
                s.db().checkpoint();
            } else {
                let db = s.sql.get("notes/a").unwrap();
                assert!(db.lock().unwrap().checkpoint_durable().unwrap());
            }
            assert_eq!(wal_len(path), 0, "the checkpoint ran");
            Ok(())
        })));
        let during = store.state_hash();
        COPY_DB_HOOK.set(None);
        assert_eq!(during.unwrap(), before);
    }

    #[test]
    fn a_snapshot_expires_ingress_at_its_own_mark_despite_a_later_commit() {
        fn commit(store: &Store, lsn: Lsn, ms: u64, key: &str) {
            let mut row = row_turn(store, "n", lsn, key);
            let kronik_proto::Record::TurnRecord(t) = &mut row.record else {
                unreachable!()
            };
            t.logical_time_ms = ms;
            t.input = Some(pb::Input {
                kind: Some(pb::input::Kind::Http(pb::HttpInput {
                    idempotency_key: key.into(),
                    ..Default::default()
                })),
            });
            store.apply(&[row]).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit(&store, 2, 100, "old");
        commit(&store, 3, 110, "new");
        AFTER_STATE_COPY.set(Some(|s| {
            assert!(s.db().ingress("notes", "n", "old").unwrap().is_some());
            commit(s, 4, 111, "latest");
        }));
        let snap = dir.path().join("snap");
        let copy = store.snapshot_to_with_ingress_ttl(&snap, Some(10)).unwrap();
        assert_eq!((copy.lsn, copy.logical_time_ms), (3, 110));
        let saved = Store::open_snapshot_in_memory(&snap).unwrap();
        let cursor = SnapshotImage::load(&snap).unwrap().open().unwrap();
        for s in [&saved, &cursor] {
            assert!(s.db().ingress("notes", "n", "old").unwrap().is_some());
            assert!(s.db().ingress("notes", "n", "new").unwrap().is_some());
            assert!(s.db().ingress("notes", "n", "latest").unwrap().is_none());
            assert_eq!(s.state_hash().unwrap(), copy.state_hash);
        }
        let next = dir.path().join("next");
        let copy = store.snapshot_to_with_ingress_ttl(&next, Some(10)).unwrap();
        assert_eq!((copy.lsn, copy.logical_time_ms), (4, 111));
        let saved = Store::open_snapshot_in_memory(&next).unwrap();
        for s in [&saved, &store] {
            assert!(s.db().ingress("notes", "n", "old").unwrap().is_none());
            assert!(s.db().ingress("notes", "n", "new").unwrap().is_some());
            assert!(s.db().ingress("notes", "n", "latest").unwrap().is_some());
            assert_eq!(s.state_hash().unwrap(), copy.state_hash);
        }
    }

    #[test]
    fn a_writer_and_an_erasure_finish_during_the_state_backup() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "first");
        store
            .db()
            .conn()
            .execute_batch("CREATE TABLE large AS SELECT zeroblob(1048576) AS body")
            .unwrap();
        let before = store.state_hash().unwrap();
        let writer = store.clone();
        let (start, go) = std::sync::mpsc::channel();
        let (done, committed) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            go.recv().unwrap();
            commit_row(&writer, 3, "later");
            writer.apply(&[erasure_of(4)]).unwrap();
            done.send(writer.applied.get()).unwrap();
        });
        DURING_STATE_COPY.set(Some(Box::new(move || {
            start.send(()).unwrap();
            assert_eq!(committed.recv_timeout(Duration::from_secs(3)).unwrap(), 4);
        })));
        let snap = dir.path().join("snap");
        let copy = store.snapshot_to(&snap).unwrap();
        assert!(DURING_STATE_COPY.take().is_none());
        handle.join().unwrap();
        assert_eq!(copy.lsn, 2);
        assert_eq!(copy.state_hash, before);
        assert_eq!(snapshot_lsn(&snap).unwrap(), 2);
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 1);
        assert_eq!(
            std::fs::metadata(dir.path().join("state.db-wal"))
                .unwrap()
                .len(),
            0
        );
        let next = dir.path().join("next");
        assert_eq!(store.snapshot_to(&next).unwrap().lsn, 4);
        assert_eq!(note_rows(&actor_file(&next.join("sql"), "notes/n")), 0);
    }

    #[test]
    fn a_failed_state_copy_releases_the_cut_and_its_wal_reader() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        let snap = dir.path().join("bad");
        std::fs::create_dir_all(snap.join("state.committed")).unwrap();
        assert!(store.snapshot_to(&snap).is_err());
        store.apply(&[erasure_of(2)]).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join("state.db-wal"))
                .unwrap()
                .len(),
            0
        );
        let next = dir.path().join("next");
        assert_eq!(store.snapshot_to(&next).unwrap().lsn, 2);
    }

    #[test]
    fn a_snapshot_of_two_hundred_sql_actors_copies_state_once_under_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 8);
        for i in 0..200 {
            store
                .apply(&[crate::sql_turn(
                    i + 1,
                    &format!("{i:03}"),
                    "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)",
                )])
                .unwrap();
        }
        let before = store.state_hash().unwrap();
        let (write, requests) = std::sync::mpsc::sync_channel(0);
        let (ack, committed) = std::sync::mpsc::sync_channel(0);
        let writer = store.clone();
        let handle = std::thread::spawn(move || {
            for i in requests {
                commit_row_of(
                    &writer,
                    &format!("{i:03}"),
                    writer.applied.get() + 1,
                    "later",
                );
                ack.send(()).unwrap();
            }
        });
        let next = std::cell::Cell::new(200);
        BEFORE_ACTOR_COPY.set(Some(Box::new(move || {
            assert!(!crate::apply_lock_held());
            next.set(next.get() - 1);
            write.send(next.get()).unwrap();
            committed.recv_timeout(Duration::from_secs(5)).unwrap();
        })));
        STATE_COPIES.set(0);
        let snap = dir.path().join("snap");
        let copy = store.snapshot_to(&snap).unwrap();
        BEFORE_ACTOR_COPY.set(None);
        handle.join().unwrap();
        assert_eq!(STATE_COPIES.get(), 1);
        assert_eq!(store.applied.get(), 400);
        assert_eq!(copy.lsn, 200);
        assert_eq!(copy.files.len(), 201);
        assert_eq!(copy.state_hash, before);
        let saved = Store::open_snapshot_in_memory(&snap).unwrap();
        assert_eq!(saved.state_hash().unwrap(), before);
        assert_ne!(store.state_hash().unwrap(), before);
    }

    #[test]
    fn an_erasure_and_a_new_actor_do_not_change_an_earlier_cut() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "first");
        let before = store.state_hash().unwrap();
        AFTER_STATE_COPY.set(Some(|s| {
            s.apply(&[
                erasure_of(3),
                crate::sql_turn(4, "new", "CREATE TABLE t (x)"),
            ])
            .unwrap();
        }));
        let snap = dir.path().join("snap");
        let copy = store.snapshot_to(&snap).unwrap();
        assert_eq!(copy.lsn, 2);
        assert_eq!(copy.files.len(), 2);
        assert_eq!(copy.state_hash, before);
        let next = dir.path().join("next");
        let copy = store.snapshot_to(&next).unwrap();
        assert_eq!(copy.lsn, 4);
        assert_eq!(copy.files.len(), 3);
        assert!(!holds_erased_sql(&next).unwrap());
        assert_eq!(copy.state_hash, store.state_hash().unwrap());
    }

    #[test]
    fn a_failed_copy_on_write_fails_only_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        let snap = dir.path().join("snap");
        std::fs::create_dir_all(actor_file(&snap.join("sql"), "notes/n")).unwrap();
        AFTER_STATE_COPY.set(Some(|s| commit_row(s, 2, "committed")));
        assert!(store.snapshot_to(&snap).is_err());
        let next = dir.path().join("next");
        let copy = store.snapshot_to(&next).unwrap();
        assert_eq!(copy.lsn, 2);
        assert_eq!(note_rows(&actor_file(&next.join("sql"), "notes/n")), 1);
    }

    static HASH_ENTERED: AtomicBool = AtomicBool::new(false);
    static PROBE_ATTEMPTING: AtomicBool = AtomicBool::new(false);

    fn pause_while_a_probe_takes_the_lock() {
        HASH_ENTERED.store(true, Ordering::Release);
        let start = Instant::now();
        while !PROBE_ATTEMPTING.load(Ordering::Acquire) {
            if start.elapsed() > Duration::from_secs(2) {
                panic!("the apply-lock probe did not start");
            }
            std::thread::yield_now();
        }
        // Longer than the bound below: a lock held across this pause fails the check.
        std::thread::sleep(Duration::from_millis(400));
    }

    /// Issue #163: an integrity state hash must not hold the apply lock across
    /// the hash or an actor-database copy. Another thread takes the lock during
    /// a pause in that section; a hold across the pause exceeds the bound.
    #[test]
    fn state_hash_does_not_hold_the_apply_lock_across_the_hash() {
        HASH_ENTERED.store(false, Ordering::Release);
        PROBE_ATTEMPTING.store(false, Ordering::Release);
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5), ("b/recent", 90)]);
        let snap = dir.path().join("snap");
        let copy = store.snapshot_to(&snap).unwrap();
        let acquires = crate::apply_lock_acquires();
        STATE_HASH_HOOK.with(|c| c.set(Some(pause_while_a_probe_takes_the_lock)));
        let probed = Arc::clone(&store);
        let probe = std::thread::spawn(move || {
            let start = Instant::now();
            while !HASH_ENTERED.load(Ordering::Acquire) {
                if start.elapsed() > Duration::from_secs(2) {
                    panic!("state hash never reached the unlocked section");
                }
                std::thread::yield_now();
            }
            PROBE_ATTEMPTING.store(true, Ordering::Release);
            let t = Instant::now();
            let _held = probed.apply_lock();
            t.elapsed()
        });
        let hash = store.state_hash().unwrap();
        assert_eq!(
            crate::apply_lock_acquires(),
            acquires,
            "state hash took the apply lock"
        );
        let waited = probe.join().unwrap();
        assert!(
            waited < Duration::from_millis(250),
            "apply lock held for {waited:?} during the state hash"
        );
        assert_eq!(hash, copy.state_hash);
        let left = std::fs::read_dir(dir.path().join("sql"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(HASH_COPY_PREFIX)
            });
        assert!(!left, "a hash copy was left under sql/");
    }

    #[test]
    fn an_apply_after_the_integrity_copy_does_not_advance_its_lsn() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        let before = store.state_hash().unwrap();
        AFTER_STATE_COPY.set(Some(|s| commit_row(s, 2, "later")));
        let (lsn, hash) = store.state_hash_with_reserve(0).unwrap();
        assert_eq!(lsn, 1);
        assert_eq!(hash, before);
        assert_eq!(store.applied.get(), 2);
        assert_ne!(store.state_hash().unwrap(), hash);
    }

    #[test]
    fn an_in_memory_hash_retries_the_lsn_and_state_together() {
        let store = Store::memory().unwrap();
        notes(&store);
        let before = store.state_hash().unwrap();
        AFTER_STATE_COPY.set(Some(|s| commit_row(s, 2, "later")));
        let (lsn, hash) = store.state_hash_with_reserve(0).unwrap();
        assert_eq!(lsn, 2);
        assert_ne!(hash, before);
        assert_eq!(hash, store.state_hash().unwrap());
    }

    #[test]
    fn an_in_memory_state_hash_does_not_take_the_apply_lock() {
        let store = Store::memory().unwrap();
        let acquires = crate::apply_lock_acquires();
        let _ = store.state_hash().unwrap();
        assert_eq!(crate::apply_lock_acquires(), acquires);
    }

    #[test]
    fn an_open_turn_is_not_part_of_the_state_hash() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5)]);
        let before = store.state_hash().unwrap();
        {
            let db = store.sql.get("a/idle").unwrap();
            let mut db = db.lock().unwrap();
            db.begin_turn(&opts()).unwrap();
            db.query("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)", &[])
                .unwrap();
            db.query("INSERT INTO t VALUES (1, 'open')", &[]).unwrap();
        }
        assert_eq!(store.state_hash().unwrap(), before);
        store
            .sql
            .get("a/idle")
            .unwrap()
            .lock()
            .unwrap()
            .end_turn(false)
            .unwrap();
        assert_eq!(store.state_hash().unwrap(), before);
    }

    #[test]
    fn sweep_removes_an_integrity_hash_staging_directory() {
        let dir = tempfile::tempdir().unwrap();
        let sql = dir.path().join("sql");
        let staging = sql.join(format!("{HASH_COPY_PREFIX}crash"));
        std::fs::create_dir_all(staging.join("sql/ab")).unwrap();
        std::fs::write(staging.join("state.db"), b"rows").unwrap();
        let xx = sql.join("ab");
        std::fs::create_dir_all(&xx).unwrap();
        let leftover = xx.join(format!("{HASH_COPY_PREFIX}actor.db.tmp"));
        std::fs::write(&leftover, b"rows").unwrap();
        assert_eq!(sweep_hash_copies(&sql).unwrap(), 2);
        assert!(!staging.exists());
        assert!(!leftover.exists());
    }

    #[test]
    fn install_carries_the_cut_to_every_database_and_leaves_the_snapshot_alone() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5), ("b/recent", 90)]);
        store
            .db()
            .conn()
            .execute("INSERT INTO meta (k,v) VALUES ('plain_lsn', 100)", [])
            .unwrap();
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        drop(store);
        let branch = dir.path().join("restored");
        std::fs::create_dir_all(&branch).unwrap();
        install(&snap, &branch).unwrap();
        let indexed = |dir: &Path| {
            Connection::open(dir.join("state.db"))
                .unwrap()
                .query_row("SELECT count(*) FROM meta WHERE k = 'plain_lsn'", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
        };
        assert_eq!((indexed(&snap), indexed(&branch)), (1, 0));
        let sql = branch.join("sql");
        assert_eq!(marker_of(&actor_file(&sql, "a/idle")), 100);
        assert_eq!(marker_of(&actor_file(&sql, "b/recent")), 100);
        // The snapshot's own copies keep what they had (its manifest hashes them).
        let theirs = snap.join("sql");
        assert_eq!(marker_of(&actor_file(&theirs, "a/idle")), 5);
        assert_eq!(marker_of(&actor_file(&theirs, "b/recent")), 90);
        let markers = read_markers(&branch, false, Some(50)).unwrap().unwrap();
        assert_eq!(
            (markers.state, markers.lowest, markers.unread),
            (100, 100, 0)
        );
    }

    fn erasure_opts(n: u8) -> TurnOpts {
        TurnOpts {
            seed: [n; 32],
            time_ms: i64::from(n),
            default_subject: Some("user:1".into()),
            migrate: false,
            sql_budget: 1_000_000,
            max_bytes: 0,
        }
    }

    fn erasure_of(lsn: u64) -> kronik_log::Committed {
        erase(lsn, "user:1")
    }

    fn erase(lsn: u64, subject: &str) -> kronik_log::Committed {
        crate::committed(
            lsn,
            kronik_proto::Record::Erasure(kronik_proto::log::v1::Erasure {
                subject: subject.into(),
                key_version: 1,
                ..Default::default()
            }),
        )
    }

    fn notes(store: &Store) {
        store
            .apply(&[crate::sql_turn(
                1,
                "n",
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)",
            )])
            .unwrap();
    }

    /// `end_turn` rolls the insert back; applying its changeset is what commits it.
    fn commit_row(store: &Store, lsn: u64, body: &str) {
        commit_row_of(store, "n", lsn, body);
    }

    fn commit_row_of(store: &Store, key: &str, lsn: u64, body: &str) {
        store.apply(&[row_turn(store, key, lsn, body)]).unwrap();
    }

    /// The record of a turn of `notes/{key}` that inserts a row of `user:1`.
    fn row_turn(store: &Store, key: &str, lsn: u64, body: &str) -> kronik_log::Committed {
        insert_note(store, key, lsn, body, "user:1")
    }

    fn insert_note(
        store: &Store,
        key: &str,
        lsn: u64,
        body: &str,
        subject: &str,
    ) -> kronik_log::Committed {
        let db = store.sql.get(&format!("notes/{key}")).unwrap();
        let bytes = {
            let mut actor = db.lock().unwrap();
            actor.begin_turn(&erasure_opts(lsn as u8)).unwrap();
            actor
                .query(
                    &format!("INSERT INTO notes(body, _subject) VALUES ('{body}', '{subject}')"),
                    &[],
                )
                .unwrap();
            actor
                .end_turn(true)
                .unwrap()
                .changesets
                .into_iter()
                .next()
                .unwrap()
                .1
        };
        crate::committed(
            lsn,
            kronik_proto::Record::TurnRecord(pb::TurnRecord {
                actor: Some(pb::ActorRef {
                    kind: "notes".into(),
                    key: key.into(),
                }),
                causal_key: Some(kronik_core::causal::root(format!("r{lsn}"))),
                input: Some(pb::Input {
                    kind: Some(pb::input::Kind::Http(pb::HttpInput::default())),
                }),
                outcome: Some(pb::Outcome {
                    kind: pb::OutcomeKind::Committed as i32,
                    ..Default::default()
                }),
                sql_changes: vec![pb::SqlChangeset {
                    changeset: Some(pb::Sealable::new_plain(Some(subject.into()), bytes)),
                }],
                ..Default::default()
            }),
        )
    }

    fn note_rows(file: &Path) -> i64 {
        Connection::open(file)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM notes WHERE _subject = 'user:1'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn a_deferred_erasure_is_not_published_and_replay_removes_the_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        // An open turn with nothing deferred is not this bug.
        store
            .sql
            .get("notes/n")
            .unwrap()
            .lock()
            .unwrap()
            .begin_turn(&erasure_opts(9))
            .unwrap();
        let idle = dir.path().join("idle-turn");
        store.snapshot_to(&idle).unwrap();
        assert_eq!(note_rows(&actor_file(&idle.join("sql"), "notes/n")), 1);
        store
            .sql
            .get("notes/n")
            .unwrap()
            .lock()
            .unwrap()
            .end_turn(false)
            .unwrap();

        store
            .sql
            .get("notes/n")
            .unwrap()
            .lock()
            .unwrap()
            .begin_turn(&erasure_opts(3))
            .unwrap();
        store.apply(&[erasure_of(3)]).unwrap();
        let snap = dir.path().join("snap");
        assert_waits_for_the_turn(&store.snapshot_to(&snap).unwrap_err());
        assert!(!snap.join("state.db").exists());
        store
            .sql
            .get("notes/n")
            .unwrap()
            .lock()
            .unwrap()
            .end_turn(false)
            .unwrap();
        store.snapshot_to(&snap).unwrap();
        assert!(!holds_erased_sql(&snap).unwrap());
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 0);
        let first = store.state_hash().unwrap();
        assert_eq!(store.state_hash().unwrap(), first);

        let branch = dir.path().join("restored");
        std::fs::create_dir_all(&branch).unwrap();
        install(&snap, &branch).unwrap();
        assert_eq!(note_rows(&actor_file(&branch.join("sql"), "notes/n")), 0);
        let restored = crate::file_store(&branch, 4);
        assert!(restored.replay_from().unwrap() >= 3);
        drop(restored);
        drop(store);

        // A crash before the turn ends leaves the row. Replay of the erasure removes it.
        let crash = tempfile::tempdir().unwrap();
        {
            let store = crate::file_store(crash.path(), 4);
            notes(&store);
            commit_row(&store, 2, "secret");
            store
                .sql
                .get("notes/n")
                .unwrap()
                .lock()
                .unwrap()
                .begin_turn(&erasure_opts(3))
                .unwrap();
            store.apply(&[erasure_of(3)]).unwrap();
            assert!(store.replay_from().unwrap() < 3);
        }
        let store = crate::file_store(crash.path(), 4);
        assert!(store.replay_from().unwrap() < 3);
        store.apply(&[erasure_of(3)]).unwrap();
        drop(store);
        assert_eq!(
            note_rows(&actor_file(&crash.path().join("sql"), "notes/n")),
            0
        );
    }

    /// The actors `sql_subjects` names for `user:1`, sorted.
    fn indexed(state: &Connection) -> Vec<String> {
        let mut st = state
            .prepare(
                "SELECT kind || '/' || key FROM sql_subjects WHERE subject = 'user:1' ORDER BY 1",
            )
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn begin_on(store: &Store, actor: &str, n: u8) {
        let db = store.sql.get(actor).unwrap();
        db.lock().unwrap().begin_turn(&erasure_opts(n)).unwrap();
    }

    fn end_on(store: &Store, actor: &str) {
        let db = store.sql.get(actor).unwrap();
        db.lock().unwrap().end_turn(false).unwrap();
    }

    /// Issue #1562: the index keeps the actor while its delete waits for the
    /// turn, and loses it when the delete commits, as a replay of the same
    /// log with no turn open does. The next snapshot does not name it.
    #[test]
    fn a_deferred_erasure_leaves_the_index_when_its_delete_commits() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        begin_on(&store, "notes/n", 3);
        store.apply(&[erasure_of(3)]).unwrap();
        assert_eq!(indexed(store.db().conn()), ["notes/n"]);
        end_on(&store, "notes/n");
        assert!(indexed(store.db().conn()).is_empty());
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 0);
        assert!(indexed(&Connection::open(snap.join("state.db")).unwrap()).is_empty());

        let replay = tempfile::tempdir().unwrap();
        let rebuilt = crate::file_store(replay.path(), 4);
        notes(&rebuilt);
        commit_row(&rebuilt, 2, "secret");
        rebuilt.apply(&[erasure_of(3)]).unwrap();
        assert_eq!(indexed(rebuilt.db().conn()), indexed(store.db().conn()));
    }

    /// Issue #1562: with two actors and a turn open on one, the actor whose
    /// delete ran at once leaves the index with the erasure, and the other
    /// when its turn ends.
    #[test]
    fn each_actor_leaves_the_index_when_its_own_delete_commits() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        store
            .apply(&[crate::sql_turn(
                2,
                "m",
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)",
            )])
            .unwrap();
        commit_row_of(&store, "n", 3, "secret");
        commit_row_of(&store, "m", 4, "secret");
        assert_eq!(indexed(store.db().conn()), ["notes/m", "notes/n"]);
        begin_on(&store, "notes/n", 5);
        store.apply(&[erasure_of(5)]).unwrap();
        assert_eq!(indexed(store.db().conn()), ["notes/n"]);
        end_on(&store, "notes/n");
        assert!(indexed(store.db().conn()).is_empty());
    }

    /// Issue #1562: the delete can commit before `state.db` applies the
    /// erasure, and a turn in that batch can index the actor again. The
    /// erasure drops it anyway: the actor's delete has already run.
    #[test]
    fn a_delete_that_commits_before_state_db_applies_the_erasure_leaves_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        let turn = row_turn(&store, "n", 3, "again");
        let mut db = store.db();
        db.forget_sql_subject("user:1", "notes/n", 4).unwrap();
        let keep = [("user:1".to_string(), "notes/n".to_string())];
        db.apply_keeping(&[turn, erasure_of(4)], &keep, None)
            .unwrap();
        assert!(indexed(db.conn()).is_empty());
        // A delete that has not committed keeps its actor.
        drop(db);
        commit_row(&store, 5, "later");
        store
            .db()
            .apply_keeping(&[erasure_of(6)], &keep, None)
            .unwrap();
        assert_eq!(indexed(store.db().conn()), ["notes/n"]);
    }

    /// Issue #1459: retry once the turn has ended. Not a corrupt store.
    fn assert_waits_for_the_turn(err: &StoreError) {
        let text = err.to_string();
        assert!(matches!(err, StoreError::Busy(_)), "{text}");
        assert!(
            text.contains("open SQL turn") && text.contains("retry"),
            "{text}"
        );
        assert!(!text.contains("STORAGE_CORRUPT"), "{text}");
    }

    /// Issue #1459, both hash loops: a queued erasure says to retry after
    /// the turn; a cut that never settles with none queued says the state
    /// moved and does not name an erasure.
    #[test]
    fn a_state_hash_names_an_erasure_only_when_one_waits() {
        let dir = tempfile::tempdir().unwrap();
        for store in [crate::file_store(dir.path(), 4), Store::memory().unwrap()] {
            notes(&store);
            {
                let _committing = store.sql_cut.begin();
                let err = store.state_hash().unwrap_err();
                assert!(matches!(err, StoreError::Busy(_)), "{err}");
                let err = err.to_string();
                assert!(err.contains("kept moving"), "{err}");
                assert!(!err.contains("erasure"), "{err}");
            }
            commit_row(&store, 2, "secret");
            let db = store.sql.get("notes/n").unwrap();
            db.lock().unwrap().begin_turn(&erasure_opts(3)).unwrap();
            store.apply(&[erasure_of(3)]).unwrap();
            assert_waits_for_the_turn(&store.state_hash().unwrap_err());
            db.lock().unwrap().end_turn(false).unwrap();
            store.state_hash().unwrap();
        }
    }

    std::thread_local! {
        static END_DURING_HASH: std::cell::Cell<Option<crate::sql::SqlLease>> =
            const { std::cell::Cell::new(None) };
    }

    fn end_deferred_turn() {
        if let Some(db) = END_DURING_HASH.with(std::cell::Cell::take) {
            db.lock().unwrap().end_turn(false).unwrap();
        }
    }

    #[test]
    fn a_state_hash_across_a_deferred_erasure_matches_the_hash_after_it() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                super::STATE_HASH_HOOK.with(|c| c.set(None));
                END_DURING_HASH.with(|c| c.set(None));
            }
        }
        let _clear = Clear;
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        let db = store.sql.get("notes/n").unwrap();
        db.lock().unwrap().begin_turn(&erasure_opts(3)).unwrap();
        store.apply(&[erasure_of(3)]).unwrap();
        END_DURING_HASH.with(|c| c.set(Some(db)));
        super::STATE_HASH_HOOK.with(|c| c.set(Some(end_deferred_turn)));
        let during = store.state_hash().unwrap();
        assert_eq!(store.state_hash().unwrap(), during);
        drop(store);
        assert_eq!(
            note_rows(&actor_file(&dir.path().join("sql"), "notes/n")),
            0
        );
    }

    /// Issue #1452: the deferred delete fails, so `state.db` has the erasure
    /// and the actor file still has the row. The idle raise must not stamp
    /// the file past it, nor may the pool drop the queued erasure. The next
    /// idle pass runs it with no new turn.
    #[test]
    fn a_failed_deferred_erasure_blocks_the_raise_until_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        let db = store.sql.get("notes/n").unwrap();
        db.lock().unwrap().begin_turn(&erasure_opts(3)).unwrap();
        store.apply(&[erasure_of(3)]).unwrap();
        // A write that fails, not on a constraint (the issue's I/O error).
        let query_only = |on: bool| {
            let db = store.sql.get("notes/n").unwrap();
            let db = db.lock().unwrap();
            db.conn.pragma_update(None, "query_only", on).unwrap();
        };
        query_only(true);
        let err = db.lock().unwrap().end_turn(false).unwrap_err();
        assert!(err.contains("readonly"), "{err}");
        drop(db);
        store
            .apply(&[crate::sql_turn(4, "m", "CREATE TABLE t (x)")])
            .unwrap();
        // Past the pool's capacity of 4: the idle `notes/n` goes first.
        for key in ["a", "b", "c", "d", "e"] {
            store.sql.get(&format!("other/{key}")).unwrap();
        }
        let applied = || {
            let db = store.sql.get("notes/n").unwrap();
            db.lock().unwrap().applied_lsn().unwrap()
        };

        let out = store.raise_idle_sql(3, 64).unwrap();
        assert_eq!(out.blocked, ["notes/n"], "{out:?}");
        assert_eq!(applied(), 2);
        assert!(store.replay_from().unwrap() < 3);
        // The cause goes; the erasure stays queued until the next idle pass.
        query_only(false);
        let copy = dir.path().join("copy");
        std::fs::create_dir_all(copy.join("sql")).unwrap();
        store.db().backup_to(&copy.join("state.db")).unwrap();
        let dest = actor_file(&copy.join("sql"), "notes/n");
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let db = store.sql.get("notes/n").unwrap();
        db.lock().unwrap().backup_to(&dest).unwrap();
        drop(db);
        assert!(holds_erased_sql(&copy).unwrap());
        assert!(store.snapshot_to(&dir.path().join("refused")).is_err());

        let out = store.raise_idle_sql(3, 64).unwrap();
        assert!(out.blocked.is_empty(), "{out:?}");
        // The erasure's own LSN, at the floor: nothing left to raise.
        assert_eq!(applied(), 3);
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        assert!(!holds_erased_sql(&snap).unwrap());
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 0);
    }

    /// Issue #1662: the retry the snapshot interval uses runs a failed
    /// deferred delete again with no turn, and not inside a turn's open
    /// savepoint. While it fails, a snapshot and a state hash say that it
    /// has not committed, not that a turn holds it.
    #[test]
    fn a_failed_deferred_erasure_runs_again_on_the_retry() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        let db = store.sql.get("notes/n").unwrap();
        db.lock().unwrap().begin_turn(&erasure_opts(3)).unwrap();
        store.apply(&[erasure_of(3)]).unwrap();
        assert_eq!(store.sql.retry_deferred_erasures(), 0);
        assert!(db.lock().unwrap().erasure_deferred());
        assert_waits_for_the_turn(&store.snapshot_to(&dir.path().join("open")).unwrap_err());
        let query_only = |on: bool| {
            let db = db.lock().unwrap();
            db.conn.pragma_update(None, "query_only", on).unwrap();
        };
        query_only(true);
        let err = db.lock().unwrap().end_turn(false).unwrap_err();
        assert!(err.contains("readonly"), "{err}");

        assert_waits_for_the_retry(&store.snapshot_to(&dir.path().join("refused")).unwrap_err());
        assert_waits_for_the_retry(&store.state_hash().unwrap_err());
        assert_eq!(store.sql.retry_deferred_erasures(), 1);
        assert!(db.lock().unwrap().erasure_deferred());

        query_only(false);
        assert_eq!(store.sql.retry_deferred_erasures(), 0);
        assert!(!db.lock().unwrap().erasure_deferred());
        let live: i64 = db
            .lock()
            .unwrap()
            .conn
            .query_row(
                "SELECT count(*) FROM notes WHERE _subject = 'user:1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(live, 0);
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        assert!(!holds_erased_sql(&snap).unwrap());
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 0);
        store.state_hash().unwrap();
    }

    // Issue #1757: the turn ends, its deferred delete fails and its failed
    // turn record advances state.db, but the actor file is still at 3.
    fn failed_delete(store: &Store) {
        notes(store);
        commit_row(store, 2, "one");
        store
            .apply(&[insert_note(store, "n", 3, "two", "user:2")])
            .unwrap();
        begin_on(store, "notes/n", 4);
        store.apply(&[erasure_of(4)]).unwrap();
        let db = store.sql.get("notes/n").unwrap();
        let mut actor = db.lock().unwrap();
        actor.conn.pragma_update(None, "query_only", true).unwrap();
        let err = actor.end_turn(false).unwrap_err();
        assert!(err.contains("readonly"), "{err}");
        assert!(actor.erasure_queued("user:1"));
        assert_eq!(actor.applied_lsn().unwrap(), 3);
        drop(actor);
        store.apply(&[failed_turn(5)]).unwrap();
    }

    fn failed_turn(lsn: Lsn) -> kronik_log::Committed {
        let mut failed = crate::sql_turn(lsn, "n", "");
        let kronik_proto::Record::TurnRecord(t) = &mut failed.record else {
            unreachable!()
        };
        t.sql_schema.clear();
        t.outcome.as_mut().unwrap().kind = pb::OutcomeKind::Failed as i32;
        failed
    }

    #[test]
    fn a_later_erasure_cannot_pass_a_failed_deferred_delete() {
        for subject in ["user:2", "user:1"] {
            let dir = tempfile::tempdir().unwrap();
            {
                let store = crate::file_store(dir.path(), 4);
                failed_delete(&store);
                let db = store.sql.get("notes/n").unwrap();
                let err = store.apply(&[erase(6, subject)]).unwrap_err();
                assert!(err.to_string().contains("readonly"), "{err}");
                assert_eq!(store.applied.get(), 5);
                assert_eq!(store.replay_from().unwrap(), 3);
                assert_eq!(indexed(store.db().conn()), ["notes/n"]);
                {
                    let actor = db.lock().unwrap();
                    assert!(actor.erasure_queued("user:1"));
                    assert!(crate::sql::connection_holds_subject(&actor.conn, "user:2").unwrap());
                    actor.conn.pragma_update(None, "query_only", false).unwrap();
                }
                store.apply(&[erase(6, subject)]).unwrap();
                let actor = db.lock().unwrap();
                assert_eq!(actor.applied_lsn().unwrap(), 6);
                assert!(!actor.erasure_deferred());
                assert!(!crate::sql::connection_holds_subject(&actor.conn, "user:1").unwrap());
                assert!(indexed(store.db().conn()).is_empty());
            }
            // Stop before any periodic retry. No record remains to replay.
            let store = crate::file_store(dir.path(), 4);
            assert_eq!(store.replay_from().unwrap(), 6);
            let snap = dir.path().join("snap");
            store.snapshot_to(&snap).unwrap();
            let file = actor_file(&snap.join("sql"), "notes/n");
            assert_eq!(note_rows(&file), 0);
            let left: i64 = Connection::open(file)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM notes WHERE _subject = 'user:2'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(left, i64::from(subject == "user:1"));
        }
    }

    #[test]
    fn a_retry_deletes_the_rows_without_lowering_an_already_higher_lsn() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        failed_delete(&store);
        let db = store.sql.get("notes/n").unwrap();
        let mut actor = db.lock().unwrap();
        actor.conn.pragma_update(None, "query_only", false).unwrap();
        actor.stamp_applied(6).unwrap();
        actor.retry_deferred_erasures().unwrap();
        assert_eq!(actor.applied_lsn().unwrap(), 6);
        assert!(!crate::sql::connection_holds_subject(&actor.conn, "user:1").unwrap());
        assert!(crate::sql::connection_holds_subject(&actor.conn, "user:2").unwrap());
    }

    #[test]
    fn a_restart_repairs_an_erasure_skipped_by_a_later_marker() {
        // Stop before either database applies the second erasure, between
        // the two commits, or after both. No periodic retry runs.
        for from in [3, 5, 6] {
            let dir = tempfile::tempdir().unwrap();
            {
                let store = crate::file_store(dir.path(), 4);
                failed_delete(&store);
                if from > 3 {
                    // Reproduce the old actor file without the fixed applier.
                    let db = store.sql.get("notes/n").unwrap();
                    let mut actor = db.lock().unwrap();
                    actor.conn.pragma_update(None, "query_only", false).unwrap();
                    actor
                        .conn
                        .execute("DELETE FROM notes WHERE _subject = 'user:2'", [])
                        .unwrap();
                    actor.stamp_applied(6).unwrap();
                }
                if from == 6 {
                    store.db().apply(&[erase(6, "user:2")]).unwrap();
                }
            }
            let file = actor_file(&dir.path().join("sql"), "notes/n");
            assert_eq!(note_rows(&file), 1);
            assert!(holds_erased_sql(dir.path()).unwrap());
            let store = crate::file_store(dir.path(), 4);
            assert_eq!(store.replay_from().unwrap(), from);
            if from < 6 {
                assert_eq!(indexed(store.db().conn()), ["notes/n"]);
                let log = [erasure_of(4), failed_turn(5), erase(6, "user:2")];
                store.apply(&log[(from - 3) as usize..]).unwrap();
                store.recover_sql_erasures().unwrap();
            }
            assert_eq!(store.replay_from().unwrap(), 6);
            assert!(indexed(store.db().conn()).is_empty());
            drop(store);
            assert_eq!(note_rows(&file), 0);
            assert!(!holds_erased_sql(dir.path()).unwrap());
        }
    }

    /// Issue #1662: a full disk fails the commit that releases a turn's
    /// savepoint after the rollback to it, and SQLite leaves the transaction
    /// open. Inside it the deferred delete would leave the queue without
    /// committing, or no retry would run it. The turn's end rolls it back:
    /// the delete, failing too, stays queued, and the retry commits it.
    #[test]
    fn a_failed_turn_commit_leaves_the_deferred_erasure_to_the_retry() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        let db = store.sql.get("notes/n").unwrap();
        db.lock().unwrap().begin_turn(&erasure_opts(3)).unwrap();
        store.apply(&[erasure_of(3)]).unwrap();
        let query_only = |on: bool| {
            let db = db.lock().unwrap();
            db.conn.pragma_update(None, "query_only", on).unwrap();
        };
        query_only(true);
        let full = crate::sql::FailTurnRelease::arm();
        let err = db.lock().unwrap().end_turn(true).unwrap_err();
        drop(full);
        assert!(err.contains("full"), "{err}");
        assert!(db.lock().unwrap().conn.is_autocommit());
        assert!(db.lock().unwrap().erasure_deferred());
        assert_waits_for_the_retry(&store.snapshot_to(&dir.path().join("refused")).unwrap_err());

        query_only(false);
        assert_eq!(store.sql.retry_deferred_erasures(), 0);
        assert!(!db.lock().unwrap().erasure_deferred());
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        assert!(!holds_erased_sql(&snap).unwrap());
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 0);
        store.state_hash().unwrap();
    }

    /// Issue #1662: no turn holds the erasure; its delete failed and is retried.
    fn assert_waits_for_the_retry(err: &StoreError) {
        let text = err.to_string();
        assert!(matches!(err, StoreError::Busy(_)), "{text}");
        assert!(
            text.contains("has not committed") && text.contains("retried"),
            "{text}"
        );
        assert!(
            !text.contains("open SQL turn") && !text.contains("turn has ended"),
            "{text}"
        );
    }

    #[test]
    fn install_refuses_an_actor_still_holding_an_erased_subject() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        let pre = dir.path().join("pre.db");
        store
            .sql
            .get("notes/n")
            .unwrap()
            .lock()
            .unwrap()
            .backup_to(&pre)
            .unwrap();
        store.apply(&[erasure_of(3)]).unwrap();
        let snap = dir.path().join("mixed");
        std::fs::create_dir_all(snap.join("sql")).unwrap();
        store.db().backup_to(&snap.join("state.db")).unwrap();
        let dest = actor_file(&snap.join("sql"), "notes/n");
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::copy(&pre, &dest).unwrap();
        assert!(holds_erased_sql(&snap).unwrap());
        let branch = dir.path().join("restored");
        std::fs::create_dir_all(&branch).unwrap();
        let err = install(&snap, &branch).unwrap_err().to_string();
        assert!(err.contains("still holds"), "{err}");
        assert!(!branch.join("state.db").exists());
    }

    #[test]
    fn a_subject_who_writes_again_is_not_a_mixed_cut() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::file_store(dir.path(), 4);
        notes(&store);
        commit_row(&store, 2, "secret");
        store.apply(&[erasure_of(3)]).unwrap();
        commit_row(&store, 4, "again");
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        assert!(!holds_erased_sql(&snap).unwrap());
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 1);

        // A failure is now the only turn in history. Its presence does
        // not prove there was no write after the erasure (#1757).
        store.apply(&[failed_turn(5)]).unwrap();
        store.db().compact(5, 0).unwrap();
        drop(store);
        let store = crate::file_store(dir.path(), 4);
        assert_eq!(store.replay_from().unwrap(), 4);
        let snap = dir.path().join("compacted");
        store.snapshot_to(&snap).unwrap();
        assert_eq!(note_rows(&actor_file(&snap.join("sql"), "notes/n")), 1);
    }

    #[test]
    fn the_markers_read_before_the_store_opens_are_the_ones_replay_from_gives() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5), ("b/recent", 90)]);
        let replay_from = store.replay_from().unwrap();
        // A running daemon holds its databases exclusively: a read-only look
        // reads them from a private copy and does not wait.
        let started = std::time::Instant::now();
        let seen = read_markers(dir.path(), true, Some(50)).unwrap().unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // The store holds both databases exclusively, and the applied LSN may
        // live only in the WAL. The read-only look must still see it, without
        // waiting or taking the lock.
        assert_eq!(
            (seen.state, seen.lowest, seen.unread),
            (100, replay_from, 0),
            "{seen:?}"
        );
        drop(store);
        let seen = read_markers(dir.path(), false, Some(50)).unwrap().unwrap();
        assert_eq!(
            (seen.state, seen.lowest, seen.unread),
            (100, replay_from, 0)
        );
        assert_eq!(replay_from, 5);
        // A file that is not a database cannot be copied into a readable
        // applied LSN. It is not treated as current.
        let idle = actor_file(&dir.path().join("sql"), "a/idle");
        std::fs::remove_file(&idle).unwrap();
        std::fs::create_dir(&idle).unwrap();
        let seen = read_markers(dir.path(), true, Some(50)).unwrap().unwrap();
        assert_eq!(seen.unread, 1, "{seen:?}");
        // A missing file counts 0. An unreadable one must not: `b/recent`
        // is still 90, and the idle file is not folded in as current either.
        assert_eq!(seen.lowest, 90, "{seen:?}");
        // They are not read when they cannot matter: a log from LSN 1 (or no
        // log yet), or a state.db that is behind the log by itself.
        for first in [None, Some(1), Some(102)] {
            let seen = read_markers(dir.path(), false, first).unwrap().unwrap();
            assert_eq!((seen.state, seen.lowest), (100, 100), "{first:?}");
        }
        let empty = tempfile::tempdir().unwrap();
        assert!(
            read_markers(empty.path(), false, Some(50))
                .unwrap()
                .is_none()
        );
    }

    /// A start that only needs `applied_lsn` must not checkpoint the WAL
    /// (#1285). The idle pass is what empties a quiet WAL.
    #[test]
    fn reading_applied_lsn_does_not_checkpoint_the_actor_wal() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 50)]);
        drop(store);
        let file = actor_file(&dir.path().join("sql"), "a/idle");
        let wal = with_suffix(&file, "-wal");
        let before = std::fs::metadata(&wal).unwrap().len();
        assert!(before > 0, "the actor has no WAL to keep");
        let markers = read_markers(dir.path(), false, Some(50)).unwrap().unwrap();
        assert_eq!(
            (markers.state, markers.lowest, markers.unread),
            (100, 50, 0)
        );
        let after = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        assert_eq!(
            after, before,
            "reading applied_lsn checkpointed the actor WAL"
        );
    }

    /// #1946: `state.db`'s applied LSN is read, not taken as 0 when the read
    /// fails. As 0, a log from LSN 1 passed the start's question, and a
    /// compacted log installed a snapshot.
    #[test]
    fn an_applied_lsn_state_db_cannot_give_is_an_error() {
        for (what, damage) in [
            (
                "no applied_lsn row",
                Some("DELETE FROM meta WHERE k = 'applied_lsn'"),
            ),
            (
                "an applied_lsn that is not an integer",
                Some("UPDATE meta SET v = 'seven' WHERE k = 'applied_lsn'"),
            ),
            ("a file that is not a database", None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            drop(store_with(dir.path(), 100, &[("a/idle", 5)]));
            let state = dir.path().join("state.db");
            match damage {
                Some(sql) => {
                    Connection::open(&state).unwrap().execute(sql, []).unwrap();
                }
                None => std::fs::write(&state, [0x5a; 4096]).unwrap(),
            }
            for read_only in [true, false] {
                for first in [None, Some(50)] {
                    let read = read_markers(dir.path(), read_only, first);
                    assert!(
                        read.is_err(),
                        "{what}, read-only {read_only}, log from {first:?}: {read:?}"
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_state_db_link_is_not_a_missing_database() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("missing", dir.path().join("state.db")).unwrap();
        assert!(read_markers(dir.path(), true, None).is_err());
    }

    /// A `state.db` a crash left before its schema was complete has no table
    /// but `meta`: it holds nothing, and reads 0 as the store that opens it
    /// does. The schema is in a WAL that is not synced, so a power loss soon
    /// after the first start can leave one.
    #[test]
    fn a_state_db_whose_schema_a_crash_cut_short_has_applied_nothing() {
        for cut in [
            "PRAGMA journal_mode = WAL;",
            "PRAGMA journal_mode = WAL;
             CREATE TABLE meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID;",
        ] {
            let dir = tempfile::tempdir().unwrap();
            Connection::open(dir.path().join("state.db"))
                .unwrap()
                .execute_batch(cut)
                .unwrap();
            for read_only in [true, false] {
                let seen = read_markers(dir.path(), read_only, Some(50))
                    .unwrap()
                    .unwrap();
                assert_eq!((seen.state, seen.lowest, seen.unread), (0, 0, 0), "{cut}");
            }
            let store = crate::file_store(dir.path(), 4);
            assert_eq!(store.replay_from().unwrap(), 0, "{cut}");
        }
    }

    fn applied_of(file: &Path) -> i64 {
        Connection::open(file)
            .unwrap()
            .query_row("SELECT v FROM meta WHERE k = 'applied_lsn'", [], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// A live branch at applied LSN 7, a snapshot of the same store at 100,
    /// and a write-ahead log that must not be replayed into the replacement.
    fn live_and_snapshot() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), 100, &[("a/idle", 5)]);
        let snap = dir.path().join("snap");
        store.snapshot_to(&snap).unwrap();
        drop(store);
        let conn = Connection::open(dir.path().join("state.db")).unwrap();
        conn.execute("UPDATE meta SET v = 7 WHERE k = 'applied_lsn'", [])
            .unwrap();
        // In the file, not only a WAL the next line replaces.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
        drop(conn);
        std::fs::write(dir.path().join("state.db-wal"), b"old-wal").unwrap();
        (dir, snap)
    }

    /// Issue #218: the copy can fail before the directory fsync. The previous
    /// `state.db` is still the live one, including its write-ahead log.
    #[test]
    fn a_failed_directory_fsync_leaves_the_previous_state_db() {
        let (dir, snap) = live_and_snapshot();
        let branch = dir.path();
        let before = std::fs::read(branch.join("state.db")).unwrap();
        let actor = actor_file(&branch.join("sql"), "a/idle");
        let marker = marker_of(&actor);
        let _fail = super::FailInstallDirSync::arm();
        let err = install(&snap, branch).unwrap_err();
        assert!(
            err.to_string()
                .contains("injected failure before directory fsync"),
            "{err}"
        );
        assert_eq!(std::fs::read(branch.join("state.db")).unwrap(), before);
        assert_eq!(
            std::fs::read(branch.join("state.db-wal")).unwrap(),
            b"old-wal"
        );
        assert_eq!(marker_of(&actor), marker);
        assert!(!branch.join(".snapshot-install").exists());
    }

    /// The installed files and their directories are fsynced before `install`
    /// returns, and the old write-ahead log is not left beside the new file.
    /// The actor cut is in the database file, not only a WAL.
    #[test]
    fn install_fsyncs_the_replacement_before_it_replaces_the_live_tree() {
        let (dir, snap) = live_and_snapshot();
        let branch = dir.path();
        install(&snap, branch).unwrap();
        assert!(!branch.join("state.db-wal").exists());
        assert!(!branch.join("state.db-shm").exists());
        assert_eq!(applied_of(&branch.join("state.db")), 100);
        assert!(!branch.join(".snapshot-install").exists());
        assert!(!branch.join(".snapshot-install-old").exists());
        let actor = actor_file(&branch.join("sql"), "a/idle");
        let only = branch.join("only-the-file.db");
        std::fs::copy(&actor, &only).unwrap();
        assert_eq!(marker_of(&only), 100);

        let syncs = super::install_syncs();
        let staged_state = branch.join(".snapshot-install/state.db");
        let staged_actor = branch.join(".snapshot-install").join(
            actor_file(&snap.join("sql"), "a/idle")
                .strip_prefix(&snap)
                .unwrap(),
        );
        let state_at = syncs.iter().position(|p| p == &staged_state);
        let actor_at = syncs.iter().position(|p| p == &staged_actor);
        let actor_dir = syncs
            .iter()
            .position(|p| p == staged_actor.parent().unwrap());
        let dir_at = syncs.iter().rposition(|p| p == branch);
        assert!(
            state_at.is_some() && actor_at.is_some() && actor_dir.is_some() && dir_at.is_some(),
            "{syncs:?}"
        );
        let (state_at, actor_at, actor_dir, dir_at) = (
            state_at.unwrap(),
            actor_at.unwrap(),
            actor_dir.unwrap(),
            dir_at.unwrap(),
        );
        assert!(
            actor_at < actor_dir && state_at < dir_at && actor_dir < dir_at,
            "{syncs:?}"
        );
    }

    #[test]
    fn an_interrupted_install_keeps_one_actor_tree_and_drops_the_stage() {
        let dir = tempfile::tempdir().unwrap();
        let branch = dir.path();
        std::fs::write(branch.join("state.db"), b"live-state").unwrap();
        let sql = branch.join("sql/ab");
        std::fs::create_dir_all(&sql).unwrap();
        std::fs::write(sql.join("actor.db"), b"live-rows").unwrap();
        std::fs::rename(branch.join("sql"), branch.join(".snapshot-install-old")).unwrap();
        let stage = branch.join(".snapshot-install/sql/ab");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("actor.db"), b"staged-rows").unwrap();

        recover_interrupted_install(branch).unwrap();
        assert_eq!(
            std::fs::read(branch.join("sql/ab/actor.db")).unwrap(),
            b"live-rows"
        );
        assert_eq!(
            std::fs::read(branch.join("state.db")).unwrap(),
            b"live-state"
        );
        assert!(!branch.join(".snapshot-install-old").exists());
        assert!(!branch.join(".snapshot-install").exists());

        std::fs::create_dir_all(branch.join(".snapshot-install-old")).unwrap();
        std::fs::write(branch.join(".snapshot-install-old/leftover"), b"old").unwrap();
        recover_interrupted_install(branch).unwrap();
        assert!(branch.join("sql/ab/actor.db").exists());
        assert!(!branch.join(".snapshot-install-old").exists());
    }
}
