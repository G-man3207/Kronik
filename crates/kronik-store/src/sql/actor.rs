//! Per-actor SQL state: one SQLite database per actor, owned by the host.
//!
//! A turn runs the guest's statements inside `SAVEPOINT kronik_turn` with a
//! session recording every table. At the end of the turn the changeset is
//! captured and split per subject, the savepoint is rolled back, and the
//! changeset is applied (after the turn record is durable in the real
//! daemon), so production, recovery and replay build the database the same
//! way. DDL is recorded as text and replayed before the changeset.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};

use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng, SeedableRng};
use kronik_core::sync::lock;
use rusqlite::functions::FunctionFlags;
use rusqlite::hooks::{Action, AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, StatementStatus};

use super::ApplyError;
use super::ffi::{self, Change, Op, Val};

/// `sql-error` from the WIT, plus fuel exhaustion (a turn-level trap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlError {
    Syntax(String),
    Constraint(String),
    Denied(String),
    TooLarge,
    /// The turn's SQL work budget ran out: the turn fails with `FUEL_EXHAUSTED`.
    FuelExhausted,
}

pub type SqlResult<T> = Result<T, SqlError>;

/// Rows returned by `sql.query`.
#[derive(Debug, Clone, PartialEq)]
pub struct Rows {
    pub columns: Vec<String>,
    pub values: Vec<Vec<Value>>,
}

#[derive(Clone)]
pub struct TurnOpts {
    pub seed: [u8; 32],
    pub time_ms: i64,
    pub default_subject: Option<String>,
    pub migrate: bool,
    /// SQL work budget in VM steps (deterministic, part of the turn's fuel).
    pub sql_budget: u64,
    /// The kind's database size limit for this turn's writes (0: 1 GiB).
    /// Applies and rebuilds are never limited.
    pub max_bytes: u64,
}

/// SQLite's largest `max_page_count`: no limit.
const UNLIMITED_PAGES: i64 = 4_294_967_294;

/// `pragma_table_info` returns the declared spelling. The write path treats
/// any ASCII case of `_subject` as the subject column, so erasure and
/// pseudonymization must too. SQLite `NOCASE` folds ASCII only, matching
/// [`is_subject_column`].
const SUBJECT_COL_EQ: &str = "c.name = '_subject' COLLATE NOCASE";

fn is_subject_column(name: &str) -> bool {
    name.eq_ignore_ascii_case("_subject")
}

/// ADR 0005 §5 reserves this prefix in any ASCII case.
fn is_kronik_reserved(name: &str) -> bool {
    name.len() >= 7 && name.as_bytes()[..7].eq_ignore_ascii_case(b"_kronik")
}

/// Guest objects. `GLOB` is case-sensitive, so `_kronik_meta` stays internal
/// and a table already stored as `_KRONIK_…` is still scrubbed and erased.
fn not_internal(col: &str) -> String {
    format!("{col} NOT GLOB '_kronik*' AND {col} NOT LIKE 'sqlite\\_%' ESCAPE '\\'")
}

/// Reserved names of every object type: the host finds its tables by name
/// (#2133).
fn reserved_names(conn: &Connection) -> Result<BTreeSet<String>, String> {
    let mut st = conn
        .prepare("SELECT name FROM sqlite_schema")
        .map_err(|e| e.to_string())?;
    let names = st
        .query_map([], |r| r.get(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<String>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(names
        .into_iter()
        .filter(|n| is_kronik_reserved(n))
        .collect())
}

/// What a turn contributes to its turn record.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TurnSql {
    /// DDL exactly as executed, in order (`SqlSchemaChange`).
    pub ddl: Vec<String>,
    /// One changeset per subject (`SqlChangeset`, one `Sealable` each).
    pub changesets: Vec<(Option<String>, Vec<u8>)>,
    /// VM steps executed by the guest's statements.
    pub vm_steps: u64,
}

/// A turn's database size limit when its [`TurnOpts::max_bytes`] is 0.
const DEFAULT_MAX_BYTES: u64 = 1 << 30;
/// The largest string or blob (`SQLITE_LIMIT_LENGTH`, `randomblob`).
const VALUE_BYTES: i32 = 1 << 20;

#[derive(Default)]
struct Stmt {
    ddl: bool,
    dml: bool,
    select: bool,
    create_table: bool,
    denied: Option<String>,
}

struct Shared {
    host: bool,
    /// A host DELETE must still find its subject after a foreign-key action.
    erasing: bool,
    migrate: bool,
    dml_seen: bool,
    stmt: Stmt,
    rng: ChaCha20Rng,
    steps_in_progress: u64,
    budget: u64,
    rowid_max: bool,
    /// Rowids the guest's statement inserted or updated, by table, in the
    /// order the update hook named them ([`null_key_written`]).
    written: BTreeMap<String, Vec<i64>>,
    /// The turn's current default subject, returned by `kronik_subject()`.
    subject: Option<String>,
}

/// A primary key that may hold NULL: one that is not the rowid, in a rowid
/// table. SQLite allows NULL there, but the session records no change of a
/// row with a NULL key part, so the end of the turn would drop the row
/// (#1282). A `WITHOUT ROWID` key is NOT NULL.
struct NullableKey {
    columns: Vec<String>,
    /// `SELECT "a" IS NULL, … FROM t WHERE _rowid_ = ?1`. When the table's
    /// columns take every name of the rowid, the first row of the whole
    /// table with a NULL key part: no guest statement leaves one.
    check: String,
    by_rowid: bool,
}

/// [`NullableKey`] of `table`, or `None` when its key is the rowid, it has
/// none, or every key column is NOT NULL.
fn nullable_key(conn: &Connection, table: &str) -> rusqlite::Result<Option<NullableKey>> {
    let mut st = conn.prepare_cached(
        "SELECT name, pk > 0 AND \"notnull\" = 0 FROM pragma_table_xinfo(?1) \
         WHERE EXISTS (SELECT 1 FROM pragma_index_list(?1) WHERE origin = 'pk') \
         ORDER BY pk",
    )?;
    let cols: Vec<(String, bool)> = st
        .query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let columns: Vec<String> = cols
        .iter()
        .filter(|(_, nullable)| *nullable)
        .map(|(name, _)| name.clone())
        .collect();
    if columns.is_empty() {
        return Ok(None);
    }
    let nulls: Vec<String> = columns
        .iter()
        .map(|c| format!("{} IS NULL", quote_ident(c)))
        .collect();
    let rowid = ["_rowid_", "rowid", "oid"].into_iter().find(|alias| {
        !cols
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(alias))
    });
    let filter = match rowid {
        Some(alias) => format!("{alias} = ?1"),
        None => format!("{} LIMIT 1", nulls.join(" OR ")),
    };
    Ok(Some(NullableKey {
        check: format!(
            "SELECT {} FROM {} WHERE {filter}",
            nulls.join(", "),
            quote_ident(table)
        ),
        columns,
        by_rowid: rowid.is_some(),
    }))
}

/// The constraint a guest statement broke when it left a NULL in a
/// primary-key column of a row it wrote ([`NullableKey`]). `keys` caches
/// [`nullable_key`] for the turn.
fn null_key_written(
    conn: &Connection,
    keys: &mut BTreeMap<String, Option<NullableKey>>,
    written: BTreeMap<String, Vec<i64>>,
) -> rusqlite::Result<Option<String>> {
    for (table, rowids) in &written {
        if !keys.contains_key(table) {
            keys.insert(table.clone(), nullable_key(conn, table)?);
        }
        let Some(Some(key)) = keys.get(table) else {
            continue;
        };
        let mut st = conn.prepare_cached(&key.check)?;
        let probes = if key.by_rowid {
            &rowids[..]
        } else {
            &rowids[..1]
        };
        for &rowid in probes {
            let mut rows = st.query(rusqlite::params_from_iter(key.by_rowid.then_some(rowid)))?;
            let Some(row) = rows.next()? else { continue };
            for (i, col) in key.columns.iter().enumerate() {
                if row.get::<_, bool>(i)? {
                    return Ok(Some(format!(
                        "NOT NULL constraint failed: {table}.{col} (Kronik keeps no row \
                         whose primary key holds NULL)"
                    )));
                }
            }
        }
    }
    Ok(None)
}

/// Opens actor databases: files in production, memory in the simulator
/// (ADR 0004). The opener never chooses the VFS; `SqlActor` passes its own.
pub trait SqliteOpener: Send + Sync {
    fn open(&self, actor: &str, vfs: &str) -> rusqlite::Result<Connection>;
    /// Whether the actor's database exists (without creating it).
    fn exists(&self, actor: &str) -> bool;
    /// Directory of persistent actor databases, if any.
    fn root(&self) -> Option<&std::path::Path> {
        None
    }
    /// Bytes available to checkpoint without opening the database.
    fn wal_bytes(&self, _actor: &str) -> rusqlite::Result<u64> {
        Ok(0)
    }
}

/// `sql/<2 hex>/<64 hex>.db` under a root directory.
pub struct FileOpener {
    pub root: std::path::PathBuf,
}

pub fn actor_file(root: &std::path::Path, actor: &str) -> std::path::PathBuf {
    let h = blake3::hash(actor.as_bytes()).to_hex();
    root.join(&h[..2]).join(format!("{h}.db"))
}

impl SqliteOpener for FileOpener {
    fn root(&self) -> Option<&std::path::Path> {
        Some(&self.root)
    }

    fn exists(&self, actor: &str) -> bool {
        actor_file(&self.root, actor).exists()
    }

    fn wal_bytes(&self, actor: &str) -> rusqlite::Result<u64> {
        let path = actor_file(&self.root, actor);
        let stat_error = |e: std::io::Error| {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR_FSTAT),
                Some(e.to_string()),
            )
        };
        match std::fs::metadata(path.with_extension("db-wal")) {
            Ok(wal) if wal.len() > 0 && path.try_exists().map_err(stat_error)? => Ok(wal.len()),
            Ok(_) => Ok(0),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(stat_error(e)),
        }
    }

    fn open(&self, actor: &str, vfs: &str) -> rusqlite::Result<Connection> {
        let path = actor_file(&self.root, actor);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| rusqlite::Error::InvalidPath(path.clone()))?;
        }
        let conn = Connection::open_with_flags_and_vfs(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            vfs,
        )?;
        // Derived state: consistency after power loss is required (WAL keeps
        // every commit atomic), durability is not (the log is the truth, and
        // `applied_lsn` says where to resume). Exclusive locking: no -shm.
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // Closing must not checkpoint (and fsync): connections are closed
        // often by the LRU. The WAL stays and is checkpointed by size.
        conn.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )?;
        Ok(conn)
    }
}

/// In-memory databases for the deterministic simulator. A database lives as
/// long as its connection: use a pool capacity that never evicts.
pub struct MemOpener;

impl SqliteOpener for MemOpener {
    fn exists(&self, _actor: &str) -> bool {
        false
    }

    fn open(&self, _actor: &str, vfs: &str) -> rusqlite::Result<Connection> {
        Connection::open_with_flags_and_vfs(
            ":memory:",
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            vfs,
        )
    }
}

/// Read-only introspection pragmas a guest may run. Everything else
/// (storage, planner, behaviour, header fields) is denied.
const PRAGMA_QUERY: &[&str] = &[
    "table_info",
    "table_xinfo",
    "table_list",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
    "foreign_key_check",
    "collation_list",
    "function_list",
    "pragma_list",
    "compile_options",
];
/// Pragmas allowed only without a value (reads).
const PRAGMA_READ_ONLY: &[&str] = &[
    "user_version",
    "schema_version",
    "application_id",
    "encoding",
];

/// Functions whose result depends on connection history or physical layout.
const DENIED_FUNCTIONS: &[&str] = &[
    "load_extension",
    "changes",
    "total_changes",
    "sqlite_offset",
    "fts3_tokenizer",
    SCRUB_REPLACE,
];

/// The host's byte replace for the secret scrub of blob cells; a guest may
/// not call it ([`DENIED_FUNCTIONS`]).
const SCRUB_REPLACE: &str = "kronik_scrub_replace";

/// Whole-cell stand-in when `[secret:<name>]` contains the value. Shorter
/// than any scrubbed secret, so the cell cannot still hold the bytes.
const SCRUB_WIPE: &str = "[~]";

/// `haystack` with every occurrence of `needle` replaced by `with`, left to
/// right, byte for byte. An empty needle replaces nothing.
fn replace_bytes(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut rest = haystack;
    while !rest.is_empty() {
        if rest.starts_with(needle) {
            out.extend_from_slice(with);
            rest = &rest[needle.len()..];
        } else {
            out.push(rest[0]);
            rest = &rest[1..];
        }
    }
    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() >= 4 && haystack.windows(needle.len()).any(|w| w == needle)
}

/// `[secret:<name>]`, or [`SCRUB_WIPE`] when that marker contains any value
/// of the call, its own included. A replacement that contains its own needle
/// leaves it in the cell, and a second `replace` of the same marker never
/// finishes (#1281); one that contains another value puts that value back
/// after its own replace has run (#1454).
fn scrub_marker(name: &str, call: &[(&str, &[u8])]) -> (String, bool) {
    let ordinary = format!("[secret:{name}]");
    if call
        .iter()
        .any(|(_, value)| contains_bytes(ordinary.as_bytes(), value))
    {
        (SCRUB_WIPE.to_string(), true)
    } else {
        (ordinary, false)
    }
}

/// A scrub's passes over a column, in order: each secret's value with its
/// marker, then, when a value of the call has a `[` or `]`, a wipe of every
/// value of the call (#1454).
fn scrub_passes<'a>(
    secrets: &[(&str, &'a [u8])],
    call: &[(&str, &'a [u8])],
) -> Vec<(&'a [u8], String, bool)> {
    let edge = call
        .iter()
        .any(|(_, value)| value.iter().any(|b| matches!(b, b'[' | b']')));
    let replaces = secrets.iter().map(|(name, value)| {
        let (marker, wipe) = scrub_marker(name, call);
        (*value, marker, wipe)
    });
    let wipes = call
        .iter()
        .filter(|_| edge)
        .map(|(_, value)| (*value, SCRUB_WIPE.to_string(), true));
    replaces.chain(wipes).collect()
}

/// Eponymous virtual tables that expose physical state.
const DENIED_TABLES: &[&str] = &["dbstat", "sqlite_dbpage", "sqlite_stmt"];

/// The schema tables that DDL writes to.
const SCHEMA_TABLES: &[&str] = &[
    "sqlite_master",
    "sqlite_schema",
    "sqlite_temp_master",
    "sqlite_temp_schema",
];

/// The first keyword of a statement, skipping whitespace and comments.
fn first_keyword(sql: &str) -> &str {
    let mut rest = sql;
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix("--") {
            rest = r.split_once('\n').map(|(_, t)| t).unwrap_or("");
        } else if let Some(r) = rest.strip_prefix("/*") {
            rest = r.split_once("*/").map(|(_, t)| t).unwrap_or("");
        } else {
            break;
        }
    }
    let end = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    &rest[..end]
}

fn authorize(s: &mut Shared, ctx: &AuthContext<'_>) -> Authorization {
    let deny = |s: &mut Shared, why: String| {
        if s.stmt.denied.is_none() {
            s.stmt.denied = Some(why);
        }
        Authorization::Deny
    };
    if let AuthAction::Function { function_name } = &ctx.action {
        for name in ["sqlite_filestat", "sqlite_walstat"] {
            if function_name.eq_ignore_ascii_case(name) {
                return deny(s, format!("function {name}() is not allowed"));
            }
        }
    }
    if s.host {
        // SQLite compiles SET NULL and SET DEFAULT as UPDATEs even with
        // triggers off. Ignore just the assignment to `_subject`, so the
        // child's own DELETE still matches it in either table order (#1859).
        if s.erasing
            && let AuthAction::Update { column_name, .. } = &ctx.action
            && is_subject_column(column_name)
        {
            return Authorization::Ignore;
        }
        return Authorization::Allow;
    }
    let internal = is_kronik_reserved;
    match &ctx.action {
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            let name = pragma_name.to_ascii_lowercase();
            if PRAGMA_QUERY.contains(&name.as_str())
                || (PRAGMA_READ_ONLY.contains(&name.as_str()) && pragma_value.is_none())
            {
                Authorization::Allow
            } else {
                deny(s, format!("PRAGMA {name} is not allowed"))
            }
        }
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => {
            deny(s, "ATTACH and DETACH are not allowed".into())
        }
        AuthAction::Analyze { .. } => {
            deny(s, "ANALYZE is not allowed (it changes query plans)".into())
        }
        // CREATE INDEX authorizes a REINDEX of the new index after its
        // schema write; a standalone REINDEX statement has no schema write.
        AuthAction::Reindex { .. } if s.stmt.ddl => Authorization::Allow,
        AuthAction::Reindex { .. } => deny(s, "REINDEX is not allowed".into()),
        AuthAction::Transaction { .. } | AuthAction::Savepoint { .. } => deny(
            s,
            "transactions and savepoints are managed by Kronik".into(),
        ),
        AuthAction::Function { function_name } => {
            let f = function_name.to_ascii_lowercase();
            if DENIED_FUNCTIONS.contains(&f.as_str()) {
                deny(s, format!("function {f}() is not allowed"))
            } else {
                Authorization::Allow
            }
        }
        AuthAction::CreateVtable { .. } | AuthAction::DropVtable { .. } => {
            deny(s, "virtual tables are not allowed".into())
        }
        AuthAction::CreateTempIndex { .. }
        | AuthAction::CreateTempTable { .. }
        | AuthAction::CreateTempTrigger { .. }
        | AuthAction::CreateTempView { .. }
        | AuthAction::DropTempIndex { .. }
        | AuthAction::DropTempTable { .. }
        | AuthAction::DropTempTrigger { .. }
        | AuthAction::DropTempView { .. } => deny(
            s,
            "TEMP objects are not allowed (they would outlive the turn on the connection)".into(),
        ),
        AuthAction::Read { table_name, .. } => {
            if internal(table_name) || DENIED_TABLES.contains(table_name) {
                deny(s, format!("table {table_name} is not accessible"))
            } else {
                Authorization::Allow
            }
        }
        AuthAction::Select | AuthAction::Recursive => {
            s.stmt.select = true;
            Authorization::Allow
        }
        AuthAction::Insert { table_name }
        | AuthAction::Delete { table_name }
        | AuthAction::Update { table_name, .. } => {
            // DDL first authorizes its write to the schema table; that write
            // is only possible through DDL (defensive mode, no writable_schema).
            if SCHEMA_TABLES.contains(table_name) {
                s.stmt.ddl = true;
                return Authorization::Allow;
            }
            if internal(table_name) || table_name.starts_with("sqlite_") {
                return deny(s, format!("table {table_name} is not writable"));
            }
            if let AuthAction::Update { column_name, .. } = &ctx.action
                && is_subject_column(column_name)
            {
                return deny(
                    s,
                    "changing _subject is not allowed; delete the row in one turn and insert it in a later one".into(),
                );
            }
            s.stmt.dml = true;
            Authorization::Allow
        }
        AuthAction::CreateTable { table_name } => {
            s.stmt.ddl = true;
            s.stmt.create_table = true;
            if internal(table_name) {
                return deny(s, "names starting with _kronik are reserved".into());
            }
            Authorization::Allow
        }
        AuthAction::CreateIndex {
            index_name: name,
            table_name: on,
        }
        | AuthAction::CreateTrigger {
            trigger_name: name,
            table_name: on,
        } => {
            s.stmt.ddl = true;
            if internal(name) || internal(on) {
                return deny(s, "names starting with _kronik are reserved".into());
            }
            Authorization::Allow
        }
        AuthAction::CreateView { view_name } => {
            s.stmt.ddl = true;
            if internal(view_name) {
                return deny(s, "names starting with _kronik are reserved".into());
            }
            Authorization::Allow
        }
        AuthAction::DropIndex { .. }
        | AuthAction::DropTable { .. }
        | AuthAction::DropTrigger { .. }
        | AuthAction::DropView { .. } => {
            s.stmt.ddl = true;
            Authorization::Allow
        }
        // SQLite reports the table being altered, not the name it is given.
        AuthAction::AlterTable { table_name, .. } => {
            s.stmt.ddl = true;
            if is_kronik_reserved(table_name) {
                return deny(s, "names starting with _kronik are reserved".into());
            }
            Authorization::Allow
        }
        AuthAction::Unknown { code, .. } => deny(s, format!("unknown authorizer action {code}")),
        _ => Authorization::Allow,
    }
}

/// A full scan whose changeset has not been applied yet. Confirmed only when
/// `apply` sees that changeset, so a discarded turn does not skip the next scan.
struct PendingScrub {
    secrets: Vec<(String, [u8; 32])>,
    cs_hash: Option<blake3::Hash>,
}

fn secret_id(name: &str, value: &[u8]) -> (String, [u8; 32]) {
    (name.to_owned(), *blake3::hash(value).as_bytes())
}

fn changeset_hash(changesets: &[(Option<String>, Vec<u8>)]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    for (subject, cs) in changesets {
        let subject = subject.as_deref().unwrap_or("");
        hasher.update(&(subject.len() as u64).to_le_bytes());
        hasher.update(subject.as_bytes());
        hasher.update(&(cs.len() as u64).to_le_bytes());
        hasher.update(cs);
    }
    hasher.finalize()
}

/// The quoted name of the host table `base` is kept in, and whether it
/// exists. SQLite compares names without ASCII case, and v0.6.5 let a guest
/// create `"_KRONIK_scrubbed"`, which every statement takes for
/// `_kronik_scrubbed`. That table stays the guest's, so the log rebuilds it
/// and the hash keeps it. The host's is the first of `base`, `base_1`, …
/// stored under exactly that name, or else the first that no name in the
/// schema matches in any case (#1456). Before #2133 a guest could also take
/// such a name for a view, index or trigger, so only a table is the host's.
fn host_table(conn: &Connection, base: &str) -> rusqlite::Result<(String, bool)> {
    let names: Vec<(String, bool)> = conn
        .prepare_cached("SELECT name, type = 'table' FROM sqlite_schema")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    // A name matches at most one candidate, so one of them is free.
    let mut candidates = (0..=names.len()).map(|n| match n {
        0 => base.to_owned(),
        n => format!("{base}_{n}"),
    });
    if let Some(own) = candidates
        .clone()
        .find(|c| names.iter().any(|(n, table)| *table && n == c))
    {
        return Ok((quote_ident(&own), true));
    }
    let free = candidates
        .find(|c| !names.iter().any(|(n, _)| n.eq_ignore_ascii_case(c)))
        .unwrap_or_else(|| base.to_owned());
    Ok((quote_ident(&free), false))
}

fn load_scrubbed(conn: &Connection) -> rusqlite::Result<HashSet<(String, [u8; 32])>> {
    let (table, exists) = host_table(conn, "_kronik_scrubbed")?;
    if !exists {
        return Ok(HashSet::new());
    }
    let mut st = conn.prepare(&format!("SELECT name, value_hash FROM {table}"))?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = HashSet::new();
    for row in rows {
        let (name, hash) = row?;
        if let Ok(hash) = <[u8; 32]>::try_from(hash) {
            out.insert((name, hash));
        }
    }
    Ok(out)
}

/// One actor's SQL database. Field order matters: the session must be
/// dropped before the connection, and the connection before its VFS.
pub struct SqlActor {
    session: Option<ffi::Session>,
    pub conn: Connection,
    vfs: ffi::TimeVfs,
    /// "kind/key", as the store's subject index names this actor.
    name: String,
    shared: Arc<Mutex<Shared>>,
    ddl: Vec<String>,
    steps: u64,
    default_subject: Option<String>,
    subject_cols: BTreeMap<String, Option<usize>>,
    /// [`nullable_key`] of the tables the turn wrote, until its next DDL.
    null_keys: BTreeMap<String, Option<NullableKey>>,
    /// SQLite rolled the whole transaction back (SQLITE_FULL, `OR ROLLBACK`,
    /// `RAISE(ROLLBACK)`): the turn's SQL is gone and the turn must fail.
    poisoned: bool,
    /// Whether the schema has triggers (cached; refreshed after DDL).
    has_triggers: Option<bool>,
    page_size: u64,
    /// Erasures applied while a turn had its savepoint open (subject, LSN):
    /// they run when the turn ends ([`SqlActor::erase_subject`]).
    deferred_erasures: Vec<(String, u64)>,
    /// The store's cut, so a deferred delete invalidates a state-hash copy.
    /// `None` for an actor opened outside a store (tests, a side session).
    sql_cut: Option<Arc<crate::SqlCut>>,
    /// A delete already ran, but its WAL checkpoint could not: a turn had
    /// the connection. [`SqlActor::end_turn`] and [`SqlActor::abort_turn`]
    /// checkpoint once the connection is idle (H11).
    erasure_checkpoint: bool,
    /// Secret values already removed from every user cell (name, blake3 of
    /// the value). A later turn scrubs only the rows it wrote (#198).
    seen_secrets: HashSet<(String, [u8; 32])>,
    /// The one-time scan of this turn, until its changeset is applied.
    pending_scrub: Option<PendingScrub>,
    /// Full-scan steps of the last `scrub`. A seen secret must not scan.
    #[cfg(test)]
    pub last_scrub_fullscan_steps: u64,
    /// Runs every pass of a table scan, as before the probe (#2051).
    #[cfg(test)]
    pub scrub_without_probe: bool,
}

fn sql_err(e: rusqlite::Error, shared: &Mutex<Shared>) -> SqlError {
    let denied = lock(shared).stmt.denied.take();
    if let Some(why) = denied {
        return SqlError::Denied(why);
    }
    match e {
        rusqlite::Error::SqliteFailure(f, msg) => match f.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                SqlError::Constraint(msg.unwrap_or_default())
            }
            rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::TooBig => SqlError::TooLarge,
            rusqlite::ErrorCode::OperationInterrupted => SqlError::FuelExhausted,
            rusqlite::ErrorCode::AuthorizationForStatementDenied => {
                SqlError::Denied(msg.unwrap_or_default())
            }
            _ => SqlError::Syntax(msg.unwrap_or_else(|| f.to_string())),
        },
        other => SqlError::Syntax(other.to_string()),
    }
}

type LoggedChangesets = Vec<(Option<String>, Vec<u8>)>;
type CellRewrite<'a> = &'a dyn Fn(&str, &[u8]) -> Vec<u8>;

fn read_applied_lsn(conn: &Connection) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT v FROM _kronik_meta WHERE k = 'applied_lsn'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v as u64)
}

fn initialize_meta(conn: &mut Connection) -> rusqlite::Result<()> {
    const CREATE_META: &str = "CREATE TABLE _kronik_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)";
    let tx = conn.transaction()?;
    let meta: Option<String> = tx
        .query_row(
            "SELECT name FROM sqlite_schema \
             WHERE type = 'table' AND name = '_kronik_meta' COLLATE NOCASE",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(name) = meta {
        if name != "_kronik_meta" {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                Some(format!(
                    "the actor database has \"{name}\", which SQLite takes for Kronik's _kronik_meta"
                )),
            ));
        }
        if read_applied_lsn(&tx).optional()?.is_some() {
            return tx.commit();
        }
    } else {
        tx.execute(CREATE_META, [])?;
    }
    let pristine: bool = tx.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM _kronik_meta)
            AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE sql IS NOT NULL AND sql <> ?1)
            AND (SELECT schema_version FROM pragma_schema_version) = 1",
        [CREATE_META],
        |r| r.get(0),
    )?;
    if !pristine {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some("the actor database is missing _kronik_meta.applied_lsn".into()),
        ));
    }
    tx.execute("INSERT INTO _kronik_meta VALUES ('applied_lsn', 0)", [])?;
    tx.commit()
}

impl SqlActor {
    pub fn open(opener: &dyn SqliteOpener, actor: &str) -> rusqlite::Result<Self> {
        let vfs = ffi::TimeVfs::new()?;
        let mut conn = opener.open(actor, vfs.name())?;
        // secure_delete (H11): deleted rows are zeroed in their pages, so an
        // erasure leaves no copy in the file once the WAL is checkpointed.
        conn.execute_batch(
            "PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA recursive_triggers = OFF;
             PRAGMA cache_size = -512;
             PRAGMA secure_delete = ON;",
        )?;
        // Created here, before any guest statement: only a file Kronik did
        // not write has another case of the name, which SQLite takes for
        // this one (#1456).
        initialize_meta(&mut conn)?;
        let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        // The size limit applies to a turn's writes only (begin_turn).
        conn.pragma_update(None, "max_page_count", UNLIMITED_PAGES)?;
        use rusqlite::config::DbConfig;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DQS_DML, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DQS_DDL, false)?;
        conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        conn.set_limit(Limit::SQLITE_LIMIT_WORKER_THREADS, 0)?;
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, VALUE_BYTES)?;
        conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 1 << 20)?;
        conn.set_limit(Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 32)?;

        let shared = Arc::new(Mutex::new(Shared {
            host: true,
            erasing: false,
            migrate: false,
            dml_seen: false,
            stmt: Stmt::default(),
            rng: ChaCha20Rng::from_seed([0; 32]),
            steps_in_progress: 0,
            budget: u64::MAX,
            rowid_max: false,
            written: BTreeMap::new(),
            subject: None,
        }));

        // Deterministic replacements for SQLite's PRNG-backed functions,
        // seeded per turn (ChaCha20 stream 4 of the turn seed).
        let s = shared.clone();
        conn.create_scalar_function(
            "random",
            0,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS,
            move |_| Ok(lock(&s).rng.next_u64() as i64),
        )?;
        let s = shared.clone();
        let max_len = i64::from(VALUE_BYTES);
        conn.create_scalar_function(
            "randomblob",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS,
            move |ctx| {
                let n = ctx.get::<i64>(0).unwrap_or(1).max(1);
                if n > max_len {
                    return Err(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_TOOBIG),
                        None,
                    ));
                }
                let mut b = vec![0u8; n as usize];
                lock(&s).rng.fill_bytes(&mut b);
                Ok(b)
            },
        )?;
        // The turn's default subject, e.g. `_subject TEXT DEFAULT
        // (kronik_subject())`. Innocuous so schemas may use it with
        // trusted_schema off; not deterministic because it changes per turn.
        let s = shared.clone();
        conn.create_scalar_function(
            "kronik_subject",
            0,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS,
            move |_| Ok(lock(&s).subject.clone()),
        )?;
        // The secret scrub's replace for blob cells (`scrub`): byte for byte.
        // SQLite's replace() takes a pattern whose first byte is NUL for an
        // empty one and leaves the value as it is. Host only (`authorize`).
        conn.create_scalar_function(
            SCRUB_REPLACE,
            3,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |ctx| {
                let bytes = |i: usize| -> rusqlite::Result<Vec<u8>> {
                    Ok(match ctx.get_raw(i) {
                        rusqlite::types::ValueRef::Blob(b) | rusqlite::types::ValueRef::Text(b) => {
                            b.to_vec()
                        }
                        _ => Vec::new(),
                    })
                };
                Ok(replace_bytes(&bytes(0)?, &bytes(1)?, &bytes(2)?))
            },
        )?;
        let s = shared.clone();
        conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            authorize(&mut lock(&s), &ctx)
        }))?;
        // SQLite picks a *random* rowid once max(rowid) = i64::MAX; forbid
        // ever storing that rowid so the random path is unreachable.
        let s = shared.clone();
        conn.update_hook(Some(move |op, _db: &str, tbl: &str, rowid: i64| {
            let mut g = lock(&s);
            if rowid == i64::MAX {
                g.rowid_max = true;
            }
            if g.host || op == Action::SQLITE_DELETE {
                return;
            }
            match g.written.get_mut(tbl) {
                Some(rowids) => rowids.push(rowid),
                None => {
                    g.written.insert(tbl.to_owned(), vec![rowid]);
                }
            }
        }))?;
        // Interrupt runaway statements deterministically (VM step counts).
        let s = shared.clone();
        conn.progress_handler(
            1000,
            Some(move || {
                let mut g = lock(&s);
                if g.host {
                    return false;
                }
                g.steps_in_progress += 1000;
                g.steps_in_progress > g.budget
            }),
        )?;
        lock(&shared).host = true;
        // Existing tables gain the erasure index outside the apply lock:
        // the first open is the pin before that lock (#196).
        ensure_subject_indexes(&conn)?;
        let seen_secrets = load_scrubbed(&conn)?;
        Ok(Self {
            session: None,
            conn,
            vfs,
            name: actor.to_owned(),
            shared,
            ddl: Vec::new(),
            steps: 0,
            default_subject: None,
            subject_cols: BTreeMap::new(),
            null_keys: BTreeMap::new(),
            poisoned: false,
            has_triggers: None,
            page_size: page_size.max(512) as u64,
            deferred_erasures: Vec::new(),
            sql_cut: None,
            erasure_checkpoint: false,
            seen_secrets,
            pending_scrub: None,
            #[cfg(test)]
            last_scrub_fullscan_steps: 0,
            #[cfg(test)]
            scrub_without_probe: false,
        })
    }

    /// Runs host statements (`;`-separated) through the statement cache.
    fn host_batch(&self, sql: &str) -> rusqlite::Result<()> {
        lock(&self.shared).host = true;
        for part in sql.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            self.conn.prepare_cached(part)?.execute([])?;
        }
        Ok(())
    }

    /// Scrub and erasure must not run guest triggers: they copy a secret or an erased row (#1275).
    fn set_triggers(&self, enabled: bool) -> rusqlite::Result<()> {
        use rusqlite::config::DbConfig;
        self.conn
            .set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, enabled)
            .map(|_| ())
    }

    fn after_cleanup<T>(
        result: Result<T, ApplyError>,
        cleanup: rusqlite::Result<()>,
    ) -> Result<T, ApplyError> {
        match (result, cleanup) {
            (Err(error), Err(cleanup)) => {
                tracing::warn!(%error, %cleanup, "SQL cleanup also failed");
                Err(error)
            }
            (Ok(_), Err(error)) => Err(error.into()),
            (result, Ok(())) => result,
        }
    }

    pub fn applied_lsn(&self) -> rusqlite::Result<u64> {
        lock(&self.shared).host = true;
        read_applied_lsn(&self.conn)
    }

    pub fn begin_turn(&mut self, opts: &TurnOpts) -> rusqlite::Result<()> {
        // The turn must not read the rows of an erasure whose delete failed.
        self.retry_deferred_erasures().map_err(|e| {
            if let ApplyError::Sqlite { source, .. } = e {
                source
            } else {
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
                    Some(e.to_string()),
                )
            }
        })?;
        self.vfs.set_time_ms(opts.time_ms);
        {
            let mut g = lock(&self.shared);
            let mut rng = ChaCha20Rng::from_seed(opts.seed);
            rng.set_stream(4);
            g.rng = rng;
            g.migrate = opts.migrate;
            g.dml_seen = false;
            g.budget = opts.sql_budget;
            g.steps_in_progress = 0;
            g.rowid_max = false;
            g.subject = opts.default_subject.clone();
            g.host = true;
        }
        self.ddl.clear();
        self.null_keys.clear();
        self.steps = 0;
        self.default_subject = opts.default_subject.clone();
        self.poisoned = false;
        self.pending_scrub = None;
        ffi::reset_last_insert_rowid(&self.conn);
        let max = if opts.max_bytes == 0 {
            DEFAULT_MAX_BYTES
        } else {
            opts.max_bytes
        };
        self.conn
            .pragma_update(None, "max_page_count", (max / self.page_size).max(1) as i64)?;
        self.host_batch("SAVEPOINT kronik_turn")?;
        self.session = Some(ffi::Session::new(&self.conn)?);
        Ok(())
    }

    /// `sql.execute`: returns the number of changed rows.
    pub fn execute(&mut self, sql: &str, params: &[Value]) -> SqlResult<u64> {
        self.run(sql, params).map(|(_, changed)| changed)
    }

    /// `sql.query`.
    pub fn query(&mut self, sql: &str, params: &[Value]) -> SqlResult<Rows> {
        self.run(sql, params).map(|(rows, _)| rows)
    }

    fn run(&mut self, sql: &str, params: &[Value]) -> SqlResult<(Rows, u64)> {
        let res = self.run_guest(sql, params);
        // Every exit (including a statement that failed to prepare) hands
        // the connection back to the host, or the session's own queries at
        // the end of the turn would be checked as guest statements.
        lock(&self.shared).host = true;
        res
    }

    fn run_guest(&mut self, sql: &str, params: &[Value]) -> SqlResult<(Rows, u64)> {
        {
            let mut g = lock(&self.shared);
            g.host = false;
            g.stmt = Stmt::default();
            g.written.clear();
        }
        if self.poisoned {
            return Err(SqlError::Denied(
                "the turn's SQL transaction was rolled back; the turn will fail".into(),
            ));
        }
        // VACUUM is not visible to the authorizer.
        if first_keyword(sql).eq_ignore_ascii_case("vacuum") {
            return Err(SqlError::Denied("VACUUM is not allowed".into()));
        }
        let prepared = self.conn.prepare(sql);
        let mut stmt = match prepared {
            Ok(s) => s,
            Err(e) => return Err(sql_err(e, &self.shared)),
        };
        let kind = std::mem::take(&mut lock(&self.shared).stmt);
        if let Some(why) = kind.denied {
            return Err(SqlError::Denied(why));
        }
        let migrate = lock(&self.shared).migrate;
        let dml_seen = lock(&self.shared).dml_seen;
        if kind.ddl && !migrate {
            return Err(SqlError::Denied("DDL is only allowed in migrate".into()));
        }
        if kind.ddl && dml_seen {
            return Err(SqlError::Denied(
                "DDL must come before the first DML statement of the migrate turn".into(),
            ));
        }
        if kind.ddl && kind.dml {
            return Err(SqlError::Denied(
                "a statement may not mix DDL and DML".into(),
            ));
        }
        if kind.create_table && kind.select {
            return Err(SqlError::Denied(
                "CREATE TABLE ... AS SELECT is not allowed".into(),
            ));
        }
        let columns: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
        // SQLite falls back to random suffixes when more than a few result
        // columns share a name. Detect it by preparing again.
        if columns.iter().any(|c| {
            c.rsplit_once(':')
                .is_some_and(|(_, d)| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        }) {
            let again: Vec<String> = match self.conn.prepare(sql) {
                Ok(s2) => s2.column_names().map(|s| s.to_string()).collect(),
                Err(e) => return Err(sql_err(e, &self.shared)),
            };
            if again != columns {
                return Err(SqlError::Denied(
                    "ambiguous duplicate column names; give each column a unique alias".into(),
                ));
            }
        }
        lock(&self.shared).host = true;
        let reserved_before = if kind.ddl {
            match reserved_names(&self.conn) {
                Ok(names) => names,
                Err(e) => return Err(SqlError::Syntax(e)),
            }
        } else {
            BTreeSet::new()
        };
        if let Err(e) = self.host_batch("SAVEPOINT kronik_stmt") {
            return Err(SqlError::Syntax(e.to_string()));
        }
        lock(&self.shared).host = false;

        let mut values = Vec::new();
        let result: Result<(), rusqlite::Error> = (|| {
            let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
            while let Some(row) = rows.next()? {
                let mut out = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    out.push(match row.get_ref(i)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(v) => Value::Integer(v),
                        ValueRef::Real(v) => Value::Real(v),
                        ValueRef::Text(t) => Value::Text(String::from_utf8_lossy(t).into_owned()),
                        ValueRef::Blob(b) => Value::Blob(b.to_vec()),
                    });
                }
                values.push(out);
            }
            Ok(())
        })();
        self.steps += stmt.get_status(StatementStatus::VmStep) as u64;
        drop(stmt);
        let changed = self.conn.changes();
        let rowid_max = std::mem::take(&mut lock(&self.shared).rowid_max);
        let written = std::mem::take(&mut lock(&self.shared).written);
        lock(&self.shared).host = true;
        let mut outcome = match result {
            Err(e) => Err(sql_err(e, &self.shared)),
            Ok(()) if rowid_max => Err(SqlError::Denied(
                "rowid 9223372036854775807 may not be stored".into(),
            )),
            Ok(()) => Ok(()),
        };
        if outcome.is_ok() && kind.ddl {
            outcome = match reserved_names(&self.conn) {
                Ok(after) => match after
                    .into_iter()
                    .find(|name| !reserved_before.contains(name))
                {
                    Some(name) => Err(SqlError::Denied(format!(
                        "names starting with _kronik are reserved ({name})"
                    ))),
                    None => Ok(()),
                },
                Err(e) => Err(SqlError::Syntax(e)),
            };
        }
        if self.conn.is_autocommit() {
            // No savepoints left to release or roll back.
            self.poisoned = true;
            self.session = None;
            return Err(outcome.err().unwrap_or(SqlError::Denied(
                "the turn's SQL transaction was rolled back".into(),
            )));
        }
        if outcome.is_ok() {
            outcome = match null_key_written(&self.conn, &mut self.null_keys, written) {
                Ok(None) => Ok(()),
                Ok(Some(why)) => Err(SqlError::Constraint(why)),
                Err(e) => Err(SqlError::Syntax(e.to_string())),
            };
        }
        let end = if outcome.is_err() {
            "ROLLBACK TO kronik_stmt; RELEASE kronik_stmt"
        } else {
            "RELEASE kronik_stmt"
        };
        if let Err(e) = self.host_batch(end) {
            return Err(SqlError::Syntax(e.to_string()));
        }
        outcome?;
        if kind.ddl {
            self.ddl.push(sql.to_string());
            self.null_keys.clear();
        } else if kind.dml {
            lock(&self.shared).dml_seen = true;
        }
        Ok((Rows { columns, values }, if kind.dml { changed } else { 0 }))
    }

    fn subject_col(&mut self, table: &str) -> rusqlite::Result<Option<usize>> {
        if let Some(c) = self.subject_cols.get(table) {
            return Ok(*c);
        }
        lock(&self.shared).host = true;
        let mut st = self
            .conn
            .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
        let names: Vec<String> = st
            .query_map([table], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let pk_rowid = !self.has_explicit_pk(table)?;
        let col = names
            .iter()
            .position(|n| is_subject_column(n))
            .map(|i| i + usize::from(pk_rowid));
        self.subject_cols.insert(table.to_string(), col);
        Ok(col)
    }

    fn has_explicit_pk(&self, table: &str) -> rusqlite::Result<bool> {
        self.conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info(?1) WHERE pk > 0",
                [table],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
    }

    /// Ends the turn: capture and split the changeset, roll the savepoint
    /// back. With `commit = false` (failed turn) everything is discarded.
    pub fn end_turn(&mut self, commit: bool) -> Result<TurnSql, String> {
        let res = self.end_turn_inner(commit);
        lock(&self.shared).host = true;
        let unlimit = self
            .conn
            .pragma_update(None, "max_page_count", UNLIMITED_PAGES)
            .map_err(|e| e.to_string());
        let erased = self.run_deferred_erasures();
        self.checkpoint_pending_erasure();
        let t = res?;
        if commit {
            self.note_captured_scrub(&t.changesets);
        } else {
            self.pending_scrub = None;
        }
        unlimit?;
        erased.map_err(|e| e.to_string())?;
        Ok(t)
    }

    /// The erasures applied while the turn that just ended was open.
    ///
    /// The cut moves before the deletes and again when they finish, so a
    /// state hash that copied the pre-delete files discards itself. The
    /// apply lock is not taken: a snapshot holds it and then this actor's
    /// mutex.
    ///
    /// A delete that fails stays queued, with the ones after it: `state.db`
    /// already has the erasure, so the rows still have to go (#1452). Once
    /// the last queued delete of a subject commits, `state.db`'s subject
    /// index drops this actor for it (#1562).
    fn run_deferred_erasures(&mut self) -> Result<(), ApplyError> {
        if self.deferred_erasures.is_empty() || self.session.is_some() {
            return Ok(());
        }
        let _cut = self.sql_cut.as_ref().map(crate::SqlCut::begin);
        while let Some((subject, lsn)) = self.deferred_erasures.first().cloned() {
            // A later erasure can be draining this queue under the apply
            // lock. Leave the WAL checkpoint to the caller, outside it.
            let (_, checkpoint) = self.delete_subject_at(&subject, lsn)?;
            self.erasure_checkpoint |= checkpoint;
            // A later delete of the subject still queued keeps the actor
            // indexed until it commits too.
            if let Some(cut) = &self.sql_cut
                && !self.deferred_erasures[1..]
                    .iter()
                    .any(|(s, _)| *s == subject)
            {
                cut.erasure_committed(&self.name, &subject, lsn);
            }
            self.deferred_erasures.remove(0);
        }
        Ok(())
    }

    /// Runs the erasures a failed deferred delete left queued, when no turn
    /// or overlay has the connection: before the next turn reads the rows,
    /// in the idle raise ([`crate::Store::raise_idle_sql`]), and on the
    /// snapshot interval ([`super::SqlPool::retry_deferred_erasures`]).
    pub(crate) fn retry_deferred_erasures(&mut self) -> Result<(), ApplyError> {
        if !self.conn.is_autocommit() {
            return Ok(());
        }
        let result = self.run_deferred_erasures();
        self.checkpoint_pending_erasure();
        result
    }

    /// Replaces exact occurrences of each secret with `[secret:<name>]`
    /// inside the turn, so the captured changeset and the applied database
    /// do not hold the value (#37, #198). When that marker contains any
    /// value of the call, the cell is set to `[~]` instead (#1281, #1454).
    ///
    /// A turn that wrote nothing does not run `instr`. The first write that
    /// presents a secret value scans every user cell once; that scan is part
    /// of this turn's changeset. A later turn replaces the secret only in
    /// the rows it wrote. A blob cell stays a blob. A value that is not
    /// UTF-8 can only be in a blob. Values shorter than 4 bytes are skipped.
    /// DDL is recorded and replayed as written, so a value in the turn's DDL
    /// cannot be replaced: that fails the scrub, and with it the turn (#2134).
    /// Returns the number of changed cells.
    pub fn scrub<N: AsRef<str>, V: AsRef<[u8]>>(
        &mut self,
        secrets: &[(N, V)],
    ) -> Result<u64, String> {
        #[cfg(test)]
        {
            self.last_scrub_fullscan_steps = 0;
        }
        if self.session.is_none() || self.poisoned {
            return Ok(0);
        }
        let secrets: Vec<(&str, &[u8])> = secrets
            .iter()
            .map(|(name, value)| (name.as_ref(), value.as_ref()))
            .filter(|(_, value)| value.len() >= 4)
            .collect();
        if secrets.is_empty() {
            return Ok(0);
        }
        if let Some((name, _)) = secrets.iter().find(|(_, value)| {
            self.ddl
                .iter()
                .any(|ddl| contains_bytes(ddl.as_bytes(), value))
        }) {
            return Err(format!(
                "DDL may not hold the value of a secret the turn used or revealed ({name}): \
                 it is recorded and replayed as written"
            ));
        }
        lock(&self.shared).host = true;
        let Some(session) = self.session.as_ref() else {
            return Ok(0);
        };
        let cs = session.changeset().map_err(|e| e.to_string())?;
        if cs.is_empty() {
            return Ok(0);
        }
        let changes = ffi::changes(&cs).map_err(|e| e.to_string())?;
        let (unseen, seen): (Vec<_>, Vec<_>) = secrets
            .iter()
            .copied()
            .partition(|(name, value)| !self.seen_secrets.contains(&secret_id(name, value)));
        self.set_triggers(false).map_err(|e| e.to_string())?;
        let changed = (|| {
            let mut changed = 0u64;
            if !unseen.is_empty() {
                changed += self.scrub_tables(&unseen, &secrets)?;
                self.pending_scrub = Some(PendingScrub {
                    secrets: unseen
                        .iter()
                        .map(|(name, value)| secret_id(name, value))
                        .collect(),
                    cs_hash: None,
                });
            }
            if !seen.is_empty() {
                changed += self.scrub_written(&changes, &seen, &secrets)?;
            }
            Ok(changed)
        })();
        self.set_triggers(true).map_err(|e| e.to_string())?;
        changed
    }

    fn note_captured_scrub(&mut self, changesets: &[(Option<String>, Vec<u8>)]) {
        if changesets.is_empty() {
            self.pending_scrub = None;
            return;
        }
        if let Some(pending) = &mut self.pending_scrub {
            pending.cs_hash = Some(changeset_hash(changesets));
        }
    }

    fn matching_pending(
        &self,
        changesets: &[(Option<String>, Vec<u8>)],
    ) -> Option<Vec<(String, [u8; 32])>> {
        let pending = self.pending_scrub.as_ref()?;
        let expected = pending.cs_hash?;
        (expected == changeset_hash(changesets)).then(|| pending.secrets.clone())
    }

    fn write_scrubbed(&self, secrets: &[(String, [u8; 32])]) -> rusqlite::Result<()> {
        lock(&self.shared).host = true;
        let (table, _) = host_table(&self.conn, "_kronik_scrubbed")?;
        self.conn.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {table} (
                    name TEXT NOT NULL,
                    value_hash BLOB NOT NULL,
                    PRIMARY KEY (name, value_hash))"
        ))?;
        let insert = format!("INSERT OR IGNORE INTO {table} (name, value_hash) VALUES (?1, ?2)");
        for (name, hash) in secrets {
            self.conn
                .execute(&insert, rusqlite::params![name, hash.as_slice()])?;
        }
        Ok(())
    }

    fn scrub_tables(
        &mut self,
        secrets: &[(&str, &[u8])],
        call: &[(&str, &[u8])],
    ) -> Result<u64, String> {
        let tables = self.user_tables()?;
        let mut changed = 0u64;
        for table in &tables {
            changed += self.scrub_one_table(table, secrets, call)?;
        }
        Ok(changed)
    }

    fn scrub_written(
        &mut self,
        changes: &[Change],
        secrets: &[(&str, &[u8])],
        call: &[(&str, &[u8])],
    ) -> Result<u64, String> {
        let mut changed = 0u64;
        for change in changes {
            if change.op == Op::Delete {
                continue;
            }
            match self.row_key(change)? {
                Some(mut key) => {
                    changed += self.scrub_row(&change.table, &mut key, secrets, call)?;
                }
                // No key to name the row: scan that table, not the others.
                None => changed += self.scrub_one_table(&change.table, secrets, call)?,
            }
        }
        Ok(changed)
    }

    /// Scrubs every row of `table`. Each pass reads the whole table, so the
    /// passes run only over the cells [`Self::scrub_hits`] found a value in.
    /// A foreign key action can write a later column of a row a pass
    /// changed, after the probe read it: once a pass changes a row of a
    /// schema with such an action, the later columns run every pass.
    fn scrub_one_table(
        &mut self,
        table: &str,
        secrets: &[(&str, &[u8])],
        call: &[(&str, &[u8])],
    ) -> Result<u64, String> {
        let cols = self.table_columns(table)?;
        let hits = self.scrub_hits(table, &cols, &scrub_passes(secrets, call))?;
        let actions = hits.iter().flatten().any(|hit| *hit) && self.foreign_key_actions()?;
        let mut forced = false;
        let mut changed = 0u64;
        for (col, hit) in cols.iter().zip(hits) {
            let streams = if forced { [true; 2] } else { hit };
            let n = self.scrub_column(table, col, secrets, call, &mut [], streams)?;
            forced |= actions && n > 0;
            changed += n;
        }
        Ok(changed)
    }

    /// Which of `cols` hold a value of `passes`, as `[text, blob]`: a text
    /// cell that holds it as text, or a blob cell that holds its bytes, as
    /// the passes' `WHERE` tests. One read of the table per value, where the
    /// passes read it twice per value and column (#2051).
    ///
    /// A text pass changes only text cells, a blob pass only blob cells, and
    /// a pass over one column leaves the others. When no cell of a column
    /// and type holds a value, each of its passes changes no row, so
    /// skipping them leaves the same cells and the same changeset, rows in
    /// the same order.
    ///
    /// Only a row that holds a value runs the aggregates, which cost more
    /// than the tests. A value that is not UTF-8 has no text pass, and its
    /// text test binds NULL, which matches no cell. A probe past SQLite's
    /// limits (about 1 000 columns, or SQL over 1 MiB) is not run, and every
    /// pass runs.
    fn scrub_hits(
        &mut self,
        table: &str,
        cols: &[String],
        passes: &[(&[u8], String, bool)],
    ) -> Result<Vec<[bool; 2]>, String> {
        #[cfg(test)]
        if self.scrub_without_probe {
            return Ok(vec![[true; 2]; cols.len()]);
        }
        let mut hits = vec![[false; 2]; cols.len()];
        let probed: Vec<usize> = (0..cols.len())
            .filter(|&i| !is_subject_column(&cols[i]))
            .collect();
        if probed.is_empty() {
            return Ok(hits);
        }
        let (mut tests, mut filter) = (Vec::new(), Vec::new());
        for &i in &probed {
            let col = quote_ident(&cols[i]);
            tests.push(format!(
                "max(typeof({col}) = 'text' AND instr({col}, ?1) > 0)"
            ));
            tests.push(format!(
                "max(typeof({col}) = 'blob' AND instr({col}, ?2) > 0)"
            ));
            filter.push(format!(
                "CASE typeof({col}) WHEN 'text' THEN instr({col}, ?1) \
                 WHEN 'blob' THEN instr({col}, ?2) END > 0"
            ));
        }
        let sql = format!(
            "SELECT {} FROM {} WHERE {}",
            tests.join(", "),
            quote_ident(table),
            filter.join(" OR ")
        );
        let fits = |limit, n: usize| {
            self.conn
                .limit(limit)
                .is_ok_and(|max| usize::try_from(max).is_ok_and(|max| n <= max))
        };
        if !fits(Limit::SQLITE_LIMIT_COLUMN, tests.len())
            || !fits(Limit::SQLITE_LIMIT_EXPR_DEPTH, filter.len() + 8)
            || !fits(Limit::SQLITE_LIMIT_SQL_LENGTH, sql.len())
        {
            return Ok(vec![[true; 2]; cols.len()]);
        }
        let mut values: Vec<&[u8]> = passes.iter().map(|(value, ..)| *value).collect();
        values.sort_unstable();
        values.dedup();
        lock(&self.shared).host = true;
        let mut stmt = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
        for value in values {
            let text = std::str::from_utf8(value).map_or(Value::Null, |t| Value::Text(t.into()));
            let row: Vec<Option<bool>> = stmt
                .query_row(rusqlite::params![text, value], |r| {
                    (0..tests.len()).map(|i| r.get(i)).collect()
                })
                .map_err(|e| e.to_string())?;
            for (&i, found) in probed.iter().zip(row.chunks(2)) {
                hits[i][0] |= found[0] == Some(true);
                hits[i][1] |= found[1] == Some(true);
            }
        }
        #[cfg(test)]
        {
            self.last_scrub_fullscan_steps = self.last_scrub_fullscan_steps.saturating_add(
                u64::try_from(stmt.get_status(StatementStatus::FullscanStep)).unwrap_or(0),
            );
        }
        Ok(hits)
    }

    /// Whether a foreign key has an action other than NO ACTION or RESTRICT.
    /// [`Self::set_triggers`] leaves actions on, so the update of a pass, or
    /// the delete of a REPLACE conflict, can write other cells.
    fn foreign_key_actions(&self) -> Result<bool, String> {
        lock(&self.shared).host = true;
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_schema s, pragma_foreign_key_list(s.name) f \
                 WHERE s.type = 'table' AND (f.on_update NOT IN ('NO ACTION', 'RESTRICT') \
                 OR f.on_delete NOT IN ('NO ACTION', 'RESTRICT')))",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    fn scrub_row(
        &mut self,
        table: &str,
        key: &mut [(String, Value)],
        secrets: &[(&str, &[u8])],
        call: &[(&str, &[u8])],
    ) -> Result<u64, String> {
        let cols = self.table_columns(table)?;
        let mut changed = 0u64;
        for col in &cols {
            changed += self.scrub_column(table, col, secrets, call, key, [true; 2])?;
        }
        Ok(changed)
    }

    /// Scrubs `col` in every row, or only in the row whose primary key is
    /// `key` when that is not empty. A scrub can rewrite a text or blob key
    /// column, so each update returns the row's key and `key` takes it: the
    /// next column and the next secret still find the row (#1450).
    ///
    /// `secrets` are replaced; `call` is every value of the scrub call, which
    /// no marker may contain. A marker next to the cell's other bytes can
    /// still spell a value that has a `[` or `]`, so when one has, a cell
    /// that holds any value of the call afterwards is wiped (#1454).
    ///
    /// `_subject`, in any ASCII case, is left as it is, as pseudonymization
    /// leaves it: erasure and the per-subject split find the row by it, and
    /// a rewrite of it fails the turn as a move to another subject (#1455).
    ///
    /// `streams` says whether the text passes and the blob passes run.
    fn scrub_column(
        &mut self,
        table: &str,
        col: &str,
        secrets: &[(&str, &[u8])],
        call: &[(&str, &[u8])],
        key: &mut [(String, Value)],
        streams: [bool; 2],
    ) -> Result<u64, String> {
        if is_subject_column(col) || streams == [false; 2] {
            return Ok(0);
        }
        let names: Vec<String> = key.iter().map(|(name, _)| quote_ident(name)).collect();
        let extra_where: String = names
            .iter()
            .enumerate()
            .map(|(i, name)| format!("{name} = ?{} AND ", i + 3))
            .collect();
        let returning = if names.is_empty() {
            String::new()
        } else {
            format!(" RETURNING {}", names.join(", "))
        };
        let table = quote_ident(table);
        let col = quote_ident(col);
        let mut changed = 0u64;
        for (value, marker, wipe) in scrub_passes(secrets, call) {
            if streams[0]
                && let Ok(text) = std::str::from_utf8(value)
            {
                let assign = if wipe {
                    "?2".to_string()
                } else {
                    format!("replace({col}, ?1, ?2)")
                };
                let sql = format!(
                    "UPDATE {table} SET {col} = {assign} \
                     WHERE {extra_where}typeof({col}) = 'text' AND instr({col}, ?1) > 0{returning}"
                );
                let head = [Value::Text(text.to_owned()), Value::Text(marker.clone())];
                changed += self.exec_scrub(&sql, head, key)?;
            }
            if !streams[1] {
                continue;
            }
            // A blob needle makes instr() compare bytes. The host's replace
            // answers a blob, byte for byte. A wipe binds a blob so the cell
            // stays a blob.
            let assign = if wipe {
                "?2".to_string()
            } else {
                format!("{SCRUB_REPLACE}({col}, ?1, ?2)")
            };
            let sql = format!(
                "UPDATE {table} SET {col} = {assign} \
                 WHERE {extra_where}typeof({col}) = 'blob' AND instr({col}, ?1) > 0{returning}"
            );
            let replacement = if wipe {
                Value::Blob(marker.into_bytes())
            } else {
                Value::Text(marker)
            };
            changed += self.exec_scrub(&sql, [Value::Blob(value.to_vec()), replacement], key)?;
        }
        Ok(changed)
    }

    /// Runs one scrub update with `head` as ?1 and ?2 and `key`'s values after
    /// them. A row the update returns is the changed row's key as it is now.
    fn exec_scrub(
        &mut self,
        sql: &str,
        head: [Value; 2],
        key: &mut [(String, Value)],
    ) -> Result<u64, String> {
        lock(&self.shared).host = true;
        let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
        let params = head
            .into_iter()
            .chain(key.iter().map(|(_, value)| value.clone()));
        let mut rows = stmt
            .query(rusqlite::params_from_iter(params))
            .map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            for (i, (_, value)) in key.iter_mut().enumerate() {
                *value = row.get(i).map_err(|e| e.to_string())?;
            }
        }
        drop(rows);
        let n = self.conn.changes();
        #[cfg(test)]
        {
            self.last_scrub_fullscan_steps = self.last_scrub_fullscan_steps.saturating_add(
                u64::try_from(stmt.get_status(StatementStatus::FullscanStep)).unwrap_or(0),
            );
        }
        Ok(n)
    }

    fn user_tables(&self) -> Result<Vec<String>, String> {
        lock(&self.shared).host = true;
        user_tables(&self.conn).map_err(|e| e.to_string())
    }

    fn table_columns(&self, table: &str) -> Result<Vec<String>, String> {
        lock(&self.shared).host = true;
        self.conn
            .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
            .and_then(|mut st| st.query_map([table], |r| r.get(0))?.collect())
            .map_err(|e| e.to_string())
    }

    /// Primary key of a live row the session changed, as it is now.
    fn row_key(&self, change: &Change) -> Result<Option<Vec<(String, Value)>>, String> {
        if change.op == Op::Delete {
            return Ok(None);
        }
        let rowid_table = !self
            .has_explicit_pk(&change.table)
            .map_err(|e| e.to_string())?;
        let names = self.table_columns(&change.table)?;
        let mut key = Vec::new();
        for (index, is_pk) in change.pk.iter().enumerate() {
            if !is_pk {
                continue;
            }
            let col = if rowid_table {
                if index == 0 {
                    "rowid".to_string()
                } else {
                    names.get(index - 1).cloned().ok_or_else(|| {
                        format!("changeset column {index} of {} has no name", change.table)
                    })?
                }
            } else {
                names.get(index).cloned().ok_or_else(|| {
                    format!("changeset column {index} of {} has no name", change.table)
                })?
            };
            let Some(value) = change
                .new
                .get(index)
                .cloned()
                .flatten()
                .or_else(|| change.old.get(index).cloned().flatten())
            else {
                return Ok(None);
            };
            key.push((col, super::value_of(value)));
        }
        Ok((!key.is_empty()).then_some(key))
    }

    fn end_turn_inner(&mut self, commit: bool) -> Result<TurnSql, String> {
        if self.poisoned {
            self.session = None;
            self.ddl.clear();
            return if commit {
                Err("the turn's SQL transaction was rolled back by SQLite".into())
            } else {
                Ok(TurnSql::default())
            };
        }
        let changesets = if !commit {
            Ok(Vec::new())
        } else if self.ddl.is_empty() {
            self.capture()
        } else {
            // The session numbers columns after the DDL. Keep those lookups
            // local to capture: rollback restores the old schema even if
            // capture fails or the turn is never applied.
            let before = std::mem::take(&mut self.subject_cols);
            let captured = self.capture();
            self.subject_cols = before;
            captured
        };
        self.session = None;
        // Always roll back: the changeset (if any) is applied separately.
        self.host_batch("ROLLBACK TO kronik_turn")
            .map_err(|e| e.to_string())?;
        // Releasing the outermost savepoint commits, and the commit can need
        // the disk with nothing left to write: a full one fails it and leaves
        // the transaction open after the turn. A deferred erasure's delete
        // would run inside it and leave the queue without committing, and no
        // retry runs inside it (#1662): roll it back. Nested in an overlay,
        // the release does not commit.
        if let Err(e) = self.release_turn_savepoint() {
            if !self.conn.is_autocommit() {
                self.host_batch("ROLLBACK")
                    .map_err(|rb| format!("{e}; rollback: {rb}"))?;
            }
            return Err(e.to_string());
        }
        Ok(TurnSql {
            ddl: std::mem::take(&mut self.ddl),
            changesets: changesets?,
            vm_steps: self.steps,
        })
    }

    /// `RELEASE kronik_turn`. A test fails it as a full disk fails the
    /// commit, without running it, so the transaction stays open.
    fn release_turn_savepoint(&self) -> rusqlite::Result<()> {
        #[cfg(test)]
        {
            if FAIL_TURN_RELEASE.with(|f| f.replace(false)) {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                    Some("database or disk is full".into()),
                ));
            }
        }
        self.host_batch("RELEASE kronik_turn")
    }

    /// Captures the turn's changeset and splits it per subject.
    fn capture(&mut self) -> Result<LoggedChangesets, String> {
        let cs = match &self.session {
            Some(s) => s.changeset().map_err(|e| e.to_string())?,
            None => return Ok(Vec::new()),
        };
        if cs.is_empty() {
            return Ok(Vec::new());
        }
        let tables = ffi::tables(&cs).map_err(|e| e.to_string())?;
        // A turn with a default subject may only write tables that have a
        // `_subject` column (ADR 0005 §6, option B). A turn without a
        // subject may still write anywhere.
        if self.default_subject.is_some() {
            let mut missing = Vec::new();
            for table in &tables {
                if self
                    .subject_col(table)
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    missing.push(table.clone());
                }
            }
            if !missing.is_empty() {
                return Err(format!(
                    "subjects/table-without-subject: {} has no _subject column",
                    missing.join(", ")
                ));
            }
        }
        // Fast path: no changed table has a `_subject` column, so the whole
        // changeset belongs to the turn's default subject.
        let mut any_subject_col = false;
        for table in &tables {
            any_subject_col |= self
                .subject_col(table)
                .map_err(|e| e.to_string())?
                .is_some();
        }
        if !any_subject_col {
            return Ok(vec![(self.default_subject.clone(), cs)]);
        }
        let decoded = ffi::changes(&cs).map_err(|e| e.to_string())?;
        let mut subjects = Vec::with_capacity(decoded.len());
        for c in &decoded {
            let subject = self.subject_of(c)?;
            if subject.as_deref() == Some(kronik_proto::http::CREDENTIAL_OWNER) {
                return Err("subjects/invalid-subject: reserved credential key".into());
            }
            subjects.push(subject);
        }
        let mut next = subjects.into_iter();
        let split = ffi::split(&cs, |_c: &Change| {
            next.next()
                .ok_or_else(|| "changeset changed while splitting".to_string())
        })?;
        Ok(split.into_iter().collect())
    }

    /// Replaces text and blob cells of subject-tagged changesets. `_subject`,
    /// any ASCII case, is left as recorded: its index comes from this
    /// database after the turn's DDL, not from which cell equals the subject
    /// id. A cell that does equal the id is rewritten.
    fn rewrite_subject_changesets(
        &mut self,
        changesets: &[(Option<String>, Vec<u8>)],
        rewrite: CellRewrite<'_>,
    ) -> Result<LoggedChangesets, ApplyError> {
        let mut out = Vec::with_capacity(changesets.len());
        for (subject, cs) in changesets {
            let Some(subject) = subject else {
                out.push((None, cs.clone()));
                continue;
            };
            if cs.is_empty() {
                out.push((Some(subject.clone()), Vec::new()));
                continue;
            }
            let changes = ffi::changes(cs)?;
            let mut skip = BTreeSet::new();
            let mut seen = BTreeSet::new();
            for change in &changes {
                if !seen.insert(change.table.clone()) {
                    continue;
                }
                if let Some(index) = self.subject_col(&change.table)? {
                    skip.insert((change.table.clone(), index));
                }
            }
            let bytes = super::pseudonymize_changeset(cs, &skip, |value| rewrite(subject, value))?;
            out.push((Some(subject.clone()), bytes));
        }
        Ok(out)
    }

    /// Applies a turn's SQL (DDL, then the changesets) and advances
    /// `applied_lsn`, atomically. Subjects in `erased` are skipped: their
    /// changesets are unreadable after erasure. The rest are combined into
    /// one apply, so a foreign key that crosses subjects is checked after
    /// every change (ADR 0160). A foreign-key failure that is only that
    /// omission is kept until the subject's erasure; any other conflict
    /// rolls this savepoint back.
    pub fn apply(
        &mut self,
        t: &TurnSql,
        lsn: u64,
        erased: &BTreeSet<String>,
    ) -> Result<(), ApplyError> {
        self.apply_inner(t, lsn, erased, None)
    }

    /// [`Self::apply`] for a `--no-pii` fork. Subject-tagged changesets are
    /// pseudonymized after this turn's DDL, using this database's schema to
    /// find `_subject`.
    pub(crate) fn apply_rewriting(
        &mut self,
        t: &TurnSql,
        lsn: u64,
        erased: &BTreeSet<String>,
        rewrite: CellRewrite<'_>,
    ) -> Result<(), ApplyError> {
        self.apply_inner(t, lsn, erased, Some(rewrite))
    }

    fn apply_inner(
        &mut self,
        t: &TurnSql,
        lsn: u64,
        erased: &BTreeSet<String>,
        rewrite: Option<CellRewrite<'_>>,
    ) -> Result<(), ApplyError> {
        // A savepoint, not BEGIN: applies nest inside an isolated-replay
        // overlay transaction that is rolled back afterwards.
        let nested = !self.conn.is_autocommit();
        self.host_batch("SAVEPOINT kronik_apply")?;
        let pending = if erased.is_empty() {
            self.matching_pending(&t.changesets)
        } else {
            None
        };
        // Trigger effects are already in the changeset: applying must not
        // fire triggers again. Toggling the flag expires every prepared
        // statement, so only do it when the schema has (or may get) triggers.
        let mut toggle = false;
        let result = (|| {
            let schema_triggers = match self.has_triggers {
                Some(v) => v,
                None => {
                    let v = self.conn.query_row(
                        "SELECT count(*) > 0 FROM sqlite_schema WHERE type = 'trigger'",
                        [],
                        |r| r.get(0),
                    )?;
                    self.has_triggers = Some(v);
                    v
                }
            };
            toggle = schema_triggers || !t.ddl.is_empty();
            if toggle {
                self.set_triggers(false)?;
            }
            let result = self.replay_logged(t, lsn, erased, rewrite, pending.as_deref(), false);
            // An earlier turn may have omitted the parent. Checked only after a
            // foreign-key failure, so a clean apply does not touch the table.
            if matches!(
                result,
                Err(ApplyError::Conflict {
                    kind: rusqlite::ffi::SQLITE_CHANGESET_FOREIGN_KEY,
                    ..
                })
            ) && (!erased.is_empty() || self.has_omitted()?)
            {
                self.host_batch("ROLLBACK TO kronik_apply")?;
                self.replay_logged(t, lsn, erased, rewrite, pending.as_deref(), true)
            } else {
                result
            }
        })();
        let result = if toggle {
            Self::after_cleanup(result, self.set_triggers(true))
        } else {
            result
        };
        if !t.ddl.is_empty() {
            self.has_triggers = None;
            self.subject_cols.clear();
        }
        self.finish_apply(result, nested)?;
        if let Some(secrets) = pending {
            self.seen_secrets.extend(secrets);
            self.pending_scrub = None;
        }
        Ok(())
    }

    fn finish_apply<T>(
        &self,
        result: Result<T, ApplyError>,
        nested: bool,
    ) -> Result<T, ApplyError> {
        let result = result.and_then(|value| {
            self.host_batch("RELEASE kronik_apply")
                .map_err(|e| ApplyError::sqlite("release SQL apply", e))?;
            Ok(value)
        });
        if result.is_err() && !self.conn.is_autocommit() {
            let rollback = if nested {
                "ROLLBACK TO kronik_apply; RELEASE kronik_apply"
            } else {
                "ROLLBACK"
            };
            return Self::after_cleanup(result, self.host_batch(rollback));
        }
        result
    }

    /// DDL, then one combined apply of the changesets `erased` does not name.
    /// `keep_fk` leaves a foreign-key violation in place when every missing
    /// parent is a table an omitted erased changeset could have written.
    fn replay_logged(
        &mut self,
        t: &TurnSql,
        lsn: u64,
        erased: &BTreeSet<String>,
        rewrite: Option<CellRewrite<'_>>,
        pending: Option<&[(String, [u8; 32])]>,
        keep_fk: bool,
    ) -> Result<(), ApplyError> {
        for ddl in &t.ddl {
            self.conn
                .execute_batch(ddl)
                .map_err(|e| ApplyError::sqlite("DDL replay", e))?;
        }
        if !t.ddl.is_empty() {
            lock(&self.shared).host = true;
            ensure_subject_indexes(&self.conn)?;
            // The lookup below must see columns this DDL added.
            self.subject_cols.clear();
        }
        let rewritten = match rewrite {
            Some(rewrite) => Some(self.rewrite_subject_changesets(&t.changesets, rewrite)?),
            None => None,
        };
        let changesets = rewritten.as_deref().unwrap_or(t.changesets.as_slice());
        // One apply: the foreign-key check runs after every subject.
        // The log still holds the per-subject bytes (ADR 0160).
        let parts: Vec<&[u8]> = changesets
            .iter()
            .filter(|(subject, cs)| {
                !cs.is_empty() && !subject.as_ref().is_some_and(|s| erased.contains(s))
            })
            .map(|(_, cs)| cs.as_slice())
            .collect();
        let apply = if keep_fk {
            ffi::apply_keeping_foreign_keys
        } else {
            ffi::apply
        };
        match parts.as_slice() {
            [] => {}
            [one] => apply(&self.conn, one)?,
            many => apply(&self.conn, &ffi::combine(many)?)?,
        }
        if keep_fk {
            self.accept_omitted_fk()?;
        }
        if !erased.is_empty() {
            self.remember_omitted(erased)?;
        }
        self.conn
            .prepare_cached("UPDATE _kronik_meta SET v = ?1 WHERE k = 'applied_lsn'")?
            .execute([lsn as i64])?;
        if let Some(secrets) = pending {
            self.write_scrubbed(secrets)?;
        }
        Ok(())
    }

    fn has_omitted(&self) -> rusqlite::Result<bool> {
        let Some(table) = self.omitted_table()? else {
            return Ok(false);
        };
        self.conn
            .query_row(&format!("SELECT count(*) > 0 FROM {table}"), [], |r| {
                r.get(0)
            })
    }

    fn omitted_has(&self, subject: &str) -> rusqlite::Result<bool> {
        let Some(table) = self.omitted_table()? else {
            return Ok(false);
        };
        match self.conn.query_row(
            &format!("SELECT 1 FROM {table} WHERE subject = ?1"),
            [subject],
            |_| Ok(()),
        ) {
            Ok(()) => Ok(true),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn omitted_table(&self) -> rusqlite::Result<Option<String>> {
        let (table, exists) = host_table(&self.conn, "_kronik_omitted")?;
        Ok(exists.then_some(table))
    }

    /// Subjects whose changesets this rebuild skipped. Cleared when that
    /// subject's erasure is applied. Not part of the canonical hash.
    fn remember_omitted(&self, subjects: &BTreeSet<String>) -> rusqlite::Result<()> {
        if subjects.is_empty() {
            return Ok(());
        }
        let (table, _) = host_table(&self.conn, "_kronik_omitted")?;
        self.conn.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {table} (subject TEXT PRIMARY KEY)"
        ))?;
        let mut st = self.conn.prepare_cached(&format!(
            "INSERT OR IGNORE INTO {table} (subject) VALUES (?1)"
        ))?;
        for subject in subjects {
            st.execute([subject])?;
        }
        Ok(())
    }

    fn forget_omitted(&self, subject: &str) -> rusqlite::Result<()> {
        let Some(table) = self.omitted_table()? else {
            return Ok(());
        };
        self.conn
            .execute(
                &format!("DELETE FROM {table} WHERE subject = ?1"),
                [subject],
            )
            .map(|_n| ())
    }

    /// The omitted changeset cannot be opened, so a missing parent in a
    /// `_subject` table is the row it could have inserted. Any other
    /// violation is a conflict the omission does not explain.
    fn accept_omitted_fk(&self) -> Result<(), ApplyError> {
        let violations = foreign_key_violations(&self.conn)?;
        if violations.is_empty() {
            return Ok(());
        }
        let parents = tables_with_subject_column(&self.conn)?;
        for (_, _, parent, _) in &violations {
            if !parents.iter().any(|t| t.eq_ignore_ascii_case(parent)) {
                return Err(ApplyError::Invalid(format!(
                    "changeset apply failed: foreign key to {parent} is not an omitted erased subject's row"
                )));
            }
        }
        Ok(())
    }

    /// Erasure turn for privacy mode: physically deletes the subject's rows
    /// from every table with a `_subject` column, in any ASCII case.
    /// Recorded in the log as an operation, not as a changeset (whose old
    /// values would be the erased data itself).
    ///
    /// Tables without `_subject` are untouched here. A turn with a subject
    /// cannot write them (`subjects/table-without-subject`); rows written
    /// before that decision, and rows whose `_subject` is NULL, belong to
    /// nobody. See [`rows_without_subject_column`].
    ///
    /// While a turn of the actor has its savepoint open, the erasure waits
    /// for the turn to end and runs right after its savepoint is rolled
    /// back: run inside it, the turn's end would roll the deletes back with
    /// it, and its session would record them as the turn's own changes.
    /// Until then the database's applied LSN stays below `lsn`, so a stop
    /// in between replays the erasure. A snapshot and a state hash are not
    /// published in that window: the cut would keep the rows and then skip
    /// the record (issue #1277). A deferred delete that fails stays queued
    /// and runs again when the connection is idle (#1452).
    pub fn erase_subject(&mut self, subject: &str, lsn: u64) -> Result<u64, ApplyError> {
        let (n, checkpoint) = self.erase_subject_at(subject, lsn)?;
        if checkpoint {
            self.checkpoint_erasure();
        }
        Ok(n)
    }

    /// The deletes of [`erase_subject`] without the WAL checkpoint.
    /// `checkpoint` is true when the deletes ran and the connection is idle,
    /// so the caller can truncate the WAL after it releases the apply lock.
    pub(crate) fn erase_subject_at(
        &mut self,
        subject: &str,
        lsn: u64,
    ) -> Result<(u64, bool), ApplyError> {
        if self.session.is_some() {
            self.deferred_erasures.push((subject.to_owned(), lsn));
            return Ok((0, false));
        }
        // A failed delete survives only in this queue. A newer marker
        // would make a restart skip its record (#1757).
        self.run_deferred_erasures()?;
        self.delete_subject_at(subject, lsn)
    }

    /// A parent deleted before its child fails an immediate foreign-key
    /// check. Checks are deferred until every delete of this subject has
    /// run, then the savepoint is released only if they pass. The deferral
    /// does not outlive that savepoint, including when an outer savepoint
    /// is open. A row of another subject that references a row this would
    /// delete is refused before any delete: `ON DELETE CASCADE` or
    /// `SET NULL` would change that row, and turning foreign keys off would
    /// leave it dangling. An action that fails on a child row of this subject
    /// runs again once that child is deleted ([`delete_subject_rows`]).
    fn delete_subject_at(&mut self, subject: &str, lsn: u64) -> Result<(u64, bool), ApplyError> {
        self.set_triggers(false)?;
        let result = (|| {
            lock(&self.shared).host = true;
            if let Some(why) = other_subject_reference(&self.conn, subject)? {
                return Err(ApplyError::Blocked(why));
            }
            let tables = tables_with_subject_column(&self.conn)?;
            let nested = !self.conn.is_autocommit();
            self.host_batch("SAVEPOINT kronik_apply")?;
            let deleted = (|| {
                // Deferred until this erasure's deletes finish. The close turns it off.
                self.conn.pragma_update(None, "defer_foreign_keys", "ON")?;
                // Nested RELEASE does not check; a violation already present is not this erasure's.
                let before = foreign_key_violations(&self.conn)?;
                lock(&self.shared).erasing = true;
                let deleted = delete_subject_rows(&self.conn, &tables, subject);
                lock(&self.shared).erasing = false;
                let mut n = deleted?;
                n += rows_without_subject_column(&self.conn, subject)?;
                self.conn.execute(
                    "UPDATE _kronik_meta SET v = max(v, ?1) WHERE k = 'applied_lsn'",
                    [lsn as i64],
                )?;
                if foreign_key_violations(&self.conn)?
                    .difference(&before)
                    .next()
                    .is_some()
                {
                    return Err(ApplyError::Blocked("FOREIGN KEY constraint failed".into()));
                }
                // A parent this rebuild never wrote, because its changeset
                // was erased. The child has to be gone once no other omitted
                // subject is left: until that one's erasure, later in the
                // log, the missing parent can be its row (#1453).
                let omitted = self.omitted_has(subject)?;
                self.forget_omitted(subject)?;
                if omitted
                    && !self.has_omitted()?
                    && !foreign_key_violations(&self.conn)?.is_empty()
                {
                    return Err(ApplyError::Invalid(format!(
                        "foreign key still fails after omitting the erased changeset of {subject}"
                    )));
                }
                Ok(n)
            })();
            let closed = self.finish_apply(deleted, nested);
            // Clear after the close. An inner RELEASE does not, and turning the
            // pragma off zeroes the counters the outermost commit checks.
            let off = self.conn.pragma_update(None, "defer_foreign_keys", "OFF");
            let n = Self::after_cleanup(closed, off)?;
            Ok((n, self.conn.is_autocommit()))
        })();
        Self::after_cleanup(result, self.set_triggers(true))
    }

    /// Why erasing `subject` would change or dangle a row that is not
    /// theirs. `None` when every referencing row is also theirs.
    ///
    /// While a turn has its savepoint open, the connection shows the turn's
    /// changes, and the erasure's deletes run on the rows without them, right
    /// after the turn's end rolls them back. So a change of the turn that may
    /// hide a reference blocks too, until the turn ends.
    pub(crate) fn erasure_blocked_by(&self, subject: &str) -> Result<Option<String>, ApplyError> {
        lock(&self.shared).host = true;
        if let Some(why) = other_subject_reference(&self.conn, subject)? {
            return Ok(Some(why));
        }
        match &self.session {
            Some(session) if !self.poisoned => {
                let cs = session.changeset()?;
                let changes = ffi::changes(&cs)?;
                hidden_reference(&self.conn, subject, &changes, &self.ddl)
            }
            _ => Ok(None),
        }
    }

    /// Why [`SqlActor::apply`] of `t` would fail on the database as it is.
    /// Changes nothing. Not while a turn has its savepoint open.
    pub(crate) fn apply_error(&mut self, t: &TurnSql) -> Result<Option<String>, ApplyError> {
        self.host_batch("SAVEPOINT kronik_try")?;
        // A scan that the apply would confirm is confirmed by the real one.
        let pending = self.pending_scrub.take();
        let tried = self.apply(t, 0, &BTreeSet::new());
        self.pending_scrub = pending;
        let undone = if self.conn.is_autocommit() {
            Ok(())
        } else {
            self.host_batch("ROLLBACK TO kronik_try; RELEASE kronik_try")
        };
        self.subject_cols.clear();
        self.has_triggers = None;
        let result = match tried {
            Err(e) if e.is_storage() => Err(e),
            other => Ok(other.err().map(|e| e.to_string())),
        };
        Self::after_cleanup(result, undone)
    }

    /// H11: truncate the WAL after an erasure. A caller that holds the apply
    /// lock must call this after releasing it. If a turn has the connection,
    /// the checkpoint waits for [`SqlActor::end_turn`].
    pub(crate) fn checkpoint_erasure(&mut self) {
        if !self.conn.is_autocommit() {
            self.erasure_checkpoint = true;
            return;
        }
        self.erasure_checkpoint = false;
        #[cfg(test)]
        {
            assert!(
                !crate::apply_lock_held(),
                "actor WAL checkpoint ran under the apply lock"
            );
            crate::ACTOR_ERASURE_CHECKPOINTS.with(|c| c.set(c.get() + 1));
        }
        // The WAL still holds the pages from before the deletes (H11).
        crate::db::checkpoint_truncate(&self.conn, "actor database");
    }

    fn checkpoint_pending_erasure(&mut self) {
        if self.erasure_checkpoint {
            self.checkpoint_erasure();
        }
    }

    /// Whether a guest table has no `_subject` column (any ASCII case). A
    /// subject's erasure leaves such a table's rows, which a turn with a
    /// subject could write before ADR 0005 §6 option B refused it.
    pub fn has_table_without_subject(&self) -> Result<bool, String> {
        lock(&self.shared).host = true;
        let guest = not_internal("m.name");
        let sql = format!(
            "SELECT count(*) > 0 FROM sqlite_schema m WHERE m.type = 'table' \
             AND {guest} \
             AND NOT EXISTS (SELECT 1 FROM pragma_table_info(m.name) c WHERE {SUBJECT_COL_EQ})"
        );
        self.conn
            .query_row(&sql, [], |r| r.get(0))
            .map_err(|e| e.to_string())
    }

    /// Replaces text and blob cells of rows tagged with `_subject` (any
    /// ASCII case of that name). Integer and real values, and the subject
    /// column itself, are left as they are. A `--no-pii` fork does this to a
    /// snapshot it continues, with the same function it uses on changesets,
    /// so a later UPDATE still matches and the guest cannot read the plaintext.
    pub fn pseudonymize_subject_cells(
        &mut self,
        mut rewrite: impl FnMut(&str, &[u8]) -> Vec<u8>,
    ) -> Result<(), String> {
        lock(&self.shared).host = true;
        let tables = tables_with_subject_column(&self.conn).map_err(|e| e.to_string())?;
        if tables.is_empty() {
            return Ok(());
        }
        use rusqlite::config::DbConfig;
        self.conn
            .set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)
            .map_err(|e| e.to_string())?;
        self.conn
            .pragma_update(None, "foreign_keys", "OFF")
            .map_err(|e| e.to_string())?;
        self.host_batch("SAVEPOINT kronik_pii")
            .map_err(|e| e.to_string())?;
        let result = (|| {
            for table in &tables {
                rewrite_subject_table(&self.conn, table, &mut rewrite)?;
            }
            Ok(())
        })();
        let _ = self
            .conn
            .set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true);
        let _ = self.conn.pragma_update(None, "foreign_keys", "ON");
        let end = if result.is_ok() {
            "RELEASE kronik_pii"
        } else {
            "ROLLBACK TO kronik_pii; RELEASE kronik_pii"
        };
        self.host_batch(end).map_err(|e| e.to_string())?;
        result
    }

    /// Sets the turn's default subject for the following statements (the
    /// guest called `privacy.set-subject`). Rows of tables without
    /// `_subject` are attributed to the subject at the end of the turn.
    pub fn set_subject(&mut self, subject: Option<&str>) {
        if self.default_subject.as_deref() != subject {
            self.default_subject = subject.map(str::to_owned);
            lock(&self.shared).subject = self.default_subject.clone();
        }
    }

    /// Canonical hash: schema plus every row in primary-key order (rowid
    /// order, rowid included, for tables without one), type-tagged.
    pub fn canonical_hash(&self) -> rusqlite::Result<String> {
        canonical_hash(&self.conn, &self.shared)
    }

    /// Starts an overlay on this database (isolated replay).
    pub fn overlay_begin(&mut self) -> Result<(), String> {
        self.host_batch("SAVEPOINT kronik_overlay")
            .map_err(|e| e.to_string())
    }

    /// Discards everything since `overlay_begin`.
    pub fn overlay_rollback(&mut self) -> Result<(), String> {
        self.abort_turn();
        self.host_batch("ROLLBACK TO kronik_overlay; RELEASE kronik_overlay")
            .map_err(|e| e.to_string())?;
        self.subject_cols.clear();
        self.has_triggers = None;
        Ok(())
    }

    /// Rolls back a turn in progress, as closing the connection would (the
    /// simulator's crash of a node whose databases outlive it).
    pub fn abort_turn(&mut self) {
        if self.session.take().is_some() || !self.conn.is_autocommit() {
            let _ = self.host_batch("ROLLBACK TO kronik_turn; RELEASE kronik_turn");
        }
        self.ddl.clear();
        self.poisoned = false;
        // A failure leaves the applied LSN below the erasure's: the next
        // start replays it.
        let _ = self.run_deferred_erasures();
        self.checkpoint_pending_erasure();
    }

    /// Every user table's rows in canonical order: primary-key order, or
    /// rowid order with the rowid as first column (behavior diffs).
    pub fn canonical_rows(&self) -> rusqlite::Result<Vec<TableRows>> {
        lock(&self.shared).host = true;
        let names: Vec<String> = user_tables(&self.conn)?;
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let cols: Vec<(String, i64)> = self
                .conn
                .prepare("SELECT name, pk FROM pragma_table_info(?1) ORDER BY cid")?
                .query_map([&name], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut pk: Vec<(i64, usize)> = cols
                .iter()
                .enumerate()
                .filter(|(_, (_, p))| *p > 0)
                .map(|(i, (_, p))| (*p, i))
                .collect();
            pk.sort();
            let quoted = quote_ident(&name);
            let (columns, pk, select): (Vec<String>, Vec<usize>, String) = if pk.is_empty() {
                let mut c = vec!["rowid".to_string()];
                c.extend(cols.iter().map(|(n, _)| n.clone()));
                (
                    c,
                    vec![0],
                    format!("SELECT rowid, * FROM {quoted} ORDER BY rowid"),
                )
            } else {
                let order = pk
                    .iter()
                    .map(|(_, i)| quote_ident(&cols[*i].0))
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    cols.iter().map(|(n, _)| n.clone()).collect(),
                    pk.iter().map(|(_, i)| *i).collect(),
                    format!("SELECT * FROM {quoted} ORDER BY {order}"),
                )
            };
            let mut st = self.conn.prepare(&select)?;
            let n = st.column_count();
            let rows = st
                .query_map([], |r| {
                    (0..n)
                        .map(|i| r.get::<_, Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out.push(TableRows {
                name,
                columns,
                pk,
                rows,
            });
        }
        Ok(out)
    }

    /// User tables and their row counts (for `actors inspect`).
    pub fn table_rows(&self) -> rusqlite::Result<Vec<(String, u64)>> {
        lock(&self.shared).host = true;
        let names: Vec<String> = user_tables(&self.conn)?;
        let mut out = Vec::with_capacity(names.len());
        for n in names {
            let rows: i64 = self.conn.query_row(
                &format!("SELECT count(*) FROM {}", quote_ident(&n)),
                [],
                |r| r.get(0),
            )?;
            out.push((n, rows as u64));
        }
        Ok(out)
    }

    pub fn set_host(&self) {
        lock(&self.shared).host = true;
    }

    pub(crate) fn has_session(&self) -> bool {
        self.session.is_some()
    }
    pub(crate) fn bind_sql_cut(&mut self, cut: Arc<crate::SqlCut>) {
        if self.sql_cut.is_none() {
            self.sql_cut = Some(cut);
        }
    }

    /// An erasure is queued for the open turn and has not been applied.
    pub(crate) fn erasure_deferred(&self) -> bool {
        !self.deferred_erasures.is_empty()
    }

    /// A queued erasure that no turn or overlay holds: its delete ran and
    /// failed, and waits for a retry ([`SqlActor::retry_deferred_erasures`]).
    pub(crate) fn erasure_failed(&self) -> bool {
        self.erasure_deferred() && self.session.is_none() && self.conn.is_autocommit()
    }

    /// A delete of `subject` is queued and has not committed.
    pub(crate) fn erasure_queued(&self, subject: &str) -> bool {
        self.deferred_erasures.iter().any(|(s, _)| s == subject)
    }

    /// Distinct non-empty `_subject` values. One scan on open, for databases
    /// written before the actor-subject index existed (#196).
    pub(crate) fn distinct_subjects(&mut self) -> Result<Vec<String>, String> {
        lock(&self.shared).host = true;
        let mut out = BTreeSet::new();
        for table in tables_with_subject_column(&self.conn).map_err(|e| e.to_string())? {
            let sql = format!(
                "SELECT DISTINCT _subject FROM {} WHERE _subject IS NOT NULL",
                quote_ident(&table)
            );
            let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = st
                .query_map([], |r| r.get::<_, Value>(0))
                .map_err(|e| e.to_string())?;
            for row in rows {
                let value = row.map_err(|e| e.to_string())?;
                let subject = stored_subject(&value)?;
                if !subject.is_empty() {
                    out.insert(subject.to_owned());
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Forgets cached schema facts after the database bytes were replaced.
    /// Which secrets were scanned is the `_kronik_scrubbed` table now
    /// connected, not the set from the database just discarded (#1284). A
    /// failed read clears that set: a retry that skips the copy must not
    /// keep the old scans. An erasure still queued for the old bytes is
    /// dropped: run on the new ones, it would lower their applied LSN (#1452).
    pub fn reset_caches(&mut self) -> rusqlite::Result<()> {
        let seen = load_scrubbed(&self.conn);
        self.subject_cols.clear();
        self.has_triggers = None;
        self.pending_scrub = None;
        self.deferred_erasures.clear();
        self.seen_secrets = match &seen {
            Ok(ids) => ids.clone(),
            Err(_) => HashSet::new(),
        };
        seen.map(|_| ())
    }

    /// `(ids already scanned, whether a scan is waiting to be applied)`.
    #[cfg(test)]
    pub(crate) fn scrub_memory(&self) -> (Vec<(String, [u8; 32])>, bool) {
        let mut ids: Vec<_> = self.seen_secrets.iter().cloned().collect();
        ids.sort();
        (ids, self.pending_scrub.is_some())
    }
}

/// One table's rows in canonical order.
#[derive(Debug, Clone, PartialEq)]
pub struct TableRows {
    pub name: String,
    pub columns: Vec<String>,
    /// Indices of the primary-key columns (the rowid for tables without
    /// one).
    pub pk: Vec<usize>,
    pub rows: Vec<Vec<Value>>,
}

/// A stored, non-NULL tag. Older writers admitted a blob of the id's
/// UTF-8 bytes. Index and mask those rows under the same id as text rows.
fn stored_subject(value: &Value) -> Result<&str, String> {
    match value {
        Value::Text(s) => Ok(s),
        Value::Blob(b) => std::str::from_utf8(b).map_err(|e| format!("invalid _subject: {e}")),
        _ => Err("invalid _subject storage class".into()),
    }
}

pub(super) fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Rewrites text and blob cells of one `_subject` table. The row is matched
/// by rowid, or by its primary key when the table has none.
fn rewrite_subject_table(
    conn: &Connection,
    table: &str,
    rewrite: &mut impl FnMut(&str, &[u8]) -> Vec<u8>,
) -> Result<(), String> {
    let cols: Vec<(String, i64)> = conn
        .prepare("SELECT name, pk FROM pragma_table_info(?1) ORDER BY cid")
        .and_then(|mut st| {
            st.query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect()
        })
        .map_err(|e| e.to_string())?;
    let subject_at = cols
        .iter()
        .position(|(name, _)| is_subject_column(name))
        .ok_or_else(|| format!("{table} has no _subject column"))?;
    let without_rowid: bool = conn
        .query_row(
            "SELECT sql LIKE '%WITHOUT ROWID%' FROM sqlite_schema WHERE name = ?1",
            [table],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let quoted = quote_ident(table);
    let select = if without_rowid {
        format!("SELECT * FROM {quoted} WHERE _subject IS NOT NULL")
    } else {
        format!("SELECT rowid, * FROM {quoted} WHERE _subject IS NOT NULL")
    };
    let mut st = conn.prepare(&select).map_err(|e| e.to_string())?;
    let n = st.column_count();
    let rows = st
        .query_map([], |r| {
            (0..n)
                .map(|i| r.get::<_, Value>(i))
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    drop(st);
    let data_at = usize::from(!without_rowid);
    for row in rows {
        let tag = row
            .get(data_at + subject_at)
            .ok_or_else(|| format!("missing _subject in {table}"))?;
        let subject = stored_subject(tag)?;
        let mut sets = Vec::new();
        let mut params: Vec<Value> = Vec::new();
        for (i, (name, _)) in cols.iter().enumerate() {
            if i == subject_at {
                continue;
            }
            let Some(value) = row.get(data_at + i) else {
                continue;
            };
            let rewritten = match value {
                Value::Text(text) => {
                    let bytes = rewrite(subject, text.as_bytes());
                    if bytes.as_slice() == text.as_bytes() {
                        continue;
                    }
                    match String::from_utf8(bytes) {
                        Ok(text) => Value::Text(text),
                        Err(err) => {
                            Value::Text(String::from_utf8_lossy(err.as_bytes()).into_owned())
                        }
                    }
                }
                Value::Blob(bytes) => {
                    let next = rewrite(subject, bytes);
                    if next == *bytes {
                        continue;
                    }
                    Value::Blob(next)
                }
                _ => continue,
            };
            sets.push(format!("{} = ?{}", quote_ident(name), params.len() + 1));
            params.push(rewritten);
        }
        if sets.is_empty() {
            continue;
        }
        let where_sql = if without_rowid {
            let mut pk: Vec<(i64, &str)> = cols
                .iter()
                .filter(|(_, pk)| *pk > 0)
                .map(|(name, pk)| (*pk, name.as_str()))
                .collect();
            pk.sort_by_key(|(n, _)| *n);
            if pk.is_empty() {
                return Err(format!("{table} has no primary key to rewrite"));
            }
            let mut parts = Vec::new();
            for (_, name) in pk {
                let idx = cols.iter().position(|(n, _)| n == name).unwrap_or(0);
                parts.push(format!("{} = ?{}", quote_ident(name), params.len() + 1));
                params.push(row.get(data_at + idx).cloned().unwrap_or(Value::Null));
            }
            parts.join(" AND ")
        } else {
            let rowid = row.first().cloned().unwrap_or(Value::Null);
            params.push(rowid);
            format!("rowid = ?{}", params.len())
        };
        conn.execute(
            &format!("UPDATE {quoted} SET {} WHERE {where_sql}", sets.join(", ")),
            rusqlite::params_from_iter(params.iter()),
        )
        .map_err(|e| format!("pseudonymize {table}: {e}"))?;
    }
    Ok(())
}

impl SqlActor {
    /// The subject a change belongs to: the row's `_subject` value when the
    /// table has that column, otherwise the turn's default subject. An
    /// UPDATE record carries only changed columns, so the (unchanged)
    /// `_subject` of an updated row is read from the database by key.
    fn subject_of(&mut self, c: &Change) -> Result<Option<String>, String> {
        let Some(i) = self.subject_col(&c.table).map_err(|e| e.to_string())? else {
            return Ok(self.default_subject.clone());
        };
        match c.op {
            Op::Insert | Op::Delete => {
                let image = if c.op == Op::Insert { &c.new } else { &c.old };
                let invalid = || {
                    format!(
                        "subjects/invalid-subject: _subject in {} must be UTF-8 text or NULL",
                        c.table
                    )
                };
                match image.get(i).and_then(Option::as_ref) {
                    Some(Val::Null) => Ok(None),
                    Some(Val::Text(bytes)) => std::str::from_utf8(bytes)
                        .map(|s| Some(s.to_owned()))
                        .map_err(|_| invalid()),
                    _ => Err(invalid()),
                }
            }
            Op::Update => {
                // A REPLACE, or a DELETE and INSERT of the same key, is
                // recorded as one UPDATE whose old values are one subject's
                // and new values another's: no changeset may hold both.
                if c.new.get(i).cloned().flatten().is_some() {
                    return Err(format!(
                        "subjects/move-detected: a change to {} moves a row to another \
                         _subject; delete the row in one turn and insert it in a later one",
                        c.table
                    ));
                }
                let rowid_table = !self.has_explicit_pk(&c.table).map_err(|e| e.to_string())?;
                let names: Vec<String> = self
                    .conn
                    .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
                    .and_then(|mut st| st.query_map([&c.table], |r| r.get(0))?.collect())
                    .map_err(|e| e.to_string())?;
                let mut conds = Vec::new();
                let mut params = Vec::new();
                for (k, is_pk) in c.pk.iter().enumerate() {
                    if !is_pk {
                        continue;
                    }
                    let col = if rowid_table {
                        if k == 0 {
                            "rowid".to_string()
                        } else {
                            names[k - 1].clone()
                        }
                    } else {
                        names[k].clone()
                    };
                    conds.push(format!("{} = ?{}", quote_ident(&col), params.len() + 1));
                    params.push(
                        c.old
                            .get(k)
                            .cloned()
                            .flatten()
                            .map(super::value_of)
                            .unwrap_or(Value::Null),
                    );
                }
                let sql = format!(
                    "SELECT _subject FROM {} WHERE {}",
                    quote_ident(&c.table),
                    conds.join(" AND ")
                );
                lock(&self.shared).host = true;
                let v: Option<String> = self
                    .conn
                    .query_row(&sql, rusqlite::params_from_iter(params.iter()), |r| {
                        r.get(0)
                    })
                    .map_err(|e| format!("subject lookup in {}: {e}", c.table))?;
                Ok(v)
            }
        }
    }
}

fn canonical_hash(conn: &Connection, shared: &Mutex<Shared>) -> rusqlite::Result<String> {
    lock(shared).host = true;
    canonical_hash_raw(conn)
}

pub fn canonical_hash_raw(conn: &Connection) -> rusqlite::Result<String> {
    let mut h = blake3::Hasher::new();
    let guest = not_internal("name");
    let mut st = conn.prepare(&format!(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema \
         WHERE {guest} ORDER BY type, name",
    ))?;
    let schema: Vec<(String, String, String, Option<String>)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (ty, name, tbl, sql) in &schema {
        h.update(
            format!(
                "schema|{ty}|{name}|{tbl}|{}\n",
                sql.as_deref().unwrap_or("")
            )
            .as_bytes(),
        );
    }
    for (ty, name, _, _) in &schema {
        if ty != "table" {
            continue;
        }
        let mut pk: Vec<(i64, String)> = conn
            .prepare("SELECT pk, name FROM pragma_table_info(?1) WHERE pk > 0")?
            .query_map([name], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        pk.sort();
        let without_rowid: bool = conn.query_row(
            "SELECT sql LIKE '%WITHOUT ROWID%' FROM sqlite_schema WHERE name = ?1",
            [name],
            |r| r.get(0),
        )?;
        let (select, order) = if pk.is_empty() {
            (
                format!("SELECT rowid, * FROM {}", quote_ident(name)),
                "rowid".to_string(),
            )
        } else {
            let o = pk
                .iter()
                .map(|(_, c)| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            (format!("SELECT * FROM {}", quote_ident(name)), o)
        };
        let _ = without_rowid;
        let mut st = conn.prepare(&format!("{select} ORDER BY {order}"))?;
        let n = st.column_count();
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            h.update(format!("row|{name}|").as_bytes());
            for i in 0..n {
                match row.get_ref(i)? {
                    ValueRef::Null => h.update(b"N;"),
                    ValueRef::Integer(v) => h.update(format!("I{v};").as_bytes()),
                    ValueRef::Real(v) => h.update(format!("R{:016x};", v.to_bits()).as_bytes()),
                    ValueRef::Text(t) => {
                        h.update(format!("T{}:", t.len()).as_bytes());
                        h.update(t)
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
    Ok(format!("b3:{}", &h.finalize().to_hex()[..16]))
}

/// Match both storage classes without casting the indexed column (#1759).
/// Erasure, snapshot checks and foreign-key preflight must agree.
const SUBJECT_IDS: &str = "(?1, CAST(?1 AS BLOB))";

/// The statement [`SqlActor::erase_subject_at`] runs. Tests explain it.
pub(crate) fn subject_delete_sql(table: &str) -> String {
    format!(
        "DELETE FROM {} WHERE _subject IN {SUBJECT_IDS}",
        quote_ident(table)
    )
}

/// Deletes `subject`'s rows from every table in `tables`. A delete that fails
/// a constraint runs again after the others: an `ON DELETE SET NULL` or
/// `SET DEFAULT` that reaches a child row of the same subject fails only
/// while that row is still there, and table names are not a
/// foreign-key order (#1451). Such a failure is not a corrupt database:
/// one that no order avoids is returned as a constraint.
///
/// ponytail: tables are reordered, rows are not. A cycle of such actions,
/// or one between rows of one table, still fails; delete row by row if a
/// real schema needs it.
fn delete_subject_rows(
    conn: &Connection,
    tables: &[String],
    subject: &str,
) -> rusqlite::Result<u64> {
    let mut n = 0u64;
    let mut pending: Vec<&String> = tables.iter().collect();
    loop {
        let mut failed = Vec::new();
        let mut why = None;
        for &t in &pending {
            match conn.execute(&subject_delete_sql(t), [subject]) {
                Ok(k) => n += k as u64,
                // `ON CONFLICT ROLLBACK` ends the transaction: nothing left to retry in.
                Err(e)
                    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation)
                        && !conn.is_autocommit() =>
                {
                    why.get_or_insert(e);
                    failed.push(t);
                }
                Err(e) => return Err(e),
            }
        }
        match why {
            None => return Ok(n),
            Some(why) if failed.len() == pending.len() => return Err(why),
            Some(_) => pending = failed,
        }
    }
}

/// Index `_subject` so that delete is a search (#196). A guest index that
/// already leads with the column is enough. The name starts with `_kronik`,
/// so it stays out of the canonical hash.
fn ensure_subject_indexes(conn: &Connection) -> rusqlite::Result<()> {
    for table in tables_with_subject_column(conn)? {
        if subject_indexed(conn, &table)? {
            continue;
        }
        let name = subject_index_name(&table);
        conn.execute(
            &format!(
                "CREATE INDEX IF NOT EXISTS {} ON {}(_subject)",
                quote_ident(&name),
                quote_ident(&table)
            ),
            [],
        )?;
    }
    Ok(())
}

fn subject_indexed(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*) > 0 FROM pragma_index_list(?1) i, pragma_index_info(i.name) c \
         WHERE c.seqno = 0 AND c.name = '_subject' COLLATE NOCASE",
        [table],
        |r| r.get(0),
    )
}

fn subject_index_name(table: &str) -> String {
    let hash = blake3::hash(table.as_bytes());
    format!("_kronik_subject_{}", &hash.to_hex()[..16])
}

fn tables_with_subject_column(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let guest = not_internal("m.name");
    let sql = format!(
        "SELECT m.name FROM sqlite_schema m, pragma_table_info(m.name) c \
         WHERE m.type = 'table' AND {SUBJECT_COL_EQ} \
         AND {guest} ORDER BY m.name"
    );
    let mut st = conn.prepare(&sql)?;
    st.query_map([], |r| r.get(0))?.collect()
}

/// Whether `conn` still has a row of `subject` in a table with `_subject`.
pub(crate) fn connection_holds_subject(conn: &Connection, subject: &str) -> rusqlite::Result<bool> {
    for table in tables_with_subject_column(conn)? {
        if has_rows_of(conn, &table, subject)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Rows in tables without a `_subject` column. A turn with a default
/// subject may not write those tables (`subjects/table-without-subject`),
/// so this stays a no-op: there is no owner to delete. Rows written before
/// that decision, and rows whose `_subject` is NULL, belong to nobody and
/// survive erasure. Erasure of rows that have a `_subject` value is the
/// `DELETE` in [`SqlActor::erase_subject`], not this function.
fn rows_without_subject_column(_conn: &Connection, _subject: &str) -> rusqlite::Result<u64> {
    Ok(0)
}

type FkViolation = (String, Option<i64>, String, i64);

fn foreign_key_violations(conn: &Connection) -> rusqlite::Result<BTreeSet<FkViolation>> {
    let mut st =
        conn.prepare("SELECT \"table\", rowid, parent, fkid FROM pragma_foreign_key_check")?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect()
}

struct ForeignKey {
    parent: String,
    pairs: Vec<(String, String)>,
}

fn foreign_keys(conn: &Connection, child: &str) -> Result<Vec<ForeignKey>, ApplyError> {
    let mut st = conn.prepare(
        "SELECT id, \"table\", \"from\", \"to\" FROM pragma_foreign_key_list(?1) \
             ORDER BY id, seq",
    )?;
    let rows = st
        .query_map([child], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    let mut start = 0;
    while start < rows.len() {
        let id = rows[start].0;
        let mut end = start + 1;
        while end < rows.len() && rows[end].0 == id {
            end += 1;
        }
        let parent = rows[start].1.clone();
        let pairs = rows[start..end]
            .iter()
            .map(|(_, _, from, to)| (from.clone(), to.clone()))
            .collect();
        out.push(ForeignKey {
            parent: parent.clone(),
            pairs: resolve_parent_columns(conn, &parent, pairs)?,
        });
        start = end;
    }
    Ok(out)
}

/// `REFERENCES parent` stores a NULL parent column: the primary key, or rowid.
fn resolve_parent_columns(
    conn: &Connection,
    parent: &str,
    pairs: Vec<(String, Option<String>)>,
) -> Result<Vec<(String, String)>, ApplyError> {
    let keys = if pairs.iter().all(|(_, to)| to.is_some()) {
        Vec::new()
    } else {
        parent_key_columns(conn, parent)?
    };
    pairs
        .into_iter()
        .enumerate()
        .map(|(i, (from, to))| {
            let to = match to {
                Some(to) => to,
                None => keys.get(i).cloned().ok_or_else(|| {
                    ApplyError::Invalid(format!("foreign key to {parent} has no parent column {i}"))
                })?,
            };
            Ok((from, to))
        })
        .collect()
}

fn parent_key_columns(conn: &Connection, parent: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = conn.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")?;
    let cols = st
        .query_map([parent], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    if cols.is_empty() {
        Ok(vec!["rowid".into()])
    } else {
        Ok(cols)
    }
}

fn user_tables(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let guest = not_internal("name");
    let mut st = conn.prepare(&format!(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND {guest} ORDER BY name",
    ))?;
    st.query_map([], |r| r.get(0))?.collect()
}

/// A row that is not `subject` references a row of `subject` that erasure
/// would delete. That includes a table with no `_subject` column: its rows
/// belong to nobody and are not deleted.
fn other_subject_reference(conn: &Connection, subject: &str) -> Result<Option<String>, ApplyError> {
    let parents = tables_with_subject_column(conn)?;
    if parents.is_empty() {
        return Ok(None);
    }
    let has = |name: &str| parents.iter().any(|t| t.eq_ignore_ascii_case(name));
    for child in user_tables(conn)? {
        let child_has_subject = has(&child);
        for fk in foreign_keys(conn, &child)? {
            if !has(&fk.parent) || fk.pairs.is_empty() {
                continue;
            }
            if references_other(conn, subject, &child, child_has_subject, &fk)? {
                return Ok(Some(format!(
                    "a row that is not {subject} in {child} references {} of {subject}",
                    fk.parent
                )));
            }
        }
    }
    Ok(None)
}

/// Why the changes of an open turn may hide a reference of
/// [`other_subject_reference`]: the connection shows the database with them,
/// and the turn's end rolls them back.
///
/// ponytail: it does not look at which row is referenced, so a change of an
/// unrelated row blocks as well, as long as the turn runs. Compare the old
/// key values if that refuses too many erasures.
fn hidden_reference(
    conn: &Connection,
    subject: &str,
    changes: &[Change],
    ddl: &[String],
) -> Result<Option<String>, ApplyError> {
    let hides = |s: &String| match first_keyword(s).to_ascii_uppercase().as_str() {
        "DROP" => true,
        "ALTER" => {
            let s = s.to_ascii_uppercase();
            s.contains("DROP") || s.contains("RENAME")
        }
        _ => false,
    };
    if ddl.iter().any(hides) {
        return Ok(Some(
            "a turn that is running drops or renames a part of the schema; erase again when \
             the turn has ended"
                .into(),
        ));
    }
    let parents = tables_with_subject_column(conn)?;
    for child in user_tables(conn)? {
        for fk in foreign_keys(conn, &child)? {
            if !parents.iter().any(|t| t.eq_ignore_ascii_case(&fk.parent)) {
                continue;
            }
            let (from, to): (Vec<String>, Vec<String>) = fk.pairs.into_iter().unzip();
            let theirs = |old: Option<&[u8]>| old.is_none_or(|s| s == subject.as_bytes());
            let others = |old: Option<&[u8]>| old.is_none_or(|s| s != subject.as_bytes());
            let changed = if key_changes(conn, changes, &fk.parent, &to, theirs)? {
                &fk.parent
            } else if key_changes(conn, changes, &child, &from, others)?
                && has_rows_of(conn, &fk.parent, subject)?
            {
                &child
            } else {
                continue;
            };
            return Ok(Some(format!(
                "a turn that is running changes rows of {changed}, and {child} references {}; \
                 erase again when the turn has ended",
                fk.parent
            )));
        }
    }
    Ok(None)
}

/// Whether a change deletes a row of `table`, or changes one of the columns
/// `key` or the row's subject, of a row whose subject before was one that
/// `of` accepts (`None`: the change does not say).
fn key_changes(
    conn: &Connection,
    changes: &[Change],
    table: &str,
    key: &[String],
    of: impl Fn(Option<&[u8]>) -> bool,
) -> rusqlite::Result<bool> {
    let mut changes = changes
        .iter()
        .filter(|c| c.op != Op::Insert && c.table.eq_ignore_ascii_case(table))
        .peekable();
    if changes.peek().is_none() {
        return Ok(false);
    }
    let names: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?
        .query_map([table], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(changes.any(|c| {
        // A changeset of a table without a key has the rowid first.
        let first = c.old.len().saturating_sub(names.len());
        let column = |i: usize| first + i;
        let before = names
            .iter()
            .position(|n| is_subject_column(n))
            .and_then(|i| c.old.get(column(i))?.as_ref())
            .map(|v| match v {
                Val::Text(b) | Val::Blob(b) => b.as_slice(),
                _ => &[],
            });
        // An update has new values of the columns it changes only.
        let changed = c.op == Op::Delete
            || names.iter().enumerate().any(|(i, n)| {
                c.new.get(column(i)).is_some_and(Option::is_some)
                    && (is_subject_column(n) || key.iter().any(|k| k.eq_ignore_ascii_case(n)))
            });
        changed && of(before)
    }))
}

fn has_rows_of(conn: &Connection, table: &str, subject: &str) -> rusqlite::Result<bool> {
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM {} WHERE _subject IN {SUBJECT_IDS})",
        quote_ident(table)
    );
    conn.query_row(&sql, [subject], |r| r.get(0))
}

fn references_other(
    conn: &Connection,
    subject: &str,
    child: &str,
    child_has_subject: bool,
    fk: &ForeignKey,
) -> rusqlite::Result<bool> {
    let on = fk
        .pairs
        .iter()
        .map(|(from, to)| format!("c.{} = p.{}", quote_ident(from), quote_ident(to)))
        .collect::<Vec<_>>()
        .join(" AND ");
    let child_filter = if child_has_subject {
        format!(" AND (c._subject IS NULL OR c._subject NOT IN {SUBJECT_IDS})")
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT 1 FROM {} AS c JOIN {} AS p ON {on} \
         WHERE p._subject IN {SUBJECT_IDS}{child_filter} LIMIT 1",
        quote_ident(child),
        quote_ident(&fk.parent)
    );
    match conn.query_row(&sql, [subject], |_| Ok(())) {
        Ok(()) => Ok(true),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
thread_local! {
    static FAIL_TURN_RELEASE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Fails the next release of a turn's savepoint on this thread, as a full
/// disk fails it ([`SqlActor::release_turn_savepoint`]).
#[cfg(test)]
pub(crate) struct FailTurnRelease;

#[cfg(test)]
impl FailTurnRelease {
    pub(crate) fn arm() -> Self {
        FAIL_TURN_RELEASE.with(|f| f.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for FailTurnRelease {
    fn drop(&mut self) {
        FAIL_TURN_RELEASE.with(|f| f.set(false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An action that a newer SQLite asks about, and this code does not know,
    /// is denied ([`authorize`], ADR 0005 §5).
    #[test]
    fn an_unknown_authorizer_action_is_denied() {
        let a = SqlActor::open(&MemOpener, "unknown").unwrap();
        let mut shared = lock(&a.shared);
        shared.host = false;
        let ctx = AuthContext {
            action: AuthAction::Unknown {
                code: 34,
                arg1: None,
                arg2: None,
            },
            database_name: None,
            accessor: None,
        };
        assert_eq!(authorize(&mut shared, &ctx), Authorization::Deny);
        let why = shared.stmt.denied.take();
        assert_eq!(why.as_deref(), Some("unknown authorizer action 34"));
    }

    #[test]
    fn every_valid_key_leaves_room_for_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        let longest = format!("{}/{}", "n".repeat(63), "k".repeat(256));
        kronik_core::ids::ActorRef::parse(&longest).unwrap();
        let name = actor_file(dir.path(), &longest);
        let len = name.file_name().unwrap().len();
        assert!(len + "-journal".len() <= 255, "{}", name.display());
        let conn = opener.open(&longest, "unix").unwrap();
        conn.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")
            .unwrap();
        assert!(opener.exists(&longest));
        assert_ne!(actor_file(dir.path(), &format!("{longest}x")), name);
    }

    #[test]
    fn keys_with_the_same_safe_spelling_have_separate_databases() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        let a = "notes/a.b";
        let b = "notes/aéb";
        for name in [a, b] {
            kronik_core::ids::ActorRef::parse(name).unwrap();
            let hash = blake3::hash(name.as_bytes()).to_hex();
            assert_eq!(
                actor_file(dir.path(), name),
                dir.path().join(&hash[..2]).join(format!("{hash}.db"))
            );
        }
        assert_ne!(actor_file(dir.path(), a), actor_file(dir.path(), b));
        for (name, value) in [(a, 1), (b, 2)] {
            assert!(!opener.exists(name));
            let conn = opener.open(name, "unix").unwrap();
            conn.execute("CREATE TABLE t (x)", []).unwrap();
            conn.execute("INSERT INTO t VALUES (?1)", [value]).unwrap();
            assert!(opener.exists(name));
            assert!(opener.wal_bytes(name).unwrap() > 0);
        }
        for (name, expected) in [(a, 1), (b, 2)] {
            let conn = opener.open(name, "unix").unwrap();
            let value: i64 = conn.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
            assert_eq!(value, expected);
        }
    }

    /// #1456: a v0.6.5 guest table `"_KRONIK_omitted"` is the same SQLite
    /// identifier as `_kronik_omitted`. A rebuild that omits an erased
    /// subject remembers it in a host table, across a restart, and leaves the
    /// guest table as it was.
    #[test]
    fn a_case_variant_omitted_table_does_not_take_the_omitted_subjects() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        let ddl = TurnSql {
            ddl: vec![
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)".into(),
                "CREATE TABLE \"_KRONIK_omitted\" (id INTEGER)".into(),
            ],
            ..TurnSql::default()
        };
        let mut src = SqlActor::open(&MemOpener, "src").unwrap();
        src.apply(&ddl, 1, &BTreeSet::new()).unwrap();
        src.begin_turn(&TurnOpts {
            seed: [2; 32],
            time_ms: 2,
            default_subject: Some("user:1".into()),
            migrate: false,
            sql_budget: 50_000_000,
            max_bytes: 0,
        })
        .unwrap();
        src.execute(
            "INSERT INTO notes(body, _subject) VALUES ('x', 'user:1')",
            &[],
        )
        .unwrap();
        let written = src.end_turn(true).unwrap();
        {
            let mut a = SqlActor::open(&opener, "notes/n").unwrap();
            a.apply(&ddl, 1, &BTreeSet::new()).unwrap();
            let erased = BTreeSet::from(["user:1".to_string()]);
            a.apply(&written, 2, &erased).unwrap();
        }
        let mut a = SqlActor::open(&opener, "notes/n").unwrap();
        assert_eq!(a.omitted_has("user:1"), Ok(true), "the omission was lost");
        a.set_host();
        let guest: (String, String, i64) = a
            .conn
            .query_row(
                "SELECT name, (SELECT group_concat(name) FROM pragma_table_info(m.name)), \
                 (SELECT count(*) FROM \"_KRONIK_omitted\") \
                 FROM sqlite_schema m WHERE name = '_kronik_omitted' COLLATE NOCASE",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(guest, ("_KRONIK_omitted".into(), "id".into(), 0));
        a.erase_subject("user:1", 3).unwrap();
        assert_eq!(a.has_omitted(), Ok(false));
    }

    /// #2133: before the fix a guest could give a view, index or trigger the
    /// name of a host table; the host replays that DDL as a rebuild does. The
    /// host keeps its scrub memory in a table of its own across a restart, so
    /// the second turn does not scan again. A rebuild that omits the erased
    /// subject remembers it in its own table across a restart, the actor still
    /// opens, and erasure completes.
    #[test]
    fn a_view_index_or_trigger_under_a_host_name_is_not_the_hosts_table() {
        let secret = "sk-live-0123456789";
        let notes = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, \
                     _subject TEXT DEFAULT (kronik_subject()))";
        let legacy: [&[&str]; 3] = [
            &[
                "CREATE VIEW _kronik_scrubbed AS \
                 SELECT '' AS name, zeroblob(32) AS value_hash WHERE 0",
                "CREATE VIEW _kronik_omitted AS SELECT 'user:1' AS subject",
            ],
            &[
                "CREATE INDEX _kronik_scrubbed ON notes(body)",
                "CREATE INDEX _kronik_omitted ON notes(id, body)",
            ],
            &[
                "CREATE TRIGGER _kronik_scrubbed AFTER INSERT ON notes BEGIN SELECT 1; END",
                "CREATE TRIGGER _kronik_omitted AFTER INSERT ON notes BEGIN SELECT 1; END",
                "CREATE TRIGGER \"_KRONIK_meta\" AFTER INSERT ON notes BEGIN SELECT 1; END",
            ],
        ];
        let turn = |lsn: u8| TurnOpts {
            seed: [lsn; 32],
            time_ms: lsn.into(),
            default_subject: Some("user:1".into()),
            migrate: false,
            sql_budget: 50_000_000,
            max_bytes: 0,
        };
        for objects in legacy {
            let dir = tempfile::tempdir().unwrap();
            let opener = FileOpener {
                root: dir.path().to_path_buf(),
            };
            let ddl = std::iter::once(notes)
                .chain(objects.iter().copied())
                .map(String::from)
                .collect();
            let mut log = vec![TurnSql {
                ddl,
                ..TurnSql::default()
            }];
            let mut a = SqlActor::open(&opener, "notes/n").unwrap();
            a.apply(&log[0], 1, &BTreeSet::new()).unwrap();
            for lsn in [2u8, 3] {
                drop(a);
                a = SqlActor::open(&opener, "notes/n").unwrap();
                a.begin_turn(&turn(lsn)).unwrap();
                a.execute(
                    "INSERT INTO notes(body) VALUES (?1)",
                    &[Value::Text(secret.into())],
                )
                .unwrap();
                a.scrub(&[("api", secret.as_bytes())]).unwrap();
                if lsn == 3 {
                    assert_eq!(a.last_scrub_fullscan_steps, 0, "{objects:?}");
                }
                let t = a.end_turn(true).unwrap();
                a.apply(&t, lsn.into(), &BTreeSet::new()).unwrap();
                log.push(t);
            }
            let erased = BTreeSet::from(["user:1".to_string()]);
            {
                let mut r = SqlActor::open(&opener, "notes/r").unwrap();
                for (lsn, t) in (1..).zip(&log) {
                    r.apply(t, lsn, &erased).unwrap();
                }
            }
            let mut r = SqlActor::open(&opener, "notes/r").unwrap();
            assert_eq!(r.omitted_has("user:1"), Ok(true), "{objects:?}");
            r.erase_subject("user:1", 4).unwrap();
            assert_eq!(r.has_omitted(), Ok(false), "{objects:?}");
            assert_eq!(a.erase_subject("user:1", 4).unwrap(), 2, "{objects:?}");
            assert_eq!(
                a.canonical_hash().unwrap(),
                r.canonical_hash().unwrap(),
                "{objects:?}"
            );
        }
    }

    #[test]
    fn a_failed_marker_insert_rolls_back_the_meta_table() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Insert {
                table_name: "_kronik_meta",
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
        let err = initialize_meta(&mut conn).unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
        );
        assert!(!conn.table_exists(None, "_kronik_meta").unwrap());
    }

    #[test]
    fn a_new_or_interrupted_actor_starts_at_zero_and_keeps_its_applied_lsn() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        opener
            .open("notes/interrupted", "unix")
            .unwrap()
            .execute_batch("CREATE TABLE _kronik_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)")
            .unwrap();
        for name in ["notes/new", "notes/interrupted"] {
            let mut actor = SqlActor::open(&opener, name).unwrap();
            assert_eq!(actor.applied_lsn().unwrap(), 0);
            actor
                .apply(&TurnSql::default(), 42, &BTreeSet::new())
                .unwrap();
            drop(actor);
            let reopened = SqlActor::open(&opener, name).unwrap();
            assert_eq!(reopened.applied_lsn().unwrap(), 42);
        }
    }

    #[test]
    fn a_missing_marker_requires_the_original_empty_schema() {
        for sql in [
            "CREATE TABLE _kronik_meta (k TEXT, v INTEGER)",
            "CREATE TABLE _kronik_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
             INSERT INTO _kronik_meta VALUES ('other', 1)",
            "CREATE TABLE _kronik_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
             CREATE TABLE notes (body TEXT); DROP TABLE notes",
        ] {
            let mut conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(sql).unwrap();
            let err = initialize_meta(&mut conn).unwrap_err();
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseCorrupt),
                "{sql}"
            );
        }
    }

    #[test]
    fn a_populated_actor_never_gets_a_replacement_applied_lsn() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        for (name, damage) in [
            ("notes/row", "DELETE FROM _kronik_meta"),
            ("notes/table", "DROP TABLE _kronik_meta"),
            ("notes/value", "UPDATE _kronik_meta SET v = 'unreadable'"),
        ] {
            let actor = SqlActor::open(&opener, name).unwrap();
            actor
                .conn
                .execute_batch("CREATE TABLE notes (body TEXT); INSERT INTO notes VALUES ('kept');")
                .unwrap();
            actor.conn.execute_batch(damage).unwrap();
            drop(actor);
            assert!(SqlActor::open(&opener, name).is_err(), "{damage}");
            let conn = opener.open(name, "unix").unwrap();
            let body: String = conn
                .query_row("SELECT body FROM notes", [], |r| r.get(0))
                .unwrap();
            assert_eq!(body, "kept");
            assert!(read_applied_lsn(&conn).is_err(), "{damage}");
        }
    }

    /// #1456: `_kronik_meta` exists from an actor's first open, before any
    /// guest statement, so only a file Kronik did not write has it in another
    /// case. Opening that file names the table instead of failing on the
    /// `CREATE`.
    #[test]
    fn a_case_variant_meta_table_fails_the_open_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        opener
            .open("notes/n", "unix")
            .unwrap()
            .execute_batch("CREATE TABLE \"_KRONIK_meta\" (k TEXT, v INTEGER)")
            .unwrap();
        let err = SqlActor::open(&opener, "notes/n")
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("\"_KRONIK_meta\""), "{err}");
    }

    /// Issue #196: `DELETE WHERE _subject = ?` searches, including on a
    /// database created before the index and on a case-variant column.
    #[test]
    fn subject_delete_searches_instead_of_scanning() {
        let dir = tempfile::tempdir().unwrap();
        let opener = FileOpener {
            root: dir.path().to_path_buf(),
        };
        {
            let actor = SqlActor::open(&opener, "notes/old").unwrap();
            actor
                .conn
                .execute_batch(
                    "CREATE TABLE notes (id INTEGER PRIMARY KEY, _Subject TEXT);
                     INSERT INTO notes VALUES (1, 'user:1');",
                )
                .unwrap();
        }
        let actor = SqlActor::open(&opener, "notes/old").unwrap();
        let sql = subject_delete_sql("notes");
        crate::assert_search(&actor.conn, &sql, "user:1");
        let gone = actor.conn.execute(&sql, ["user:1"]).unwrap();
        assert_eq!(gone, 1);
    }
}
