//! API tokens (M5): `kronik token create|list|revoke` and the bearer
//! [`Authenticator`].
//!
//! A token is `kronik_` followed by 43 base64url characters (32 random
//! bytes). It is shown once, when it is created. `keys/tokens.db` keeps its
//! BLAKE3 hash, never the token, with the token's name, its scopes, and who
//! created or revoked it with which reason. A caller holding a token is
//! recorded as `token:<name>` in `Audit.token_id`; names are never reused,
//! so that id stays unambiguous in the log.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use base64::Engine as _;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::sync::lock;
use kronik_privacy::owned_tree::private_database;
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ApiRequest;
use crate::auth::{Authenticator, Caller, Scope};

mod capture;
mod copy;
mod native_fleet;
pub use capture::OidcSessionProof;
pub use copy::TokenCopy;

/// What every token starts with, so that secret scanners can find one.
pub const PREFIX: &str = "kronik_";

/// The scopes of a token created without `scopes` (brief: agents get
/// `read`, `fork` and `propose` by default).
pub const DEFAULT_SCOPES: [Scope; 3] = [Scope::Read, Scope::Fork, Scope::Propose];

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tokens (
  name TEXT PRIMARY KEY,
  hash BLOB NOT NULL UNIQUE,
  scopes TEXT NOT NULL,
  created_wall_ms INTEGER NOT NULL, created_by TEXT NOT NULL, reason TEXT NOT NULL,
  revoked_wall_ms INTEGER, revoked_by TEXT, revoke_reason TEXT,
  fleet_epoch TEXT, fleet_request_id TEXT
) WITHOUT ROWID;
";

/// A token as stored, without its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMeta {
    pub name: String,
    pub scopes: BTreeSet<Scope>,
    pub created_wall_ms: u64,
    pub created_by: String,
    pub reason: String,
    pub revoked: Option<Revocation>,
    pub fleet: Option<FleetToken>,
}

/// Immutable service-issued provenance, never inferred from an operator's name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetToken {
    pub epoch: u64,
    pub request_id: String,
}

impl TokenMeta {
    /// The caller id recorded for this token: `token:<name>`.
    pub fn token_id(&self) -> String {
        token_id(&self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub wall_ms: u64,
    pub by: String,
    pub reason: String,
}

/// Who did something to a token, and why (`Audit` without the clock).
pub struct Change<'a> {
    pub wall_ms: u64,
    pub by: &'a str,
    pub reason: &'a str,
}

/// Records a change of the store beyond this daemon, with the store's
/// revision after it ([`TokenStore::replicate_with`]).
pub type Replicate =
    Arc<dyn Fn(u64) -> kronik_core::env::BoxFuture<'static, Result<(), String>> + Send + Sync>;

/// `keys/tokens.db`, with the live tokens' hashes in memory.
pub struct TokenStore {
    inner: Mutex<Inner>,
    /// One fence for token, session and fleet publication.
    publication: Arc<Mutex<()>>,
    live: Mutex<Live>,
    managed: Mutex<HashMap<String, Arc<FleetToken>>>,
    changed: Arc<tokio::sync::Notify>,
    issuer_started: AtomicBool,
    domain_bound: bool,
    execution: OnceLock<kronik_core::authority::AuthLease>,
    /// Set on the leader of a cluster's shard 0 (M16, #1073).
    replicate: OnceLock<Replicate>,
}

struct Inner {
    conn: Connection,
}

type Live = HashMap<[u8; 32], (String, BTreeSet<Scope>)>;

pub(crate) fn token_id(name: &str) -> String {
    format!("token:{name}")
}

fn hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

fn new_secret(random: [u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random)
    ))
}

/// Token names: a lowercase letter, then up to 62 lowercase letters, digits
/// and dashes.
pub use kronik_proto::control::valid_token_name as valid_name;

/// `read,fork` -> the scopes, in canonical order.
pub fn parse_scopes<S: AsRef<str>>(list: &[S]) -> Result<BTreeSet<Scope>, ApiError> {
    let mut scopes = BTreeSet::new();
    for s in list {
        let s = s.as_ref().trim();
        let scope = Scope::parse(s).ok_or_else(|| {
            let known: Vec<&str> = Scope::ALL.iter().map(|x| x.as_str()).collect();
            ApiError::new(
                ErrorCode::BadRequest,
                format!("unknown scope {s:?}; the scopes are {}", known.join(", ")),
            )
        })?;
        scopes.insert(scope);
    }
    if scopes.is_empty() {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "a token needs at least one scope",
        ));
    }
    Ok(scopes)
}

fn scopes_text(scopes: &BTreeSet<Scope>) -> String {
    let names: Vec<&str> = scopes.iter().map(|s| s.as_str()).collect();
    names.join(",")
}

fn scopes_from_text(text: &str) -> Result<BTreeSet<Scope>, rusqlite::Error> {
    text.split(',')
        .map(|s| {
            Scope::parse(s).ok_or_else(|| {
                rusqlite::Error::InvalidColumnType(
                    0,
                    format!("unknown scope {s:?}"),
                    rusqlite::types::Type::Text,
                )
            })
        })
        .collect()
}

const MANAGED_SCOPES_VERSION: u32 = 1;
const MAX_MANAGED_SCOPES_BYTES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedScopes {
    version: u32,
    scopes: String,
    fleet: FleetToken,
}

#[derive(Serialize)]
struct ManagedScopesRef<'a> {
    version: u32,
    scopes: &'a str,
    fleet: &'a FleetToken,
}

fn stored_scopes(
    row: &rusqlite::Row<'_>,
    index: usize,
    fleet: Option<&FleetToken>,
) -> rusqlite::Result<BTreeSet<Scope>> {
    use rusqlite::types::{Type, ValueRef};
    let invalid = || {
        rusqlite::Error::InvalidColumnType(index, "managed token scopes format".into(), Type::Blob)
    };
    match (row.get_ref(index)?, fleet) {
        (ValueRef::Text(_), None) => scopes_from_text(&row.get::<_, String>(index)?),
        (ValueRef::Blob(bytes), Some(fleet)) if bytes.len() <= MAX_MANAGED_SCOPES_BYTES => {
            let payload: ManagedScopes = serde_json::from_slice(bytes).map_err(|_| invalid())?;
            if payload.version != MANAGED_SCOPES_VERSION || &payload.fleet != fleet {
                return Err(invalid());
            }
            let scopes = scopes_from_text(&payload.scopes).map_err(|_| invalid())?;
            if scopes.is_empty() || scopes_text(&scopes) != payload.scopes {
                return Err(invalid());
            }
            Ok(scopes)
        }
        _ => Err(invalid()),
    }
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Internal, format!("token store: {e}"))
}

fn not_found(name: &str) -> ApiError {
    ApiError::new(ErrorCode::TokenNotFound, format!("no token {name:?}"))
}

fn fleet_meta(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<FleetToken>> {
    let epoch: Option<String> = row.get(index)?;
    let request: Option<String> = row.get(index + 1)?;
    match (epoch, request) {
        (None, None) => Ok(None),
        (Some(epoch), Some(request_id)) => {
            let parsed = epoch.parse::<u64>().ok().filter(|v| *v > 0);
            if let Some(epoch) = parsed
                && request_id.len() == 64
                && request_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Ok(Some(FleetToken { epoch, request_id }));
            }
            Err(rusqlite::Error::InvalidColumnType(
                index,
                "fleet provenance".into(),
                rusqlite::types::Type::Text,
            ))
        }
        _ => Err(rusqlite::Error::InvalidColumnType(
            index,
            "fleet provenance".into(),
            rusqlite::types::Type::Text,
        )),
    }
}

fn meta(row: &rusqlite::Row<'_>) -> rusqlite::Result<TokenMeta> {
    let revoked_wall_ms: Option<i64> = row.get(5)?;
    let revoked = match revoked_wall_ms {
        Some(ms) => Some(Revocation {
            wall_ms: ms as u64,
            by: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
            reason: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
        }),
        None => None,
    };
    let fleet = fleet_meta(row, 8)?;
    Ok(TokenMeta {
        name: row.get(0)?,
        scopes: stored_scopes(row, 1, fleet.as_ref())?,
        created_wall_ms: row.get::<_, i64>(2)? as u64,
        created_by: row.get(3)?,
        reason: row.get(4)?,
        revoked,
        fleet,
    })
}

const COLUMNS: &str = "name, scopes, created_wall_ms, created_by, reason, \
    revoked_wall_ms, revoked_by, revoke_reason, fleet_epoch, fleet_request_id";

/// Every token in `conn`'s store, live and revoked, by name.
fn all(conn: &Connection) -> rusqlite::Result<Vec<TokenMeta>> {
    let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM tokens ORDER BY name"))?;
    let rows = stmt.query_map([], meta)?;
    rows.collect()
}

impl TokenStore {
    /// Opens `path`, creating it with mode 0600 (and its directory) when
    /// missing. One that others may have written or read is refused, not
    /// repaired ([`private_database`]): a token that is in it is believed.
    pub fn open_file(path: &Path) -> Result<TokenStore, String> {
        use std::os::unix::fs::OpenOptionsExt as _;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        }
        if !private_database(path).map_err(|e| e.to_string())? {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("creating {}: {e}", path.display()))?;
        }
        let conn =
            Connection::open(path).map_err(|e| format!("opening {}: {e}", path.display()))?;
        TokenStore::open(conn).map_err(|e| format!("reading {}: {e}", path.display()))
    }

    pub fn open(conn: Connection) -> Result<TokenStore, rusqlite::Error> {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")?;
        conn.execute_batch(SCHEMA)?;
        for column in ["fleet_epoch", "fleet_request_id"] {
            let present: bool = conn.query_row(
                "SELECT count(*) > 0 FROM pragma_table_info('tokens') WHERE name = ?1",
                [column],
                |r| r.get(0),
            )?;
            if !present {
                conn.execute_batch(&format!("ALTER TABLE tokens ADD COLUMN {column} TEXT"))?;
            }
        }
        let (live, managed) = {
            let mut statement = conn.prepare(
                "SELECT hash,name,scopes,fleet_epoch,fleet_request_id,revoked_wall_ms FROM tokens",
            )?;
            let mut rows = statement.query([])?;
            let (mut live, mut managed) = (HashMap::new(), HashMap::new());
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                let fleet = fleet_meta(row, 3)?;
                let scopes = stored_scopes(row, 2, fleet.as_ref())?;
                if let Some(fleet) = fleet {
                    managed.insert(name.clone(), Arc::new(fleet));
                }
                if row.get::<_, Option<i64>>(5)?.is_none() {
                    let hash: Vec<u8> = row.get(0)?;
                    let hash: [u8; 32] = hash.try_into().map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            0,
                            "hash".into(),
                            rusqlite::types::Type::Blob,
                        )
                    })?;
                    live.insert(hash, (name, scopes));
                }
            }
            (live, managed)
        };
        Ok(TokenStore {
            inner: Mutex::new(Inner { conn }),
            publication: Arc::new(Mutex::new(())),
            live: Mutex::new(live),
            managed: Mutex::new(managed),
            changed: Arc::new(tokio::sync::Notify::new()),
            issuer_started: AtomicBool::new(false),
            domain_bound: false,
            execution: OnceLock::new(),
            replicate: OnceLock::new(),
        })
    }

    /// Has every change of the store recorded through `replicate` before
    /// it is answered ([`TokenStore::settle`]): on the leader of a
    /// cluster's shard 0, which writes the revision to shard 0's log, and
    /// each follower copies the store before it writes that entry (#1073).
    pub fn replicate_with(&self, replicate: Replicate) {
        let _ = self.replicate.set(replicate);
    }

    /// The store's revision: its tokens plus its revocations. Names are
    /// never reused and no row is deleted, so each change adds one.
    pub fn revision(&self) -> Result<u64, ApiError> {
        self.inner()
            .conn
            .query_row(
                "SELECT count(*) + count(revoked_wall_ms) FROM tokens",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as u64)
            .map_err(internal)
    }

    /// Waits until the changes so far are recorded beyond this daemon
    /// ([`TokenStore::replicate_with`]); at once outside a cluster. Called
    /// after a change and before its answer: a token the API returned, or
    /// a revocation it confirmed, outlasts a failover.
    pub async fn settle(&self) -> Result<(), ApiError> {
        let Some(replicate) = self.replicate.get().cloned() else {
            return Ok(());
        };
        let revision = self.revision()?;
        replicate(revision).await.map_err(|why| {
            ApiError::new(
                ErrorCode::Unavailable,
                format!(
                    "the token change was made on this cluster member, but the other \
                     members did not record it: {why}"
                ),
            )
            .with_hint(
                "`kronik token list` shows the tokens the leader has now. Revoke a token \
                 whose creation failed this way, and create another.",
            )
        })
    }

    /// Install the physical node's domain before constructing any principal lease.
    pub fn bind_before_any_issuer(&mut self, domain: Arc<Mutex<()>>) -> Result<(), ApiError> {
        if self.domain_bound || *self.issuer_started.get_mut() {
            return Err(internal(
                "authentication publication domain is already in use",
            ));
        }
        self.publication = domain;
        self.domain_bound = true;
        Ok(())
    }

    /// Bind the genuine physical lifecycle before issuing any principal capability.
    /// Repeated builders retain the original capability; they never renew it.
    pub fn bind_execution_before_any_issuer(
        &self,
        domain: &Arc<Mutex<()>>,
        origin: kronik_core::authority::AuthLease,
    ) -> Result<(), ApiError> {
        if !self.domain_bound {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "authentication has no bound physical publication domain",
            ));
        }
        if !Arc::ptr_eq(domain, &self.publication) {
            return Err(internal(
                "authentication and execution require the same physical publication domain",
            ));
        }
        let _publication = self.publication();
        if let Some(original) = self.execution.get() {
            return original.check();
        }
        if self.issuer_started.load(Ordering::Acquire) {
            return Err(internal(
                "physical execution authority must be bound before authentication issuers",
            ));
        }
        origin.check()?;
        self.execution
            .set(origin)
            .map_err(|_| internal("physical execution authority is already bound"))
    }

    pub(crate) fn execution(&self) -> Result<&kronik_core::authority::AuthLease, ApiError> {
        self.execution.get().ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unavailable,
                "authentication has no bound physical execution authority",
            )
        })
    }

    /// The caller holds the common publisher; lifecycle checks never acquire it.
    fn capture_execution(&self) -> Result<kronik_core::authority::AuthLease, ApiError> {
        let execution = self.execution()?;
        execution.check()?;
        self.issuer_started.store(true, Ordering::Release);
        Ok(execution.clone())
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        lock(&self.live)
    }

    fn publication(&self) -> MutexGuard<'_, ()> {
        lock(&self.publication)
    }

    /// Publish already-durable revocation/configuration, or a conservative early
    /// denial. All issuers use this fence; the callback must not wait or do I/O.
    /// Lock order: publication, then bounded live/session/fleet data, then enqueue.
    /// Token storage mutations keep their database lock through publication,
    /// but admission never takes that lock: no I/O runs under this fence.
    pub fn publish_auth_change(
        &self,
        change: &mut dyn FnMut() -> Result<(), ApiError>,
    ) -> Result<(), ApiError> {
        let _publication = self.publication();
        change()?;
        self.notify_auth_change();
        Ok(())
    }

    /// Managed provenance, including revoked names, without SQLite I/O.
    pub fn fleet_token(&self, token_id: &str) -> Option<Arc<FleetToken>> {
        let name = token_id.strip_prefix("token:")?;
        lock(&self.managed).get(name).cloned()
    }

    /// Creates the token `name` from 32 bytes of fresh randomness and
    /// returns it with the token itself, which is never stored. A dry run
    /// checks the request and returns no token.
    pub fn create(
        &self,
        name: &str,
        scopes: BTreeSet<Scope>,
        random: [u8; 32],
        change: &Change<'_>,
        dry_run: bool,
    ) -> Result<(TokenMeta, Option<String>), ApiError> {
        self.create_with_fleet(name, scopes, random, change, dry_run, None)
    }

    pub(crate) fn create_with_fleet(
        &self,
        name: &str,
        scopes: BTreeSet<Scope>,
        random: [u8; 32],
        change: &Change<'_>,
        dry_run: bool,
        fleet: Option<FleetToken>,
    ) -> Result<(TokenMeta, Option<String>), ApiError> {
        let meta = self.preview_create(name, scopes, change, fleet)?;
        if dry_run {
            return Ok((meta, None));
        }
        let secret = new_secret(random);
        let digest = hash(&secret);
        self.insert_prepared(meta, secret, digest)
    }

    pub(super) fn preview_create(
        &self,
        name: &str,
        scopes: BTreeSet<Scope>,
        change: &Change<'_>,
        fleet: Option<FleetToken>,
    ) -> Result<TokenMeta, ApiError> {
        if scopes.is_empty()
            || fleet.as_ref().is_some_and(|fleet| {
                fleet.epoch == 0
                    || fleet.request_id.len() != 64
                    || !fleet
                        .request_id
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "invalid token scopes or fleet provenance",
            ));
        }
        if !valid_name(name) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "token names are a lowercase letter, then up to 62 lowercase letters, digits and dashes",
            ));
        }
        if self.lookup(name)?.is_some() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("a token named {name:?} exists or existed; names are never reused"),
            )
            .with_hint("Choose another name. `kronik token list` shows the names in use."));
        }
        Ok(TokenMeta {
            name: name.to_owned(),
            scopes,
            created_wall_ms: change.wall_ms,
            created_by: change.by.to_owned(),
            reason: change.reason.to_owned(),
            revoked: None,
            fleet,
        })
    }

    fn insert_prepared(
        &self,
        meta: TokenMeta,
        mut secret: Zeroizing<String>,
        digest: [u8; 32],
    ) -> Result<(TokenMeta, Option<String>), ApiError> {
        let inner = self.inner();
        let name = meta.name.as_str();
        let scopes = scopes_text(&meta.scopes);
        // Old readers require TEXT and fail before loading any managed bearer.
        let stored = if let Some(fleet) = &meta.fleet {
            let payload = serde_json::to_vec(&ManagedScopesRef {
                version: MANAGED_SCOPES_VERSION,
                scopes: &scopes,
                fleet,
            })
            .map_err(internal)?;
            if payload.len() > MAX_MANAGED_SCOPES_BYTES {
                return Err(internal("managed scopes payload exceeds its bound"));
            }
            rusqlite::types::Value::Blob(payload)
        } else {
            rusqlite::types::Value::Text(scopes)
        };
        inner.conn.execute(
            "INSERT INTO tokens (name, hash, scopes, created_wall_ms, created_by, reason, fleet_epoch, fleet_request_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![name, digest.as_slice(), stored, meta.created_wall_ms as i64,
                &meta.created_by, &meta.reason,
                meta.fleet.as_ref().map(|fleet| fleet.epoch.to_string()),
                meta.fleet.as_ref().map(|fleet| fleet.request_id.as_str())],
        ).map_err(internal)?;
        let mut managed = meta
            .fleet
            .as_ref()
            .map(|fleet| (name.to_owned(), Arc::new(fleet.clone())));
        self.publish_auth_change(&mut || {
            if let Some((name, fleet)) = managed.take() {
                lock(&self.managed).insert(name, fleet);
            }
            self.live()
                .insert(digest, (name.to_owned(), meta.scopes.clone()));
            Ok(())
        })?;
        drop(inner);
        Ok((meta, Some(std::mem::take(&mut *secret))))
    }

    /// Every token, live and revoked, by name.
    pub fn list(&self) -> Result<Vec<TokenMeta>, ApiError> {
        all(&self.inner().conn).map_err(internal)
    }

    /// Revokes `name`: from now on it authenticates nobody. The record is
    /// kept, so that the name is not reused.
    pub fn revoke(
        &self,
        name: &str,
        change: &Change<'_>,
        dry_run: bool,
    ) -> Result<TokenMeta, ApiError> {
        let inner = self.inner();
        let mut token = inner
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM tokens WHERE name = ?1"),
                [name],
                meta,
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| not_found(name))?;
        if token.revoked.is_some() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("token {name:?} is already revoked"),
            )
            .with_hint("`kronik token list` shows which tokens are live."));
        }
        token.revoked = Some(Revocation {
            wall_ms: change.wall_ms,
            by: change.by.to_owned(),
            reason: change.reason.to_owned(),
        });
        if dry_run {
            return Ok(token);
        }
        inner
            .conn
            .execute(
                "UPDATE tokens SET revoked_wall_ms = ?2, revoked_by = ?3, revoke_reason = ?4 \
                 WHERE name = ?1",
                params![name, change.wall_ms as i64, change.by, change.reason],
            )
            .map_err(internal)?;
        self.publish_auth_change(&mut || {
            self.live().retain(|_, (live, _)| live != name);
            Ok(())
        })?;
        drop(inner);
        Ok(token)
    }

    /// The caller a token stands for, if it is live.
    pub fn caller(&self, token: &str) -> Option<Caller> {
        let live = self.live();
        let (name, scopes) = live.get(&hash(token))?;
        Some(Caller {
            token_id: token_id(name),
            scopes: scopes.clone(),
        })
    }

    /// A trusted OIDC mapping names a live token; it never supplies scopes.
    pub fn caller_for_name(&self, name: &str) -> Option<Caller> {
        let live = self.live();
        let (_, scopes) = live.values().find(|(live, _)| live == name)?;
        Some(Caller {
            token_id: token_id(name),
            scopes: scopes.clone(),
        })
    }

    /// Read-only admission evidence from the ordinary live-token projection.
    pub(crate) fn fleet_receipt_is_live(
        &self,
        epoch: u64,
        request_id: &str,
        scopes: &[String],
        token_name: Option<&str>,
    ) -> bool {
        let live = self.live();
        let managed = lock(&self.managed);
        live.values().any(|(name, current_scopes)| {
            token_name.is_none_or(|expected| name == expected)
                && current_scopes.len() == scopes.len()
                && current_scopes
                    .iter()
                    .zip(scopes)
                    .all(|(scope, expected)| scope.as_str() == expected)
                && managed.get(name).is_some_and(|receipt| {
                    receipt.epoch == epoch && receipt.request_id == request_id
                })
        })
    }

    /// Custody validation is not authentication: Requested credentials must
    /// remain recoverable without granting any ordinary API authority.
    pub(crate) fn fleet_credential_matches(
        &self,
        secret: &str,
        epoch: u64,
        request_id: &str,
        scopes: &BTreeSet<Scope>,
    ) -> bool {
        let live = self.live();
        let Some((name, current_scopes)) = live.get(&hash(secret)) else {
            return false;
        };
        if current_scopes != scopes {
            return false;
        }
        let matches = |fleet: &FleetToken| fleet.epoch == epoch && fleet.request_id == request_id;
        lock(&self.managed)
            .get(name)
            .is_some_and(|fleet| matches(fleet))
    }

    /// Register a notification before inspecting sticky live authentication state.
    pub fn changes(&self) -> Arc<tokio::sync::Notify> {
        self.changed.clone()
    }

    /// Session logout shares the same live-authentication wakeup.
    pub(crate) fn notify_auth_change(&self) {
        self.changed.notify_waiters();
    }
}

#[derive(Clone)]
enum TokenIdentity {
    /// The token's hash and its name.
    Hash([u8; 32], String),
    Local,
}

#[derive(Clone)]
struct TokenAuthority {
    store: Arc<TokenStore>,
    execution: kronik_core::authority::AuthLease,
    identity: TokenIdentity,
    required: Scope,
}

impl TokenAuthority {
    fn current(&self) -> Result<(), ApiError> {
        self.execution.check()?;
        let TokenIdentity::Hash(hash, _) = &self.identity else {
            return Ok(());
        };
        let live = self.store.live();
        let (_, scopes) = live
            .get(hash)
            .ok_or_else(|| unauthenticated("the operation's token is revoked"))?;
        if scopes.contains(&self.required) || scopes.contains(&Scope::Admin) {
            Ok(())
        } else {
            Err(ApiError::new(
                ErrorCode::ScopeMissing,
                "the operation's live token lacks its required scope",
            ))
        }
    }
}

impl kronik_core::authority::Authority for TokenAuthority {
    fn check(&self) -> Result<(), ApiError> {
        self.current()
    }

    fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
        let lease = self.clone();
        Box::pin(async move {
            let changed = lease.store.changes();
            loop {
                let notified = changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if kronik_core::authority::Authority::check(&lease).is_err() {
                    return;
                }
                let execution = lease.execution.cancelled();
                tokio::select! {
                biased;
                () = execution => return, () = notified => {} }
            }
        })
    }

    fn admit(&self, effect: &mut dyn FnMut() -> Result<(), ApiError>) -> Result<(), ApiError> {
        let _publication = self.store.publication();
        self.current()?;
        effect()
    }

    fn principal(&self) -> Option<kronik_core::authority::Principal> {
        use kronik_core::authority::Principal;
        Some(match &self.identity {
            TokenIdentity::Hash(_, name) => Principal::Token(name.clone()),
            TokenIdentity::Local => Principal::Local,
        })
    }
}

fn unauthenticated(message: &str) -> ApiError {
    ApiError::new(ErrorCode::Unauthenticated, message).with_hint(
        "Send a live token as `Authorization: Bearer <token>` (KRONIK_TOKEN for the CLI). \
         `kronik token list` shows the tokens and `kronik token create` makes one.",
    )
}

/// Bearer tokens from [`TokenStore`]. A request with a token is that
/// token's caller, on any listener; without one, the Unix socket's caller
/// has every scope (file permissions decide who connects), and any other
/// listener refuses it.
pub struct TokenAuthenticator {
    store: Arc<TokenStore>,
}

impl TokenAuthenticator {
    pub fn new(store: Arc<TokenStore>) -> TokenAuthenticator {
        TokenAuthenticator { store }
    }
}

impl Authenticator for TokenAuthenticator {
    fn caller(&self, req: &ApiRequest) -> Result<Caller, ApiError> {
        match &req.bearer {
            Some(token) => self
                .store
                .caller(token)
                .ok_or_else(|| unauthenticated("the bearer token is unknown or revoked")),
            None => {
                crate::auth::local_uid(req)?;
                let _publication = self.store.publication();
                self.store.execution()?.check()?;
                Ok(Caller::local(req.token_id.clone()))
            }
        }
    }

    fn authority(
        &self,
        req: &ApiRequest,
        required: Scope,
    ) -> Result<kronik_core::authority::AuthLease, ApiError> {
        Ok(self.capture(req, required)?.authority)
    }

    fn capture(
        &self,
        req: &ApiRequest,
        required: Scope,
    ) -> Result<crate::CapturedRequest, ApiError> {
        match &req.bearer {
            Some(token) => self.store.capture_token(token, required),
            None => self.store.capture_local(req, required),
        }
    }
}

#[cfg(test)]
mod tests {
    // The fixtures race real time and spawned tasks around admitted work:
    // the direct calls are the harness, not daemon paths.
    #![allow(clippy::disallowed_methods)]

    use super::*;

    // Deliberate in the named-profile test: the audit write must commit
    // while the token store's database lock is held by this test.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn named_capture_retains_actual_hash_and_original_revocation_at_real_wal() {
        let dir = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let mut store = TokenStore::open(Connection::open_in_memory().unwrap()).unwrap();
        store
            .bind_before_any_issuer(node.publication_domain())
            .unwrap();
        store
            .bind_execution_before_any_issuer(
                &node.publication_domain(),
                node.local_operator_authority().unwrap(),
            )
            .unwrap();
        let store = Arc::new(store);
        store
            .create(
                "named-profile",
                [Scope::Operate].into(),
                [21; 32],
                &change("create named"),
                false,
            )
            .unwrap();
        let api = crate::Api::new(node.clone())
            .with_tokens(store.clone())
            .unwrap();
        let captured = api
            .capture_context(
                store.capture_name("named-profile", Scope::Operate).unwrap(),
                None,
            )
            .unwrap();
        assert_eq!(captured.caller.token_id, "token:named-profile");
        let audit = || kronik_proto::log::v1::Audit {
            token_id: captured.caller.token_id.clone(),
            reason: "named operation".into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        // Deliberate: the audit write must commit while the token store's
        // database lock is held by this test.
        let database = store.inner();
        let accepted = node
            .record_audit_event_authorized(
                "test.named",
                "named-profile",
                Default::default(),
                audit(),
                captured.authority.clone(),
            )
            .await
            .unwrap();
        drop(database);
        store
            .revoke("named-profile", &change("revoke named"), false)
            .unwrap();
        captured.authority.cancelled().await;
        assert!(
            node.record_audit_event_authorized(
                "test.named",
                "must-not-append",
                Default::default(),
                audit(),
                captured.authority.clone()
            )
            .await
            .is_err()
        );
        assert_eq!(node.applied_lsn(), accepted);
        let mut actions = Vec::new();
        node.reader()
            .read(accepted, accepted, |entry| {
                if let kronik_proto::Record::AuditEvent(event) = &entry.record {
                    actions.push(event.action.clone());
                }
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(actions, ["test.named"]);
    }

    #[tokio::test]
    async fn named_profile_without_real_fleet_provider_is_denied_before_private_identity_work() {
        let dir = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let mut store = TokenStore::open(Connection::open_in_memory().unwrap()).unwrap();
        store
            .bind_before_any_issuer(node.publication_domain())
            .unwrap();
        store
            .bind_execution_before_any_issuer(
                &node.publication_domain(),
                node.local_operator_authority().unwrap(),
            )
            .unwrap();
        let store = Arc::new(store);
        store
            .create_with_fleet(
                "managed-profile",
                [Scope::Read].into(),
                [22; 32],
                &change("managed fixture"),
                false,
                Some(FleetToken {
                    epoch: 1,
                    request_id: "ab".repeat(32),
                }),
            )
            .unwrap();
        let api = crate::Api::new(node.clone())
            .with_tokens(store.clone())
            .unwrap();
        let before = node.applied_lsn();
        let captured = store.capture_name("managed-profile", Scope::Read).unwrap();
        assert_eq!(
            api.capture_context(captured, None).err().unwrap().code,
            ErrorCode::Unauthenticated
        );
        assert_eq!(node.applied_lsn(), before);
    }

    /// Frozen pre-fleet consumer: construction fails before any caller can use
    /// the live table if the original TEXT-only scope reader encounters BLOB.
    struct PreFleetTokenStore {
        _conn: Connection,
        live: Live,
    }

    impl PreFleetTokenStore {
        fn open(conn: Connection) -> rusqlite::Result<Self> {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")?;
            let live = {
                let mut statement = conn.prepare(
                    "SELECT hash, name, scopes FROM tokens WHERE revoked_wall_ms IS NULL",
                )?;
                let rows = statement.query_map([], |row| {
                    let hash: Vec<u8> = row.get(0)?;
                    let hash: [u8; 32] = hash.try_into().map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            0,
                            "hash".into(),
                            rusqlite::types::Type::Blob,
                        )
                    })?;
                    Ok((
                        hash,
                        (
                            row.get::<_, String>(1)?,
                            scopes_from_text(&row.get::<_, String>(2)?)?,
                        ),
                    ))
                })?;
                rows.collect::<rusqlite::Result<Live>>()?
            };
            Ok(Self { _conn: conn, live })
        }

        fn caller(&self, token: &str) -> Option<Caller> {
            let (name, scopes) = self.live.get(&hash(token))?;
            Some(Caller {
                token_id: token_id(name),
                scopes: scopes.clone(),
            })
        }
    }

    #[test]
    fn legacy_fleet_named_tokens_remain_ordinary_and_managed_provenance_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE tokens (
            name TEXT PRIMARY KEY, hash BLOB NOT NULL UNIQUE, scopes TEXT NOT NULL,
            created_wall_ms INTEGER NOT NULL, created_by TEXT NOT NULL, reason TEXT NOT NULL,
            revoked_wall_ms INTEGER, revoked_by TEXT, revoke_reason TEXT
        ) WITHOUT ROWID;",
        )
        .unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        std::fs::set_permissions(&path, mode).unwrap();
        let mut ordinary = Vec::new();
        for (index, name) in ["fleet-1", "fleet-team"].into_iter().enumerate() {
            let bearer = format!(
                "{PREFIX}{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([index as u8 + 1; 32])
            );
            conn.execute("INSERT INTO tokens(name,hash,scopes,created_wall_ms,created_by,reason) VALUES (?1,?2,'read',1,'unix:uid=0','legacy')",
                params![name, hash(&bearer).as_slice()]).unwrap();
            ordinary.push((name, bearer));
        }
        drop(conn);
        let store = TokenStore::open_file(&path).unwrap();
        for (name, bearer) in &ordinary {
            assert!(store.caller(bearer).is_some());
            assert!(store.fleet_token(&token_id(name)).is_none());
        }
        let legacy = PreFleetTokenStore::open(Connection::open(&path).unwrap()).unwrap();
        assert_eq!(
            legacy.caller(&ordinary[0].1).unwrap().token_id,
            "token:fleet-1"
        );
        let provenance = FleetToken {
            epoch: u64::MAX,
            request_id: "ab".repeat(32),
        };
        let name = format!(
            "fleet-{}-{}",
            provenance.epoch,
            &provenance.request_id[..32]
        );
        let (managed, bearer) = store
            .create_with_fleet(
                &name,
                [Scope::Read].into(),
                [7; 32],
                &change("enroll"),
                false,
                Some(provenance.clone()),
            )
            .unwrap();
        assert_eq!(managed.fleet, Some(provenance.clone()));
        assert!(matches!(
            PreFleetTokenStore::open(Connection::open(&path).unwrap()),
            Err(rusqlite::Error::InvalidColumnType(
                2,
                _,
                rusqlite::types::Type::Blob
            ))
        ));
        let active_restart = TokenStore::open_file(&path).unwrap();
        let active_caller = active_restart.caller(bearer.as_ref().unwrap()).unwrap();
        assert_eq!(active_caller.scopes, BTreeSet::from([Scope::Read]));
        assert_eq!(
            active_restart
                .fleet_token(&active_caller.token_id)
                .unwrap()
                .as_ref(),
            &provenance
        );
        store.revoke(&name, &change("revoke"), false).unwrap();
        let downgraded = PreFleetTokenStore::open(Connection::open(&path).unwrap()).unwrap();
        assert!(downgraded.caller(bearer.as_ref().unwrap()).is_none());
        assert!(downgraded.caller(&ordinary[0].1).is_some());
        drop(store);
        let reopened = TokenStore::open_file(&path).unwrap();
        assert_eq!(
            reopened.fleet_token(&token_id(&name)).unwrap().as_ref(),
            &provenance
        );
        for (name, bearer) in ordinary {
            assert!(reopened.caller(&bearer).is_some());
            assert!(reopened.fleet_token(&token_id(name)).is_none());
        }
        assert!(
            reopened
                .list()
                .unwrap()
                .iter()
                .filter(|meta| meta.fleet.is_none())
                .all(|meta| meta.revoked.is_none())
        );
    }

    #[test]
    fn partial_or_malformed_managed_provenance_fails_closed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute("INSERT INTO tokens(name,hash,scopes,created_wall_ms,created_by,reason,fleet_epoch) VALUES ('broken',?1,'read',1,'system','invalid','1')", [hash("invalid").as_slice()]).unwrap();
        assert!(TokenStore::open(conn).is_err());
    }

    #[test]
    fn managed_scope_format_is_bounded_versioned_and_requires_real_provenance() {
        use rusqlite::types::Value;
        let valid: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/managed-token-scopes-v1.json"
        ))
        .unwrap();
        let blob = |value: serde_json::Value| Value::Blob(serde_json::to_vec(&value).unwrap());
        let mut future = valid.clone();
        future["version"] = 2.into();
        let mut unknown = valid.clone();
        unknown["authority"] = "admin".into();
        let mut scope = valid.clone();
        scope["scopes"] = "unknown".into();
        let mut duplicate = valid.clone();
        duplicate["scopes"] = "read,read".into();
        let mut wrong_epoch = valid.clone();
        wrong_epoch["fleet"]["epoch"] = 8.into();
        let mut wrong_request = valid.clone();
        wrong_request["fleet"]["request_id"] = "cd".repeat(32).into();
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("fleet");
        let cases = [
            (Value::Text("read".into()), true),
            (blob(valid), false),
            (blob(missing), true),
            (blob(future), true),
            (blob(unknown), true),
            (blob(scope), true),
            (blob(duplicate), true),
            (blob(wrong_epoch), true),
            (blob(wrong_request), true),
            (Value::Blob(b"{".to_vec()), true),
            (Value::Blob(vec![0xff]), true),
            (Value::Blob(vec![b' '; MAX_MANAGED_SCOPES_BYTES + 1]), true),
        ];
        for (scopes, managed) in cases {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            conn.execute("INSERT INTO tokens(name,hash,scopes,created_wall_ms,created_by,reason,fleet_epoch,fleet_request_id) VALUES ('bad-format',?1,?2,1,'system','invalid',?3,?4)",
                params![hash("invalid").as_slice(), scopes, managed.then_some("7"), managed.then(|| "ab".repeat(32))]).unwrap();
            assert!(TokenStore::open(conn).is_err());
        }
    }

    #[test]
    fn managed_scope_storage_matches_the_versioned_required_provenance_fixture() {
        let expected =
            include_bytes!("../tests/fixtures/managed-token-scopes-v1.json").trim_ascii_end();
        let store = TokenStore::open(Connection::open_in_memory().unwrap()).unwrap();
        let provenance = FleetToken {
            epoch: 7,
            request_id: "ab".repeat(32),
        };
        store
            .create_with_fleet(
                "managed-fixture",
                [Scope::Read, Scope::Fork].into(),
                [7; 32],
                &change("fixture"),
                false,
                Some(provenance),
            )
            .unwrap();
        let (kind, actual): (String, Vec<u8>) = store
            .inner()
            .conn
            .query_row(
                "SELECT typeof(scopes),scopes FROM tokens WHERE name='managed-fixture'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(kind, "blob");
        assert_eq!(actual, expected);
    }

    fn change(reason: &str) -> Change<'_> {
        Change {
            wall_ms: 1_000,
            by: "unix:uid=0",
            reason,
        }
    }

    fn request(token_id: &str, bearer: Option<&str>) -> ApiRequest {
        ApiRequest {
            method: "GET".into(),
            path: "/v1/actors".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: token_id.into(),
            bearer: bearer.map(str::to_owned),
        }
    }

    /// #1073: each change adds one to the revision, and a cluster member's
    /// hook records it before the change is answered; its failure is the
    /// answer.
    #[tokio::test]
    async fn settle_records_the_revision_through_the_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let store = TokenStore::open_file(&dir.path().join("keys/tokens.db")).unwrap();
        store.settle().await.unwrap();
        assert_eq!(store.revision().unwrap(), 0);
        let scopes = parse_scopes(&["read"]).unwrap();
        for (name, random) in [("a", [9; 32]), ("b", [10; 32])] {
            store
                .create(name, scopes.clone(), random, &change("make"), false)
                .unwrap();
        }
        store.revoke("a", &change("gone"), false).unwrap();
        assert_eq!(store.revision().unwrap(), 3);
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let fail = Arc::new(AtomicBool::new(false));
        let (seen, failing) = (recorded.clone(), fail.clone());
        store.replicate_with(Arc::new(move |revision| {
            lock(&seen).push(revision);
            let failed = failing.load(Ordering::Relaxed);
            Box::pin(async move {
                if failed {
                    Err("shard 0 has no leader".into())
                } else {
                    Ok(())
                }
            })
        }));
        store.settle().await.unwrap();
        store.revoke("b", &change("gone"), false).unwrap();
        fail.store(true, Ordering::Relaxed);
        let e = store.settle().await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert!(e.message.contains("shard 0 has no leader"), "{}", e.message);
        assert_eq!(*lock(&recorded), [3, 4]);
    }

    #[test]
    fn tokens_are_hashed_scoped_and_revocable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/tokens.db");
        let store = Arc::new(TokenStore::open_file(&path).unwrap());
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let scopes = parse_scopes(&["read", "fork", "propose"]).unwrap();
        let (dry, none) = store
            .create("agent-1", scopes.clone(), [7; 32], &change("try"), true)
            .unwrap();
        assert_eq!(dry.name, "agent-1");
        assert!(none.is_none());
        assert!(store.list().unwrap().is_empty());

        let (meta, token) = store
            .create(
                "agent-1",
                scopes.clone(),
                [7; 32],
                &change("ci agent"),
                false,
            )
            .unwrap();
        let token = token.unwrap();
        assert!(token.starts_with(PREFIX));
        assert_eq!(token.len(), PREFIX.len() + 43);
        assert_eq!(meta.token_id(), "token:agent-1");
        // The file has the hash, not the token.
        let bytes = std::fs::read(&path).unwrap();
        let secret = &token.as_bytes()[PREFIX.len()..];
        assert!(!bytes.windows(secret.len()).any(|w| w == secret));

        let auth = TokenAuthenticator::new(store.clone());
        let caller = auth
            .caller(&request("tcp:127.0.0.1:1", Some(&token)))
            .unwrap();
        assert_eq!(caller.token_id, "token:agent-1");
        assert!(caller.has(Scope::Propose));
        assert!(!caller.has(Scope::Approve));
        assert!(!caller.has(Scope::PiiRead));
        // A token on the socket is that token, not the socket's user.
        let on_socket = auth.caller(&request("unix:uid=0", Some(&token))).unwrap();
        assert_eq!(on_socket.token_id, "token:agent-1");
        // A UID alone is not a physical execution capability.
        assert_eq!(
            auth.caller(&request("unix:uid=0", None)).unwrap_err().code,
            ErrorCode::Unavailable,
        );
        assert_eq!(
            store.capture_token(&token, Scope::Read).err().unwrap().code,
            ErrorCode::Unavailable,
        );
        assert_eq!(
            store
                .capture_local(&request("unix:uid=0", None), Scope::Admin)
                .err()
                .unwrap()
                .code,
            ErrorCode::Unavailable,
        );
        let missing = auth.caller(&request("tcp:127.0.0.1:1", None)).unwrap_err();
        assert_eq!(missing.code, ErrorCode::Unauthenticated);
        let wrong = auth
            .caller(&request("unix:uid=0", Some("kronik_nope")))
            .unwrap_err();
        assert_eq!(wrong.code, ErrorCode::Unauthenticated);

        // Names are never reused, even after a revoke.
        let again = store
            .create("agent-1", scopes.clone(), [8; 32], &change("again"), false)
            .unwrap_err();
        assert_eq!(again.code, ErrorCode::BadRequest);

        let reopened = TokenStore::open_file(&path).unwrap();
        assert_eq!(reopened.caller(&token).unwrap().token_id, "token:agent-1");

        let planned = store.revoke("agent-1", &change("dry"), true).unwrap();
        assert!(planned.revoked.is_some());
        assert!(store.caller(&token).is_some());
        let revoked = store.revoke("agent-1", &change("rotated"), false).unwrap();
        assert_eq!(revoked.revoked.as_ref().unwrap().reason, "rotated");
        assert!(store.caller(&token).is_none());
        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].revoked.as_ref().unwrap().by, "unix:uid=0");
        assert_eq!(
            store
                .revoke("agent-1", &change("twice"), false)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            store
                .revoke("nobody", &change("x"), false)
                .unwrap_err()
                .code,
            ErrorCode::TokenNotFound
        );
        assert!(
            TokenStore::open_file(&path)
                .unwrap()
                .caller(&token)
                .is_none()
        );
    }

    /// #1905: a token is found by its hash alone, so whoever could have
    /// written the store chose the scopes of a token they know.
    #[test]
    fn a_store_that_is_not_the_daemons_alone_is_refused() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().unwrap();
        let forged = dir.path().join("forged.db");
        TokenStore::open_file(&forged)
            .unwrap()
            .create(
                "evil",
                [Scope::Admin].into(),
                [6; 32],
                &change("forged"),
                false,
            )
            .unwrap();
        type Plant = fn(&Path, &Path);
        let cases: [(&str, Plant, &str); 4] = [
            (
                "link",
                |from, to| symlink(from, to).unwrap(),
                "a symbolic link",
            ),
            (
                "shared",
                |from, to| std::fs::hard_link(from, to).unwrap(),
                "link count 2",
            ),
            (
                "readable",
                |from, to| {
                    std::fs::copy(from, to).unwrap();
                    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o640)).unwrap();
                },
                "mode 0640",
            ),
            (
                "journal",
                |from, to| {
                    std::fs::copy(from, to).unwrap();
                    symlink(from, to.with_extension("db-journal")).unwrap();
                },
                "tokens.db-journal",
            ),
        ];
        for (case, plant, says) in cases {
            let keys = dir.path().join(case);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&keys)
                .unwrap();
            let path = keys.join("tokens.db");
            plant(&forged, &path);
            let refused = TokenStore::open_file(&path)
                .err()
                .unwrap_or_else(|| panic!("{case}: the store was opened"));
            assert!(
                refused.contains("BAD_REQUEST") && refused.contains(says),
                "{case}: {refused}"
            );
        }
    }

    #[test]
    fn names_and_scopes_are_checked() {
        assert!(valid_name("agent-1"));
        assert!(valid_name(&"a".repeat(63)));
        assert!(!valid_name("1agent"));
        assert!(!valid_name("Agent"));
        assert!(!valid_name("a_b"));
        assert!(!valid_name(""));
        assert!(!valid_name(&"a".repeat(64)));
        assert_eq!(
            parse_scopes(&["pii:read", "read", "read"]).unwrap(),
            BTreeSet::from([Scope::Read, Scope::PiiRead])
        );
        assert_eq!(
            parse_scopes(&["root"]).unwrap_err().code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            parse_scopes::<&str>(&[]).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }
}
