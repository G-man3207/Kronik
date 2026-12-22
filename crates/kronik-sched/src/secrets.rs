//! Log-derived secret publication and memory-only provider values.
//!
//! A caller admitting a live turn must persist TurnBegin before calling
//! `resolve_secret`; inventory and explicit management are separate I/O work.
pub mod coverage;
mod file_data;
mod native_current;
pub(crate) mod recovery;
mod scan;
mod shard;
pub use file_data::SecretCacheData;
use file_data::{ReadStamp, StampedFetched};
pub use shard::{SecretAnswer, SecretQuery};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::env::Env;

use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::sync::lock;
use kronik_effects::Config;
use kronik_effects::http::{CompiledScrubber, ScrubError};
use kronik_privacy::secret_backend::config::{Backends, Settings, lies_under};
use kronik_privacy::secret_backend::{BackendError, Fetched, SecretBackend, file::FileBackend};
use kronik_privacy::{SecretMeta, SecretRowMeta, SecretStore, SecretValue};
use kronik_proto::secret::{LEGACY_SECRET_VERSION_MAX, MAX_SECRET_VERSION};
use kronik_proto::{Record, log::v1 as pb};
use pb::secret_version::Phase;
use prost::Message;
use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::Node;
use crate::scrub::{CertifiedScrubber, LogScrubber};

/// The action of the audit event of a `secret restore` that wrote its value
/// (ADR 0177). A cluster's follower copies the leader's secret store when it
/// meets one.
pub const SECRET_RESTORE_ACTION: &str = "secret.restore";
const NEGATIVE_TTL: Duration = Duration::from_secs(5);
const MAX_CATALOGUE_PAGES: usize = 1024;
const MAX_INVENTORY_VALUES: usize = 65_536;
pub(crate) const MAX_INVENTORY_BYTES: usize = 64 * 1024 * 1024;

fn unavailable() -> ApiError {
    ApiError::new(
        ErrorCode::SecretUnavailable,
        "The retained secret identity or value is unavailable",
    )
}
fn committed_inventory_unavailable() -> ApiError {
    ApiError::new(ErrorCode::SecretUnavailable, "The secret mutation is already committed, but its inventory publication is unavailable")
        .with_hint("The committed mutation may finish publishing. Once inventory is available, inspect its history before explicitly submitting another mutation; do not automatically retry it.")
}
fn gone() -> ApiError {
    ApiError::new(
        ErrorCode::SecretVersionGone,
        "The recorded immutable secret version is gone or no longer authorized",
    )
}
fn invalid_name(name: &str) -> Result<(), ApiError> {
    if kronik_privacy::valid_name(name) {
        Ok(())
    } else {
        Err(ApiError::new(
            ErrorCode::BadRequest,
            "Secret names must match [a-z0-9][a-z0-9_.-]{0,63}",
        ))
    }
}
fn backend_error(error: BackendError) -> ApiError {
    match error {
        BackendError::Unavailable => unavailable(),
        BackendError::NotFound => {
            ApiError::new(ErrorCode::SecretNotFound, "The secret was not found")
        }
        BackendError::Unauthorized => ApiError::new(
            ErrorCode::Unauthenticated,
            "The original request authority ended",
        ),
        BackendError::VersionGone | BackendError::Denied | BackendError::Invalid => gone(),
    }
}

/// The `result` label of `kronik_secret_fetch_total`, the `reason` of the
/// `secret fetch failed` line, and the error that `kronik secret backends`
/// and `kronik doctor` show.
fn fetch_result(error: BackendError) -> &'static str {
    match error {
        BackendError::Unavailable => "unavailable",
        BackendError::NotFound => "not_found",
        BackendError::VersionGone => "version_gone",
        BackendError::Denied => "denied",
        BackendError::Invalid => "invalid",
        BackendError::Unauthorized => "cancelled",
    }
}

/// The line for an operator when a secret cannot be had from its backend: the
/// name, the id of the backend in the configuration, the provider's own id of
/// the version (`current` when the current one was asked for) and a category.
/// The guest is told no more than "unavailable"; this is where the cause is.
/// Never a body, a credential or a value.
fn warn_fetch_failed(scope: &Scope, version: Option<&str>, reason: &str) {
    tracing::warn!(
        target: "kronik::secrets",
        name = %scope.name,
        backend = %scope.backend,
        version = %version.unwrap_or("current"),
        reason = %reason,
        "secret fetch failed"
    );
}
/// `kronik_secret_stale` and the operator's line when a name's value turns
/// stale (an effect used it past `refresh` because its backend did not
/// answer) or fresh again. Never a value: a name that holds one leaves the
/// node scrubbed, as every metric label does (ADR 0082).
fn note_stale(row: &pb::SecretVersion, stale: bool, age: Duration) {
    kronik_metrics::set(
        "kronik_secret_stale",
        &[("name", &row.name)],
        if stale { 1.0 } else { 0.0 },
    );
    if stale {
        tracing::warn!(
            target: "kronik::secrets",
            name = %row.name,
            backend = %row.backend,
            version = row.version,
            age_s = age.as_secs(),
            "secret used stale: its backend did not answer, and effects use the cached value until [secrets] max_stale"
        );
    } else {
        tracing::info!(target: "kronik::secrets", name = %row.name, "secret fresh again");
    }
}

fn system_audit(env: &Env, reason: &str) -> pb::Audit {
    pb::Audit {
        token_id: "system".into(),
        reason: reason.into(),
        wall_time_ms: env.clock.wall_ms(),
    }
}
fn active(row: &pb::SecretVersion) -> bool {
    row.phase == Phase::Active as i32
}
/// Whether a newer version of `row`'s name is active. A reserved version
/// finished behind one was never in force: it is superseded and no epoch
/// (ADR 0178 point 1). A newer FAILED or RESERVED version is not in force.
fn behind_active(row: &pb::SecretVersion, rows: &[pb::SecretVersion]) -> bool {
    rows.iter()
        .any(|other| active(other) && other.name == row.name && other.version > row.version)
}
fn revision(version: u64) -> u32 {
    if version <= LEGACY_SECRET_VERSION_MAX {
        1
    } else {
        2
    }
}
fn meta(row: &pb::SecretVersion) -> SecretMeta {
    SecretMeta {
        name: row.name.clone(),
        version: row.version,
        version_hash: row.version_hash.clone(),
        created_wall_ms: row.audit.as_ref().map_or(0, |audit| audit.wall_time_ms),
    }
}
fn same_identity(left: &pb::SecretVersion, right: &pb::SecretVersion) -> bool {
    left.name == right.name
        && left.version == right.version
        && left.version_hash == right.version_hash
        && left.backend == right.backend
        && left.source_version == right.source_version
        && left.deleted == right.deleted
        && left.r#ref == right.r#ref
        && left.binding == right.binding
        && left.link_generation == right.link_generation
        && left.canonical_ref == right.canonical_ref
        && left.phase == right.phase
        && left.hash_revision == right.hash_revision
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Scope {
    name: String,
    backend: String,
    binding: String,
    reference: String,
    canonical: String,
    generation: u64,
}
impl Scope {
    fn file(name: &str, generation: u64) -> Self {
        Self {
            name: name.into(),
            backend: "file".into(),
            binding: "file".into(),
            reference: name.into(),
            canonical: name.into(),
            generation,
        }
    }
    fn link(link: &pb::SecretLink) -> Self {
        if link.backend.is_empty() {
            Self::file(&link.name, link.generation)
        } else {
            Self {
                name: link.name.clone(),
                backend: link.backend.clone(),
                binding: link.binding.clone(),
                reference: link.r#ref.clone(),
                canonical: link.canonical_ref.clone(),
                generation: link.generation,
            }
        }
    }
    fn config(name: &str, config: &Config) -> Self {
        config
            .secret_link(name)
            .map(Self::link)
            .unwrap_or_else(|| Self::file(name, 0))
    }
    /// On several shards a built-in version belongs to its set, not to
    /// each generation that reads it after an unlink (ADR 0178). Only the
    /// generation can differ, never the source or an external binding.
    fn matches(&self, row: &pb::SecretVersion, sharded: bool) -> bool {
        let generation_matches = if sharded && self.backend == "file" {
            !row.superseded
        } else {
            self.generation == row.link_generation
        };
        generation_matches
            && self.name == row.name
            && self.backend == row.backend
            && self.binding == row.binding
            && self.reference == row.r#ref
            && self.canonical == row.canonical_ref
    }
    fn row(row: &pb::SecretVersion) -> Self {
        Self {
            name: row.name.clone(),
            backend: row.backend.clone(),
            binding: row.binding.clone(),
            reference: row.r#ref.clone(),
            canonical: row.canonical_ref.clone(),
            generation: row.link_generation,
        }
    }
}
struct Authority {
    binding: String,
    allowed_refs: Vec<String>,
}
struct Held {
    bytes: Arc<Zeroizing<Vec<u8>>>,
    checked: Duration,
    operational: bool,
}
/// The certificate covers every retained secret's committed state through
/// `base_lsn`: a PREFIX of the applied log, not a moment. Mutations after
/// the base dirty only the names they touch; untouched names keep serving
/// under this certificate while a rebuild builds the next one.
#[derive(Clone)]
struct NativeCoverage {
    revision: u64,
    epoch: u64,
    captured_at: Duration,
    fingerprint: [u8; 32],
    references: Option<Arc<[pb::SecretRef]>>,
    base_lsn: u64,
}
struct SnapshotLiveness {
    current: AtomicBool,
    changed: tokio::sync::Notify,
}
#[derive(Default)]
struct RetiredNativeCoverage {
    _coverage: Option<NativeCoverage>,
    live: Option<Arc<SnapshotLiveness>>,
}
impl Drop for RetiredNativeCoverage {
    fn drop(&mut self) {
        if let Some(live) = &self.live {
            live.changed.notify_waiters();
        }
    }
}

/// Attempts that a publication makes to take the cache mutex before it is
/// denied for contention: about a millisecond on an idle machine. The holders
/// keep the mutex for microseconds, and for longer only when they are
/// preempted. See [`SecretSnapshotPublication::lock_cache`].
const PUBLICATION_LOCK_ATTEMPTS: u32 = 1_000;
/// The first attempts only spin (a holder that runs on another processor lets
/// go within microseconds); the rest yield the processor, which a holder that
/// was preempted needs in order to let go.
const PUBLICATION_LOCK_SPINS: u32 = 32;

/// Data only; the existing cache mutex is its concrete publication fence.
#[derive(Clone)]
pub struct SecretSnapshotPublication {
    node: std::sync::Weak<Node>,
    env: Env,
    execution: Arc<crate::native_execution::NativeExecution>,
    recovery: AuthLease,
    cache: Arc<SecretCache>,
    live: Arc<SnapshotLiveness>,
    epoch: u64,
    until: Duration,
}
impl SecretSnapshotPublication {
    pub fn data_is_current_under_publication(&self) -> bool {
        self.live.current.load(Ordering::Acquire)
            && self.execution.source_is_live_under_publication()
            && self.env.clock.monotonic() <= self.until
    }
    pub fn check_current(&self) -> Result<(), ApiError> {
        let node = self.node.upgrade().ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unavailable,
                "the original native node was dropped",
            )
        })?;
        node.check_alive()?;
        self.recovery.check()?;
        if node.epoch() != self.epoch || !self.data_is_current_under_publication() {
            return Err(unavailable());
        }
        Ok(())
    }
    /// Takes the cache mutex, the publication fence, for one publication. A
    /// holder in the middle of its critical section is given a small
    /// constant number of attempts ([`PUBLICATION_LOCK_ATTEMPTS`]) to let go;
    /// `None` when it did not. `contended` sees the index of every failed
    /// attempt.
    ///
    /// ADR 0107 lets nothing inside the original authority's fence wait for
    /// a certificate, for I/O or for another authority. This is none of
    /// them: every holder of the mutex runs a short synchronous section that
    /// takes no authentication fence, does no I/O and keeps the guard across
    /// no await, so it lets go without waiting for this publication. The
    /// caller does not hold the mutex itself: the guard exists only inside
    /// [`Self::with_current_publication`], whose `publish` callback must not
    /// publish again. A single `try_lock` would deny the publication
    /// whenever another thread happens to hold the mutex at that instant (a
    /// replay with a model configured answered a spurious 503
    /// `SECRET_UNAVAILABLE` under load).
    fn lock_cache(
        &self,
        mut contended: impl FnMut(u32),
    ) -> Option<std::sync::MutexGuard<'_, CacheState>> {
        for attempt in 0..PUBLICATION_LOCK_ATTEMPTS {
            match self.cache.state.try_lock() {
                Ok(guard) => return Some(guard),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    return Some(poisoned.into_inner());
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    contended(attempt);
                    if attempt < PUBLICATION_LOCK_SPINS {
                        std::hint::spin_loop();
                    } else {
                        std::thread::yield_now();
                    }
                }
            }
        }
        None
    }
    /// Only a concrete final enqueue/cache swap, inside the SAME original admission.
    /// Lock order: original admission -> cache; never call a getter, authority or I/O here.
    /// A contended cache mutex is retried a bounded number of times
    /// ([`Self::lock_cache`]); a certificate that is no longer current is
    /// denied at once.
    pub fn with_current_publication<T>(
        &self,
        denied: impl FnOnce() -> ApiError,
        publish: impl FnOnce() -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let Some(publication) = self.lock_cache(|_| ()) else {
            return Err(denied());
        };
        if publication.native_current.is_pending()
            || !self.data_is_current_under_publication()
            || publication.coverage.as_ref().is_none_or(|coverage| {
                coverage.revision != publication.revision
                    || coverage.epoch != self.epoch
                    || coverage
                        .captured_at
                        .saturating_add(self.cache.settings.refresh)
                        != self.until
            })
            || publication
                .native_certificate_live
                .as_ref()
                .is_none_or(|live| !Arc::ptr_eq(live, &self.live))
        {
            drop(publication);
            return Err(denied());
        }
        publish()
    }
    pub fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
        let held = self.clone();
        Box::pin(async move {
            let stopped = held.recovery.cancelled();
            tokio::pin!(stopped);
            loop {
                let changed = held.live.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if !held.data_is_current_under_publication() {
                    return;
                }
                let remaining = held.until.saturating_sub(held.env.clock.monotonic());
                tokio::select! {
                    biased;
                    () = changed => {},
                    () = held.env.clock.sleep(remaining) => return,
                    () = &mut stopped => return,
                }
            }
        })
    }
}

struct NativeCatalogueCapture {
    at: Duration,
    scopes: BTreeSet<Scope>,
    file_rows: Vec<SecretRowMeta>,
}
struct CurrentName {
    live: Arc<AtomicBool>,
    binding: Option<(Scope, Option<(u64, String)>)>,
}
#[derive(Default)]
struct SecretName {
    lock: Arc<AsyncMutex<()>>,
    current: Option<CurrentName>,
    file_mutation: Option<file_data::FileMutation>,
}
#[derive(Default)]
struct CacheState {
    registry: BTreeMap<(String, u64), pb::SecretVersion>,
    values: BTreeMap<(String, u64), Held>,
    scrub_file: BTreeMap<(String, u64), Arc<Zeroizing<Vec<u8>>>>,
    current: BTreeMap<Scope, (String, u64)>,
    names: BTreeMap<String, SecretName>,
    negative: BTreeMap<(Scope, Option<String>), (Duration, BackendError)>,
    revision: u64,
    /// Per name: the applied LSN of the last record touching it. A name is
    /// certified through a coverage whose base_lsn is at or after this.
    dirty: BTreeMap<String, u64>,
    /// The highest dirty LSN: the whole-inventory gate (all names certified
    /// only when the coverage's base reaches it).
    dirty_max: u64,
    coverage: Option<NativeCoverage>,
    native_certificate_live: Option<Arc<SnapshotLiveness>>,
    native_catalogue_capture: Option<Arc<NativeCatalogueCapture>>,
    bytes: usize,
    /// Names whose last value an effect used was older than `refresh`
    /// (`kronik_secret_stale`).
    stale: BTreeSet<String>,
    native_current: native_current::NativeCurrentState,
    physical: Option<std::sync::Weak<crate::native_execution::Lifecycle>>,
    bound_runtime: std::sync::Weak<SecretRuntime>,
    bound_cache: std::sync::Weak<SecretCache>,
    native_owner: Option<std::sync::Weak<crate::native_execution::NativeExecution>>,
}
/// What a scrub-only copy of `row` is kept under (ADR 0142); `None` for
/// the built-in store, which keeps its own versions.
fn scrub_copy_identity(row: &pb::SecretVersion) -> Option<kronik_privacy::ScrubCopy> {
    (row.backend != "file" && !row.backend.is_empty()).then(|| kronik_privacy::ScrubCopy {
        name: row.name.clone(),
        version: row.version,
        backend: row.backend.clone(),
        canonical_ref: row.canonical_ref.clone(),
        source_version: row.source_version.clone(),
        version_hash: row.version_hash.clone(),
    })
}

fn pattern_reference(row: &pb::SecretVersion) -> Option<pb::SecretRef> {
    if !active(row)
        || row.deleted
        || !kronik_privacy::valid_name(&row.name)
        || row.version_hash.len() != 16
    {
        return None;
    }
    let mut reference = pb::SecretRef {
        name: row.name.clone(),
        version_hash: row.version_hash.clone(),
        ..Default::default()
    };
    reference.set_resolved_version(row.version).ok()?;
    Some(reference)
}

// Privacy provenance only: these identities do not grant operational use of retained bytes.
fn pattern_references(state: &CacheState) -> Option<Vec<pb::SecretRef>> {
    let mut references = Vec::with_capacity(state.values.len() + state.scrub_file.len());
    for key in state.values.keys() {
        references.push(pattern_reference(state.registry.get(key)?)?);
    }
    if !state.scrub_file.is_empty() {
        let mut physical = BTreeMap::new();
        for row in state
            .registry
            .values()
            .filter(|row| active(row) && !row.deleted && row.backend == "file")
        {
            let version = kronik_privacy::secret_backend::file::source_highwater(
                &row.name,
                std::slice::from_ref(row),
                None,
            )
            .ok()?;
            physical.entry((row.name.as_str(), version)).or_insert(row);
        }
        for key in state.scrub_file.keys() {
            references.push(pattern_reference(physical.get(&(key.0.as_str(), key.1))?)?);
        }
    }
    Some(references)
}
// Only a successfully admitted reservation can be completed without reacquiring
// ordinary authority; terminal publication can change its phase, nothing else.
struct AdmittedSecret(pb::SecretVersion);

/// Forks can read already-authorized identities, never initiate provider I/O.
/// Scrub-only retained bytes are deliberately not an operational fallback.
pub struct SecretCache {
    env: Env,
    settings: Settings,
    authorities: BTreeMap<String, Authority>,
    publication: Arc<Mutex<()>>,
    state: Arc<Mutex<CacheState>>,
    revision_changed: Arc<tokio::sync::Notify>,
    /// The output matcher of the last certified inventory (#1914).
    scrubber: CertifiedScrubber,
}
impl SecretCache {
    fn new(
        env: Env,
        settings: Settings,
        backends: &Backends,
        publication: Arc<Mutex<()>>,
        data: &SecretCacheData,
    ) -> Self {
        let authorities = backends
            .ids()
            .filter_map(|id| {
                backends.get(id).map(|source| {
                    (
                        id.to_owned(),
                        Authority {
                            binding: source.binding.clone(),
                            allowed_refs: source.allowed_refs.clone(),
                        },
                    )
                })
            })
            .collect();
        Self {
            env,
            settings,
            authorities,
            publication,
            state: data.state.clone(),
            revision_changed: data.changed.clone(),
            scrubber: CertifiedScrubber::default(),
        }
    }
    fn retire_certificate(state: &mut CacheState) -> RetiredNativeCoverage {
        let live = state.native_certificate_live.take();
        if let Some(live) = &live {
            live.current.store(false, Ordering::Release);
        }
        RetiredNativeCoverage {
            _coverage: state.coverage.take(),
            live,
        }
    }
    fn clear_coverage(&self) {
        let retired = {
            let mut state = lock(&self.state);
            Self::retire_certificate(&mut state)
        };
        drop(retired);
    }
    fn trusted(&self, scope: &Scope) -> bool {
        scope.backend == "file"
            || self.authorities.get(&scope.backend).is_some_and(|source| {
                source.binding == scope.binding
                    && source
                        .allowed_refs
                        .iter()
                        .any(|prefix| lies_under(&scope.reference, prefix))
            })
    }
    fn register(&self, row: pb::SecretVersion) {
        let key = (row.name.clone(), row.version);
        let mut retired = RetiredNativeCoverage::default();
        let mut state = lock(&self.state);
        if state.registry.get(&key).is_some_and(|old| {
            old.phase != Phase::Reserved as i32 && row.phase == Phase::Reserved as i32
        }) {
            return;
        }
        if state.registry.get(&key) != Some(&row) {
            state.registry.insert(key, row.clone());
            state.revision = state.revision.wrapping_add(1);
            retired = Self::retire_certificate(&mut state);
            self.revision_changed.notify_one();
        }
        drop(state);
        drop(retired);
    }
    fn invalidate_file_operational(&self, name: &str, through: u64) {
        let retired;
        let mut state = lock(&self.state);
        retired = Self::retire_certificate(&mut state);
        let CacheState {
            registry, values, ..
        } = &mut *state;
        for (key, held) in values {
            if key.0 == name
                && registry.get(key).is_some_and(|row| {
                    row.backend == "file"
                        && row
                            .source_version
                            .parse::<u64>()
                            .is_ok_and(|physical| physical <= through)
                })
            {
                held.operational = false;
            }
        }
        drop(state);
        drop(retired);
    }
    fn row(&self, scope: &Scope, version: Option<u64>) -> Option<pb::SecretVersion> {
        self.lookup(scope, version, false)
    }
    fn lookup(
        &self,
        scope: &Scope,
        version: Option<u64>,
        sharded: bool,
    ) -> Option<pb::SecretVersion> {
        let state = lock(&self.state);
        match version {
            Some(version) => state
                .registry
                .get(&(scope.name.clone(), version))
                .filter(|row| scope.matches(row, sharded))
                .cloned(),
            None if scope.backend != "file" => state
                .current
                .get(scope)
                .and_then(|key| state.registry.get(key))
                .cloned(),
            None => state
                .registry
                .range((scope.name.clone(), 0)..=(scope.name.clone(), MAX_SECRET_VERSION))
                .rev()
                .map(|(_, row)| row)
                .find(|row| active(row) && scope.matches(row, sharded))
                .cloned(),
        }
    }
    /// The value of `row` that an effect may use: operational and younger
    /// than `refresh`, or than `max_stale` when `allow_stale` (an outage).
    /// Using a value older than `refresh` marks its name stale
    /// (`kronik_secret_stale` and a warning); a younger one clears the mark.
    fn held(&self, row: &pb::SecretVersion, allow_stale: bool) -> Option<Arc<Zeroizing<Vec<u8>>>> {
        let (bytes, changed) = {
            let mut state = lock(&self.state);
            let held = state.values.get(&(row.name.clone(), row.version))?;
            let age = self.env.clock.monotonic().saturating_sub(held.checked);
            let limit = if allow_stale {
                self.settings.max_stale
            } else {
                self.settings.refresh
            };
            if !held.operational || age > limit {
                return None;
            }
            let bytes = held.bytes.clone();
            let stale = row.backend != "file" && age > self.settings.refresh;
            let changed = if stale {
                state.stale.insert(row.name.clone())
            } else {
                state.stale.remove(&row.name)
            };
            (bytes, changed.then_some((stale, age)))
        };
        if let Some((stale, age)) = changed {
            note_stale(row, stale, age);
        }
        Some(bytes)
    }
    /// Whether `scope` has a value an effect could use now, also during an
    /// outage (younger than `max_stale`); marks nothing. For `kronik doctor`.
    fn usable(&self, scope: &Scope) -> bool {
        let Some(row) = self.row(scope, None) else {
            return false;
        };
        // A failure other than `Unavailable` already took the value out of
        // operational use.
        lock(&self.state)
            .values
            .get(&(row.name.clone(), row.version))
            .is_some_and(|held| {
                held.operational
                    && self.env.clock.monotonic().saturating_sub(held.checked)
                        <= self.settings.max_stale
            })
    }
    /// The value an outage lets an effect use: the operational value of the
    /// scope's current version (or of `version`), younger than `max_stale`,
    /// unless a failure other than `Unavailable` revoked it. Never for the
    /// built-in store, which has no outage to bridge.
    fn stale_fallback(&self, scope: &Scope, version: Option<u64>) -> Option<SecretValue> {
        if scope.backend == "file" {
            return None;
        }
        let row = self.row(scope, version)?;
        if !active(&row) || row.deleted {
            return None;
        }
        let exact = version.map(|_| row.source_version.as_str());
        if self
            .negative_version(scope, exact)
            .is_some_and(|error| error != BackendError::Unavailable)
        {
            return None;
        }
        let bytes = self.held(&row, true)?;
        Some(SecretValue {
            meta: meta(&row),
            value: bytes.to_vec(),
        })
    }
    fn insert(
        &self,
        row: &pb::SecretVersion,
        bytes: Arc<Zeroizing<Vec<u8>>>,
        operational: bool,
        stamp: Option<&ReadStamp>,
    ) -> Result<(), ApiError> {
        let mut retired = RetiredNativeCoverage::default();
        let mut state = lock(&self.state);
        if operational
            && stamp.is_none_or(|stamp| {
                !self.read_matches(&state, &row.backend, &row.canonical_ref, stamp)
            })
        {
            return Err(ApiError {
                code: ErrorCode::SecretUnavailable,
                message: String::new(),
                hint: None,
            });
        }
        let key = (row.name.clone(), row.version);
        let previous = state.values.get(&key).map_or(0, |held| held.bytes.len());
        let total = state
            .bytes
            .saturating_sub(previous)
            .checked_add(bytes.len())
            .ok_or_else(unavailable)?;
        if total > MAX_INVENTORY_BYTES
            || (!state.values.contains_key(&key)
                && state.values.len().saturating_add(state.scrub_file.len())
                    >= MAX_INVENTORY_VALUES)
        {
            drop(Self::retire_certificate(&mut state));
            return Err(unavailable());
        }
        let (bytes, checked, operational) = match state.values.get(&key) {
            Some(held) => (
                held.bytes.clone(),
                if operational {
                    self.env.clock.monotonic()
                } else {
                    held.checked
                },
                operational || held.operational,
            ),
            None => {
                retired = Self::retire_certificate(&mut state);
                (bytes, self.env.clock.monotonic(), operational)
            }
        };
        state.bytes = total;
        state.values.insert(
            key,
            Held {
                bytes,
                checked,
                operational,
            },
        );
        let fresh = operational && state.stale.remove(&row.name);
        // A linked row is selected for its link scope through the CURRENT
        // map, which the unversioned resolve of a non-file scope reads. Only
        // an observation of the provider's current version chooses it
        // ([`Node::hold_secret_observation`]); an insert never does. A
        // catalogue observation is not the current value, and neither is the
        // value of a version fetched by its id: after a restart nothing is
        // current, and the crash re-run of a turn that used an older version
        // must not make new effects use that version. A deleted or inactive
        // row releases a pointer that names it.
        if row.backend != "file" && (row.deleted || !active(row)) {
            let scope = Scope::row(row);
            if state
                .current
                .get(&scope)
                .is_some_and(|(name, version)| *name == row.name && *version == row.version)
            {
                state.current.remove(&scope);
            }
        }
        drop(state);
        drop(retired);
        if fresh {
            note_stale(row, false, Duration::ZERO);
        }
        Ok(())
    }
    fn insert_scrub_file(
        &self,
        metadata: &SecretMeta,
        bytes: Arc<Zeroizing<Vec<u8>>>,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.state);
        let key = (metadata.name.clone(), metadata.version);
        if state.scrub_file.contains_key(&key) {
            return Ok(());
        }
        let total = state
            .bytes
            .checked_add(bytes.len())
            .ok_or_else(unavailable)?;
        if total > MAX_INVENTORY_BYTES
            || state.values.len().saturating_add(state.scrub_file.len()) >= MAX_INVENTORY_VALUES
        {
            drop(Self::retire_certificate(&mut state));
            return Err(unavailable());
        }
        state.bytes = total;
        let retired = Self::retire_certificate(&mut state);
        state.scrub_file.insert(key, bytes);
        drop(state);
        drop(retired);
        Ok(())
    }
    fn failure(&self, scope: &Scope, error: BackendError) {
        self.failure_version(scope, None, error);
    }
    /// Remembers that the provider failed for `scope`, and for `version` when
    /// it is that one version, and says so in the log. The line comes when no
    /// failure for the same key is remembered yet, whoever asked (a turn or the
    /// background cycle): one line for each `NEGATIVE_TTL` of a lasting failure.
    /// A version-specific error, including `Denied` and `Invalid`, revokes only
    /// that source version. A failure with no version revokes the scope.
    fn failure_version(&self, scope: &Scope, version: Option<&str>, error: BackendError) {
        // A caller's lease ending says nothing about the backend or the version:
        // never cache it as a negative observation.
        if error == BackendError::Unauthorized {
            return;
        }
        // `fetched` reports a backend that the node does not trust (not
        // configured, another binding, a reference it does not allow) as
        // `Invalid`; the operator should read what is wrong.
        let reason = match error {
            BackendError::Invalid if !self.trusted(scope) => Some("binding"),
            // A name that does not exist is not a failure of the backend.
            BackendError::NotFound => None,
            _ => Some(fetch_result(error)),
        };
        let mut state = lock(&self.state);
        let key = (scope.clone(), version.map(str::to_owned));
        let now = self.env.clock.monotonic();
        let first = state
            .negative
            .get(&key)
            .is_none_or(|(at, _)| now.saturating_sub(*at) >= NEGATIVE_TTL);
        state.negative.insert(key, (now, error));
        state.revision = state.revision.wrapping_add(1);
        let retired = Self::retire_certificate(&mut state);
        if error != BackendError::Unavailable {
            let CacheState {
                registry, values, ..
            } = &mut *state;
            for (key, held) in values {
                if registry.get(key).is_some_and(|row| {
                    Scope::row(row) == *scope
                        && (version.is_none() || version == Some(row.source_version.as_str()))
                }) {
                    held.operational = false;
                }
            }
        }
        drop(state);
        drop(retired);
        if first && let Some(reason) = reason {
            warn_fetch_failed(scope, version, reason);
        }
    }
    fn negative(&self, scope: &Scope) -> Option<BackendError> {
        self.negative_version(scope, None)
    }
    fn negative_version(&self, scope: &Scope, version: Option<&str>) -> Option<BackendError> {
        let state = lock(&self.state);
        state
            .negative
            .get(&(scope.clone(), version.map(str::to_owned)))
            .or_else(|| version.and_then(|_| state.negative.get(&(scope.clone(), None))))
            .and_then(|(at, error)| {
                (self.env.clock.monotonic().saturating_sub(*at) < NEGATIVE_TTL).then_some(*error)
            })
    }
    fn clear_negative(&self, scope: &Scope) {
        self.clear_negative_version(scope, None);
    }
    fn clear_negative_version(&self, scope: &Scope, version: Option<&str>) {
        lock(&self.state)
            .negative
            .remove(&(scope.clone(), version.map(str::to_owned)));
    }

    pub fn cached(
        &self,
        name: &str,
        version: Option<u64>,
        config: &Config,
    ) -> Result<Option<SecretValue>, ApiError> {
        invalid_name(name)?;
        self.cached_in(&Scope::config(name, config), version, false)
    }
    fn cached_in(
        &self,
        scope: &Scope,
        version: Option<u64>,
        sharded: bool,
    ) -> Result<Option<SecretValue>, ApiError> {
        if !self.trusted(scope) {
            return Err(gone());
        }
        let Some(row) = self.lookup(scope, version, sharded) else {
            return if version.is_some() {
                Err(gone())
            } else {
                Ok(None)
            };
        };
        if !active(&row) || row.deleted {
            return if version.is_some() {
                Err(gone())
            } else {
                Ok(None)
            };
        }
        if version.is_none() && Self::file_current_pending(&lock(&self.state), &row) {
            return Err(unavailable());
        }
        let stale = match if version.is_some() {
            self.negative_version(scope, Some(&row.source_version))
        } else {
            self.negative(scope)
        } {
            Some(BackendError::Unavailable) => true,
            Some(error) => return Err(backend_error(error)),
            None => false,
        };
        let bytes = self.held(&row, stale).ok_or_else(unavailable)?;
        Ok(Some(SecretValue {
            meta: meta(&row),
            value: bytes.to_vec(),
        }))
    }
    /// What a fork may compute an unmatched `crypto.*` with (m23 section 6):
    /// the value this process holds for the current version of `config`'s
    /// link of `name`, while it is still authorized (operational, younger
    /// than `max_stale`, not revoked by a definitive failure). Never the
    /// built-in store, never a fetch, and read-only: unlike [`Self::cached`]
    /// it marks no value stale and logs nothing, so a fork never changes
    /// production's `kronik_secret_stale` or its log.
    pub fn fork_value(&self, name: &str, config: &Config) -> Option<SecretValue> {
        if !kronik_privacy::valid_name(name) {
            return None;
        }
        let scope = Scope::config(name, config);
        if scope.backend == "file" || !self.trusted(&scope) {
            return None;
        }
        let row = self.row(&scope, None)?;
        if !active(&row) || row.deleted {
            return None;
        }
        if self
            .negative(&scope)
            .is_some_and(|error| error != BackendError::Unavailable)
        {
            return None;
        }
        let state = lock(&self.state);
        let held = state.values.get(&(row.name.clone(), row.version))?;
        let age = self.env.clock.monotonic().saturating_sub(held.checked);
        (held.operational && age <= self.settings.max_stale).then(|| SecretValue {
            meta: meta(&row),
            value: held.bytes.to_vec(),
        })
    }
    /// Native fingerprint/privacy verification only. Retained bytes never
    /// authorize a reveal, a resend, a fork or an operational provider fallback.
    pub(crate) fn scrub_reference(
        &self,
        reference: &pb::SecretRef,
    ) -> Result<Arc<Zeroizing<Vec<u8>>>, ApiError> {
        let corrupt = || {
            ApiError::new(
                ErrorCode::StorageCorrupt,
                "Invalid recorded secret scrub identity",
            )
        };
        invalid_name(&reference.name).map_err(|_| corrupt())?;
        let version = reference.resolved_version().map_err(|_| corrupt())?;
        let key = (reference.name.clone(), version);
        let state = lock(&self.state);
        let row = state.registry.get(&key).ok_or_else(unavailable)?;
        if !active(row) || row.version_hash != reference.version_hash {
            return Err(corrupt());
        }
        state
            .values
            .get(&key)
            .map(|held| held.bytes.clone())
            .ok_or_else(unavailable)
    }

    fn complete(&self, epoch: u64) -> bool {
        let state = lock(&self.state);
        !state.native_current.is_pending()
            && state.coverage.as_ref().is_some_and(|coverage| {
                epoch == coverage.epoch
                    && coverage.base_lsn >= state.dirty_max
                    && self.unexpired(coverage.captured_at)
            })
    }

    /// A certificate is current for `refresh` after the capture it was built
    /// from, as its publications are ([`SecretSnapshotPublication`]'s
    /// `until`), and the cycle's next pass begins before then
    /// ([`next_pass_at`]). A rebuild does not retire it when it begins
    /// (#990), so one that fails leaves the certificate to expire here.
    fn unexpired(&self, captured_at: Duration) -> bool {
        self.env.clock.monotonic() <= captured_at.saturating_add(self.settings.refresh)
    }

    /// Certified scrub inventory shares the existing controlled buffers; it grants no operational access.
    #[allow(clippy::type_complexity)]
    pub fn values(&self, epoch: u64) -> Result<Vec<(String, Arc<Zeroizing<Vec<u8>>>)>, ApiError> {
        Ok(self.native_snapshot(epoch)?.values)
    }
    fn native_snapshot(&self, epoch: u64) -> Result<CertifiedSecretSnapshot, ApiError> {
        let state = lock(&self.state);
        self.native_snapshot_locked(&state, epoch)
    }
    fn native_snapshot_locked(
        &self,
        state: &CacheState,
        epoch: u64,
    ) -> Result<CertifiedSecretSnapshot, ApiError> {
        let NativeCoverage {
            revision,
            epoch: at_epoch,
            captured_at,
            fingerprint,
            references,
            base_lsn,
        } = state.coverage.clone().ok_or_else(unavailable)?;
        if state.native_current.is_pending() || !self.unexpired(captured_at) {
            return Err(unavailable());
        }
        if state.dirty_max > base_lsn {
            return Err(unavailable());
        }
        if epoch != at_epoch {
            return Err(unavailable());
        }
        let _ = revision;
        let values = state
            .values
            .iter()
            .map(|((name, _), held)| (name.clone(), held.bytes.clone()))
            .chain(
                state
                    .scrub_file
                    .iter()
                    .map(|((name, _), bytes)| (name.clone(), bytes.clone())),
            )
            .collect::<Vec<_>>();
        if references.as_ref().is_some_and(|references| {
            references.len() != values.len()
                || references
                    .iter()
                    .zip(&values)
                    .any(|(reference, (name, _))| &reference.name != name)
        }) {
            return Err(unavailable());
        }
        Ok(CertifiedSecretSnapshot {
            values,
            fingerprint,
            references,
        })
    }
}

/// Certified values and their immutable native coverage identity travel together.
pub struct CertifiedSecretSnapshot {
    pub values: Vec<(String, Arc<Zeroizing<Vec<u8>>>)>,
    pub fingerprint: [u8; 32],
    /// Privacy pattern provenance only; None means an actual needle lacks a proven identity.
    pub references: Option<Arc<[pb::SecretRef]>>,
}

pub struct SecretRuntime {
    env: Env,
    file: Arc<SecretStore>,
    file_source: FileBackend,
    backends: Backends,
    settings: Settings,
    cache: Arc<SecretCache>,
    inventory: AsyncMutex<()>,
    /// Serializes the writers of the coverage watermark file.
    watermark_io: AsyncMutex<()>,
    /// The retained version the last failed certification could not get, for
    /// the warning of the cycle that retries it: a name, a version, a backend
    /// and a category, never a value.
    failed_row: Mutex<Option<String>>,
    /// What certification has cost since the node started.
    stats: CertificationStats,
    /// What the background cycle is doing.
    cycle: CycleState,
    /// Each backend's last answer, for `kronik secret backends` and doctor.
    health: Mutex<BTreeMap<String, BackendHealth>>,
    /// The external versions that have a scrub-only copy in
    /// `keys/secrets.db` (ADR 0142), so a copy is written once. A version
    /// whose copy does not open when it is read is taken out again.
    copies: Mutex<BTreeSet<(String, u64)>>,
    initialized: AtomicBool,
    background: AtomicBool,
    /// The outcome of the cycle's last pass.
    certified: PassOutcome,
    /// Test hook: the next native-current finish returns unavailable after
    /// the records are applied, so the applier abandons the bookkeeping.
    #[cfg(test)]
    fail_next_native_finish: AtomicBool,
}
/// A rebuild window held open by a test ([`Node::hold_secret_rebuild_window`]).
#[doc(hidden)]
pub struct SecretRebuildWindow<'a> {
    _rebuilds: tokio::sync::MutexGuard<'a, ()>,
}

/// The passes of the background cycle, in one word: the passes that have
/// finished in the high half, those in progress in the low half. A single
/// load is then a consistent picture of the cycle. Relaxed is enough: nothing
/// is published through the word, and tests are its only readers.
#[derive(Default)]
struct CycleState(std::sync::atomic::AtomicU64);
impl CycleState {
    const ONE_FINISHED: u64 = 1 << 32;

    fn begin(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// One pass fewer in progress, one more finished.
    fn end(&self) {
        self.0.fetch_add(Self::ONE_FINISHED - 1, Ordering::Relaxed);
    }

    /// At least one pass has finished.
    fn has_finished(&self) -> bool {
        self.0.load(Ordering::Relaxed) >= Self::ONE_FINISHED
    }

    /// At least one pass has finished and none is in progress.
    fn settled(&self) -> bool {
        let word = self.0.load(Ordering::Relaxed);
        word >= Self::ONE_FINISHED && word & (Self::ONE_FINISHED - 1) == 0
    }
}

/// The outcome of the cycle's last pass: the revision it ran for and whether
/// it left a certificate. Both are in one word, the revision above the lowest
/// bit, so that a load never pairs the revision of one pass with the outcome
/// of another. Not a `tokio::sync::watch`, whose waiters wake in an order
/// that differs between two runs of one seed (ADR 0004).
#[derive(Default)]
struct PassOutcome {
    word: std::sync::atomic::AtomicU64,
    published: tokio::sync::Notify,
}
impl PassOutcome {
    fn get(&self) -> (u64, bool) {
        let word = self.word.load(Ordering::Acquire);
        (word >> 1, word & 1 == 1)
    }

    fn publish(&self, revision: u64, certified: bool) {
        self.word
            .store(revision << 1 | u64::from(certified), Ordering::Release);
        self.published.notify_waiters();
    }

    /// Resolves at the next [`Self::publish`], also one of the same outcome.
    /// The caller takes this before it reads the outcome with [`Self::get`]:
    /// a pass published after the read is then not missed.
    fn next(&self) -> tokio::sync::futures::Notified<'_> {
        self.published.notified()
    }
}

/// What certifying the inventory has cost since the node started: the
/// builds it ran, the scans of the log they began, the log records the
/// builds that finished read and the effect requests of erased subjects they
/// met. The numbers are in the "secret inventory certified" log line, and
/// what the tests of the watermark read.
#[derive(Default)]
struct CertificationStats {
    builds: std::sync::atomic::AtomicU64,
    scans: std::sync::atomic::AtomicU64,
    records: std::sync::atomic::AtomicU64,
    erased: std::sync::atomic::AtomicU64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SecretBackendStatus {
    pub id: String,
    pub kind: String,
    pub binding: String,
    pub configured: bool,
    pub inventory_complete: bool,
    /// When this node last got an answer from the backend (wall ms).
    pub last_success_ms: Option<u64>,
    /// When a request of this node to the backend last failed (wall ms),
    /// and how: unavailable, denied, not_found, version_gone or invalid.
    pub last_error_ms: Option<u64>,
    pub last_error: Option<String>,
    /// Names linked to the backend that have no value an effect could use
    /// now: the next effect that needs one asks the backend for it.
    pub uncached: Vec<String>,
}

/// What a node last heard from one backend.
#[derive(Clone, Debug, Default)]
struct BackendHealth {
    last_success_ms: Option<u64>,
    last_error: Option<(u64, &'static str)>,
}
impl SecretRuntime {
    /// Whether waiting for the certificate can end well: the cycle runs, and
    /// its last pass did not fail. While the backend is down every pass
    /// fails, and a wait would only add its bound to every request.
    fn rebuild_may_certify(&self) -> bool {
        self.background.load(Ordering::Acquire)
            && (!self.cycle.has_finished() || self.certified.get().1)
    }

    /// Registers applied secret rows into the certification cache as the
    /// applier applies them: the registry is the applied projection, fed by
    /// the applier rather than by later store queries racing its lag.
    pub(crate) fn register_applied(&self, row: pb::SecretVersion) {
        // The durable format fence is a `SecretVersion` record with no name
        // and version zero; it initializes the store's format floor, it is
        // not a secret, and it must not enter the certificate's registry or
        // dirty tracking.
        if row.name.is_empty() || row.version == 0 {
            return;
        }
        self.cache.register(row);
    }

    /// Abandons an in-flight native-current apply's bookkeeping after an
    /// availability-class publish failure (see `NativeCurrentState::abandon`).
    /// `applied` is the store's applied LSN. The wait clears only when that
    /// cut is applied and the required config epoch is already satisfied.
    pub(crate) fn abandon_in_flight_apply(&self, cut: u64, applied: u64) {
        lock(&self.cache.state).native_current.abandon(cut, applied);
    }

    /// Wakes the background rebuild after an availability-class degrade:
    /// the certified catalogue stays retired and the cycle retries promptly.
    pub(crate) fn schedule_rebuild(&self) {
        self.cache.revision_changed.notify_one();
    }

    pub(crate) fn new(
        env: Env,
        file: Arc<SecretStore>,
        backends: Backends,
        settings: Settings,
        publication: Arc<Mutex<()>>,
        physical: &Arc<crate::native_execution::Lifecycle>,
    ) -> Result<Arc<Self>, kronik_privacy::PrivacyError> {
        let data = file
            .data()
            .ok_or(kronik_privacy::PrivacyError::SecretStoreUnowned)?;
        let actual: &dyn std::any::Any = data.as_ref();
        let data = actual
            .downcast_ref::<SecretCacheData>()
            .ok_or(kronik_privacy::PrivacyError::SecretStoreUnowned)?;
        let cache = Arc::new(SecretCache::new(
            env.clone(),
            settings.clone(),
            &backends,
            publication,
            data,
        ));
        let file_source = FileBackend::new(env.clone(), file.clone());
        let runtime = Arc::new(Self {
            env,
            file,
            file_source,
            backends,
            settings,
            cache,
            inventory: AsyncMutex::new(()),
            watermark_io: AsyncMutex::new(()),
            stats: CertificationStats::default(),
            cycle: CycleState::default(),
            health: Mutex::new(BTreeMap::new()),
            copies: Mutex::new(BTreeSet::new()),
            failed_row: Mutex::new(None),
            initialized: AtomicBool::new(false),
            background: AtomicBool::new(false),
            certified: PassOutcome::default(),
            #[cfg(test)]
            fail_next_native_finish: AtomicBool::new(false),
        });
        runtime.cache.bind_physical(physical, &runtime)?;
        Ok(runtime)
    }
    fn name_lock(&self, name: &str) -> Arc<AsyncMutex<()>> {
        let mut state = lock(&self.cache.state);
        if let Some(slot) = state.names.get(name) {
            return slot.lock.clone();
        }
        let slot = SecretName::default();
        let held = slot.lock.clone();
        state.names.insert(name.to_owned(), slot);
        held
    }
    fn ready(&self) -> Result<(), ApiError> {
        if self.initialized.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(unavailable())
        }
    }
    /// Remembers which retained version a certification failed on and why.
    fn note_failed_row(&self, row: &pb::SecretVersion, reason: impl std::fmt::Display) {
        let backend = if row.backend.is_empty() {
            "file"
        } else {
            row.backend.as_str()
        };
        *lock(&self.failed_row) = Some(format!(
            "{}@v{} on {backend}: {reason}",
            row.name, row.version
        ));
    }
    /// What [`Self::note_failed_row`] last remembered, once.
    fn take_failed_row(&self) -> String {
        lock(&self.failed_row).take().unwrap_or_default()
    }
    /// Counts one request to an external backend (`kronik_secret_fetch_total`,
    /// `kronik_secret_fetch_seconds`) and keeps its outcome for `kronik
    /// secret backends` and `kronik doctor`. A caller whose authority ended
    /// learned nothing about the backend.
    fn observe_fetch(&self, backend: &str, started: Duration, result: Result<(), BackendError>) {
        let elapsed = self.env.clock.monotonic().saturating_sub(started);
        let label = result.err().map_or("ok", fetch_result);
        kronik_metrics::inc(
            "kronik_secret_fetch_total",
            &[("backend", backend), ("result", label)],
        );
        kronik_metrics::observe(
            "kronik_secret_fetch_seconds",
            &[("backend", backend)],
            elapsed,
        );
        let wall = self.env.clock.wall_ms();
        let mut health = lock(&self.health);
        let entry = health.entry(backend.to_owned()).or_default();
        match result {
            Ok(()) => entry.last_success_ms = Some(wall),
            Err(BackendError::Unauthorized) => {}
            Err(_) => entry.last_error = Some((wall, label)),
        }
    }
    fn source(
        &self,
        scope: &Scope,
    ) -> Result<&kronik_privacy::secret_backend::config::Source, ApiError> {
        let source = self.backends.get(&scope.backend).ok_or_else(gone)?;
        if source.binding != scope.binding {
            return Err(gone());
        }
        if !source.allows(&scope.reference) {
            return Err(ApiError::new(
                ErrorCode::SecretRefNotAllowed,
                "The reference is not allowed by trusted backend configuration",
            ));
        }
        Ok(source)
    }
    async fn fetched(
        &self,
        scope: &Scope,
        version: Option<&str>,
        original: AuthLease,
    ) -> Result<StampedFetched, BackendError> {
        original.check().map_err(|_| BackendError::Unauthorized)?;
        let stamp = self.cache.read_stamp(scope)?;
        let result = if scope.backend == "file" {
            self.file_source
                .fetch(
                    &scope.reference,
                    Some(version.ok_or(BackendError::Invalid)?),
                    original.clone(),
                )
                .await
        } else {
            let source = self.source(scope).map_err(|_| BackendError::Invalid)?;
            let started = self.env.clock.monotonic();
            let result = self
                .env
                .timeout(self.settings.fetch_timeout, async {
                    source
                        .client
                        .fetch(&scope.reference, version, original.clone())
                        .await
                })
                .await
                .unwrap_or(Err(BackendError::Unavailable));
            self.observe_fetch(
                &scope.backend,
                started,
                result.as_ref().map(|_| ()).map_err(|error| *error),
            );
            result
        };
        original.check().map_err(|_| BackendError::Unauthorized)?;
        let Fetched {
            value,
            source_version,
            canonical_ref,
        } = result?;
        if !self.cache.read_matches(
            &lock(&self.cache.state),
            &scope.backend,
            &scope.canonical,
            &stamp,
        ) {
            return Err(BackendError::Unavailable);
        }
        Ok(StampedFetched {
            value,
            source_version,
            canonical_ref,
            stamp,
        })
    }
    async fn fetched_pinned(
        &self,
        expected: &pb::SecretVersion,
        original: AuthLease,
    ) -> Result<StampedFetched, BackendError> {
        let scope = Scope::row(expected);
        let version = Some(expected.source_version.as_str());
        let fetched = self.fetched(&scope, version, original).await?;
        self.validate(&scope, &fetched, version)?;
        if self
            .file
            .version_hash(&expected.name, expected.version, &fetched.value)
            .map_err(|_| BackendError::Invalid)?
            != expected.version_hash
        {
            return Err(BackendError::Invalid);
        }
        Ok(fetched)
    }
    fn validate(
        &self,
        scope: &Scope,
        fetched: &StampedFetched,
        version: Option<&str>,
    ) -> Result<(), BackendError> {
        if fetched.canonical_ref != scope.canonical
            || fetched.source_version.is_empty()
            || fetched.source_version.len() > 4096
            || fetched.source_version.chars().any(char::is_control)
            || version.is_some_and(|version| fetched.source_version != version)
        {
            Err(BackendError::Invalid)
        } else {
            Ok(())
        }
    }
    /// The scrub-only copy kept for the recorded external version `row`
    /// (ADR 0142), when there is one that opens: for the scrub inventory
    /// only, never an operational value. A copy that does not open is
    /// treated as missing and logged, and no longer counts as kept: the
    /// version is then fetched, and its value replaces the copy.
    async fn scrub_copy(&self, row: &pb::SecretVersion) -> Option<Zeroizing<Vec<u8>>> {
        let copy = scrub_copy_identity(row)?;
        let file = self.file.clone();
        let read = self
            .env
            .blocking("secret-scrub-copy", move || file.scrub_copy(&copy))
            .await?;
        match read {
            Ok(value) => value,
            Err(error) => {
                lock(&self.copies).remove(&(row.name.clone(), row.version));
                tracing::warn!(
                    target: "kronik::secrets",
                    name = %row.name,
                    version = row.version,
                    backend = %row.backend,
                    error = %error,
                    "the scrub-only copy of a secret version does not open; the version is \
                     fetched instead"
                );
                None
            }
        }
    }

    /// Keeps `value` as the scrub-only copy of the recorded external version
    /// `row` (ADR 0142), unless it has one that opens. Failing to keep it
    /// fails nothing: it is logged, and the next inventory rebuild that
    /// fetches the version keeps it then.
    async fn keep_scrub_copy(&self, row: &pb::SecretVersion, value: &[u8]) {
        let Some(copy) = scrub_copy_identity(row) else {
            return;
        };
        let key = (row.name.clone(), row.version);
        if lock(&self.copies).contains(&key) {
            return;
        }
        let written = match self.env.random_bytes::<24>() {
            Ok(nonce) => {
                let file = self.file.clone();
                let value = Zeroizing::new(value.to_vec());
                let wall_ms = self.env.clock.wall_ms();
                self.env
                    .blocking("secret-scrub-copy-write", move || {
                        file.put_scrub_copy(&copy, &value, nonce, wall_ms)
                    })
                    .await
            }
            Err(error) => Some(Err(error.into())),
        };
        match written {
            Some(Ok(_)) => {
                lock(&self.copies).insert(key);
            }
            Some(Err(error)) => tracing::warn!(
                target: "kronik::secrets",
                name = %row.name,
                version = row.version,
                backend = %row.backend,
                error = %error,
                "could not keep the scrub-only copy of a secret version; the next inventory \
                 rebuild that fetches it retries"
            ),
            None => {}
        }
    }

    /// Deletes the copies that are not of an active external version of
    /// `rows` as it is recorded (one written for a version whose record never
    /// became active, before a crash), and remembers the rest that open. A
    /// sweep that fails is logged and stops nothing: a stray copy is never
    /// read for a version it does not match, and the next start sweeps again.
    async fn sweep_scrub_copies(&self, rows: &[pb::SecretVersion]) {
        let wanted: Vec<kronik_privacy::ScrubCopy> = rows
            .iter()
            .filter(|row| active(row))
            .filter_map(scrub_copy_identity)
            .collect();
        let file = self.file.clone();
        let kept = self
            .env
            .blocking("secret-scrub-copy-sweep", move || {
                let mut kept = BTreeSet::new();
                for copy in file.scrub_copy_identities()? {
                    if !wanted.contains(&copy) {
                        file.delete_scrub_copy(&copy.name, copy.version)?;
                    } else if matches!(file.scrub_copy(&copy), Ok(Some(_))) {
                        // Only a copy that opens is known: the next time
                        // the node holds the version's value, it replaces
                        // one that does not.
                        kept.insert((copy.name, copy.version));
                    }
                }
                Ok::<_, kronik_privacy::PrivacyError>(kept)
            })
            .await;
        match kept {
            Some(Ok(kept)) => *lock(&self.copies) = kept,
            Some(Err(error)) => tracing::warn!(
                target: "kronik::secrets",
                error = %error,
                "could not sweep the scrub-only copies of secret versions"
            ),
            None => {}
        }
    }

    async fn retained_file_bytes(
        &self,
        name: &str,
        physical: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let file = self.file.clone();
        let name = name.to_owned();
        self.env
            .blocking("secret-file-scrub", move || {
                let value = file
                    .retained_version_for_scrub(&name, physical)
                    .map_err(|_| unavailable())?
                    .ok_or_else(unavailable)?;
                Ok(Zeroizing::new(value.value))
            })
            .await
            .ok_or_else(unavailable)?
    }
    async fn file_rows(&self) -> Result<Vec<SecretRowMeta>, ApiError> {
        let file = self.file.clone();
        self.env
            .blocking("secret-file-metadata", move || {
                let mut result = Vec::new();
                let mut cursor: Option<(String, u64)> = None;
                loop {
                    let page = file
                        .metadata_page(
                            cursor
                                .as_ref()
                                .map(|(name, version)| (name.as_str(), *version)),
                            true,
                        )
                        .map_err(|_| unavailable())?;
                    if page.is_empty() {
                        return Ok(result);
                    }
                    if result.len().saturating_add(page.len()) > MAX_INVENTORY_VALUES {
                        return Err(unavailable());
                    }
                    let last = page
                        .last()
                        .map(|row| (row.meta.name.clone(), row.meta.version))
                        .ok_or_else(unavailable)?;
                    if cursor.as_ref().is_some_and(|cursor| *cursor >= last) {
                        return Err(unavailable());
                    }
                    let full = page.len() == 256;
                    result.extend(page);
                    cursor = Some(last);
                    if !full {
                        return Ok(result);
                    }
                }
            })
            .await
            .ok_or_else(unavailable)?
    }
}

/// [`Node::foreign_secret_source`]: a foreign actor's start, and `foreign
/// add`, resolve a secret as an effect does, through the cache, with the
/// configuration of the moment. A version a start observes first is recorded
/// like any other.
pub(crate) struct ForeignSecretSource {
    pub(crate) node: std::sync::Weak<Node>,
    pub(crate) original: AuthLease,
}
impl kronik_effects::foreign::ForeignSecrets for ForeignSecretSource {
    fn current(
        &self,
        name: &str,
    ) -> kronik_core::env::BoxFuture<'static, Result<Option<Zeroizing<Vec<u8>>>, ApiError>> {
        let node = self.node.clone();
        let original = self.original.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let node = node.upgrade().ok_or_else(unavailable)?;
            let config = node.config_now();
            Ok(node
                .resolve_secret(&name, None, &config, original)
                .await?
                .map(|secret| Zeroizing::new(secret.value)))
        })
    }
}

async fn owned<T, F, Fut>(node: &Node, run: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(Arc<Node>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, ApiError>> + Send + 'static,
{
    let me = node.me().ok_or_else(unavailable)?;
    node.env
        .spawn("secret-intent", run(me))
        .await
        .ok_or_else(unavailable)?
}

impl Node {
    fn runtime(&self) -> Result<&Arc<SecretRuntime>, ApiError> {
        self.secret_runtime.as_ref().ok_or_else(unavailable)
    }
    /// Publishes a configuration epoch and retires the certificate, which
    /// was built for the epoch before.
    ///
    /// This does not wake the secret cycle. Both publishers recertify from
    /// the cached catalogue right afterwards
    /// ([`Node::recertify_cached_secret_inventory`]), and that wakes the cycle
    /// only if it could not restore the certificate. A wake here ran the
    /// cycle's full rebuild after every epoch change, which nothing needed;
    /// until #990 that rebuild began by clearing the certificate the change
    /// had just restored, and the next request found no inventory until the
    /// rebuild ended and recorded the placeholder for its mutation's reason.
    pub(crate) fn publish_secret_config_epoch(&self, publish_epoch: impl FnOnce()) {
        let Some(runtime) = &self.secret_runtime else {
            publish_epoch();
            return;
        };
        let retired = {
            let mut state = lock(&runtime.cache.state);
            state.revision = state.revision.wrapping_add(1);
            let retired = SecretCache::retire_certificate(&mut state);
            publish_epoch();
            state.native_current.configured(self.epoch());
            retired
        };
        drop(retired);
    }
    pub fn secret_cache(&self) -> Option<Arc<SecretCache>> {
        self.secret_runtime
            .as_ref()
            .map(|runtime| runtime.cache.clone())
    }
    /// The output matcher of a certified snapshot (#1914). The node keeps one
    /// while the coverage's fingerprint is unchanged, so a response or a
    /// webhook delivery does not build it from the whole inventory each time.
    pub fn certified_scrubber(
        &self,
        snapshot: &CertifiedSecretSnapshot,
    ) -> Result<Arc<CompiledScrubber<'static>>, ScrubError> {
        self.secret_cache()
            .ok_or(ScrubError::MatcherUnavailable)?
            .scrubber
            .get(snapshot)
    }
    /// The output matcher of `sent`, the inventory shard 0's API sends with
    /// a read of this shard (#2150). The node keeps one while the names and
    /// values it is sent are the same, as [`Node::certified_scrubber`] does
    /// for its own inventory, so a read does not build it from the whole
    /// inventory each time.
    pub fn sent_scrubber(
        &self,
        sent: &[(String, Arc<Zeroizing<Vec<u8>>>)],
    ) -> Result<Arc<CompiledScrubber<'static>>, ScrubError> {
        self.sent_scrubber.get(sent)
    }
    /// [`Node::certified_scrubber`] as a [`LogScrubber`]. A matcher that
    /// cannot be built withholds every field, as one built per item does.
    pub(crate) fn log_scrubber(&self, snapshot: &CertifiedSecretSnapshot) -> LogScrubber<'static> {
        LogScrubber::compiled(self.certified_scrubber(snapshot).ok())
    }
    /// [`Node::secret_values`] as a scrubber over the matcher the node keeps
    /// for them (#1938): audit text, an audit page and metric labels match
    /// one secrets publication with one matcher, not one per field or item.
    pub fn secret_scrubber(&self) -> Result<LogScrubber<'static>, ApiError> {
        Ok(self.log_scrubber(&self.native_secret_snapshot()?))
    }
    /// Native-only: member factories bind their physical global certificate instead.
    pub fn native_secret_snapshot(&self) -> Result<CertifiedSecretSnapshot, ApiError> {
        self.check_alive()?;
        let epoch = self.epoch();
        let snapshot = match self.runtime()?.cache.native_snapshot(epoch) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                // A reader that finds the catalogue uncertified wakes the
                // rebuild. The exporter and the CLI retry the documented
                // window, and a cycle parked on its periodic tick must not
                // make a read-only workload wait the whole tick for a
                // certificate its own demand needs.
                self.runtime()?.cache.revision_changed.notify_one();
                return Err(error);
            }
        };
        if self.epoch() != epoch {
            return Err(unavailable());
        }
        self.check_alive()?;
        if let Err(error) = self.probe_store_identity() {
            self.runtime()?.cache.revision_changed.notify_one();
            return Err(error);
        }
        Ok(snapshot)
    }

    /// The certificate must cover the retained bytes' physical readability:
    /// on every certified read, every active native ledger row's retained
    /// bytes must still load from the store. A replaced, damaged or
    /// unloadable store retires the certificate, so scrubbed reads stall
    /// instead of answering from a snapshot whose backing bytes are gone.
    /// The probe is one row load per active secret — it keeps the whole-log
    /// rescan out of the read path, not the values themselves.
    fn probe_store_identity(&self) -> Result<(), ApiError> {
        let runtime = self.runtime()?;
        let rows = {
            let state = lock(&runtime.cache.state);
            state
                .registry
                .values()
                .filter(|row| active(row) && row.backend == "file")
                .cloned()
                .collect::<Vec<_>>()
        };
        for row in rows {
            let physical: u64 = row.source_version.parse().map_err(|_| unavailable())?;
            // The retained load covers live values and deleted rows (they
            // stay scrub needles) alike, and decrypts under the store's
            // keyed identity, which fails on any ciphertext damage or store
            // replacement.
            let readable = runtime
                .file
                .retained_version_for_scrub(&row.name, physical)
                .map_err(|_| unavailable())?
                .is_some();
            if !readable {
                runtime.cache.clear_coverage();
                return Err(unavailable());
            }
        }
        Ok(())
    }
    /// Snapshot and its held generation are captured under ONE registry/value lock.
    pub fn native_secret_snapshot_with_publication(
        &self,
    ) -> Result<(Arc<CertifiedSecretSnapshot>, SecretSnapshotPublication), ApiError> {
        // Demand wakes the rebuild: the exporter polls this gate, and a
        // cycle parked on its periodic tick must not make a read-only
        // workload wait the whole tick for a certificate its own demand
        // needs.
        if let Some(runtime) = &self.secret_runtime
            && !runtime.cache.complete(self.epoch())
        {
            runtime.cache.revision_changed.notify_one();
        }
        self.check_alive()?;
        let node = Arc::downgrade(&self.me().ok_or_else(unavailable)?);
        let execution = self.native_snapshot_execution();
        let recovery = self.native_recovery_authority()?;
        let cache = self.runtime()?.cache.clone();
        let epoch = self.epoch();
        // The events of a failed capture are logged after the cache mutex is
        // released: it is the publication fence, and nothing under it does I/O
        // ([`SecretSnapshotPublication::lock_cache`]).
        enum Missed {
            Snapshot(ApiError),
            LiveToken,
        }
        let captured = {
            let state = lock(&cache.state);
            match cache.native_snapshot_locked(&state, epoch) {
                Err(error) => Err(Missed::Snapshot(error)),
                Ok(snapshot) => match state.native_certificate_live.clone() {
                    None => Err(Missed::LiveToken),
                    Some(live) => {
                        let at = state
                            .coverage
                            .as_ref()
                            .map_or(self.env.clock.monotonic(), |coverage| coverage.captured_at);
                        Ok((snapshot, live, at))
                    }
                },
            }
        };
        let (snapshot, live, at) = match captured {
            Ok(captured) => captured,
            Err(Missed::Snapshot(error)) => {
                tracing::warn!(step = "snapshot", code = %error.code, "publication snapshot failed");
                return Err(error);
            }
            Err(Missed::LiveToken) => {
                tracing::warn!(step = "live", "publication live token missing");
                return Err(unavailable());
            }
        };
        let publication = SecretSnapshotPublication {
            node,
            env: self.env.clone(),
            execution,
            recovery,
            cache,
            live,
            epoch,
            until: at.saturating_add(self.runtime()?.settings.refresh),
        };
        if let Err(error) = publication.check_current() {
            tracing::warn!(
                step = "current",
                code = %error.code,
                message = %error.message,
                "publication check_current failed"
            );
            return Err(error);
        }
        if let Err(error) = self.probe_store_identity() {
            tracing::warn!(step = "probe", code = %error.code, "publication probe failed");
            return Err(error);
        }
        Ok((Arc::new(snapshot), publication))
    }
    // As SecretCache::values: the scrub inventory's shape is the API.
    #[allow(clippy::type_complexity)]
    pub fn secret_values(&self) -> Result<Vec<(String, Arc<Zeroizing<Vec<u8>>>)>, ApiError> {
        Ok(self.native_secret_snapshot()?.values)
    }

    /// The scrub inventory for text that is about to be written to the log,
    /// such as the reason of a mutation. While the certificate is retired
    /// this waits for the rebuild that restores it: one fetch window and a
    /// margin for a rebuild that was already in flight, which is long enough
    /// for the windows of a healthy node (milliseconds, or the length of a
    /// rebuild).
    /// `None` when the node is stopping or the wait runs out; the caller
    /// then proceeds with the fail-closed withholding, never with a
    /// plaintext reason. A read does not wait: it answers 503 while the
    /// inventory is not certified.
    ///
    /// It does not wait for a rebuild that is failing: once the cycle's last
    /// pass has failed, as every pass does while a backend is down, the
    /// answer is `None` at once. An outage must not stop work that does not
    /// need the secret (I10), and a wait would add its whole bound to every
    /// mutation for as long as the outage lasts.
    ///
    /// Call it before taking a lock. The cycle's pass and the rebuild take
    /// the per-name locks of the names they visit, and a caller that holds
    /// one while it waits waits for itself until the bound runs out.
    #[allow(clippy::type_complexity)]
    pub async fn certified_secret_values(&self) -> Option<Vec<(String, Arc<Zeroizing<Vec<u8>>>)>> {
        Some(self.wait_for_secret_snapshot(true).await?.values)
    }

    /// [`Node::certified_secret_values`] as a scrubber over the matcher the
    /// node keeps for them, as [`Node::secret_scrubber`] (#1938).
    pub async fn certified_secret_scrubber(&self) -> Option<LogScrubber<'static>> {
        Some(self.log_scrubber(&self.wait_for_secret_snapshot(true).await?))
    }

    /// The loop behind [`Node::certified_secret_values`]. An audit event
    /// waits out its whole bound (`give_up_when_failing` false), also while
    /// the rebuild fails.
    pub(crate) async fn wait_for_secret_snapshot(
        &self,
        give_up_when_failing: bool,
    ) -> Option<CertifiedSecretSnapshot> {
        let runtime = self.secret_runtime.as_ref()?;
        let mut polls = 0u32;
        let mut deadline = None;
        loop {
            if let Ok(snapshot) = self.native_secret_snapshot() {
                return Some(snapshot);
            }
            if self.check_alive().is_err()
                || (give_up_when_failing && !runtime.rebuild_may_certify())
            {
                return None;
            }
            let deadline = *deadline.get_or_insert_with(|| {
                self.env.clock.monotonic().saturating_add(
                    self.fetch_timeout_for_coverage()
                        .saturating_add(Duration::from_secs(5)),
                )
            });
            if self.env.clock.monotonic() >= deadline {
                return None;
            }
            // A failed read has woken the rebuild once. Keep the demand
            // visible: a cycle parked in its failure backoff retries now
            // rather than after the backoff, and one wake per 200 ms keeps
            // the churn bounded while a whole scan runs.
            if polls.is_multiple_of(20) {
                self.wake_rebuild();
            }
            polls = polls.wrapping_add(1);
            self.env.clock.sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits out a rebuild window before the reason of a mutation is
    /// scrubbed under its locks. See [`Node::certified_secret_values`]: call
    /// this before taking any of them. What the mutation scrubs against is
    /// read again under the locks, and is withheld if the inventory was
    /// retired once more in between.
    pub(crate) async fn wait_out_rebuild_window(&self) {
        let _ = self.certified_secret_values().await;
    }

    /// Test seam: retires the certificate and keeps the secret cycle's full
    /// rebuilds from running while the returned guard lives, so that a test
    /// holds a rebuild window open for as long as it needs. Dropping the
    /// guard lets the cycle rebuild, woken by whoever waits for it.
    #[doc(hidden)]
    pub async fn hold_secret_rebuild_window(&self) -> Option<SecretRebuildWindow<'_>> {
        let runtime = self.secret_runtime.as_ref()?;
        let rebuilds = runtime.inventory.lock().await;
        runtime.cache.clear_coverage();
        Some(SecretRebuildWindow {
            _rebuilds: rebuilds,
        })
    }
    /// The audit of a secret mutation. A caller that withholds the reason
    /// whatever the inventory holds (a link) needs no inventory for it
    /// (#964).
    fn secret_audit(&self, audit: &pb::Audit, withhold: bool) -> Result<pb::Audit, ApiError> {
        if audit.reason.trim().is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "An audit reason is required",
            ));
        }
        let mut audit = audit.clone();
        if withhold {
            audit.reason = crate::scrub::for_log(&audit.reason, None);
            return Ok(audit);
        }
        // An operator reason requires a certified inventory: an unreadable
        // one refuses the mutation (#268). Callers have waited out the
        // rebuild window before taking their locks.
        audit.reason = self.secret_scrubber()?.text(&audit.reason);
        Ok(audit)
    }
    async fn secret_rows(&self, name: Option<&str>) -> Result<Vec<pb::SecretVersion>, ApiError> {
        let store = self.store().clone();
        let name = name.map(str::to_owned);
        self.env
            .blocking("secret-ledger-metadata", move || {
                store
                    .db()
                    .secret_versions(name.as_deref())
                    .map_err(crate::node::store_err)
            })
            .await
            .ok_or_else(unavailable)?
    }
    async fn secret_config_records(&self) -> Result<Vec<Record>, ApiError> {
        let store = self.store().clone();
        self.env
            .blocking("secret-config-history", move || {
                store
                    .db()
                    .config_records()
                    .map(|rows| rows.into_iter().map(|(_, record)| record).collect())
                    .map_err(crate::node::store_err)
            })
            .await
            .ok_or_else(unavailable)?
    }
    async fn secret_format_floor(&self) -> Result<Option<u64>, ApiError> {
        let store = self.store().clone();
        self.env
            .blocking("secret-format-floor", move || {
                store
                    .db()
                    .secret_format_floor()
                    .map_err(crate::node::store_err)
            })
            .await
            .ok_or_else(unavailable)?
    }
    async fn secret_publish(&self, row: pb::SecretVersion) -> Result<(), ApiError> {
        self.commit(Record::SecretVersion(row.clone())).await?;
        self.runtime()?.cache.register(row);
        Ok(())
    }
    /// The deploy lock, in a cluster of several shards: a change of a
    /// built-in secret is a configuration epoch there, which the other shards
    /// copy (ADR 0178). Take it before the name's lock, as a link does.
    async fn secret_epoch_lock(
        &self,
        auth: &AuthLease,
    ) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, ApiError> {
        match self.sharded() {
            Some(_) => Ok(Some(self.lock_deploy_authorized(auth).await?)),
            None => Ok(None),
        }
    }
    /// [`Node::secret_publish`] of an active built-in version, as the next
    /// configuration epoch when [`Node::secret_epoch_lock`] gave the lock.
    async fn secret_publish_epoch(
        &self,
        row: &mut pb::SecretVersion,
        deploy: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<(), ApiError> {
        let Some(deploy) = deploy else {
            return self.secret_publish(row.clone()).await;
        };
        row.epoch = self.epoch() + 1;
        self.commit_config(deploy, row.epoch, Record::SecretVersion(row.clone()))
            .await?;
        self.runtime()?.cache.register(row.clone());
        Ok(())
    }
    async fn next_secret_version(&self, name: &str) -> Result<u64, ApiError> {
        let store = self.store().clone();
        let name = name.to_owned();
        let high = self
            .env
            .blocking("secret-version-highwater", move || {
                store
                    .db()
                    .secret_highwater(&name)
                    .map_err(crate::node::store_err)
            })
            .await
            .ok_or_else(unavailable)??;
        let step = if self.cfg.mutation == Some(crate::Mutation::SkipSecretVersion) {
            2
        } else {
            1
        };
        high.checked_add(step)
            .filter(|version| *version <= MAX_SECRET_VERSION)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::SecretVersionExhausted,
                    "The secret version domain is exhausted",
                )
            })
    }
    fn secret_record(
        &self,
        scope: &Scope,
        version: u64,
        source_version: String,
        hash: Vec<u8>,
        deleted: bool,
        audit: pb::Audit,
    ) -> pb::SecretVersion {
        pb::SecretVersion {
            name: scope.name.clone(),
            version,
            version_hash: hash,
            backend: scope.backend.clone(),
            source_version,
            deleted,
            audit: Some(audit),
            r#ref: scope.reference.clone(),
            binding: scope.binding.clone(),
            link_generation: scope.generation,
            canonical_ref: scope.canonical.clone(),
            phase: Phase::Reserved as i32,
            hash_revision: revision(version),
            epoch: 0,
            superseded: false,
        }
    }
    async fn admit_secret(
        &self,
        row: pb::SecretVersion,
        auth: AuthLease,
    ) -> Result<AdmittedSecret, ApiError> {
        self.commit_authorized(Record::SecretVersion(row.clone()), auth)
            .await?;
        self.runtime()?.cache.register(row.clone());
        Ok(AdmittedSecret(row))
    }
    async fn finish_secret(
        &self,
        admitted: AdmittedSecret,
        success: bool,
    ) -> Result<pb::SecretVersion, ApiError> {
        let mut row = admitted.0;
        row.phase = if success {
            Phase::Active as i32
        } else {
            Phase::Failed as i32
        };
        self.secret_publish(row.clone()).await?;
        if success && !row.deleted {
            let backend = if row.backend.is_empty() {
                "file"
            } else {
                row.backend.as_str()
            };
            kronik_metrics::inc("kronik_secret_versions_total", &[("backend", backend)]);
        }
        Ok(row)
    }
    /// [`Node::finish_secret`] of a set or delete that succeeded, with the
    /// lock of [`Node::secret_epoch_lock`].
    async fn finish_file_change(
        &self,
        admitted: AdmittedSecret,
        deploy: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<pb::SecretVersion, ApiError> {
        let mut row = admitted.0;
        row.phase = Phase::Active as i32;
        self.secret_publish_epoch(&mut row, deploy).await?;
        if !row.deleted {
            kronik_metrics::inc("kronik_secret_versions_total", &[("backend", "file")]);
        }
        Ok(row)
    }
    /// Whether the store's deletion floor covers a reserved built-in
    /// deletion. When it does, the directory is synced, as the delete does
    /// before it publishes.
    async fn reserved_deletion_landed(
        &self,
        pending: &pb::SecretVersion,
    ) -> Result<bool, ApiError> {
        let through = pending
            .source_version
            .parse::<u64>()
            .map_err(|_| unavailable())?;
        if through == 0 || through.to_string() != pending.source_version {
            return Err(unavailable());
        }
        let file = self.runtime()?.file.clone();
        let name = pending.name.clone();
        self.env
            .blocking("native-pending-deletion-floor", move || {
                let matched = file
                    .stored_deletion_floor(&name)
                    .map_err(|_| unavailable())?
                    .is_some_and(|floor| floor.through_version >= through);
                if matched {
                    file.sync_parent_directory().map_err(|_| unavailable())?;
                }
                Ok::<_, ApiError>(matched)
            })
            .await
            .ok_or_else(unavailable)?
    }
    /// Publishes a built-in delete that committed in `secrets.db` but stopped
    /// at RESERVED because its directory sync failed (#1469), as
    /// [`Node::initialize_secret_versions`] does at the next start: the
    /// directory is synced again, then the deletion is the active version
    /// and, with several shards, the next epoch. A newer version that is
    /// FAILED or still RESERVED is not in force; behind a newer active one,
    /// the deletion is superseded and no epoch (#1671).
    async fn publish_committed_deletions(
        &self,
        rows: &[pb::SecretVersion],
        original: &AuthLease,
    ) -> Result<(), ApiError> {
        let runtime = self.runtime()?;
        let reserved = |row: &pb::SecretVersion| {
            row.phase == Phase::Reserved as i32 && row.deleted && row.backend == "file"
        };
        for row in rows.iter().filter(|row| reserved(row)) {
            let deploy = self.secret_epoch_lock(original).await?;
            let _guard = runtime.name_lock(&row.name).lock_owned().await;
            // Under the name's lock no delete of it is under way: a row
            // still RESERVED is one whose command returned.
            let current = self.secret_rows(Some(&row.name)).await?;
            let Some(mut pending) = current
                .iter()
                .find(|pending| pending.version == row.version && reserved(pending))
                .cloned()
            else {
                continue;
            };
            if !self.reserved_deletion_landed(&pending).await? {
                continue;
            }
            pending.phase = Phase::Active as i32;
            pending.superseded = behind_active(&pending, &current);
            let deploy = deploy.filter(|_| !pending.superseded);
            self.secret_publish_epoch(&mut pending, deploy).await?;
            // When this fails, the certification settles the write against
            // the deletion just published.
            let _ = runtime.finish_owned_file_change(&pending).await;
        }
        Ok(())
    }

    /// Local-only format migration and reconciliation; never contacts a provider.
    pub async fn initialize_secret_versions(
        &self,
        fresh_log_at_open: bool,
        original: AuthLease,
    ) -> Result<(), ApiError> {
        original.check()?;
        let Some(runtime) = &self.secret_runtime else {
            return Ok(());
        };
        let _guard = runtime.inventory.lock().await;
        let file_rows = runtime.file_rows().await?;
        let existing = self.secret_rows(None).await?;
        let floor = self.secret_format_floor().await?;
        let importing = floor.is_none() || floor == Some(LEGACY_SECRET_VERSION_MAX);
        if floor.is_none() {
            let fresh = fresh_log_at_open
                && runtime.file.fresh_at_open()
                && file_rows.is_empty()
                && existing.is_empty();
            self.commit(Record::SecretVersion(pb::SecretVersion {
                version: if fresh { 0 } else { LEGACY_SECRET_VERSION_MAX },
                phase: Phase::Fence as i32,
                audit: Some(system_audit(&self.env, "secret format initialization")),
                ..Default::default()
            }))
            .await?;
        }
        for row in existing {
            runtime.cache.register(row);
        }
        for stored in &file_rows {
            if lock(&runtime.cache.state)
                .registry
                .contains_key(&(stored.meta.name.clone(), stored.meta.version))
            {
                continue;
            }
            // A wide orphan can only be an interrupted modern write, not legacy data.
            if !importing || stored.meta.version > LEGACY_SECRET_VERSION_MAX {
                continue;
            }
            let scope = Scope::file(&stored.meta.name, 0);
            let mut row = self.secret_record(
                &scope,
                stored.meta.version,
                stored.meta.version.to_string(),
                stored.meta.version_hash.clone(),
                stored.deletion_applied_wall_ms.is_some(),
                pb::Audit {
                    wall_time_ms: stored.meta.created_wall_ms,
                    ..system_audit(&self.env, "legacy secret import")
                },
            );
            row.phase = Phase::Active as i32;
            self.secret_publish(row).await?;
        }
        let rows = self.secret_rows(None).await?;
        for mut pending in rows
            .iter()
            .filter(|row| row.phase == Phase::Reserved as i32)
            .cloned()
        {
            let matching = if pending.backend != "file" {
                false
            } else if pending.deleted {
                self.reserved_deletion_landed(&pending).await?
            } else {
                match runtime
                    .fetched(
                        &Scope::row(&pending),
                        Some(&pending.source_version),
                        original.clone(),
                    )
                    .await
                {
                    Ok(fetched) => runtime
                        .file
                        .version_hash(&pending.name, pending.version, &fetched.value)
                        .is_ok_and(|hash| hash == pending.version_hash),
                    Err(_) => false,
                }
            };
            pending.phase = if matching {
                Phase::Active as i32
            } else {
                Phase::Failed as i32
            };
            // Behind a newer version it is not in force: no epoch, as the
            // other shards may have the newer one, and marked so that the
            // leader does not take it for a pre-cluster version (ADR 0178).
            let superseded = behind_active(&pending, &rows);
            pending.superseded = matching && superseded;
            let deploy = match matching && !superseded {
                true => self.secret_epoch_lock(&original).await?,
                false => None,
            };
            self.secret_publish_epoch(&mut pending, deploy).await?;
        }
        // A copy whose version never became active (written before a crash
        // that stopped its record at RESERVED) goes; the rest are known.
        runtime
            .sweep_scrub_copies(&self.secret_rows(None).await?)
            .await;
        runtime.initialized.store(true, Ordering::Release);
        // A file-only inventory can be made complete without startup network I/O.
        if runtime.backends.ids().next().is_none() {
            // Preload operational file bytes; closure certification below also
            // checks retained log references and snapshot metadata.
            for row in self
                .secret_rows(None)
                .await?
                .into_iter()
                .filter(|row| active(row) && !row.deleted)
            {
                match runtime
                    .fetched(
                        &Scope::row(&row),
                        Some(&row.source_version),
                        original.clone(),
                    )
                    .await
                {
                    Ok(fetched)
                        if runtime
                            .file
                            .version_hash(&row.name, row.version, &fetched.value)
                            .is_ok_and(|hash| hash == row.version_hash) =>
                    {
                        let _ = runtime.cache.insert(
                            &row,
                            Arc::new(fetched.value),
                            true,
                            Some(&fetched.stamp),
                        );
                    }
                    _ => {}
                }
            }
        }
        drop(_guard);
        if runtime.backends.ids().next().is_none() {
            // The startup records that follow (the installation identity, the
            // audit configuration, early grants) are scrubbed against the
            // certified inventory when they are written. A transient applier
            // lag at startup must not leave their reasons permanently
            // withheld, so certify before returning: the mode exits fast
            // while the applier is still pending, and a few bounded retries
            // outlast that window. Only an attempt that stopped before it
            // read the log is tried again. What the start wrote is applied
            // and nothing else writes yet, so a scan that was refused would
            // be refused again, and without a watermark each scan reads the
            // whole retained log (#1119). The secret cycle goes on trying.
            for attempt in 0..50 {
                let scans = runtime.stats.scans.load(Ordering::Relaxed);
                match self.refresh_secret_inventory(original.clone()).await {
                    Ok(()) => break,
                    Err(error) => {
                        tracing::warn!(
                            attempt,
                            code = %error.code,
                            message = %error.message,
                            "startup secret inventory certification retry"
                        );
                        if runtime.stats.scans.load(Ordering::Relaxed) != scans {
                            break;
                        }
                        self.env.clock.sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn secret_set(
        &self,
        name: &str,
        value: Vec<u8>,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<Option<SecretMeta>, ApiError> {
        let value = Zeroizing::new(value);
        auth.check()?;
        invalid_name(name)?;
        self.runtime()?.ready()?;
        let mut audit = audit.clone();
        if audit.reason.trim().is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "An audit reason is required",
            ));
        }
        let name = name.to_owned();
        // The reason is scrubbed under the name lock below. A rebuild that
        // has retired the certificate is waited out first, with no lock held.
        self.wait_out_rebuild_window().await;
        owned(self, move |node| async move {
            let runtime = node.runtime()?;
            let deploy = node.secret_epoch_lock(&auth).await?;
            let _guard = runtime.name_lock(&name).lock_owned().await;
            auth.check()?;
            let config = node.config_now();
            if config
                .secret_link(&name)
                .is_some_and(|link| !link.backend.is_empty())
            {
                return Err(ApiError::new(
                    ErrorCode::SecretExternal,
                    "Unlink the secret before writing the built-in source",
                ));
            }
            let scope = Scope::config(&name, &config);
            // Match source text once: a new value must not rescrub a marker
            // generated by redaction against an older retained value.
            match node.secret_values() {
                Ok(values) => {
                    let mut patterns = crate::effects::secret_patterns(&values);
                    patterns.push((name.as_str(), value.as_slice()));
                    audit.reason = crate::scrub::for_log(&audit.reason, Some(&patterns));
                }
                Err(_) => audit.reason = crate::scrub::for_log(&audit.reason, None),
            }
            if dry_run {
                auth.check()?;
                return Ok(None);
            }
            let version = node.next_secret_version(&name).await?;
            let claims = node.secret_rows(Some(&name)).await?;
            let file = runtime.file.clone();
            let source_name = name.clone();
            let stored = node
                .env
                .blocking("native-secret-set-source-highwater", move || {
                    file.physical_highwater(&source_name)
                        .map_err(|_| unavailable())
                })
                .await
                .ok_or_else(unavailable)??;
            let physical =
                kronik_privacy::secret_backend::file::source_highwater(&name, &claims, None)
                    .map_err(backend_error)?
                    .max(stored)
                    .checked_add(1)
                    .filter(|physical| *physical <= MAX_SECRET_VERSION)
                    .ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::SecretVersionExhausted,
                            "The FILE source version domain is exhausted",
                        )
                    })?
                    .max(version);
            let hash = runtime
                .file
                .version_hash(&name, version, &value)
                .map_err(|_| unavailable())?;
            let row = node.secret_record(
                &scope,
                version,
                physical.to_string(),
                hash,
                false,
                audit.clone(),
            );
            let wait_auth = auth.clone();
            let nonce = node.env.random_bytes::<24>()?;
            let admitted = node.admit_secret(row, auth).await?;
            let file = runtime.file.clone();
            let write_name = name.clone();
            let wall = audit.wall_time_ms;
            let written = node
                .env
                .blocking("secret-file-set", move || {
                    file.set_at(
                        &write_name,
                        physical,
                        &value,
                        nonce,
                        wall,
                        &audit.token_id,
                        &audit.reason,
                    )
                    .map_err(|_| unavailable())?;
                    file.sync_parent_directory().map_err(|_| unavailable())?;
                    Ok::<_, ApiError>(value)
                })
                .await
                .ok_or_else(unavailable)?;
            let value = match written {
                Ok(value) => value,
                Err(error) => {
                    node.finish_secret(admitted, false).await?;
                    return Err(error);
                }
            };
            let row = node.finish_file_change(admitted, deploy).await?;
            node.after_secret_change();
            let stamp = runtime.finish_owned_file_change(&row).await?;
            runtime.cache.clear_negative(&scope);
            runtime
                .cache
                .insert(&row, Arc::new(value), true, Some(&stamp))
                .map_err(|_| committed_inventory_unavailable())?;
            drop(_guard);
            node.wait_secret_inventory(wait_auth)
                .await
                .map_err(|_| committed_inventory_unavailable())?;
            Ok(Some(meta(&row)))
        })
        .await
    }

    pub async fn secret_delete(
        &self,
        name: &str,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<u32, ApiError> {
        auth.check()?;
        invalid_name(name)?;
        self.runtime()?.ready()?;
        let audit = audit.clone();
        let name = name.to_owned();
        self.wait_out_rebuild_window().await;
        owned(self, move |node| async move {
            let runtime = node.runtime()?;
            let deploy = node.secret_epoch_lock(&auth).await?;
            let _guard = runtime.name_lock(&name).lock_owned().await;
            auth.check()?;
            let config = node.config_now();
            if config
                .secret_link(&name)
                .is_some_and(|link| !link.backend.is_empty())
            {
                return Err(ApiError::new(
                    ErrorCode::SecretExternal,
                    "Unlink the secret before deleting a built-in value",
                ));
            }
            let scope = Scope::config(&name, &config);
            let audit = node.secret_audit(&audit, false)?;
            let rows = node.secret_rows(Some(&name)).await?;
            let current = rows
                .iter()
                .rev()
                .find(|row| active(row) && row.backend == "file");
            if current.is_none_or(|row| row.deleted) {
                return Err(ApiError::new(
                    ErrorCode::SecretNotFound,
                    "The secret was not found",
                ));
            }
            if dry_run {
                auth.check()?;
                return Ok(0);
            }
            let mut key = (name.clone(), 0);
            for row in rows
                .iter()
                .filter(|row| active(row) && row.backend == "file" && !row.version_hash.is_empty())
            {
                key.1 = row.version;
                if !lock(&runtime.cache.state).values.contains_key(&key) {
                    let physical = kronik_privacy::secret_backend::file::source_highwater(
                        &name,
                        std::slice::from_ref(row),
                        None,
                    )
                    .map_err(backend_error)?;
                    let bytes = runtime.retained_file_bytes(&name, physical).await?;
                    if runtime
                        .file
                        .version_hash(&name, row.version, &bytes)
                        .map_err(|_| gone())?
                        != row.version_hash
                    {
                        return Err(gone());
                    }
                    runtime.cache.insert(row, Arc::new(bytes), false, None)?;
                }
            }
            let version = node.next_secret_version(&name).await?;
            let file = runtime.file.clone();
            let source_name = name.clone();
            let stored = node
                .env
                .blocking("native-secret-delete-source-highwater", move || {
                    file.physical_highwater(&source_name)
                        .map_err(|_| unavailable())
                })
                .await
                .ok_or_else(unavailable)??;
            let through =
                kronik_privacy::secret_backend::file::source_highwater(&name, &rows, None)
                    .map_err(backend_error)?
                    .max(stored);
            if through == 0 {
                return Err(unavailable());
            }
            let row = node.secret_record(
                &scope,
                version,
                through.to_string(),
                Vec::new(),
                true,
                audit.clone(),
            );
            let wait_auth = auth.clone();
            let admitted = node.admit_secret(row, auth).await?;
            Record::SecretVersion(admitted.0.clone())
                .validate()
                .map_err(|_| unavailable())?;
            let through_version = admitted
                .0
                .source_version
                .parse::<u64>()
                .map_err(|_| unavailable())?;
            if through_version.to_string() != admitted.0.source_version {
                return Err(unavailable());
            }
            runtime
                .cache
                .invalidate_file_operational(&name, through_version);
            let file = runtime.file.clone();
            let delete_name = name.clone();
            let worker_env = node.env.clone();
            let deleted = node
                .env
                .blocking("secret-file-delete", move || {
                    let applied_wall_ms = file
                        .stored_deletion_floor(&delete_name)
                        .map_err(|_| unavailable())?
                        .filter(|floor| floor.through_version >= through_version)
                        .map_or_else(|| worker_env.clock.wall_ms(), |floor| floor.applied_wall_ms);
                    let count = file
                        .delete(&delete_name, through_version, applied_wall_ms)
                        .map_err(|_| unavailable())?;
                    file.sync_parent_directory().map_err(|_| unavailable())?;
                    Ok::<u32, ApiError>(count)
                })
                .await
                .ok_or_else(unavailable)?;
            // A failed dirsync does not prove that the physical DELETE never committed.
            let count = deleted?;
            let row = node.finish_file_change(admitted, deploy).await?;
            runtime.finish_owned_file_change(&row).await?;
            drop(_guard);
            node.wait_secret_inventory(wait_auth)
                .await
                .map_err(|_| committed_inventory_unavailable())?;
            Ok(count)
        })
        .await
    }

    pub async fn secret_link(
        &self,
        name: &str,
        backend: &str,
        reference: &str,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<(pb::SecretLink, Option<u64>), ApiError> {
        self.secret_change_link(name, Some((backend, reference)), audit, dry_run, auth)
            .await
    }
    pub async fn secret_unlink(
        &self,
        name: &str,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<(pb::SecretLink, Option<u64>), ApiError> {
        self.secret_change_link(name, None, audit, dry_run, auth)
            .await
    }
    async fn secret_change_link(
        &self,
        name: &str,
        destination: Option<(&str, &str)>,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<(pb::SecretLink, Option<u64>), ApiError> {
        auth.check()?;
        invalid_name(name)?;
        self.runtime()?.ready()?;
        let audit = audit.clone();
        let name = name.to_owned();
        let destination =
            destination.map(|(backend, reference)| (backend.to_owned(), reference.to_owned()));
        self.wait_out_rebuild_window().await;
        owned(self, move |node| async move {
            let runtime = node.runtime()?;
            // Configuration first in the lock order, as for other epoch changes.
            let deploy = node.lock_deploy_authorized(&auth).await?;
            let _guard = runtime.name_lock(&name).lock_owned().await;
            auth.check()?;
            let audit = node.secret_audit(&audit, destination.is_some())?;
            let config = node.config_now();
            let old = config.secret_link(&name);
            let generation = old
                .as_ref()
                .map_or(Some(1), |old| old.generation.checked_add(1))
                .filter(|generation| *generation <= i64::MAX as u64)
                .ok_or_else(unavailable)?;
            let epoch = node
                .epoch()
                .checked_add(1)
                .filter(|epoch| *epoch <= i64::MAX as u64)
                .ok_or_else(unavailable)?;
            let mut link = pb::SecretLink {
                name: name.clone(),
                generation,
                epoch,
                audit: Some(audit),
                ..Default::default()
            };
            if let Some((backend, reference)) = destination {
                let source = runtime.backends.get(&backend).ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::SecretBackendUnknown,
                        "The secret backend is not configured",
                    )
                })?;
                if !source.allows(&reference) {
                    return Err(ApiError::new(
                        ErrorCode::SecretRefNotAllowed,
                        "The reference is not allowed by trusted backend configuration",
                    ));
                }
                let started = node.env.clock.monotonic();
                let fetched = node
                    .env
                    .timeout(
                        runtime.settings.fetch_timeout,
                        source.client.fetch(&reference, None, auth.clone()),
                    )
                    .await
                    .unwrap_or(Err(BackendError::Unavailable));
                runtime.observe_fetch(
                    &backend,
                    started,
                    fetched.as_ref().map(|_| ()).map_err(|error| *error),
                );
                let fetched = fetched.map_err(backend_error)?;
                if fetched.canonical_ref.is_empty() || fetched.source_version.is_empty() {
                    return Err(gone());
                }
                link.backend = backend;
                link.r#ref = reference;
                link.binding = source.binding.clone();
                link.canonical_ref = fetched.canonical_ref;
            } else if old.as_ref().is_none_or(|old| old.backend.is_empty()) {
                return Err(ApiError::new(
                    ErrorCode::SecretNotFound,
                    "The secret has no external link",
                ));
            }
            if dry_run {
                auth.check()?;
                return Ok((link, None));
            }
            let wait_auth = auth.clone();
            let lsn = node
                .commit_config_authorized(deploy, epoch, Record::SecretLink(link.clone()), auth)
                .await?;
            drop(_guard);
            node.wait_secret_inventory(wait_auth)
                .await
                .map_err(|_| committed_inventory_unavailable())?;
            Ok((link, Some(lsn)))
        })
        .await
    }

    pub async fn secret_refresh(
        &self,
        name: &str,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<Option<SecretMeta>, ApiError> {
        auth.check()?;
        invalid_name(name)?;
        self.runtime()?.ready()?;
        let audit = audit.clone();
        let name = name.to_owned();
        self.wait_out_rebuild_window().await;
        owned(self, move |node| async move {
            let runtime = node.runtime()?;
            let _guard = runtime.name_lock(&name).lock_owned().await;
            let mut audit = node.secret_audit(&audit, false)?;
            let scope = Scope::config(&name, &node.config_now());
            if scope.backend != "file" {
                audit.reason = crate::scrub::for_log(&audit.reason, None);
            }
            let source_version = node.file_current_source(&scope).await?;
            if dry_run {
                auth.check()?;
                let fetched = runtime
                    .fetched(&scope, source_version.as_deref(), auth.clone())
                    .await
                    .map_err(backend_error)?;
                runtime
                    .validate(&scope, &fetched, source_version.as_deref())
                    .map_err(backend_error)?;
                auth.check()?;
                return Ok(None);
            }
            node.await_secret_inventory().await;
            let intent =
                node.audit_event_record("secret.refresh", &name, Default::default(), audit)?;
            let Record::AuditEvent(mut failed) = intent.clone() else {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "Invalid secret refresh intent",
                ));
            };
            node.commit_authorized(intent, auth.clone()).await?;
            let wait_auth = auth.clone();
            let refreshed = async {
                let fetched = runtime
                    .fetched(&scope, source_version.as_deref(), auth.clone())
                    .await
                    .map_err(|error| {
                        runtime.cache.failure(&scope, error);
                        backend_error(error)
                    })?;
                if let Err(error) = runtime.validate(&scope, &fetched, source_version.as_deref()) {
                    runtime.cache.failure(&scope, error);
                    return Err(backend_error(error));
                }
                node.observe_secret_authorized(&scope, fetched, auth)
                    .await
                    .map(|row| Some(meta(&row)))
            }
            .await;
            if let Err(error) = &refreshed {
                failed.action = "secret.refresh.failed".into();
                failed
                    .details
                    .insert("code".into(), error.code.as_str().into());
                node.commit(Record::AuditEvent(failed)).await?;
            }
            drop(_guard);
            if refreshed.is_ok() {
                node.wait_secret_inventory(wait_auth)
                    .await
                    .map_err(|_| committed_inventory_unavailable())?;
            }
            refreshed
        })
        .await
    }

    /// `secret restore` (ADR 0177): puts back the value of a recorded
    /// version that `keys/secrets.db` lacks, as on a node restored from a
    /// snapshot older than the version (#980, #1161): a built-in version's
    /// row, or an external version's scrub-only copy (ADR 0142), which no
    /// turn, read or answer uses. The value must match the version hash the
    /// log records, so it is the value the version had, never a substitute.
    /// Only a version without a row or a copy is checked: a candidate cannot
    /// be tested against a value the node holds. A dry run checks that the
    /// version qualifies, not the value.
    ///
    /// It writes no `SecretVersion`. It records the attempt as an audit event
    /// with the caller's token and reason: `secret.restore` once the value is
    /// written and the inventory rebuilt, or `secret.restore.failed` for a
    /// value that does not match. As for `secret set`, the reason is withheld
    /// while the inventory cannot be certified. It answers whether the
    /// inventory is complete; another missing version leaves it incomplete.
    pub async fn secret_restore(
        &self,
        name: &str,
        version: u64,
        value: Vec<u8>,
        audit: &pb::Audit,
        dry_run: bool,
        auth: AuthLease,
    ) -> Result<(SecretMeta, bool), ApiError> {
        let value = Zeroizing::new(value);
        auth.check()?;
        invalid_name(name)?;
        self.runtime()?.ready()?;
        if audit.reason.trim().is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "An audit reason is required",
            ));
        }
        let audit = audit.clone();
        let name = name.to_owned();
        owned(self, move |node| async move {
            let runtime = node.runtime()?;
            let guard = runtime.name_lock(&name).lock_owned().await;
            auth.check()?;
            let rows = node.secret_rows(Some(&name)).await?;
            let row = rows
                .iter()
                .find(|row| {
                    row.version == version
                        && active(row)
                        && !row.deleted
                        && !row.version_hash.is_empty()
                })
                .cloned()
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::SecretNotFound,
                        format!("The log records no version {version} of secret {name}"),
                    )
                })?;
            // An external version's value goes back as its scrub-only copy
            // (`Some`), a built-in one's as its row at its source version.
            let copy = scrub_copy_identity(&row);
            let physical = || {
                row.source_version
                    .parse::<u64>()
                    .ok()
                    .filter(|physical| physical.to_string() == row.source_version)
                    .ok_or_else(unavailable)
            };
            // A row or a copy of the version that is there is not replaced,
            // whether or not it opens.
            let file = runtime.file.clone();
            let held = match copy.clone() {
                Some(copy) => {
                    node.env
                        .blocking("secret-restore-held", move || {
                            file.scrub_copy_identities()
                                .map(|copies| copies.contains(&copy))
                        })
                        .await
                }
                None => {
                    let (held_name, physical) = (name.clone(), physical()?);
                    node.env
                        .blocking("secret-restore-held", move || {
                            file.has_version(&held_name, physical)
                        })
                        .await
                }
            }
            .ok_or_else(unavailable)?
            .map_err(|_| unavailable())?;
            if held {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "This node holds version {version} of secret {name}; \
                         only a version whose value it lacks can be restored"
                    ),
                ));
            }
            if dry_run {
                auth.check()?;
                return Ok((meta(&row), runtime.cache.complete(node.epoch())));
            }
            if runtime
                .file
                .version_hash(&name, version, &value)
                .map_err(|_| unavailable())?
                != row.version_hash
            {
                node.record_secret_restore(
                    "secret.restore.failed",
                    &name,
                    version,
                    &value,
                    audit,
                    Some(ErrorCode::BadRequest),
                    auth,
                )
                .await?;
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "The value does not match the recorded hash of version {version} \
                         of secret {name}"
                    ),
                ));
            }
            if let Some(copy) = copy {
                // The rebuild reads the copy before it would ask the backend,
                // whose failures stay remembered: the backend still does not
                // serve the version to an effect.
                let file = runtime.file.clone();
                let written = value.clone();
                let nonce = node.env.random_bytes::<24>()?;
                let wall = node.env.clock.wall_ms();
                node.env
                    .blocking("secret-scrub-copy-restore", move || {
                        file.put_scrub_copy(&copy, &written, nonce, wall)?;
                        file.sync_parent_directory()
                    })
                    .await
                    .ok_or_else(unavailable)?
                    .map_err(|_| unavailable())?;
                lock(&runtime.copies).insert((name.clone(), version));
            } else {
                let physical = physical()?;
                // A recorded deletion that covers the version: the value comes
                // back deleted, a scrub needle, as the source store held it.
                let through = rows
                    .iter()
                    .filter(|row| active(row) && row.deleted && row.backend == "file")
                    .filter_map(|row| row.source_version.parse::<u64>().ok())
                    .filter(|through| *through >= physical)
                    .max();
                let file = runtime.file.clone();
                let write_name = name.clone();
                let written = value.clone();
                let nonce = node.env.random_bytes::<24>()?;
                let worker_env = node.env.clone();
                let (token, wall) = (audit.token_id.clone(), audit.wall_time_ms);
                node.env
                    .blocking("secret-file-restore", move || {
                        let deletion = match through {
                            Some(through) => Some(
                                file.stored_deletion_floor(&write_name)?
                                    .filter(|floor| floor.through_version >= through)
                                    .unwrap_or(kronik_privacy::SecretDeletionFloor {
                                        through_version: through,
                                        applied_wall_ms: worker_env.clock.wall_ms(),
                                    }),
                            ),
                            None => None,
                        };
                        file.restore_at(
                            &write_name,
                            physical,
                            &written,
                            nonce,
                            wall,
                            &token,
                            "kronik secret restore",
                            deletion,
                        )?;
                        file.sync_parent_directory()
                    })
                    .await
                    .ok_or_else(unavailable)?
                    .map_err(|_| unavailable())?;
                // A fetch that met the missing row left a negative entry; the
                // row is back, as after `secret set`.
                for scope in [Scope::row(&row), Scope::config(&name, &node.config_now())] {
                    if scope.backend == "file" {
                        runtime.cache.clear_negative(&scope);
                        runtime
                            .cache
                            .clear_negative_version(&scope, Some(&row.source_version));
                    }
                }
                if let Some(newest) = rows
                    .iter()
                    .rev()
                    .find(|row| active(row) && row.backend == "file")
                {
                    let _ = runtime.finish_restored_file_change(newest).await;
                }
            }
            drop(guard);
            // The record follows the rebuild, so that its reason is kept
            // when this version was the last one missing.
            let complete = node.wait_secret_inventory(auth.clone()).await.is_ok();
            node.record_secret_restore(
                SECRET_RESTORE_ACTION,
                &name,
                version,
                &value,
                audit,
                None,
                auth,
            )
            .await?;
            Ok((meta(&row), complete))
        })
        .await
    }

    /// Records a `secret restore` attempt: the caller's token and reason and
    /// the version. The reason is scrubbed against the inventory and the
    /// candidate `value`, as `secret set` scrubs its reason, and withheld
    /// while the inventory cannot be certified.
    #[allow(clippy::too_many_arguments)]
    async fn record_secret_restore(
        &self,
        action: &str,
        name: &str,
        version: u64,
        value: &[u8],
        audit: pb::Audit,
        code: Option<ErrorCode>,
        auth: AuthLease,
    ) -> Result<(), ApiError> {
        let mut details = BTreeMap::from([("version".to_owned(), version.to_string())]);
        if let Some(code) = code {
            details.insert("code".into(), code.as_str().into());
        }
        let values = self.secret_values().ok();
        let patterns = values.as_ref().map(|values| {
            let mut patterns = crate::effects::secret_patterns(values);
            patterns.push((name, value));
            patterns
        });
        let scrubber = patterns.as_deref().map(LogScrubber::new);
        let record =
            self.audit_event_record_scrubbed(action, name, details, audit, scrubber.as_ref())?;
        self.commit_authorized(record, auth).await.map(drop)
    }

    pub async fn secret_history(&self, name: &str) -> Result<Vec<pb::SecretVersion>, ApiError> {
        invalid_name(name)?;
        self.secret_rows(Some(name)).await
    }
    /// Committed observations for one captured configuration; this never fetches values.
    pub async fn secret_list(&self) -> Result<(Vec<SecretMeta>, Vec<pb::SecretLink>), ApiError> {
        self.runtime()?.ready()?;
        let config = self.config_now();
        let rows = self.secret_rows(None).await?;
        let mut current: BTreeMap<&str, &pb::SecretVersion> = BTreeMap::new();
        let sharded = self.sharded().is_some();
        for row in &rows {
            if active(row)
                && Scope::config(&row.name, &config).matches(row, sharded)
                && current
                    .get(row.name.as_str())
                    .is_none_or(|previous| previous.version < row.version)
            {
                current.insert(&row.name, row);
            }
        }
        let values = current
            .into_values()
            .filter(|row| !row.deleted)
            .map(meta)
            .collect();
        Ok((values, config.secret_links().cloned().collect()))
    }
    pub fn secret_backends(&self) -> Vec<SecretBackendStatus> {
        let Some(runtime) = &self.secret_runtime else {
            return Vec::new();
        };
        let complete = runtime.cache.complete(self.epoch());
        let config = self.config_now();
        let health = lock(&runtime.health).clone();
        let mut result = vec![SecretBackendStatus {
            id: "file".into(),
            kind: "file".into(),
            binding: "file".into(),
            configured: true,
            inventory_complete: complete,
            last_success_ms: None,
            last_error_ms: None,
            last_error: None,
            uncached: Vec::new(),
        }];
        for id in runtime.backends.ids() {
            if let Some(source) = runtime.backends.get(id) {
                let seen = health.get(id).cloned().unwrap_or_default();
                let uncached = config
                    .secret_links()
                    .filter(|link| link.backend == id)
                    .filter(|link| !runtime.cache.usable(&Scope::link(link)))
                    .map(|link| link.name.clone())
                    .collect();
                result.push(SecretBackendStatus {
                    id: id.into(),
                    kind: source.kind.into(),
                    binding: source.binding.clone(),
                    configured: true,
                    inventory_complete: complete,
                    last_success_ms: seen.last_success_ms,
                    last_error_ms: seen.last_error.map(|(at, _)| at),
                    last_error: seen.last_error.map(|(_, what)| what.to_owned()),
                    uncached,
                });
            }
        }
        result
    }

    async fn file_current_source(&self, scope: &Scope) -> Result<Option<String>, ApiError> {
        if scope.backend != "file" {
            return Ok(None);
        }
        let sharded = self.sharded().is_some();
        let row = self
            .secret_rows(Some(&scope.name))
            .await?
            .into_iter()
            .rev()
            .find(|row| active(row) && row.backend == "file" && (!sharded || !row.superseded));
        match row {
            Some(row) if !row.deleted => Ok(Some(row.source_version)),
            _ => Err(ApiError::new(
                ErrorCode::SecretNotFound,
                "The secret was not found",
            )),
        }
    }
    async fn known_secret_observation(
        &self,
        scope: &Scope,
        fetched: &StampedFetched,
    ) -> Result<Option<pb::SecretVersion>, ApiError> {
        let runtime = self.runtime()?;
        runtime
            .validate(scope, fetched, None)
            .map_err(backend_error)?;
        let sharded = self.sharded().is_some();
        let existing = self
            .secret_rows(Some(&scope.name))
            .await?
            .into_iter()
            .rev()
            .find(|row| {
                active(row)
                    && !row.deleted
                    && scope.matches(row, sharded)
                    && row.source_version == fetched.source_version
            });
        if let Some(row) = &existing
            && runtime
                .file
                .version_hash(&row.name, row.version, &fetched.value)
                .map_err(|_| gone())?
                != row.version_hash
        {
            runtime.cache.failure(scope, BackendError::Invalid);
            return Err(gone());
        }
        Ok(existing)
    }
    fn hold_secret_observation(
        &self,
        scope: &Scope,
        row: &pb::SecretVersion,
        bytes: Arc<Zeroizing<Vec<u8>>>,
        operational: bool,
        stamp: &ReadStamp,
    ) -> Result<(), ApiError> {
        let runtime = self.runtime()?;
        runtime.cache.register(row.clone());
        runtime.cache.clear_negative_version(
            scope,
            if operational {
                None
            } else {
                Some(row.source_version.as_str())
            },
        );
        runtime.cache.insert(row, bytes, operational, Some(stamp))?;
        if operational {
            lock(&runtime.cache.state)
                .current
                .insert(scope.clone(), (row.name.clone(), row.version));
        }
        Ok(())
    }
    async fn hold_or_observe_secret(
        &self,
        scope: &Scope,
        fetched: StampedFetched,
        audit: pb::Audit,
        operational: bool,
        original: AuthLease,
    ) -> Result<pb::SecretVersion, ApiError> {
        let runtime = self.runtime()?;
        if let Some(row) = self.known_secret_observation(scope, &fetched).await? {
            // A version recorded before it had a copy (an earlier release, or
            // a write that failed) gets one now (ADR 0142).
            runtime.keep_scrub_copy(&row, &fetched.value).await;
            let mut bytes = Some(Arc::new(fetched.value));
            original.admit(&mut || {
                self.hold_secret_observation(
                    scope,
                    &row,
                    bytes.take().ok_or_else(unavailable)?,
                    operational,
                    &fetched.stamp,
                )
            })?;
            if bytes.is_some() {
                return Err(unavailable());
            }
            return Ok(row);
        }
        self.observe_secret(scope, fetched, audit, operational, original)
            .await
    }

    async fn observe_secret(
        &self,
        scope: &Scope,
        fetched: StampedFetched,
        audit: pb::Audit,
        operational: bool,
        original: AuthLease,
    ) -> Result<pb::SecretVersion, ApiError> {
        // A sharded file fetch is pinned to a committed version. A missing
        // match cannot be a new observation: only a set or delete can
        // publish a built-in version, with its own epoch (#1865).
        if scope.backend == "file" && self.sharded().is_some() {
            return Err(gone());
        }
        let runtime = self.runtime()?;
        let version = self.next_secret_version(&scope.name).await?;
        let hash = runtime
            .file
            .version_hash(&scope.name, version, &fetched.value)
            .map_err(|_| unavailable())?;
        let row = self.secret_record(
            scope,
            version,
            fetched.source_version.clone(),
            hash,
            false,
            audit,
        );
        let admitted = self.admit_secret(row, original).await?;
        // The value is held: keep its scrub-only copy before the version
        // becomes active, so that a restart can scrub it even when the
        // backend no longer serves it (ADR 0142).
        runtime.keep_scrub_copy(&admitted.0, &fetched.value).await;
        let row = self.finish_secret(admitted, true).await?;
        self.hold_secret_observation(
            scope,
            &row,
            Arc::new(fetched.value),
            operational,
            &fetched.stamp,
        )?;
        Ok(row)
    }

    async fn observe_secret_authorized(
        &self,
        scope: &Scope,
        fetched: StampedFetched,
        auth: AuthLease,
    ) -> Result<pb::SecretVersion, ApiError> {
        if let Some(row) = self.known_secret_observation(scope, &fetched).await? {
            self.runtime()?.keep_scrub_copy(&row, &fetched.value).await;
            let node = self.me().ok_or_else(unavailable)?;
            let scope = scope.clone();
            return self
                .authorized_effect(auth, move || async move {
                    node.hold_secret_observation(
                        &scope,
                        &row,
                        Arc::new(fetched.value),
                        true,
                        &fetched.stamp,
                    )?;
                    Ok(row)
                })
                .await;
        }
        self.observe_secret(
            scope,
            fetched,
            system_audit(&self.env, "explicit secret refresh observation"),
            true,
            auth,
        )
        .await
    }

    /// Exact replay uses the recorded ledger identity and the admitted epoch;
    /// no metadata field ever chooses a provider client or endpoint.
    pub async fn resolve_secret(
        &self,
        name: &str,
        version: Option<u64>,
        config: &Config,
        original: AuthLease,
    ) -> Result<Option<SecretValue>, ApiError> {
        original.check()?;
        invalid_name(name)?;
        let Some(runtime) = &self.secret_runtime else {
            return match self.shard_link() {
                Some(link) => {
                    self.shard_secret(link, name, version, config, original)
                        .await
                }
                None => Ok(None),
            };
        };
        runtime.ready()?;
        let scope = Scope::config(name, config);
        if !runtime.cache.trusted(&scope) {
            runtime.cache.failure(&scope, BackendError::Invalid);
            return Err(gone());
        }
        let sharded = self.sharded().is_some();
        if let Ok(Some(value)) = runtime.cache.cached_in(&scope, version, sharded) {
            return Ok(Some(value));
        }
        let exact_source = version.and_then(|_| {
            runtime
                .cache
                .lookup(&scope, version, sharded)
                .map(|row| row.source_version)
        });
        let started = self.env.clock.monotonic();
        let node = self.me().ok_or_else(unavailable)?;
        let work_scope = scope.clone();
        // The task retains the name lock through durable publication even when
        // the turn's deadline fires or its waiting request is disconnected.
        let work = self.env.spawn("secret-resolve", async move {
            node.resolve_secret_cold(work_scope, version, started, original)
                .await
        });
        let result = match self.env.timeout(runtime.settings.fetch_timeout, work).await {
            Ok(Some(result)) => result,
            Ok(None) => Err(unavailable()),
            Err(_) => {
                runtime.cache.failure_version(
                    &scope,
                    exact_source.as_deref(),
                    BackendError::Unavailable,
                );
                Err(unavailable())
            }
        };
        // The backend did not answer in time: a value it served, still
        // operational and younger than `max_stale`, is used (m23 §6). The
        // cold path does the same when its own fetch times out, but its
        // deadline is this one, and this timeout can fire first: a turn then
        // failed with SECRET_UNAVAILABLE although a usable value was held
        // (found by the DST workload `secret-outage`).
        match result {
            Err(error)
                if error.code == ErrorCode::SecretUnavailable
                    && self.cfg.mutation != Some(crate::Mutation::NoSecretTimeoutFallback) =>
            {
                runtime
                    .cache
                    .stale_fallback(&scope, version)
                    .map_or(Err(error), |value| Ok(Some(value)))
            }
            other => other,
        }
    }

    async fn resolve_secret_cold(
        &self,
        scope: Scope,
        version: Option<u64>,
        started: Duration,
        original: AuthLease,
    ) -> Result<Option<SecretValue>, ApiError> {
        let runtime = self.runtime()?;
        let remaining = || {
            runtime
                .settings
                .fetch_timeout
                .saturating_sub(self.env.clock.monotonic().saturating_sub(started))
        };
        if remaining().is_zero() {
            return Err(unavailable());
        }
        let _guard = self
            .env
            .timeout(remaining(), runtime.name_lock(&scope.name).lock_owned())
            .await
            .map_err(|_| unavailable())?;
        original.check()?;
        let name = &scope.name;
        let row = runtime
            .cache
            .lookup(&scope, version, self.sharded().is_some());
        if version.is_some() && row.as_ref().is_none_or(|row| !active(row) || row.deleted) {
            return Err(gone());
        }
        let exact_source =
            version.and_then(|_| row.as_ref().map(|row| row.source_version.as_str()));
        if let Some(error) = runtime.cache.negative_version(&scope, exact_source) {
            if error == BackendError::Unavailable
                && let Some(row) = &row
                && let Some(bytes) = runtime.cache.held(row, true)
            {
                return Ok(Some(SecretValue {
                    meta: meta(row),
                    value: bytes.to_vec(),
                }));
            }
            if error == BackendError::NotFound && version.is_none() {
                return Ok(None);
            }
            return Err(backend_error(error));
        }
        if row.as_ref().is_some_and(|row| row.deleted) {
            return Ok(None);
        }
        if let Some(row) = &row
            && let Some(bytes) = runtime.cache.held(row, false)
        {
            return Ok(Some(SecretValue {
                meta: meta(row),
                value: bytes.to_vec(),
            }));
        }
        let source_version = match &row {
            Some(row) if version.is_some() => Some(row.source_version.clone()),
            _ => match self.file_current_source(&scope).await {
                Ok(source) => source,
                Err(error) if error.code == ErrorCode::SecretNotFound && version.is_none() => {
                    return Ok(None);
                }
                Err(error) => {
                    return Err(error);
                }
            },
        };
        if remaining().is_zero() {
            return Err(unavailable());
        }
        let result = self
            .env
            .timeout(
                remaining(),
                runtime.fetched(&scope, source_version.as_deref(), original.clone()),
            )
            .await
            .unwrap_or(Err(BackendError::Unavailable));
        original.check()?;
        let fetched = match result {
            Ok(fetched) => fetched,
            Err(error) => {
                runtime.cache.failure_version(&scope, exact_source, error);
                if error == BackendError::Unavailable
                    && let Some(row) = &row
                    && let Some(bytes) = runtime.cache.held(row, true)
                {
                    return Ok(Some(SecretValue {
                        meta: meta(row),
                        value: bytes.to_vec(),
                    }));
                }
                if error == BackendError::NotFound && version.is_none() {
                    return Ok(None);
                }
                return Err(
                    if version.is_some()
                        && !matches!(
                            error,
                            BackendError::Unavailable | BackendError::Unauthorized
                        )
                    {
                        gone()
                    } else {
                        backend_error(error)
                    },
                );
            }
        };
        if let Err(error) = runtime.validate(&scope, &fetched, source_version.as_deref()) {
            runtime.cache.failure_version(&scope, exact_source, error);
            return Err(gone());
        }
        let resolved = if let Some(row) = row.filter(|_| version.is_some()) {
            if runtime
                .file
                .version_hash(name, row.version, &fetched.value)
                .map_err(|_| gone())?
                != row.version_hash
            {
                runtime.cache.failure(&scope, BackendError::Invalid);
                return Err(gone());
            }
            let mut bytes = Some(Arc::new(fetched.value));
            original.admit(&mut || {
                runtime
                    .cache
                    .clear_negative_version(&scope, Some(&row.source_version));
                runtime.cache.insert(
                    &row,
                    bytes.take().ok_or_else(unavailable)?,
                    true,
                    Some(&fetched.stamp),
                )
            })?;
            if bytes.is_some() {
                return Err(unavailable());
            }
            row
        } else {
            self.hold_or_observe_secret(
                &scope,
                fetched,
                system_audit(&self.env, "secret source observation"),
                true,
                original,
            )
            .await?
        };
        let bytes = runtime
            .cache
            .held(&resolved, false)
            .ok_or_else(unavailable)?;
        Ok(Some(SecretValue {
            meta: meta(&resolved),
            value: bytes.to_vec(),
        }))
    }

    pub async fn secret_identity(
        &self,
        branch: &str,
        name: &str,
        version: u64,
    ) -> Result<pb::SecretVersion, ApiError> {
        if branch != self.branch() {
            return Err(gone());
        }
        invalid_name(name)?;
        self.secret_rows(Some(name))
            .await?
            .into_iter()
            .find(|row| row.version == version && active(row) && !row.deleted)
            .ok_or_else(gone)
    }
    /// A configuration in which `row`'s name has the link `row` was recorded
    /// under, and so its scope: none for generation 0.
    async fn recorded_config(&self, row: &pb::SecretVersion) -> Result<Config, ApiError> {
        let mut config = Config::default();
        if row.link_generation != 0 {
            let link = self
                .secret_config_records()
                .await?
                .into_iter()
                .find_map(|record| match record {
                    Record::SecretLink(link)
                        if link.name == row.name && link.generation == row.link_generation =>
                    {
                        Some(link)
                    }
                    _ => None,
                })
                .ok_or_else(gone)?;
            config.apply(&Record::SecretLink(link));
        }
        Ok(config)
    }
    pub async fn secret_hmac(
        &self,
        branch: &str,
        expected: &pb::SecretVersion,
        message: &[u8],
        original: AuthLease,
    ) -> Result<[u8; 32], ApiError> {
        original.check()?;
        let committed = self
            .secret_identity(branch, &expected.name, expected.version)
            .await?;
        if !same_identity(&committed, expected) {
            return Err(gone());
        }
        let config = self.recorded_config(&committed).await?;
        let runtime = self.runtime()?;
        runtime.ready()?;
        let scope = Scope::config(&committed.name, &config);
        if scope != Scope::row(&committed) || !runtime.cache.trusted(&scope) {
            return Err(gone());
        }
        let stale = match runtime
            .cache
            .negative_version(&scope, Some(&committed.source_version))
        {
            Some(BackendError::Unavailable) => true,
            Some(error) => return Err(backend_error(error)),
            None => false,
        };
        let held = runtime.cache.held(&committed, stale);
        // A pinned MAC must not publish operational cache values inside its caller's data fence.
        let fetched = if held.is_none() && !stale {
            let fetched = self
                .env
                .timeout(
                    runtime.settings.fetch_timeout,
                    runtime.fetched_pinned(&committed, original.clone()),
                )
                .await
                .unwrap_or(Err(BackendError::Unavailable));
            original.check()?;
            match fetched {
                Ok(fetched) => Some(fetched),
                Err(BackendError::Unavailable) => None,
                Err(error) => {
                    runtime
                        .cache
                        .failure_version(&scope, Some(&committed.source_version), error);
                    return Err(gone());
                }
            }
        } else {
            None
        };
        let fallback = if !stale && held.is_none() && fetched.is_none() {
            runtime.cache.held(&committed, true)
        } else {
            None
        };
        let bytes = held
            .as_ref()
            .or(fallback.as_ref())
            .map(|bytes| bytes.as_slice())
            .or_else(|| fetched.as_ref().map(|fetched| fetched.value.as_slice()))
            .ok_or_else(unavailable)?;
        let result = Zeroizing::new(kronik_effects::crypto::hmac_sha256(bytes, message));
        let current = self
            .secret_identity(branch, &expected.name, expected.version)
            .await?;
        if !same_identity(&current, expected) {
            return Err(gone());
        }
        let mut prepared: Option<[u8; 32]> =
            Some(result.as_slice().try_into().map_err(|_| unavailable())?);
        let mut output = None;
        original.admit(&mut || {
            output = Some(prepared.take().ok_or_else(unavailable)?);
            Ok(())
        })?;
        output.ok_or_else(unavailable)
    }

    /// Collect the retained ledger/state/snapshot closure and every retained
    /// provider catalogue for a name that has ever had reveal authority.
    pub async fn refresh_secret_inventory(&self, original: AuthLease) -> Result<(), ApiError> {
        let through = self
            .refresh_secret_inventory_mode(original.clone(), false)
            .await?;
        self.persist_coverage_watermark(through).await;
        Ok(())
    }

    /// Wakes the background rebuild from a reader's demand.
    pub(crate) fn wake_rebuild(&self) {
        if let Some(runtime) = &self.secret_runtime {
            runtime.cache.revision_changed.notify_one();
        }
    }

    /// The fetch budget for transient secret-coverage windows.
    pub fn fetch_timeout_for_coverage(&self) -> Duration {
        self.secret_runtime
            .as_ref()
            .map_or(Duration::from_secs(2), |runtime| {
                runtime.settings.fetch_timeout
            })
    }

    /// Best-effort bounded wait for a certified secret inventory before an
    /// audit reason is scrubbed. A transient rebuild window must not
    /// permanently lose an operator's reason, and a read-only demand wakes
    /// the rebuild; when the budget expires the caller proceeds with the
    /// fail-closed withholding, never with a plaintext reason.
    pub(crate) async fn await_secret_inventory(&self) {
        let Some(runtime) = &self.secret_runtime else {
            return;
        };
        let deadline = self
            .env
            .clock
            .monotonic()
            .saturating_add(runtime.settings.fetch_timeout);
        // No extra wake here: the retire itself notifies the rebuild, and a
        // per-poll notify would churn the cycle while a whole scan runs.
        while !runtime.cache.complete(self.epoch()) {
            if self.env.clock.monotonic() >= deadline {
                return;
            }
            self.env.clock.sleep(Duration::from_millis(10)).await;
        }
    }

    /// Persists the coverage watermark after a fully successful refresh: a
    /// restart then certifies the prefix from it and re-scans only the log
    /// that came after. `through` is the last record the refresh's scan read
    /// (or an earlier scan had), never the applied LSN of the moment: records
    /// applied while the refresh ran are for the next one to read. Never
    /// propagated — a failed persist only costs the next restart its delta
    /// (the manifest is a daemon-local cache).
    async fn persist_coverage_watermark(&self, through: u64) {
        let Some(storage) = self.storage_config() else {
            return;
        };
        if through == 0 {
            return;
        }
        let Some(runtime) = &self.secret_runtime else {
            return;
        };
        // One writer at a time: two refreshes finish apart from the
        // inventory lock, and both write through the same temporary file.
        let _writing = runtime.watermark_io.lock().await;
        let Ok(snapshot) = self.native_secret_snapshot() else {
            return;
        };
        let store_generation = runtime
            .file
            .generation()
            .map(|generation| kronik_core::ids::hex(&generation))
            .unwrap_or_default();
        coverage::persist(
            &self.env,
            &storage.data_dir.clone(),
            &coverage::CoverageWatermark {
                schema: coverage::SCHEMA.into(),
                branch: self.branch().to_owned(),
                certified_through_lsn: through,
                coverage_epoch: self.epoch(),
                coverage_fingerprint: kronik_core::ids::hex(&snapshot.fingerprint),
                store_generation,
            },
        )
        .await;
    }

    /// Restores the certificate that a configuration epoch change retired,
    /// from the catalogue the last full rebuild captured. `Ok(true)`: it is
    /// back. Otherwise the secret cycle is woken, because its full rebuild is
    /// then what restores it ([`Node::publish_secret_config_epoch`] does not
    /// wake it): `Ok(false)` when the catalogue could not be reused (no
    /// capture, a capture older than `[secrets] refresh`, a registry that
    /// moved meanwhile), the error otherwise.
    pub(crate) async fn recertify_cached_secret_inventory(&self) -> Result<bool, ApiError> {
        if self.secret_runtime.is_none() {
            return Ok(false);
        }
        let outcome = async {
            let original = self.native_recovery_authority()?;
            self.refresh_secret_inventory_mode(original, true).await
        }
        .await;
        match outcome {
            Ok(_) => Ok(true),
            Err(error) => {
                self.wake_rebuild();
                if error.code == ErrorCode::SecretUnavailable {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Certifies the inventory. Returns the last LSN the log has been read
    /// through for it: the scan's bound, 0 when there is no inventory.
    async fn refresh_secret_inventory_mode(
        &self,
        original: AuthLease,
        cached_only: bool,
    ) -> Result<u64, ApiError> {
        original.check()?;
        let Some(runtime) = &self.secret_runtime else {
            return Ok(0);
        };
        runtime.ready()?;
        let _guard = if cached_only {
            None
        } else {
            let guard = runtime.inventory.lock().await;
            // A build says which version it could not get; another build's
            // answer is not its own.
            runtime.take_failed_row();
            Some(guard)
        };
        let started = self.env.clock.monotonic();
        runtime
            .stats
            .builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file_changes = runtime.cache.capture_file_changes()?;
        let native_revision = lock(&runtime.cache.state)
            .native_current
            .capture_revision()
            .ok_or_else(unavailable)?;
        let prior = if cached_only {
            Some(
                lock(&runtime.cache.state)
                    .native_catalogue_capture
                    .clone()
                    .ok_or_else(unavailable)?,
            )
        } else {
            None
        };
        let captured_at = prior
            .as_ref()
            .map_or_else(|| self.env.clock.monotonic(), |capture| capture.at);
        // The cached path reuses the catalogue captured by the last full
        // rebuild, and only while that capture is younger than `refresh`
        // (see the install below); an older one needs a full rebuild.
        if self.env.clock.monotonic().saturating_sub(captured_at) > runtime.settings.refresh {
            return Err(unavailable());
        }
        // The certificate in use serves while this builds the next one, which
        // displaces it at the install (#990). It retired that one here, and
        // every read that scrubs answered SECRET_UNAVAILABLE for as long as
        // the build ran. Whatever changes what it covers retires it at once
        // (a registry row, a value, a link, the epoch), a record that touches
        // a name dirties it, and it expires `refresh` after its capture.
        let epoch = self.epoch();
        let floor = self.secret_format_floor().await?.ok_or_else(unavailable)?;
        let mut records = self.secret_config_records().await?;
        let mut required = BTreeMap::new();
        for row in self.secret_rows(None).await? {
            required.insert((row.name.clone(), row.version), row);
        }
        self.retained_snapshot_secrets(
            floor == LEGACY_SECRET_VERSION_MAX,
            &mut required,
            &mut records,
        )
        .await?;
        // Modern values cannot enter state or snapshots without this durable ledger.
        // Legacy effect references supply missing-row evidence before any disclosure.
        let first = self
            .reader()
            .starts()
            .await
            .map_err(|_| unavailable())?
            .into_iter()
            .next();
        // The log is read up to `scanned`. Without a storage config there
        // is no watermark location and the refresh falls back to the full
        // scan instead of failing; a watermark that is ahead of the applied
        // log, or belongs to another store, covers nothing this log holds.
        let scanned = self.applied_lsn();
        let watermark = match self.storage_config() {
            Some(storage) => coverage::load(&self.env, &storage.data_dir.clone(), self.branch())
                .await
                .filter(|watermark| {
                    watermark.certified_through_lsn <= scanned
                        && watermark.store_generation
                            == runtime
                                .file
                                .generation()
                                .map(|generation| kronik_core::ids::hex(&generation))
                                .unwrap_or_default()
                }),
            None => None,
        };
        let scan_from = first.map(|first| match &watermark {
            Some(watermark) => {
                let through = watermark.certified_through_lsn;
                // The watermark must stay inside the retained log and cover
                // only what this branch's log can still re-read.
                if through.saturating_add(1) > first {
                    through.saturating_add(1)
                } else {
                    first
                }
            }
            None => first,
        });
        // The records the watermark does not cover, once: their references
        // must be ones the ledger knows (the references of the covered
        // prefix were checked when it was certified), and their names are
        // the ones the new certificate vouches for.
        let mut references = BTreeMap::new();
        let mut touched_names = BTreeSet::new();
        let mut records_read = 0;
        let mut erased_requests = 0;
        if let Some(scan_from) = scan_from {
            runtime
                .stats
                .scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let scan = self.scan_secret_use(scan_from, scanned).await?;
            references = scan.references;
            touched_names = scan.touched;
            records_read = scan.records;
            erased_requests = scan.erased;
        }
        for (key, hash) in &references {
            if !required
                .get(key)
                .is_some_and(|row| active(row) && row.version_hash == *hash)
            {
                return Err(unavailable());
            }
        }
        if required.len() > MAX_INVENTORY_VALUES {
            return Err(unavailable());
        }
        for row in required.values() {
            runtime.cache.register(row.clone());
        }
        let reveal_names = secret_reveal_names(&records);
        // The legacy log's records are the only evidence of which legacy
        // versions reached an actor. A log that no longer starts at LSN 1 has
        // lost some of them, unless a certification read them before: then
        // the watermark covers every record before the first (#968).
        let legacy_read = first == Some(1)
            || first
                .zip(watermark.as_ref())
                .is_some_and(|(first, watermark)| {
                    watermark.certified_through_lsn.saturating_add(1) >= first
                });
        if !reveal_names.is_empty()
            && self.secret_format_floor().await? == Some(LEGACY_SECRET_VERSION_MAX)
            && !legacy_read
        {
            return Err(unavailable());
        }
        let catalogues = linked_secret_catalogues(&records, &reveal_names);
        if let Some(prior) = &prior
            && !catalogues.is_subset(&prior.scopes)
        {
            return Err(unavailable());
        }
        for scope in &catalogues {
            if cached_only {
                continue;
            }
            self.list_catalogue_scope(runtime, scope, &original, &mut required)
                .await?;
        }
        // Merge observations that raced the first registry snapshot before
        // capturing the revision that will authorize publication.
        for row in self.secret_rows(None).await? {
            required.insert((row.name.clone(), row.version), row.clone());
            runtime.cache.register(row);
        }
        let revision = lock(&runtime.cache.state).revision;
        for row in required.values().filter(|row| active(row)) {
            certify_required_value(runtime, row, cached_only, &original).await?;
        }
        let file_rows = runtime.file_rows().await?;
        if let Some(prior) = &prior
            && file_rows_changed(&file_rows, &prior.file_rows)
        {
            return Err(unavailable());
        }
        for stored in &file_rows {
            certify_file_row(runtime, stored, cached_only).await?;
        }
        runtime
            .reconcile_native_file_changes(&file_changes, &required)
            .await?;
        let fingerprint =
            native_coverage_fingerprint(epoch, floor, &required, &records, &file_rows);
        let catalogue_capture = prior.unwrap_or_else(|| {
            Arc::new(NativeCatalogueCapture {
                at: captured_at,
                scopes: catalogues,
                file_rows,
            })
        });
        let live = Arc::new(SnapshotLiveness {
            current: AtomicBool::new(true),
            changed: tokio::sync::Notify::new(),
        });
        // Every record this refresh committed (its observations included)
        // retires the catalogue when the applier applies it; the drain waits
        // for the applier to reach the log's fsynced head BEFORE the tail
        // publishes coverage. Bounded by the fetch timeout; expiry fails the
        // refresh instead of publishing stale coverage.
        self.wait_for_applier_drain(runtime.settings.fetch_timeout)
            .await?;
        // The CAS base: the applier's drained head this build built against.
        let head = self.committed_head();
        if self.applied_lsn() != head {
            // The applier moved during the build: the strict CAS fails, the
            // shadow is discarded, and the still-serving coverage stays; the
            // cycle's next iteration rebuilds the delta from the new head.
            return Err(unavailable());
        }

        self.wait_for_applier_drain(runtime.settings.fetch_timeout)
            .await?;

        let mut state = lock(&runtime.cache.state);
        // A certificate is as old as the capture it was built from, and a
        // capture older than `[secrets] refresh` is not installed: it would
        // be due for the next rebuild already. The trap is that a rebuild
        // which takes longer than `refresh` therefore never installs one,
        // and every read that scrubs against the inventory answers
        // SECRET_UNAVAILABLE for as long as that holds (a `refresh` set
        // below what the scan needs, or a machine too slow for it). Keep
        // `refresh` well above the `elapsed_ms` of "secret inventory
        // certified"; when the age is what failed the install, the log
        // says so.
        let age = self.env.clock.monotonic().saturating_sub(captured_at);
        let too_old = age > runtime.settings.refresh;
        if !state.bound_runtime.ptr_eq(&Arc::downgrade(runtime))
            || state.revision != revision
            || self.epoch() != epoch
            || state.native_current.capture_revision() != Some(native_revision)
            || too_old
            || state.registry.iter().any(|(key, row)| {
                active(row)
                    && (!row.deleted || !row.version_hash.is_empty())
                    && !state.values.contains_key(key)
            })
        {
            drop(state);
            if too_old {
                tracing::warn!(
                    target: "kronik::secrets",
                    age_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
                    refresh_ms =
                        u64::try_from(runtime.settings.refresh.as_millis()).unwrap_or(u64::MAX),
                    "the catalogue the secret inventory was built from is older than \
                     [secrets] refresh; its certificate was not installed"
                );
            }
            return Err(unavailable());
        }
        if !SecretCache::finish_file_corpus(&mut state, &file_changes) {
            return Err(unavailable());
        }
        let references = pattern_references(&state).map(Arc::from);
        // The certificate this one displaces is retired like any other: its
        // liveness goes, so a publication taken from it fails its check and
        // its holder prepares again. Publishers can reach this point at the
        // same epoch (the cached recertification after a config commit does
        // not take the inventory lock), and a publication that passed its
        // check but could never be admitted would be retried for as long as
        // the displaced certificate's age allows.
        let displaced = SecretCache::retire_certificate(&mut state);
        state.coverage = Some(NativeCoverage {
            revision,
            epoch,
            captured_at,
            fingerprint,
            references,
            base_lsn: head,
        });
        state.native_certificate_live = Some(live);
        // The delta's names are certified through the new base.
        for name in &touched_names {
            state.dirty.insert(name.clone(), head);
            state.dirty_max = state.dirty_max.max(head);
        }
        let retired_catalogue = state.native_catalogue_capture.replace(catalogue_capture);
        drop(state);
        drop(retired_catalogue);
        drop(displaced);
        runtime
            .stats
            .records
            .fetch_add(records_read, std::sync::atomic::Ordering::Relaxed);
        runtime
            .stats
            .erased
            .fetch_add(erased_requests, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            target: "kronik::secrets",
            from = scan_from.unwrap_or(0),
            through = scanned,
            records = records_read,
            erased_requests,
            elapsed_ms = u64::try_from(self.env.clock.monotonic().saturating_sub(started).as_millis())
                .unwrap_or(u64::MAX),
            "secret inventory certified"
        );
        Ok(scanned)
    }

    /// Lists one linked catalogue page by page and observes every readable
    /// version it names into `required`. A failure of the list leaves the
    /// refresh unavailable. Versions the page reports as unreadable are not
    /// fetched and do not fail the scope: a historical denial must not retire
    /// the certificate or clear the current value.
    async fn list_catalogue_scope(
        &self,
        runtime: &SecretRuntime,
        scope: &Scope,
        original: &AuthLease,
        required: &mut BTreeMap<(String, u64), pb::SecretVersion>,
    ) -> Result<(), ApiError> {
        let _name = runtime.name_lock(&scope.name).lock_owned().await;
        let source = runtime.source(scope)?;
        let mut cursor = None;
        let mut cursors = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut complete = false;
        for _ in 0..MAX_CATALOGUE_PAGES {
            let started = self.env.clock.monotonic();
            let listed = self
                .env
                .timeout(
                    runtime.settings.fetch_timeout,
                    source
                        .client
                        .versions(&scope.reference, cursor.as_deref(), original.clone()),
                )
                .await;
            runtime.observe_fetch(
                &scope.backend,
                started,
                match &listed {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(error)) => Err(*error),
                    Err(_) => Err(BackendError::Unavailable),
                },
            );
            let page = match listed {
                Ok(Ok(page)) => page,
                result => {
                    let error = match result {
                        Ok(Err(error)) => error,
                        _ => BackendError::Unavailable,
                    };
                    runtime.cache.failure(scope, error);
                    return Err(unavailable());
                }
            };
            if page.canonical_ref != scope.canonical {
                runtime.cache.failure(scope, BackendError::Invalid);
                return Err(unavailable());
            }
            for id in page.ids {
                if id.is_empty()
                    || id.len() > 4096
                    || id.chars().any(char::is_control)
                    || !ids.insert(id.clone())
                {
                    return Err(unavailable());
                }
                if ids.len() > MAX_INVENTORY_VALUES {
                    return Err(unavailable());
                }
                let fetched = runtime
                    .fetched(scope, Some(&id), original.clone())
                    .await
                    .map_err(|error| {
                        runtime.cache.failure_version(scope, Some(&id), error);
                        unavailable()
                    })?;
                runtime
                    .validate(scope, &fetched, Some(&id))
                    .map_err(|_| unavailable())?;
                let row = self
                    .hold_or_observe_secret(
                        scope,
                        fetched,
                        system_audit(&self.env, "retained secret catalogue observation"),
                        false,
                        original.clone(),
                    )
                    .await?;
                required.insert((row.name.clone(), row.version), row);
            }
            // Named, but not readable. Validating them is what keeps a
            // successful page from pretending they were absent. Fetching
            // would retire the certificate and clear the current value.
            for unread in page.unreadable {
                if !matches!(
                    unread.error,
                    BackendError::Denied | BackendError::VersionGone
                ) || unread.id.is_empty()
                    || unread.id.len() > 4096
                    || unread.id.chars().any(char::is_control)
                    || !ids.insert(unread.id)
                {
                    return Err(unavailable());
                }
                if ids.len() > MAX_INVENTORY_VALUES {
                    return Err(unavailable());
                }
            }
            match page.next {
                None => {
                    complete = true;
                    break;
                }
                Some(next)
                    if !next.is_empty() && next.len() <= 8192 && cursors.insert(next.clone()) =>
                {
                    cursor = Some(next);
                }
                _ => return Err(unavailable()),
            }
        }
        if !complete {
            return Err(unavailable());
        }
        Ok(())
    }

    /// The ledger rows and config records of the retained snapshots.
    /// `legacy`: the ledger was imported from a store older than v0.4.
    async fn retained_snapshot_secrets(
        &self,
        legacy: bool,
        required: &mut BTreeMap<(String, u64), pb::SecretVersion>,
        records: &mut Vec<Record>,
    ) -> Result<(), ApiError> {
        let Some(storage) = self.storage_config() else {
            return Ok(());
        };
        let root = crate::snapshots::snapshots_dir(&storage.data_dir, self.branch());
        if !self
            .env
            .fs
            .exists(root.clone())
            .await
            .map_err(|_| unavailable())?
        {
            return Ok(());
        }
        let entries = self
            .env
            .fs
            .read_dir(root.clone())
            .await
            .map_err(|_| unavailable())?;
        if entries.len() > MAX_INVENTORY_VALUES {
            return Err(unavailable());
        }
        for entry in entries {
            if entry.starts_with('.') {
                continue;
            }
            if entry.len() != 20 || !entry.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(unavailable());
            }
            let path = root.join(entry).join("state.db");
            let (rows, config) = self
                .env
                .blocking(
                    "secret-snapshot-inventory",
                    move || -> Result<_, ApiError> {
                        let db = crate::snapshots::read_state(&path).map_err(|_| unavailable())?;
                        let modern = db.has_secret_ledger().map_err(|_| unavailable())?;
                        // A snapshot from before v0.4 has no ledger. It is the state
                        // after the log's records up to its LSN, so the references
                        // the log scan checks vouch for what it can hold, as they do
                        // for the legacy log, whose rule below also covers its config
                        // (ADR 0164). In a store that was never a legacy one, a
                        // snapshot without a ledger has lost it.
                        if !modern && !legacy {
                            return Err(unavailable());
                        }
                        let rows = if modern {
                            db.secret_versions(None).map_err(|_| unavailable())?
                        } else {
                            Vec::new()
                        };
                        let config = db.config_records().map_err(|_| unavailable())?;
                        if rows.len() > MAX_INVENTORY_VALUES || config.len() > MAX_INVENTORY_VALUES
                        {
                            return Err(unavailable());
                        }
                        Ok((
                            rows,
                            config
                                .into_iter()
                                .map(|(_, record)| record)
                                .collect::<Vec<_>>(),
                        ))
                    },
                )
                .await
                .ok_or_else(unavailable)??;
            for row in rows {
                let key = (row.name.clone(), row.version);
                if let Some(current) = required.get(&key) {
                    // An older pending snapshot is not an identity conflict.
                    let mut old = row.clone();
                    old.phase = current.phase;
                    old.audit = current.audit.clone();
                    if !same_identity(current, &old) {
                        return Err(unavailable());
                    }
                } else {
                    required.insert(key, row);
                }
            }
            records.extend(config);
        }
        Ok(())
    }

    /// Waits (bounded) until the applier has applied through the log's
    /// fsynced head. Publishing coverage earlier would publish coverage its
    /// own records just retired; expiry fails the refresh instead.
    async fn wait_for_applier_drain(&self, budget: std::time::Duration) -> Result<(), ApiError> {
        let deadline = self.env.clock.monotonic().saturating_add(budget);
        while self.applied_lsn() < self.committed_head()
            || self
                .secret_runtime
                .as_ref()
                .is_some_and(|runtime| lock(&runtime.cache.state).native_current.apply_in_flight())
        {
            if self.env.clock.monotonic() >= deadline {
                return Err(unavailable());
            }
            self.env
                .clock
                .sleep(std::time::Duration::from_millis(10))
                .await;
        }
        Ok(())
    }

    /// The write path waits for the catalogue to republish after its own
    /// records retire it: when a recertification already completed and
    /// failed for this revision, drive the identical procedure INLINE
    /// (bounded by the same fetch timeout) instead of waiting for the
    /// background cycle's next tick. Genuine failures still answer 503, when
    /// the fetch timeout is spent.
    ///
    /// A failed inline attempt is not a verdict. Other mutations may be
    /// moving the registry under it (a rebuild installs only against the
    /// revision it began at), and the cycle publishes again when they have
    /// settled. The mutation is committed; answering 503 while time remains
    /// makes a client retry it, and a retried `secret set` is another
    /// version. So the wait goes on, with one inline attempt for each
    /// failed outcome the cycle publishes.
    async fn wait_secret_inventory(&self, original: AuthLease) -> Result<(), ApiError> {
        let runtime = self.runtime()?;
        let wanted = lock(&runtime.cache.state).revision;
        if runtime.cache.complete(self.epoch()) {
            return Ok(());
        }
        if !runtime.background.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        runtime.cache.revision_changed.notify_one();
        self.env
            .timeout(runtime.settings.fetch_timeout, async {
                loop {
                    let next = runtime.certified.next();
                    let (revision, certified) = runtime.certified.get();
                    if runtime.cache.complete(self.epoch()) {
                        return Ok(());
                    }
                    if revision >= wanted && !certified {
                        let refreshed = self.refresh_secret_inventory(original.clone()).await;
                        if refreshed.is_ok() && runtime.cache.complete(self.epoch()) {
                            return Ok(());
                        }
                    }
                    // One attempt for each outcome the cycle publishes: the
                    // next one comes when the next outcome does.
                    next.await;
                }
            })
            .await
            .map_err(|_| unavailable())?
    }

    /// Test support: resolves when the inventory is certified and the
    /// background cycle has made a pass and is not in the middle of another.
    /// A fixture that takes a publication needs this: a pass that began while
    /// the fixture refreshed the inventory itself rebuilds once more when it
    /// ends, and retires the certificate the fixture built. A quiet period
    /// cannot tell that rebuild from none; the count of passes can. A node
    /// whose cycle is not running never settles: callers bound the wait.
    #[doc(hidden)]
    pub async fn secret_cycle_settled(&self) {
        let Some(runtime) = &self.secret_runtime else {
            return;
        };
        loop {
            if runtime.cycle.settled() && runtime.cache.complete(self.epoch()) {
                return;
            }
            self.env.clock.sleep(Duration::from_millis(5)).await;
        }
    }

    pub fn start_secret_refresh(&self, original: AuthLease) {
        let Some(runtime) = &self.secret_runtime else {
            return;
        };
        if runtime.background.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(node) = self.me() else {
            return;
        };
        let weak = Arc::downgrade(&node);
        let env = self.env.clone();
        self.env.spawn("secret-refresh", async move {
            let mut registry_wake = false;
            let mut deadline = env.clock.monotonic();
            // A file-only inventory is certified before the node starts
            // (`initialize_secret_versions`). The first cycle still
            // observes every name's current version, but it does not
            // rebuild that certificate moments after it was made, a rebuild
            // that nothing asked for.
            let mut certified_at_start = weak.upgrade().is_some_and(|node| {
                node.secret_runtime
                    .as_ref()
                    .is_some_and(|runtime| runtime.cache.complete(node.epoch()))
            });
            // A failed cycle (or a cleared catalogue it could not rebuild)
            // retries promptly with bounded backoff instead of waiting the
            // whole refresh tick; after the budget is spent the loop falls
            // back to the periodic tick.
            let mut rebuild_failures = 0u32;
            loop {
                let Some(node) = weak.upgrade() else {
                    return;
                };
                if original.check().is_err() {
                    return;
                }
                let Some(runtime) = &node.secret_runtime else {
                    return;
                };
                if !registry_wake || !runtime.cache.complete(node.epoch()) {
                    runtime.cycle.begin();
                    let attempt = lock(&runtime.cache.state).revision;
                    let rows = node.secret_rows(None).await.unwrap_or_default();
                    // Before the certification, which refuses while one is
                    // unpublished.
                    if let Err(error) = node.publish_committed_deletions(&rows, &original).await {
                        tracing::warn!(
                            code = %error.code,
                            message = %error.message,
                            "a committed secret deletion was not published"
                        );
                    }
                    let config = node.config_now();
                    let mut names: BTreeSet<_> = rows.into_iter().map(|row| row.name).collect();
                    names.extend(config.secret_links().map(|link| link.name.clone()));
                    for name in names {
                        let _guard = runtime.name_lock(&name).lock_owned().await;
                        let scope = Scope::config(&name, &config);
                        let source_version = match node.file_current_source(&scope).await {
                            Ok(version) => version,
                            Err(_) => continue,
                        };
                        match runtime
                            .fetched(&scope, source_version.as_deref(), original.clone())
                            .await
                        {
                            Ok(fetched) => {
                                if runtime
                                    .validate(&scope, &fetched, source_version.as_deref())
                                    .is_err()
                                {
                                    runtime.cache.failure(&scope, BackendError::Invalid);
                                    continue;
                                }
                                let _ = node
                                    .hold_or_observe_secret(
                                        &scope,
                                        fetched,
                                        system_audit(&env, "background secret refresh"),
                                        true,
                                        original.clone(),
                                    )
                                    .await;
                            }
                            Err(error) => runtime.cache.failure(&scope, error),
                        }
                    }
                    let kept = std::mem::take(&mut certified_at_start)
                        && runtime.cache.complete(node.epoch())
                        && lock(&runtime.cache.state).revision == attempt;
                    let epoch = node.epoch();
                    let refreshed = if kept {
                        Ok(())
                    } else {
                        node.refresh_secret_inventory(original.clone()).await
                    };
                    let completed = if refreshed.is_ok() {
                        lock(&runtime.cache.state).revision
                    } else {
                        attempt
                    };
                    runtime.certified.publish(completed, refreshed.is_ok());
                    match &refreshed {
                        Ok(()) => {
                            rebuild_failures = 0;
                            // From the capture of the certificate this pass
                            // installed or kept, not from now: the certificate
                            // expires `refresh` after that capture.
                            let captured_at = lock(&runtime.cache.state)
                                .coverage
                                .as_ref()
                                .map_or_else(|| env.clock.monotonic(), |c| c.captured_at);
                            let refresh = runtime.settings.refresh;
                            deadline = match env.random_bytes() {
                                Ok(bytes) => next_pass_at(captured_at, refresh, u64::from_le_bytes(bytes)),
                                Err(error) => {
                                    tracing::warn!(%error, "scheduling secret refresh without jitter");
                                    captured_at.saturating_add(refresh.saturating_mul(70) / 100)
                                }
                            };
                        }
                        Err(_) if node.epoch() != epoch => {
                            tracing::info!(
                                target: "kronik::secrets",
                                from = epoch,
                                to = node.epoch(),
                                "the configuration epoch changed during a secret rebuild; rebuilding for the new epoch"
                            );
                            deadline = env.clock.monotonic();
                        }
                        Err(error) => {
                            // A failed cycle must not leave the catalogue
                            // uncertified for the whole refresh tick: retry
                            // promptly with bounded backoff (the fetch-timeout
                            // family), then fall back to the periodic tick.
                            tracing::warn!(
                                code = %error.code,
                                message = %error.message,
                                failures = rebuild_failures,
                                failed_version = %runtime.take_failed_row(),
                                "secret rebuild failed"
                            );
                            rebuild_failures = rebuild_failures.saturating_add(1);
                            if rebuild_failures > 20 {
                                tracing::warn!(
                                    error = %error.message,
                                    "secret rebuild kept failing; falling back to the periodic tick"
                                );
                                rebuild_failures = 0;
                                deadline = env
                                    .clock
                                    .monotonic()
                                    .saturating_add(runtime.settings.refresh);
                            } else {
                                let backoff = runtime
                                    .settings
                                    .fetch_timeout
                                    .saturating_mul(1u32 << rebuild_failures.min(2));
                                deadline = env.clock.monotonic().saturating_add(backoff);
                            }
                        }
                    }
                    runtime.cycle.end();
                }
                let delay = deadline.saturating_sub(env.clock.monotonic());
                let changed = runtime.cache.revision_changed.clone();
                drop(node);
                registry_wake = tokio::select! {
                    biased;
                    () = changed.notified() => true,
                    () = env.clock.sleep(delay) => false,
                    () = original.cancelled() => {
                        tracing::debug!("secret refresh cycle cancelled");
                        return;
                    }
                };
            }
        });
    }
}

/// The secret names a grant or a foreign actor may reveal
/// (`secret-reveal:<name>`, and a foreign actor's `VAR=name` or `name` entries).
fn secret_reveal_names(records: &[Record]) -> BTreeSet<String> {
    let mut reveal_names = BTreeSet::new();
    for record in records {
        match record {
            Record::Grant(grant) => {
                if let Some(name) = grant.capability.strip_prefix("secret-reveal:") {
                    reveal_names.insert(name.to_owned());
                }
            }
            // A foreign actor gets the values of its secrets, and its
            // logs and answers may hold them. Its entries are `VAR=name`
            // or `name` (older records).
            Record::ForeignActor(actor) => {
                reveal_names.extend(actor.secrets.iter().map(|entry| {
                    entry
                        .split_once('=')
                        .map_or(entry.as_str(), |(_, name)| name)
                        .to_owned()
                }));
            }
            _ => {}
        }
    }
    reveal_names
}

/// The backend catalogues of the linked secrets among `reveal_names`.
fn linked_secret_catalogues(
    records: &[Record],
    reveal_names: &BTreeSet<String>,
) -> BTreeSet<Scope> {
    let mut catalogues = BTreeSet::new();
    for record in records {
        if let Record::SecretLink(link) = record
            && !link.backend.is_empty()
            && reveal_names.contains(&link.name)
        {
            catalogues.insert(Scope::link(link));
        }
    }
    catalogues
}

/// Puts one active required version's value in the cache, from the file
/// backend, its scrub-only copy or the backend, after checking its hash.
async fn certify_required_value(
    runtime: &SecretRuntime,
    row: &pb::SecretVersion,
    cached_only: bool,
    original: &AuthLease,
) -> Result<(), ApiError> {
    if row.deleted && row.version_hash.is_empty() {
        return Ok(());
    }
    let key = (row.name.clone(), row.version);
    if lock(&runtime.cache.state).values.contains_key(&key) {
        return Ok(());
    }
    if cached_only {
        return Err(unavailable());
    }
    let scope = Scope::row(row);
    if !runtime.cache.trusted(&scope) {
        return Err(unavailable());
    }
    let mut from_backend = false;
    let bytes = if row.backend == "file" {
        let physical = row
            .source_version
            .parse::<u64>()
            .map_err(|_| unavailable())?;
        if physical.to_string() != row.source_version {
            return Err(unavailable());
        }
        match runtime.retained_file_bytes(&row.name, physical).await {
            Ok(bytes) => bytes,
            Err(error) => {
                runtime.note_failed_row(row, "the retained file value cannot be read");
                return Err(error);
            }
        }
    } else if let Some(copy) = runtime.scrub_copy(row).await {
        // The version's scrub-only copy (ADR 0142): the backend is not
        // asked, and need not serve the version any more. It is held
        // for scrubbing only, never as an operational value.
        copy
    } else {
        from_backend = true;
        let fetched = runtime
            .fetched(&scope, Some(&row.source_version), original.clone())
            .await
            .map_err(|error| {
                runtime.note_failed_row(row, error);
                runtime
                    .cache
                    .failure_version(&scope, Some(&row.source_version), error);
                unavailable()
            })?;
        runtime
            .validate(&scope, &fetched, Some(&row.source_version))
            .map_err(|_| {
                runtime.note_failed_row(row, "the fetched value failed its checks");
                unavailable()
            })?;
        fetched.value
    };
    if runtime
        .file
        .version_hash(&row.name, row.version, &bytes)
        .map_err(|_| unavailable())?
        != row.version_hash
    {
        runtime.note_failed_row(row, "the value does not match the recorded version hash");
        return Err(unavailable());
    }
    if from_backend {
        runtime.keep_scrub_copy(row, &bytes).await;
    }
    runtime.cache.insert(row, Arc::new(bytes), false, None)?;
    Ok(())
}

/// Whether the file rows differ from the ones the prior capture saw.
fn file_rows_changed(current: &[SecretRowMeta], prior: &[SecretRowMeta]) -> bool {
    current.len() != prior.len()
        || current.iter().zip(prior).any(|(current, prior)| {
            current.meta.name != prior.meta.name
                || current.meta.version != prior.meta.version
                || current.meta.version_hash != prior.meta.version_hash
                || current.deletion_applied_wall_ms.is_some()
                    != prior.deletion_applied_wall_ms.is_some()
        })
}

/// Checks one stored file row against its version hash and puts it in
/// the scrub-only file corpus when it is not covered yet.
async fn certify_file_row(
    runtime: &SecretRuntime,
    stored: &SecretRowMeta,
    cached_only: bool,
) -> Result<(), ApiError> {
    let cached = {
        let state = lock(&runtime.cache.state);
        state
            .scrub_file
            .get(&(stored.meta.name.clone(), stored.meta.version))
            .cloned()
            .or_else(|| {
                state
                    .registry
                    .iter()
                    .filter(|(_, row)| {
                        row.backend == "file"
                            && row.name == stored.meta.name
                            && row.source_version == stored.meta.version.to_string()
                    })
                    .find_map(|(key, _)| state.values.get(key).map(|held| held.bytes.clone()))
            })
    };
    let covered = cached.is_some();
    if cached_only {
        if !covered {
            return Err(unavailable());
        }
        return Ok(());
    }
    let bytes = match cached {
        Some(bytes) => bytes,
        None => Arc::new(
            runtime
                .retained_file_bytes(&stored.meta.name, stored.meta.version)
                .await?,
        ),
    };
    if runtime
        .file
        .version_hash(&stored.meta.name, stored.meta.version, &bytes)
        .map_err(|_| unavailable())?
        != stored.meta.version_hash
    {
        return Err(unavailable());
    }
    if !covered {
        runtime.cache.insert_scrub_file(&stored.meta, bytes)?;
    }
    Ok(())
}

/// When the secret cycle begins its next pass after one that left a
/// certificate captured at `captured_at`: between 70% and 90% of `refresh`
/// later, the share drawn from `random`. A certificate is current for
/// `refresh` after its capture ([`SecretSnapshotPublication`]'s `until`), and
/// a complete one that expires wakes nothing, so the pass that replaces it
/// must begin before then: at the latest a tenth of `refresh` before. The
/// jitter still spreads the passes of nodes that share a backend over a fifth
/// of `refresh`.
fn next_pass_at(captured_at: Duration, refresh: Duration, random: u64) -> Duration {
    let hundredths = 70 + (random % 21) as u32;
    captured_at.saturating_add(refresh.saturating_mul(hundredths) / 100)
}

// Only typed coordinates and already-keyed immutable value hashes enter this cache stamp.
// It identifies the inventory a certificate vouches for, not the part of the log a build
// re-read: the references a scan met are not an input, because a build that starts at
// the coverage watermark meets only the newest ones and would otherwise stamp the same
// inventory differently from one build to the next.
fn native_coverage_fingerprint(
    epoch: u64,
    floor: u64,
    required: &BTreeMap<(String, u64), pb::SecretVersion>,
    records: &[Record],
    file_rows: &[SecretRowMeta],
) -> [u8; 32] {
    fn bytes(hash: &mut blake3::Hasher, value: &[u8]) {
        hash.update(&(value.len() as u64).to_le_bytes());
        hash.update(value);
    }
    let mut hash = blake3::Hasher::new();
    hash.update(b"kronik native secret coverage v2\0");
    hash.update(&epoch.to_le_bytes());
    hash.update(&floor.to_le_bytes());
    hash.update(&(required.len() as u64).to_le_bytes());
    for row in required.values() {
        hash.update(&row.version.to_le_bytes());
        bytes(&mut hash, &row.version_hash);
        hash.update(&row.phase.to_le_bytes());
        hash.update(&[u8::from(row.deleted), u8::from(row.backend == "file")]);
        hash.update(&row.hash_revision.to_le_bytes());
        hash.update(&row.link_generation.to_le_bytes());
    }
    let links: BTreeSet<_> = records
        .iter()
        .filter_map(|record| match record {
            Record::SecretLink(link) => {
                Some((link.epoch, link.generation, link.backend.is_empty()))
            }
            _ => None,
        })
        .collect();
    hash.update(&(links.len() as u64).to_le_bytes());
    for (epoch, generation, unlinked) in links {
        hash.update(&epoch.to_le_bytes());
        hash.update(&generation.to_le_bytes());
        hash.update(&[u8::from(unlinked)]);
    }
    hash.update(&(file_rows.len() as u64).to_le_bytes());
    for row in file_rows {
        hash.update(&row.meta.version.to_le_bytes());
        bytes(&mut hash, &row.meta.version_hash);
        hash.update(&[u8::from(row.deletion_applied_wall_ms.is_some())]);
    }
    *hash.finalize().as_bytes()
}

/// Adds to `result` every secret version the effects of `record` cite, and
/// returns how many of those effects it could not read because their request
/// belongs to an erased subject.
///
/// A sealed request is opened to find out whether it cites a secret. What
/// the sealer says of it decides the outcome:
/// - a value: its references count;
/// - erased: the subject's key was destroyed on purpose (or a reseal left a
///   tombstone), so the request is gone for everyone, this node included. It
///   cites nothing anyone can read, adds no reference and removes none: the
///   versions it named stay retained through the ledger, the snapshots and
///   the provider catalogues, which do not depend on references (ADR 0108);
/// - unreadable: no key store, no such key version, or a value that fails to
///   unseal. That is not an erasure, a restored key store may hold the key,
///   and coverage cannot be claimed over a request the node cannot read.
///   Fail closed (I8).
fn collect_secret_references(
    record: &Record,
    sealer: &kronik_privacy::sealer::Sealer,
    result: &mut BTreeMap<(String, u64), Vec<u8>>,
) -> Result<u64, ApiError> {
    use kronik_privacy::sealer::Opened;

    /// Whether the request of `effect` was one of an erased subject.
    fn effect(
        effect: &pb::EffectRecord,
        sealer: &kronik_privacy::sealer::Sealer,
        result: &mut BTreeMap<(String, u64), Vec<u8>>,
    ) -> Result<bool, ApiError> {
        if !matches!(
            effect.kind.as_str(),
            "http.fetch"
                | "foreign.http"
                | "crypto.hmac-sha256"
                | "crypto.sign-ed25519"
                | "secret.reveal"
        ) {
            return Ok(false);
        }
        let Some(request) = &effect.request else {
            return Ok(false);
        };
        let decrypted;
        let bytes: &[u8] = match &request.value {
            Some(pb::sealable::Value::Plain(bytes)) => bytes,
            Some(pb::sealable::Value::Sealed(_)) => match sealer.open(request) {
                Opened::Value(bytes) => {
                    decrypted = Zeroizing::new(bytes.into_owned());
                    &decrypted
                }
                Opened::Erased { .. } => return Ok(true),
                Opened::Unreadable { .. } => return Err(unavailable()),
            },
            None => return Ok(false),
        };
        let references: Vec<pb::SecretRef> = match effect.kind.as_str() {
            "http.fetch" | "foreign.http" => pb::HttpEffectRequest::decode(bytes)
                .map_err(|_| unavailable())?
                .headers
                .into_iter()
                .filter_map(|header| match header.value {
                    Some(pb::http_effect_header::Value::Secret(reference)) => Some(reference),
                    _ => None,
                })
                .collect(),
            "crypto.hmac-sha256" | "crypto.sign-ed25519" => pb::CryptoEffectRequest::decode(bytes)
                .map_err(|_| unavailable())?
                .secret
                .into_iter()
                .collect(),
            "secret.reveal" => pb::RevealEffectRequest::decode(bytes)
                .map_err(|_| unavailable())?
                .secret
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        for reference in references {
            if effect.status != pb::EffectStatus::Ok as i32
                && reference.version == 0
                && reference.wide_version == 0
                && reference.version_hash.is_empty()
            {
                continue;
            }
            let version = reference.resolved_version().map_err(|_| unavailable())?;
            let key = (reference.name, version);
            if result
                .get(&key)
                .is_some_and(|hash| *hash != reference.version_hash)
            {
                return Err(unavailable());
            }
            result.insert(key, reference.version_hash);
            if result.len() > MAX_INVENTORY_VALUES {
                return Err(unavailable());
            }
        }
        Ok(false)
    }
    let mut erased = 0;
    match record {
        Record::EffectResult(result_record) => {
            if let Some(record) = &result_record.effect {
                erased += u64::from(effect(record, sealer, result)?);
            }
        }
        _ if record.turn().is_some() => {
            for record in &record.turn().ok_or_else(unavailable)?.effects {
                erased += u64::from(effect(record, sealer, result)?);
            }
        }
        _ => {}
    }
    Ok(erased)
}

#[cfg(test)]
#[path = "secrets/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "secrets/certification_tests.rs"]
mod certification_tests;

#[cfg(test)]
#[path = "secrets/erasure_tests.rs"]
mod erasure_tests;
