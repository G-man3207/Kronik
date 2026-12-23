//! The scheduler: actor activation and per-actor serialization, mailboxes,
//! logical time, the turn pipeline, deployments, dead letters and startup
//! recovery.
//!
//! Turn pipeline (brief, "Turn-semantik"): an input is queued on its actor;
//! the actor's worker runs one turn at a time on a fresh instance; the turn
//! record is fsynced; the applier applies it in LSN order; only then are
//! messages delivered and the caller answered. Everything here uses only
//! [`Env`] and `tokio::sync`, so the same code runs in production and in the
//! simulator (ADR 0004).
//!
//! Operator send, resend, deploy, code preparation and approval capture an
//! `AuthLease` and retain it through queue/lock waits to final log admission.
//! An already-admitted durable turn finishes under its original continuation.
//! Other ordinary configuration/privacy/snapshot/rebase mutations likewise require
//! the original captured lease as their last argument. Fixed configured Watch,
//! interval/shutdown and irreversible recovery continuations are separate host paths;
//! audit metadata never chooses operation authority.

mod blob_erasure;
pub mod blob_gc;
mod blob_reseal;
pub mod blobs;
pub mod connections;
mod durable;
pub mod effects;
mod erasure;
mod gate;
pub mod host;
mod native_execution;
mod node;
pub mod pool;
mod privacy;
mod rebase;
pub mod record_budget;
pub use rebase::{RebaseCommand, RebaseOp, RebaseStage, rebase_turn_bytes};
mod reseal;
pub mod scrub;
mod sealing;
pub mod secrets;
pub mod snapshots;
mod subject_keys;
#[cfg(test)]
mod test_support;
mod timers;
pub mod upgrade;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::Env;
use kronik_log::LogConfig;
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use kronik_store::Store;
use kronik_store::sql::{FileOpener, SqlPool};

pub use connections::remote::{GatewayAnswer, GatewayCall};
pub use erasure::Born;
pub use gate::Drain;
pub use node::cluster::{
    Cluster, ClusterLink, RemoteDone, RemoteJob, copied_epoch, forwarded_token,
};
pub use node::{
    BodyPolicy, CodeSwitch, DeployResult, ExportResume, Ingress, IngressBudget, IngressExtras,
    METHODS, Node, NodeParts, Probe, ReplaceSegment, RouteEntry, ShardReadPoint, ShardReader,
    ShardRecordPage, StartError, SystemAudit, Waiter, body_subject, log_err,
};
pub use privacy::shard::{PrivacyAnswer, PrivacyQuery};
pub use privacy::{ErasureDone, PrivacyModeChange};
pub use reseal::{
    ResealDone, ResealProgress, clear_reupload, keystore_retention_ms, mark_reupload,
    reupload_marked, reupload_ready,
};
pub use subject_keys::SubjectKeyPlan;

/// The first byte of an ingress `request_hash` (the gateway's): 4, the body
/// counts as its BLAKE3 digest, so a spooled body and an inline one hash
/// alike (M25 §6.3); the requester is the request's subject, or its
/// `Authorization` value without one. A row saved with version 3 (the body
/// itself) still matches during its TTL the version-3 hash the gateway passes
/// for an inline body ([`IngressExtras::legacy_hash`]); a row of another
/// version (1: no requester, 2: also `Cookie`) counts as expired: its key is
/// used anew and its response never replayed.
pub const INGRESS_HASH_VERSION: u8 = 4;
/// The version of the hashes [`IngressExtras::legacy_hash`] carries.
pub const LEGACY_INGRESS_HASH_VERSION: u8 = 3;

/// Scheduler settings.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub branch: String,
    /// The cluster shard this node runs (M16): it names its turns
    /// `<branch>:<shard>:<lsn>` above 0. 0 on a single node.
    pub shard: u32,
    /// Turns running at once (worker permits). `start_local` sizes the Wasm
    /// instance pool for these and for the node's replays
    /// ([`pool::node_instances`]).
    pub concurrency: usize,
    /// How long an ingress `Idempotency-Key` is remembered (default 24 h).
    pub ingress_ttl: Duration,
    /// Outstanding HTTP turns across the shards this member leads.
    pub ingress_budget: IngressBudget,
    /// Records applied per `state.db` transaction at most.
    pub apply_batch: usize,
    /// File/env or KMS source; the same configuration serves offline readers.
    pub keys: kronik_privacy::key_source::Keys,
    /// Optional secret managers; credentials remain node-local, links are logged.
    pub secret_settings: kronik_privacy::secret_backend::config::Settings,
    /// The sandboxes behind `foreign://` (M7); none in DST, forks and the
    /// test host, where foreign calls are never live.
    pub foreign: kronik_effects::foreign::ForeignSlot,
    /// Snapshots and retention (m6-storage); `start_local` keeps them under
    /// its data directory with the defaults when unset; none in DST.
    pub storage: Option<snapshots::StorageConfig>,
    /// `[log]` overrides for `start_local`: segment size and age, group
    /// commit window (defaults: 64 MiB, 60 s, 2 ms).
    pub segment_max_bytes: Option<u64>,
    pub segment_max_age: Option<Duration>,
    pub group_commit_window: Option<Duration>,
    /// Test hook: a caller's turn stops right after its callee answered and
    /// before the result is recorded, so a test can crash exactly there.
    #[doc(hidden)]
    pub test_hold_after_call: bool,
    /// Test hook: a turn's `send-now` stops after its frame was written to
    /// the connection and before its result is recorded (M24 criterion 3).
    #[doc(hidden)]
    pub test_hold_after_send_now: bool,
    /// Test hook (M26 §17): crash tests stop a turn at a point of its
    /// commit and kill the daemon there.
    pub test_hold: Option<TestHold>,
    /// Test hook: every code switch (promote, rollback, the rebase switch)
    /// parks after its record is applied and before the code is installed,
    /// until the hold releases it (ADR 0013, 0018).
    #[doc(hidden)]
    pub test_hold_switch: Option<Arc<SwitchHold>>,
    /// Test hook: a fork's seal parks after its erasure checks and before it
    /// loads a sealing key, while it holds the erasure fence (ADR 0123 §7).
    #[cfg(test)]
    #[doc(hidden)]
    pub test_hold_fork_seal: Option<Arc<ForkSealHold>>,
    /// Test hook: start parks after recovered turns are queued and before
    /// the timer wheel is installed, so a turn can reschedule in that
    /// window (#1243).
    #[cfg(test)]
    #[doc(hidden)]
    pub test_hold_open_connections: Option<Arc<StartupPark>>,
    /// Test hook: an `Erasure` commit fails before it is appended (#1244).
    #[cfg(test)]
    #[doc(hidden)]
    pub test_fail_erasure_commit: bool,
    /// Test hook: every read of an open turn's recorded effects for its
    /// re-run or close fails, and is counted here (#1430).
    #[cfg(test)]
    #[doc(hidden)]
    pub test_fail_recorded_effects: Option<Arc<std::sync::atomic::AtomicUsize>>,
    /// Test hook: give the effect gate a call message that the Wasm host
    /// cannot construct, such as a sealed body without its key (#1746).
    #[cfg(test)]
    #[doc(hidden)]
    pub test_call_message: Option<kronik_proto::log::v1::Message>,
    /// `privacy.keystore_backup_retention` (default 30 days). Erasure
    /// completion and keystore backup expiry use this window.
    pub keystore_backup_retention: Duration,
    /// `[sql] max_size_per_actor`. The default when a kind has no
    /// `sql_bytes_per_actor` in a `Limits` record. DST and tests keep 1 GiB.
    pub sql_bytes_per_actor: u64,
    /// `[log] disk_reserve`: below this much free space on the log's file
    /// system, new root inputs and mutations are refused with UNAVAILABLE
    /// (turns already running finish), so new work does not drive the disk
    /// full. Running turns, timers, queued messages and foreign actors keep
    /// writing, so a log write can still fail on a shared file system.
    /// 0 turns the check off.
    pub disk_reserve: u64,
    /// A startup replay of at least this many records is a bulk replay:
    /// scattered indexes dropped, large batches (default 8 192). DST's
    /// `rebuild` scenario sets it low so its runs cut turns across batches.
    pub bulk_replay_min: u64,
    /// Records per `state.db` transaction in a bulk replay of records that
    /// are not simple turns (default 131 072). The live applier keeps
    /// `apply_batch`, so a crash there does not redo a huge batch.
    pub startup_apply_batch: usize,
    /// Segments a startup replay decodes ahead of the one it applies: by
    /// default the machine's cores, 2 to 6. DST fixes it, so a run is a
    /// function of its seed and not of the host's number of cores.
    pub startup_decode_width: Option<usize>,
    /// Test hook: a log record limit below `kronik_log::MAX_RECORD` for
    /// `start_local`, so a test reaches the turn record budget
    /// (`record_budget`) without 128 MiB turns.
    #[doc(hidden)]
    pub test_max_record_bytes: Option<u32>,
    /// Test hook: how many `UNAVAILABLE` attempts one start gives the re-run
    /// of an open turn before it ends the start (default
    /// `secrets::recovery::RERUN_UNAVAILABLE_ATTEMPTS`). `Some(0)` lets a
    /// fixture reach the cross-start bound without the in-start backoff.
    #[doc(hidden)]
    pub test_rerun_unavailable_attempts: Option<u32>,
    /// Test hook: while above 0, the turn of a connection's close input
    /// fails with INTERNAL after its guest and before anything of it is
    /// appended, as when its output cannot be scrubbed; each failure counts
    /// it down (#1550).
    #[doc(hidden)]
    pub test_fail_closes: Option<Arc<std::sync::atomic::AtomicU32>>,
    /// `[connections]` (M24): the hub's caps and transport settings.
    pub connections: connections::ConnectionsConfig,
    /// Deliberate bug for testing the simulator.
    #[doc(hidden)]
    pub mutation: Option<Mutation>,
    /// The cluster's replication of this node's log (M16, ADR 0169): the
    /// writer acknowledges an append once a majority has it.
    pub replication: Option<kronik_log::Replicated>,
    /// The cluster member around this node, when it runs a shard of a
    /// cluster with more than one (M16): inputs for actors of other shards
    /// go there.
    pub cluster: Option<Cluster>,
    pub recovery_roots: Arc<BTreeSet<String>>,
    pub blobs: Option<BlobsConfig>,
}

/// A deliberate bug for mutation testing of the simulator's harness (ADR 0004
/// §7, `kronik-sim`'s `--mutation`); never set outside it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    /// A turn's `TurnBegin` is appended after its first effect, with the
    /// effect's result (I14).
    EffectBeforeTurnBegin,
    /// Logical time is the wall clock only (I15).
    WallClockTime,
    /// A start does not re-run the turns that the last process left open.
    NoRerun,
    /// A start re-runs open turns in the order of a `HashMap`.
    HashMapRerunOrder,
    /// A turn's buffered connection operations go to the hub before its
    /// record is appended, so a client can get a frame whose record is not
    /// durable, or never will be (M24 §14).
    DeliverBeforeFsync,
    SkipSecretVersion,
    NoSecretTimeoutFallback,
}

/// A crash test's hold (docs/design/m26-blobs.md §17): while the file
/// `armed` exists, a turn that reaches `point` writes `reached` and waits.
/// Removing `armed` releases the wait; a crash test drops the process instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestHold {
    pub point: HoldPoint,
    /// The hold applies only while this file exists.
    pub armed: std::path::PathBuf,
    /// Written when a turn waits at the point.
    pub reached: std::path::PathBuf,
}

/// Where a [`TestHold`] stops a turn or a cluster replay worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldPoint {
    /// A guest's writer finished its blob (named, durable or not); the
    /// turn's record is not written.
    BlobFinished,
    /// The turn's record is in the log (synced) and not applied.
    RecordAppended,
    /// The turn's record is built and its blobs are durable; it is not
    /// appended.
    BeforeCommit,
    /// After replay, before the member checks its reply against the current keystore.
    ReplayReply,
}

/// Waits at `point` while `hold` is set for it and `armed` exists, after
/// writing `reached`. Removing `armed` ends the wait.
#[doc(hidden)]
pub async fn test_hold(
    hold: Option<&TestHold>,
    fs: &Arc<dyn kronik_core::env::Fs>,
    point: HoldPoint,
    clock: &dyn kronik_core::env::Clock,
) {
    let Some(hold) = hold.filter(|h| h.point == point) else {
        return;
    };
    if !fs.exists(hold.armed.clone()).await.unwrap_or(false) {
        return;
    }
    tracing::warn!(?point, "test hold: waiting until the armed file is removed");
    if let Ok(file) = fs
        .open(
            hold.reached.clone(),
            kronik_core::env::OpenMode::ReadWriteCreate,
        )
        .await
    {
        let _ = file
            .write_at(0, bytes::Bytes::from_static(b"reached\n"))
            .await;
        let _ = file.sync_data().await;
    }
    while fs.exists(hold.armed.clone()).await.unwrap_or(false) {
        clock.sleep(Duration::from_millis(20)).await;
    }
}

/// `[blobs]` (docs/design/m25-streaming-bodies.md §12).
#[derive(Debug, Clone)]
pub struct BlobsConfig {
    /// `[blobs] disk_reserve`, in bytes: below it no new blob is written.
    pub disk_reserve: u64,
    /// `[blobs] lease_ttl`.
    pub lease_ttl: Duration,
    /// `[blobs] gc_interval`: the collector's pass, besides the one after
    /// every retention pass; zero runs it only on demand.
    pub gc_interval: Duration,
    /// Tests and the simulator: records more than `lag` LSNs behind the
    /// applied one count as out of retention for the collector, as if
    /// compaction had deleted them ([`Node::blob_floor`]). Always `None`
    /// outside them; never set by `kronik serve`.
    #[doc(hidden)]
    pub gc_floor_lag: Option<u64>,
    /// Deliberate bug (mutation testing of the harness); never set outside
    /// the simulator: the collector's roots leave out what timers keep.
    #[doc(hidden)]
    pub mutation_sweep_ignores_timers: bool,
}

impl Default for BlobsConfig {
    fn default() -> Self {
        BlobsConfig {
            disk_reserve: 0,
            lease_ttl: Duration::from_secs(300),
            gc_interval: Duration::from_secs(3600),
            gc_floor_lag: None,
            mutation_sweep_ignores_timers: false,
        }
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            branch: "main".into(),
            shard: 0,
            concurrency: 64,
            ingress_ttl: Duration::from_secs(24 * 3600),
            ingress_budget: IngressBudget::default(),
            apply_batch: 512,
            keys: Default::default(),
            secret_settings: Default::default(),
            foreign: kronik_effects::foreign::ForeignSlot::default(),
            storage: None,
            segment_max_bytes: None,
            segment_max_age: None,
            group_commit_window: None,
            test_hold_after_call: false,
            test_hold_after_send_now: false,
            test_hold: None,
            test_hold_switch: None,
            #[cfg(test)]
            test_hold_fork_seal: None,
            #[cfg(test)]
            test_hold_open_connections: None,
            #[cfg(test)]
            test_fail_erasure_commit: false,
            #[cfg(test)]
            test_fail_recorded_effects: None,
            #[cfg(test)]
            test_call_message: None,
            keystore_backup_retention: Duration::from_secs(30 * 86_400),
            sql_bytes_per_actor: 1 << 30,
            disk_reserve: 0,
            bulk_replay_min: 8_192,
            startup_apply_batch: 131_072,
            startup_decode_width: None,
            test_max_record_bytes: None,
            test_rerun_unavailable_attempts: None,
            test_fail_closes: None,
            connections: connections::ConnectionsConfig::default(),
            mutation: None,
            replication: None,
            cluster: None,
            recovery_roots: Arc::default(),
            blobs: None,
        }
    }
}

/// Test hook for [`NodeConfig::test_hold_switch`]: counts the switches that
/// parked and the turns that came to take their code, and lets each parked
/// switch go on one permit of `release`. With `park_resend` set, a resend
/// parks between the check of its dead letter and the queueing of its job,
/// and goes on one permit of `resend_release`; `resend_parked` counts them.
#[doc(hidden)]
#[derive(Debug)]
pub struct SwitchHold {
    pub parked: std::sync::atomic::AtomicUsize,
    pub arrived: std::sync::atomic::AtomicUsize,
    pub release: tokio::sync::Semaphore,
    pub park_resend: std::sync::atomic::AtomicBool,
    pub resend_parked: std::sync::atomic::AtomicUsize,
    pub resend_release: tokio::sync::Semaphore,
    /// With this set, a turn's `TurnRecord` parks before it is appended,
    /// while the turn holds the turn-commit read lock and still runs, and
    /// goes on one permit of `turn_commit_release`; `turn_commit_parked`
    /// counts them.
    pub park_turn_commit: std::sync::atomic::AtomicBool,
    pub turn_commit_parked: std::sync::atomic::AtomicUsize,
    pub turn_commit_release: tokio::sync::Semaphore,
    /// The times a worker left its actor's queued jobs to a drain: none of
    /// them was a call, so none started.
    pub drain_held: std::sync::atomic::AtomicUsize,
    /// When each drain that has ended closed admission and when it reopened
    /// it, on the environment's monotonic clock.
    pub drains: std::sync::Mutex<Vec<(Duration, Duration)>>,
}

impl Default for SwitchHold {
    fn default() -> Self {
        SwitchHold {
            parked: Default::default(),
            arrived: Default::default(),
            release: tokio::sync::Semaphore::new(0),
            park_resend: Default::default(),
            resend_parked: Default::default(),
            resend_release: tokio::sync::Semaphore::new(0),
            park_turn_commit: Default::default(),
            turn_commit_parked: Default::default(),
            turn_commit_release: tokio::sync::Semaphore::new(0),
            drain_held: Default::default(),
            drains: Default::default(),
        }
    }
}

/// Test hook for [`NodeConfig::test_hold_fork_seal`]: counts the fork seals
/// that parked after their erasure checks, and lets each go on one permit of
/// `release`.
#[cfg(test)]
#[doc(hidden)]
#[derive(Debug)]
pub struct ForkSealHold {
    pub arrived: std::sync::atomic::AtomicUsize,
    pub release: tokio::sync::Semaphore,
}

#[cfg(test)]
impl Default for ForkSealHold {
    fn default() -> Self {
        ForkSealHold {
            arrived: Default::default(),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

/// Test hook for [`NodeConfig::test_hold_open_connections`]. Start sends the
/// node and waits until [`StartupPark::go`].
#[cfg(test)]
#[doc(hidden)]
pub struct StartupPark {
    release: tokio::sync::Semaphore,
    node: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<std::sync::Weak<Node>>>>,
}

#[cfg(test)]
impl std::fmt::Debug for StartupPark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StartupPark")
    }
}

#[cfg(test)]
impl StartupPark {
    pub fn new() -> (
        Arc<Self>,
        tokio::sync::oneshot::Receiver<std::sync::Weak<Node>>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                release: tokio::sync::Semaphore::new(0),
                node: std::sync::Mutex::new(Some(tx)),
            }),
            rx,
        )
    }

    /// The start task is in the window before the timer wheel is installed.
    pub(crate) async fn park(&self, node: &Arc<Node>) {
        let tx = self.node.lock().ok().and_then(|mut slot| slot.take());
        if let Some(tx) = tx {
            let _ = tx.send(Arc::downgrade(node));
        }
        if let Ok(permit) = self.release.acquire().await {
            permit.forget();
        }
    }

    /// Lets the parked start install the timer wheel and return.
    pub fn go(&self) {
        self.release.add_permits(1);
    }
}

/// The result of a finished turn, committed or failed.
#[derive(Debug, Clone, PartialEq)]
pub struct TurnResult {
    pub turn_id: kronik_core::ids::TurnId,
    pub outcome: kronik_proto::log::v1::Outcome,
    /// Current-producer disclosure provenance, never serialized or authority.
    #[doc(hidden)]
    pub scrubbed_with: Option<std::sync::Arc<[kronik_proto::log::v1::SecretRef]>>,
}

impl TurnResult {
    pub fn committed(&self) -> bool {
        self.outcome.kind == kronik_proto::log::v1::OutcomeKind::Committed as i32
    }
}

/// Opens a node over a data directory (docs/design/m1-core.md §2):
/// `code/`, and `branches/<branch>/{log/, state.db, sql/}`.
pub async fn start_local(
    env: Env,
    data: &Path,
    config: NodeConfig,
) -> Result<Arc<Node>, StartError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .create(data)
        .map_err(|e| StartError::Log(kronik_log::LogError::Io(e)))?;
    let ownership = kronik_privacy::key_source::lock_data(data).map_err(StartError::KeySource)?;
    start_local_locked(env, data, config, ownership).await
}

/// Starts with the data directory already locked by [`lock_data`], before
/// privileged listener setup. The lock is never released and reacquired; the
/// directory the lock holds must still be the one `data` names.
///
/// [`lock_data`]: kronik_privacy::key_source::lock_data
pub async fn start_local_locked(
    env: Env,
    data: &Path,
    mut config: NodeConfig,
    ownership: kronik_privacy::key_source::DataOwnership,
) -> Result<Arc<Node>, StartError> {
    use std::os::unix::fs::MetadataExt as _;
    let held = ownership
        .directory_resource()
        .metadata()
        .map_err(|e| StartError::KeySource(e.into()))?;
    let named = std::fs::metadata(data).map_err(|e| StartError::KeySource(e.into()))?;
    if !held.is_dir() || (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(StartError::KeySource(
            std::io::Error::other("the data directory changed after bootstrap locked it").into(),
        ));
    }
    let branch_dir = data.join("branches").join(&config.branch);
    std::fs::create_dir_all(&branch_dir)
        .map_err(|e| StartError::Log(kronik_log::LogError::Io(e)))?;
    if config.storage.is_none() {
        config.storage = Some(snapshots::StorageConfig::new(data.to_path_buf()));
    }
    snapshots::prepare_member_state(data, &config.branch, config.cluster.is_some())
        .map_err(StartError::Corrupt)?;
    let state = rusqlite::Connection::open(branch_dir.join("state.db"))
        .map_err(|e| StartError::Store(e.into()))?;
    let pool = SqlPool::for_node(Arc::new(FileOpener {
        root: branch_dir.join("sql"),
    }));
    let store = Store::open(state, pool)?;
    // Room for the node's turns, and for the forks, replays and previews
    // that run on the same pool with nested calls (pool::node_instances).
    let code = match &config.cluster {
        Some(c) => c.code.clone(),
        None => shared_code(data, config.concurrency)?,
    };
    let mut log = LogConfig::new(branch_dir.join("log"), config.branch.clone());
    if let Some(b) = config.segment_max_bytes {
        log.segment_max_bytes = b;
    }
    if let Some(a) = config.segment_max_age {
        log.segment_max_age = a;
    }
    if let Some(w) = config.group_commit_window {
        log.group_commit_window = w;
    }
    if let Some(limit) = config.test_max_record_bytes {
        log.max_record_bytes = limit;
    }
    log.replication = config.replication.clone();
    let source =
        kronik_privacy::key_source::KeySource::load(env.clone(), config.keys.clone(), data, true)
            .await
            .map_err(StartError::KeySource)?;
    let master = source.master();
    let keys = data.join("keys");
    private_files(&keys, &["secrets.db", "keystore.db"])
        .map_err(|e| StartError::Log(kronik_log::LogError::Io(e)))?;
    // `<data>/blobs` (ADR 0117 §1), before `data` names the secret data.
    let blobs = open_blobs(&env, data, &config).await?;
    let data = kronik_privacy::SecretStore::owned_data(&ownership)
        .map_err(key_error)?
        .unwrap_or_else(|| secrets::SecretCacheData::new());
    let secrets =
        kronik_privacy::SecretStore::open_owned(&ownership, master, data).map_err(key_error)?;
    let keystore =
        kronik_privacy::keystore::Keystore::open_owned(&ownership, master).map_err(key_error)?;
    // Before the node appends anything that needs a key of it (ADR 0181).
    if let Some(c) = &config.cluster {
        c.keystore.set(keystore.clone());
    }
    let sealer = kronik_privacy::sealer::Sealer::new(keystore)
        .with_pseudonyms(kronik_privacy::keystore::Pseudonyms::new(master).map_err(key_error)?)
        .with_clock(env.clock.clone());
    Node::start(NodeParts {
        env,
        config,
        log,
        store,
        code,
        secrets: Some(secrets),
        sealer: Some(Arc::new(sealer)),
        key_source: Some(source),
        ownership: Some(ownership),
        blobs,
    })
    .await
}

/// `<data>/blobs` (ADR 0117 §1) when `config` has blobs.
async fn open_blobs(
    env: &Env,
    data: &Path,
    config: &NodeConfig,
) -> Result<Option<Arc<kronik_blob::BlobStore>>, StartError> {
    let Some(b) = &config.blobs else {
        return Ok(None);
    };
    kronik_blob::BlobStore::open(
        env.clone(),
        data,
        kronik_blob::StoreConfig {
            reserve: b.disk_reserve,
            lease_ttl: b.lease_ttl,
            ..kronik_blob::StoreConfig::default()
        },
    )
    .await
    .map(Some)
    .map_err(|e| StartError::Corrupt(format!("opening the blob store: {e}")))
}

/// A code store over `<data>/code` with an engine sized for `concurrency`
/// turns: one per process, which a cluster member's nodes share.
pub fn shared_code(data: &Path, concurrency: usize) -> Result<Arc<CodeStore>, StartError> {
    // Room for the node's turns, and for the forks, replays and previews
    // that run on the same pool with nested calls (pool::node_instances).
    let engine = build_engine(PoolSize::instances(pool::node_instances(
        concurrency,
        pool::available_cpus(),
    )))?;
    Ok(Arc::new(CodeStore::new(engine, Some(data.join("code")))?))
}

/// The node of shard `config.shard` of a cluster member (M16), on the
/// shard's data directory `data` (`<member data>/shards/<shard>`): its own
/// log, `state.db` and actor databases, the member's code store
/// (`config.cluster`), its own blob store (`<shard>/blobs`, when `config`
/// has blobs) and snapshots (when `config` has storage), and no key or secret
/// store of its own (docs/design/m16-cluster.md §8). It seals with `sealer`,
/// which reads the member's copy of shard 0's keystore.
pub async fn start_shard(
    env: Env,
    data: &Path,
    config: NodeConfig,
    sealer: Option<Arc<kronik_privacy::sealer::Sealer>>,
) -> Result<Arc<Node>, StartError> {
    let code = config
        .cluster
        .as_ref()
        .map(|c| c.code.clone())
        .ok_or_else(|| StartError::Corrupt("a shard's node needs its cluster member".into()))?;
    let branch_dir = data.join("branches").join(&config.branch);
    std::fs::create_dir_all(&branch_dir)
        .map_err(|e| StartError::Log(kronik_log::LogError::Io(e)))?;
    snapshots::prepare_member_state(data, &config.branch, config.cluster.is_some())
        .map_err(StartError::Corrupt)?;
    let state = rusqlite::Connection::open(branch_dir.join("state.db"))
        .map_err(|e| StartError::Store(e.into()))?;
    let pool = SqlPool::for_node(Arc::new(FileOpener {
        root: branch_dir.join("sql"),
    }));
    let store = Store::open(state, pool)?;
    let mut log = LogConfig::new(branch_dir.join("log"), config.branch.clone());
    if let Some(b) = config.segment_max_bytes {
        log.segment_max_bytes = b;
    }
    if let Some(a) = config.segment_max_age {
        log.segment_max_age = a;
    }
    if let Some(w) = config.group_commit_window {
        log.group_commit_window = w;
    }
    log.replication = config.replication.clone();
    let blobs = open_blobs(&env, data, &config).await?;
    Node::start(NodeParts {
        env,
        config,
        log,
        store,
        code,
        secrets: None,
        sealer,
        key_source: None,
        ownership: None,
        blobs,
    })
    .await
}

/// The offline keystore from a master key alone, for a caller that has
/// read the key as root and opens the keystore, as the directory's owner,
/// after it has given up root.
pub fn offline_sealer_with(
    data: &Path,
    master: &kronik_privacy::MasterKey,
) -> Result<Option<Arc<kronik_privacy::sealer::Sealer>>, kronik_privacy::key_source::KeySourceError>
{
    let file = data.join("keys/keystore.db");
    if !file.exists() {
        return Ok(None);
    }
    let connection =
        rusqlite::Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(kronik_privacy::PrivacyError::from)?;
    let keystore = kronik_privacy::keystore::Keystore::open_readonly(connection, master)?;
    Ok(Some(Arc::new(
        kronik_privacy::sealer::Sealer::new(Arc::new(keystore))
            .with_pseudonyms(kronik_privacy::keystore::Pseudonyms::new(master)?),
    )))
}

/// Wrong/missing keys and exhausted memory protection have their own codes.
fn key_error(e: kronik_privacy::PrivacyError) -> StartError {
    match e {
        kronik_privacy::PrivacyError::KeyMissing(_)
        | kronik_privacy::PrivacyError::KeyMismatch(_)
        | kronik_privacy::PrivacyError::KeyProtection => StartError::Key(e),
        e => StartError::Corrupt(e.to_string()),
    }
}

/// `dir` (`keys/`) is the daemon's alone (0700), and so are the `databases`
/// in it, with SQLite's `-wal` and `-shm`, and `master.key` (0600), whatever
/// the umask was when they were made. The databases are created with that
/// mode, which SQLite gives their new `-wal` and `-shm` too.
fn private_files(dir: &Path, databases: &[&str]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    for name in databases {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(dir.join(name))?;
    }
    for name in databases.iter().chain(&["master.key"]) {
        for suffix in ["", "-wal", "-shm"] {
            let path = dir.join(format!("{name}{suffix}"));
            if path.exists() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    #[tokio::test]
    async fn prelocked_start_rejects_directory_replacement_before_writes() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let held = kronik_privacy::key_source::lock_data(&data).unwrap();
        std::fs::rename(&data, root.path().join("old")).unwrap();
        std::fs::create_dir(&data).unwrap();
        let error = super::start_local_locked(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            &data,
            super::NodeConfig::default(),
            held,
        )
        .await
        .err()
        .expect("replaced directory must fail");
        assert!(matches!(error, super::StartError::KeySource(_)));
        assert!(!data.join("branches").exists());
        assert!(!data.join("keys").exists());
    }

    #[tokio::test]
    async fn prelocked_start_keeps_the_data_directory_exclusive() {
        let data = tempfile::tempdir().unwrap();
        let held = kronik_privacy::key_source::lock_data(data.path()).unwrap();
        let error = super::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            data.path(),
            super::NodeConfig::default(),
        )
        .await
        .err()
        .expect("a second start must not share the locked directory");
        assert!(matches!(
            error,
            super::StartError::KeySource(kronik_privacy::key_source::KeySourceError::DataInUse)
        ));
        assert!(!data.path().join("branches").exists());
        drop(held);
    }

    #[test]
    fn key_stores_become_private_whatever_their_mode_was() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        std::fs::create_dir(&keys).unwrap();
        for name in ["secrets.db", "secrets.db-wal"] {
            std::fs::write(keys.join(name), b"").unwrap();
            std::fs::set_permissions(keys.join(name), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::private_files(&keys, &["secrets.db", "keystore.db"]).unwrap();
        let mode = |name: &str| {
            std::fs::metadata(keys.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(""), 0o700);
        for name in ["secrets.db", "secrets.db-wal", "keystore.db"] {
            assert_eq!(mode(name), 0o600, "{name}");
        }
    }
}
