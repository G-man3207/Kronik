//! The M1 counter workload: HTTP clients increment counter actors through
//! the real gateway, node, log, store and Wasm runtime, some requests also
//! send a message to another counter, while the node crashes at random
//! points (unsynced writes lost or torn, `state.db` and the SQL pool kept or
//! lost), fsyncs fail, and the wall clock jumps backwards.
//!
//! With `effects` set, the clients ask counters to charge a simulated
//! external service (`service.rs`) through `http.fetch`, under an
//! idempotency-keyed or unsafe grant with an optional rate, and the service
//! fails connections or loses responses. With `wasi_http` too, the counter
//! is its `wasi:http` build and the charges go through
//! `wasi:http/outgoing-handler` (ADR 0070).
//!
//! The first two clients repeat their first request, waiting for the next
//! restart if a crash is still scheduled. One remembers the first answer;
//! the other loses it. Every acknowledged status, body and turn id must
//! match the committed turn, including a webhook that answered 502.
//!
//! Invariants: every request commits exactly once under its
//! `Idempotency-Key` and every retry gets the same response; every message
//! is delivered exactly once; final counters match the workload; logical
//! time never decreases per actor and a receiver never runs before its
//! message; the materialized state equals a rebuild from the log; the run is
//! a deterministic function of the seed.
//!
//! A start that fails because the simulated disk failed an fsync (the log
//! open, or a record the start itself writes) is a daemon that exits: the
//! supervisor starts it again and recovery has to cope with what the failed
//! start left behind. Any other failure to start is a violation.
//!
//! The secret workloads (M23, [`SecretWorkload`], `secrets.rs`) link secret
//! names to a simulated OpenBao (`bao.rs`) and check the secret invariants
//! instead of the counters.
//!
//! The blob workload (M25, M26 §14, [`BlobWorkload`], `blobs.rs`) writes,
//! fetches, posts and discards blobs with the `media` guest under the
//! collector, full-store windows and targeted crashes, and checks the blob
//! invariants.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use kronik_core::authority::AuthLease;
use kronik_core::env::{BoxFuture, Clock, Env};
use kronik_core::ids::{ActorRef, Lsn, hex};
use kronik_gateway::{Gateway, GatewayConfig, HttpRequest, HttpResponse, TURN_ID_HEADER};
use kronik_log::{LogConfig, LogError};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use kronik_sched::{Node, NodeConfig, NodeParts, StartError};
use kronik_store::Store;
use kronik_store::sql::{MemOpener, SqlPool};
use prost::Message as _;
use tokio::sync::{mpsc, oneshot};

use crate::bao::{SimBao, SimNet};
use crate::exec::{Executor, Handle, NodeId, RunEnd, SUPERVISOR};
use crate::fs::{CrashModel, Disk, DiskFaults, INJECTED_FSYNC_EIO, SimFs};
use crate::service::{ServiceFaults, SimService};

mod blobs;
mod connections;
mod secrets;
mod sql;
use crate::{SimClock, SimEntropy, SimProcs, SimRng, SimSpawner, Trace};
pub use blobs::{BlobMutation, BlobWorkload};
pub use connections::{ConnWorkload, ROOM};
use kronik_effects::{Delivery, Rate};
use secrets::SecretState;
pub use secrets::SecretWorkload;

/// The counter guest (tests/guests/counter.wasm).
pub const COUNTER: &[u8] = include_bytes!("../../../tests/guests/counter.wasm");
/// Its `wasi:http` build (tests/guests/counter-wasi-http.wasm), which uses
/// `wasi:http` the way StarlingMonkey's `fetch` does (ADR 0070).
const COUNTER_WASI_HTTP: &[u8] = include_bytes!("../../../tests/guests/counter-wasi-http.wasm");
/// webhook-relay-rs (examples/webhook-relay-rs, copied from
/// examples/dist by scripts/build-test-guests.sh).
const WEBHOOK_RELAY_RS: &[u8] = include_bytes!("../../../tests/guests/webhook-relay.wasm");

/// The relay the webhook workload deploys: webhook-relay-rs, or the
/// component at `$KRONIK_DST_RELAY` (e.g. webhook-relay-ts, same behavior).
pub fn webhook_relay() -> Result<&'static [u8], String> {
    static RELAY: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    match RELAY.get_or_init(|| match std::env::var_os("KRONIK_DST_RELAY") {
        Some(p) => std::fs::read(&p).map_err(|e| format!("KRONIK_DST_RELAY {p:?}: {e}")),
        None => Ok(WEBHOOK_RELAY_RS.to_vec()),
    }) {
        Ok(b) => Ok(b.as_slice()),
        Err(e) => Err(e.clone()),
    }
}
/// The signing key the webhook workload stores as `relay-signing-key`.
const SIGNING_KEY: &[u8] = b"dst-signing-key";

/// A deliberate bug. The harness (`tests/dst.rs`) names each and says
/// which violation must catch it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    Log(kronik_log::Mutation),
    Node(kronik_sched::Mutation),
    Blob(BlobMutation),
    RetryStatus,
    RetryBody,
    RetryTurnId,
}

/// One run's knobs, derived from the seed.
#[derive(Debug, Clone)]
pub struct ScenarioConfig {
    pub clients: usize,
    pub requests_per_client: usize,
    pub actors: usize,
    /// Share of requests that also send `increment` to another counter.
    pub forward_p: f64,
    pub crash_mean: Duration,
    pub max_crashes: u32,
    pub crash_model: CrashModel,
    pub fsync_error: f64,
    /// The `sync_data` calls on the disk (counted from 1, over every node, in
    /// the order they run) that fail in addition to the random failures of
    /// `fsync_error`: a write failed on purpose, whatever the seed's draws.
    pub fail_fsyncs: Vec<u64>,
    /// Chance per fault tick that the wall clock jumps backwards.
    pub clock_jump_p: f64,
    /// Once, at this fault tick (counted from 1), the wall clock steps back
    /// this far, as an operator or NTP fixing a clock that ran ahead would:
    /// the webhook workload, whose retries wait on timers that must still
    /// fire within the drain (ADR 0006, #40).
    pub clock_step_back: Option<(u32, Duration)>,
    /// Chance that `state.db` and the actor databases survive a crash.
    pub keep_store_p: f64,
    pub segment_max_bytes: u64,
    /// The run's deliberate bug (mutation testing of the harness).
    pub mutation: Option<Mutation>,
    /// The run ends at the first violation that contains this text: a bug
    /// was caught, and what the broken node does afterwards says nothing.
    pub stop_at: Option<String>,
    /// The effects workload instead of the counter workload.
    pub effects: Option<EffectsConfig>,
    /// A long run: the clients keep sending until the executor has taken
    /// this many steps (polls), crashes keep coming throughout, and the
    /// drain and the step budget grow to match.
    pub long: Option<u64>,
    /// `NodeConfig::bulk_replay_min` and `startup_apply_batch`: tiny in
    /// the `rebuild` workload, so restarts replay in many bulk batches.
    pub bulk_replay_min: u64,
    pub startup_apply_batch: usize,
    /// After every start, the recovered derived state (state hash, open
    /// turns and their recorded effects) must equal a plain rebuild from
    /// the log up to the same LSN, as scripts/chaos.py checks.
    pub check_recovery: bool,
    /// A secret workload instead of the counter workload.
    pub secrets: Option<SecretWorkload>,
    /// The M24 connections workload instead of the counter workload.
    pub connections: Option<ConnWorkload>,
    /// The blob workload instead of the counter workload.
    pub blobs: Option<BlobWorkload>,
    /// Two SQL actors and `state.db` lose different suffixes of their commits.
    pub sql: bool,
}

/// The effects workload's knobs.
#[derive(Debug, Clone, Copy)]
pub struct EffectsConfig {
    pub delivery: Delivery,
    pub rate: Option<Rate>,
    pub faults: ServiceFaults,
    /// Clients post webhooks to webhook-relay-rs instead of asking the test
    /// counter to charge.
    pub webhook: bool,
    /// The counter is its `wasi:http` build, and the clients ask it to
    /// charge through `wasi:http/outgoing-handler` (ADR 0070).
    pub wasi_http: bool,
}

impl ScenarioConfig {
    pub fn for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"config");
        ScenarioConfig {
            clients: 2 + r.below(3) as usize,
            requests_per_client: 10 + r.below(30) as usize,
            actors: 2 + r.below(4) as usize,
            forward_p: [0.0, 0.3, 0.6][r.below(3) as usize],
            crash_mean: Duration::from_millis(5 + r.below(80)),
            max_crashes: r.below(10) as u32,
            crash_model: if r.chance(0.5) {
                CrashModel::PrefixTorn
            } else {
                CrashModel::Reorder
            },
            fsync_error: if r.chance(0.3) { 0.01 } else { 0.0 },
            fail_fsyncs: Vec::new(),
            clock_jump_p: 0.2,
            clock_step_back: None,
            keep_store_p: [0.0, 0.5, 1.0][r.below(3) as usize],
            segment_max_bytes: [2 << 10, 64 << 10, 64 << 20][r.below(3) as usize],
            mutation: None,
            stop_at: None,
            effects: None,
            long: None,
            bulk_replay_min: kronik_sched::NodeConfig::default().bulk_replay_min,
            startup_apply_batch: kronik_sched::NodeConfig::default().startup_apply_batch,
            check_recovery: false,
            secrets: None,
            connections: None,
            blobs: None,
            sql: false,
        }
    }

    /// The counter workload for `seed` as a long run of at least `steps`
    /// executor steps: four clients send until then, and a crash comes about
    /// every 0.3 to 1 s of virtual time, with no limit on their number.
    /// Segments are at least 64 KiB, so recovery does not reread thousands
    /// of tiny files.
    pub fn long(seed: u64, steps: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"long-config");
        let base = ScenarioConfig::for_seed(seed);
        ScenarioConfig {
            // Four counter clients and three connection clients (M24 §14).
            clients: 7,
            requests_per_client: usize::MAX,
            crash_mean: Duration::from_millis(300 + r.below(700)),
            max_crashes: u32::MAX,
            segment_max_bytes: base.segment_max_bytes.max(64 << 10),
            long: Some(steps),
            connections: Some(ConnWorkload {
                first_client: 4,
                identity_replay: false,
                ..ConnWorkload::for_seed(seed)
            }),
            ..base
        }
    }

    /// The effects workload for `seed`.
    pub fn effects_for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"effects-config");
        let mut cfg = ScenarioConfig::for_seed(seed);
        cfg.forward_p = 0.0;
        cfg.requests_per_client = 4 + r.below(10) as usize;
        cfg.effects = Some(EffectsConfig {
            delivery: if r.chance(0.5) {
                Delivery::IdempotencyKeyed
            } else {
                Delivery::Unsafe
            },
            rate: r.chance(0.3).then_some(Rate {
                count: 5,
                per: Duration::from_secs(1),
            }),
            faults: ServiceFaults {
                connect_fail: [0.0, 0.05][r.below(2) as usize],
                lose_response: [0.0, 0.05][r.below(2) as usize],
                cut_body: 0.0,
            },
            webhook: false,
            wasi_http: false,
        });
        cfg
    }

    /// The `wasi:http` workload for `seed` (`--scenario wasi-http`): the
    /// effects workload's knobs with the counter's `wasi:http` build, whose
    /// turns start one or two requests.
    pub fn wasi_http_for_seed(seed: u64) -> ScenarioConfig {
        let mut cfg = ScenarioConfig::effects_for_seed(seed);
        if let Some(fx) = cfg.effects.as_mut() {
            fx.wasi_http = true;
        }
        cfg
    }

    /// The webhook workload for `seed`: the effects workload's knobs with
    /// webhook-relay-rs as the actor (HMAC signature, retries on timers).
    pub fn webhook_for_seed(seed: u64) -> ScenarioConfig {
        let mut cfg = ScenarioConfig::effects_for_seed(seed);
        if let Some(fx) = cfg.effects.as_mut() {
            fx.webhook = true;
        }
        // Retries set before and after a step back of 5 to 10 minutes.
        let r = SimRng::new(seed, b"clock-step");
        cfg.clock_step_back = Some((
            1 + r.below(8) as u32,
            Duration::from_secs(300 + r.below(300)),
        ));
        cfg
    }

    /// The "one allocator" workload for `seed` (`--scenario allocator`):
    /// counters HMAC with a linked secret while the simulated OpenBao rotates
    /// it, an operator refreshes it and the background refresher runs every
    /// 100 to 600 ms, under the counter workload's crashes and faults.
    pub fn allocator_for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"allocator-config");
        let mut cfg = ScenarioConfig::for_seed(seed);
        cfg.forward_p = 0.0;
        cfg.clients = 2 + r.below(3) as usize;
        cfg.requests_per_client = 4 + r.below(12) as usize;
        cfg.secrets = Some(SecretWorkload::Allocator {
            refresh: Duration::from_millis(100 + r.below(500)),
            rotations: 2 + r.below(5) as u32,
        });
        cfg
    }

    /// The `secret-outage` workload for `seed` (`--scenario secret-outage`):
    /// the simulated OpenBao hangs for four fetch timeouts and up to 3 s more
    /// while turns with and without secrets run. No crashes, fsync failures
    /// or clock jumps: the workload measures how long turns take.
    pub fn outage_for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"outage-config");
        let mut cfg = ScenarioConfig::for_seed(seed);
        cfg.forward_p = 0.0;
        cfg.clients = 3;
        cfg.actors = 3;
        cfg.max_crashes = 0;
        cfg.fsync_error = 0.0;
        cfg.clock_jump_p = 0.0;
        let fetch_timeout =
            [Duration::from_millis(500), Duration::from_secs(2)][r.below(2) as usize];
        cfg.secrets = Some(SecretWorkload::Outage {
            refresh: [
                Duration::from_millis(300),
                Duration::from_secs(1),
                Duration::from_secs(300),
            ][r.below(3) as usize],
            fetch_timeout,
            baseline: Duration::from_millis(200 + r.below(800)),
            outage: fetch_timeout * 4 + Duration::from_millis(r.below(3_000)),
        });
        cfg
    }

    /// The blob workload for `seed` (`--scenario blobs`, M25, M26 §14): the
    /// `media` guest writes, fetches, posts and discards blobs while the node
    /// crashes (at random and at targeted points), the collector runs every
    /// virtual second and the disk fills now and then. Every start's
    /// recovered state, the blob index included, is checked against a
    /// rebuild from the log.
    pub fn blobs_for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"blobs-workload");
        let mut cfg = ScenarioConfig::for_seed(seed);
        cfg.forward_p = 0.0;
        cfg.clients = 2 + r.below(4) as usize;
        cfg.requests_per_client = 10 + r.below(30) as usize;
        cfg.actors = 2 + r.below(3) as usize;
        cfg.check_recovery = true;
        cfg.blobs = Some(BlobWorkload::for_seed(seed));
        cfg
    }

    /// The supervisor drives the SQL writes and both crashes at commit boundaries.
    pub fn sql_for_seed(seed: u64) -> ScenarioConfig {
        ScenarioConfig {
            sql: true,
            clients: 0,
            fsync_error: 0.0,
            keep_store_p: 0.0,
            check_recovery: true,
            ..Self::for_seed(seed)
        }
    }

    /// The bulk-replay workload for `seed` (`--scenario rebuild`): the
    /// effects workload, whose turns have a `TurnBegin`, with tiny startup
    /// replay thresholds and segments, so every restart (with `state.db`
    /// lost or kept) replays in bulk batches that cut turns between their
    /// begin and their record, across batches and segments. Every start's
    /// recovered state is checked against a rebuild from the log.
    pub fn rebuild_for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"rebuild-config");
        let mut cfg = ScenarioConfig::effects_for_seed(seed);
        cfg.bulk_replay_min = 1 + r.below(32);
        cfg.startup_apply_batch = 2 + r.below(30) as usize;
        cfg.segment_max_bytes = [512, 1 << 10, 2 << 10, 4 << 10][r.below(4) as usize];
        cfg.keep_store_p = [0.0, 0.5][r.below(2) as usize];
        cfg.max_crashes = cfg.max_crashes.max(2);
        cfg.check_recovery = true;
        cfg
    }

    /// The connections workload for `seed` (`--scenario connections`, M24
    /// §14): K = 2 to 6 clients on R = 1 to 3 rooms of the room guest,
    /// crashes and graceful stops spread over the run, and every start's
    /// recovered state (the connections tables included, C7) checked
    /// against a rebuild from the log.
    pub fn connections_for_seed(seed: u64) -> ScenarioConfig {
        let r = SimRng::new(seed, b"connections-scenario");
        let mut cfg = ScenarioConfig::for_seed(seed);
        cfg.clients = 2 + r.below(5) as usize;
        cfg.crash_mean = Duration::from_millis(50 + r.below(1500));
        cfg.max_crashes = r.below(6) as u32;
        cfg.check_recovery = true;
        cfg.connections = Some(ConnWorkload::for_seed(seed));
        cfg
    }
}

/// The result of one run.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub seed: u64,
    pub violations: Vec<String>,
    pub trace_hash: String,
    pub events: u64,
    pub crashes: u32,
    pub requests: usize,
    pub turns: u64,
    pub end: RunEnd,
    pub polls: u64,
    pub virtual_time: Duration,
    pub wall: Duration,
    pub recent: Vec<String>,
    /// Workload-specific summary (the effects workload's service counts).
    pub notes: String,
    /// The error of each start that failed on an injected fsync error; the
    /// node was restarted after each.
    pub start_failures: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn line(&self) -> String {
        let start_failures = if self.start_failures.is_empty() {
            String::new()
        } else {
            format!(" start-failures={}", self.start_failures.len())
        };
        format!(
            "seed {:>5} {} trace={} requests={} turns={} crashes={} events={} polls={} \
             virtual={:.1}s wall={:.0}ms",
            self.seed,
            if self.ok() { "ok  " } else { "FAIL" },
            self.trace_hash,
            self.requests,
            self.turns,
            self.crashes,
            self.events,
            self.polls,
            self.virtual_time.as_secs_f64(),
            self.wall.as_secs_f64() * 1000.0
        ) + &start_failures
            + &self.notes
    }
}

/// Engine and compiled guest, shared by every run in the process (the code
/// directory survives crashes anyway).
fn code() -> Result<Arc<CodeStore>, String> {
    static CODE: OnceLock<Result<Arc<CodeStore>, String>> = OnceLock::new();
    CODE.get_or_init(|| {
        let engine = build_engine(PoolSize { concurrency: 16 }).map_err(|e| e.to_string())?;
        let code = CodeStore::new(engine, None).map_err(|e| e.to_string())?;
        code.add(COUNTER).map_err(|e| e.to_string())?;
        code.add(COUNTER_WASI_HTTP).map_err(|e| e.to_string())?;
        code.add(webhook_relay()?).map_err(|e| e.to_string())?;
        code.add(connections::ROOM).map_err(|e| e.to_string())?;
        code.add(blobs::MEDIA).map_err(|e| e.to_string())?;
        Ok(Arc::new(code))
    })
    .clone()
}

type Conn = mpsc::UnboundedSender<(HttpRequest, oneshot::Sender<HttpResponse>)>;

#[derive(Default)]
struct State {
    trace: Trace,
    violations: Vec<String>,
    node_id: NodeId,
    node: Option<Arc<Node>>,
    store: Option<Arc<Store>>,
    conn: Option<Conn>,
    crashes: u32,
    start_failures: Vec<String>,
    clients_done: usize,
    responses: BTreeMap<(String, String), HttpResponse>,
    expected: BTreeMap<String, u64>,
    requests: usize,
    turns: u64,
    finished: bool,
    notes: String,
    secrets: SecretState,
    conns: connections::ConnState,
    blobs: blobs::BlobState,
}

struct World {
    seed: u64,
    cfg: ScenarioConfig,
    exec: Handle,
    clock: Arc<dyn Clock>,
    faults: SimRng,
    work: SimRng,
    entropy: SimRng,
    disk: Arc<Mutex<Disk>>,
    wall_offset: Arc<AtomicI64>,
    code: Arc<CodeStore>,
    fatal_tx: mpsc::UnboundedSender<NodeId>,
    service: Option<Arc<SimService>>,
    /// The simulated OpenBao of the secret workloads.
    bao: Option<Arc<SimBao>>,
    /// The node's storage root (`StorageConfig::data_dir`), a real directory
    /// of this run, for what the node writes there through `std::fs`.
    storage_root: tempfile::TempDir,
    /// The privacy keystore of the blob workload's subjects (M26 §9): in
    /// memory, one for the run, so it is outside the crash model as a
    /// keystore's committed keys are.
    keystore: Option<Arc<kronik_privacy::keystore::Keystore>>,
    /// The real directory backing the file-backed secret stores; held for
    /// the whole run. Each node start opens its own store under it with
    /// production custody (lock_data + open_owned) and passes the ownership
    /// into the node parts, exactly as `serve` and the test host do.
    secrets_root: Option<tempfile::TempDir>,
    state: Mutex<State>,
}

/// The cause of a start error when the simulated disk failed an fsync under
/// the start, `None` for any other failure to start. The injected error can
/// surface anywhere the start writes: the log open (`StartError::Log`) or a
/// record the start appends itself, which `Node::start` reports under the
/// error of the step that wrote it (the secret format fence as
/// `StartError::Secret`, for one). The error's text is what they share, so
/// the classifier asks for the injected error itself rather than for a
/// variant; corruption, a mismatch or a bad configuration never carries it.
fn injected_start_failure(error: &StartError) -> Option<String> {
    let cause = match error {
        StartError::Log(LogError::Io(e)) => e.to_string(),
        other => other.to_string(),
    };
    cause.contains(INJECTED_FSYNC_EIO).then_some(cause)
}

/// The simulated node's data directory on the simulated disk: its log and
/// its blob store. What the node keeps under its storage root through
/// `std::fs` (snapshots, among them the one every erasure takes, and the
/// shipper's records) goes to a real directory of the run instead
/// ([`World::storage_root`]), deleted with it, so a run neither writes on
/// the host nor sees what an earlier run left there.
pub(crate) const DATA_DIR: &str = "/kronik-sim/data";

fn log_dir() -> PathBuf {
    PathBuf::from(DATA_DIR)
        .join("branches")
        .join("main")
        .join("log")
}

/// The audit a scenario acts under: the DST harness itself, at wall time 0
/// (virtual time governs the run).
pub(super) fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "sim".into(),
        reason: "dst".into(),
        wall_time_ms: 0,
    }
}

impl World {
    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn event(&self, line: impl Into<String>) {
        let now = self.exec.now();
        self.st().trace.push(now, line.into());
    }

    fn violation(&self, v: impl Into<String>) {
        let v = v.into();
        self.event(format!("VIOLATION {v}"));
        let mut st = self.st();
        if self.cfg.stop_at.as_ref().is_some_and(|t| v.contains(t)) {
            st.finished = true;
        }
        st.violations.push(v);
    }

    fn sleep(&self, d: Duration) -> BoxFuture<'static, ()> {
        self.clock.sleep(d)
    }

    fn env(&self, node: NodeId) -> Env {
        Env {
            clock: self.clock.clone(),
            spawner: Arc::new(SimSpawner {
                exec: self.exec.clone(),
                node,
            }),
            entropy: Arc::new(SimEntropy(self.entropy.clone())),
            fs: Arc::new({
                // A crash point the node's I/O reaches crashes the node: it
                // stops there, and the supervisor takes the disk as it was.
                let fatal = self.fatal_tx.clone();
                let exec = self.exec.clone();
                SimFs::new(
                    self.disk.clone(),
                    self.clock.clone(),
                    self.faults.clone(),
                    DiskFaults {
                        crash_model: self.cfg.crash_model,
                        fsync_error: self.cfg.fsync_error,
                    },
                )
                .with_crash_hook(Arc::new(move || {
                    exec.halt_node(node);
                    let _ = fatal.send(node);
                }))
            }),
            net: match (&self.service, &self.bao) {
                (service, Some(bao)) => Arc::new(SimNet {
                    bao: Some(bao.clone()),
                    service: service.as_ref().map(|s| s.net(node)),
                }),
                (Some(s), None) => s.net(node),
                (None, None) => Arc::new(SimNet {
                    bao: None,
                    service: None,
                }),
            },
            procs: Arc::new(SimProcs {
                clock: self.clock.clone(),
            }),
        }
    }

    fn new_store() -> Result<Arc<Store>, String> {
        let conn = rusqlite::Connection::open_in_memory().map_err(|e| e.to_string())?;
        let pool = SqlPool::new(Arc::new(MemOpener), usize::MAX);
        Store::open(conn, pool).map_err(|e| e.to_string())
    }

    fn log_config(&self) -> LogConfig {
        let mut cfg = LogConfig::new(log_dir(), "main");
        cfg.segment_max_bytes = self.cfg.segment_max_bytes;
        if let Some(Mutation::Log(m)) = self.cfg.mutation {
            cfg.mutation = Some(m);
        }
        cfg
    }

    /// Starts a new node process on the current disk.
    /// Opens this node's file-backed secret store under the run's private
    /// root. A fresh directory per node start models the worst case (the
    /// crash lost the store); recovery reconciles from the ledger, which is
    /// the durable truth. The returned guard holds the store and its
    /// ownership alive for the node's lifetime.
    fn open_secrets(
        self: &Arc<Self>,
        _node_id: NodeId,
        mut parts: NodeParts,
    ) -> Result<(NodeParts, Option<Arc<kronik_privacy::SecretStore>>), String> {
        let Some(root) = self.secrets_root.as_ref() else {
            return Ok((parts, None));
        };
        // The secret store is the run's durable custody: it survives node
        // restarts exactly like production's data directory (the crash model
        // covers the simulated log/state disk, not this separate store; a
        // lost store would break the scenario's once-only setup contract,
        // which is not what this scenario varies). Each process start
        // re-acquires custody of the same directory, as `serve` does.
        let dir = root.path().join("secrets");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let ownership = kronik_privacy::key_source::lock_data(&dir).map_err(|e| e.to_string())?;
        let master = kronik_privacy::MasterKey::from_bytes([7; 32]).map_err(|e| e.to_string())?;
        let data = kronik_privacy::SecretStore::owned_data(&ownership)
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| kronik_sched::secrets::SecretCacheData::new());
        let store = kronik_privacy::SecretStore::open_owned(&ownership, &master, data)
            .map_err(|e| e.to_string())?;
        parts.secrets = Some(store);
        parts.ownership = Some(ownership);
        Ok((parts, None))
    }

    fn start_node(self: &Arc<Self>) {
        let store = {
            let mut st = self.st();
            st.node_id += 1;
            st.store.take()
        };
        let store = match store {
            Some(s) => s,
            None => match Self::new_store() {
                Ok(s) => s,
                Err(e) => return self.violation(format!("in-memory store: {e}")),
            },
        };
        let node_id = self.st().node_id;
        self.st().store = Some(store.clone());
        let env = self.env(node_id);
        self.event(format!("start node {node_id}"));
        let me = self.clone();
        self.exec.spawn(
            node_id,
            "node-main",
            Box::pin(async move { me.node_main(env, node_id, store).await }),
        );
    }

    /// A start that fails is a daemon that exits: the supervisor starts it
    /// again (the `fatal` channel), and the next start recovers from whatever
    /// the failed one left on the disk. That is the right model only when the
    /// simulated disk caused the failure ([`injected_start_failure`]); any
    /// other failure to start is a violation, so a start that breaks without
    /// a fault is not excused.
    fn start_failed(&self, node_id: NodeId, error: &StartError) {
        match injected_start_failure(error) {
            Some(cause) => {
                self.event(format!("node {node_id} start I/O error: {cause}"));
                self.st().start_failures.push(cause);
                let _ = self.fatal_tx.send(node_id);
            }
            None => self.violation(format!("node {node_id} failed to start: {error}")),
        }
    }

    async fn node_main(self: Arc<Self>, env: Env, node_id: NodeId, store: Arc<Store>) {
        let blob_store = match self.open_blob_store(&env).await {
            Ok(store) => store,
            Err(e) => return self.violation(format!("node {node_id} blob store: {e}")),
        };
        let parts = NodeParts {
            env: env.clone(),
            config: NodeConfig {
                concurrency: 4,
                apply_batch: 64,
                bulk_replay_min: self.cfg.bulk_replay_min,
                startup_apply_batch: self.cfg.startup_apply_batch,
                // A run is a function of its seed, not of the host's cores:
                // 4, what the hosted CI runners' cores gave.
                startup_decode_width: Some(4),
                // Production nodes always have a storage root; the simulated
                // node's virtual data directory backs the coverage watermark
                // (and its cold-start scan frontier) the same way, across
                // restarts. The periodic snapshot never comes; an erasure's
                // does, into the run's storage root.
                storage: Some(kronik_sched::snapshots::StorageConfig {
                    snapshot_interval: Duration::from_secs(100 * 365 * 86_400),
                    ..kronik_sched::snapshots::StorageConfig::new(
                        self.storage_root.path().to_path_buf(),
                    )
                }),
                secret_settings: self.cfg.secrets.map(|w| w.settings()).unwrap_or_default(),
                connections: self
                    .cfg
                    .connections
                    .map(|w| {
                        let d = kronik_sched::connections::ConnectionsConfig::default();
                        kronik_sched::connections::ConnectionsConfig {
                            outbound_queue_bytes: w.queue_bytes,
                            total_queue_bytes: w.total_queue_bytes.unwrap_or(d.total_queue_bytes),
                            total_inflight_bytes: w
                                .total_inflight_bytes
                                .unwrap_or(d.total_inflight_bytes),
                            shutdown_grace: Duration::from_millis(500),
                            ..d
                        }
                    })
                    .unwrap_or_default(),
                mutation: match self.cfg.mutation {
                    Some(Mutation::Node(m)) => Some(m),
                    _ => None,
                },
                blobs: self.cfg.blobs.as_ref().map(BlobWorkload::blobs_config),
                ..NodeConfig::default()
            },
            log: self.log_config(),
            store,
            code: self.code.clone(),
            secrets: None,
            sealer: None,
            key_source: None,
            ownership: None,
            blobs: blob_store,
        };
        let mut parts = parts;
        if let Some(keystore) = &self.keystore {
            parts.sealer = Some(Arc::new(kronik_privacy::sealer::Sealer::new(
                keystore.clone(),
            )));
        }
        let (parts, _store_guard) = match self.open_secrets(node_id, parts) {
            Ok(opened) => opened,
            Err(e) => return self.violation(format!("node {node_id} secret store: {e}")),
        };
        let node = match Node::start(parts).await {
            Ok(n) => n,
            Err(e) => return self.start_failed(node_id, &e),
        };
        self.event(format!(
            "node {node_id} recovered at lsn {}",
            node.applied_lsn()
        ));
        self.conn_note_start(node.applied_lsn());
        // The operator's original lease: the same authority the scheduler
        // tests use for deploy/grant/send/secret mutations, retained for the
        // node process's lifetime like the daemon's configured operator does.
        let authority = match node.local_operator_authority() {
            Ok(authority) => authority,
            Err(e) => {
                return self.violation(format!("node {node_id} operator authority: {}", e.code));
            }
        };
        if self.cfg.check_recovery {
            // Taken before anything awaits: no re-run and no new input has
            // been applied yet.
            let applied = node.applied_lsn();
            // The blob index above the collector's floor (B3): below it a
            // pass forgets rows that a rebuild from the whole log brings back.
            let floor = node.blob_floor().unwrap_or(1);
            match derived_state(node.store(), floor) {
                Ok(recovered) => {
                    self.check_recovered(node_id, applied, floor, recovered, &node)
                        .await
                }
                Err(e) => return self.violation(format!("node {node_id}: recovered state: {e}")),
            }
        }
        if self.cfg.blobs.is_some() {
            let when = format!("node {node_id}'s start");
            self.check_blob_refs(&node, &when).await;
            // The start deleted what an erasure left (M26 §9.3).
            self.check_erased_files(&node, &when).await;
        }
        let counter = !self.cfg.sql && self.cfg.connections.is_none_or(|w| w.first_client > 0);
        let wasi_http = self.cfg.effects.is_some_and(|fx| fx.wasi_http);
        let guests = [
            (
                "counter",
                if wasi_http {
                    COUNTER_WASI_HTTP
                } else {
                    COUNTER
                },
                counter,
            ),
            ("room", connections::ROOM, self.cfg.connections.is_some()),
            ("notes", sql::NOTES, self.cfg.sql),
        ];
        for (kind, guest, wanted) in guests {
            if !wanted || node.kind_exists(kind) {
                continue;
            }
            if let Err(e) = node.deploy(guest, audit(), false, authority.clone()).await {
                self.event(format!("deploy failed: {}", e.code));
                let _ = self.fatal_tx.send(node_id);
                return;
            }
            self.event(format!("deployed {kind}"));
        }
        // M24: the room sends frames during its turns (`send-now`).
        if self.cfg.connections.is_some()
            && node
                .config_now()
                .grant("room", kronik_effects::Capability::SEND_NOW)
                .is_none()
        {
            if let Err(e) = node
                .grant(
                    "room",
                    kronik_effects::Capability::SEND_NOW,
                    None,
                    None,
                    kronik_effects::InForks::default(),
                    audit(),
                    false,
                    authority.clone(),
                )
                .await
            {
                self.event(format!("grant failed: {}", e.code));
                let _ = self.fatal_tx.send(node_id);
                return;
            }
            self.event("granted connection:send-now");
        }
        if let Some(fx) = self.cfg.effects
            && node
                .config_now()
                .http_grant("counter", "payments")
                .is_none()
        {
            if let Err(e) = node
                .grant(
                    "counter",
                    "http:payments",
                    Some(fx.delivery),
                    fx.rate,
                    kronik_effects::InForks::Recorded,
                    audit(),
                    false,
                    authority.clone(),
                )
                .await
            {
                self.event(format!("grant failed: {}", e.code));
                let _ = self.fatal_tx.send(node_id);
                return;
            }
            self.event("granted http:payments");
        }
        if self.cfg.effects.is_some_and(|fx| fx.webhook)
            && let Err(e) = self.setup_webhook(&node, &authority).await
        {
            self.event(format!("webhook setup failed: {e}"));
            let _ = self.fatal_tx.send(node_id);
            return;
        }
        if self.cfg.secrets.is_some()
            && let Err(e) = self.setup_secrets(&node, &authority).await
        {
            self.event(format!("secret setup failed: {e}"));
            let _ = self.fatal_tx.send(node_id);
            return;
        }
        if self.cfg.blobs.is_some()
            && let Err(e) = self.setup_blobs(&node, &authority).await
        {
            self.event(format!("blob setup failed: {e}"));
            let _ = self.fatal_tx.send(node_id);
            return;
        }
        let gateway = Arc::new(Gateway::new(node.clone(), GatewayConfig::default()));
        if self.cfg.connections.is_some() {
            self.listen_for_opens(&env, &node, &gateway);
        }
        let (tx, mut rx) =
            mpsc::unbounded_channel::<(HttpRequest, oneshot::Sender<HttpResponse>)>();
        {
            let mut st = self.st();
            st.node = Some(node.clone());
            st.conn = Some(tx);
        }
        let fatal = self.fatal_tx.clone();
        let watched = node.clone();
        env.spawn("fatal-watch", async move {
            watched.wait_fatal().await;
            let _ = fatal.send(node_id);
        });
        // The "TCP listener": each request is served by a task of this
        // node, so a crash drops it and the client sees a broken connection.
        while let Some((req, reply)) = rx.recv().await {
            let gw = gateway.clone();
            env.spawn("http", async move {
                let _ = reply.send(gw.handle(req).await);
            });
        }
    }

    /// Deploys webhook-relay-rs, grants it the service and its signing key,
    /// stores the key, and points each actor at the service (each step only
    /// once: they are history after a restart).
    async fn setup_webhook(&self, node: &Node, authority: &AuthLease) -> Result<(), String> {
        let Some(fx) = self.cfg.effects else {
            return Ok(());
        };
        let kind = "webhook-relay";
        if !node.kind_exists(kind) {
            node.deploy(webhook_relay()?, audit(), false, authority.clone())
                .await
                .map_err(|e| format!("deploy: {}", e.code))?;
            self.event("deployed webhook-relay");
        }
        let config = node.config_now();
        if config.http_grant(kind, "payments").is_none() {
            node.grant(
                kind,
                "http:payments",
                Some(fx.delivery),
                fx.rate,
                kronik_effects::InForks::Recorded,
                audit(),
                false,
                authority.clone(),
            )
            .await
            .map_err(|e| format!("grant: {}", e.code))?;
        }
        if config.grant(kind, "secret:relay-signing-key").is_none() {
            node.grant(
                kind,
                "secret:relay-signing-key",
                None,
                None,
                kronik_effects::InForks::Recorded,
                audit(),
                false,
                authority.clone(),
            )
            .await
            .map_err(|e| format!("grant: {}", e.code))?;
        }
        let have_key = node
            .secret_list()
            .await
            .map_err(|e| format!("secrets: {}", e.code))?
            .0
            .iter()
            .any(|m| m.name == "relay-signing-key");
        if !have_key {
            node.secret_set(
                "relay-signing-key",
                SIGNING_KEY.to_vec(),
                &audit(),
                false,
                authority.clone(),
            )
            .await
            .map_err(|e| format!("secret: {}", e.code))?;
        }
        for a in 0..self.cfg.actors {
            let key = format!("k{a}");
            let configured = node
                .store()
                .db()
                .kv_get(kind, &key, "config")
                .map_err(|e| e.to_string())?
                .is_some();
            if configured {
                continue;
            }
            let actor = ActorRef::parse(&format!("{kind}/{key}")).map_err(|e| e.to_string())?;
            let msg = pb::Message {
                name: "configure".into(),
                content_type: "application/json".into(),
                body: Some(pb::Sealable::new_plain(
                    None,
                    br#"{"target":"http://payments/relay"}"#,
                )),
                blobs: vec![],
                retained_compensation_source: None,
            };
            let r = node
                .send(actor, msg, audit(), false, authority.clone())
                .await
                .map_err(|e| format!("configure: {}", e.code))?;
            if !r.is_some_and(|r| r.committed()) {
                return Err(format!("configure {key} did not commit"));
            }
        }
        Ok(())
    }

    fn crash(self: &Arc<Self>) {
        let (node_id, store) = {
            let mut st = self.st();
            st.crashes += 1;
            st.conn = None;
            st.conns.listener = None;
            if let Some(n) = st.node.take() {
                st.turns += n.probe.turns_run.load(std::sync::atomic::Ordering::Relaxed);
            }
            (st.node_id, st.store.take())
        };
        let killed = self.exec.kill_node(node_id);
        self.disk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .crash(self.cfg.crash_model, &self.faults);
        let keep = self.faults.chance(self.cfg.keep_store_p);
        if keep && let Some(s) = store {
            s.sql.abort_turns();
            self.st().store = Some(s);
        }
        self.event(format!(
            "crash node {node_id} ({killed} tasks), store {}",
            if keep { "kept" } else { "lost" }
        ));
    }

    /// One request through the gateway, once; the status and the body, or
    /// `None` when there was no answer.
    async fn ask(&self, path: String, idem: &str, body: Vec<u8>) -> Option<(u16, String)> {
        let conn = self.st().conn.clone()?;
        let (tx, rx) = oneshot::channel();
        let req = HttpRequest {
            method: "POST".into(),
            path,
            query: String::new(),
            headers: vec![("Idempotency-Key".into(), idem.to_owned())],
            body,
            peer: None,
        };
        conn.send((req, tx)).ok()?;
        match self.clock_timeout(Duration::from_secs(60), rx).await {
            Some(Ok(resp)) => Some((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            )),
            _ => None,
        }
    }

    async fn client(self: Arc<Self>, client: usize) {
        if self.cfg.secrets.is_some() {
            return self.secret_client(client).await;
        }
        if self
            .cfg
            .connections
            .is_some_and(|w| client >= w.first_client)
        {
            return self.conn_client(client).await;
        }
        if self.cfg.blobs.is_some() {
            return self.blob_client(client).await;
        }
        for r in 0..self.cfg.requests_per_client {
            if self
                .cfg
                .long
                .is_some_and(|steps| self.exec.polls() >= steps)
            {
                break;
            }
            let actor = format!("k{}", self.work.below(self.cfg.actors as u64));
            let forward = self.work.chance(self.cfg.forward_p);
            let target = format!("k{}", self.work.below(self.cfg.actors as u64));
            let idem = format!("c{client}-r{r}");
            {
                let mut st = self.st();
                st.requests += 1;
                if self.cfg.effects.is_none() {
                    *st.expected.entry(actor.clone()).or_default() += 1;
                    if forward {
                        *st.expected.entry(target.clone()).or_default() += 1;
                    }
                }
            }
            let webhook = self.cfg.effects.is_some_and(|fx| fx.webhook);
            let (op, body) = if webhook {
                ("hook", format!("{{\"n\":\"{idem}\"}}").into_bytes())
            } else if self.cfg.effects.is_some_and(|fx| fx.wasi_http) {
                let charge = format!("POST http://payments/charge\n\n{idem} amount=10");
                let two = format!("{charge}\n---\n{charge} more");
                // As in fetch-ok, the guest answers a failed request, so
                // every turn commits.
                let (op, body) = match self.work.below(7) {
                    0 => ("wfetch", charge),
                    1 => ("wstream", charge),
                    2 => ("wready", charge),
                    3 => ("wfetch2", two),
                    4 => ("wfetch3", two),
                    5 => ("wdrop", two),
                    _ => ("wleave", charge),
                };
                (op, body.into_bytes())
            } else if self.cfg.effects.is_some() {
                // A charge per request; the guest handles fetch errors, so
                // every turn commits (outcome-unknown included).
                (
                    "fetch-ok",
                    format!("POST http://payments/charge\n\n{idem} amount=10").into_bytes(),
                )
            } else if forward {
                ("forward", target.into_bytes())
            } else {
                ("increment", Vec::new())
            };
            let req = HttpRequest {
                method: "POST".into(),
                path: if webhook {
                    format!("/hooks/{actor}")
                } else {
                    format!("/counter/{actor}/{op}")
                },
                query: String::new(),
                headers: vec![("Idempotency-Key".into(), idem.clone())],
                body,
                peer: None,
            };
            let mut attempt = 0u32;
            let mut retry_from = None;
            let mut first_response = None;
            let response = loop {
                attempt += 1;
                if attempt > 2_000 {
                    self.violation(format!("{idem} never succeeded"));
                    return;
                }
                let (node_id, conn) = {
                    let st = self.st();
                    let conn = st.conn.as_ref().filter(|_| {
                        retry_from != Some(st.node_id) || st.crashes >= self.cfg.max_crashes
                    });
                    (st.node_id, conn.cloned())
                };
                let Some(conn) = conn else {
                    self.sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let (tx, rx) = oneshot::channel();
                if conn.send((req.clone(), tx)).is_err() {
                    self.sleep(Duration::from_millis(10)).await;
                    continue;
                }
                let resp = self.clock_timeout(Duration::from_secs(60), rx).await;
                match resp {
                    // webhook-relay answers its hook record, with 502 when
                    // the target has not taken it (yet); the turn committed.
                    Some(Ok(mut resp))
                        if resp.status == 200
                            || (webhook
                                && resp.status == 502
                                && resp.body.starts_with(b"{\"id\"")) =>
                    {
                        if let Some(first) = retry_from {
                            self.mutate_retry(&mut resp);
                            self.event(format!("{idem} retry from node {first} on node {node_id}"));
                        } else if r == 0 && client < 2 {
                            retry_from = Some(node_id);
                            if client == 1 {
                                self.event(format!("{idem} lost first answer on node {node_id}"));
                                continue;
                            }
                            self.event(format!(
                                "{idem} acknowledged {} on node {node_id}",
                                resp.status
                            ));
                            first_response = Some(resp);
                            continue;
                        }
                        self.event(format!(
                            "{idem} {op} {actor} -> {} {} (attempt {attempt})",
                            resp.status,
                            String::from_utf8_lossy(&resp.body)
                        ));
                        if let Some(first) = first_response {
                            if first != resp {
                                self.violation(format!(
                                    "{idem}: retry got {}, first response was {}",
                                    describe_reply(&resp),
                                    describe_reply(&first)
                                ));
                            } else {
                                self.event(format!("{idem} retry matched first response"));
                            }
                            break first;
                        }
                        break resp;
                    }
                    Some(Ok(resp)) => {
                        let body = String::from_utf8_lossy(&resp.body).into_owned();
                        self.event(format!("{idem} -> {} {body}", resp.status));
                        if resp
                            .headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case(TURN_ID_HEADER))
                            || body.contains("TURN_FAILED")
                            || body.contains("IDEMPOTENCY_KEY_REUSED")
                        {
                            self.violation(format!("{idem}: {} {body}", resp.status));
                            return;
                        }
                    }
                    Some(Err(_)) => self.event(format!("{idem} -> connection lost")),
                    None => self.event(format!("{idem} -> client timeout")),
                }
                let backoff = self
                    .work
                    .duration(Duration::from_millis(5), Duration::from_millis(60));
                self.sleep(backoff).await;
            };
            let kind = if webhook { "webhook-relay" } else { "counter" };
            self.st()
                .responses
                .insert((format!("{kind}/{actor}"), idem), response);
        }
        self.st().clients_done += 1;
    }

    fn mutate_retry(&self, response: &mut HttpResponse) {
        match self.cfg.mutation {
            Some(Mutation::RetryStatus) => {
                response.status = if response.status == 502 { 200 } else { 502 };
            }
            Some(Mutation::RetryBody) => response.body.push(b' '),
            Some(Mutation::RetryTurnId) => {
                for (name, value) in &mut response.headers {
                    if name.eq_ignore_ascii_case(TURN_ID_HEADER) {
                        *value = "main:1".into();
                    }
                }
            }
            _ => {}
        }
    }

    async fn clock_timeout<T>(
        &self,
        d: Duration,
        rx: oneshot::Receiver<T>,
    ) -> Option<Result<T, oneshot::error::RecvError>> {
        let sleep = self.sleep(d);
        tokio::select! {
            biased;
            r = rx => Some(r),
            () = sleep => None,
        }
    }

    async fn supervisor(self: Arc<Self>, mut fatal_rx: mpsc::UnboundedReceiver<NodeId>) {
        self.start_node();
        if self.cfg.sql
            && let Err(e) = self.sql_crashes().await
        {
            self.violation(format!("SQL recovery: {e}"));
            self.st().finished = true;
            return;
        }
        let mut tick = 0u32;
        loop {
            {
                let st = self.st();
                // The blob workload's eraser is a client too while it
                // erases: its requests must be answered before the end.
                if st.clients_done == self.cfg.clients && !st.blobs.erasing_now {
                    break;
                }
            }
            tick = tick.saturating_add(1);
            let crash_in = Duration::from_micros(
                1 + self
                    .faults
                    .below(2 * self.cfg.crash_mean.as_micros() as u64),
            );
            let sleep = self.sleep(crash_in);
            let fatal = tokio::select! {
                biased;
                id = fatal_rx.recv() => id,
                () = sleep => None,
            };
            if self.faults.chance(self.cfg.clock_jump_p) {
                let back = self.faults.below(10_000) as i64;
                self.wall_offset
                    .fetch_sub(back, std::sync::atomic::Ordering::Relaxed);
                self.event(format!("wall clock jumps back {back} ms"));
            }
            if let Some((at, back)) = self.cfg.clock_step_back
                && at == tick
            {
                let back = i64::try_from(back.as_millis()).unwrap_or(i64::MAX);
                self.wall_offset
                    .fetch_sub(back, std::sync::atomic::Ordering::Relaxed);
                self.event(format!("wall clock steps back {back} ms"));
            }
            let current = self.st().node_id;
            let crash = match fatal {
                Some(id) if id == current => true,
                Some(_) => false,
                None => self.st().crashes < self.cfg.max_crashes,
            };
            if crash && self.st().clients_done < self.cfg.clients {
                if fatal.is_none()
                    && self
                        .cfg
                        .connections
                        .is_some_and(|w| self.faults.chance(w.graceful_p))
                {
                    self.stop_gracefully().await;
                } else {
                    self.crash();
                }
                let d = self
                    .faults
                    .duration(Duration::from_millis(1), Duration::from_millis(100));
                self.sleep(d).await;
                self.start_node();
            } else if fatal == Some(current) {
                self.crash();
                self.start_node();
            }
        }
        if self.cfg.connections.is_some() {
            // C1: every client has left, so the hub empties; then the node
            // restarts, and the start closes what is still open.
            self.conn_settle().await;
            if self
                .cfg
                .connections
                .is_some_and(|w| self.faults.chance(w.graceful_p))
            {
                self.stop_gracefully().await;
            } else {
                self.crash();
            }
            self.start_node();
        }
        self.finish(&mut fatal_rx).await;
        self.st().finished = true;
    }

    /// Waits for the mailbox to drain and the last start's re-runs and
    /// restart closes to commit, then checks the end-state invariants.
    async fn finish(self: &Arc<Self>, fatal_rx: &mut mpsc::UnboundedReceiver<NodeId>) {
        // No targeted crash after the workload: the drain below handles a
        // crash point reached before (its request is in `fatal_rx`), and the
        // checks after it need the node up (a collector pass that reached
        // one would hold the pass lock forever).
        self.disk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disarm_crash_points();
        // The wall clock is not corrected: logical time holds still while it
        // is behind its high-water mark (ADR 0006), but the webhook retries'
        // timers fire after their delay on the monotonic clock (#40), within
        // the drain below, after the workload's jumps and its step back of
        // 5 to 10 minutes.
        let mut node = None;
        // A quiet node is not the last start's final word: a turn already in
        // flight can still land, and stop the node on an injected I/O error.
        // Only the checks after a settle see that, so the settle comes before
        // the blob passes (which are the last start's work too).
        let mut settled = false;
        // 100 s of virtual time, or 10 000 s after a long run.
        let rounds = if self.cfg.long.is_some() {
            1_000_000
        } else {
            10_000
        };
        for _ in 0..rounds {
            if let Ok(id) = fatal_rx.try_recv() {
                self.event(format!("fatal on node {id} during drain"));
                // Turns keep writing during the drain (forwarded increments,
                // webhook retries); a node that stopped on an I/O error
                // restarts as during the workload.
                if id == self.st().node_id {
                    self.crash();
                    self.start_node();
                    settled = false;
                }
            }
            let n = self.st().node.clone();
            let webhook = self.cfg.effects.is_some_and(|fx| fx.webhook);
            if let Some(n) = n
                && n.fatal().is_none()
                && n.store().db().mailbox().is_ok_and(|m| m.is_empty())
                // Webhook retries wait on timers.
                && (!webhook || n.store().db().timers(None).is_ok_and(|t| t.is_empty()))
                // The last start's own work is in no mailbox: its re-runs,
                // and the restart closes of the connections it found open.
                // An fsync that fails under one stops the node, which must
                // then restart as above (the next start does that work
                // again), so the drain waits for it too.
                && n.store().db().open_turns().is_ok_and(|t| t.is_empty())
                && (self.cfg.connections.is_none()
                    || n.store().db().open_connections().is_ok_and(|c| c.is_empty()))
            {
                if !settled {
                    // Let the last applies land, then look again.
                    settled = true;
                    self.sleep(Duration::from_millis(50)).await;
                    continue;
                }
                // B6's two passes: work of the last start, so a pass that
                // stops the node on an injected I/O error is redone by the
                // next start rather than lost.
                if let Err(e) = self.blob_end_passes(&n).await {
                    if let Some(fatal) = n.fatal() {
                        self.event(format!(
                            "the last passes stopped node {}: {e} (fatal: {fatal})",
                            self.st().node_id
                        ));
                        settled = false;
                        self.sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    self.violation(format!("the last passes: {e}"));
                    return;
                }
                if let Some(fatal) = n.fatal() {
                    self.event(format!(
                        "the last passes raced a fatal stop of node {}: {fatal}",
                        self.st().node_id
                    ));
                    settled = false;
                    self.sleep(Duration::from_millis(10)).await;
                    continue;
                }
                node = Some(n);
                break;
            }
            settled = false;
            self.sleep(Duration::from_millis(10)).await;
        }
        let Some(node) = node else {
            let detail = self.st().node.clone().map(|n| {
                let db = n.store().db();
                format!(
                    " (mailbox {:?}, timers {:?}, open turns {:?}, open connections {:?}, fatal {:?})",
                    db.mailbox().map(|m| m.len()),
                    db.timers(None)
                        .map(|t| t.iter().map(|t| t.due_ms).collect::<Vec<_>>()),
                    db.open_turns()
                        .map(|t| t.into_iter().map(|t| t.execution_id).collect::<Vec<_>>()),
                    db.open_connections()
                        .map(|c| c.into_iter().map(|c| c.id).collect::<Vec<_>>()),
                    n.fatal()
                )
            });
            self.violation(format!(
                "the node never drained its mailbox{}",
                detail.unwrap_or_default()
            ));
            // What the service saw says what the open turns did meanwhile.
            let node = self.st().node.clone();
            if let Some(node) = node {
                self.check_effects(&node).await;
            }
            return;
        };
        self.check_counters(&node);
        self.check_log(&node).await;
        self.check_no_open_turns(&node).await;
        self.check_effects(&node).await;
        self.check_secrets(&node).await;
        self.check_connections(&node).await;
        self.check_blobs_end(&node).await;
        let turns = node
            .probe
            .turns_run
            .load(std::sync::atomic::Ordering::Relaxed);
        self.st().turns += turns;
    }

    /// After the drain no `TurnBegin` is open. An open turn is what a crash
    /// leaves, and every start runs what the crash left; one that a live job
    /// abandoned after its `TurnBegin` would run at a start that nobody
    /// expects (S-7). A re-run of the last start may still be on its way when
    /// the mailbox is empty, so the log is read again for a bounded time (10 s
    /// of virtual time).
    async fn check_no_open_turns(&self, node: &Node) {
        let mut open = Vec::new();
        for _ in 0..100 {
            open.clear();
            let mut begun: BTreeMap<String, Lsn> = BTreeMap::new();
            if let Err(e) = node
                .reader()
                .read(1, node.applied_lsn(), |c| {
                    match &c.record {
                        Record::TurnBegin(b) => {
                            begun.insert(b.execution_id.clone(), c.lsn);
                        }
                        Record::TurnRecord(t) => {
                            begun.remove(&t.execution_id);
                        }
                        _ => {}
                    }
                    Ok(())
                })
                .await
            {
                return self.violation(format!("reading the log for open turns: {e}"));
            }
            open.extend(begun.into_iter().map(|(id, lsn)| (lsn, id)));
            if open.is_empty() {
                return;
            }
            self.sleep(Duration::from_millis(100)).await;
        }
        self.violation(format!(
            "TurnBegin without a TurnRecord after the drain: {open:?}"
        ));
    }

    fn check_counters(&self, node: &Node) {
        let expected = self.st().expected.clone();
        let db = node.store().db();
        for (key, want) in &expected {
            let got = db
                .kv_get("counter", key, "n")
                .ok()
                .flatten()
                .and_then(|v| String::from_utf8(v).ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let line = format!("final counter/{key} = {got} (expected {want})");
            if got != *want {
                drop(db);
                return self.violation(line);
            }
        }
        // The connections workload makes frame turns fail on purpose; it
        // checks its dead letters itself (check_connections).
        if self.cfg.connections.is_some() {
            return;
        }
        match db.dead_letters(0, 10) {
            Ok(d) if d.is_empty() => {}
            Ok(d) => {
                let v = format!(
                    "unexpected dead letters: {:?}",
                    d.iter().map(|x| &x.message).collect::<Vec<_>>()
                );
                drop(db);
                self.violation(v);
            }
            Err(e) => {
                drop(db);
                self.violation(format!("dead letters: {e}"));
            }
        }
    }

    /// The effect invariants against what the simulated service saw.
    async fn check_effects(&self, node: &Arc<Node>) {
        let (Some(fx), Some(svc)) = (self.cfg.effects, &self.service) else {
            return;
        };
        let to = node.applied_lsn();
        let mut records = Vec::new();
        if let Err(e) = node
            .reader()
            .read(1, to, |c| {
                records.push((c.lsn, c.record));
                Ok(())
            })
            .await
        {
            return self.violation(format!("reading the log: {e}"));
        }
        // Keys of every TurnBegin that survived: the test counter's fetch is
        // its first operation; webhook-relay signs first (ordinal 0) and may
        // schedule before fetching, so take the first few ordinals.
        let mut begun = std::collections::BTreeSet::new();
        let mut ok_keys = std::collections::BTreeSet::new();
        let mut unknown = 0;
        for (_, r) in &records {
            match r {
                Record::TurnBegin(b) => {
                    if let Some(k) = &b.causal_key {
                        for ordinal in 0..8 {
                            begun.insert(kronik_core::causal::idempotency_key(k, ordinal));
                        }
                    }
                }
                Record::TurnRecord(t) => {
                    for e in &t.effects {
                        if e.status == pb::EffectStatus::Ok as i32 && e.kind == "http.fetch" {
                            ok_keys.insert(e.idempotency_key.clone());
                        }
                        if e.status == pb::EffectStatus::OutcomeUnknown as i32 {
                            unknown += 1;
                        }
                    }
                }
                _ => {}
            }
        }
        let received = svc.received();
        let mut by_key: BTreeMap<String, Vec<&crate::service::Received>> = BTreeMap::new();
        for r in &received {
            by_key.entry(r.key.clone()).or_default().push(r);
        }
        for (key, reqs) in &by_key {
            // I14: the service never saw a request whose TurnBegin could be
            // lost.
            if !begun.contains(key) {
                self.violation(format!("service saw key {key} without a durable TurnBegin"));
            }
            if reqs.iter().any(|r| r.body != reqs[0].body) {
                self.violation(format!("retries for key {key} differ"));
            }
            if fx.delivery == Delivery::Unsafe && reqs.len() > 1 {
                self.violation(format!("unsafe effect {key} was sent {} times", reqs.len()));
            }
        }
        // A request's charge has one key, however often it is sent: a second
        // execution of the request would charge again under a key of its own,
        // which neither the service nor the check above would notice. (A
        // webhook's retries are effects of their own with the same body.)
        if !fx.webhook {
            let mut keys_of: BTreeMap<&[u8], std::collections::BTreeSet<&str>> = BTreeMap::new();
            for r in &received {
                keys_of.entry(&r.body).or_default().insert(&r.key);
            }
            for (body, keys) in keys_of {
                if keys.len() > 1 {
                    self.violation(format!(
                        "{} effect {:?} was sent under {} keys",
                        fx.delivery.as_str(),
                        String::from_utf8_lossy(body),
                        keys.len()
                    ));
                }
            }
        }
        for k in &ok_keys {
            if !by_key.contains_key(k) {
                self.violation(format!("recorded OK result for {k} the service never saw"));
            }
        }
        if fx.delivery == Delivery::IdempotencyKeyed && unknown > 0 {
            self.violation(format!(
                "{unknown} outcome-unknown results under idempotency-keyed"
            ));
        }
        if fx.webhook {
            self.check_webhooks(node, &received);
        }
        if fx.wasi_http {
            // What `--twice` compares beside the answers: every turn's
            // record, its fuel included.
            let mut hash = blake3::Hasher::new();
            for (_, r) in &records {
                if let Record::TurnRecord(t) = r {
                    hash.update(&t.encode_to_vec());
                }
            }
            self.event(format!("turn records {}", hash.finalize().to_hex()));
            self.check_identity_replay("wasi:http", node, &records, to)
                .await;
        }
        if let Some(rate) = fx.rate {
            // The limiter bounds send times, across restarts (windows start
            // full at process start; docs/design/m2-effects.md §6). Network
            // delay can bunch arrivals at the target.
            let sent = svc.sent();
            for (i, s) in sent.iter().enumerate() {
                let n = sent[i..]
                    .iter()
                    .take_while(|u| u.at.saturating_sub(s.at) < rate.per)
                    .count();
                if n > rate.count as usize {
                    let times: Vec<String> = sent[i..]
                        .iter()
                        .take(n)
                        .map(|u| format!("{:.3}", u.at.as_secs_f64()))
                        .collect();
                    self.violation(format!(
                        "{n} calls sent within {:?} (rate {}) at monotonic {:?}",
                        rate.per,
                        rate.render(),
                        times
                    ));
                    break;
                }
            }
        }
        self.event(format!(
            "service: {} requests, {} keys, {} charges, {unknown} outcome-unknown",
            received.len(),
            by_key.len(),
            svc.charges()
        ));
        self.st().notes = format!(
            " {} sent={} received={} charges={} unknown={unknown}{}",
            fx.delivery.as_str(),
            svc.sent().len(),
            received.len(),
            svc.charges(),
            fx.rate
                .map_or(String::new(), |r| format!(" rate={}", r.render()))
        );
    }

    /// webhook-relay-rs: every delivery attempt of a webhook carries the same
    /// bytes and a valid signature; every acknowledged hook has a final
    /// record (delivered or failed: the run waits for retry timers), and a
    /// delivered one reached the service.
    fn check_webhooks(&self, node: &Node, received: &[crate::service::Received]) {
        let header = |r: &crate::service::Received, name: &str| {
            r.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let mut by_hook: BTreeMap<String, Vec<&crate::service::Received>> = BTreeMap::new();
        for r in received {
            let Some(id) = header(r, "x-webhook-id") else {
                self.violation(format!("request {} without x-webhook-id", r.key));
                continue;
            };
            let want = format!(
                "sha256={}",
                hex(&kronik_effects::crypto::hmac_sha256(SIGNING_KEY, &r.body))
            );
            if header(r, "x-signature").as_deref() != Some(want.as_str()) {
                self.violation(format!("webhook {id}: bad signature"));
            }
            by_hook.entry(id).or_default().push(r);
        }
        for (id, reqs) in &by_hook {
            if reqs.iter().any(|r| r.body != reqs[0].body) {
                self.violation(format!("webhook {id}: attempts carry different bodies"));
            }
        }
        let responses = std::mem::take(&mut self.st().responses);
        let mut delivered = 0;
        for HttpResponse { body, .. } in responses.into_values() {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
                self.violation(format!(
                    "unparsable hook record {}",
                    String::from_utf8_lossy(&body)
                ));
                continue;
            };
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let source = v["source"].as_str().map(str::to_owned);
            let rows = (0..self.cfg.actors)
                .map(|a| format!("k{a}"))
                .filter(|k| source.as_deref().is_none_or(|s| s == k))
                .find_map(|k| {
                    node.store()
                        .db()
                        .kv_get("webhook-relay", &k, &format!("hook/{id}"))
                        .ok()
                        .flatten()
                });
            let Some(row) = rows else {
                self.violation(format!("acknowledged webhook {id} has no record"));
                continue;
            };
            let rec: serde_json::Value = serde_json::from_slice(&row).unwrap_or_default();
            match rec["status"].as_str() {
                Some("delivered") => {
                    delivered += 1;
                    if !by_hook.contains_key(&id) {
                        self.violation(format!(
                            "webhook {id} delivered but the service never saw it"
                        ));
                    }
                }
                Some("failed") => {}
                other => self.violation(format!("webhook {id} ended {other:?}")),
            }
        }
        self.event(format!(
            "webhooks: {} seen by the service, {delivered} delivered",
            by_hook.len()
        ));
    }

    /// The state a start recovered, taken before anything ran, equals a
    /// plain (not bulk) rebuild of the log up to the same LSN: the
    /// recovered-versus-rebuilt check of scripts/chaos.py.
    async fn check_recovered(
        &self,
        node_id: NodeId,
        applied: Lsn,
        floor: Lsn,
        recovered: String,
        node: &Node,
    ) {
        let mut records = Vec::new();
        if let Err(e) = node
            .reader()
            .read(1, applied, |c| {
                records.push(c);
                Ok(())
            })
            .await
        {
            return self.violation(format!("node {node_id}: reading the log: {e}"));
        }
        let rebuilt = Self::new_store().and_then(|s| {
            s.set_sealer(node.sealer().clone());
            s.apply(&records).map_err(|e| e.to_string())?;
            derived_state(&s, floor)
        });
        match rebuilt {
            Ok(r) if r == recovered => {
                self.event(format!("node {node_id} recovered state equals a rebuild"));
            }
            Ok(r) => self.violation(format!(
                "node {node_id} recovered at lsn {applied}: {recovered} is not the state rebuilt \
                 from the log: {r}"
            )),
            Err(e) => self.violation(format!("node {node_id}: rebuild: {e}")),
        }
    }

    async fn check_log(&self, node: &Node) {
        let mut records = Vec::new();
        let applied = node.applied_lsn();
        if let Err(e) = node
            .reader()
            .read(1, applied, |c| {
                records.push(c);
                Ok(())
            })
            .await
        {
            // Since #1253 a hole below `applied` fails this read, so the
            // rebuild check below reports it here.
            return self.violation(format!(
                "reading the log through lsn {applied} to rebuild the live state: {e}"
            ));
        }
        type Turn = (Lsn, String, u64, Option<String>, bool);
        let mut keys: BTreeMap<(String, String), Turn> = BTreeMap::new();
        let mut times: BTreeMap<ActorRef, u64> = BTreeMap::new();
        let mut erased: BTreeMap<String, Lsn> = BTreeMap::new();
        let mut prev = 0;
        for c in &records {
            if c.lsn != prev + 1 {
                self.violation(format!("lsn {} after {prev}", c.lsn));
            }
            prev = c.lsn;
            if let Record::Erasure(e) = &c.record {
                erased.insert(e.subject.clone(), c.lsn);
            }
            let Record::TurnRecord(t) = &c.record else {
                continue;
            };
            let Some(actor) = t.actor.as_ref().map(ActorRef::from_pb) else {
                continue;
            };
            if t.outcome.as_ref().map(|o| o.kind) != Some(pb::OutcomeKind::Committed as i32)
                && !self.expected_failure(t)
                && !self.expected_connection_failure(t)
                && !self.expected_blob_failure(t)
            {
                self.violation(format!("failed turn at lsn {}: {:?}", c.lsn, t.outcome));
            }
            let last = times.entry(actor.clone()).or_default();
            if t.logical_time_ms < *last {
                self.violation(format!(
                    "{actor}: logical time {} at lsn {} after {}",
                    t.logical_time_ms, c.lsn, last
                ));
            }
            *last = t.logical_time_ms;
            match t.input.as_ref().and_then(|i| i.kind.as_ref()) {
                Some(pb::input::Kind::Http(h)) => {
                    let key = match node.sealer().ingress_key(h) {
                        Ok(Some(key)) => key,
                        Ok(None) if h.idempotency_header.is_some() => {
                            let key = self
                                .st()
                                .blobs
                                .subject_requests
                                .get(&h.request_hash)
                                .map(|r| r.key.clone());
                            let Some(key) = key else {
                                return self
                                    .violation(format!("unknown erased request at lsn {}", c.lsn));
                            };
                            key
                        }
                        Ok(None) => continue,
                        Err(e) => {
                            return self.violation(format!("ingress key at lsn {}: {e}", c.lsn));
                        }
                    };
                    let ingress = (actor.to_string(), key.clone());
                    let response = self.st().responses.get(&ingress).cloned();
                    if let Some(response) = response {
                        let id = node.turn_id(c.lsn);
                        let output = t.outcome.as_ref().and_then(|o| o.output.as_ref());
                        if let Err(why) = check_commit(&response, &id.to_string(), output) {
                            self.violation(format!(
                                "{actor} key {key}: {why} differs from committed turn {id}: {}",
                                describe_reply(&response)
                            ));
                        }
                    }
                    // The subject of the saved response, as the store takes
                    // it: the response's, else the request's.
                    let tagged = |body: Option<&pb::Body>, headers: &[pb::Header]| {
                        match body.and_then(|b| b.value.as_ref()) {
                            Some(pb::body::Value::Inline(s)) => s.subject.clone(),
                            _ => None,
                        }
                        .or_else(|| kronik_proto::http::header_subject(headers).map(str::to_owned))
                    };
                    let subject = match t.outcome.as_ref().and_then(|o| o.output.as_ref()) {
                        Some(pb::outcome::Output::Http(r)) => tagged(r.body.as_ref(), &r.headers),
                        _ => None,
                    }
                    .or_else(|| h.sealed_path.as_ref().and_then(|p| p.subject.clone()))
                    .or_else(|| tagged(h.body.as_ref(), &h.headers));
                    let turn = (
                        c.lsn,
                        t.execution_id.clone(),
                        t.logical_time_ms,
                        subject,
                        self.erased_in_flight(h),
                    );
                    if let Some((first, execution, time, subject, in_flight)) =
                        keys.insert(ingress, turn)
                    {
                        // An erasure deletes its subject's saved responses
                        // (docs/design/m8-privacy.md §6.3): a retry after it
                        // runs the request again.
                        let forgotten = subject
                            .as_ref()
                            .and_then(|s| erased.get(s))
                            .is_some_and(|at| *at > first || in_flight);
                        if forgotten {
                            self.event(format!(
                                "{actor} key {key} ran again at lsn {} after its subject's erasure",
                                c.lsn
                            ));
                        } else {
                            self.violation(format!(
                                "{actor} key {key} has turns at lsn {first} (execution {execution}, \
                                 time {time}, subject {subject:?}, its erasure at {:?}) and {} \
                                 (execution {}, time {})",
                                subject.as_ref().and_then(|s| erased.get(s)),
                                c.lsn,
                                t.execution_id,
                                t.logical_time_ms
                            ));
                        }
                    }
                }
                Some(pb::input::Kind::Message(m)) if t.logical_time_ms < m.sent_logical_time_ms => {
                    self.violation(format!(
                        "{actor}: message at lsn {} runs at {} before it was sent at {}",
                        c.lsn, t.logical_time_ms, m.sent_logical_time_ms
                    ));
                }
                // A timer that fires on its monotonic deadline while the
                // wall clock is behind still runs at its due time (#40).
                Some(pb::input::Kind::Timer(tm)) if t.logical_time_ms < tm.due_ms => {
                    self.violation(format!(
                        "{actor}: timer at lsn {} runs at {} before it was due at {}",
                        c.lsn, t.logical_time_ms, tm.due_ms
                    ));
                }
                _ => {}
            }
        }
        let missing = self
            .st()
            .responses
            .keys()
            .find(|&k| !keys.contains_key(k))
            .cloned();
        if let Some((actor, key)) = missing {
            self.violation(format!(
                "{actor} key {key}: no turn for acknowledged response"
            ));
        }
        let requests = self.st().requests;
        if keys.len() != requests {
            self.violation(format!(
                "{} keyed turns for {requests} requests",
                keys.len()
            ));
        }
        let rebuilt = match Self::new_store() {
            Ok(s) => s,
            Err(e) => return self.violation(e),
        };
        rebuilt.set_sealer(node.sealer().clone());
        if let Err(e) = rebuilt.apply(&records) {
            return self.violation(format!("rebuild: {e}"));
        }
        let live = node.store();
        let actors: Vec<String> = self.st().expected.keys().cloned().collect();
        for key in actors {
            let a = live.db().kv_list("counter", &key).ok();
            let b = rebuilt.db().kv_list("counter", &key).ok();
            if a != b {
                self.violation(format!("counter/{key}: live {a:?} != rebuilt {b:?}"));
            }
        }
        let summary: Vec<String> = self
            .st()
            .expected
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        self.event(format!("final {} lsn={applied}", summary.join(" ")));
    }
}

fn describe_reply(response: &HttpResponse) -> String {
    format!(
        "{} {:?} {:?}",
        response.status,
        response.headers,
        String::from_utf8_lossy(&response.body)
    )
}

fn check_commit(
    response: &HttpResponse,
    id: &str,
    output: Option<&pb::outcome::Output>,
) -> Result<(), &'static str> {
    let Some(pb::outcome::Output::Http(http)) = output else {
        return Err("HTTP output");
    };
    let Some(pb::body::Value::Inline(body)) = http.body.as_ref().and_then(|b| b.value.as_ref())
    else {
        return Err("inline body");
    };
    if u32::from(response.status) != http.status {
        return Err("status");
    }
    if Some(response.body.as_slice()) != body.plain() {
        return Err("body");
    }
    if !response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(TURN_ID_HEADER))
        .map(|(_, v)| v.as_str())
        .eq([id])
    {
        return Err("turn id");
    }
    Ok(())
}

/// The SQL condition on a `blob_pins` row `p` of a saved call outcome that
/// a retention pass prunes below `floor` (`prune_blob_pins`): a rebuild
/// keeps it, so it is not compared, and it keeps no blob (M26 §5.4).
fn pruned_call_pins(p: &str, floor: Lsn) -> String {
    format!(
        "{p}.source = {} AND {p}.lsn < {floor} \
         AND NOT EXISTS (SELECT 1 FROM open_turns o WHERE o.lsn < {p}.lsn)",
        kronik_store::db::blob_source::DELIVERY
    )
}

/// The derived state a rebuild from the log must reproduce: the state hash
/// (the tables a snapshot hashes) and the open turns and recorded effects
/// of unfinished turns, which the next start re-runs.
fn derived_state(store: &Store, blob_floor: Lsn) -> Result<String, String> {
    use std::fmt::Write as _;
    let mut out = store.state_hash().map_err(|e| e.to_string())?;
    let db = store.db();
    for (table, cols) in [
        ("open_turns", "execution_id, lsn, kind, key"),
        ("open_effects", "execution_id, ordinal"),
        // M24: closed connections, derived from the log like `connections`
        // (in the state hash), but outside the hash (C7).
        (
            "connection_history",
            "id, kind, key, protocol, route, subject, opened_lsn, closing_lsn, closed_lsn, \
             cause, code, frames_in, next_seq, frames_written, restart_after_lsn",
        ),
        // The blob index (M26 §5), outside the state hash. Without its erased
        // rows: a node's collector forgets them once their files are gone
        // (M26 §9.3), which a rebuild from the log does not.
        (
            "blobs",
            "hash, size, subject, key_version, first_lsn, last_ref_lsn, erased",
        ),
        ("blob_pins", "hash, source, owner, lsn"),
    ] {
        // The index's rows above the floor and those the state keeps: a
        // live pass forgets the others once their files are gone, which a
        // rebuild does not (the simulated log is never compacted). A row
        // forgotten and referenced again starts at its new reference, so
        // its first LSN is not compared then.
        let cols = if table == "blobs" && blob_floor > 1 {
            "hash, size, subject, key_version, last_ref_lsn, erased"
        } else {
            cols
        };
        let only = if table == "blobs" {
            format!(
                " WHERE erased = 0 AND (last_ref_lsn >= {blob_floor} \
                 OR EXISTS (SELECT 1 FROM blob_pins p WHERE p.hash = blobs.hash AND NOT ({})) \
                 OR EXISTS (SELECT 1 FROM blob_refs h WHERE h.hash = blobs.hash))",
                pruned_call_pins("p", blob_floor)
            )
        } else if table == "blob_pins" && blob_floor > 1 {
            format!(" WHERE NOT ({})", pruned_call_pins("blob_pins", blob_floor))
        } else {
            String::new()
        };
        let mut st = db
            .conn()
            .prepare(&format!("SELECT {cols} FROM {table}{only} ORDER BY {cols}"))
            .map_err(|e| e.to_string())?;
        let n = st.column_count();
        let rows = st
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let row = row.map_err(|e| e.to_string())?;
            let _ = write!(out, " {table}{row:?}");
        }
    }
    Ok(out)
}

/// Runs one seed on the deterministic executor.
// The host's Instant only measures the run's wall time for the report.
#[allow(clippy::disallowed_methods)]
pub fn run(seed: u64, cfg: ScenarioConfig) -> Report {
    let started = Instant::now();
    let exec = Executor::new(seed);
    let handle = exec.handle();
    let wall_offset = Arc::new(AtomicI64::new(0));
    let clock: Arc<dyn Clock> = Arc::new(SimClock {
        exec: handle.clone(),
        wall_base_ms: 1_700_000_000_000,
        wall_offset_ms: wall_offset.clone(),
    });
    let code = match code() {
        Ok(c) => c,
        Err(e) => {
            return Report {
                seed,
                violations: vec![format!("loading the guest: {e}")],
                wall: started.elapsed(),
                ..Default::default()
            };
        }
    };
    let (fatal_tx, fatal_rx) = mpsc::unbounded_channel();
    let service = cfg
        .effects
        .map(|fx| fx.faults)
        .or(cfg.blobs.as_ref().map(|b| b.faults))
        .map(|faults| SimService::new(clock.clone(), SimRng::new(seed, b"service"), faults));
    let secrets_root = match (cfg.effects.is_some_and(|fx| fx.webhook) || cfg.secrets.is_some())
        .then(|| tempfile::tempdir().map_err(|e| e.to_string()))
        .transpose()
    {
        Ok(root) => root,
        Err(e) => {
            return Report {
                seed,
                violations: vec![format!("secret store root: {e}")],
                wall: started.elapsed(),
                ..Default::default()
            };
        }
    };

    let mut disk = Disk::default();
    disk.fail_syncs(cfg.fail_fsyncs.iter().copied());
    for point in cfg.blobs.iter().flat_map(|b| b.crash_points.clone()) {
        disk.crash_at(point);
    }
    disk.slow_open = cfg
        .blobs
        .as_ref()
        .filter(|b| !b.slow_open.is_zero())
        .map(|b| (BlobWorkload::objects(), b.slow_open));
    let bao = cfg.secrets.map(|workload| {
        disk.install(
            std::path::Path::new(secrets::TOKEN_FILE),
            crate::bao::TOKEN.as_bytes(),
        );
        let bao = SimBao::new(clock.clone(), SimRng::new(seed, b"bao"));
        workload.prepare(&bao);
        bao
    });
    let keystore = match cfg
        .blobs
        .as_ref()
        .filter(|b| b.subjects > 0)
        .map(|_| {
            let master =
                kronik_privacy::MasterKey::from_bytes([7; 32]).map_err(|e| e.to_string())?;
            kronik_privacy::keystore::Keystore::open_memory(&master)
                .map(Arc::new)
                .map_err(|e| e.to_string())
        })
        .transpose()
    {
        Ok(keystore) => keystore,
        Err(e) => {
            return Report {
                seed,
                violations: vec![format!("keystore: {e}")],
                wall: started.elapsed(),
                ..Default::default()
            };
        }
    };
    let storage_root = match tempfile::tempdir().and_then(|root| {
        std::fs::create_dir(root.path().join("branches"))?;
        Ok(root)
    }) {
        Ok(root) => root,
        Err(e) => {
            return Report {
                seed,
                violations: vec![format!("storage root: {e}")],
                wall: started.elapsed(),
                ..Default::default()
            };
        }
    };
    let world = Arc::new(World {
        storage_root,
        keystore,
        secrets_root,
        service,
        bao,
        seed,
        exec: handle.clone(),
        clock,
        faults: SimRng::new(seed, b"faults"),
        work: SimRng::new(seed, b"workload"),
        entropy: SimRng::new(seed, b"entropy"),
        disk: Arc::new(Mutex::new(disk)),
        wall_offset,
        code,
        fatal_tx,
        state: Mutex::new(State::default()),
        cfg,
    });
    let w = world.clone();
    handle.spawn(
        SUPERVISOR,
        "supervisor",
        Box::pin(async move { w.supervisor(fatal_rx).await }),
    );
    for c in 0..world.cfg.clients {
        let w = world.clone();
        handle.spawn(
            SUPERVISOR,
            "client",
            Box::pin(async move { w.client(c).await }),
        );
    }
    if world.cfg.secrets.is_some() {
        let w = world.clone();
        handle.spawn(
            SUPERVISOR,
            "secret-director",
            Box::pin(async move { w.secret_director().await }),
        );
    }
    if world.cfg.blobs.is_some() {
        let w = world.clone();
        handle.spawn(
            SUPERVISOR,
            "blob-director",
            Box::pin(async move { w.blob_director().await }),
        );
        let w = world.clone();
        handle.spawn(
            SUPERVISOR,
            "blob-disk",
            Box::pin(async move { w.blob_disk().await }),
        );
        let w = world.clone();
        handle.spawn(
            SUPERVISOR,
            "blob-eraser",
            Box::pin(async move { w.blob_eraser().await }),
        );
    }
    let w = world.clone();
    // A node that a deliberate bug broke for good is not waited for as long:
    // an ordinary run takes far fewer steps than this.
    let steps = match world.cfg.mutation {
        Some(_) => 1_000_000,
        None => 50_000_000,
    };
    let budget = world
        .cfg
        .long
        .map_or(steps, |long| long.saturating_mul(2).max(steps));
    let end = exec.run(budget, move || w.st().finished);
    if end != RunEnd::Stopped {
        world.violation(format!("run ended with {end:?} before finishing"));
    }
    // Drop every task (and with them the node's Arcs) before reporting.
    handle.kill_node(world.st().node_id);
    handle.kill_node(SUPERVISOR);
    let st = world.st();
    Report {
        seed: world.seed,
        violations: st.violations.clone(),
        trace_hash: st.trace.hash(),
        events: st.trace.events,
        crashes: st.crashes,
        requests: st.requests,
        turns: st.turns,
        end,
        polls: handle.polls(),
        virtual_time: handle.now(),
        wall: started.elapsed(),
        recent: st.trace.recent(),
        notes: st.notes.clone(),
        start_failures: st.start_failures.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kronik_core::error::{ApiError, ErrorCode};

    #[test]
    fn retry_after_restart_is_one_increment_and_one_turn() {
        let seed = 42;
        let cfg = ScenarioConfig {
            clients: 1,
            requests_per_client: 1,
            forward_p: 0.0,
            max_crashes: 1,
            crash_mean: Duration::from_secs(1),
            fsync_error: 0.0,
            keep_store_p: 0.0,
            ..ScenarioConfig::for_seed(seed)
        };
        let report = run(seed, cfg.clone());
        assert!(report.ok(), "{report:?}");
        assert_eq!((report.requests, report.turns, report.crashes), (1, 1, 1));
        let trace = report.recent.join("\n");
        assert!(
            trace.contains("c0-r0 retry from node 1 on node 2"),
            "{trace}"
        );
        assert!(
            trace.contains("c0-r0 retry matched first response"),
            "{trace}"
        );
        assert_eq!(report.trace_hash, run(seed, cfg).trace_hash);
    }

    #[test]
    fn webhook_retries_match_the_committed_502_even_when_the_first_answer_was_lost() {
        let seed = 42;
        let mut cfg = ScenarioConfig {
            clients: 2,
            requests_per_client: 1,
            max_crashes: 1,
            crash_mean: Duration::from_secs(3),
            fsync_error: 0.0,
            keep_store_p: 0.0,
            ..ScenarioConfig::webhook_for_seed(seed)
        };
        cfg.effects.as_mut().unwrap().faults.connect_fail = 1.0;
        let clean = run(seed, cfg.clone());
        assert!(clean.ok(), "{clean:?}");
        assert_eq!(clean.requests, 2);
        let trace = clean.recent.join("\n");
        assert!(
            trace.contains("c0-r0 acknowledged 502 on node 1"),
            "{trace}"
        );
        assert!(
            trace.contains("c1-r0 lost first answer on node 1"),
            "{trace}"
        );
        assert!(
            trace.contains("c1-r0 retry from node 1 on node 2"),
            "{trace}"
        );
        assert_eq!(trace.matches("-> 502").count(), 2, "{trace}");
        for (mutation, field) in [
            (Mutation::RetryStatus, "status"),
            (Mutation::RetryBody, "body"),
            (Mutation::RetryTurnId, "turn id"),
        ] {
            cfg.mutation = Some(mutation);
            let report = run(seed, cfg.clone());
            assert_eq!(report.requests, clean.requests);
            assert_eq!(report.turns, clean.turns);
            assert_eq!(report.violations.len(), 2, "{report:?}");
            assert!(
                report.violations[0].contains("c0-r0: retry got"),
                "{report:?}"
            );
            assert!(
                report.violations[1]
                    .contains(&format!("key c1-r0: {field} differs from committed turn")),
                "{report:?}"
            );
        }
    }

    #[test]
    fn a_start_failed_by_the_injected_fsync_is_excused_whichever_error_carries_it() {
        let writer = format!("log write/fsync failed: {INJECTED_FSYNC_EIO}");
        for error in [
            StartError::Log(LogError::Io(std::io::Error::other(INJECTED_FSYNC_EIO))),
            StartError::Log(LogError::Stopped(writer.clone().into())),
            StartError::Secret(ApiError::new(
                ErrorCode::Unavailable,
                format!("log writer stopped: {writer}"),
            )),
            StartError::Erasure(format!("log writer stopped: {writer}")),
            StartError::Corrupt(format!(
                "recording the engine upgrade: log writer stopped: {writer}"
            )),
            // A step that failed after the injected fsync stopped the node.
            StartError::Fatal(writer.into()),
        ] {
            assert!(injected_start_failure(&error).is_some(), "{error}");
        }
    }

    #[test]
    fn any_other_failure_to_start_is_a_violation() {
        for error in [
            StartError::Log(LogError::Io(std::io::Error::other("no such segment"))),
            StartError::Log(LogError::Stopped("writer task ended".into())),
            StartError::Log(LogError::Corrupt("segment 7 header mismatch".into())),
            StartError::Corrupt("state.db has applied lsn 9, but the log ends at 7".into()),
            StartError::EngineMismatch("the data was last written by another engine".into()),
            StartError::Secret(ApiError::new(
                ErrorCode::Unavailable,
                "the secret store is unavailable",
            )),
            StartError::Fatal("applying the log failed: no such table".into()),
        ] {
            assert!(injected_start_failure(&error).is_none(), "{error}");
        }
    }
}
