//! The host side of the `kronik:actor` world and the deterministic WASI
//! subset (ADR 0001).
//!
//! Everything a turn can observe is a function of the turn's recorded inputs:
//! actor, causal key, logical time, seed, input, the actor's state at turn
//! start, and the configuration epoch. Writes, messages and SQL changes are
//! buffered and only leave the turn through [`crate::turn::TurnOutput`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng, SeedableRng};
use kronik_core::causal;
use kronik_core::env::BoxFuture;
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_core::sync::lock;
use kronik_proto::log::v1 as pb;
use wasmtime::component::{HasData, Resource, ResourceTable};
use wasmtime::{ResourceLimiter, bail};
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::bindings::clocks::{monotonic_clock, wall_clock};
use wasmtime_wasi::p2::bindings::random::{insecure, insecure_seed, random};
use wasmtime_wasi::p2::{DynPollable, OutputStream, Pollable, StreamResult};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::turn::RunError;

pub mod bindings {
    wasmtime::component::bindgen!({
        world: "actor",
        path: "../../wit/kronik-actor.wit",
        imports: { default: async | trappable },
        exports: { default: async },
        with: {
            "kronik:actor/blobs.writer": crate::host::blobs::GuestWriter,
        },
    });
}

/// The world `actor-connections` (M24, ADR 0113): the `actor` world plus the
/// `connections` import and the optional `connection-handler` export. The
/// `actor` world's interfaces are reused with `with:`, so one [`TurnHost`]
/// implements both worlds and their types are the same Rust types.
pub mod connection_bindings {
    wasmtime::component::bindgen!({
        world: "actor-connections",
        path: "../../wit/kronik-actor.wit",
        imports: { default: async | trappable },
        exports: { default: async },
        with: {
            "kronik:actor/types": crate::host::bindings::kronik::actor::types,
            "kronik:actor/state": crate::host::bindings::kronik::actor::state,
            "kronik:actor/sql": crate::host::bindings::kronik::actor::sql,
            "kronik:actor/context": crate::host::bindings::kronik::actor::context,
            "kronik:actor/messaging": crate::host::bindings::kronik::actor::messaging,
            "kronik:actor/timers": crate::host::bindings::kronik::actor::timers,
            "kronik:actor/http-client": crate::host::bindings::kronik::actor::http_client,
            "kronik:actor/crypto": crate::host::bindings::kronik::actor::crypto,
            "kronik:actor/secrets": crate::host::bindings::kronik::actor::secrets,
            "kronik:actor/log": crate::host::bindings::kronik::actor::log,
            "kronik:actor/privacy": crate::host::bindings::kronik::actor::privacy,
            "kronik:actor/blobs": crate::host::bindings::kronik::actor::blobs,
        },
    });
}

/// The name under which a component exports the connection handler. Wasmtime
/// resolves it semver-compatibly, so a later `0.1.x` export is found too.
pub const CONNECTION_HANDLER_EXPORT: &str = "kronik:actor/connection-handler@0.1.1";

use bindings::kronik::actor::{
    context, crypto, http_client, log, messaging, privacy, secrets, sql, state, timers, types,
};

pub use sql::{Rows as SqlRows, SqlError, SqlValue};

pub(crate) mod blobs;
pub(crate) mod connections;
mod wasi_http;

/// Maximum bytes per random request; larger requests trap.
const MAX_RANDOM_BYTES: u64 = 1 << 20;

/// ChaCha20 stream ids under the turn seed (ADR 0001). Stream 4 is SQL
/// `random()` (ADR 0005), drawn by the SQL host.
const STREAM_CONTEXT: u64 = 0;
const STREAM_WASI_RANDOM: u64 = 1;
const STREAM_WASI_INSECURE: u64 = 2;
const STREAM_WASI_INSECURE_SEED: u64 = 3;

/// Per-kind limits that apply to one turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnLimits {
    pub fuel: u64,
    pub memory_bytes: usize,
    pub message_bytes: usize,
    pub state_value_bytes: usize,
    /// The bytes one turn may buffer on the host: its guest logs, state
    /// writes, messages and timers together. Configured by the kind's memory
    /// limit (64 MiB by default), and at most 1 GiB (`HostBudget`).
    pub host_bytes: usize,
    /// The bytes one turn may write into blobs (`blob_bytes_per_actor`,
    /// M25/M26): a `write` past it is `quota-exceeded`.
    pub blob_bytes: u64,
    /// The kind's blob threshold (`KindLimits::blob_threshold`, M25): in a
    /// turn with a blob host whose component reads blobs, a `wasi:http`
    /// request body above it is spooled into a blob (§7.6).
    pub blob_threshold: u64,
}

impl Default for TurnLimits {
    fn default() -> Self {
        TurnLimits {
            fuel: crate::engine::DEFAULT_FUEL,
            memory_bytes: crate::engine::DEFAULT_MEMORY_BYTES,
            message_bytes: 1 << 20,
            state_value_bytes: 1 << 20,
            host_bytes: crate::engine::DEFAULT_MEMORY_BYTES,
            blob_bytes: 1 << 30,
            blob_threshold: 1 << 20,
        }
    }
}

/// A connection as a turn sees it (M24, docs/design/m24-connections.md
/// §2.4): its `connections` row as of the turn's start. Only the owner's
/// own turns change its row, so it does not change during the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionView {
    /// Whether the turn's actor accepted it.
    pub owner_is_self: bool,
    pub protocol: pb::ConnectionProtocol,
    /// The next outgoing seq: the frames handed over before this turn.
    pub next_seq: u64,
    /// Whether its owner closed it, or its close input is recorded.
    pub closing: bool,
}

/// The actor's committed key-value state at turn start. An `Err` is a host
/// failure: the turn is abandoned without a record.
pub trait StateView: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String>;
    /// The keys that start with `prefix`, in order. It may stop one key past
    /// [`MAX_STATE_KEYS`] or [`MAX_STATE_KEY_BYTES`]: the host traps on any
    /// list over them.
    fn keys(&self, prefix: &str) -> Result<Vec<String>, String>;
    /// Whether the actor has a committed, pending timer with this id.
    fn timer_pending(&self, id: u64) -> Result<bool, String>;
    /// A connection's view, `None` when no actor accepted one with this id
    /// (M24).
    fn connection(&self, id: &str) -> Result<Option<ConnectionView>, String>;
}

/// A header of an outgoing HTTP effect: text, or a secret filled in by the
/// host at the effect boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchHeader {
    Text(String),
    Secret { name: String, template: String },
}

/// The body of an outgoing HTTP effect (M25).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchBody {
    Inline(Vec<u8>),
    /// A blob the turn may use, as a complete reference: the gate streams
    /// it from the blob store.
    Blob(pb::BlobRef),
    /// A blob reference the turn neither holds nor received: the gate
    /// records a denied effect and the guest gets `denied("BLOB_NOT_HELD")`.
    NotHeld {
        hash: String,
        size: u64,
    },
}

/// The body of an HTTP effect's response (M25): inline, or a blob above the
/// kind's threshold, which joins the turn's references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchResponseBody {
    Inline(Vec<u8>),
    Blob(pb::BlobRef),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, FetchHeader)>,
    pub body: FetchBody,
    /// The guest's default subject at the call: the request and its
    /// response are that subject's data (docs/design/m8-privacy.md §4).
    pub subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: FetchResponseBody,
}

/// `http-client.fetch` results (`fetch-error` in the WIT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    Ok(FetchResponse),
    Denied(String),
    Network(String),
    Timeout,
    /// Passed `limit` bytes. `None` only when a recorded error does not name one.
    TooLarge(Option<u64>),
    OutcomeUnknown,
    /// The gate durably recorded status HOST_REDACTION_FAILURE. Never an SDK network error.
    HostRedactionFailure,
}

/// `messaging.call` results (`call-error` in the WIT).
#[derive(Debug, Clone, PartialEq)]
pub enum CallOutcome {
    Ok(Option<pb::Message>),
    NotFound,
    Rejected(String),
    Failed(String),
    /// The callee's turn committed, but the answer belongs to a subject an
    /// erasure tombstoned (ADR 0123). The guest sees the call error
    /// [`CallOutcome::Failed`]; the gate records that the callee committed,
    /// so the caller's failure still owes an orphan and its compensation.
    Erased(String),
    Reentrant,
    Timeout,
    /// The gate refused the call before it was enqueued (a policy denial,
    /// the turn's effect bytes): the guest sees [`CallOutcome::Failed`],
    /// and the request pins nothing to the sender (#1480).
    NotSent(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoAlgorithm {
    HmacSha256,
    SignEd25519,
}

/// `crypto.*` results (`crypto-error` in the WIT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoOutcome {
    Ok(Vec<u8>),
    Denied(String),
    Unsupported(String),
}

/// A `connections.send-now` as the gate gets it (M24 §4.4): the runtime
/// checked the connection and the frame with `send`'s rules and computed
/// the frame's seq.
#[derive(Debug, Clone, PartialEq)]
pub struct SendNowRequest {
    pub connection: String,
    /// Whether a live connection of the turn's actor has the id, as the
    /// turn's state says. Without one the answer is `closed`, from the
    /// state, without a `TurnBegin` (ADR 0114, amended).
    pub live: bool,
    /// Whether its owner closed it (a committed close, not yet applied).
    pub closing: bool,
    /// The frame's outgoing seq (§4.5): the connection's `next_seq` and
    /// the turn's earlier `ok` send-now frames to it.
    pub seq: u64,
    /// The frame, its data tagged with the turn's default subject.
    pub frame: pb::Frame,
    /// The turn's default subject at the call, the request's tag.
    pub subject: Option<String>,
}

/// `connections.send-now` results (`send-error` in the WIT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendNowOutcome {
    /// Handed to the connection's writer after its earlier frames.
    Ok,
    /// Not sent: the connection is closed or closing, not live on this
    /// node, or its queue stayed full for the effect timeout.
    Closed,
    /// A re-run found no recorded result (I17): it may have been sent.
    OutcomeUnknown,
    Denied(String),
}

/// Why the gate could not produce a guest-visible result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    /// A host failure: the turn is abandoned without a record.
    Host(String),
    /// A durable current FX11, or a valid-fingerprint durable legacy receipt
    /// proven unsafe for disclosure and projected safely in the NEW terminal
    /// turn. The original receipt is never rewritten. Uses the common trap.
    HostRedactionFailure,
    /// An immutable recorded prerequisite is gone; never give the guest another result.
    Prerequisite(ErrorCode),
    /// A re-run's request differs from the recorded one: the turn traps
    /// with `REPLAY_DIVERGED`.
    Diverged(String),
    /// An authorized foreign call requires an inline request body.
    ForeignBlobBody,
    /// The turn's record has no room left for this effect (one log record
    /// holds everything a turn records): the effect does not happen and the
    /// turn traps with `TURN_TOO_LARGE`.
    TurnTooLarge(String),
    /// A response could not be stored as a blob: the blob store is below
    /// its reserve. The turn attempt is abandoned without its result, as
    /// after a crash once the request left (M25 §4.7), and runs again.
    BlobStoreFull(String),
    /// The blob store's disk failed storing a response or naming a blob
    /// (M25): the node stops, as for a failure of its log.
    BlobIo(String),
}

/// A typed trap cause; guest strings cannot forge this downcast.
#[derive(Debug, thiserror::Error)]
#[error("HOST_REDACTION_FAILURE")]
pub(crate) struct HostRedactionFailure;

/// A typed trap cause for [`GateError::TurnTooLarge`]; guest strings cannot
/// forge this downcast.
#[derive(Debug, thiserror::Error)]
#[error("TURN_TOO_LARGE: {0}")]
pub(crate) struct TurnTooLarge(pub(crate) String);

/// A typed trap cause that carries the turn's outcome code (#1918): the
/// turn's classification reads the code by downcast, wherever the cause is
/// in the error's chain, and not from how a message begins, so a reworded or
/// re-rendered message cannot change it. Its text is `CODE: message`, which
/// the outcome keeps. Only for the codes a trap records this way:
/// `NOT_IMPLEMENTED`, `BLOB_NOT_HELD`, `BLOB_QUOTA_EXCEEDED` and
/// `REPLAY_DIVERGED`.
#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub(crate) struct CodedTrap {
    pub(crate) code: ErrorCode,
    message: String,
}

impl CodedTrap {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> CodedTrap {
        CodedTrap {
            code,
            message: message.into(),
        }
    }
}

/// The effect boundary of one turn (docs/design/m2-effects.md §3): the
/// scheduler implements capability checks, `TurnBegin`, recording, replay of
/// recorded results and execution. `ordinal` is the turn's operation ordinal.
pub trait EffectGate: Send + Sync {
    fn fetch(
        &self,
        ordinal: u32,
        req: FetchRequest,
    ) -> BoxFuture<'static, Result<FetchOutcome, GateError>>;
    fn call(
        &self,
        ordinal: u32,
        to: ActorRef,
        msg: pb::Message,
        compensate: Option<pb::Message>,
    ) -> BoxFuture<'static, Result<CallOutcome, GateError>>;
    fn crypto(
        &self,
        ordinal: u32,
        algorithm: CryptoAlgorithm,
        secret: String,
        data: Vec<u8>,
    ) -> BoxFuture<'static, Result<CryptoOutcome, GateError>>;
    fn reveal(
        &self,
        ordinal: u32,
        name: String,
    ) -> BoxFuture<'static, Result<Result<String, String>, GateError>>;
    /// `connections.send-now` (M24 §4.4). The node's gate and the fork's
    /// answer it; a gate without connections (a test stub) fails the turn.
    fn send_now(
        &self,
        _ordinal: u32,
        _req: SendNowRequest,
    ) -> BoxFuture<'static, Result<SendNowOutcome, GateError>> {
        Box::pin(async {
            Err(GateError::Host(
                "connections.send-now is not available here".into(),
            ))
        })
    }
}

/// The u64 id of the timer scheduled by the turn `key` with `ordinal`.
pub fn timer_id(key: &pb::CausalKey, ordinal: u32) -> u64 {
    let mut bytes = causal::encode(key);
    bytes.extend_from_slice(b"timer");
    bytes.extend_from_slice(&ordinal.to_le_bytes());
    let h = blake3::hash(&bytes);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h.as_bytes()[..8]);
    u64::from_le_bytes(b)
}

/// Why a SQL call did not produce a guest-visible result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlHostError {
    /// The turn's SQL work budget ran out: the turn fails with
    /// `FUEL_EXHAUSTED`.
    FuelExhausted,
    /// A host failure: the turn is abandoned without a record.
    Host(String),
}

/// The actor's SQL database for one turn. `subject` is the turn's default
/// subject at the time of the call (for `kronik_subject()` and tables without
/// `_subject`).
pub trait SqlHost: Send {
    fn query(
        &mut self,
        statement: &str,
        params: Vec<SqlValue>,
        subject: Option<&str>,
    ) -> Result<Result<SqlRows, SqlError>, SqlHostError>;
    fn execute(
        &mut self,
        statement: &str,
        params: Vec<SqlValue>,
        subject: Option<&str>,
    ) -> Result<Result<u64, SqlError>, SqlHostError>;
}

/// A guest log event (`log.emit` or a write to stdout/stderr).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEvent {
    pub level: &'static str,
    pub message: String,
    pub fields: Vec<(String, String)>,
}

/// What one buffered entry costs besides its bytes: the slot and the structs
/// that hold them.
const HOST_ENTRY_BYTES: usize = 128;
/// The most host memory one turn may buffer, however high its kind's memory
/// limit is set.
const MAX_HOST_BYTES: usize = 1 << 30;
/// The most keys one `state.keys` call returns, and the most bytes they
/// have together (#1315). A prefix that matches more traps the turn with
/// `TURN_TOO_LARGE`; it is not cut short.
pub const MAX_STATE_KEYS: usize = 100_000;
pub const MAX_STATE_KEY_BYTES: usize = 16 << 20;

/// Traps with `TURN_TOO_LARGE` when `keys` is more than one `state.keys`
/// call may return.
fn within_key_caps(keys: &[String]) -> wasmtime::Result<()> {
    let bytes = keys.iter().fold(0usize, |n, k| n.saturating_add(k.len()));
    if keys.len() > MAX_STATE_KEYS || bytes > MAX_STATE_KEY_BYTES {
        return Err(wasmtime::Error::new(TurnTooLarge(format!(
            "state.keys matches more than {MAX_STATE_KEYS} keys or {MAX_STATE_KEY_BYTES} bytes \
             of keys; list a narrower prefix"
        ))));
    }
    Ok(())
}

/// The bytes one turn has copied into host-side buffers (logs, state writes,
/// messages, timers and the subject on each response or accept header).
/// Refused growth traps the turn with `TURN_TOO_LARGE` before it can grow the
/// daemon's RSS without bound.
#[derive(Clone)]
pub(crate) struct HostBudget {
    used: Arc<AtomicUsize>,
    limit: usize,
}

impl HostBudget {
    pub(crate) fn new(limit: usize) -> HostBudget {
        HostBudget {
            used: Arc::new(AtomicUsize::new(0)),
            limit: limit.min(MAX_HOST_BYTES),
        }
    }

    pub(crate) fn charge(&self, bytes: usize, what: &str) -> wasmtime::Result<()> {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let next = used.saturating_add(bytes);
            if next > self.limit {
                return Err(wasmtime::Error::new(TurnTooLarge(format!(
                    "the turn's {what} would hold more than the {}-byte host budget; \
                     split the work over several turns",
                    self.limit
                ))));
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => used = actual,
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct Logs {
    events: Arc<Mutex<Vec<LogEvent>>>,
    budget: HostBudget,
}

impl Logs {
    fn new(budget: HostBudget) -> Logs {
        Logs {
            events: Arc::new(Mutex::new(Vec::new())),
            budget,
        }
    }

    fn push(&self, e: LogEvent) -> wasmtime::Result<()> {
        self.budget.charge(log_event_bytes(&e), "log output")?;
        lock(&self.events).push(e);
        Ok(())
    }

    pub(crate) fn take(&self) -> Vec<LogEvent> {
        std::mem::take(&mut *lock(&self.events))
    }
}

fn log_event_bytes(e: &LogEvent) -> usize {
    let mut bytes = HOST_ENTRY_BYTES.saturating_add(e.message.len());
    for (name, value) in &e.fields {
        bytes = bytes
            .saturating_add(2 * HOST_ENTRY_BYTES)
            .saturating_add(name.len())
            .saturating_add(value.len());
    }
    bytes
}

/// Caps the total linear memory of all memories in the instance. A refused
/// growth makes `memory.grow` return -1; the flag lets the host classify a
/// following trap as a memory-limit failure.
pub(crate) struct MemoryLimiter {
    max_bytes: usize,
    total_bytes: usize,
    pub(crate) peak_bytes: usize,
    pub(crate) hit: bool,
    /// Total and peak before a grow Wasmtime has not confirmed.
    undo: Option<(usize, usize)>,
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        // The previous `Ok(true)` was committed. A failure calls
        // `memory_grow_failed` before the next grow.
        self.undo = None;
        let base = self.total_bytes - current.min(self.total_bytes);
        // Adding the clamped huge size wraps in release and panics in debug (#1310).
        let Some(next) = base.checked_add(desired) else {
            return Ok(false);
        };
        if next > self.max_bytes {
            self.hit = true;
            return Ok(false);
        }
        self.undo = Some((self.total_bytes, self.peak_bytes));
        self.total_bytes = next;
        self.peak_bytes = self.peak_bytes.max(next);
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        if let Some((total, peak)) = self.undo.take() {
            self.total_bytes = total;
            self.peak_bytes = peak;
        }
        Ok(())
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= crate::engine::TABLE_ELEMENTS)
    }
}

/// A buffered state write: `None` deletes.
pub(crate) type Write = Option<(Vec<u8>, Option<String>)>;

/// Per-turn store data, built fresh for every turn with a fresh instance.
pub struct TurnHost {
    wasi: WasiCtx,
    table: ResourceTable,
    pub(crate) limiter: MemoryLimiter,
    pub(crate) logs: Logs,
    pub(crate) host_bytes: HostBudget,
    describe_only: bool,
    actor: ActorRef,
    causal_key: pb::CausalKey,
    causal_id: String,
    now_ms: u64,
    rng_context: ChaCha20Rng,
    rng_wasi: ChaCha20Rng,
    rng_insecure: ChaCha20Rng,
    insecure_seed: (u64, u64),
    limits: TurnLimits,
    state: Option<Arc<dyn StateView>>,
    pub(crate) sql: Option<Box<dyn SqlHost>>,
    pub(crate) subject: Option<String>,
    pub(crate) writes: BTreeMap<String, Write>,
    pub(crate) messages: Vec<pb::OutboundMessage>,
    pub(crate) timers: Vec<pb::TimerOp>,
    gate: Option<Arc<dyn EffectGate>>,
    /// Blob storage for this turn (M25), when the node has blobs on.
    pub(crate) blobs: Option<Arc<dyn blobs::BlobHost>>,
    pub(crate) blob_state: blobs::TurnBlobs,
    next_ordinal: u32,
    http: wasi_http::State,
    /// The turn's connections and buffered connection operations (M24).
    pub(crate) conns: connections::TurnConnections,
    /// A host failure (not guest-visible); the turn is abandoned.
    pub(crate) fatal: Option<RunError>,
}

fn stream(seed: [u8; 32], id: u64) -> ChaCha20Rng {
    let mut rng = ChaCha20Rng::from_seed(seed);
    rng.set_stream(id);
    rng
}

pub(crate) struct HostInit {
    pub actor: ActorRef,
    pub causal_key: pb::CausalKey,
    pub now_ms: u64,
    pub seed: [u8; 32],
    pub limits: TurnLimits,
    pub subject: Option<String>,
    pub state: Option<Arc<dyn StateView>>,
    pub sql: Option<Box<dyn SqlHost>>,
    pub gate: Option<Arc<dyn EffectGate>>,
    pub blobs: Option<Arc<dyn blobs::BlobHost>>,
    pub describe_only: bool,
}

impl TurnHost {
    pub(crate) fn new(init: HostInit) -> TurnHost {
        let host_bytes = HostBudget::new(init.limits.host_bytes);
        let logs = Logs::new(host_bytes.clone());
        // Empty environment, no args, no preopens, no network, empty stdin;
        // stdout/stderr become log events.
        let wasi = WasiCtxBuilder::new()
            .stdout(LogStdout {
                logs: logs.clone(),
                level: "info",
            })
            .stderr(LogStdout {
                logs: logs.clone(),
                level: "warn",
            })
            .build();
        let mut seed_rng = stream(init.seed, STREAM_WASI_INSECURE_SEED);
        let insecure_seed = (seed_rng.next_u64(), seed_rng.next_u64());
        TurnHost {
            wasi,
            table: ResourceTable::new(),
            limiter: MemoryLimiter {
                max_bytes: init.limits.memory_bytes,
                total_bytes: 0,
                peak_bytes: 0,
                hit: false,
                undo: None,
            },
            logs,
            host_bytes,
            describe_only: init.describe_only,
            causal_id: causal::causal_id(&init.causal_key),
            actor: init.actor,
            causal_key: init.causal_key,
            now_ms: init.now_ms,
            rng_context: stream(init.seed, STREAM_CONTEXT),
            rng_wasi: stream(init.seed, STREAM_WASI_RANDOM),
            rng_insecure: stream(init.seed, STREAM_WASI_INSECURE),
            insecure_seed,
            limits: init.limits,
            state: init.state,
            sql: init.sql,
            subject: init.subject,
            writes: BTreeMap::new(),
            messages: Vec::new(),
            timers: Vec::new(),
            gate: init.gate,
            blobs: init.blobs,
            blob_state: blobs::TurnBlobs::default(),
            next_ordinal: 0,
            http: wasi_http::State::new(),
            conns: connections::TurnConnections::default(),
            fatal: None,
        }
    }

    fn deny_in_describe(&self, what: &str) -> wasmtime::Result<()> {
        if self.describe_only {
            bail!("describe must not use {what}: it runs without state and without effects");
        }
        Ok(())
    }

    /// Records a host failure and traps the guest.
    fn host_failure(&mut self, msg: String) -> wasmtime::Error {
        let e = wasmtime::format_err!("host failure: {msg}");
        self.fatal = Some(RunError::Host(msg));
        e
    }

    fn sql_failure(&mut self, e: SqlHostError) -> wasmtime::Error {
        match e {
            SqlHostError::FuelExhausted => wasmtime::Error::from(wasmtime::Trap::OutOfFuel),
            SqlHostError::Host(msg) => self.host_failure(msg),
        }
    }

    fn state_view(&self) -> wasmtime::Result<&Arc<dyn StateView>> {
        match &self.state {
            Some(s) => Ok(s),
            None => bail!("state is not available in this turn"),
        }
    }

    /// Rejects a subject erasure cannot name. `None` is no subject.
    fn require_subject(&self, what: &str, subject: Option<&str>) -> wasmtime::Result<()> {
        if let Some(s) = subject
            && !kronik_proto::blobs::valid_subject(s)
        {
            bail!("{}", kronik_proto::blobs::invalid_subject(what, s));
        }
        Ok(())
    }

    fn set_value(
        &mut self,
        subject: Option<String>,
        key: String,
        value: Vec<u8>,
    ) -> wasmtime::Result<()> {
        self.deny_in_describe("state")?;
        if value.len() > self.limits.state_value_bytes {
            bail!(
                "state value for {key:?} is {} bytes, the limit is {}",
                value.len(),
                self.limits.state_value_bytes
            );
        }
        let bytes = HOST_ENTRY_BYTES
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(subject.as_ref().map_or(0, |s| s.len()));
        self.host_bytes.charge(bytes, "state writes")?;
        self.writes.insert(key, Some((value, subject)));
        Ok(())
    }

    fn ordinal(&mut self) -> u32 {
        let o = self.next_ordinal;
        self.next_ordinal += 1;
        o
    }

    fn gate(&self, what: &str) -> wasmtime::Result<Arc<dyn EffectGate>> {
        match &self.gate {
            Some(g) => Ok(g.clone()),
            None => bail!(CodedTrap::new(
                ErrorCode::NotImplemented,
                format!("{what} is not available in this turn")
            )),
        }
    }

    pub(crate) fn gate_failure(&mut self, e: GateError) -> wasmtime::Error {
        match e {
            GateError::Host(msg) => self.host_failure(msg),
            GateError::HostRedactionFailure => wasmtime::Error::new(HostRedactionFailure),
            GateError::Prerequisite(code) => {
                self.fatal = Some(RunError::Prerequisite(code));
                wasmtime::format_err!("{code}")
            }
            GateError::Diverged(msg) => {
                wasmtime::Error::new(CodedTrap::new(ErrorCode::ReplayDiverged, msg))
            }
            GateError::ForeignBlobBody => wasmtime::Error::new(CodedTrap::new(
                ErrorCode::NotImplemented,
                "blob request bodies to foreign actors",
            )),
            GateError::TurnTooLarge(msg) => wasmtime::Error::new(TurnTooLarge(msg)),
            GateError::BlobStoreFull(msg) => {
                self.fatal = Some(RunError::BlobStoreFull(msg.clone()));
                wasmtime::format_err!("BLOB_STORE_FULL: {msg}")
            }
            GateError::BlobIo(msg) => {
                self.fatal = Some(RunError::BlobIo(msg.clone()));
                wasmtime::format_err!("the blob store failed: {msg}")
            }
        }
    }

    fn check_message(&self, msg: &types::Message) -> wasmtime::Result<()> {
        if msg.body.len() > self.limits.message_bytes {
            bail!(
                "message {:?} is {} bytes, the limit is {}",
                msg.name,
                msg.body.len(),
                self.limits.message_bytes
            );
        }
        if msg.blobs.len() > blobs::MAX_MESSAGE_BLOBS {
            bail!(
                "message {:?} carries {} blobs, the limit is {}",
                msg.name,
                msg.blobs.len(),
                blobs::MAX_MESSAGE_BLOBS
            );
        }
        Ok(())
    }

    /// Charges a message the turn buffers to its host budget.
    fn admit_message(&mut self, msg: &types::Message, what: &str) -> wasmtime::Result<()> {
        self.check_message(msg)?;
        let mut bytes = HOST_ENTRY_BYTES
            .saturating_add(msg.name.len())
            .saturating_add(msg.content_type.len())
            .saturating_add(msg.body.len())
            .saturating_add(self.subject.as_ref().map_or(0, String::len))
            .saturating_add(msg.blobs.len().saturating_mul(HOST_ENTRY_BYTES));
        for blob in &msg.blobs {
            bytes = bytes.saturating_add(blob.hash.len());
        }
        self.host_bytes.charge(bytes, what)
    }

    /// The complete references of a message's blobs (M26 §3): each must be
    /// in the turn's `T`, else the turn traps with `BLOB_NOT_HELD`. Without
    /// a blob host a message carries none.
    fn complete_message_blobs(
        &mut self,
        msg: &types::Message,
    ) -> wasmtime::Result<Vec<pb::BlobRef>> {
        if msg.blobs.is_empty() {
            return Ok(Vec::new());
        }
        if self.blobs.is_none() {
            bail!(blobs::no_message_blobs());
        }
        let mut out = Vec::with_capacity(msg.blobs.len());
        for blob in &msg.blobs {
            match self.complete_ref(blob)? {
                Some(full) => out.push(full),
                None => bail!(blobs::not_held(blob)),
            }
        }
        Ok(out)
    }
}

impl WasiView for TurnHost {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl types::Host for TurnHost {}

impl state::Host for TurnHost {
    async fn get(&mut self, key: String) -> wasmtime::Result<Option<Vec<u8>>> {
        self.deny_in_describe("state")?;
        if let Some(w) = self.writes.get(&key) {
            return Ok(w.as_ref().map(|(v, _)| v.clone()));
        }
        let res = self.state_view()?.get(&key);
        res.map_err(|e| self.host_failure(e))
    }

    async fn set(&mut self, key: String, value: Vec<u8>) -> wasmtime::Result<()> {
        let subject = self.subject.clone();
        self.set_value(subject, key, value)
    }

    async fn set_for(
        &mut self,
        subject: Option<String>,
        key: String,
        value: Vec<u8>,
    ) -> wasmtime::Result<()> {
        self.require_subject("state.set-for", subject.as_deref())?;
        self.set_value(subject, key, value)
    }

    async fn delete(&mut self, key: String) -> wasmtime::Result<()> {
        self.deny_in_describe("state")?;
        let bytes = HOST_ENTRY_BYTES.saturating_add(key.len());
        self.host_bytes.charge(bytes, "state writes")?;
        self.writes.insert(key, None);
        Ok(())
    }

    async fn keys(&mut self, prefix: String) -> wasmtime::Result<Vec<String>> {
        self.deny_in_describe("state")?;
        let base = self.state_view()?.keys(&prefix);
        let base = base.map_err(|e| self.host_failure(e))?;
        // The committed keys are held to the caps before they are merged,
        // and the result after the turn's own writes join them.
        within_key_caps(&base)?;
        let mut merged: BTreeMap<String, bool> = base.into_iter().map(|k| (k, true)).collect();
        for (k, v) in self.writes.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            merged.insert(k.clone(), v.is_some());
        }
        let keys: Vec<String> = merged
            .into_iter()
            .filter_map(|(k, live)| live.then_some(k))
            .collect();
        within_key_caps(&keys)?;
        Ok(keys)
    }
}

impl sql::Host for TurnHost {
    async fn query(
        &mut self,
        statement: String,
        params: Vec<SqlValue>,
    ) -> wasmtime::Result<Result<SqlRows, SqlError>> {
        self.deny_in_describe("sql")?;
        let subject = self.subject.clone();
        let Some(sql) = self.sql.as_mut() else {
            bail!("sql is not available in this turn");
        };
        let res = sql.query(&statement, params, subject.as_deref());
        res.map_err(|e| self.sql_failure(e))
    }

    async fn execute(
        &mut self,
        statement: String,
        params: Vec<SqlValue>,
    ) -> wasmtime::Result<Result<u64, SqlError>> {
        self.deny_in_describe("sql")?;
        let subject = self.subject.clone();
        let Some(sql) = self.sql.as_mut() else {
            bail!("sql is not available in this turn");
        };
        let res = sql.execute(&statement, params, subject.as_deref());
        res.map_err(|e| self.sql_failure(e))
    }
}

impl context::Host for TurnHost {
    async fn self_ref(&mut self) -> wasmtime::Result<types::ActorRef> {
        self.deny_in_describe("context")?;
        Ok(types::ActorRef {
            kind: self.actor.kind.clone(),
            key: self.actor.key.clone(),
        })
    }

    async fn causal_id(&mut self) -> wasmtime::Result<String> {
        self.deny_in_describe("context")?;
        Ok(self.causal_id.clone())
    }

    async fn now_ms(&mut self) -> wasmtime::Result<u64> {
        self.deny_in_describe("context")?;
        Ok(self.now_ms)
    }

    async fn random_bytes(&mut self, len: u32) -> wasmtime::Result<Vec<u8>> {
        self.deny_in_describe("context")?;
        random_vec(&mut self.rng_context, u64::from(len))
    }
}

/// Converts a guest message to the log form, tagging the body with
/// `subject`; `blobs` are its references, completed from the turn's `T`.
pub(crate) fn message_to_pb(
    m: types::Message,
    subject: Option<String>,
    blobs: Vec<pb::BlobRef>,
) -> pb::Message {
    pb::Message {
        name: m.name,
        content_type: m.content_type,
        body: Some(pb::Sealable::new_plain(subject, m.body)),
        blobs,
        retained_compensation_source: None,
    }
}

/// The gate must resolve the actual source and protected key before returning
/// success. Missing, sealed, or opaque erased payloads are never empty replies.
fn guest_call_reply(message: pb::Message) -> Result<types::Message, GateError> {
    let body = match message.body.and_then(|value| value.value) {
        Some(pb::sealable::Value::Plain(bytes)) => bytes,
        _ => return Err(GateError::Prerequisite(ErrorCode::Unavailable)),
    };
    Ok(types::Message {
        name: message.name,
        content_type: message.content_type,
        body,
        blobs: message
            .blobs
            .into_iter()
            .map(|blob| types::BlobRef {
                hash: blob.hash,
                size: blob.size,
            })
            .collect(),
    })
}

impl messaging::Host for TurnHost {
    async fn send(&mut self, to: types::ActorRef, msg: types::Message) -> wasmtime::Result<()> {
        self.deny_in_describe("messaging")?;
        let to = match ActorRef::new(to.kind, to.key) {
            Ok(a) => a,
            Err(e) => bail!("messaging.send: {e}"),
        };
        self.admit_message(&msg, "messages")?;
        let blobs = self.complete_message_blobs(&msg)?;
        self.charge_edge(&blobs)?;
        let ordinal = self.ordinal();
        self.messages.push(pb::OutboundMessage {
            to: Some(to.to_pb()),
            msg: Some(message_to_pb(msg, self.subject.clone(), blobs)),
            ordinal,
            message_id: causal::message_id(&self.causal_key, ordinal),
        });
        Ok(())
    }

    async fn call(
        &mut self,
        to: types::ActorRef,
        msg: types::Message,
        compensate: Option<types::Message>,
    ) -> wasmtime::Result<Result<Option<types::Message>, messaging::CallError>> {
        self.deny_in_describe("messaging")?;
        let to = match ActorRef::new(to.kind, to.key) {
            Ok(a) => a,
            Err(e) => bail!("messaging.call: {e}"),
        };
        self.check_message(&msg)?;
        if let Some(c) = &compensate {
            self.check_message(c)?;
        }
        let msg_blobs = self.complete_message_blobs(&msg)?;
        let compensate_blobs = match &compensate {
            Some(c) => self.complete_message_blobs(c)?,
            None => Vec::new(),
        };
        // A timeout pins the request to the sender (ADR 0119). Charge it
        // with the compensation before enqueue; one hash counts once.
        let mut on_edge = msg_blobs.clone();
        on_edge.extend_from_slice(&compensate_blobs);
        let added = self.charge_edge(&on_edge)?;
        let gate = self.gate("messaging.call")?;
        let ordinal = self.ordinal();
        let subject = self.subject.clone();
        let msg = message_to_pb(msg, subject.clone(), msg_blobs);
        let compensate = compensate.map(|c| message_to_pb(c, subject, compensate_blobs));
        let res = gate.call(ordinal, to, msg, compensate).await;
        let out = res.map_err(|e| self.gate_failure(e))?;
        // A call that was never enqueued pins nothing: what it added to the
        // turn's edges stops counting at once (#1480). Every other outcome
        // stays charged until the sender's next turn (ADR 0119).
        if matches!(
            out,
            CallOutcome::NotFound | CallOutcome::Reentrant | CallOutcome::NotSent(_)
        ) {
            self.uncharge_edge(&added);
        }
        Ok(match out {
            CallOutcome::Ok(reply) => {
                // The reply's references are the caller's to use (M26 §2).
                if self.blobs.is_some()
                    && let Some(reply) = &reply
                {
                    for blob in &reply.blobs {
                        self.blob_state.admit(blob.clone());
                    }
                }
                Ok(reply
                    .map(guest_call_reply)
                    .transpose()
                    .map_err(|error| self.gate_failure(error))?)
            }
            CallOutcome::NotFound => Err(messaging::CallError::NotFound),
            CallOutcome::Rejected(m) => Err(messaging::CallError::Rejected(m)),
            CallOutcome::Failed(m) | CallOutcome::NotSent(m) => {
                Err(messaging::CallError::Failed(m))
            }
            // The callee committed, but the answer is the erasure's
            // tombstone: the guest still sees a failed call (ADR 0123).
            CallOutcome::Erased(m) => Err(messaging::CallError::Failed(m)),
            CallOutcome::Reentrant => Err(messaging::CallError::Reentrant),
            CallOutcome::Timeout => Err(messaging::CallError::Timeout),
        })
    }
}

impl timers::Host for TurnHost {
    async fn schedule(&mut self, delay_ms: u64, msg: types::Message) -> wasmtime::Result<u64> {
        self.deny_in_describe("timers")?;
        self.admit_message(&msg, "timers")?;
        let blobs = self.complete_message_blobs(&msg)?;
        self.charge_edge(&blobs)?;
        let ordinal = self.ordinal();
        let id = timer_id(&self.causal_key, ordinal);
        self.timers.push(pb::TimerOp {
            kind: pb::TimerOpKind::Schedule as i32,
            timer_id: id,
            due_ms: self.now_ms.saturating_add(delay_ms),
            msg: Some(message_to_pb(msg, self.subject.clone(), blobs)),
            ordinal,
        });
        Ok(id)
    }

    async fn cancel(&mut self, id: u64) -> wasmtime::Result<bool> {
        self.deny_in_describe("timers")?;
        // The last operation on this id in the turn decides; otherwise the
        // committed state.
        let pending = match self.timers.iter().rev().find(|t| t.timer_id == id) {
            Some(t) => t.kind == pb::TimerOpKind::Schedule as i32,
            None => {
                let res = self.state_view()?.timer_pending(id);
                res.map_err(|e| self.host_failure(e))?
            }
        };
        if pending {
            self.host_bytes.charge(HOST_ENTRY_BYTES, "timers")?;
            self.timers.push(pb::TimerOp {
                kind: pb::TimerOpKind::Cancel as i32,
                timer_id: id,
                due_ms: 0,
                msg: None,
                ordinal: 0,
            });
        }
        Ok(pending)
    }
}

impl http_client::Host for TurnHost {
    async fn fetch(
        &mut self,
        req: http_client::Request,
    ) -> wasmtime::Result<Result<http_client::Response, http_client::FetchError>> {
        self.deny_in_describe("http-client")?;
        let body = match req.body {
            types::HttpBody::Inline(b) => {
                if b.len() > self.limits.message_bytes {
                    bail!(
                        "request body is {} bytes, the limit is {}",
                        b.len(),
                        self.limits.message_bytes
                    );
                }
                FetchBody::Inline(b)
            }
            // A blob body needs blobs on; one the turn may not use is the
            // gate's to deny (recorded, BLOB_NOT_HELD).
            types::HttpBody::Blob(blob) => {
                if self.blobs.is_none() {
                    bail!(blobs::no_blob_bodies());
                }
                // In `T`: received, created, or held (M26 §2).
                match self.complete_ref(&blob)? {
                    Some(full) => FetchBody::Blob(full),
                    None => FetchBody::NotHeld {
                        hash: blob.hash,
                        size: blob.size,
                    },
                }
            }
        };
        let headers = req
            .headers
            .into_iter()
            .map(|h| {
                let v = match h.value {
                    http_client::HeaderValue::Text(t) => FetchHeader::Text(t),
                    http_client::HeaderValue::Secret(s) => FetchHeader::Secret {
                        name: s.name,
                        template: s.template,
                    },
                };
                (h.name, v)
            })
            .collect();
        let gate = self.gate("http-client.fetch")?;
        let ordinal = self.ordinal();
        let res = gate
            .fetch(
                ordinal,
                FetchRequest {
                    method: req.method,
                    url: req.url,
                    headers,
                    body,
                    subject: self.subject.clone(),
                },
            )
            .await;
        Ok(match res.map_err(|e| self.gate_failure(e))? {
            FetchOutcome::Ok(r) => {
                let body = match r.body {
                    FetchResponseBody::Inline(b) => types::HttpBody::Inline(b),
                    FetchResponseBody::Blob(full) => {
                        if self.blobs.is_none() {
                            return Err(
                                self.host_failure("a blob response in a turn without blobs".into())
                            );
                        }
                        let guest = blobs::to_wit(&full);
                        self.blob_state.admit(full);
                        types::HttpBody::Blob(guest)
                    }
                };
                Ok(http_client::Response {
                    status: r.status,
                    headers: r.headers,
                    body,
                })
            }
            FetchOutcome::Denied(m) => Err(http_client::FetchError::Denied(m)),
            FetchOutcome::Network(m) => Err(http_client::FetchError::Network(m)),
            FetchOutcome::Timeout => Err(http_client::FetchError::Timeout),
            FetchOutcome::TooLarge(_) => Err(http_client::FetchError::TooLarge),
            FetchOutcome::OutcomeUnknown => Err(http_client::FetchError::OutcomeUnknown),
            FetchOutcome::HostRedactionFailure => {
                return Err(self.gate_failure(GateError::HostRedactionFailure));
            }
        })
    }
}

impl TurnHost {
    async fn crypto(
        &mut self,
        algorithm: CryptoAlgorithm,
        secret: String,
        data: Vec<u8>,
    ) -> wasmtime::Result<Result<Vec<u8>, crypto::CryptoError>> {
        self.deny_in_describe("crypto")?;
        let gate = self.gate("crypto")?;
        let ordinal = self.ordinal();
        let res = gate.crypto(ordinal, algorithm, secret, data).await;
        Ok(match res.map_err(|e| self.gate_failure(e))? {
            CryptoOutcome::Ok(v) => Ok(v),
            CryptoOutcome::Denied(m) => Err(crypto::CryptoError::Denied(m)),
            CryptoOutcome::Unsupported(m) => Err(crypto::CryptoError::Unsupported(m)),
        })
    }
}

impl crypto::Host for TurnHost {
    async fn hmac_sha256(
        &mut self,
        secret: String,
        data: Vec<u8>,
    ) -> wasmtime::Result<Result<Vec<u8>, crypto::CryptoError>> {
        self.crypto(CryptoAlgorithm::HmacSha256, secret, data).await
    }

    async fn sign_ed25519(
        &mut self,
        secret: String,
        data: Vec<u8>,
    ) -> wasmtime::Result<Result<Vec<u8>, crypto::CryptoError>> {
        self.crypto(CryptoAlgorithm::SignEd25519, secret, data)
            .await
    }
}

impl secrets::Host for TurnHost {
    async fn reveal(&mut self, name: String) -> wasmtime::Result<Result<String, String>> {
        self.deny_in_describe("secrets")?;
        let gate = self.gate("secrets.reveal")?;
        let ordinal = self.ordinal();
        let res = gate.reveal(ordinal, name).await;
        res.map_err(|e| self.gate_failure(e))
    }
}

impl log::Host for TurnHost {
    async fn emit(
        &mut self,
        lvl: log::Level,
        message: String,
        fields: Vec<(String, String)>,
    ) -> wasmtime::Result<()> {
        let level = match lvl {
            log::Level::Trace => "trace",
            log::Level::Debug => "debug",
            log::Level::Info => "info",
            log::Level::Warn => "warn",
            log::Level::Error => "error",
        };
        self.logs.push(LogEvent {
            level,
            message,
            fields,
        })
    }
}

impl privacy::Host for TurnHost {
    async fn set_subject(&mut self, subject: Option<String>) -> wasmtime::Result<()> {
        self.deny_in_describe("privacy")?;
        self.require_subject("privacy.set-subject", subject.as_deref())?;
        self.subject = subject;
        Ok(())
    }

    async fn current_subject(&mut self) -> wasmtime::Result<Option<String>> {
        self.deny_in_describe("privacy")?;
        Ok(self.subject.clone())
    }
}

// Deterministic WASI: clocks and random are implemented here; cli and io come
// from wasmtime-wasi with an empty environment and stdio as log events.

/// `HasData` projection for the WASI clock/random `add_to_linker` functions.
pub(crate) struct DetWasi;

impl HasData for DetWasi {
    type Data<'a> = &'a mut TurnHost;
}

/// `HasData` projection for `wasi:io` (resource table only).
pub(crate) struct HasIo;

impl HasData for HasIo {
    type Data<'a> = &'a mut ResourceTable;
}

/// Always ready: logical time is constant within a turn, so a guest sleep
/// resolves immediately instead of waiting on the host clock.
struct ReadyNow;

#[wasmtime_wasi::async_trait]
impl Pollable for ReadyNow {
    async fn ready(&mut self) {}
}

fn ready_pollable(table: &mut ResourceTable) -> wasmtime::Result<Resource<DynPollable>> {
    let r = table.push(ReadyNow)?;
    wasmtime_wasi::p2::subscribe(table, r)
}

impl wall_clock::Host for &mut TurnHost {
    fn now(&mut self) -> wasmtime::Result<wall_clock::Datetime> {
        Ok(wall_clock::Datetime {
            seconds: self.now_ms / 1000,
            nanoseconds: ((self.now_ms % 1000) * 1_000_000) as u32,
        })
    }

    fn resolution(&mut self) -> wasmtime::Result<wall_clock::Datetime> {
        Ok(wall_clock::Datetime {
            seconds: 0,
            nanoseconds: 1_000_000,
        })
    }
}

impl monotonic_clock::Host for &mut TurnHost {
    fn now(&mut self) -> wasmtime::Result<monotonic_clock::Instant> {
        Ok(self.now_ms.saturating_mul(1_000_000))
    }

    fn resolution(&mut self) -> wasmtime::Result<monotonic_clock::Duration> {
        Ok(1_000_000)
    }

    fn subscribe_instant(
        &mut self,
        _when: monotonic_clock::Instant,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        ready_pollable(&mut self.table)
    }

    fn subscribe_duration(
        &mut self,
        _duration: monotonic_clock::Duration,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        ready_pollable(&mut self.table)
    }
}

fn random_vec(rng: &mut ChaCha20Rng, len: u64) -> wasmtime::Result<Vec<u8>> {
    if len > MAX_RANDOM_BYTES {
        bail!("random request of {len} bytes exceeds the {MAX_RANDOM_BYTES} byte limit");
    }
    let mut buf = vec![0u8; len as usize];
    rng.fill_bytes(&mut buf);
    Ok(buf)
}

impl random::Host for &mut TurnHost {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        random_vec(&mut self.rng_wasi, len)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng_wasi.next_u64())
    }
}

impl insecure::Host for &mut TurnHost {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        random_vec(&mut self.rng_insecure, len)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng_insecure.next_u64())
    }
}

impl insecure_seed::Host for &mut TurnHost {
    fn insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok(self.insecure_seed)
    }
}

/// stdout/stderr: every write becomes a log event.
struct LogStdout {
    logs: Logs,
    level: &'static str,
}

impl IsTerminal for LogStdout {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for LogStdout {
    fn p2_stream(&self) -> Box<dyn OutputStream> {
        Box::new(LogOutput {
            logs: self.logs.clone(),
            level: self.level,
        })
    }

    fn async_stream(&self) -> Box<dyn tokio::io::AsyncWrite + Send + Sync> {
        // Only used by WASIp3 bindings, which are never linked.
        Box::new(tokio::io::sink())
    }
}

struct LogOutput {
    logs: Logs,
    level: &'static str,
}

#[wasmtime_wasi::async_trait]
impl Pollable for LogOutput {
    async fn ready(&mut self) {}
}

impl OutputStream for LogOutput {
    fn write(&mut self, bytes: bytes::Bytes) -> StreamResult<()> {
        self.logs
            .push(LogEvent {
                level: self.level,
                message: String::from_utf8_lossy(&bytes).into_owned(),
                fields: Vec::new(),
            })
            .map_err(wasmtime_wasi::p2::StreamError::Trap)
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(64 * 1024)
    }
}

/// The linker with exactly the allowlisted interfaces. No filesystem, sockets
/// or incoming HTTP are linked, so even a component that bypassed the deploy
/// check could not instantiate; outgoing `wasi:http` is the `http.fetch`
/// effect (`wasi_http`).
pub(crate) fn build_linker(
    engine: &wasmtime::Engine,
) -> wasmtime::Result<wasmtime::component::Linker<TurnHost>> {
    use wasmtime::component::HasSelf;
    use wasmtime_wasi::cli::{WasiCli, WasiCliView};
    use wasmtime_wasi::p2::bindings::cli;

    let mut l = wasmtime::component::Linker::<TurnHost>::new(engine);
    bindings::Actor::add_to_linker::<TurnHost, HasSelf<TurnHost>>(&mut l, |s| s)?;
    // M24: linked for every component; one built for `actor` never imports
    // it, and an unused definition changes nothing for it.
    connection_bindings::kronik::actor::connections::add_to_linker::<TurnHost, HasSelf<TurnHost>>(
        &mut l,
        |s| s,
    )?;
    wasmtime_wasi_io::bindings::wasi::io::error::add_to_linker::<TurnHost, HasIo>(&mut l, |s| {
        &mut s.table
    })?;
    // poll and streams drive outgoing wasi:http requests before they wait.
    wasi_http::add_to_linker(&mut l)?;
    wall_clock::add_to_linker::<TurnHost, DetWasi>(&mut l, |s| s)?;
    monotonic_clock::add_to_linker::<TurnHost, DetWasi>(&mut l, |s| s)?;
    random::add_to_linker::<TurnHost, DetWasi>(&mut l, |s| s)?;
    insecure::add_to_linker::<TurnHost, DetWasi>(&mut l, |s| s)?;
    insecure_seed::add_to_linker::<TurnHost, DetWasi>(&mut l, |s| s)?;
    cli::exit::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::environment::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::stdin::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::stdout::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::stderr::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::terminal_input::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::terminal_output::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::terminal_stdin::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::terminal_stdout::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    cli::terminal_stderr::add_to_linker::<TurnHost, WasiCli>(&mut l, TurnHost::cli)?;
    Ok(l)
}

#[cfg(test)]
mod host_budget_tests {
    use super::{HostBudget, LogEvent, MAX_HOST_BYTES, log_event_bytes};

    #[test]
    fn the_limit_is_capped_at_one_gib() {
        let budget = HostBudget::new(usize::MAX);
        budget.charge(MAX_HOST_BYTES, "test").unwrap();
        assert!(budget.charge(1, "test").is_err());
    }

    #[test]
    fn a_log_entry_is_charged_for_its_fields_too() {
        let plain = LogEvent {
            level: "info",
            message: "x".into(),
            fields: Vec::new(),
        };
        let fields = LogEvent {
            fields: vec![("key".into(), "value".into())],
            ..plain.clone()
        };
        assert!(log_event_bytes(&fields) > log_event_bytes(&plain) + 5);
    }

    #[test]
    fn charges_accumulate_and_a_refused_one_keeps_the_total() {
        let budget = HostBudget::new(100);
        budget.charge(60, "test").unwrap();
        assert!(budget.charge(41, "test").is_err());
        budget.charge(40, "test").unwrap();
        assert!(budget.charge(1, "test").is_err());
    }
}

#[cfg(test)]
mod memory_limiter_tests {
    use super::MemoryLimiter;
    use wasmtime::ResourceLimiter;

    const MIB: usize = 1 << 20;
    const CAP: usize = 64 * MIB;
    /// Wasmtime clamps a grow whose byte size does not fit in `usize` to this.
    const HUGE: usize = 0usize.wrapping_sub(64 * 1024);

    fn limiter() -> MemoryLimiter {
        MemoryLimiter {
            max_bytes: CAP,
            total_bytes: 0,
            peak_bytes: 0,
            hit: false,
            undo: None,
        }
    }

    /// #1310: two memories under the 64 MiB cap, a failing huge grow, then a
    /// grow that fits only if that failure was counted.
    #[test]
    fn a_failed_huge_grow_does_not_raise_the_sum() {
        let mut lim = limiter();
        assert!(lim.memory_growing(0, 20 * MIB, None).unwrap());
        assert!(lim.memory_growing(0, 40 * MIB, None).unwrap());
        assert_eq!(lim.total_bytes, 60 * MIB);

        assert!(!lim.memory_growing(40 * MIB, HUGE, None).unwrap());
        assert_eq!(lim.total_bytes, 60 * MIB);
        assert!(!lim.hit);
        assert!(lim.total_bytes <= CAP);

        // 20 -> 60 would pass against the wrapped total (~20 MiB) and exceed
        // the live sum (60 + 40).
        assert!(!lim.memory_growing(20 * MIB, 60 * MIB, None).unwrap());
        assert_eq!(lim.total_bytes, 60 * MIB);
        assert!(lim.total_bytes <= CAP);

        // A grow that still fits is allowed, so the refusal was the sum.
        assert!(lim.memory_growing(20 * MIB, 24 * MIB, None).unwrap());
        assert_eq!(lim.total_bytes, 64 * MIB);
    }

    /// A grow this limiter allows, which Wasmtime then rejects, leaves the
    /// sum at the bytes the instance still has.
    #[test]
    fn a_rejected_grow_restores_the_sum() {
        let mut lim = limiter();
        assert!(lim.memory_growing(0, 10 * MIB, None).unwrap());
        assert!(
            lim.memory_growing(10 * MIB, 30 * MIB, Some(20 * MIB))
                .unwrap()
        );
        assert_eq!(lim.total_bytes, 30 * MIB);
        lim.memory_grow_failed(wasmtime::Error::msg("maximum exceeded"))
            .unwrap();
        assert_eq!(lim.total_bytes, 10 * MIB);
        assert_eq!(lim.peak_bytes, 10 * MIB);
        assert!(lim.memory_growing(10 * MIB, 20 * MIB, None).unwrap());
        assert_eq!(lim.total_bytes, 20 * MIB);
    }

    /// A core module with one funcref table of `min` elements and an export
    /// `grow(n)` that runs `table.grow` by `n` and returns its result.
    fn table_module(min: usize) -> Vec<u8> {
        fn leb(mut n: usize, out: &mut Vec<u8>) {
            loop {
                let low = u8::try_from(n & 0x7f).unwrap();
                n >>= 7;
                if n == 0 {
                    out.push(low);
                    return;
                }
                out.push(low | 0x80);
            }
        }
        fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
            out.push(id);
            leb(body.len(), out);
            out.extend_from_slice(body);
        }
        let mut table = vec![1, 0x70, 0];
        leb(min, &mut table);
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        section(1, &[1, 0x60, 1, 0x7f, 1, 0x7f], &mut m);
        section(3, &[1, 0], &mut m);
        section(4, &table, &mut m);
        section(7, &[1, 4, b'g', b'r', b'o', b'w', 0, 0], &mut m);
        // ref.null func, local.get 0, table.grow 0, end
        let code = [1, 9, 0, 0xd0, 0x70, 0x20, 0, 0xfc, 0x0f, 0, 0x0b];
        section(10, &code, &mut m);
        m
    }

    /// #1319: the pool's table slot and the limiter name one cap. A table
    /// grows to it, `table.grow` past it returns -1, and a larger minimum
    /// does not compile, with an error that names the cap.
    #[test]
    fn a_table_grows_to_the_cap_and_not_past_it() {
        use crate::engine::{PoolSize, TABLE_ELEMENTS, build_engine};

        let mut lim = limiter();
        assert!(lim.table_growing(0, TABLE_ELEMENTS, None).unwrap());
        assert!(
            !lim.table_growing(TABLE_ELEMENTS, TABLE_ELEMENTS + 1, None)
                .unwrap()
        );

        let engine = build_engine(PoolSize::instances(1)).unwrap();
        let module = wasmtime::Module::new(&engine, table_module(0)).unwrap();
        let mut store = wasmtime::Store::new(&engine, limiter());
        store.limiter(|l| l);
        store.set_fuel(u64::MAX).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let grow = instance
            .get_typed_func::<i32, i32>(&mut store, "grow")
            .unwrap();
        let cap = i32::try_from(TABLE_ELEMENTS).unwrap();
        assert_eq!(grow.call(&mut store, cap - 1).unwrap(), 0);
        assert_eq!(grow.call(&mut store, 1).unwrap(), cap - 1);
        assert_eq!(grow.call(&mut store, 1).unwrap(), -1);
        assert_eq!(grow.call(&mut store, 1_000_001 - cap).unwrap(), -1);
        assert_eq!(grow.call(&mut store, 0).unwrap(), cap);

        wasmtime::Module::new(&engine, table_module(TABLE_ELEMENTS)).unwrap();
        let err = wasmtime::Module::new(&engine, table_module(TABLE_ELEMENTS + 1)).unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("exceeds the limit of {TABLE_ELEMENTS}")),
            "{err:#}"
        );
    }
}

#[cfg(test)]
mod subject_tests {
    use super::bindings::kronik::actor::{messaging, privacy, state, types};
    use super::{ActorRef, HOST_ENTRY_BYTES, HostInit, TurnHost, TurnLimits, TurnTooLarge};

    fn new_host(host_bytes: usize) -> TurnHost {
        TurnHost::new(HostInit {
            actor: ActorRef {
                kind: "counter".into(),
                key: "a".into(),
            },
            causal_key: kronik_core::causal::root("subject".into()),
            now_ms: 0,
            seed: [0; 32],
            limits: TurnLimits {
                host_bytes,
                ..TurnLimits::default()
            },
            subject: None,
            state: None,
            sql: None,
            gate: None,
            blobs: None,
            describe_only: false,
        })
    }

    fn sink() -> types::ActorRef {
        types::ActorRef {
            kind: "counter".into(),
            key: "sink".into(),
        }
    }

    fn note() -> types::Message {
        types::Message {
            name: "n".into(),
            content_type: "t".into(),
            body: Vec::new(),
            blobs: Vec::new(),
        }
    }

    /// #1312: the host rejects a subject erasure cannot name, before it is
    /// stored, in either privacy mode. The turn traps, so nothing is recorded.
    #[tokio::test]
    async fn set_subject_and_set_for_accept_only_a_subject_erasure_can_name() {
        let limit = kronik_proto::blobs::MAX_SUBJECT_BYTES;
        let over = "a".repeat(limit + 1);
        let bad = ["user:123 ", "user:123\n", "", over.as_str()];
        for subject in bad {
            let mut host = new_host(1 << 20);
            let err = privacy::Host::set_subject(&mut host, Some(subject.into()))
                .await
                .expect_err(subject);
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("1 to {limit} printable")),
                "{subject:?} {msg}"
            );
            assert!(msg.contains(&format!("{subject:?}")), "{msg}");
            assert!(host.subject.is_none(), "{subject:?} was stored");
            assert!(host.writes.is_empty());

            let err =
                state::Host::set_for(&mut host, Some(subject.into()), "k".into(), b"v".into())
                    .await
                    .expect_err(subject);
            assert!(err.to_string().contains(&format!("{subject:?}")));
            assert!(host.writes.is_empty(), "{subject:?} was written");
            assert!(host.messages.is_empty());
        }

        let mut host = new_host(1 << 20);
        privacy::Host::set_subject(&mut host, Some("user:123".into()))
            .await
            .unwrap();
        assert_eq!(host.subject.as_deref(), Some("user:123"));
        privacy::Host::set_subject(&mut host, None).await.unwrap();
        assert!(host.subject.is_none());
        state::Host::set_for(&mut host, Some("user:123".into()), "k".into(), b"v".into())
            .await
            .unwrap();
        state::Host::set_for(&mut host, None, "plain".into(), b"v".into())
            .await
            .unwrap();
        assert_eq!(
            host.writes
                .get("k")
                .and_then(|w| w.as_ref())
                .map(|(_, s)| s.as_deref()),
            Some(Some("user:123"))
        );
        assert_eq!(
            host.writes
                .get("plain")
                .and_then(|w| w.as_ref())
                .map(|(_, s)| s.as_deref()),
            Some(None)
        );
    }

    /// A 256-byte subject is copied onto every send. The charge stops the
    /// loop at the host budget; the refused send is not stored.
    #[tokio::test]
    async fn a_send_loop_charges_the_subject_and_traps_at_the_budget() {
        let subject = "a".repeat(kronik_proto::blobs::MAX_SUBJECT_BYTES);
        let per = HOST_ENTRY_BYTES + "n".len() + "t".len() + subject.len();
        let mut host = new_host(per * 2);
        privacy::Host::set_subject(&mut host, Some(subject))
            .await
            .unwrap();
        messaging::Host::send(&mut host, sink(), note())
            .await
            .unwrap();
        messaging::Host::send(&mut host, sink(), note())
            .await
            .unwrap();
        let err = messaging::Host::send(&mut host, sink(), note())
            .await
            .expect_err("the third send is over the budget");
        assert!(err.downcast_ref::<TurnTooLarge>().is_some(), "{err}");
        assert_eq!(host.messages.len(), 2);

        // Without the subject, the same budget still holds three sends.
        let mut bare = new_host(per * 2);
        for _ in 0..3 {
            messaging::Host::send(&mut bare, sink(), note())
                .await
                .unwrap();
        }
        assert_eq!(bare.messages.len(), 3);
    }
}

#[cfg(test)]
mod keys_tests {
    use std::sync::Arc;

    use super::bindings::kronik::actor::state;
    use super::{
        ActorRef, ConnectionView, HostInit, MAX_STATE_KEY_BYTES, MAX_STATE_KEYS, StateView,
        TurnHost, TurnLimits, TurnTooLarge,
    };

    /// Committed keys, all of them on every call: the host has to hold the
    /// caps itself, whatever its state view returns.
    struct Keys(Vec<String>);

    impl StateView for Keys {
        fn get(&self, _: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
        fn keys(&self, prefix: &str) -> Result<Vec<String>, String> {
            Ok(self
                .0
                .iter()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
        fn timer_pending(&self, _: u64) -> Result<bool, String> {
            Ok(false)
        }
        fn connection(&self, _: &str) -> Result<Option<ConnectionView>, String> {
            Ok(None)
        }
    }

    fn host(keys: Vec<String>) -> TurnHost {
        TurnHost::new(HostInit {
            actor: ActorRef {
                kind: "counter".into(),
                key: "a".into(),
            },
            causal_key: kronik_core::causal::root("keys".into()),
            now_ms: 0,
            seed: [0; 32],
            limits: TurnLimits::default(),
            subject: None,
            state: Some(Arc::new(Keys(keys))),
            sql: None,
            gate: None,
            blobs: None,
            describe_only: false,
        })
    }

    async fn over(host: &mut TurnHost, prefix: &str) {
        let err = state::Host::keys(host, prefix.into())
            .await
            .expect_err("over the caps");
        assert!(err.downcast_ref::<TurnTooLarge>().is_some(), "{err}");
        assert!(err.to_string().contains("state.keys"), "{err}");
    }

    /// #1315: a prefix that matches more keys than the cap traps, and one
    /// under it lists every match in order, with the turn's own writes.
    #[tokio::test]
    async fn keys_traps_past_the_count_and_lists_a_prefix_under_it() {
        let many = (0..=MAX_STATE_KEYS).map(|i| format!("k{i:06}")).collect();
        let mut host = host(many);
        over(&mut host, "").await;

        state::Host::set(&mut host, "k00000a".into(), b"v".into())
            .await
            .unwrap();
        state::Host::delete(&mut host, "k000003".into())
            .await
            .unwrap();
        let keys = state::Host::keys(&mut host, "k00000".into()).await.unwrap();
        assert_eq!(
            keys,
            [
                "k000000", "k000001", "k000002", "k000004", "k000005", "k000006", "k000007",
                "k000008", "k000009", "k00000a"
            ]
        );
    }

    #[tokio::test]
    async fn keys_traps_past_the_bytes() {
        let mib = 1 << 20;
        let big = (0..=MAX_STATE_KEY_BYTES / mib)
            .map(|i| format!("{i:02}{}", "x".repeat(mib - 2)))
            .collect();
        over(&mut host(big), "").await;
    }

    /// The committed keys are at the cap; a key the turn writes takes the
    /// result past it.
    #[tokio::test]
    async fn the_turns_own_writes_count_toward_the_cap() {
        let full: Vec<String> = (0..MAX_STATE_KEYS).map(|i| format!("k{i:06}")).collect();
        let mut host = host(full);
        let keys = state::Host::keys(&mut host, String::new()).await.unwrap();
        assert_eq!(keys.len(), MAX_STATE_KEYS);
        state::Host::set(&mut host, "new".into(), b"v".into())
            .await
            .unwrap();
        over(&mut host, "").await;
    }
}

#[cfg(test)]
mod describe_tests {
    use super::bindings::kronik::actor::{context, log, privacy};
    use super::{ActorRef, HostInit, TurnHost, TurnLimits};

    fn host(describe_only: bool) -> TurnHost {
        TurnHost::new(HostInit {
            actor: ActorRef {
                kind: "counter".into(),
                key: "a".into(),
            },
            causal_key: kronik_core::causal::root("describe".into()),
            now_ms: 7,
            seed: [0; 32],
            limits: TurnLimits::default(),
            subject: Some("user:1".into()),
            state: None,
            sql: None,
            gate: None,
            blobs: None,
            describe_only,
        })
    }

    fn denied<T: std::fmt::Debug>(r: wasmtime::Result<T>, what: &str) {
        let err = r.expect_err("traps in describe");
        assert!(
            err.to_string()
                .contains(&format!("describe must not use {what}")),
            "{err}"
        );
    }

    /// #1578: `context` and `privacy.current-subject` trap in describe like
    /// every other import but `log`; a normal turn still gets them.
    #[tokio::test]
    async fn context_and_current_subject_trap_in_describe_and_log_does_not() {
        let mut h = host(true);
        denied(context::Host::self_ref(&mut h).await, "context");
        denied(context::Host::causal_id(&mut h).await, "context");
        denied(context::Host::now_ms(&mut h).await, "context");
        denied(context::Host::random_bytes(&mut h, 8).await, "context");
        denied(privacy::Host::current_subject(&mut h).await, "privacy");
        log::Host::emit(&mut h, log::Level::Info, "m".into(), Vec::new())
            .await
            .unwrap();
        assert_eq!(h.logs.take().len(), 1);

        let mut h = host(false);
        let me = context::Host::self_ref(&mut h).await.unwrap();
        assert_eq!((me.kind.as_str(), me.key.as_str()), ("counter", "a"));
        assert_eq!(context::Host::now_ms(&mut h).await.unwrap(), 7);
        assert_eq!(
            context::Host::random_bytes(&mut h, 8).await.unwrap().len(),
            8
        );
        context::Host::causal_id(&mut h).await.unwrap();
        assert_eq!(
            privacy::Host::current_subject(&mut h).await.unwrap(),
            Some("user:1".into())
        );
    }
}
