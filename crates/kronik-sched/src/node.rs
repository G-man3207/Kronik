//! The node: one branch of one daemon.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use kronik_core::authority::AuthLease;
use kronik_core::causal;
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, CodeHash, Lsn, TurnId, random_id};
use kronik_core::sync::lock;
use kronik_core::time::LogicalClock;
use kronik_effects::http::FingerprintRules;
use kronik_effects::rate::RateLimiter;
use kronik_effects::{Capability, Config, ConfigHistory, Delivery, KindLimits, Rate};
use kronik_log::{Committed, Log, LogConfig, LogError, LogReader, PositionReader, Stop};
use kronik_privacy::SecretStore;
use kronik_privacy::sealer::{Opened, Sealer};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{CodeError, CodeStore, LogEvent, Program, TurnLimits, TurnRequest};
use kronik_store::db::MailboxEntry;
use kronik_store::sql::TurnOpts;
use kronik_store::{Store, StoreError};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

use crate::effects::{Gate, TurnFx, TurnSpec};
use crate::erasure::Born;
use crate::host::{KvView, SqlHandle, SqlTurn};
use crate::timers::{Overdue, Wheel};
use crate::{Mutation, NodeConfig, TurnResult};

mod audit_records;
pub(crate) mod cluster;
mod configuration;
mod connections;
mod deploy;
mod ingress;
mod native;
mod native_installation;
mod native_subject_keys;
mod records;
mod source_gc;
#[cfg(test)]
mod timer_replace;
pub use ingress::IngressBudget;
pub use records::{ExportResume, ShardReadPoint, ShardReader, ShardRecordPage};

pub(crate) fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Internal, e.to_string())
}

/// What a node that lost its shard's leadership answers for an input whose
/// turn it did not begin: nothing of it is in the log (#1427).
const NOT_BEGUN: &str = "this member stopped leading the actor's shard before the input's \
                         turn began; it did not run here, send it again";

fn not_begun() -> ApiError {
    ApiError::new(ErrorCode::NotLeader, NOT_BEGUN)
}

/// Whether `e` is [`not_begun`]'s answer.
fn is_not_begun(e: &ApiError) -> bool {
    e.code == ErrorCode::NotLeader && e.message == NOT_BEGUN
}

pub(crate) fn store_err(e: StoreError) -> ApiError {
    match e {
        StoreError::Corrupt(m) => ApiError::new(ErrorCode::StorageCorrupt, m),
        StoreError::Constraint(m) => ApiError::new(ErrorCode::ErasureBlocked, m),
        StoreError::SqlStorage { context, source } => {
            ApiError::new(ErrorCode::Unavailable, format!("{context}: {source}"))
        }
        other => internal(other),
    }
}

/// A log read's error: `STORAGE_CORRUPT` for a corrupt record, else internal.
pub fn log_err(e: LogError) -> ApiError {
    match e {
        LogError::Corrupt(m) => ApiError::new(ErrorCode::StorageCorrupt, m),
        other => internal(other),
    }
}

/// A record the log refused for its size ([`LogError::is_refusal`]):
/// nothing was written and the writer is healthy, so the node goes on.
pub(crate) fn refused(e: &LogError) -> ApiError {
    ApiError::new(
        ErrorCode::PayloadTooLarge,
        format!("{e}; nothing was written"),
    )
    .with_hint("One log record holds at most 128 MiB: send less data in one request.")
}

/// The answer to a resend whose dead letter the rebased state no longer has
/// (m13-rebase §3), given when the switch drops the held resend and when a
/// resend that was queued after that is about to run.
fn dead_letter_gone(lsn: Lsn) -> ApiError {
    ApiError::new(
        ErrorCode::DeadLetterNotFound,
        format!("dead letter {lsn} is gone: a rollback via replay switched main's state"),
    )
}

/// Only local rows need queue entries. A remote destination needs one wakeup.
fn local_mailbox(config: &NodeConfig, to: &ActorRef, remote: &mut BTreeSet<u32>) -> bool {
    if let Some(cluster) = &config.cluster {
        let shard = cluster.link.shard_of(to);
        if shard != config.shard {
            remote.insert(shard);
            return false;
        }
    }
    true
}

fn overdue_for_mailbox(wheel: &Wheel, mailbox: &[MailboxEntry], now: u64) -> Overdue {
    mailbox
        .iter()
        .map(|row| row.released_ms)
        .max()
        .map(|latest| wheel.overdue(latest.min(now)))
        .unwrap_or_default()
}

/// Fixed host lifecycle producers, never deserialized operator authority.
#[derive(Clone, Copy)]
pub enum SystemAudit {
    ExportConfiguration,
    RetentionGap,
    Restore,
    KeySource,
    FleetRecovery,
}

impl SystemAudit {
    fn identity(self) -> (&'static str, &'static str) {
        match self {
            Self::ExportConfiguration => ("audit.config", "system"),
            Self::RetentionGap => ("audit.gap", "system"),
            Self::Restore => ("restore", "system"),
            Self::KeySource => ("keys.source", "system"),
            Self::FleetRecovery => ("token.revoke", "system:fleet-recovery"),
        }
    }
}

/// What the node needs to start.
pub struct NodeParts {
    pub env: Env,
    pub config: NodeConfig,
    pub log: LogConfig,
    pub store: Arc<Store>,
    pub code: Arc<CodeStore>,
    /// The secret store; without it, secret headers, crypto and reveal are
    /// denied with SECRET_NOT_FOUND.
    pub secrets: Option<Arc<SecretStore>>,
    /// Seals values in privacy mode and holds the keystore
    /// (docs/design/m8-privacy.md); `None` runs without a keystore: nothing
    /// is sealed and `privacy status` has no keystore counts.
    pub sealer: Option<Arc<Sealer>>,
    pub key_source: Option<Arc<kronik_privacy::key_source::KeySource>>,
    pub ownership: Option<kronik_privacy::key_source::DataOwnership>,
    /// The blob store (M25), when the node runs with blobs.
    pub blobs: Option<Arc<kronik_blob::BlobStore>>,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Code(#[from] CodeError),
    #[error("STORAGE_CORRUPT: {0}")]
    Corrupt(String),
    #[error("ENGINE_VERSION_MISMATCH: {0}")]
    EngineMismatch(String),
    /// The master key is missing over existing stores, or is another key
    /// than theirs (`MASTER_KEY_MISSING`, `MASTER_KEY_MISMATCH`).
    #[error(transparent)]
    Key(kronik_privacy::PrivacyError),
    #[error(transparent)]
    KeySource(kronik_privacy::key_source::KeySourceError),
    /// An invalid `[secrets]` setting. Like the other `kronik.toml` settings
    /// the daemon refuses, it is a `BAD_REQUEST`: a catalog code that
    /// `kronik explain` resolves.
    #[error("BAD_REQUEST: {0}")]
    SecretConfig(String),
    #[error(transparent)]
    Secret(#[from] ApiError),
    /// An erasure's record could not be committed at start
    /// ([`Node::recover_erasures`]).
    #[error("erasure recovery: {0}")]
    Erasure(String),
    /// The node stopped while it started. The failed step reports that stop.
    #[error("UNAVAILABLE: {cause} stopped the node while it started: {0}", cause = match .0 {
        Stop::LostLeadership(_) => "a leadership change",
        Stop::Shutdown(_) => "a shutdown",
        Stop::Failed(_) => "a storage failure",
    })]
    Fatal(Stop),
}

/// A route served by a deployed kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub kind: String,
    pub method: String,
    pub pattern: String,
}

/// The outcome of `deploy`.
#[derive(Debug, Clone, PartialEq)]
pub struct DeployResult {
    pub dry_run: bool,
    /// The kind already runs this exact code; nothing was written.
    pub unchanged: bool,
    pub epoch: u64,
    pub lsn: Lsn,
    pub code_hash: CodeHash,
    pub manifest: pb::Manifest,
    pub warnings: Vec<String>,
}

/// A code switch written as one `Deployment` (promote, rollback).
#[derive(Debug, Clone)]
pub struct CodeSwitch {
    pub kinds: Vec<pb::KindVersion>,
    /// The code each kind must run on main right now, checked under the
    /// deploy lock (a proposal's skipped components and its changed kinds'
    /// code when the proposal was made); an empty hash means the kind must not exist. Else
    /// `PROPOSAL_STALE`.
    pub pinned: Vec<pb::KindVersion>,
    pub cause: pb::DeploymentCause,
    /// The last main LSN a promote verified; it counts the root inputs
    /// after it itself, once it holds the switch gate and the turn-commit
    /// gate. Other causes ignore it.
    pub verified_through_lsn: Lsn,
    pub proposal_id: String,
    pub rollback_of_epoch: u64,
}

struct Kind {
    version: pb::KindVersion,
    program: Arc<Program>,
    hash: CodeHash,
}

type Reply = oneshot::Sender<Result<TurnResult, ApiError>>;

/// The erasure fence held by an erasure (crate::erasure).
pub(crate) struct ErasureFence(#[allow(dead_code)] tokio::sync::OwnedRwLockWriteGuard<()>);

/// A turn that runs, registered with its provenance (crate::erasure).
struct RunningTurn<'a> {
    node: &'a Node,
    id: u64,
}

impl Drop for RunningTurn<'_> {
    fn drop(&mut self) {
        lock(&self.node.running_born).remove(&self.id);
    }
}

struct Job {
    input: pb::Input,
    probe: Option<cluster::CallProbe>,
    causal_key: pb::CausalKey,
    parent_time: u64,
    subject: Option<String>,
    reply: Option<Reply>,
    rerun: Option<Rerun>,
    origin: OperationOrigin,
    /// Where the input's values came from: a value of a subject erased
    /// since then never reaches the guest (crate::erasure).
    born: Born,
}

/// What identifies a queued message or timer within one actor's rebased
/// state. A replayed send can have a different LSN.
#[derive(PartialEq, Eq, Hash)]
enum StateJob<'a> {
    Message(&'a str),
    Timer(u64, u64),
}

impl Job {
    /// Answers for a queued job that this node will not run, as it gave up
    /// the shard: a first run has not begun (#1427).
    fn refuse(self) {
        if let (Some(reply), None) = (self.reply, self.rerun) {
            let _ = reply.send(Err(not_begun()));
        }
    }

    /// The callee turn of a `call` whose caller still waits for it: it runs
    /// while the turn gate drains so that the calling turn can finish (ADR
    /// 0018). One whose caller gave up waits for the drain to end.
    fn is_call(&self) -> bool {
        matches!(&self.input.kind, Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Call as i32)
            && self.reply.as_ref().is_some_and(|r| !r.is_closed())
    }

    /// A resend of a dead letter: the dead letter's LSN.
    fn resend_of(&self) -> Option<Lsn> {
        match &self.input.kind {
            Some(pb::input::Kind::Message(m))
                if m.source == pb::MessageSource::DeadLetterResend as i32 =>
            {
                TurnId::parse(&m.resend_of).map(|t| t.lsn)
            }
            Some(pb::input::Kind::Connection(c)) if !c.resend_of.is_empty() => {
                TurnId::parse(&c.resend_of).map(|t| t.lsn)
            }
            _ => None,
        }
    }
}

enum Queued {
    Mailbox(String),
    Timer(u64, u64),
    Ready(Box<Job>),
}

impl Queued {
    fn ready(&self) -> Option<&Job> {
        match self {
            Self::Ready(job) => Some(job),
            Self::Mailbox(_) | Self::Timer(..) => None,
        }
    }

    fn refuse(self) {
        if let Self::Ready(job) = self {
            job.refuse();
        }
    }

    /// A message from the mailbox or a timer: replaced by the rebased
    /// mailbox and timers at a rebase switch.
    fn state_job(&self) -> Option<StateJob<'_>> {
        let job = match self {
            Self::Mailbox(id) => return Some(StateJob::Message(id)),
            Self::Timer(id, due) => return Some(StateJob::Timer(*id, *due)),
            Self::Ready(job) => job,
        };
        if job.rerun.is_some() {
            return None;
        }
        match job.input.kind.as_ref()? {
            pb::input::Kind::Message(m)
                if matches!(
                    pb::MessageSource::try_from(m.source),
                    Ok(pb::MessageSource::Actor | pb::MessageSource::Compensation)
                ) =>
            {
                Some(StateJob::Message(&m.message_id))
            }
            pb::input::Kind::Timer(t) => Some(StateJob::Timer(t.timer_id, t.due_ms)),
            _ => None,
        }
    }
}

/// What a job needs to run again unchanged after it met a full blob store,
/// besides its input, which the turn gives back ([`JobProgress::blob_input`]).
struct BlobRetry {
    key: pb::CausalKey,
    subject: Option<String>,
    rerun: Option<Rerun>,
    origin: OperationOrigin,
    born: Born,
}

/// The worker keeps this across attempts of one job, including blob retries.
struct JobProgress<'a> {
    node: &'a Node,
    turn_permit: Option<tokio::sync::SemaphorePermit<'a>>,
    /// Who waits for the job's result, until it is answered.
    reply: Option<Reply>,
    /// The log can have a record of the input: its own turn's guest started,
    /// not only the migration it needs first; the input is recorded as one
    /// that cannot run; or this is a re-run. A turn that waits for room in the
    /// blob store has one only once it wrote its `TurnBegin`.
    may_have_run: bool,
    /// The current turn has a durable `TurnBegin`. On error it is still open.
    begun: bool,
    /// Only a full blob store needs the begin and the last result's LSN
    /// to retry in this process (ADR 0117 §9).
    blob_wait: Option<Box<(pb::TurnBegin, u64)>>,
    /// The job's input, given back by a turn that met a full blob store
    /// before it wrote its `TurnBegin`, so that the retry runs it unchanged
    /// without a copy kept for every job (#2147). A migration that met it
    /// gives back the job's input, not its own.
    blob_input: Option<Box<pb::Input>>,
}

impl JobProgress<'_> {
    /// Keeps what the retry of a turn that met a full blob store runs:
    /// its `TurnBegin` once written, else the input it holds.
    fn stash_blob_wait(&mut self, mut begin: pb::TurnBegin, last_result_lsn: u64) {
        self.may_have_run &= self.begun;
        if self.begun {
            self.blob_wait = Some(Box::new((begin, last_result_lsn)));
        } else {
            self.blob_input = begin.input.take().map(Box::new);
        }
    }

    /// The node stopped before the input's turn began, so it never runs here,
    /// whichever check or wait found that (#2029).
    fn never_began(&self) -> bool {
        !self.may_have_run && self.node.gave_up_shard()
    }

    fn answer(&mut self, mut result: Result<TurnResult, ApiError>) {
        if result.is_err() && self.never_began() {
            result = Err(not_begun());
        }
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(result);
        }
    }
}

/// A member that gives up the shard drops its node's workers at their next await.
impl Drop for JobProgress<'_> {
    fn drop(&mut self) {
        if self.never_began() {
            self.answer(Err(not_begun()));
        }
    }
}

/// A `TurnBegin` without a turn record, re-run at startup.
#[derive(Clone)]
struct Rerun {
    begin: pb::TurnBegin,
    recorded: Vec<pb::EffectRecord>,
}

#[derive(Clone, Copy)]
enum ActorHold {
    Restart,
    /// No TurnBegin: a rebase replaces the blocked message or timer.
    Delivery,
}

#[derive(Default)]
struct Slot {
    queue: VecDeque<Queued>,
    running: bool,
    /// A job ended without a terminal record. Later inputs stay queued (#1235).
    held: Option<ActorHold>,
}

/// A turn result several callers can wait for (ingress dedup).
#[derive(Default)]
pub struct Waiter {
    result: Mutex<Option<Result<TurnResult, ApiError>>>,
    notify: Notify,
}

impl Waiter {
    fn complete(&self, r: Result<TurnResult, ApiError>) {
        *lock(&self.result) = Some(r);
        self.notify.notify_waiters();
    }

    pub async fn wait(&self) -> Result<TurnResult, ApiError> {
        loop {
            let notified = self.notify.notified();
            if let Some(r) = lock(&self.result).clone() {
                return r;
            }
            notified.await;
        }
    }
}

/// What the gateway adds to an HTTP root input (M25 §6.2, §6.3).
#[derive(Default)]
pub struct IngressExtras {
    /// The request's version-3 hash, for an inline body: it matches a row
    /// saved before version 4 during its TTL, and is never recorded.
    pub legacy_hash: Option<Vec<u8>>,
    /// The upload lease of a spooled body: it keeps the blob until the
    /// turn's result arrives, when its record is applied; a join or a saved
    /// answer ends it at once and the blob is loose.
    pub upload: Option<kronik_blob::Lease>,
    /// The body was only hashed, not kept (an idempotent retry, §6.2): the
    /// request may join its turn or get the saved answer, never start one.
    pub body_withheld: bool,
}

/// How the gateway reads a request body for a kind (M25 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyPolicy {
    /// Into memory, up to the gateway's `max_body`.
    Inline,
    /// The kind's code reads blobs and the node has a blob store: a body
    /// above `threshold` bytes becomes a blob, up to `upload_bytes`.
    Blobs { threshold: u64, upload_bytes: u64 },
}

/// How an ingress request with an `Idempotency-Key` was admitted.
pub enum Ingress {
    /// A new root input; wait for its turn.
    Started(Arc<Waiter>),
    /// The same request is running; wait for it.
    Joined(Arc<Waiter>),
    /// The request committed before; this is its saved result.
    Done(Box<TurnResult>),
}

struct Inflight {
    request_hash: Vec<u8>,
    waiter: Arc<Waiter>,
}

/// How long a start waits to fix state.db for a resealed segment
/// ([`Node::finish_reseal_fixes`]) before it goes on without.
const RESEAL_FIX_AT_START: Duration = Duration::from_secs(60);

/// Set once when the log writer or the applier fails; the daemon must exit
/// and recover on restart. A [`Stop::LostLeadership`] is the end of the
/// leadership of the node's replicated log (M16), and a [`Stop::Shutdown`]
/// the end of its writer's task, neither a storage failure.
struct Fatal {
    msg: Mutex<Option<Stop>>,
    notify: Notify,
    publication: Arc<Mutex<()>>,
    lifecycle: Arc<crate::native_execution::Lifecycle>,
    writer: Arc<kronik_log::NativeWriterState>,
}

impl Fatal {
    fn new(
        publication: Arc<Mutex<()>>,
        lifecycle: Arc<crate::native_execution::Lifecycle>,
        writer: Arc<kronik_log::NativeWriterState>,
    ) -> Self {
        Self {
            msg: Mutex::new(None),
            notify: Notify::new(),
            publication,
            lifecycle,
            writer,
        }
    }

    /// Stores the reason before it ends the node's lifetime, so that whoever
    /// finds the lifetime over can tell why (#2029): its lock is released
    /// first, as their wakers read it. Only the first reason is logged, by
    /// its class; what fails once the node stopped follows from it (#2448).
    fn set(&self, msg: impl Into<Stop>) {
        let msg = msg.into();
        let first = {
            let _publication = lock(&self.publication);
            let first = {
                let mut set = lock(&self.msg);
                let stop = self.writer.stop().unwrap_or(&msg).clone();
                set.is_none().then(|| set.insert(stop).clone())
            };
            self.lifecycle.stop_under_publication();
            first
        };
        match first {
            // A replicated log's leadership went (M16): the member stops
            // this node and follows; not a storage failure.
            Some(Stop::LostLeadership(reason)) => {
                tracing::info!(%reason, "the node stops: its log's leadership went");
            }
            Some(Stop::Shutdown(reason)) => {
                tracing::info!(%reason, "the node stops: its log writer was shut down");
            }
            Some(Stop::Failed(error)) => {
                tracing::error!(%error, "fatal storage failure; the daemon must restart");
            }
            None => tracing::debug!(error = %msg, "the node had stopped already"),
        }
        self.notify.notify_waiters();
    }

    /// Why the node stopped. A log writer that closed ends the node's
    /// lifetime before its reason gets here.
    fn stop(&self) -> Option<Stop> {
        let set = lock(&self.msg).clone();
        set.or_else(|| self.writer.stop().cloned())
    }

    fn get(&self) -> Option<String> {
        self.stop().map(|stop| stop.to_string())
    }

    async fn wait(&self) -> String {
        loop {
            let notified = self.notify.notified();
            if let Some(m) = self.get() {
                return m;
            }
            notified.await;
        }
    }
}

/// Simulation hooks: observations the DST invariants need.
#[derive(Default)]
pub struct Probe {
    /// Turns executed (each run of `handle`, including migrations).
    pub turns_run: AtomicU64,
}

#[derive(Clone)]
pub(crate) enum OperationOrigin {
    Internal,
    Request(AuthLease),
}

impl OperationOrigin {
    fn check(&self) -> Result<(), ApiError> {
        match self {
            Self::Internal => Ok(()),
            Self::Request(authority) => authority.check(),
        }
    }
}

/// Puts the new image of a closed segment that a privacy reseal rewrote
/// beside it in place ([`kronik_log::PreparedRewrite::install`]), and
/// returns what that did. `start` and `through` are that segment's first
/// and last LSN. A follower stores the envelopes it is sent, so the group
/// that sends this log first makes sure none of the old image is on its way
/// (#1414).
pub type ReplaceSegment = Arc<
    dyn Fn(
            Lsn,
            Lsn,
            kronik_log::PreparedRewrite,
        ) -> kronik_core::env::BoxFuture<
            'static,
            Result<kronik_log::SegmentRewrite, kronik_log::LogError>,
        > + Send
        + Sync,
>;

pub struct Node {
    pub(crate) env: Env,
    pub(crate) cfg: NodeConfig,
    log: Log,
    native_execution: Arc<crate::native_execution::NativeExecution>,
    native_recovery: AuthLease,
    reader: LogReader,
    store: Arc<Store>,
    code: Arc<CodeStore>,
    clock: LogicalClock,
    kinds: Mutex<BTreeMap<String, Arc<Kind>>>,
    epoch: Arc<AtomicU64>,
    actors: Mutex<HashMap<ActorRef, Slot>>,
    /// Turn permits: the node's own, or its cluster member's, which all its
    /// nodes share with the one engine they run on.
    permits: Arc<Semaphore>,
    inflight: Mutex<HashMap<(ActorRef, String), Inflight>>,
    resending: Mutex<HashSet<Lsn>>,
    /// Serializes configuration changes; first in the lock order (ADR 0013,
    /// crate::gate). Shared so a rebase switch's drain can hold it.
    pub(crate) deploy_lock: Arc<tokio::sync::Mutex<()>>,
    /// Where turns start: the switch gate and the drain (crate::gate).
    pub(crate) gate: crate::gate::TurnGate,
    pub(crate) snapshot_lock: Arc<tokio::sync::Mutex<()>>,
    integrity_lock: tokio::sync::Mutex<()>,
    /// File position of the applied head, so export does not walk to find it.
    pub(crate) applied_cut: Arc<records::AppliedCut>,
    export_directory: tokio::sync::OnceCell<Arc<source_gc::ExportDirectory>>,
    export_segments: tokio::sync::Mutex<records::ExportSegments>,
    event_offsets: Arc<Mutex<records::EventOffsets>>,
    group_commit_window: Duration,
    fatal: Arc<Fatal>,
    /// Free bytes on the log's file system, refreshed every second while
    /// `[log] disk_reserve` is set or retention runs, whose audit hold gives
    /// way on it even without a reserve (review M4); `u64::MAX` until the
    /// first reading.
    disk_free: AtomicU64,
    config: Mutex<ConfigHistory>,
    pub(crate) secrets: Option<Arc<SecretStore>>,
    pub(crate) secret_runtime: Option<Arc<crate::secrets::SecretRuntime>>,
    /// The output matcher of the inventory shard 0's API last sent with a
    /// read of this shard ([`Node::sent_scrubber`]).
    pub(crate) sent_scrubber: crate::scrub::SentScrubber,
    effect_slots: Arc<Semaphore>,
    key_source: Option<Arc<kronik_privacy::key_source::KeySource>>,
    publication: Arc<Mutex<()>>,
    lifecycle: Arc<crate::native_execution::Lifecycle>,
    /// Follows the latest `PrivacyMode` record (set at start and by
    /// `set_privacy_mode`).
    pub(crate) sealer: Arc<Sealer>,
    /// The erasures queued work may predate (crate::erasure).
    pub(crate) erasure_marks: Mutex<crate::erasure::Marks>,
    /// The erasure fence (crate::erasure): sealing a turn's record and
    /// appending it take it shared; an erasure takes it exclusively from
    /// before its keys go until its record is applied.
    pub(crate) erase_lock: Arc<tokio::sync::RwLock<()>>,
    /// The provenance of every turn that runs (crate::erasure): an erasure
    /// stays pending while a turn that may hold its subject's values runs.
    running_born: Mutex<HashMap<u64, u64>>,
    next_running: AtomicU64,
    /// The keystore revision a majority of shard 0's members have, and the
    /// LSN of the entry they have it by ([`Node::settle_keys`]).
    pub(crate) keys_settled: tokio::sync::Mutex<Option<(u64, Lsn)>>,
    /// The blob store (M25), when the node runs with blobs.
    pub(crate) blobs: Option<Arc<kronik_blob::BlobStore>>,
    /// The blob collector's state (M26 §6).
    pub(crate) blob_gc: crate::blob_gc::GcState,
    /// Effect-result LSN a re-run fsynced before `Unavailable` or
    /// `SecretUnavailable`, so the next attempt waits for it before
    /// `open_effects` (#1241). Dropped when that retry ends.
    unavailable_result_lsn: Mutex<HashMap<String, u64>>,
    /// The sandboxes behind `foreign://` (docs/design/m7-foreign.md).
    pub(crate) foreign: Option<Arc<dyn kronik_effects::foreign::ForeignHost>>,
    pub(crate) rates: RateLimiter,
    wheel: Mutex<Wheel>,
    wheel_notify: Arc<Notify>,
    /// The shadow of the rebase being promoted (ADR 0017), shared with the
    /// applier.
    pub(crate) rebase: crate::rebase::RebaseCtx,
    pub probe: Probe,
    /// The audit export's floor under retention (ADR 0084).
    retention_hold: crate::snapshots::RetentionHold,
    /// The shipper's floor under retention (ADR 0084).
    ship_hold: Arc<crate::snapshots::RetentionHold>,
    /// What the last retention pass kept for an open turn.
    pub(crate) retention_pin: Mutex<crate::snapshots::PinState>,
    /// The live WebSocket and SSE connections of this node (M24).
    pub(crate) hub: Arc<crate::connections::Hub>,
    /// The way to the gateway's hub, which holds the connections of this
    /// node's actors, on a shard above 0 (M16).
    edge: Option<Arc<crate::connections::remote::Edge>>,
    /// Connections with a host close queued after a lost connection or an
    /// unrecorded close.
    closing: Mutex<HashSet<String>>,
    /// Messages on their way to other shards (M16).
    outboxes: cluster::Outboxes,
    /// A cluster rebase excludes delivery admission and receipt commits.
    pub(crate) delivery_gate: Arc<tokio::sync::RwLock<()>>,
    /// How often retention compacted the index rows (`db.compact`).
    pub(crate) db_compactions: std::sync::atomic::AtomicU64,
    me: Weak<Node>,
    /// Set when this node leads a cluster shard: puts a closed segment a
    /// reseal rewrote in place through that group.
    segment_rewritten: Mutex<Option<ReplaceSegment>>,
    /// How many closed segments a reseal rewrote in place since start.
    segments_rewritten: AtomicU64,
}

impl Node {
    /// Tells this node how to put a closed segment a reseal rewrote in
    /// place: through the group of the shard it leads. A node that does
    /// not lead a shard installs it.
    pub fn on_segment_rewritten(&self, hook: ReplaceSegment) {
        *lock(&self.segment_rewritten) = Some(hook);
    }

    pub(crate) async fn replace_segment(
        &self,
        start: Lsn,
        through: Lsn,
        prepared: kronik_log::PreparedRewrite,
    ) -> Result<kronik_log::SegmentRewrite, kronik_log::LogError> {
        let hook = lock(&self.segment_rewritten).clone();
        let rewritten = match hook {
            Some(hook) => hook(start, through, prepared).await?,
            None => prepared.install()?,
        };
        self.segments_rewritten.fetch_add(1, Ordering::Release);
        Ok(rewritten)
    }
}

/// Segments in flight: decoding a segment (and preparing its catch-up rows)
/// costs more than applying it, so every core decodes, unless the
/// configuration fixes the number ([`NodeConfig::startup_decode_width`]).
fn decode_ahead(config: &NodeConfig) -> usize {
    config.startup_decode_width.map_or_else(
        || {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(2, 6)
        },
        |width| width.max(1),
    )
}

/// One segment, ready to apply.
enum Decoded {
    /// A bulk replay's rows of a segment of simple turns, built where the
    /// segment was decoded, dropping each record right away: a small, warm
    /// heap and no records freed on the apply thread.
    Rows(Box<kronik_store::CatchupRows>),
    Records(Vec<Committed>),
}

/// Applies `(applied, upto]`. A gap of `bulk_replay_min` records or more
/// drops scattered indexes (rebuilding them costs more than maintaining
/// them below it), applies `startup_apply_batch` records per transaction
/// (startup only needs atomicity: the log is the truth), and decodes the
/// next segments while one applies.
async fn replay_unapplied(
    env: &Env,
    rebase: &crate::rebase::RebaseCtx,
    store: &Store,
    applied: Lsn,
    upto: Lsn,
    config: &NodeConfig,
) -> Result<(), StartError> {
    let bulk = upto.saturating_sub(applied) >= config.bulk_replay_min;
    if bulk {
        store.begin_bulk_replay()?;
    }
    let batch_cap = if bulk {
        config.startup_apply_batch
    } else {
        config.apply_batch
    };
    let shape = ReplayShape {
        bulk,
        batch_cap,
        width: decode_ahead(config),
    };
    let result = replay_segments(env, rebase, store, applied + 1, upto, shape).await;
    match result {
        // Journaling was off: the file may hold part of a failed batch. Its
        // marker stays, so the next start rebuilds it.
        Err(e) if bulk => {
            if let Err(abort) = store.abort_bulk_replay() {
                tracing::warn!(error = %abort, "ending the failed bulk replay");
            }
            Err(e)
        }
        Err(e) => Err(e),
        Ok(()) if bulk => Ok(store.end_bulk_replay()?),
        Ok(()) => Ok(()),
    }
}

/// How a startup replay applies and decodes: in bulk or not, the records per
/// transaction, and the segments decoded ahead.
#[derive(Clone, Copy)]
struct ReplayShape {
    bulk: bool,
    batch_cap: usize,
    width: usize,
}

async fn replay_segments(
    env: &Env,
    rebase: &crate::rebase::RebaseCtx,
    store: &Store,
    from: Lsn,
    upto: Lsn,
    shape: ReplayShape,
) -> Result<(), StartError> {
    let ReplayShape {
        bulk,
        batch_cap,
        width,
    } = shape;
    let reader = &rebase.reader;
    let starts = reader.starts().await?;
    let mut segs = Vec::new();
    for (i, &start) in starts.iter().enumerate() {
        if starts.get(i + 1).is_some_and(|n| *n <= from) {
            continue;
        }
        if start > upto {
            break;
        }
        segs.push((start, i + 1 == starts.len()));
    }
    // `state.db` skips what it has; `from` can be lower for an actor
    // database that is behind.
    let applied = store.applied.get();
    let branch = reader.branch().to_owned();
    let mut inflight = VecDeque::new();
    let mut next = 0usize;
    let spawn = |idx: usize| {
        let (start, allow_tail) = segs[idx];
        let reader = reader.clone();
        let branch = branch.clone();
        let env_b = env.clone();
        env.spawn("startup-decode", async move {
            let image = reader.read_image(start).await?;
            env_b
                .blocking(
                    "startup-decode",
                    move || -> Result<(Lsn, Decoded), StartError> {
                        let decode = |image: &[u8]| {
                            kronik_log::decode_segment_image(
                                image, &branch, start, from, upto, allow_tail,
                            )
                        };
                        if !bulk {
                            let segment = decode(&image)?;
                            return Ok((segment.next_lsn, Decoded::Records(segment.records)));
                        }
                        // Each record is dropped as soon as it is added: the
                        // heap stays small and warm.
                        let mut rows = Some(kronik_store::CatchupRows::new(applied));
                        let next_lsn = kronik_log::scan_segment_image(
                            &image,
                            &branch,
                            start,
                            from,
                            upto,
                            allow_tail,
                            |mut c| {
                                if let Some(r) = &mut rows
                                    && !r.push_log(&mut c)?
                                {
                                    rows = None;
                                }
                                Ok::<_, StartError>(())
                            },
                        )?;
                        match rows {
                            Some(rows) => Ok((next_lsn, Decoded::Rows(Box::new(rows)))),
                            // Not all simple turns: the records themselves.
                            None => {
                                let segment = decode(&image)?;
                                Ok((segment.next_lsn, Decoded::Records(segment.records)))
                            }
                        }
                    },
                )
                .await
                .unwrap_or_else(|| Err(LogError::Stopped("segment decode dropped".into()).into()))
        })
    };
    while inflight.len() < width && next < segs.len() {
        inflight.push_back(spawn(next));
        next += 1;
    }
    let mut expected: Option<Lsn> = None;
    let mut done = 0usize;
    while let Some(handle) = inflight.pop_front() {
        if next < segs.len() {
            inflight.push_back(spawn(next));
            next += 1;
        }
        let (start, _) = segs[done];
        done += 1;
        let (next_lsn, decoded) = handle
            .await
            .ok_or_else(|| StartError::Log(LogError::Stopped("segment decode dropped".into())))??;
        if let Some(exp) = expected
            && exp != start
        {
            return Err(StartError::Corrupt(format!(
                "segment {start} starts at lsn {start}, expected {exp}"
            )));
        }
        expected = Some(next_lsn);
        match decoded {
            Decoded::Rows(rows) => store.apply_catchup(*rows)?,
            Decoded::Records(mut records) => {
                for batch in records.chunks_mut(batch_cap) {
                    rebase.apply(store, batch).await?;
                }
            }
        }
    }
    Ok(())
}

struct NativeStartupGuard(Option<Arc<Node>>);

impl Drop for NativeStartupGuard {
    fn drop(&mut self) {
        if let Some(node) = &self.0
            && let Err(error) = node.stop_native_execution()
        {
            if node.lost_leadership() {
                tracing::debug!(error = %error.message, "native startup ended with leadership");
            } else {
                tracing::error!(error = %error.message, "stopping unfinished native startup failed");
            }
        }
    }
}

impl Node {
    /// Opens the log (truncating a torn tail), applies every durable record
    /// the store has not applied, loads the deployed code and re-queues
    /// undelivered messages.
    pub async fn start(parts: NodeParts) -> Result<Arc<Node>, StartError> {
        let NodeParts {
            env,
            config,
            log: mut log_cfg,
            store,
            code,
            secrets,
            sealer,
            key_source,
            ownership,
            blobs,
        } = parts;
        let publication = Arc::new(Mutex::new(()));
        let lifecycle = Arc::new(crate::native_execution::Lifecycle::new(ownership));
        let secret_runtime = Self::start_secret_runtime(
            &env,
            &config.secret_settings,
            secrets.as_ref(),
            key_source.as_ref(),
            &publication,
            &lifecycle,
        )
        .await?;
        let sealer = sealer.unwrap_or_else(|| Arc::new(Sealer::plain()));
        // Log replay opens sealed SQL changesets and ingress headers.
        store.set_sealer(sealer.clone());
        let (committed_tx, committed_rx) = mpsc::unbounded_channel();
        let (fatal_tx, fatal_rx) = oneshot::channel();
        let log_dir = log_cfg.dir.clone();
        let space_dir = log_dir.clone();
        let group_commit_window = log_cfg.group_commit_window;
        // What state.db applied was fsynced and acknowledged: the log must
        // never cut it off as a torn tail (#26).
        log_cfg.acknowledged_through = store.applied.get();
        let (log, opened) = Log::open(&env, log_cfg, committed_tx, fatal_tx).await?;
        let writer = log.bind_native_execution(publication.clone(), lifecycle.ownership())?;
        // The opened log's first LSN, not the config default: after compaction
        // the retained start is later than 1, and a source must not treat that
        // gap as a missing prefix (#160).
        let native_execution = crate::native_execution::NativeExecution::new(
            publication.clone(),
            lifecycle.clone(),
            writer.clone(),
            opened.first_lsn,
        );
        let native_recovery = native_execution
            .recovery_authority()
            .map_err(|error| StartError::Corrupt(error.to_string()))?;
        if opened.truncated_bytes > 0 {
            tracing::warn!(
                bytes = opened.truncated_bytes,
                "truncated a torn tail of the active log segment"
            );
        }
        let reader = LogReader::new(env.clone(), log_dir, config.branch.clone()).with_writer(&log);
        let applied = store.applied.get();
        let last = opened.next_lsn - 1;
        if applied > last {
            return Err(StartError::Corrupt(format!(
                "state.db has applied lsn {applied}, but the log ends at {last}: the log lost \
                 records that were acknowledged (for example, a release before 0.5 cut a \
                 record over 128 MiB off at its start as if it were a torn tail). Keep the \
                 data directory and do not delete segments; a shipped copy of the log may \
                 still hold them: kronik restore --from <url> into a new data directory"
            )));
        }
        let rebase = crate::rebase::RebaseCtx::new(
            reader.clone(),
            config
                .storage
                .as_ref()
                .map(|s| crate::snapshots::snapshots_dir(&s.data_dir, &config.branch)),
        );
        let from = store.replay_from()?;
        if from < last && from + 1 < opened.first_lsn {
            return Err(StartError::Corrupt(format!(
                "state is at lsn {from}, but the log starts at {} (compacted); install a \
                 snapshot that reaches it or restore one",
                opened.first_lsn
            )));
        }
        store.index_plain_log(&reader, opened.first_lsn).await?;
        if from < last {
            tracing::info!(from = from + 1, to = last, "replaying the log");
            replay_unapplied(&env, &rebase, &store, from, last, &config).await?;
            store.recover_sql_erasures()?;
        }
        if store.applied.get() != last {
            return Err(StartError::Corrupt(format!(
                "replay ended at lsn {}, the log ends at {last}",
                store.applied.get()
            )));
        }
        // Retention deleted the saved responses past `[gateway]
        // idempotency_ttl` without a record, and a replay inserts them and
        // their pins again: they go before the node serves (#1563).
        if let Err(e) = store
            .db()
            .expire_ingress(config.ingress_ttl.as_millis() as u64)
        {
            tracing::warn!(error = %e, "deleting the saved responses past the TTL failed");
        }
        if let Err(e) = store.db().expire_orphans(opened.first_lsn) {
            tracing::warn!(error = %e, "deleting the orphans resolved before the log failed");
        }
        // Data written by another engine needs a passing `kronik upgrade
        // check` first (docs/design/m6-storage.md §7).
        let upgrade = Self::upgrade_at_start(&env, &config, &store, &reader).await?;
        if upgrade.is_some() {
            // Another engine served this data last; it may have written rows
            // the subject indexes do not have, which an erasure would miss.
            store.refill_subject_indexes()?;
        }

        let mut remote_mailboxes = BTreeSet::new();
        let mut pending = 0usize;
        let (hwm, epoch, kind_rows, mailbox, config_records, open_turns, erasures) = {
            let db = store.db();
            (
                db.time_hwm()?,
                db.config_epoch()?,
                db.kinds()?,
                db.mailbox_entries(|to| {
                    pending += 1;
                    local_mailbox(&config, to, &mut remote_mailboxes)
                })?,
                db.config_history()?,
                db.open_turns()?,
                db.erasure_records()?,
            )
        };
        // Erasures that the replay above applied count until the state is
        // durable, which it is at no known time.
        let replayed = erasures.iter().any(|(_, _, lsn, _)| *lsn > from);
        crate::snapshots::settle_mark(&config, replayed)?;
        // Counts of starts whose `UNAVAILABLE` re-run was given up on are
        // bookkeeping, not state: only an open turn can use one, and a turn
        // this start removes may leave the last count behind.
        store.db().clear_stale_rerun_unavailable(&config.branch)?;
        // Erasures the keystore made but the log has no record of yet (a stop
        // between the two steps; recover_erasures commits the record below):
        // until then, every value of the subject that was read back predates
        // its erasure (crate::erasure).
        let erasure_marks = Self::erasure_marks_at_start(&sealer, erasures)?;
        let mut history = ConfigHistory::default().with_sql_default(config.sql_bytes_per_actor);
        for (_, r) in config_records {
            history.push(r);
        }
        let mut reruns = Vec::new();
        for t in open_turns {
            // Retention keeps the segment of an open turn's TurnBegin (#35);
            // a directory an older release compacted may lack it.
            let c = reader.read_at(t.pos).await.map_err(|e| match e {
                LogError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
                    StartError::Corrupt(format!(
                        "the open turn {} of {} began at lsn {} in log segment {}, which is \
                         gone (retention of a release before 0.5 deleted it), so it cannot run \
                         again. Keep the data directory; restore a snapshot taken after the turn \
                         ended, or a copy of that segment",
                        t.execution_id, t.actor, t.lsn, t.pos.segment
                    ))
                }
                other => StartError::Log(other),
            })?;
            let Record::TurnBegin(begin) = c.record else {
                return Err(StartError::Corrupt(format!(
                    "open turn {} does not point at a TurnBegin",
                    t.execution_id
                )));
            };
            let recorded = store.db().open_effects(&t.execution_id)?;
            reruns.push((t.actor, begin, recorded, t.lsn));
        }
        // Mutation testing of the DST harness only (ADR 0004 §7).
        match config.mutation {
            Some(Mutation::NoRerun) => reruns.clear(),
            Some(Mutation::HashMapRerunOrder) => {
                let unordered: HashMap<String, _> = reruns
                    .into_iter()
                    .map(|r| (r.1.execution_id.clone(), r))
                    .collect();
                reruns = unordered.into_values().collect();
            }
            _ => {}
        }
        let mut kinds = BTreeMap::new();
        for row in kind_rows {
            let hash = CodeHash::from_slice(&row.version.code_hash)
                .ok_or_else(|| StartError::Corrupt("kind with a bad code hash".into()))?;
            let program = code.get(&hash)?;
            kinds.insert(
                row.version.kind.clone(),
                Arc::new(Kind {
                    version: row.version,
                    program,
                    hash,
                }),
            );
        }

        // The first reading before any work is admitted; then every second.
        let measure = config.disk_reserve > 0
            || config.storage.is_some()
            || config.blobs.as_ref().is_some_and(|b| b.disk_reserve > 0);
        if let Some(store) = &blobs
            && let Err(e) = store.refresh_free().await
        {
            tracing::warn!(error = %e, "reading the blob store's free disk space failed");
        }
        let disk_free = if measure {
            env.fs
                .available(space_dir.clone())
                .await
                .unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };
        let fatal = Arc::new(Fatal::new(publication.clone(), lifecycle.clone(), writer));
        let applied_cut = Arc::new(records::AppliedCut::default());
        if last > 0 {
            match opened.last_record {
                Some((lsn, pos)) if lsn == last => applied_cut.publish(lsn, pos),
                other => tracing::warn!(
                    last,
                    found = other.map(|(lsn, _)| lsn),
                    "applied head position was not in the opened log"
                ),
            }
        }
        let outboxes = cluster::Outboxes::new(store.db().rebase_epoch()?);
        let node = Arc::new_cyclic(|me| Node {
            permits: match &config.cluster {
                Some(c) => c.permits.clone(),
                None => Arc::new(Semaphore::new(config.concurrency.max(1))),
            },
            clock: LogicalClock::new(hwm),
            env: env.clone(),
            log,
            native_execution: native_execution.clone(),
            native_recovery,
            reader,
            store: store.clone(),
            code,
            kinds: Mutex::new(kinds),
            epoch: Arc::new(AtomicU64::new(epoch)),
            actors: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            resending: Mutex::new(HashSet::new()),
            deploy_lock: Arc::new(tokio::sync::Mutex::new(())),
            gate: crate::gate::TurnGate::default(),
            snapshot_lock: Arc::new(tokio::sync::Mutex::new(())),
            integrity_lock: tokio::sync::Mutex::new(()),
            applied_cut: applied_cut.clone(),
            export_directory: Default::default(),
            export_segments: Default::default(),
            event_offsets: Arc::default(),
            group_commit_window,
            fatal: fatal.clone(),
            disk_free: AtomicU64::new(disk_free),
            config: Mutex::new(history),
            secrets,
            secret_runtime,
            sent_scrubber: Default::default(),
            effect_slots: Arc::new(Semaphore::new(64)),
            key_source,
            publication,
            lifecycle,
            sealer: sealer.clone(),
            erasure_marks: Mutex::new(erasure_marks),
            erase_lock: Arc::new(tokio::sync::RwLock::new(())),
            running_born: Mutex::new(HashMap::new()),
            next_running: AtomicU64::new(0),
            keys_settled: tokio::sync::Mutex::new(None),
            blobs,
            blob_gc: Default::default(),
            unavailable_result_lsn: Mutex::new(HashMap::new()),
            rates: RateLimiter::starting_full(env.clock.monotonic()),
            wheel: Mutex::new(Wheel::default()),
            wheel_notify: Arc::new(Notify::new()),
            rebase: rebase.clone(),
            probe: Probe::default(),
            retention_hold: Default::default(),
            ship_hold: Default::default(),
            retention_pin: Default::default(),
            db_compactions: Default::default(),
            hub: crate::connections::Hub::new(env.clone(), config.connections.clone()),
            edge: cluster::edge(&config),
            closing: Mutex::default(),
            outboxes,
            delivery_gate: Arc::default(),
            me: me.clone(),
            segment_rewritten: Mutex::new(None),
            segments_rewritten: AtomicU64::new(0),
            foreign: config.foreign.0.clone(),
            cfg: config,
        });
        node.recover_rebase_fence()
            .map_err(|e| StartError::Corrupt(e.to_string()))?;
        native_execution
            .bind_node(Arc::downgrade(&node))
            .map_err(|error| StartError::Corrupt(error.to_string()))?;
        node.hub.bind(Arc::downgrade(&node), last);
        if let Some(blobs) = &node.blobs {
            let me = Arc::downgrade(&node);
            blobs.guard_erasures(Arc::new(move |subject: &str, version: u32| {
                me.upgrade().is_some_and(|n| {
                    lock(&n.erasure_marks)
                        .erased_through(subject)
                        .is_some_and(|through| version <= through)
                })
            }));
        }
        let mut startup = NativeStartupGuard(Some(node.clone()));
        if let Some(runtime) = &node.secret_runtime {
            runtime
                .bind_native_current_execution(
                    &native_execution,
                    &node.store,
                    &node.reader,
                    node.epoch(),
                )
                .await
                .map_err(|error| node.start_failure(StartError::Corrupt(error.to_string())))?;
            let _publication = lock(&node.publication);
            runtime.publish_native_current_config_under_publication(node.epoch());
        }
        #[cfg(test)]
        native::observe_startup(&node);
        node.sealer
            .set_on(node.privacy_mode().0 == pb::PrivacyState::On);
        let f = fatal.clone();
        env.spawn("log-fatal", async move {
            if let Ok(msg) = fatal_rx.await {
                f.set(msg);
            }
        });
        env.spawn(
            "applier",
            applier(
                store,
                node.rebase.clone(),
                committed_rx,
                node.cfg.apply_batch,
                fatal,
                node.secret_runtime.clone(),
                node.cfg
                    .test_hold
                    .clone()
                    .map(|hold| (hold, node.env.fs.clone())),
                node.applied_cut.clone(),
                env.clock.clone(),
            ),
        );
        if let Some(u) = upgrade {
            tracing::info!(
                from = %u.from_engine_version,
                to = %u.to_engine_version,
                checked_through_lsn = u.checked_through_lsn,
                "engine upgrade"
            );
            node.commit(Record::EngineUpgrade(u)).await.map_err(|e| {
                node.start_failure(StartError::Corrupt(format!(
                    "recording the engine upgrade: {}",
                    e.message
                )))
            })?;
        }
        // A subject whose keys were erased by a run that stopped before the
        // Erasure record (docs/design/m8-privacy.md §6.1).
        node.recover_erasures()
            .await
            .map_err(|e| node.start_failure(StartError::Erasure(e.message)))?;
        // A reseal that stopped between renaming a segment's resealed image
        // into place and fixing state.db for it (docs/design/m8-privacy.md
        // §8). A failure leaves its journal entry: `privacy status` reports
        // the reseal pending, and the next pass tries again.
        // Only a node with a privacy keystore can have resealed (sealing needs
        // its keys); its mode may be off again since, so it is not asked. A
        // simulated node has none, and does no file system operation here.
        // Bounded: the closed segments are applied already at this point, and
        // a start must never hang on the fix (an applier that died without a
        // fatal state would never get there).
        node.fix_reseals_at_start().await;
        // The files of erased blobs that a stop left behind (M26 §9.3).
        node.delete_erased_blobs_logged().await;
        // And the files of erased subjects that no record references, which
        // a stop may have left: the collector's first pass (M26 §9.3).
        node.wake_for_loose_erasures().await;
        node.erasure_snapshot_at_start()
            .await
            .map_err(|e| node.start_failure(StartError::Erasure(e.message)))?;
        node.initialize_secret_versions(last == 0, node.native_recovery.clone())
            .await
            .map_err(|e| node.start_failure(e.into()))?;
        node.start_secret_refresh(node.native_recovery.clone());
        // For the shipper, after the records the start appends itself: a
        // file of the data directory, written through the node's file
        // system. Shard 0's node has the keystore.
        if let Some(storage) = node.cfg.storage.as_ref().filter(|_| node.cfg.shard == 0) {
            crate::reseal::publish_keystore_retention(
                &node.env,
                &storage.data_dir,
                node.cfg.keystore_backup_retention.as_millis() as u64,
            )
            .await;
        }
        // Physical ACTIVE precedes Foreign recovery; public readiness is still the final Ok(node).
        native_execution
            .activate()
            .map_err(|error| node.start_failure(StartError::Corrupt(error.to_string())))?;
        // Foreign actors run before open turns are re-run: a re-run may redo
        // a foreign call (docs/design/m7-foreign.md §5).
        node.reconcile_foreign().await;
        kronik_core::authority::Authority::check(native_execution.as_ref())
            .map_err(|error| node.start_failure(StartError::Corrupt(error.to_string())))?;
        // Timed-out calls still waiting for a callee turn that no process
        // will run are closed before any turn runs; a re-run callee turn
        // resolves its call itself (#30).
        let rerun_calls: HashSet<String> = reruns
            .iter()
            .filter_map(|(_, begin, _, _)| {
                match begin.input.as_ref().and_then(|i| i.kind.as_ref()) {
                    Some(pb::input::Kind::Message(m)) => Some(m.message_id.clone()),
                    _ => None,
                }
            })
            .collect();
        node.close_lost_calls(&rerun_calls, &reruns)
            .await
            .map_err(|e| node.start_failure(e))?;
        // Open turns first: each is the delivery of its input, so its mailbox
        // entry is skipped and its ingress key joins the re-run.
        let mut rerun_messages = HashSet::new();
        // Connections whose close input is re-run: the restart closes below
        // skip them, so each still gets exactly one (M24 §4.8).
        let mut rerun_closes = HashSet::new();
        let rerun_count = reruns.len();
        let rerun_gate = node.gate.switch().await;
        for (actor, mut begin, recorded, begun_at) in reruns {
            if let Some(pb::input::Kind::Http(h)) =
                begin.input.as_mut().and_then(|i| i.kind.as_mut())
            {
                // The re-run writes a new TurnRecord, even for an old TurnBegin.
                node.sealer
                    .migrate_ingress_key(h)
                    .map_err(|e| node.start_failure(StartError::Corrupt(e.to_string())))?;
            }
            let input = begin.input.clone().unwrap_or_default();
            let mut reply = None;
            let mut subject = None;
            match &input.kind {
                Some(pb::input::Kind::Message(m)) => {
                    rerun_messages.insert(m.message_id.clone());
                    subject = body_subject(m.msg.as_ref());
                }
                Some(pb::input::Kind::Connection(c)) => {
                    subject = kronik_proto::connection::input_subject(c);
                    if matches!(c.event, Some(pb::connection_input::Event::Close(_))) {
                        rerun_closes.insert(c.connection.clone());
                    }
                }
                Some(pb::input::Kind::Http(h)) => {
                    subject = h.subject().map(str::to_owned);
                    // Even a plain, not yet resealed input must not reclaim
                    // the erased key in the in-flight map.
                    let erased = subject.as_ref().is_some_and(|s| {
                        lock(&node.erasure_marks)
                            .predates(s, Born::Lsn(begun_at))
                            .is_some()
                    });
                    if !erased
                        && let Some(key) = node
                            .sealer
                            .ingress_key(h)
                            .map_err(|e| node.start_failure(StartError::Corrupt(e.to_string())))?
                    {
                        let waiter = Arc::new(Waiter::default());
                        let entry = (actor.clone(), key);
                        lock(&node.inflight).insert(
                            entry.clone(),
                            Inflight {
                                request_hash: h.request_hash.clone(),
                                waiter: waiter.clone(),
                            },
                        );
                        let (tx, rx) = oneshot::channel();
                        reply = Some(tx);
                        node.complete_later(rx, waiter, Some(entry), None, None);
                    }
                }
                _ => {}
            }
            tracing::info!(actor = %actor, execution_id = %begin.execution_id, "re-running an unfinished turn");
            node.enqueue(
                actor,
                Job {
                    input,
                    probe: None,
                    causal_key: begin.causal_key.clone().unwrap_or_default(),
                    parent_time: 0,
                    subject,
                    reply,
                    rerun: Some(Rerun { begin, recorded }),
                    origin: OperationOrigin::Internal,
                    born: Born::Lsn(begun_at),
                },
            );
        }
        drop(rerun_gate);
        #[cfg(test)]
        if let Some(hold) = node.cfg.test_hold_open_connections.clone() {
            hold.park(&node).await;
        }
        // After recovered turns. A snapshot from the top of start would put
        // a reschedule back at the old due, and the fire would be dropped
        // until the next process start (#1243).
        let now = node.timer_now();
        let timers = {
            let mut w = lock(&node.wheel);
            node.store
                .db()
                .scan_timer_deadlines(|actor, id, due_ms| w.add(actor, id, due_ms, now))
        }
        .map_err(|e| node.start_failure(e.into()))?;
        node.start_outboxes(remote_mailboxes);
        let mut overdue = overdue_for_mailbox(&lock(&node.wheel), &mailbox, now.logical_ms);
        for row in mailbox {
            if rerun_messages.contains(&row.message_id) {
                continue;
            }
            // A timer that was due when the message was released fires ahead
            // of it, as in the process that queued both: one held by a blob
            // store give-up stays ahead of the inputs behind it (#1429), and
            // one that came due while the sending turn ran is ahead of that
            // turn's messages, which go out at its commit (#1653). A record
            // from before the release time is ordered by the sent time.
            // Later timers are the timer loop's.
            let due = lock(&node.wheel).take_due_by(&mut overdue, &row.to, row.released_ms);
            for (actor, id, due_ms) in due {
                node.push_local(actor, Queued::Timer(id, due_ms));
            }
            node.enqueue_mailbox(row.to, row.message_id);
        }
        // Every connection still open in state.db lost its socket with the
        // last process: a host close with the reason `restart` (M24 §4.8),
        // after the re-runs and the mailbox and before the gateway takes
        // traffic, so in each actor the old connections close before new
        // ones open. On a shard above 0 the gateway holds them: those it
        // lost close once the node is in step with it (ADR 0180).
        let open_connections = match &node.edge {
            Some(_) => {
                env.spawn(
                    "edge",
                    crate::connections::remote::Edge::run(Arc::downgrade(&node)),
                );
                Vec::new()
            }
            None => node
                .store
                .db()
                .open_connections()
                .map_err(|e| node.start_failure(e.into()))?,
        };
        let restart_closes = open_connections.len();
        for row in open_connections {
            if rerun_closes.contains(&row.id) {
                continue;
            }
            node.admit_restart_close(row, last);
        }
        let weak = Arc::downgrade(&node);
        env.spawn("timers", timer_loop(weak));
        if measure {
            env.spawn(
                "disk-space",
                disk_space_loop(Arc::downgrade(&node), space_dir),
            );
        }
        if let Some(s) = &node.cfg.storage {
            env.spawn(
                "snapshots",
                crate::snapshots::snapshot_loop(Arc::downgrade(&node), s.snapshot_interval),
            );
        }
        // The blob collector starts after recovery (M26 §6.4).
        if let (Some(_), Some(b)) = (&node.blobs, &node.cfg.blobs) {
            env.spawn(
                "blob-gc",
                crate::blob_gc::blob_gc_loop(Arc::downgrade(&node), b.gc_interval),
            );
        }
        tracing::info!(
            applied_lsn = node.store.applied.get(),
            pending_messages = pending,
            reruns = rerun_count,
            timers,
            restart_closes,
            "node started"
        );
        startup.0 = None;
        Ok(node)
    }

    /// The secret runtime of a node with a secret store. Without one, the
    /// secret settings must check and name no backend.
    async fn start_secret_runtime(
        env: &Env,
        settings: &kronik_privacy::secret_backend::config::Settings,
        secrets: Option<&Arc<SecretStore>>,
        key_source: Option<&Arc<kronik_privacy::key_source::KeySource>>,
        publication: &Arc<Mutex<()>>,
        lifecycle: &Arc<crate::native_execution::Lifecycle>,
    ) -> Result<Option<Arc<crate::secrets::SecretRuntime>>, StartError> {
        Ok(match secrets {
            Some(file) => {
                let backends = kronik_privacy::secret_backend::config::Backends::new(
                    env,
                    settings,
                    key_source.map(|source| source.master()),
                )
                .await
                .map_err(StartError::SecretConfig)?;
                Some(
                    crate::secrets::SecretRuntime::new(
                        env.clone(),
                        file.clone(),
                        backends,
                        settings.clone(),
                        publication.clone(),
                        lifecycle,
                    )
                    .map_err(|error| StartError::Corrupt(error.to_string()))?,
                )
            }
            None => {
                settings.check().map_err(StartError::SecretConfig)?;
                if !settings.backends.is_empty() {
                    return Err(StartError::SecretConfig(
                        "Secret backends require the loaded encrypted secret store".into(),
                    ));
                }
                None
            }
        })
    }

    /// The engine upgrade this start records: `Some` when another engine
    /// wrote the data and a passing `kronik upgrade check` allows this one;
    /// an error when it does not. Every shard's start decides for its own
    /// log, from the report in its own data directory (ADR 0203).
    async fn upgrade_at_start(
        env: &Env,
        config: &NodeConfig,
        store: &Store,
        reader: &LogReader,
    ) -> Result<Option<pb::EngineUpgrade>, StartError> {
        let (recorded, epoch_now) = {
            let db = store.db();
            (db.engine_version()?, db.config_epoch()?)
        };
        let Some(storage) = &config.storage else {
            return Ok(None);
        };
        let gate = crate::upgrade::gate(
            &storage.data_dir,
            recorded.as_deref(),
            kronik_runtime::ENGINE_VERSION,
            epoch_now,
            env.clock.wall_ms(),
            config.shard,
            reader,
        );
        match gate.await {
            crate::upgrade::Gate::Same => Ok(None),
            crate::upgrade::Gate::Upgrade(u) => Ok(Some(u)),
            crate::upgrade::Gate::Refuse(m) => Err(StartError::EngineMismatch(m)),
        }
    }

    /// The erasure marks at start: the recorded erasures and those the
    /// keystore made without a record yet.
    fn erasure_marks_at_start(
        sealer: &Sealer,
        erasures: Vec<(String, u32, Lsn, u64)>,
    ) -> Result<crate::erasure::Marks, StartError> {
        let keystore = sealer
            .erasures()
            .map_err(|e| StartError::Erasure(format!("keystore: {e}")))?
            .into_iter()
            .map(|k| (k.subject, k.last_version));
        Ok(crate::erasure::Marks::load(erasures, keystore))
    }

    /// Fixes state.db for a reseal that stopped half done, within
    /// `RESEAL_FIX_AT_START`. A failure is logged and leaves the reseal
    /// pending.
    async fn fix_reseals_at_start(&self) {
        if self.sealer.has_keystore() {
            let fixed = match self
                .env
                .timeout(RESEAL_FIX_AT_START, self.finish_reseal_fixes())
                .await
            {
                Ok(fixed) => fixed.map_err(|e| e.message),
                Err(_) => Err(format!(
                    "the closed segments were not applied within {RESEAL_FIX_AT_START:?}"
                )),
            };
            if let Err(error) = fixed {
                tracing::error!(
                    %error,
                    "fixing state.db for a resealed segment failed: the reseal, and every \
                     erasure, stay pending in privacy status until a reseal pass fixes it"
                );
            }
        }
    }

    pub fn branch(&self) -> &str {
        &self.cfg.branch
    }

    /// The cluster shard this node runs; 0 on a single node.
    pub fn shard(&self) -> u32 {
        self.cfg.shard
    }

    /// The id of this node's turn at `lsn`.
    pub fn turn_id(&self, lsn: Lsn) -> TurnId {
        TurnId::on(self.cfg.branch.clone(), self.cfg.shard, lsn)
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Only one integrity copy at a time may spend the space above the log reserve.
    pub async fn integrity_state_hash(&self) -> Result<(Lsn, String), ApiError> {
        use rusqlite::ErrorCode as Sqlite;

        let _one = self.integrity_lock.lock().await;
        self.store
            .state_hash_with_reserve(self.cfg.disk_reserve)
            .map_err(|e| match &e {
                StoreError::Busy(_) | StoreError::HashCopy(_) => {
                    ApiError::new(ErrorCode::Unavailable, e.to_string())
                }
                StoreError::Sqlite(err) => match err.sqlite_error_code() {
                    Some(Sqlite::DatabaseCorrupt | Sqlite::NotADatabase) => {
                        ApiError::new(ErrorCode::StorageCorrupt, e.to_string())
                    }
                    Some(Sqlite::DiskFull | Sqlite::SystemIoFailure | Sqlite::CannotOpen) => {
                        ApiError::new(ErrorCode::Unavailable, e.to_string())
                    }
                    _ => internal(e),
                },
                _ => store_err(e),
            })
    }

    /// The log's group-commit window (fork logs use the same).
    pub fn group_commit_window(&self) -> Duration {
        self.group_commit_window
    }

    /// The code store (replay loads the code of past deployments).
    pub fn code(&self) -> &Arc<CodeStore> {
        &self.code
    }

    /// The secret store, when a master key is configured.
    pub fn secrets(&self) -> Option<&Arc<SecretStore>> {
        self.secrets.as_ref()
    }
    /// The already-loaded master key; consumers must not reopen a KMS.
    pub fn key_source(&self) -> Option<&Arc<kronik_privacy::key_source::KeySource>> {
        self.key_source.as_ref()
    }

    pub fn reader(&self) -> &LogReader {
        &self.reader
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    /// The size of the one Wasmtime instance pool this node runs: its turns
    /// and the forks, replays and previews that share it
    /// ([`crate::pool::node_instances`]).
    pub fn instance_pool(&self) -> usize {
        crate::pool::node_instances(self.cfg.concurrency, crate::pool::available_cpus())
    }

    pub fn applied_lsn(&self) -> Lsn {
        self.store.applied.get()
    }

    /// The log writer's fsynced head: every record up to this LSN is
    /// durably committed (the applier may still be catching up).
    pub fn committed_head(&self) -> Lsn {
        self.log.committed_head()
    }

    /// The majority commit index, only for a replicated log.
    pub fn replicated_head(&self) -> Option<Lsn> {
        self.cfg.replication.as_ref().map(|_| self.committed_head())
    }

    /// `[sql] max_size_per_actor` for this node (1 GiB unless `serve` set it).
    pub fn sql_bytes_per_actor(&self) -> u64 {
        self.cfg.sql_bytes_per_actor
    }

    /// The fatal storage failure, if one happened.
    pub fn fatal(&self) -> Option<String> {
        self.fatal.get()
    }

    /// Stops the node: it is fatal with `message` from now on.
    pub(crate) fn stop(&self, message: String) {
        self.fatal.set(message);
    }

    /// Stops the node as a crash would, while its process goes on (the
    /// member lost the shard it runs, M16): it is fatal with `message`,
    /// and the inputs queued for its actors are dropped, so whoever waits
    /// for one learns at once instead of waiting for a turn that will not
    /// run here. A root input is retried by its client; a message stays in
    /// the log or in its sender's outbox, and the shard's next leader runs
    /// it. A queued first run has not begun, and one with a reply is
    /// answered so: an operator's message from another shard then goes to
    /// the next leader instead of being reported as one that may have run
    /// (#1427).
    pub fn halt(&self, message: String) {
        self.fatal.set(Stop::LostLeadership(message));
        let dropped: Vec<Queued> = lock(&self.actors)
            .values_mut()
            .flat_map(|slot| slot.queue.drain(..))
            .collect();
        dropped.into_iter().for_each(Queued::refuse);
        self.gate.changed.notify_waiters();
    }

    /// The node stopped, and the shard's next leader runs what did not begin
    /// here: its log's leadership went, or it failed, after which a cluster's
    /// member does not lead the shard any more (#2029).
    fn gave_up_shard(&self) -> bool {
        let stop = self.fatal.stop();
        stop.is_some_and(|stop| stop.is_lost_leadership() || self.is_cluster_member())
    }

    /// The node stopped because its log's leadership went.
    pub fn lost_leadership(&self) -> bool {
        self.fatal.stop().is_some_and(|s| s.is_lost_leadership())
    }

    /// Resolves when the node stops.
    pub async fn wait_fatal(&self) -> String {
        self.fatal.wait().await
    }

    /// What a request this node held answers instead of `e`: once the node
    /// stopped because its log's leadership went (M16), an `UNAVAILABLE` is
    /// `NOT_LEADER`, so the client sends it again to the new leader.
    pub fn held_error(&self, e: ApiError) -> ApiError {
        // An append that the lost leadership failed stopped the node with
        // it before it answered.
        if e.code == ErrorCode::Unavailable && self.lost_leadership() {
            ApiError::new(
                ErrorCode::NotLeader,
                "this member stopped leading the actor's shard while it held the request, \
                 which may have been carried out",
            )
        } else {
            e
        }
    }

    /// What a read of this node answers instead of `e`: once the node
    /// stopped and the shard's next leader serves it, the stop may have
    /// failed the read's file operations (the member's scoped environment),
    /// so an `INTERNAL` is `NOT_LEADER` and the client asks again (#2127).
    pub fn stopped_read_error(&self, e: ApiError) -> ApiError {
        if e.code == ErrorCode::Internal && self.gave_up_shard() {
            ApiError::new(
                ErrorCode::NotLeader,
                "this member stopped leading the shard during the read; retry shortly",
            )
        } else {
            e
        }
    }

    /// The error of a start step, or why the node stopped meanwhile: the
    /// step then failed because of it (the node's native lifecycle ends
    /// with the stop), and its own error would hide the cause from an
    /// operator and from a supervisor.
    fn start_failure(&self, error: StartError) -> StartError {
        let Some(stop) = self.fatal.stop() else {
            return error;
        };
        if let Stop::Failed(fatal) = &stop {
            tracing::error!(%error, %fatal, "a start step failed after a storage failure");
        } else {
            tracing::info!(%error, reason = %stop, "a start step failed: the node stopped");
        }
        StartError::Fatal(stop)
    }

    pub fn kind_exists(&self, kind: &str) -> bool {
        lock(&self.kinds).contains_key(kind)
    }

    /// The current configuration epoch and every deployed route.
    pub fn routes(&self) -> (u64, Vec<RouteEntry>) {
        let kinds = lock(&self.kinds);
        let mut out = Vec::new();
        for (name, k) in kinds.iter() {
            if let Some(m) = &k.version.manifest {
                for r in &m.routes {
                    out.push(RouteEntry {
                        kind: name.clone(),
                        method: r.method.clone(),
                        pattern: r.pattern.clone(),
                    });
                }
            }
        }
        (self.epoch.load(Ordering::Acquire), out)
    }

    pub(crate) fn me(&self) -> Option<Arc<Node>> {
        self.me.upgrade()
    }

    /// Whether no actor has a turn queued or running: a worker removes its
    /// actor's slot only once the queue is empty. Root inputs that wait in
    /// memory, such as a connection's frames and close (M24), count, and a
    /// turn hands its frames to the connections before it ends. So a test
    /// host that also sees no mailbox row and no due timer has settled.
    pub fn actors_idle(&self) -> bool {
        lock(&self.actors).is_empty()
    }

    fn enqueue(&self, actor: ActorRef, job: Job) {
        if let Some((link, shard)) = self.remote_shard(&actor) {
            self.send_remote(link, shard, actor, job);
            return;
        }
        self.enqueue_local(actor, job);
    }

    /// Queues a job for an actor of this node's shard. Once [`Node::halt`] can
    /// have emptied the queues no worker comes for it, and it is refused.
    fn enqueue_local(&self, actor: ActorRef, job: Job) {
        self.push_local(actor, Queued::Ready(Box::new(job)));
    }

    fn push_local(&self, actor: ActorRef, job: Queued) {
        let Some(me) = self.me() else { return };
        let mut actors = lock(&self.actors);
        if self.gave_up_shard() {
            return job.refuse();
        }
        let slot = actors.entry(actor.clone()).or_default();
        let notify = self.rebase_blocked();
        let call = job.ready().is_some_and(Job::is_call);
        slot.queue.push_back(job);
        if call || notify {
            // A drained worker runs callee turns.
            self.gate.changed.notify_waiters();
        }
        // Held: the head job has not committed, so nothing behind it starts.
        if slot.held.is_some() || slot.running {
            return;
        }
        slot.running = true;
        drop(actors);
        self.env.spawn("actor", me.worker(actor));
    }

    /// The durable row (an open turn, mailbox message or timer) goes first.
    fn hold_actor(&self, actor: &ActorRef, hold: ActorHold) {
        let mut actors = lock(&self.actors);
        let slot = actors.entry(actor.clone()).or_default();
        slot.held = Some(hold);
        slot.running = false;
    }

    /// The size of an actor worker's future, which a turn spawns in a box
    /// whenever its actor was idle; `tests/worker_size.rs` keeps it under the
    /// release build allocator's 32 KiB line. A function of the library, and
    /// not a unit test, so that it measures the layout without `cfg(test)`.
    #[doc(hidden)]
    pub fn worker_future_size() -> usize {
        fn future_size<F, Fut>(_: F) -> usize
        where
            F: FnOnce(Arc<Node>, ActorRef) -> Fut,
        {
            std::mem::size_of::<Fut>()
        }
        future_size(Node::worker)
    }

    async fn worker(self: Arc<Self>, actor: ActorRef) {
        loop {
            let changed = self.gate.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let next = {
                let mut actors = lock(&self.actors);
                let mut drain = lock(&self.gate.drain);
                let Some(slot) = actors.get_mut(&actor) else {
                    return;
                };
                // While drained only callee turns start (ADR 0018).
                let pick = if let Some(fence) = &drain.rebase {
                    if fence.reject {
                        slot.queue.retain_mut(|queued| {
                            let Queued::Ready(job) = queued else {
                                return true;
                            };
                            if job.rerun.is_some() || job.reply.is_none() {
                                return true;
                            }
                            if let Some(lsn) = job.resend_of() {
                                lock(&self.resending).remove(&lsn);
                            }
                            if let Some(reply) = job.reply.take() {
                                let _ = reply.send(Err(crate::rebase::undecided()));
                            }
                            false
                        });
                    }
                    None
                } else if drain.drained {
                    slot.queue
                        .iter()
                        .position(|q| q.ready().is_some_and(Job::is_call))
                } else if slot.queue.is_empty() {
                    None
                } else {
                    Some(0)
                };
                match pick.and_then(|i| slot.queue.remove(i)) {
                    Some(job) => {
                        drain.running += 1;
                        Some(job)
                    }
                    None if slot.queue.is_empty() => {
                        actors.remove(&actor);
                        return;
                    }
                    None => {
                        if let Some(hold) = &self.cfg.test_hold_switch {
                            hold.drain_held.fetch_add(1, Ordering::SeqCst);
                        }
                        None
                    }
                }
            };
            let Some(job) = next else {
                changed.await;
                continue;
            };
            let turn_permit = if job.ready().is_some() {
                None
            } else {
                let Ok(permit) = self.permits.acquire().await else {
                    self.hold_actor(&actor, ActorHold::Restart);
                    self.gate.turn_ended();
                    return;
                };
                Some(permit)
            };
            let (job, pending) = match job {
                Queued::Ready(job) => (*job, None),
                Queued::Timer(id, due_ms) => {
                    let Some(job) = self.load_timer(&actor, id, due_ms) else {
                        self.gate.turn_ended();
                        continue;
                    };
                    (job, Some(Queued::Timer(id, due_ms)))
                }
                Queued::Mailbox(id) => match self.load_mailbox(&id) {
                    Ok(job) => (job, Some(Queued::Mailbox(id))),
                    Err(e) => {
                        self.stop(format!("reading a queued mailbox message: {e}"));
                        let _dropped = lock(&self.actors).remove(&actor);
                        self.gate.turn_ended();
                        return;
                    }
                },
            };
            if let Some(probe) = job.probe {
                Box::pin(self.answer_call_probe(&actor, probe)).await;
                self.gate.turn_ended();
                continue;
            }
            let resend = job.resend_of();
            let timer = match &job.input.kind {
                Some(pb::input::Kind::Timer(t)) => Some(t.timer_id),
                _ => None,
            };
            let retry_begin = job.rerun.as_ref().map(|rerun| rerun.begin.clone());
            let retry_subject = job.subject.clone();
            let born = job.born;
            // A mailbox or timer row is deleted only when a turn record is
            // applied (#1429).
            let queued_message = matches!(
                &job.input.kind,
                Some(pb::input::Kind::Message(m))
                    if matches!(
                        pb::MessageSource::try_from(m.source),
                        Ok(pb::MessageSource::Actor | pb::MessageSource::Compensation)
                    )
            );
            let mut progress = JobProgress {
                node: &self,
                turn_permit,
                reply: job.reply,
                may_have_run: job.rerun.is_some(),
                begun: job.rerun.is_some(),
                blob_wait: None,
                blob_input: None,
            };
            let close = connections::close_counts(&job.input);
            // What an unchanged run needs, should the turn meet a full blob
            // store (ADR 0117 §9).
            let blob_retry = self.blobs.as_ref().map(|_| BlobRetry {
                key: job.causal_key.clone(),
                subject: job.subject.clone(),
                rerun: job.rerun.clone(),
                origin: job.origin.clone(),
                born,
            });
            let mut result = self
                .run_job(
                    &actor,
                    job.input,
                    job.causal_key,
                    job.parent_time,
                    job.subject,
                    job.rerun,
                    job.origin,
                    born,
                    &mut progress,
                )
                .await;
            if let Some(begin) = retry_begin {
                let execution_id = begin.execution_id.clone();
                let unavailable_attempts = self
                    .cfg
                    .test_rerun_unavailable_attempts
                    .unwrap_or(crate::secrets::recovery::RERUN_UNAVAILABLE_ATTEMPTS);
                let mut delay = crate::secrets::recovery::RETRY_INITIAL;
                let mut stalled = None;
                let mut waits = 0u32;
                let mut transient = 0u32;
                while let Err(error) = &result {
                    if !crate::secrets::recovery::rerun_waits_with_limit(
                        error.code,
                        transient,
                        self.fatal().is_some(),
                        unavailable_attempts,
                    ) {
                        break;
                    }
                    if error.code == ErrorCode::Unavailable {
                        transient += 1;
                    }
                    stalled.get_or_insert_with(crate::secrets::recovery::Stalled::new);
                    if waits.is_multiple_of(crate::secrets::recovery::RERUN_WARN_EVERY) {
                        tracing::warn!(
                            actor = %actor,
                            execution_id = %begin.execution_id,
                            code = %error.code,
                            waits,
                            "the re-run of an open turn is waiting for what it needs"
                        );
                    }
                    waits = waits.saturating_add(1);
                    self.env.clock.sleep(delay).await;
                    delay = delay
                        .saturating_mul(2)
                        .min(crate::secrets::recovery::RETRY_MAX);
                    // open_effects misses a result this attempt fsynced until
                    // it is applied (#1241). A fatal node must not wait it out.
                    let last = self.take_unavailable_result(&begin.execution_id);
                    if let Err(error) = Box::pin(self.wait_applied_or_fatal(last)).await {
                        result = Err(error);
                        break;
                    }
                    let recorded = match self.recorded_effects(&begin.execution_id) {
                        Ok(recorded) => recorded,
                        Err(error) => {
                            result = Err(error);
                            break;
                        }
                    };
                    let (Some(input), Some(key)) = (&begin.input, &begin.causal_key) else {
                        result = Err(ApiError::new(
                            ErrorCode::StorageCorrupt,
                            "An open turn has no canonical input or causal key",
                        ));
                        break;
                    };
                    result = self
                        .run_job(
                            &actor,
                            input.clone(),
                            key.clone(),
                            job.parent_time,
                            retry_subject.clone(),
                            Some(Rerun {
                                begin: begin.clone(),
                                recorded,
                            }),
                            OperationOrigin::Internal,
                            born,
                            &mut progress,
                        )
                        .await;
                }
                // The last attempt may have noted an LSN this loop did not
                // take: a close below reads open_effects only once it is
                // applied (#1426).
                let last = self.take_unavailable_result(&execution_id);
                // A prerequisite that is still unavailable after this
                // start's retries is not retried at every later start for
                // ever: once its starts are spent, the turn is closed
                // failed, with its recorded effects, and a message or timer
                // input becomes a dead letter. The node's own failure is not
                // a prerequisite, so a failed node keeps the turn open.
                if self.fatal().is_none()
                    && matches!(&result, Err(error) if error.code == ErrorCode::Unavailable)
                {
                    match Box::pin(self.close_exhausted_unavailable_rerun(begin, last, born)).await
                    {
                        Ok(Some(closed)) => result = Ok(closed),
                        Ok(None) => {}
                        Err(error) => result = Err(error),
                    }
                } else if result.is_ok()
                    && let Err(error) = self
                        .store
                        .db()
                        .clear_rerun_unavailable(&self.cfg.branch, &execution_id)
                {
                    tracing::warn!(
                        %error,
                        execution_id = %execution_id,
                        "clearing an open turn's start count failed"
                    );
                }
            }
            if let Some(again) = blob_retry {
                // Rare branches on the turn path await boxed futures, so that
                // the worker's own stays small (tests/worker_size.rs).
                result = Box::pin(self.retry_blob_store_full(
                    &actor,
                    result,
                    again,
                    job.parent_time,
                    &mut progress,
                ))
                .await;
            }
            if let Some(pending) = pending
                && !progress.may_have_run
                && !progress.begun
                && let Err(error) = &result
                && error.code == ErrorCode::Unavailable
                && self.fatal().is_none()
            {
                tracing::warn!(%actor, %error, "retrying setup of a pending message or timer");
                drop(progress);
                if let Some(slot) = lock(&self.actors).get_mut(&actor) {
                    slot.queue.push_front(pending);
                }
                self.gate.turn_ended();
                self.env.clock.sleep(Duration::from_secs(1)).await;
                continue;
            }
            // A terminal record, including a failed turn, returns Ok. Any
            // error after TurnBegin leaves this input first at the next
            // start, even on its first attempt (#1235, #1430, #1746).
            let hold = if result.is_err() && progress.begun {
                Some(ActorHold::Restart)
            } else if matches!(&result, Err(e) if e.code == ErrorCode::BlobStoreFull)
                && (queued_message || timer.is_some())
            {
                Some(ActorHold::Delivery)
            } else {
                None
            };
            if let Some(lsn) = resend {
                lock(&self.resending).remove(&lsn);
            }
            if let Some(id) = timer {
                self.timer_done(&actor, id);
            }
            if let Err(e) = &result {
                tracing::warn!(actor = %actor, error = %e, "input not processed");
            }
            if let Some(hold) = hold {
                self.hold_actor(&actor, hold);
            } else if let Some((conn, counts)) = close
                && result.is_err()
                && self.fatal().is_none()
            {
                // A close with its own TurnBegin is held above for re-run.
                // No other open turn can close this connection (#1747).
                self.close_unrecorded(&conn, counts);
            }
            progress.answer(result);
            self.gate.turn_ended();
            if hold.is_some() {
                return;
            }
        }
    }

    /// Resolves once `lsn` is applied, or the node is fatal (#1241).
    pub(crate) async fn wait_applied_or_fatal(&self, lsn: u64) -> Result<(), ApiError> {
        tokio::select! {
            biased;
            () = self.store.applied.wait(lsn) => Ok(()),
            message = self.fatal.wait() => Err(ApiError::new(ErrorCode::Unavailable, message)),
        }
    }

    /// Runs a turn that met a full blob store again until there is room
    /// (ADR 0117 §9, M25 §4.7): with backoff from 100 ms to 30 s, as a
    /// re-run of its `TurnBegin` and recorded effects when it wrote one,
    /// else unchanged. No attempt that hits the reserve writes a TurnRecord.
    async fn retry_blob_store_full(
        &self,
        actor: &ActorRef,
        mut result: Result<TurnResult, ApiError>,
        again: BlobRetry,
        parent_time: u64,
        progress: &mut JobProgress<'_>,
    ) -> Result<TurnResult, ApiError> {
        const FIRST: Duration = Duration::from_millis(100);
        const MAX: Duration = Duration::from_secs(30);
        // Attempts in a row that began with room above the reserve and met
        // it anyway: the turn fills the store itself, and waiting cannot
        // help it. The caller then gets BLOB_STORE_FULL.
        const OWN_FULL_ATTEMPTS: u32 = 5;
        let mut delay = FIRST;
        let mut attempts = 0u32;
        let mut own_full = 0u32;
        while matches!(&result, Err(e) if e.code == ErrorCode::BlobStoreFull) {
            self.check_alive()?;
            if attempts.is_multiple_of(20) {
                tracing::warn!(
                    actor = %actor,
                    attempts,
                    "a turn is waiting for room in the blob store ([blobs] disk_reserve)"
                );
            }
            attempts = attempts.saturating_add(1);
            kronik_metrics::inc("kronik_blob_turn_retries_total", &[]);
            self.env.clock.sleep(delay).await;
            delay = delay.saturating_mul(2).min(MAX);
            let room = self.blobs_below_reserve().is_none();
            result = match progress.blob_wait.take() {
                Some(wait) => {
                    let (begin, last_result_lsn) = *wait;
                    tokio::select! {
                        biased;
                        () = self.store.applied.wait(last_result_lsn) => {}
                        message = self.fatal.wait() => {
                            return Err(ApiError::new(ErrorCode::Unavailable, message));
                        }
                    }
                    let recorded = self.recorded_effects(&begin.execution_id)?;
                    let (Some(input), Some(key)) = (begin.input.clone(), begin.causal_key.clone())
                    else {
                        return Err(ApiError::new(
                            ErrorCode::StorageCorrupt,
                            "An open turn has no canonical input or causal key",
                        ));
                    };
                    self.run_job(
                        actor,
                        input,
                        key,
                        parent_time,
                        again.subject.clone(),
                        Some(Rerun { begin, recorded }),
                        OperationOrigin::Internal,
                        again.born,
                        progress,
                    )
                    .await
                }
                None => {
                    let Some(input) = progress.blob_input.take() else {
                        break;
                    };
                    self.run_job(
                        actor,
                        *input,
                        again.key.clone(),
                        parent_time,
                        again.subject.clone(),
                        again.rerun.clone(),
                        again.origin.clone(),
                        again.born,
                        progress,
                    )
                    .await
                }
            };
            if room && matches!(&result, Err(e) if e.code == ErrorCode::BlobStoreFull) {
                own_full += 1;
                if own_full >= OWN_FULL_ATTEMPTS {
                    let error = if progress.begun {
                        ApiError::new(
                            ErrorCode::BlobStoreFull,
                            "the blob store ran out of room above [blobs] disk_reserve. \
                             The turn is open and runs again at the next start",
                        )
                        .with_hint(
                            "Do not resend the request. Free disk space or lower [blobs] \
                             disk_reserve, then restart the node and check the turn in history.",
                        )
                    } else {
                        ApiError::new(
                            ErrorCode::BlobStoreFull,
                            "the turn needs more room in the blob store than there is above \
                             [blobs] disk_reserve; it was not recorded",
                        )
                    };
                    tracing::error!(actor = %actor, attempts, %error, "stopped retrying the blob write");
                    return Err(error);
                }
            } else {
                own_full = 0;
            }
        }
        result
    }

    /// The recorded effects of an open turn, read again for its re-run or
    /// its close.
    pub(crate) fn recorded_effects(
        &self,
        execution_id: &str,
    ) -> Result<Vec<pb::EffectRecord>, ApiError> {
        #[cfg(test)]
        if let Some(reads) = &self.cfg.test_fail_recorded_effects {
            reads.fetch_add(1, Ordering::SeqCst);
            return Err(ApiError::new(
                ErrorCode::Internal,
                "injected failure of a recorded effects read",
            ));
        }
        self.store
            .db()
            .open_effects(execution_id)
            .map_err(store_err)
    }

    fn note_unavailable_result(&self, execution_id: &str, lsn: u64) {
        if lsn != 0 {
            lock(&self.unavailable_result_lsn).insert(execution_id.to_owned(), lsn);
        }
    }

    fn take_unavailable_result(&self, execution_id: &str) -> u64 {
        lock(&self.unavailable_result_lsn)
            .remove(execution_id)
            .unwrap_or(0)
    }

    /// The blob store, for tests.
    #[doc(hidden)]
    pub fn blob_store(&self) -> Option<&Arc<kronik_blob::BlobStore>> {
        self.blobs.as_ref()
    }

    /// Queues a pending message of the mailbox.
    /// The present for the timer wheel: the logical time a turn starting now
    /// gets but for its parent, `max(wall clock, high-water mark)`, and the
    /// monotonic clock (ADR 0006, #40).
    pub(crate) fn timer_now(&self) -> crate::timers::Now {
        crate::timers::Now {
            logical_ms: self.env.clock.wall_ms().max(self.clock.high_water()),
            monotonic: self.env.clock.monotonic(),
        }
    }

    /// Stamps a turn record about to be appended with when it releases its
    /// messages and compensations, the wheel's logical time now: the next
    /// start queues a receiver's overdue timer due by then ahead of them, as
    /// this process did (#1653). A timer that comes due between the stamp and
    /// the delivery (the append, and any wait for the switch gate before it)
    /// is queued ahead of them here and behind them after a restart.
    pub(crate) fn stamp_released(&self, record: &mut Record) {
        if let Record::TurnRecord(t) = record {
            t.released_logical_time_ms = self.timer_now().logical_ms;
        }
    }

    /// Local timed-out calls that wait for a callee turn no process will run: a
    /// queued call lives only in the process that queued it (#30). At start,
    /// before any turn runs, each is closed as a failed `CALL` turn of its
    /// callee (`UNAVAILABLE`), so the applier resolves it as a callee that
    /// did not commit (no orphan; the held compensation is dropped) and a
    /// rebuild of the log does the same. `running`: the calls whose callee
    /// turn is re-run, which resolves them. A call whose caller's record the
    /// log no longer holds is left waiting. For an open caller, the timeout
    /// is already durable but the waiting row does not exist yet. Use the
    /// caller's begin as provenance in that case (ADR 0123 §1).
    async fn close_lost_calls(
        &self,
        running: &HashSet<String>,
        reruns: &[(ActorRef, pb::TurnBegin, Vec<pb::EffectRecord>, Lsn)],
    ) -> Result<(), StartError> {
        let waiting = self.store.db().waiting_timed_out_calls()?;
        for call in waiting {
            if running.contains(&call.call_message_id)
                || call
                    .callee
                    .as_ref()
                    .is_some_and(|a| self.remote_shard(a).is_some())
            {
                continue;
            }
            let Some(lost) = self.lost_call(&call).await else {
                tracing::warn!(
                    call = %call.call_message_id,
                    caller = %call.caller,
                    caller_lsn = call.caller_lsn,
                    "a timed-out call waits for a callee turn that will not run, but its \
                     caller's record is not in the log: it is left waiting"
                );
                continue;
            };
            self.close_lost_call(call.caller_lsn, lost).await?;
        }
        for (caller, begin, effects, lsn) in reruns {
            let Some(key) = &begin.causal_key else {
                continue;
            };
            for effect in effects.iter().filter(|e| e.timed_out_call()) {
                let id = causal::message_id(key, effect.ordinal);
                if running.contains(&id) || self.store.db().delivery(&id)?.is_some() {
                    continue;
                }
                if let Some(lost) = self.call_from_timeout(
                    caller,
                    begin.input.as_ref(),
                    key,
                    begin.logical_time_ms,
                    id,
                    effect,
                ) {
                    self.close_lost_call(*lsn, lost).await?;
                }
            }
        }
        Ok(())
    }

    async fn close_lost_call(
        &self,
        caller_lsn: Lsn,
        (callee, message, key): (ActorRef, pb::MessageInput, pb::CausalKey),
    ) -> Result<(), StartError> {
        if self.remote_shard(&callee).is_some() {
            return Ok(());
        }
        tracing::info!(
            call = %message.message_id,
            callee = %callee,
            "closing a call lost with the process that queued it"
        );
        let kind = self.kind(&callee.kind);
        let epoch = self.epoch.load(Ordering::Acquire);
        let parent_time = message.sent_logical_time_ms;
        let input = pb::Input {
            kind: Some(pb::input::Kind::Message(message)),
        };
        self.record_unrun(
            &callee,
            kind.as_deref(),
            epoch,
            input,
            key,
            parent_time,
            ErrorCode::Unavailable,
            "the daemon stopped while the call waited for its callee: the call never ran".into(),
            OperationOrigin::Internal,
            Born::Lsn(caller_lsn),
            &mut false,
        )
        .await?;
        Ok(())
    }

    /// Recover the callee, message and causal key from the failed caller's
    /// record. `None` when the record is no longer in the log.
    async fn lost_call(
        &self,
        call: &kronik_store::db::WaitingCall,
    ) -> Option<(ActorRef, pb::MessageInput, pb::CausalKey)> {
        let Ok(Some(committed)) = self.read_record(call.caller_lsn).await else {
            return None;
        };
        let Record::TurnRecord(caller) = committed.record else {
            return None;
        };
        let key = caller.causal_key.as_ref()?;
        let effect = caller.effects.iter().find(|e| {
            e.timed_out_call() && causal::message_id(key, e.ordinal) == call.call_message_id
        })?;
        self.call_from_timeout(
            &call.caller,
            caller.input.as_ref(),
            key,
            caller.logical_time_ms,
            call.call_message_id.clone(),
            effect,
        )
    }

    fn call_from_timeout(
        &self,
        caller: &ActorRef,
        input: Option<&pb::Input>,
        key: &pb::CausalKey,
        time: u64,
        id: String,
        effect: &pb::EffectRecord,
    ) -> Option<(ActorRef, pb::MessageInput, pb::CausalKey)> {
        let callee = effect
            .target
            .strip_prefix("actor:")
            .and_then(|t| ActorRef::parse(t).ok())?;
        // The call's message, or, when the request cannot be read (its
        // subject was erased), an empty body tagged with the request's
        // subject: sealing with the caller's provenance makes it that
        // erasure's tombstone (`close_lost_calls`).
        let msg = self
            .recorded_call_message(effect)
            .unwrap_or_else(|| pb::Message {
                body: Some(pb::Sealable::new_plain(
                    effect.request.as_ref().and_then(|r| r.subject.clone()),
                    Vec::new(),
                )),
                ..Default::default()
            });
        let mut chain = match input.and_then(|i| i.kind.as_ref()) {
            Some(pb::input::Kind::Message(m)) => m.call_chain.clone(),
            _ => Vec::new(),
        };
        chain.push(caller.to_pb());
        let message = pb::MessageInput {
            source: pb::MessageSource::Call as i32,
            sender: Some(caller.to_pb()),
            msg: Some(msg),
            message_id: id,
            sent_logical_time_ms: time,
            call_chain: chain,
            ..Default::default()
        };
        let child = causal::child(key, caller, effect.ordinal);
        Some((callee, message, child))
    }

    /// The message of a recorded call request, opened when sealed.
    fn recorded_call_message(&self, effect: &pb::EffectRecord) -> Option<pb::Message> {
        let request = effect.request.as_ref()?;
        let bytes = match request.value.as_ref()? {
            pb::sealable::Value::Plain(bytes) => bytes.clone(),
            pb::sealable::Value::Sealed(_) => match self.sealer().open(request) {
                Opened::Value(bytes) => bytes.into_owned(),
                _ => return None,
            },
        };
        <pb::CallEffectRequest as prost::Message>::decode(bytes.as_slice())
            .ok()?
            .msg
    }

    /// The compensation of the timed-out call `call_message_id` that the
    /// record at `lsn` released (#30). A failed read leaves it in the
    /// mailbox, where the next start delivers it.
    fn released_compensation(
        &self,
        call_message_id: &str,
        lsn: Lsn,
    ) -> Option<kronik_store::db::MailboxRow> {
        match self.store.db().released_compensation(call_message_id, lsn) {
            Ok(row) => row,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "reading a released compensation failed; the next start delivers it"
                );
                None
            }
        }
    }

    fn mailbox_metadata(input: &pb::Input) -> (u64, Option<String>) {
        match &input.kind {
            Some(pb::input::Kind::Message(m)) => {
                (m.sent_logical_time_ms, body_subject(m.msg.as_ref()))
            }
            _ => (0, None),
        }
    }

    fn enqueue_mailbox(&self, to: ActorRef, message_id: String) {
        if let Some((link, shard)) = self.remote_shard(&to) {
            self.wake_outbox(link, shard);
            return;
        }
        self.push_local(to, Queued::Mailbox(message_id));
    }

    fn load_mailbox(&self, id: &str) -> Result<Job, StoreError> {
        let row = self.store.db().mailbox_message(id)?;
        let (parent_time, subject) = Self::mailbox_metadata(&row.input);
        Ok(Job {
            input: row.input,
            probe: None,
            causal_key: row.causal_key,
            parent_time,
            subject,
            reply: None,
            rerun: None,
            origin: OperationOrigin::Internal,
            born: Born::Lsn(row.lsn),
        })
    }

    /// After a rebase switch (ADR 0018) has installed its code: the timer
    /// wheel and the queued messages and timers from the rebased state.
    /// Root inputs waiting in the queues stay, but resends of dead letters
    /// the rebased state no longer has (m13-rebase §3). The rebased messages
    /// and the timers already due are queued as a start queues them: ahead
    /// of each message, the timers due by when it was released (#1653). A
    /// root input stays behind the messages and timers it followed that
    /// the rebased state still has (#1654, #1749).
    pub(crate) fn reload_after_rebase(&self) -> Result<(), ApiError> {
        let resends: Vec<Lsn> = lock(&self.actors)
            .values()
            .flat_map(|s| s.queue.iter())
            .filter_map(Queued::ready)
            .filter_map(Job::resend_of)
            .collect();
        let now = self.timer_now();
        let mut wheel = Wheel::default();
        let mut remote = BTreeSet::new();
        let (mailbox, gone_letters, epoch) = {
            let db = self.store.db();
            let mut gone = HashSet::new();
            for lsn in resends {
                if db.dead_letter(lsn).map_err(store_err)?.is_none() {
                    gone.insert(lsn);
                }
            }
            db.scan_timer_deadlines(|actor, id, due_ms| wheel.add(actor, id, due_ms, now))
                .map_err(store_err)?;
            let mailbox = db
                .mailbox_entries(|to| local_mailbox(&self.cfg, to, &mut remote))
                .map_err(store_err)?;
            (mailbox, gone, db.rebase_epoch().map_err(store_err)?)
        };
        enum Restored {
            Timer((ActorRef, u64, u64)),
            Message(MailboxEntry),
        }
        let mut gone = Vec::new();
        let mut parked = Vec::new();
        {
            let mut w = lock(&self.wheel);
            *w = wheel;
            let mut order = Vec::new();
            let mut overdue = overdue_for_mailbox(&w, &mailbox, now.logical_ms);
            for row in mailbox {
                let due = w.take_due_by(&mut overdue, &row.to, row.released_ms);
                order.extend(due.into_iter().map(Restored::Timer));
                order.push(Restored::Message(row));
            }
            while w.next_wait(now) == Some(Duration::ZERO) {
                order.extend(w.take_due(now).into_iter().map(Restored::Timer));
            }
            let positions: HashMap<_, _> = order
                .iter()
                .enumerate()
                .map(|(i, restored)| {
                    let key = match restored {
                        Restored::Timer((actor, id, due)) => (actor, StateJob::Timer(*id, *due)),
                        Restored::Message(row) => (&row.to, StateJob::Message(&row.message_id)),
                    };
                    (key, i)
                })
                .collect();
            // Root inputs to queue right after the item of `order` they follow.
            let mut behind: HashMap<usize, Vec<(ActorRef, Queued)>> = HashMap::new();
            for (actor, slot) in lock(&self.actors).iter_mut() {
                if matches!(slot.held, Some(ActorHold::Delivery)) {
                    slot.held = None;
                    slot.running = true;
                    parked.push(actor.clone());
                }
                // The last in `order` of the messages and timers ahead of this job.
                let mut after = None;
                for job in std::mem::take(&mut slot.queue) {
                    if let Some(key) = job.state_job() {
                        after = after.max(positions.get(&(actor, key)).copied());
                        continue;
                    }
                    if let Some(job) = job.ready()
                        && job.rerun.is_none()
                        && (job.probe.is_some()
                            || matches!(&job.input.kind, Some(pb::input::Kind::Message(m)) if m.remote_call))
                    {
                        continue;
                    }
                    match job.ready().and_then(Job::resend_of) {
                        Some(lsn) if gone_letters.contains(&lsn) => gone.push((lsn, job)),
                        _ => match after {
                            Some(i) => behind.entry(i).or_default().push((actor.clone(), job)),
                            None => slot.queue.push_back(job),
                        },
                    }
                }
            }
            for (i, restored) in order.into_iter().enumerate() {
                match restored {
                    Restored::Timer((actor, id, due)) => {
                        self.push_local(actor, Queued::Timer(id, due))
                    }
                    Restored::Message(row) => self.enqueue_mailbox(row.to, row.message_id),
                }
                for (actor, job) in behind.remove(&i).into_iter().flatten() {
                    self.push_local(actor, job);
                }
            }
        }
        for actor in parked {
            self.env.spawn("actor", self.arc()?.worker(actor));
        }
        for (lsn, job) in gone {
            lock(&self.resending).remove(&lsn);
            if let Queued::Ready(job) = job
                && let Some(reply) = job.reply
            {
                let _ = reply.send(Err(dead_letter_gone(lsn)));
            }
        }
        self.outboxes.replace(epoch);
        self.start_outboxes(remote);
        self.wheel_notify.notify_one();
        Ok(())
    }

    /// Commits a switch's record and installs its code on a task of its
    /// own that holds `held` (the deploy lock or the rebase pause), `gate`,
    /// the switch gate held for writing, and `commit`, a promote's turn-commit
    /// lock until the record is in the log: a caller that goes away (a client
    /// disconnect) never leaves a switch committed but not installed.
    /// `hold`: park on `test_hold_switch` before the install. A rebase switch
    /// then reloads the queues and timers; when that fails after the commit
    /// the node goes fatal.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_switch<H: Send + 'static>(
        &self,
        held: H,
        gate: tokio::sync::OwnedRwLockWriteGuard<()>,
        commit: Option<tokio::sync::OwnedRwLockWriteGuard<()>>,
        record: Record,
        installs: Vec<(pb::KindVersion, Arc<Program>, CodeHash)>,
        epoch: u64,
        hold: bool,
        origin: OperationOrigin,
    ) -> Result<Lsn, ApiError> {
        let node = self.arc()?;
        let rebase = matches!(record, Record::StateRebase(_));
        // The rebased kinds, whose connections a rebase switch closes.
        let kinds: std::collections::BTreeSet<String> =
            installs.iter().map(|(v, _, _)| v.kind.clone()).collect();
        let task = self.env.spawn("switch", async move {
            let _held = held;
            let _gate = gate;
            let deployment = match &record {
                Record::Deployment(deployment) => Some(deployment.clone()),
                Record::StateRebase(rebase) => match &rebase.part {
                    Some(pb::state_rebase::Part::Switch(switch)) => switch.deployment.clone(),
                    _ => None,
                },
                _ => None,
            };
            let lsn = match node.commit_origin(record, origin).await {
                Ok(lsn) => lsn,
                Err(e) => {
                    if rebase && node.shard() == 0 && node.fatal().is_none() {
                        node.release_rebase();
                    }
                    return Err(e);
                }
            };
            // The Deployment has its LSN: later turn appends are above it.
            drop(commit);
            if let Some(deployment) = deployment {
                lock(&node.config).push(Record::Deployment(deployment));
            }
            if hold {
                node.hold_switch().await;
            }
            node.install_code(installs, epoch);
            if rebase {
                if let Err(e) = node.reload_after_rebase() {
                    node.fatal.set(format!(
                        "reloading after the rebase switch at lsn {lsn}: {e}"
                    ));
                    return Err(e);
                }
                node.rebase.clear_live();
                node.close_after_rebase(&kinds);
                node.await_rebase_barrier(epoch);
            }
            drop(_held);
            drop(_gate);
            node.recertify_cached_secret_inventory().await?;
            Ok(lsn)
        });
        task.await.unwrap_or_else(|| {
            Err(ApiError::new(
                ErrorCode::Unavailable,
                "the node is stopping",
            ))
        })
    }

    /// Installs the code of a switch's kinds and its epoch: the one install
    /// path of deploy, promote, rollback and the rebase switch, called with
    /// the switch gate held for writing after the record is applied.
    pub(crate) fn install_code(
        &self,
        installs: Vec<(pb::KindVersion, Arc<Program>, CodeHash)>,
        epoch: u64,
    ) {
        let live: Vec<CodeHash>;
        {
            let mut kinds = lock(&self.kinds);
            for (version, program, hash) in installs {
                tracing::info!(kind = %version.kind, code = %hash.short(), epoch, "code installed");
                kinds.insert(
                    version.kind.clone(),
                    Arc::new(Kind {
                        version,
                        program,
                        hash,
                    }),
                );
            }
            live = kinds.values().map(|k| k.hash).collect();
        }
        // The code this switch replaced stays on disk; dropping its cache
        // entries bounds the code cache to the live kinds (issue #274).
        self.code.sweep(&live);
        self.publish_secret_config_epoch(|| self.epoch.store(epoch, Ordering::Release));
    }

    /// The test hook `NodeConfig::test_hold_switch`: parks a switch after
    /// its record is applied and before its code is installed.
    pub(crate) async fn hold_switch(&self) {
        if let Some(hold) = &self.cfg.test_hold_switch {
            hold.parked.fetch_add(1, Ordering::SeqCst);
            if let Ok(permit) = hold.release.acquire().await {
                permit.forget();
            }
        }
    }

    /// The test hook `SwitchHold::park_resend`: parks a resend after the
    /// check of its dead letter and before its job is queued.
    async fn hold_resend(&self) {
        if let Some(hold) = &self.cfg.test_hold_switch
            && hold.park_resend.load(Ordering::SeqCst)
        {
            hold.resend_parked.fetch_add(1, Ordering::SeqCst);
            if let Ok(permit) = hold.resend_release.acquire().await {
                permit.forget();
            }
        }
    }

    fn kind(&self, name: &str) -> Option<Arc<Kind>> {
        lock(&self.kinds).get(name).cloned()
    }

    /// The logical time of a new turn (I15).
    fn logical_time(&self, parent_time: u64) -> u64 {
        // Mutation testing of the DST harness only (ADR 0004 §7).
        if self.cfg.mutation == Some(Mutation::WallClockTime) {
            return self.env.clock.wall_ms();
        }
        self.clock.next(self.env.clock.as_ref(), parent_time)
    }

    /// Runs an input on its actor: a migrate turn first when the code's
    /// schema version is ahead of the actor's, then the input's own turn.
    /// A re-run repeats its recorded turn exactly.
    // One admitted turn's inputs; grouping them would only move the same
    // names into a struct the caller unpacks again.
    #[allow(clippy::too_many_arguments)]
    async fn run_job(
        &self,
        actor: &ActorRef,
        mut input: pb::Input,
        key: pb::CausalKey,
        parent_time: u64,
        subject: Option<String>,
        mut rerun: Option<Rerun>,
        origin: OperationOrigin,
        born: Born,
        progress: &mut JobProgress<'_>,
    ) -> Result<TurnResult, ApiError> {
        // A first run has nothing in the log yet; a re-run's turn began
        // before, and a full blob store's retry is a re-run once it
        // wrote its `TurnBegin`.
        progress.may_have_run = rerun.is_some();
        origin.check()?;
        self.check_alive()?;
        let checked_timer =
            progress.turn_permit.is_some() && matches!(input.kind, Some(pb::input::Kind::Timer(_)));
        if !checked_timer
            && let Some(answered) = self.check_new_input(actor, &input, rerun.as_ref())?
        {
            return Ok(answered);
        }
        if let Some(hold) = &self.cfg.test_hold_switch {
            hold.arrived.fetch_add(1, Ordering::SeqCst);
        }
        let (kind, mut epoch) = self.start_code(&actor.kind, &origin).await?;
        let Some(mut kind) = kind else {
            let message = format!("no deployed kind {:?}", actor.kind);
            // What the failed record holds of an erased subject is its
            // tombstone, never plaintext sealed again (crate::erasure).
            self.tombstone_predating(&mut input, rerun.as_mut(), born);
            // An open turn is closed under its own execution id, or its
            // open_turns row would outlive the failure and the next start
            // would run it again (and it would keep the log from compaction).
            return match rerun {
                Some(r) => {
                    self.close_open_turn(
                        r.begin,
                        r.recorded,
                        ErrorCode::ActorNotFound,
                        message,
                        true,
                        born,
                    )
                    .await
                }
                None => {
                    self.record_unrun(
                        actor,
                        None,
                        epoch,
                        input,
                        key,
                        parent_time,
                        ErrorCode::ActorNotFound,
                        message,
                        origin.clone(),
                        born,
                        &mut progress.may_have_run,
                    )
                    .await
                }
            };
        };
        // The turn's own provenance, taken before its input is checked: an
        // erasure that begins after the check finds everything the turn holds
        // predating it (crate::erasure). The turn counts for `privacy status`
        // while it runs.
        let (turn_born, _running) = self.running_turn();
        // The guest gets plaintext; an input of an erased subject can't run
        // (docs/design/m8-privacy.md §5), and neither can one holding a value,
        // plain or sealed, of a subject erased since the input came in (§6.8):
        // a re-run's recorded effects count as its input, also those that
        // hold an erased value already (`recorded_erased`): a wait for them
        // would never end.
        let refused = self.refusal(&mut input, &mut rerun, born);
        if let Some((code, message)) = refused {
            self.tombstone_predating(&mut input, rerun.as_mut(), born);
            return match rerun {
                Some(r) => {
                    self.close_open_turn(r.begin, r.recorded, code, message, true, born)
                        .await
                }
                None => {
                    self.record_unrun(
                        actor,
                        Some(&kind),
                        epoch,
                        input,
                        key,
                        parent_time,
                        code,
                        message,
                        origin.clone(),
                        born,
                        &mut progress.may_have_run,
                    )
                    .await
                }
            };
        }
        // What the turn records, sends and calls with is sealed against its
        // own provenance from here on (crate::erasure).
        let born = turn_born;
        if let Some(r) = rerun {
            let (version, migrate) = match &input.kind {
                Some(pb::input::Kind::Migrate(m)) => (m.to_schema_version, true),
                // The recorded code's schema version, not the current kind's:
                // a switch may have raised it since the turn began.
                _ => (
                    self.schema_of(&r.begin.code_hash)?
                        .unwrap_or(kind.version.schema_version)
                        .max(self.actor_schema_version(actor)?),
                    false,
                ),
            };
            return self
                .run_turn(
                    actor,
                    &kind,
                    input,
                    key,
                    parent_time,
                    subject,
                    version,
                    migrate,
                    epoch,
                    Some(r),
                    origin.clone(),
                    born,
                    progress,
                )
                .await;
        }
        let mut target = kind
            .version
            .schema_version
            .max(self.actor_schema_version(actor)?);
        // A migrate turn runs first when the code's schema version is ahead of
        // the actor's. If a switch swapped the code meanwhile, the input's
        // turn takes the new code (and migrates again if it must), so it
        // never starts with code older than the switch.
        loop {
            let from = self.actor_schema_version(actor)?;
            if target <= from {
                break;
            }
            let migrate = pb::Input {
                kind: Some(pb::input::Kind::Migrate(pb::MigrateInput {
                    from_schema_version: from,
                    to_schema_version: target,
                })),
            };
            let r = match self
                .run_turn(
                    actor,
                    &kind,
                    migrate,
                    causal::migrate(&key, actor),
                    parent_time,
                    None,
                    target,
                    true,
                    epoch,
                    None,
                    origin.clone(),
                    born,
                    progress,
                )
                .await
            {
                Ok(r) => r,
                Err(error) => {
                    if error.code == ErrorCode::BlobStoreFull {
                        progress.turn_permit = None;
                        progress.blob_input = Some(Box::new(input));
                    }
                    return Err(error);
                }
            };
            // The migration has a terminal record. Its begin cannot
            // belong to the next migration or the input's own turn.
            progress.begun = false;
            if !r.committed() {
                return self
                    .record_unrun(
                        actor,
                        Some(&kind),
                        epoch,
                        input,
                        key,
                        parent_time,
                        ErrorCode::TurnFailed,
                        format!(
                            "migration to schema version {target} failed in turn {}",
                            r.turn_id
                        ),
                        origin.clone(),
                        born,
                        &mut progress.may_have_run,
                    )
                    .await;
            }
            let (now, at) = self.start_code(&actor.kind, &origin).await?;
            epoch = at;
            match now {
                Some(now) if now.hash != kind.hash => {
                    kind = now;
                    target = kind
                        .version
                        .schema_version
                        .max(self.actor_schema_version(actor)?);
                }
                _ => break,
            }
        }
        self.run_turn(
            actor,
            &kind,
            input,
            key,
            parent_time,
            subject,
            target,
            false,
            epoch,
            None,
            origin,
            born,
            progress,
        )
        .await
    }

    /// A new input that must not run: a call already answered (its saved
    /// outcome), a message already delivered, a resend whose dead letter is
    /// gone, or a timer no longer pending. `None`: the input may run.
    fn check_new_input(
        &self,
        actor: &ActorRef,
        input: &pb::Input,
        rerun: Option<&Rerun>,
    ) -> Result<Option<TurnResult>, ApiError> {
        let branch = self.cfg.branch.clone();
        match &input.kind {
            Some(pb::input::Kind::Message(m)) if rerun.is_none() => {
                if m.source == pb::MessageSource::Call as i32
                    && let Some((lsn, mut outcome)) = self
                        .store
                        .db()
                        .call_outcome(&m.message_id)
                        .map_err(store_err)?
                {
                    // For its caller: a value of an erased subject is the
                    // erasure's tombstone, as in a live answer.
                    self.unseal_response(&mut outcome);
                    return Ok(Some(TurnResult {
                        turn_id: TurnId::on(branch, self.cfg.shard, lsn),
                        outcome,
                        scrubbed_with: None,
                    }));
                }
                if m.remote_call
                    && self
                        .store
                        .db()
                        .remote_outcome(&m.message_id, false)
                        .map_err(store_err)?
                        .is_some()
                {
                    return Err(ApiError::new(
                        ErrorCode::Unavailable,
                        "the remote call is already closed",
                    ));
                }
                if matches!(
                    pb::MessageSource::try_from(m.source),
                    Ok(pb::MessageSource::Actor | pb::MessageSource::Compensation)
                ) && let Some(lsn) =
                    self.store.db().delivery(&m.message_id).map_err(store_err)?
                {
                    return Err(internal(format!(
                        "message {} was already delivered in turn {}",
                        m.message_id,
                        TurnId::on(branch, self.cfg.shard, lsn)
                    )));
                }
                // The switch of a rollback via replay drops the held resends
                // it finds in the queues, but a resend that checked its dead
                // letter before the switch can be queued after it: it runs
                // only if the state it runs on still has the dead letter.
                // A connection resend is checked the same way below.
                if m.source == pb::MessageSource::DeadLetterResend as i32
                    && let Some(of) = TurnId::parse(&m.resend_of)
                    && self
                        .store
                        .db()
                        .dead_letter(of.lsn)
                        .map_err(store_err)?
                        .is_none()
                {
                    return Err(dead_letter_gone(of.lsn));
                }
            }
            Some(pb::input::Kind::Timer(t))
                if rerun.is_none()
                    && !self
                        .store
                        .db()
                        .timer_pending_at(&actor.kind, &actor.key, t.timer_id, t.due_ms)
                        .map_err(store_err)? =>
            {
                return Err(internal(format!(
                    "timer {} is no longer pending",
                    t.timer_id
                )));
            }
            // A connection resend queued after the switch (m13-rebase §3):
            // the same re-check as a message resend, before the turn starts.
            Some(pb::input::Kind::Connection(c))
                if rerun.is_none()
                    && let Some(of) = TurnId::parse(&c.resend_of)
                    && self
                        .store
                        .db()
                        .dead_letter(of.lsn)
                        .map_err(store_err)?
                        .is_none() =>
            {
                return Err(dead_letter_gone(of.lsn));
            }
            // The gateway sends an input until this shard has run it, each
            // once and the frames in order (ADR 0180).
            Some(pb::input::Kind::Connection(_)) if rerun.is_none() && self.edge.is_some() => {
                self.check_connection_input(input)?;
            }
            _ => {}
        }
        Ok(None)
    }

    /// Why an input cannot run: it is unreadable, or it or a result its
    /// re-run recorded holds a value of an erased subject. `None`: it can.
    fn refusal(
        &self,
        input: &mut pb::Input,
        rerun: &mut Option<Rerun>,
        born: Born,
    ) -> Option<(ErrorCode, String)> {
        match self.check_input(input) {
            Err(e) => Some(Node::unreadable_input(&e)),
            Ok(()) if self.predates_erasure(input, rerun.as_mut(), born) => Some((
                ErrorCode::SubjectErased,
                "the input belongs to an erased subject".to_owned(),
            )),
            Ok(())
                if rerun
                    .as_ref()
                    .is_some_and(|r| self.recorded_erased(&r.recorded)) =>
            {
                Some((
                    ErrorCode::SubjectErased,
                    "a result the turn recorded belongs to an erased subject".to_owned(),
                ))
            }
            Ok(()) => None,
        }
    }

    /// The schema version of `actor`'s state; 0 for an actor without a row.
    fn actor_schema_version(&self, actor: &ActorRef) -> Result<u32, ApiError> {
        Ok(self
            .store
            .db()
            .actor(&actor.kind, &actor.key)
            .map_err(store_err)?
            .map_or(0, |a| a.schema_version))
    }

    /// A turn's code and configuration epoch, taken together under the
    /// switch gate (ADR 0013).
    async fn start_code(
        &self,
        kind: &str,
        origin: &OperationOrigin,
    ) -> Result<(Option<Arc<Kind>>, u64), ApiError> {
        loop {
            let _start = match origin {
                OperationOrigin::Internal => self.gate.start().await,
                OperationOrigin::Request(authority) => tokio::select! {
                    biased;
                    () = authority.cancelled() => return Err(ApiError::new(ErrorCode::Unauthenticated, "queued actor request revoked at switch gate")),
                    held = self.gate.start() => held,
                },
            };
            let epoch = self.epoch.load(Ordering::Acquire);
            // In a cluster of several shards, a turn starts only under the
            // epoch every shard has (M16): not before the barrier of a new
            // configuration, nor on a shard still copying one.
            if self.barrier_allows(epoch) {
                return Ok((self.kind(kind), epoch));
            }
            drop(_start);
            self.check_alive()?;
            self.env.clock.sleep(Duration::from_millis(20)).await;
        }
    }

    /// The schema version of the code `hash` in its `Deployment` (a re-run's
    /// recorded code).
    fn schema_of(&self, hash: &[u8]) -> Result<Option<u32>, ApiError> {
        Ok(self
            .store
            .db()
            .deployments()
            .map_err(store_err)?
            .into_iter()
            .flat_map(|(_, d)| d.kinds)
            .find(|k| k.code_hash == hash)
            .map(|k| k.schema_version))
    }

    /// The configuration of `epoch` and the kind's limits under it.
    pub(crate) fn config_at(&self, epoch: u64) -> Arc<Config> {
        lock(&self.config).at(epoch)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_turn(
        &self,
        actor: &ActorRef,
        kind: &Kind,
        input: pb::Input,
        key: pb::CausalKey,
        parent_time: u64,
        subject: Option<String>,
        schema_version: u32,
        migrate: bool,
        epoch: u64,
        rerun: Option<Rerun>,
        origin: OperationOrigin,
        born: Born,
        progress: &mut JobProgress<'_>,
    ) -> Result<TurnResult, ApiError> {
        origin.check()?;
        let original_execution = match &origin {
            OperationOrigin::Request(authority) => authority.clone(),
            OperationOrigin::Internal => self.native_recovery_authority()?,
        };
        let started = self.env.clock.monotonic();
        let clock = self.env.clock.clone();
        let _timer = kronik_metrics::timer(
            "kronik_turn_duration_seconds",
            ("kind", &actor.kind),
            move || clock.monotonic(),
        );
        let me = self.arc()?;
        let (execution_id, seed, time, epoch, program, code_hash, recorded, recovery_begin) =
            match rerun {
                Some(r) => {
                    let config = self.config_at(r.begin.config_epoch);
                    if let Err(error) = self
                        .prepare_recorded_secrets(
                            &r.begin,
                            &r.recorded,
                            &config,
                            original_execution.clone(),
                        )
                        .await
                    {
                        if error.code == ErrorCode::SecretVersionGone {
                            return Box::pin(
                                self.fail_recorded_secret(r.begin, r.recorded, error.code, born),
                            )
                            .await;
                        }
                        return Err(error);
                    }
                    let seed: [u8; 32] =
                        r.begin.random_seed.as_slice().try_into().map_err(|_| {
                            ApiError::new(ErrorCode::StorageCorrupt, "TurnBegin with a bad seed")
                        })?;
                    let hash = CodeHash::from_slice(&r.begin.code_hash).ok_or_else(|| {
                        ApiError::new(ErrorCode::StorageCorrupt, "TurnBegin with a bad code hash")
                    })?;
                    if r.begin.engine_version != kronik_runtime::ENGINE_VERSION {
                        tracing::warn!(
                            recorded = %r.begin.engine_version,
                            running = kronik_runtime::ENGINE_VERSION,
                            "re-running a turn recorded by another engine version"
                        );
                    }
                    let program = self.code.get(&hash).map_err(internal)?;
                    (
                        r.begin.execution_id.clone(),
                        seed,
                        r.begin.logical_time_ms,
                        r.begin.config_epoch,
                        program,
                        hash,
                        Some({
                            let mut recorded = r.recorded;
                            self.unseal_effects(&mut recorded);
                            recorded
                        }),
                        Some(r.begin),
                    )
                }
                None => (
                    random_id(&self.env)?,
                    self.env.random_bytes::<32>()?,
                    self.logical_time(parent_time),
                    epoch,
                    kind.program.clone(),
                    kind.hash,
                    None,
                    None,
                ),
            };
        let config = self.config_at(epoch);
        let kind_limits = config.limits(&actor.kind);
        let limits = turn_limits(&kind_limits);
        let call_chain = match &input.kind {
            Some(pb::input::Kind::Message(m)) => {
                m.call_chain.iter().map(ActorRef::from_pb).collect()
            }
            _ => Vec::new(),
        };
        // One log record holds everything the turn records (#26): the
        // budget starts with what the record holds before any effect.
        let mut guest_input = self.guest_input(&input);
        let input_cost = crate::record_budget::input_cost(&mut guest_input);
        let record_limit = self.turn_record_limit();
        let base = crate::record_budget::base_cost(
            &actor.to_pb(),
            &code_hash.0,
            &key,
            time,
            &seed,
            input_cost,
            epoch,
        );
        if base > record_limit {
            // Not even a failed record could hold this input within the
            // budget. A new input: nothing of the turn was written, and it is
            // refused like a body over the limit.
            let Some(begin) = recovery_begin else {
                return Err(ApiError::new(
                    ErrorCode::PayloadTooLarge,
                    format!(
                        "the input of {actor} needs {base} bytes of its turn's record, which \
                         holds at most {record_limit}; the turn did not run"
                    ),
                ));
            };
            // An open turn whose TurnBegin an earlier release wrote, before
            // this budget existed: refusing it would leave it open, run it
            // again at every start and keep its segment from retention for
            // ever. Close it as failed under its own execution id.
            tracing::warn!(
                actor = %actor,
                execution_id = %begin.execution_id,
                needed = base,
                limit = record_limit,
                "the input of an open turn does not fit in a turn's record under this release's \
                 budget: the turn is closed as failed without running again"
            );
            return Box::pin(self.close_open_turn(
                begin,
                recorded.unwrap_or_default(),
                ErrorCode::TurnTooLarge,
                format!(
                    "the turn's input needs {base} bytes of its record, which holds at \
                         most {record_limit}: the turn, begun by an earlier release, did not \
                         run again"
                ),
                false,
                born,
            ))
            .await;
        }
        let input = Arc::new(input);
        let fx = TurnFx::new(
            me,
            TurnSpec {
                actor: actor.clone(),
                execution_id: execution_id.clone(),
                causal_key: key.clone(),
                time,
                started: self.env.clock.monotonic(),
                config,
                limits: kind_limits,
                call_chain,
                budget: crate::record_budget::Budget::new(record_limit, base),
                blob_threshold: (self.blobs.is_some() && program.reads_blobs())
                    .then(|| kind_limits.blob_threshold()),
                begin: recovery_begin.unwrap_or_else(|| pb::TurnBegin {
                    execution_id: execution_id.clone(),
                    actor: Some(actor.to_pb()),
                    code_hash: code_hash.0.to_vec(),
                    engine_version: kronik_runtime::ENGINE_VERSION.into(),
                    causal_key: Some(key.clone()),
                    logical_time_ms: time,
                    random_seed: seed.to_vec(),
                    input: None,
                    config_epoch: epoch,
                }),
                recorded,
                origin: origin.clone(),
                born,
            },
            input.clone(),
            original_execution,
        );
        let sql = Arc::new(Mutex::new(SqlTurn::new(
            self.store.clone(),
            actor,
            TurnOpts {
                seed,
                time_ms: time as i64,
                default_subject: subject.clone(),
                migrate,
                sql_budget: limits.fuel,
                max_bytes: kind_limits.sql_bytes_per_actor,
            },
        )));
        let req = TurnRequest {
            actor: actor.clone(),
            causal_key: key.clone(),
            logical_time_ms: time,
            seed,
            input: guest_input,
            limits,
            subject,
        };
        let state = Arc::new(KvView {
            store: self.store.clone(),
            actor: actor.clone(),
            sealer: self.sealer.clone(),
        });
        let permit = match &progress.turn_permit {
            Some(_) if migrate => None,
            Some(_) => progress.turn_permit.take(),
            None => Some(tokio::select! {
                biased;
                () = async { match &origin { OperationOrigin::Internal => std::future::pending::<()>().await, OperationOrigin::Request(authority) => authority.cancelled().await } } => {
                    return Err(ApiError::new(ErrorCode::Unauthenticated, "queued actor request revoked"));
                }
                permit = self.permits.acquire() => permit.map_err(|_| ApiError::new(ErrorCode::Unavailable, "the node is stopping"))?,
            }),
        };
        origin.check()?;
        self.check_alive()?;
        progress.may_have_run |= !migrate;
        self.probe.turns_run.fetch_add(1, Ordering::Relaxed);
        // The turn's blob host (M25), when the node runs with blobs. It and
        // its lease live until the turn's record is applied.
        let turn_blobs = self.turn_blobs(actor, &fx, kind_limits, &input, born);
        let run = program
            .run_with_blobs(
                req,
                state,
                Some(Box::new(SqlHandle(sql.clone()))),
                Some(Arc::new(Gate(fx.clone()))),
                turn_blobs
                    .clone()
                    .map(|host| Arc::new(host) as Arc<dyn kronik_runtime::BlobHost>),
            )
            .await;
        drop(permit);
        // The gate knows the append succeeded even if the applier has
        // not reached it yet. Capture it before any error can return or
        // the effect state is taken to build the terminal record.
        progress.begun = lock(&fx.state).begun;
        let mut out = match run {
            Ok(out) => out,
            Err(kronik_runtime::RunError::Prerequisite(code)) => {
                return Box::pin(self.fail_prerequisite(&sql, &fx, &execution_id, code, born))
                    .await;
            }
            // Not recorded: the worker runs the turn again once the blob
            // store has room (ADR 0117 §9).
            Err(kronik_runtime::RunError::BlobStoreFull(message)) => {
                let _ = lock(&sql).end(false, &[] as &[(&str, &[u8])]);
                progress.stash_blob_wait(fx.admitted_begin(), lock(&fx.state).last_result_lsn);
                return Err(ApiError::new(ErrorCode::BlobStoreFull, message));
            }
            // The blob store's disk failed: what it holds durably is
            // unknown, so the node stops, as for a failure of its log; the
            // restart runs an open turn again (M25 §4.7).
            Err(kronik_runtime::RunError::BlobIo(message)) => {
                let _ = lock(&sql).end(false, &[] as &[(&str, &[u8])]);
                let message = format!("the blob store failed: {message}");
                tracing::error!(actor = %actor, "{message}");
                self.fatal.set(message.clone());
                return Err(ApiError::new(ErrorCode::Unavailable, message));
            }
            // A blob the turn needs is gone (never expected): running the
            // turn again cannot help, so a turn that wrote its TurnBegin is
            // closed as failed under its execution id with the effects in
            // its log, and one that did not fails without a record. A re-run
            // that missed the blob before its guest asked for a recorded
            // call again still closes with that call (#1551).
            Err(kronik_runtime::RunError::BlobMissing(message)) => {
                let _ = lock(&sql).end(false, &[] as &[(&str, &[u8])]);
                if progress.begun {
                    let effects = self.logged_effects(&fx, &execution_id).await?;
                    return Box::pin(self.close_open_turn(
                        fx.admitted_begin(),
                        effects,
                        ErrorCode::BlobMissing,
                        message,
                        false,
                        born,
                    ))
                    .await;
                }
                return Err(ApiError::new(ErrorCode::BlobMissing, message));
            }
            Err(e) => {
                let _ = lock(&sql).end(false, &[] as &[(&str, &[u8])]);
                return Err(internal(e));
            }
        };
        drop(out.sql.take());
        let mut fxs = std::mem::take(&mut *lock(&fx.state));
        fxs.input = None;
        let causal_id = causal::causal_id(&key);
        emit_logs(
            actor,
            &causal_id,
            &execution_id,
            std::mem::take(&mut out.logs),
            || fxs.output_matcher(),
        );

        let (sql_changes, sql_schema) = Self::end_sql(
            &sql,
            &mut out,
            &crate::effects::secret_patterns(&fxs.secrets),
        );
        // Only new guest data is prepared here; receipts and cleanup intents
        // already carry their immutable disclosure policy.
        let closed_host_trap = out.outcome.kind == pb::OutcomeKind::Trap as i32
            && out.outcome.error_code == ErrorCode::HostRedactionFailure.as_str()
            && out.outcome.message.is_empty()
            && out.outcome.output.is_none()
            && out.writes.is_empty()
            && out.messages.is_empty()
            && out.timers.is_empty();
        let disclosure = if closed_host_trap {
            // The common runtime trap already discarded all unjournaled data.
            // Do not repeat a failed matcher construction and strand the turn.
            Ok(())
        } else {
            fxs.output_matcher()
                .and_then(|matcher| crate::scrub::output(&mut out, &matcher))
        };
        // Output larger than one log record can hold: the turn fails with
        // TURN_TOO_LARGE below, and none of it (prepared or not) is kept.
        let output_too_large = matches!(
            disclosure,
            Err(kronik_effects::http::ScrubError::OutputLimit)
        );
        if output_too_large {
            out.writes.clear();
            out.messages.clear();
            out.timers.clear();
            out.outcome = crate::record_budget::too_large_outcome(record_limit);
        }
        let strict_preparation = disclosure.is_ok() && !closed_host_trap;
        if let Some(left) = &self.cfg.test_fail_closes
            && kronik_proto::connection::input(Some(&input))
                .is_some_and(|c| matches!(c.event, Some(pb::connection_input::Event::Close(_))))
            && left
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            return Err(internal(
                "injected failure of a close turn's output scrubbing",
            ));
        }
        if let Err(error) = disclosure
            && !output_too_large
        {
            // end_turn captured SQL facts and rolled back its savepoint;
            // none of these local buffers has been appended or applied.
            // A NEW post-runtime failure is not a durable effect 11 or a
            // synthetic terminal trap after the Runtime Store is gone.
            return Err(internal(error));
        }
        // An empty proven scope carries no scrubbed identity: report absence so
        // a live result equals the same turn's idempotent replay (which cannot
        // reconstruct a distinguishably empty scope from its saved outcome).
        let scrubbed_with = if strict_preparation {
            fxs.take_secret_scope().filter(|scope| !scope.is_empty())
        } else {
            None
        };
        // A turn that does not commit after an effect whose outcome is unknown
        // ends with EFFECT_OUTCOME_UNKNOWN, also when its record is too large:
        // `fit` and `fail` decide it on the final record, as a replay does.
        let committed = out.committed();
        // Calls whose callee may still commit (#30), and, when this is the
        // callee's turn of a call, that call's message id.
        let timed_out: std::collections::BTreeSet<u32> = fxs
            .records
            .iter()
            .filter(|e| e.timed_out_call())
            .map(|e| e.ordinal)
            .collect();
        let call_message_id = match &input.kind {
            Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Call as i32 => {
                Some(m.message_id.clone())
            }
            _ => None,
        };
        let open_input = kronik_proto::connection::input(Some(&input))
            .filter(|c| matches!(c.event, Some(pb::connection_input::Event::Open(_))))
            .cloned();
        let mut record = pb::TurnRecord {
            execution_id,
            actor: Some(actor.to_pb()),
            code_hash: code_hash.0.to_vec(),
            engine_version: kronik_runtime::ENGINE_VERSION.into(),
            causal_key: Some(key.clone()),
            logical_time_ms: time,
            random_seed: seed.to_vec(),
            input: Some(Arc::unwrap_or_clone(input)),
            effects: std::mem::take(&mut fxs.records),
            writes: out.writes,
            messages: out.messages,
            timers: out.timers,
            outcome: Some(out.outcome),
            fuel_used: out.fuel_used,
            sql_changes,
            compensations: if committed {
                Vec::new()
            } else {
                fxs.compensations.clone()
            },
            sql_schema,
            blob_refs: if committed {
                std::mem::take(&mut out.blob_refs)
            } else {
                Vec::new()
            },
            config_epoch: epoch,
            memory_peak_bytes: out.memory_peak_bytes,
            schema_version: if committed { schema_version } else { 0 },
            connection_ops: if committed {
                std::mem::take(&mut out.connection_ops)
            } else {
                Vec::new()
            },
            duration_us: u64::try_from(
                self.env
                    .clock
                    .monotonic()
                    .saturating_sub(started)
                    .as_micros(),
            )
            .unwrap_or(u64::MAX),
            // Stamped just before the append (`stamp_released`).
            released_logical_time_ms: 0,
        };
        // A record over the budget fails with TURN_TOO_LARGE and keeps its
        // input, effects and compensations, which the gate kept within it.
        self.fit_record(
            actor,
            &mut record,
            &fxs.compensations,
            output_too_large,
            record_limit,
            input_cost,
        );
        let mut outcome = record.outcome.clone().unwrap_or_default();
        let mut committed = outcome.kind == pb::OutcomeKind::Committed as i32;
        let mut messages = Self::delivery_targets(if committed {
            &record.messages
        } else {
            &record.compensations
        });
        let mut timers = if committed {
            record.timers.clone()
        } else {
            Vec::new()
        };
        let mut connection_ops = if committed {
            record.connection_ops.clone()
        } else {
            Vec::new()
        };
        let authorized = !fxs.begun && matches!(&origin, OperationOrigin::Request(_));
        let completion = if fxs.begun {
            OperationOrigin::Internal
        } else {
            origin
        };
        // A record never precedes its blobs (ADR 0117 §4): the turn's
        // blobs are named durably first. Without room the turn is not
        // recorded and runs again.
        if let Some(blobs) = &turn_blobs
            && let Err(error) = blobs.ensure_durable().await
        {
            return Err(match error {
                error if error.is_store_full() => {
                    let mut begin = fx.admitted_begin();
                    if begin.input.is_none() {
                        begin.input = record.input.take();
                    }
                    progress.stash_blob_wait(begin, fxs.last_result_lsn);
                    ApiError::new(ErrorCode::BlobStoreFull, error.to_string())
                }
                // Naming the blobs failed on disk: the node stops, as for
                // a failure of its log (M25 §4.7).
                kronik_blob::BlobError::Io { context, source } => {
                    let message = format!("the blob store failed: {context}: {source}");
                    tracing::error!(actor = %actor, "{message}");
                    self.fatal.set(message.clone());
                    ApiError::new(ErrorCode::Unavailable, message)
                }
                other => internal(other),
            });
        }
        // Test hook: the record is built and its blobs are durable.
        crate::test_hold(
            self.cfg.test_hold.as_ref(),
            &self.env.fs,
            crate::HoldPoint::BeforeCommit,
            self.env.clock.as_ref(),
        )
        .await;
        // An erasure that began while the turn ran: its values of the subject
        // become tombstones, in the record and in what it sends (§6.8): its
        // messages and compensations, the frames and closes the hub writes
        // to its connections' clients (M24), and its answer to whoever asked
        // (an HTTP response, a reply, an open's accept headers), who may be
        // another party than the subject (ADR 0123). A saved response that an
        // idempotent retry gets holds the same tombstones.
        let mut record = Record::TurnRecord(record);
        let mut fence = self.seal_born(&mut record, born).await?;
        // Its SQL may reference or change rows that went with the erasure
        // (ADR 0159): then its record could not be applied, so it fails.
        if let Some(why) = self.erased_under(&record, born)? {
            drop(fence);
            if let Record::TurnRecord(t) = &mut record {
                tracing::warn!(
                    actor = %actor,
                    execution_id = %t.execution_id,
                    error = %why,
                    "the turn's SQL depends on rows of a subject erased while it ran: it fails"
                );
                crate::record_budget::erased(t, &fxs.compensations);
                outcome = t.outcome.clone().unwrap_or_default();
                messages = Self::delivery_targets(&t.compensations);
            }
            committed = false;
            timers.clear();
            connection_ops.clear();
            fence = self.seal_born(&mut record, born).await?;
        }
        drop(fxs.compensations);
        self.tombstone_handoff(born, &mut connection_ops, &mut outcome);
        // Mutation testing of the DST harness only (M24 §14): the frames go
        // out before the record is even appended. DST's C3 must catch it.
        let delivered_early =
            self.cfg.mutation == Some(Mutation::DeliverBeforeFsync) && !connection_ops.is_empty();
        if delivered_early {
            self.hub.deliver(actor, &connection_ops);
        }
        self.stamp_released(&mut record);
        let lsn = self.commit_origin(record, completion).await;
        drop(fence);
        let lsn = lsn?;
        // An erasure may begin as soon as the fence is dropped: what is
        // handed over from here on is checked again (#1549).
        self.tombstone_handoff(born, &mut connection_ops, &mut outcome);
        drop(turn_blobs);
        if authorized {
            Self::observe_turn(&actor.kind, Some(&outcome));
        }
        // M24 §4.3: the record is fsynced and applied; the connection
        // opens (or not), and the buffered frames and closes go to their
        // writers, before messages, timers and the turn's result.
        let open = open_input.as_ref();
        if let Some(edge) = &self.edge {
            if open.is_some() || !connection_ops.is_empty() {
                let open = open.map(|c| (c, &outcome));
                // Boxed: most turns send nothing.
                Box::pin(edge.deliver(self, actor, lsn, open, &connection_ops, born)).await;
            }
        } else {
            if let Some(c) = open {
                self.hub.settle_open(actor, c, &outcome);
            }
            if !connection_ops.is_empty() && !delivered_early {
                self.hub.deliver(actor, &connection_ops);
            }
        }
        if committed {
            for (to, id, _) in messages {
                self.enqueue_mailbox(to, id);
            }
        } else {
            self.deliver_compensations(&key, &timed_out, messages, lsn);
        }
        // The callee's turn of a call whose caller failed after the call
        // timed out: the compensation it released (#30).
        if let Some(call_message_id) = &call_message_id
            && let Some(row) = self.released_compensation(call_message_id, lsn)
        {
            self.enqueue_mailbox(row.to, row.message_id);
        }
        if !timers.is_empty() {
            let now = self.timer_now();
            let mut w = lock(&self.wheel);
            for t in &timers {
                if t.kind == pb::TimerOpKind::Schedule as i32 {
                    w.add(actor.clone(), t.timer_id, t.due_ms, now);
                } else {
                    w.remove(actor, t.timer_id);
                }
            }
            drop(w);
            self.wheel_notify.notify_one();
        }
        // The edge's delivery may have waited for the gateway: the answer is
        // checked again as it is handed over (#1549).
        self.tombstone_handoff(born, &mut [], &mut outcome);
        Ok(TurnResult {
            turn_id: self.turn_id(lsn),
            outcome,
            scrubbed_with,
        })
    }

    /// Replaces what a turn hands over of a subject whose erasure began after
    /// `born` with the erasure's tombstone (ADR 0123): its frames and closes,
    /// and its answer. Done under the erasure fence and again at each
    /// handoff after it, because an erasure can begin and finish between the
    /// two (#1549).
    fn tombstone_handoff(
        &self,
        born: Born,
        ops: &mut [pb::ConnectionOp],
        outcome: &mut pb::Outcome,
    ) {
        let marks = lock(&self.erasure_marks);
        marks.tombstone_connection_ops(born, ops);
        marks.tombstone(born, |f| {
            kronik_proto::sealables::outcome_mut(Some(outcome), f);
        });
    }

    /// The turn's blob host (M25) when the node runs with blobs: its test
    /// hook, its input's lease and its erasure guard, attached to `fx`.
    fn turn_blobs(
        &self,
        actor: &ActorRef,
        fx: &Arc<TurnFx>,
        kind_limits: KindLimits,
        input: &pb::Input,
        born: Born,
    ) -> Option<crate::blobs::TurnBlobs> {
        let turn_blobs = self.blobs.as_ref().map(|store| {
            crate::blobs::TurnBlobs::new(
                store.clone(),
                if self.cfg.branch == "main" {
                    kronik_blob::Space::Main
                } else {
                    kronik_blob::Space::Fork(self.cfg.branch.clone())
                },
                self.env.clone(),
                self.sealer.clone(),
                crate::blobs::TurnBlobs::secrets_of(fx.clone()),
                kind_limits.blob_bytes_per_actor,
                crate::blobs::HostOptions::production(),
                Some(crate::blobs::Holds {
                    store: self.store.clone(),
                    actor: actor.clone(),
                }),
            )
        });
        // Test hook: stop after a guest's writer finished its blob.
        if let (Some(blobs), Some(hold)) = (&turn_blobs, &self.cfg.test_hold)
            && hold.point == crate::HoldPoint::BlobFinished
        {
            blobs.after_finish(hold.clone(), self.env.fs.clone());
        }
        if let Some(blobs) = &turn_blobs {
            blobs.lease_input(input);
        }
        if let Some(blobs) = &turn_blobs {
            // A subject erased while the turn runs: its blobs are neither read
            // nor written any more (m8-privacy §6.8, M26 §9.3).
            let node = self.me.clone();
            blobs.guard_erasures(Arc::new(move |subject: &str| {
                node.upgrade()
                    .is_some_and(|n| lock(&n.erasure_marks).predates(subject, born).is_some())
            }));
            let node = self.me.clone();
            blobs.grant_keys(Arc::new(move |subject: String| {
                let node = node.clone();
                Box::pin(async move {
                    let node = node.upgrade().ok_or("the node stopped")?;
                    node.grant_key(&subject).await.map_err(|e| e.message)
                })
            }));
            fx.attach_blobs(blobs.clone());
        }
        turn_blobs
    }

    /// A turn the runtime stopped on a recorded effect's prerequisite
    /// (`RunError::Prerequisite`): unavailable for now, or failed with
    /// `SECRET_VERSION_GONE` under its execution id with its effects.
    async fn fail_prerequisite(
        &self,
        sql: &Mutex<SqlTurn>,
        fx: &TurnFx,
        execution_id: &str,
        code: ErrorCode,
        born: Born,
    ) -> Result<TurnResult, ApiError> {
        if let Err(message) = lock(sql).end(false, &[] as &[(&str, &[u8])]) {
            self.fatal.set(message.clone());
            return Err(ApiError::new(ErrorCode::Unavailable, message));
        }
        if matches!(code, ErrorCode::SecretUnavailable | ErrorCode::Unavailable) {
            if fx.rerun() {
                self.note_unavailable_result(execution_id, lock(&fx.state).last_result_lsn);
            }
            return Err(ApiError::new(
                code,
                "An immutable recorded effect prerequisite is temporarily unavailable",
            ));
        }
        let canonical = self.logged_effects(fx, execution_id).await?;
        Box::pin(self.fail_recorded_secret(
            fx.admitted_begin(),
            canonical,
            ErrorCode::SecretVersionGone,
            born,
        ))
        .await
    }

    /// The effects to close the open turn of `fx` with: those in the log
    /// (`open_effects`), read once the last result this attempt appended is
    /// applied, and any result the attempt holds that is not there yet. A
    /// re-run holds a recorded result only once its guest asked for it again,
    /// so the log is the whole list (#1551). A fatal node does not wait: the
    /// turn stays open.
    async fn logged_effects(
        &self,
        fx: &TurnFx,
        execution_id: &str,
    ) -> Result<Vec<pb::EffectRecord>, ApiError> {
        let last = lock(&fx.state).last_result_lsn;
        self.wait_applied_or_fatal(last).await?;
        let mut canonical = self
            .store
            .db()
            .open_effects(execution_id)
            .map_err(store_err)?;
        let state = std::mem::take(&mut *lock(&fx.state));
        for effect in state.records {
            if !canonical
                .iter()
                .any(|record| record.ordinal == effect.ordinal)
            {
                canonical.push(effect);
            }
        }
        canonical.sort_by_key(|effect| effect.ordinal);
        Ok(canonical)
    }

    /// Ends the turn's SQL: its schema changes and changesets when it
    /// committed; a failure to end fails the turn and drops its output.
    fn end_sql(
        sql: &Mutex<SqlTurn>,
        out: &mut kronik_runtime::TurnOutput,
        secret_patterns: &[(&str, &[u8])],
    ) -> (Vec<pb::SqlChangeset>, Vec<pb::SqlSchemaChange>) {
        let mut sql_changes = Vec::new();
        let mut sql_schema = Vec::new();
        match lock(sql).end(out.committed(), secret_patterns) {
            Ok(Some(t)) => {
                sql_schema = t
                    .ddl
                    .into_iter()
                    .map(|statement| pb::SqlSchemaChange { statement })
                    .collect();
                sql_changes = t
                    .changesets
                    .into_iter()
                    .map(|(subject, cs)| pb::SqlChangeset {
                        changeset: Some(pb::Sealable::new_plain(subject, cs)),
                    })
                    .collect();
            }
            Ok(None) => {}
            Err(msg) => {
                out.outcome = pb::Outcome {
                    kind: pb::OutcomeKind::Failed as i32,
                    error_code: ErrorCode::TurnFailed.as_str().into(),
                    message: msg,
                    output: None,
                };
                out.writes.clear();
                out.messages.clear();
                out.timers.clear();
            }
        }
        (sql_changes, sql_schema)
    }

    /// Fits the turn's record into the turn budget, or fails it with
    /// TURN_TOO_LARGE, and fails a record a reader could not decode.
    fn fit_record(
        &self,
        actor: &ActorRef,
        record: &mut pb::TurnRecord,
        compensations: &[pb::OutboundMessage],
        output_too_large: bool,
        record_limit: usize,
        input_cost: usize,
    ) {
        let fitted = if output_too_large {
            crate::record_budget::fail(record, compensations, record_limit, input_cost)
        } else {
            crate::record_budget::fit(record, compensations, record_limit, input_cost)
        };
        match fitted {
            crate::record_budget::Fit::Fits => {}
            crate::record_budget::Fit::Over => {
                // Only a legacy input can be left: the budget above already
                // refused that case before the guest ran.
                let bytes = Record::TurnRecord(record.clone()).encoded_len();
                let limit = self.record_limit();
                tracing::error!(
                    actor = %actor,
                    execution_id = %record.execution_id,
                    bytes,
                    limit,
                    "the turn's failed record is over the turn budget even without its effects \
                     and compensations (its input alone is); it fits the log only within its \
                     record limit, and the log refuses it otherwise"
                );
            }
            _ => tracing::warn!(
                actor = %actor,
                stripped = fitted == crate::record_budget::Fit::Stripped,
                "the turn's record did not fit in one log record: it fails with TURN_TOO_LARGE"
            ),
        }
        // Defense in depth (review R-1): a record a reader of the log could
        // not decode is never written. Only a host bug produces one; the
        // turn fails instead, keeping its effects. (Sealing changes no
        // reference; `commit` checks the sealed record again.)
        if let Some(why) = undecodable(record) {
            tracing::error!(
                actor = %actor,
                execution_id = %record.execution_id,
                error = %why,
                "the turn's record would not decode (a host bug): the turn fails"
            );
            crate::record_budget::invalid(record, compensations, why);
        }
    }

    /// How many jobs wait in `actor`'s queue (tests).
    #[doc(hidden)]
    pub fn queued_jobs(&self, actor: &ActorRef) -> usize {
        lock(&self.actors)
            .get(actor)
            .map_or(0, |slot| slot.queue.len())
    }

    /// How many turns have taken their provenance and not ended: running,
    /// or waiting for a worker permit (tests: a turn that waits for a permit
    /// runs across an erasure that begins meanwhile, crate::erasure).
    #[doc(hidden)]
    pub fn running_turns(&self) -> usize {
        lock(&self.running_born).len()
    }

    /// What a value the node takes in now is born at (crate::erasure).
    pub fn born_now(&self) -> Born {
        lock(&self.erasure_marks).now()
    }

    /// Deletes `subject`'s keys with `erase` (the keystore's erasure) behind
    /// the erasure fence: what the node holds from before is marked as
    /// predating the erasure, and the mark goes again when the keystore
    /// refuses. The fence returned is held until the `Erasure` record is
    /// applied ([`Node::commit_erasure`]): no turn commits from the check
    /// here, over every record in the log, until then (ADR 0159).
    pub(crate) async fn erase_keys(
        &self,
        subject: &str,
        erase: impl FnOnce() -> Result<u32, ApiError>,
    ) -> Result<(u32, ErasureFence), ApiError> {
        let fence = ErasureFence(self.erase_lock.clone().write_owned().await);
        // A turn whose append outlived its caller let go of the fence early.
        let head = self.log_barrier().await?;
        tokio::select! {
            biased;
            () = self.store.applied.wait(head) => {}
            msg = self.fatal.wait() => return Err(ApiError::new(ErrorCode::Unavailable, msg)),
        }
        self.check_erasure(subject)?;
        let undo = lock(&self.erasure_marks).begin(subject);
        match erase() {
            Ok(key_version) => {
                lock(&self.erasure_marks).keys_erased(subject, key_version);
                Ok((key_version, fence))
            }
            Err(error) => {
                lock(&self.erasure_marks).undo(undo);
                Err(error)
            }
        }
    }

    /// Seals a record a turn writes, whose values came from `born`: a value
    /// of a subject erased since then becomes that erasure's tombstone
    /// instead of being sealed under a key version newer than the erased
    /// ones; the rest is sealed as [`Node::seal`] does (crate::erasure).
    /// Hold the guard until the record is appended: no erasure begins in
    /// between, so the record lands before the `Erasure` record or knows of
    /// it.
    pub(crate) async fn seal_born(
        &self,
        record: &mut Record,
        born: Born,
    ) -> Result<tokio::sync::RwLockReadGuard<'_, ()>, ApiError> {
        loop {
            let fence = self.erase_lock.read().await;
            lock(&self.erasure_marks).tombstone(born, |f| {
                kronik_proto::sealables::record_mut(record, &mut *f);
            });
            let Some(subject) = self.try_seal(record)? else {
                return Ok(fence);
            };
            // Without the fence: shard 0 may refuse until this shard has
            // copied the subject's erasure.
            drop(fence);
            self.grant_key(&subject).await?;
        }
    }

    /// Why a turn's sealed record cannot be applied after an erasure that
    /// began since `born`. Hold the fence of [`Node::seal_born`].
    fn erased_under(&self, record: &Record, born: Born) -> Result<Option<String>, ApiError> {
        let Record::TurnRecord(t) = record else {
            return Ok(None);
        };
        if !lock(&self.erasure_marks).any_after(born) {
            return Ok(None);
        }
        self.store.sql_apply_error(t).map_err(store_err)
    }

    /// Registers a turn with its birth generation until the guard drops
    /// (crate::erasure).
    fn running_turn(&self) -> (Born, RunningTurn<'_>) {
        let generation = lock(&self.erasure_marks).current_generation();
        let id = self.next_running.fetch_add(1, Ordering::Relaxed);
        lock(&self.running_born).insert(id, generation);
        (Born::Gen(generation), RunningTurn { node: self, id })
    }

    /// The erased subjects a running turn may still hold values of: it began
    /// before their erasure was applied.
    pub(crate) fn running_predating(&self) -> std::collections::BTreeSet<String> {
        // The oldest turn predates every erasure a younger one does.
        let Some(oldest) = lock(&self.running_born).values().copied().min() else {
            return Default::default();
        };
        lock(&self.erasure_marks)
            .erased_after(oldest)
            .cloned()
            .collect()
    }

    /// The `Erasure` record of `subject` is applied at `lsn`: queued inputs
    /// lose their values of the subject from before it to its tombstones,
    /// so no plaintext of it stays in this process's queues.
    pub(crate) fn erasure_applied(&self, subject: &str, key_version: u32, lsn: Lsn, epoch: u64) {
        lock(&self.erasure_marks).recorded(subject, key_version, lsn, epoch);
        // As in queued_predating, take actors before marks and hold marks
        // for one job, not the whole queue. No mark holder waits for actors.
        let mut actors = lock(&self.actors);
        for slot in actors.values_mut() {
            for job in &mut slot.queue {
                let Queued::Ready(job) = job else { continue };
                let born = job.born;
                lock(&self.erasure_marks).tombstone(born, |f| {
                    kronik_proto::sealables::input_mut(Some(&mut job.input), &mut *f);
                    if let Some(r) = job.rerun.as_mut() {
                        kronik_proto::sealables::input_mut(r.begin.input.as_mut(), &mut *f);
                        for e in &mut r.recorded {
                            kronik_proto::sealables::effect_mut(e, &mut *f);
                        }
                    }
                });
            }
        }
    }

    /// Whether `input`, or a re-run's begin and recorded effects, hold a
    /// value of a subject erased since `born` (crate::erasure).
    fn predates_erasure(
        &self,
        input: &mut pb::Input,
        rerun: Option<&mut Rerun>,
        born: Born,
    ) -> bool {
        lock(&self.erasure_marks).any_predating(born, |f| {
            kronik_proto::sealables::input_mut(Some(input), &mut *f);
            if let Some(r) = rerun {
                kronik_proto::sealables::input_mut(r.begin.input.as_mut(), &mut *f);
                for e in &mut r.recorded {
                    kronik_proto::sealables::effect_mut(e, &mut *f);
                }
            }
        })
    }

    /// Replaces what [`Node::predates_erasure`] finds with the erasures'
    /// tombstones: a failed record keeps them, never the plaintext sealed
    /// again under a key version newer than the erasure.
    fn tombstone_predating(&self, input: &mut pb::Input, rerun: Option<&mut Rerun>, born: Born) {
        lock(&self.erasure_marks).tombstone(born, |f| {
            kronik_proto::sealables::input_mut(Some(input), &mut *f);
            if let Some(r) = rerun {
                kronik_proto::sealables::input_mut(r.begin.input.as_mut(), &mut *f);
                for e in &mut r.recorded {
                    kronik_proto::sealables::effect_mut(e, &mut *f);
                }
            }
        });
    }

    /// The erased subjects with plain values waiting in a queue from before
    /// their erasure. Their turns fail with `SUBJECT_ERASED` before guest
    /// code runs, but until then the plaintext is in this process's memory,
    /// so the erasure is still pending (crate::erasure).
    pub(crate) fn queued_predating(&self) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        let mut actors = lock(&self.actors);
        for slot in actors.values_mut() {
            for job in &mut slot.queue {
                let Queued::Ready(job) = job else { continue };
                let born = job.born;
                lock(&self.erasure_marks).predating_subjects(
                    born,
                    |f| {
                        kronik_proto::sealables::input_mut(Some(&mut job.input), &mut *f);
                        if let Some(r) = job.rerun.as_mut() {
                            for e in &mut r.recorded {
                                kronik_proto::sealables::effect_mut(e, &mut *f);
                            }
                        }
                    },
                    &mut out,
                );
            }
        }
        out
    }

    /// Records a failed turn for an input that could not run (no deployed
    /// kind, failed migration), so messages leave the mailbox and appear in
    /// the dead letters and the history. A new input only: an open turn is
    /// closed under its own execution id ([`Node::close_open_turn`]).
    /// `may_have_run` is set before the record can be in the log
    /// ([`JobProgress::may_have_run`]).
    #[allow(clippy::too_many_arguments)]
    async fn record_unrun(
        &self,
        actor: &ActorRef,
        kind: Option<&Kind>,
        epoch: u64,
        input: pb::Input,
        key: pb::CausalKey,
        parent_time: u64,
        code: ErrorCode,
        message: String,
        origin: OperationOrigin,
        born: Born,
        may_have_run: &mut bool,
    ) -> Result<TurnResult, ApiError> {
        origin.check()?;
        let time = self.logical_time(parent_time);
        let outcome = pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            error_code: code.as_str().into(),
            message,
            output: None,
        };
        let record = pb::TurnRecord {
            execution_id: random_id(&self.env)?,
            actor: Some(actor.to_pb()),
            code_hash: kind.map(|k| k.hash.0.to_vec()).unwrap_or_default(),
            engine_version: kronik_runtime::ENGINE_VERSION.into(),
            causal_key: Some(key),
            logical_time_ms: time,
            input: Some(input),
            outcome: Some(outcome.clone()),
            config_epoch: epoch,
            ..Default::default()
        };
        let authorized = matches!(&origin, OperationOrigin::Request(_));
        let mut record = Record::TurnRecord(record);
        let fence = self.seal_born(&mut record, born).await?;
        self.check_alive()?;
        *may_have_run = true;
        let lsn = self.commit_origin(record, origin).await;
        drop(fence);
        let lsn = lsn?;
        if authorized {
            Self::observe_turn(&actor.kind, Some(&outcome));
        }
        Ok(TurnResult {
            turn_id: self.turn_id(lsn),
            outcome,
            scrubbed_with: None,
        })
    }

    /// Appends a record and waits until it is applied.
    fn observe_turn(kind: &str, outcome: Option<&pb::Outcome>) {
        let outcome = outcome
            .and_then(|outcome| pb::OutcomeKind::try_from(outcome.kind).ok())
            .map(|kind| kronik_metrics::enum_label(kind.as_str_name(), "OUTCOME_KIND_"))
            .unwrap_or_default();
        kronik_metrics::inc(
            "kronik_turns_total",
            &[("kind", kind), ("outcome", &outcome)],
        );
    }

    /// Test hook (`SwitchHold::park_turn_commit`, issue #126): parks a turn
    /// that is about to append its record, while it holds the turn-commit
    /// read lock, so a test can start a switch in the window the switch must
    /// wait out.
    async fn hold_turn_commit(&self, record: &Record) {
        let Some(hold) = &self.cfg.test_hold_switch else {
            return;
        };
        if !matches!(record, Record::TurnRecord(_)) || !hold.park_turn_commit.load(Ordering::SeqCst)
        {
            return;
        }
        hold.turn_commit_parked.fetch_add(1, Ordering::SeqCst);
        if let Ok(permit) = hold.turn_commit_release.acquire().await {
            permit.forget();
        }
    }

    pub(crate) async fn commit(&self, mut record: Record) -> Result<Lsn, ApiError> {
        self.seal_granted(&mut record).await?;
        self.decodable(&record)?;
        let erased_blobs = self.refs_erased_blobs(&record);
        if let Record::TurnRecord(turn) = &record {
            Self::observe_turn(
                turn.actor
                    .as_ref()
                    .map(|actor| actor.kind.as_str())
                    .unwrap_or_default(),
                turn.outcome.as_ref(),
            );
        }
        let commit = match &record {
            Record::TurnRecord(_) => Some(self.gate.commit().await),
            _ => None,
        };
        self.hold_turn_commit(&record).await;
        let lsn = match self.log.append(record).await {
            Ok(lsn) => lsn,
            Err(e) if e.is_refusal() => return Err(refused(&e)),
            Err(e) => {
                self.fatal.set(e.stop());
                return Err(ApiError::new(ErrorCode::Unavailable, e.to_string()));
            }
        };
        // The switch may append its Deployment from here on: this record's
        // LSN is assigned and no switch can slot one in before it.
        drop(commit);
        tokio::select! {
            biased;
            () = self.store.applied.wait(lsn) => {}
            msg = self.fatal.wait() => return Err(ApiError::new(ErrorCode::Unavailable, msg)),
        }
        if erased_blobs {
            self.delete_erased_blobs_logged().await;
        }
        Ok(lsn)
    }

    /// Whether `record` references a blob whose subject's keys are gone
    /// through its key version: a turn that ran across the erasure, or an
    /// input refused for it. Applying it marks the blob erased, and its file
    /// must go then, not at the collector's next passes (M26 §9.3).
    fn refs_erased_blobs(&self, record: &Record) -> bool {
        if self.blobs.is_none() {
            return false;
        }
        let refs = kronik_proto::blobs::refs(record);
        if refs.iter().all(|r| r.subject.is_none()) {
            return false;
        }
        let marks = lock(&self.erasure_marks);
        refs.iter().any(|r| {
            r.subject
                .as_deref()
                .and_then(|subject| marks.erased_through(subject))
                .is_some_and(|through| r.key_version <= through)
        })
    }

    /// The largest record body this node's log appends: `MAX_RECORD`,
    /// unless a test lowered it.
    pub fn record_limit(&self) -> usize {
        self.log.record_limit()
    }

    /// The budget of one turn's record ([`crate::record_budget`]): the same
    /// for production turns and for their replays.
    pub fn turn_record_limit(&self) -> usize {
        crate::record_budget::turn_limit(self.log.record_limit())
    }

    pub(crate) async fn commit_authorized(
        &self,
        record: Record,
        authority: AuthLease,
    ) -> Result<Lsn, ApiError> {
        let record = self.seal_authorized(record, authority.clone()).await?;
        let erased_blobs = self.refs_erased_blobs(&record);
        let commit = match &record {
            Record::TurnRecord(_) => Some(self.gate.commit().await),
            _ => None,
        };
        self.hold_turn_commit(&record).await;
        let lsn = match self.log.append_authorized(record, authority).await {
            Ok(lsn) => lsn,
            Err(kronik_log::AuthorizedAppendError::Authority(error)) => return Err(error),
            Err(kronik_log::AuthorizedAppendError::Storage(error)) if error.is_refusal() => {
                return Err(refused(&error));
            }
            Err(kronik_log::AuthorizedAppendError::Storage(error)) => {
                self.fatal.set(error.stop());
                return Err(ApiError::new(ErrorCode::Unavailable, error.to_string()));
            }
        };
        // The switch may append its Deployment from here on: this record's
        // LSN is assigned and no switch can slot one in before it.
        drop(commit);
        tokio::select! {
            biased;
            () = self.store.applied.wait(lsn) => {}
            message = self.fatal.wait() => return Err(ApiError::new(ErrorCode::Unavailable, message)),
        }
        if erased_blobs {
            self.delete_erased_blobs_logged().await;
        }
        Ok(lsn)
    }

    async fn seal_authorized(
        &self,
        mut record: Record,
        authority: AuthLease,
    ) -> Result<Record, ApiError> {
        if !self.sealer.is_on() || !self.sealer.has_keystore() {
            return Ok(record);
        }
        let mut tagged = false;
        kronik_proto::sealables::record_mut(&mut record, &mut |value| {
            tagged |= value.subject.is_some()
                && matches!(value.value, Some(pb::sealable::Value::Plain(_)));
        });
        if !tagged {
            return Ok(record);
        }
        let node = self.arc()?;
        self.authorized_effect(authority, move || async move {
            node.seal_granted(&mut record).await?;
            Ok(record)
        })
        .await
    }

    pub(crate) async fn commit_origin(
        &self,
        record: Record,
        origin: OperationOrigin,
    ) -> Result<Lsn, ApiError> {
        // A turn waiting on the erasure fence must not append after that
        // commit failed and the node stopped (#1244).
        if let Some(fatal) = self.fatal() {
            return Err(ApiError::new(ErrorCode::Unavailable, fatal));
        }
        #[cfg(test)]
        if self.cfg.test_fail_erasure_commit && matches!(record, Record::Erasure(_)) {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "injected failure of the erasure commit",
            ));
        }
        if matches!(record, Record::Erasure(_)) {
            self.mark_state()?;
        }
        match origin {
            OperationOrigin::Internal => self.commit(record).await,
            OperationOrigin::Request(authority) => self.commit_authorized(record, authority).await,
        }
    }

    pub(crate) async fn append_origin(
        &self,
        record: Record,
        origin: OperationOrigin,
    ) -> Result<Lsn, ApiError> {
        match origin {
            OperationOrigin::Internal => self.append(record).await,
            OperationOrigin::Request(authority) => {
                let record = self.seal_authorized(record, authority.clone()).await?;
                match self.log.append_authorized(record, authority).await {
                    Ok(lsn) => Ok(lsn),
                    Err(kronik_log::AuthorizedAppendError::Authority(error)) => Err(error),
                    Err(kronik_log::AuthorizedAppendError::Storage(error))
                        if error.is_refusal() =>
                    {
                        Err(refused(&error))
                    }
                    Err(kronik_log::AuthorizedAppendError::Storage(error)) => {
                        self.fatal.set(error.stop());
                        Err(ApiError::new(ErrorCode::Unavailable, error.to_string()))
                    }
                }
            }
        }
    }

    pub(crate) async fn switch_authorized(
        &self,
        authority: &AuthLease,
    ) -> Result<tokio::sync::OwnedRwLockWriteGuard<()>, ApiError> {
        tokio::select! {
            biased;
            () = authority.cancelled() => Err(ApiError::new(ErrorCode::Unauthenticated, "request revoked while waiting for switch gate")),
            held = self.gate.switch() => Ok(held),
        }
    }

    pub(crate) async fn lock_deploy_authorized(
        &self,
        authority: &AuthLease,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, ApiError> {
        tokio::select! {
            biased;
            () = authority.cancelled() => Err(ApiError::new(ErrorCode::Unauthenticated, "Request revoked while waiting for the configuration lock")),
            held = self.deploy_lock.clone().lock_owned() => Ok(held),
        }
    }

    /// Admission for an exact non-log effect, never for a later unknown log record.
    pub async fn authorized_effect<T, F, Fut>(
        &self,
        authority: AuthLease,
        effect: F,
    ) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ApiError>> + Send + 'static,
    {
        let slot = tokio::select! {
            biased;
            () = authority.cancelled() => return Err(ApiError::new(ErrorCode::Unauthenticated, "Request revoked while waiting for side-effect capacity")),
            slot = self.effect_slots.clone().acquire_owned() => slot
                .map_err(|_| ApiError::new(ErrorCode::Unavailable, "Side-effect worker closed"))?,
        };
        let (send, receive) = oneshot::channel::<()>();
        let retained = authority.clone();
        let task = self.env.spawn("authorized-effect", async move {
            let _slot = slot;
            let _authority = retained;
            if receive.await.is_ok() {
                Some(effect().await)
            } else {
                None
            }
        });
        let mut pending = Some(send);
        authority.admit(&mut || {
            pending
                .take()
                .ok_or_else(|| internal("Side effect admitted twice"))?
                .send(())
                .map_err(|_| ApiError::new(ErrorCode::Unavailable, "Side-effect worker stopped"))
        })?;
        if pending.is_some() {
            return Err(internal("Authority did not admit the side effect"));
        }
        task.await
            .flatten()
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "Side-effect worker stopped"))?
    }

    pub(crate) fn delivery_targets(
        messages: &[pb::OutboundMessage],
    ) -> Vec<(ActorRef, String, u32)> {
        messages
            .iter()
            .filter_map(|m| {
                Some((
                    ActorRef::from_pb(m.to.as_ref()?),
                    m.message_id.clone(),
                    m.ordinal,
                ))
            })
            .collect()
    }

    pub(crate) fn deliver_compensations(
        &self,
        key: &pb::CausalKey,
        timed_out: &std::collections::BTreeSet<u32>,
        messages: Vec<(ActorRef, String, u32)>,
        lsn: Lsn,
    ) {
        if !timed_out.is_empty() || !messages.is_empty() {
            self.wake_call_recovery();
        }
        for (to, id, ordinal) in messages {
            if timed_out.contains(&ordinal)
                && self
                    .released_compensation(&causal::message_id(key, ordinal), lsn)
                    .is_none()
            {
                continue;
            }
            self.enqueue_mailbox(to, id);
        }
    }

    /// Queues the callee's turn of a `call`.
    pub(crate) fn enqueue_call(
        &self,
        to: ActorRef,
        input: pb::Input,
        key: pb::CausalKey,
        time: u64,
        born: Born,
    ) -> oneshot::Receiver<Result<TurnResult, ApiError>> {
        let subject = match &input.kind {
            Some(pb::input::Kind::Message(m)) => body_subject(m.msg.as_ref()),
            _ => None,
        };
        let (tx, rx) = oneshot::channel();
        self.enqueue(
            to,
            Job {
                input,
                probe: None,
                causal_key: key,
                parent_time: time,
                subject,
                reply: Some(tx),
                rerun: None,
                origin: OperationOrigin::Internal,
                born,
            },
        );
        rx
    }

    /// The node itself, or `Unavailable` while it is stopping.
    pub(crate) fn arc(&self) -> Result<Arc<Node>, ApiError> {
        self.me()
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "the node is stopping"))
    }

    /// Checks a sealed record as a reader of the log will (Record::validate)
    /// before it is appended: one that failed would stop every later start,
    /// shipping and replay at its LSN. Only a bug produces one; it is
    /// refused with INTERNAL and not written, so the log stays readable.
    fn decodable(&self, record: &Record) -> Result<(), ApiError> {
        record.validate().map_err(|e| {
            let message = format!(
                "a record of kind {} failed validation before it was appended (a bug; it was \
                 not written): {e}",
                record.kind()
            );
            tracing::error!("{message}");
            ApiError::new(ErrorCode::Internal, message)
        })
    }

    /// Appends one of the cluster's own records (`ClusterTerm`,
    /// `ClusterConfig`, `ClusterMeta`) for the member that leads this node's
    /// log (M16); resolves once a majority has it.
    pub async fn append_cluster_record(&self, record: Record) -> Result<Lsn, ApiError> {
        if !matches!(
            record,
            Record::ClusterTerm(_) | Record::ClusterConfig(_) | Record::ClusterMeta(_)
        ) {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("record kind {} is not a cluster record", record.kind()),
            ));
        }
        self.append(record).await
    }

    /// Appends a record and resolves after its fsync (not its apply).
    pub(crate) async fn append(&self, mut record: Record) -> Result<Lsn, ApiError> {
        self.seal_granted(&mut record).await?;
        self.decodable(&record)?;
        self.log.append(record).await.map_err(|e| {
            if matches!(e, LogError::PromotionTimeout) {
                return ApiError::new(ErrorCode::Unavailable, e.to_string());
            }
            if e.is_refusal() {
                return refused(&e);
            }
            self.fatal.set(e.stop());
            ApiError::new(ErrorCode::Unavailable, e.to_string())
        })
    }

    /// Queues a root input and returns the receiver of its result.
    fn start_root(
        &self,
        actor: ActorRef,
        root_id: String,
        input: pb::Input,
        subject: Option<String>,
        origin: OperationOrigin,
    ) -> oneshot::Receiver<Result<TurnResult, ApiError>> {
        let (tx, rx) = oneshot::channel();
        self.enqueue(
            actor,
            Job {
                input,
                probe: None,
                causal_key: causal::root(root_id),
                parent_time: 0,
                subject,
                reply: Some(tx),
                rerun: None,
                origin,
                born: self.born_now(),
            },
        );
        rx
    }

    async fn wait_root(
        &self,
        mut reply: oneshot::Receiver<Result<TurnResult, ApiError>>,
        root: &str,
        authority: AuthLease,
    ) -> Result<TurnResult, ApiError> {
        tokio::select! {
            biased;
            () = authority.cancelled() => {
                let mut removed = false;
                for slot in lock(&self.actors).values_mut() {
                    slot.queue.retain(|job| {
                        let Some(job) = job.ready() else { return true };
                        // A connection resend's root id is the causal key, not message_id (#193).
                        let matches = job.causal_key.root == root && job.causal_key.path.is_empty();
                        if matches && let Some(lsn) = job.resend_of() { lock(&self.resending).remove(&lsn); }
                        removed |= matches;
                        !matches
                    });
                }
                if removed {
                    if self.gave_up_shard() {
                        return Err(not_begun());
                    }
                    return Err(ApiError::new(ErrorCode::Unauthenticated, "queued request revoked"));
                }
                // A worker already owns it; its final append either refuses or completes an admitted operation.
                reply.await.unwrap_or_else(|_| Err(ApiError::new(ErrorCode::Unavailable, "the turn was abandoned")))
            }
            result = &mut reply => result.unwrap_or_else(|_| Err(ApiError::new(ErrorCode::Unavailable, "the turn was abandoned"))),
        }
    }

    /// Admits new work: refused when the node has stopped, or when its
    /// log's file system is below `[log] disk_reserve`. Actions that free
    /// space or are needed in an incident (rollback, promote, approvals,
    /// guard records, `foreign remove`, revoke, limits, erasure) use
    /// [`Node::check_alive`].
    pub fn check_running(&self) -> Result<(), ApiError> {
        self.check_alive()?;
        if let Some(free) = self.disk_below_reserve() {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                format!(
                    "the log's file system has {} MiB free, less than [log] disk_reserve \
                     ({} MiB): new inputs and changes wait until there is room",
                    free >> 20,
                    self.cfg.disk_reserve >> 20
                ),
            )
            .with_hint(
                "Free disk space on the data directory's file system (foreign actors' data, \
                 old snapshots), or lower [log] disk_reserve. Rollback, promote, \
                 `foreign remove`, revoke, limits and erasure still work.",
            ));
        }
        Ok(())
    }

    /// The free bytes of the log's file system when they are below
    /// `[log] disk_reserve` (`/v1/health`, metrics), else None.
    pub fn disk_below_reserve(&self) -> Option<u64> {
        self.disk_free()
            .filter(|free| *free < self.cfg.disk_reserve)
    }

    /// The blob store's free bytes when it is below `[blobs]
    /// disk_reserve` (M25): no new blobs are written.
    pub fn blobs_below_reserve(&self) -> Option<u64> {
        self.blobs.as_ref()?.below_reserve()
    }

    /// How many closed segments a reseal has rewritten in place since this
    /// node started. The encoded records behind the tip change with each, so
    /// what a reader cached of them is stale (#1359).
    pub fn segments_rewritten(&self) -> u64 {
        self.segments_rewritten.load(Ordering::Acquire)
    }

    /// How often retention compacted the index rows (tests, R2-cost).
    #[doc(hidden)]
    pub fn db_compactions(&self) -> u64 {
        self.db_compactions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The audit export's floor under retention, which the exporter sets.
    pub fn retention_hold(&self) -> &crate::snapshots::RetentionHold {
        &self.retention_hold
    }

    /// The shipper's floor under retention (#1118), which its loop sets: the
    /// bucket has every closed segment through it. Its age is the time since
    /// the last round that left nothing to ship. Held while the node ships.
    pub fn ship_hold(&self) -> &Arc<crate::snapshots::RetentionHold> {
        &self.ship_hold
    }

    /// The free bytes of the log's file system (read every second), when
    /// `[log] disk_reserve` is set and a reading succeeded (`u64::MAX`
    /// stands for no reading yet).
    pub fn disk_free(&self) -> Option<u64> {
        self.measured_disk_free()
            .filter(|_| self.cfg.disk_reserve > 0)
    }

    /// The last reading of free disk, with or without a reserve: the
    /// `hold_release` of the audit and the ship hold needs it either way.
    pub(crate) fn measured_disk_free(&self) -> Option<u64> {
        let free = self.disk_free.load(Ordering::Relaxed);
        (free != u64::MAX).then_some(free)
    }

    /// How many bytes new work may still write before the log's file
    /// system reaches `[log] disk_reserve`, as of the last reading. None
    /// without a reserve or a reading.
    pub fn disk_budget(&self) -> Option<u64> {
        self.disk_free()
            .map(|free| free.saturating_sub(self.cfg.disk_reserve))
    }

    /// Refused only when the node has stopped: for the actions that must
    /// work on a full disk too (their records are small).
    pub(crate) fn check_alive(&self) -> Result<(), ApiError> {
        match self.fatal() {
            Some(f) => Err(ApiError::new(ErrorCode::Unavailable, f)),
            None => Ok(()),
        }
    }

    fn check_message(&self, kind: &str, msg: &pb::Message) -> Result<(), ApiError> {
        if !self.kind_exists(kind) {
            return Err(ApiError::new(
                ErrorCode::ActorNotFound,
                format!("no deployed kind {kind:?}"),
            ));
        }
        let len = match msg.body.as_ref().and_then(|b| b.value.as_ref()) {
            Some(pb::sealable::Value::Plain(b)) => b.len(),
            _ => 0,
        };
        let limit = self.config_now().limits(kind).message_bytes;
        if len as u64 > limit {
            return Err(ApiError::new(
                ErrorCode::PayloadTooLarge,
                format!("the message is {len} bytes, the limit is {limit}"),
            ));
        }
        Ok(())
    }

    /// `kronik send`: an operator message as a root input; waits for the turn.
    pub async fn send(
        &self,
        actor: ActorRef,
        mut msg: pb::Message,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<Option<TurnResult>, ApiError> {
        authority.check()?;
        // The log requires a message body (an empty one when absent).
        if msg.body.is_none() {
            msg.body = Some(pb::Sealable::new_plain(None, Vec::new()));
        }
        self.check_running()?;
        self.check_message(&actor.kind, &msg)?;
        // A reference is an authorization (M26 §2): an operator's message
        // names none; only actors pass references on.
        if !msg.blobs.is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "an operator message carries no blobs",
            ));
        }
        if dry_run {
            return Ok(None);
        }
        let root = random_id(&self.env)?;
        let subject = body_subject(Some(&msg));
        let input = pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::Operator as i32,
                sender: None,
                msg: Some(msg),
                message_id: root.clone(),
                sent_logical_time_ms: 0,
                resend_of: String::new(),
                audit: Some(audit),
                ..Default::default()
            })),
        };
        let rx = self.start_root(
            actor,
            root.clone(),
            input,
            subject,
            OperationOrigin::Request(authority.clone()),
        );
        self.wait_root(rx, &root, authority).await.map(Some)
    }

    /// `kronik dead-letters resend`: the dead letter's message as a new root
    /// input; waits for the turn.
    pub async fn resend(
        &self,
        lsn: Lsn,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<Option<TurnResult>, ApiError> {
        authority.check()?;
        self.check_running()?;
        let id = self.turn_id(lsn);
        let dl = self
            .store
            .db()
            .dead_letter(lsn)
            .map_err(store_err)?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::DeadLetterNotFound,
                    format!("no dead letter {id}"),
                )
            })?;
        if let Some(by) = dl.resent_as {
            return Err(ApiError::new(
                ErrorCode::DeadLetterAlreadyResent,
                format!("dead letter {id} was resent as {}", self.turn_id(by)),
            ));
        }
        // M24 §4.9: a failed frame or close turn runs again as a new root
        // input of the connection's owner: the same connection, the same
        // incoming seq and frame or the same close, with `resend_of` and
        // the audit. A closed connection's frames are then dropped.
        if let Some(pb::input::Kind::Connection(c)) = &dl.input.kind {
            if !self.kind_exists(&dl.actor.kind) {
                return Err(ApiError::new(
                    ErrorCode::ActorNotFound,
                    format!("no deployed kind {:?}", dl.actor.kind),
                ));
            }
            if dry_run {
                return Ok(None);
            }
            self.hold_resend().await;
            let root = random_id(&self.env)?;
            if !lock(&self.resending).insert(lsn) {
                return Err(ApiError::new(
                    ErrorCode::DeadLetterAlreadyResent,
                    format!("dead letter {id} is being resent"),
                ));
            }
            let mut input = c.clone();
            input.resend_of = id.to_string();
            input.audit = Some(audit);
            let subject = kronik_proto::connection::input_subject(&input);
            let rx = self.start_root(
                dl.actor,
                root.clone(),
                pb::Input {
                    kind: Some(pb::input::Kind::Connection(input)),
                },
                subject,
                OperationOrigin::Request(authority.clone()),
            );
            return self.wait_root(rx, &root, authority).await.map(Some);
        }
        // A resent compensation keeps the call it compensates, so its
        // success resolves the orphan.
        let (sender, msg, compensates) = match dl.input.kind {
            Some(pb::input::Kind::Message(m)) => (m.sender, m.msg, m.compensates),
            Some(pb::input::Kind::Timer(t)) => (None, t.msg, String::new()),
            _ => {
                return Err(internal(format!(
                    "dead letter {id} has neither a message nor a timer"
                )));
            }
        };
        let msg = msg.ok_or_else(|| internal(format!("dead letter {id} has no message")))?;
        self.check_message(&dl.actor.kind, &msg)?;
        if dry_run {
            return Ok(None);
        }
        self.hold_resend().await;
        let root = random_id(&self.env)?;
        if !lock(&self.resending).insert(lsn) {
            return Err(ApiError::new(
                ErrorCode::DeadLetterAlreadyResent,
                format!("dead letter {id} is being resent"),
            ));
        }
        let subject = body_subject(Some(&msg));
        let input = pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::DeadLetterResend as i32,
                sender,
                msg: Some(msg),
                message_id: root.clone(),
                sent_logical_time_ms: 0,
                resend_of: id.to_string(),
                audit: Some(audit),
                compensates,
                ..Default::default()
            })),
        };
        let rx = self.start_root(
            dl.actor,
            root.clone(),
            input,
            subject,
            OperationOrigin::Request(authority.clone()),
        );
        self.wait_root(rx, &root, authority).await.map(Some)
    }

    fn timer_done(&self, actor: &ActorRef, id: u64) {
        if lock(&self.wheel).done(actor, id) {
            self.wheel_notify.notify_one();
        }
    }

    /// Puts a timer whose row could not be read back on the wheel at its
    /// original due time, so the next `take_due` retries the read (#280).
    /// shortcut: retries at the timer loop's 1 ms floor while the read keeps
    /// failing; give it a backoff if an outage ever makes that noisy.
    fn timer_retry(&self, actor: &ActorRef, id: u64, due_ms: u64) {
        let now = self.timer_now();
        let mut w = lock(&self.wheel);
        // done() ends this fire; a later schedule of the same id that a turn
        // added meanwhile stays on the wheel and must not be clobbered.
        if !w.done(actor, id) {
            w.add(actor.clone(), id, due_ms, now);
        }
        drop(w);
        self.wheel_notify.notify_one();
    }

    fn load_timer(&self, actor: &ActorRef, id: u64, due_ms: u64) -> Option<Job> {
        if lock(&self.wheel).due(actor, id).is_some() {
            self.timer_done(actor, id);
            return None;
        }
        let payload = self
            .store
            .db()
            .timer_at(&actor.kind, &actor.key, id, due_ms);
        let (msg, causal_key, lsn) = match payload {
            Ok(Some(row)) => row,
            Ok(None) => {
                self.timer_done(actor, id);
                return None;
            }
            Err(error) => {
                // A failed read is not a missing timer (#280): put the id
                // back on the wheel so take_due retries, instead of
                // silently dropping the wake until the process restarts.
                tracing::warn!(
                    actor = %actor,
                    timer_id = id,
                    error = %error,
                    "reading the timer row failed; the timer stays scheduled"
                );
                self.timer_retry(actor, id, due_ms);
                return None;
            }
        };
        let subject = body_subject(Some(&msg));
        Some(Job {
            input: pb::Input {
                kind: Some(pb::input::Kind::Timer(pb::TimerInput {
                    timer_id: id,
                    msg: Some(msg),
                    due_ms,
                    scheduled_by: self.turn_id(lsn).to_string(),
                })),
            },
            probe: None,
            causal_key,
            parent_time: due_ms,
            subject,
            reply: None,
            rerun: None,
            origin: OperationOrigin::Internal,
            born: Born::Lsn(lsn),
        })
    }

    /// The configuration of the current epoch.
    /// The foreign actors' host (forks start copies through it, M14).
    pub fn foreign_host(&self) -> Option<Arc<dyn kronik_effects::foreign::ForeignHost>> {
        self.foreign.clone()
    }

    pub fn config_now(&self) -> Arc<Config> {
        let epoch = self.epoch.load(Ordering::Acquire);
        self.config_at(epoch)
    }

    pub(crate) fn hold_after_call(&self) -> bool {
        self.cfg.test_hold_after_call
    }

    pub(crate) fn hold_after_send_now(&self) -> bool {
        self.cfg.test_hold_after_send_now
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Reads one record of this branch's log.
    pub async fn read_record(&self, lsn: Lsn) -> Result<Option<Committed>, ApiError> {
        self.read_record_in(&mut self.reader.position_reader(), lsn)
            .await
    }

    /// [`Self::read_record`] through `log`, which keeps the segment it read
    /// open for the reads after (#1947).
    pub async fn read_record_in(
        &self,
        log: &mut PositionReader<'_>,
        lsn: Lsn,
    ) -> Result<Option<Committed>, ApiError> {
        let Some(t) = self.store.db().turn(lsn).map_err(store_err)? else {
            return Ok(None);
        };
        log.read(t.lsn, t.pos).await.map(Some).map_err(log_err)
    }

    /// Logical time of the latest turn with `lsn <= at_most`. `None` when
    /// no turn has been applied at or before that point (logical time has
    /// not started; only turns advance it).
    pub async fn logical_time_at(&self, at_most: Lsn) -> Result<Option<u64>, ApiError> {
        let turn = self.store.db().latest_turn_at(at_most).map_err(store_err)?;
        self.logical_time_of(turn).await
    }

    /// Logical time of the earliest turn with `lsn > after`. `None` when
    /// no later turn has been applied.
    pub async fn logical_time_after(&self, after: Lsn) -> Result<Option<u64>, ApiError> {
        let turn = self
            .store
            .db()
            .earliest_turn_after(after)
            .map_err(store_err)?;
        self.logical_time_of(turn).await
    }

    /// Logical time of the turn `turn` indexes; `None` without one.
    async fn logical_time_of(
        &self,
        turn: Option<kronik_store::db::TurnRef>,
    ) -> Result<Option<u64>, ApiError> {
        let Some(t) = turn else {
            return Ok(None);
        };
        let c = self.reader.read_at(t.pos).await.map_err(log_err)?;
        Ok(match c.record {
            Record::TurnRecord(r) => Some(r.logical_time_ms),
            Record::TurnBegin(b) => Some(b.logical_time_ms),
            _ => None,
        })
    }
}

/// The subject tag on a message body: live delivery uses it as the
/// receiving turn's default subject, and so does replay.
pub fn body_subject(msg: Option<&pb::Message>) -> Option<String> {
    msg.and_then(|m| m.body.as_ref())
        .and_then(|b| b.subject.clone())
}

/// `matcher` is the turn's output matcher, built only for a turn that logged.
fn emit_logs(
    actor: &ActorRef,
    causal_id: &str,
    execution_id: &str,
    mut logs: Vec<LogEvent>,
    matcher: impl FnOnce() -> Result<
        kronik_effects::http::CompiledScrubber<'static>,
        kronik_effects::http::ScrubError,
    >,
) {
    use zeroize::Zeroize as _;
    if logs.is_empty() {
        return;
    }
    if matcher()
        .and_then(|matcher| crate::scrub::logs(&mut logs, &matcher))
        .is_err()
    {
        for event in &mut logs {
            event.message.zeroize();
            for (name, value) in &mut event.fields {
                name.zeroize();
                value.zeroize();
            }
        }
        logs.clear();
        logs.push(LogEvent {
            level: "warn",
            message: crate::scrub::WITHHELD.into(),
            fields: Vec::new(),
        });
    }
    for event in logs {
        // All free fields are already prepared. Rendering does not rescan
        // generated markers or concatenate raw data before the bound check.
        let size = event
            .fields
            .iter()
            .map(|(name, value)| name.len() + value.len() + 2)
            .sum();
        let mut fields = String::with_capacity(size);
        for (index, (name, value)) in event.fields.iter().enumerate() {
            if index != 0 {
                fields.push(' ');
            }
            fields.push_str(name);
            fields.push('=');
            fields.push_str(value);
        }
        let message = event.message.trim_end();
        macro_rules! ev {
            ($lvl:ident) => {
                tracing::$lvl!(
                    target: "kronik::guest",
                    actor = %actor,
                    causal_id,
                    execution_id,
                    fields = %fields,
                    "{}",
                    message
                )
            };
        }
        match event.level {
            "trace" => ev!(trace),
            "debug" => ev!(debug),
            "warn" => ev!(warn),
            "error" => ev!(error),
            _ => ev!(info),
        }
    }
}

fn turn_limits(l: &KindLimits) -> TurnLimits {
    let size = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
    TurnLimits {
        fuel: l.fuel,
        memory_bytes: size(l.memory_bytes),
        message_bytes: size(l.message_bytes),
        state_value_bytes: size(l.state_value_bytes),
        host_bytes: size(l.memory_bytes),
        blob_bytes: l.blob_bytes_per_actor,
        blob_threshold: l.blob_threshold(),
    }
}

/// Reads the free space of the log's file system every second into
/// `Node::disk_free`, and says when it crosses `[log] disk_reserve`. While
/// the audit or the ship hold has given way, it runs retention, at most once
/// a minute.
async fn disk_space_loop(node: Weak<Node>, dir: std::path::PathBuf) {
    const RETAIN_EVERY: Duration = Duration::from_secs(60);
    let mut low = false;
    let mut blobs_low = false;
    let mut retained_at: Option<Duration> = None;
    loop {
        let Some(n) = node.upgrade() else { return };
        match n.env.fs.available(dir.clone()).await {
            Ok(free) => {
                n.disk_free.store(free, Ordering::Relaxed);
                let now_low = free < n.cfg.disk_reserve;
                if now_low && !low {
                    tracing::error!(
                        free_mib = free >> 20,
                        reserve_mib = n.cfg.disk_reserve >> 20,
                        "the log's file system is below [log] disk_reserve: new inputs and changes are refused"
                    );
                } else if low && !now_low {
                    tracing::info!(
                        free_mib = free >> 20,
                        "free disk space is back above [log] disk_reserve"
                    );
                }
                low = now_low;
                let now = n.env.clock.monotonic();
                if retained_at.is_none_or(|t| now.saturating_sub(t) >= RETAIN_EVERY)
                    && n.retain_if_released(free).await
                {
                    retained_at = Some(now);
                }
            }
            Err(e) => {
                tracing::warn!(dir = %dir.display(), error = %e, "reading free disk space failed")
            }
        }
        if let Some(store) = &n.blobs {
            match store.refresh_free().await {
                Ok(free) => {
                    let now_low = store.below_reserve().is_some();
                    if now_low && !blobs_low {
                        tracing::error!(
                            free_mib = free >> 20,
                            "the blob store is below [blobs] disk_reserve: no new blobs are \
                             written, uploads that would be blobs are refused and turns that \
                             write blobs wait"
                        );
                    } else if blobs_low && !now_low {
                        tracing::info!(
                            free_mib = free >> 20,
                            "the blob store's free disk space is back above [blobs] disk_reserve"
                        );
                    }
                    blobs_low = now_low;
                }
                Err(e) => tracing::warn!(error = %e, "reading the blob store's free space failed"),
            }
        }
        let sleep = n.env.clock.sleep(Duration::from_secs(1));
        drop(n);
        sleep.await;
    }
}

/// Fires due timers: sleeps until the next timer is due, by logical time or
/// by its monotonic deadline ([`Wheel`]), or until a new timer arrives, then
/// queues one batch before yielding to the workers.
async fn timer_loop(node: Weak<Node>) {
    loop {
        let Some(n) = node.upgrade() else { return };
        let now = n.timer_now();
        let next = {
            let mut w = lock(&n.wheel);
            for (actor, id, due_ms) in w.take_due(now) {
                n.push_local(actor, Queued::Timer(id, due_ms));
            }
            w.next_wait(now)
        };
        let wait = next
            .unwrap_or(Duration::from_secs(60))
            .clamp(Duration::from_millis(1), Duration::from_secs(60));
        let sleep = n.env.clock.sleep(wait);
        let notify = n.wheel_notify.clone();
        drop(n);
        if next == Some(Duration::ZERO) {
            sleep.await;
            continue;
        }
        let notified = notify.notified();
        tokio::select! {
            biased;
            () = notified => {}
            () = sleep => {}
        }
    }
}

/// The methods a route may declare: the HTTP methods the gateway accepts,
/// and the pseudo-methods `WEBSOCKET` and `SSE` of connection routes (M24,
/// ADR 0113), which a WebSocket upgrade or an event-stream GET matches.
pub const METHODS: &[&str] = &[
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "WEBSOCKET",
    "SSE",
];

/// The pseudo-methods of connection routes (M24): a kind that declares one
/// must export `kronik:actor/connection-handler`.
pub const CONNECTION_METHODS: &[&str] = &["WEBSOCKET", "SSE"];

/// Whether two routes with the same normalized pattern serve the same
/// requests: the same method, or `SSE` and `GET`, which both answer a plain
/// GET (docs/design/m24-connections.md §2.5). `WEBSOCKET` and `GET` may
/// share a pattern: an upgrade matches only `WEBSOCKET` routes.
pub fn methods_conflict(a: &str, b: &str) -> bool {
    a == b || matches!((a, b), ("SSE", "GET") | ("GET", "SSE"))
}

/// `{name}` segments become `{}` so that patterns differing only in
/// parameter names compare equal.
pub fn normalize_pattern(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|s| if s.starts_with('{') { "{}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

fn validate_manifest(m: &pb::Manifest) -> Result<(), ApiError> {
    let bad = |msg: String| Err(ApiError::new(ErrorCode::BadRequest, msg));
    if !kronik_core::ids::valid_kind(&m.kind) {
        return bad(format!(
            "describe returned kind {:?}; kinds must match [a-z][a-z0-9-]{{0,62}}",
            m.kind
        ));
    }
    let mut seen = HashSet::new();
    for r in &m.routes {
        if !METHODS.contains(&r.method.as_str()) {
            return bad(format!("route method {:?} is not supported", r.method));
        }
        if !r.pattern.starts_with('/') {
            return bad(format!("route pattern {:?} must start with '/'", r.pattern));
        }
        let mut names = HashSet::new();
        for seg in r.pattern.split('/').skip(1) {
            if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                let ok = !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                if !ok || !names.insert(name) {
                    return bad(format!(
                        "route pattern {:?} has an invalid or repeated parameter {seg:?}",
                        r.pattern
                    ));
                }
            } else if seg.contains(['{', '}']) || (seg.is_empty() && r.pattern != "/") {
                return bad(format!(
                    "route pattern {:?} has an invalid segment {seg:?}",
                    r.pattern
                ));
            }
        }
        if !seen.insert((r.method.clone(), normalize_pattern(&r.pattern))) {
            return bad(format!("route {} {} is listed twice", r.method, r.pattern));
        }
    }
    // M24: an SSE and a GET route on one pattern would both answer a plain
    // GET, within one manifest as between kinds.
    for (i, a) in m.routes.iter().enumerate() {
        let norm = normalize_pattern(&a.pattern);
        if let Some(b) = m.routes[i + 1..].iter().find(|b| {
            a.method != b.method
                && methods_conflict(&a.method, &b.method)
                && normalize_pattern(&b.pattern) == norm
        }) {
            return Err(ApiError::new(
                ErrorCode::RouteConflict,
                format!(
                    "{} {} and {} {} both answer a GET of the same path",
                    a.method, a.pattern, b.method, b.pattern
                ),
            ));
        }
    }
    Ok(())
}

/// BAD_REQUEST when the manifest declares a WebSocket or SSE route but the
/// component has no `connection-handler` export (M24, ADR 0113): such a
/// route could open connections that no code handles.
fn check_connection_export(m: &pb::Manifest, handles_connections: bool) -> Result<(), ApiError> {
    if handles_connections
        || !m
            .routes
            .iter()
            .any(|r| CONNECTION_METHODS.contains(&r.method.as_str()))
    {
        return Ok(());
    }
    Err(ApiError::new(
        ErrorCode::BadRequest,
        format!(
            "kind {} declares WebSocket or SSE routes but its component does not export \
             kronik:actor/connection-handler; build it with an SDK from v0.5",
            m.kind
        ),
    ))
}

/// Why a turn's record would not decode, as `Record::validate` sees it.
fn undecodable(record: &mut pb::TurnRecord) -> Option<String> {
    let wrapped = Record::TurnRecord(std::mem::take(record));
    let checked = wrapped.validate();
    if let Record::TurnRecord(back) = wrapped {
        *record = back;
    }
    checked.err().map(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn applier(
    store: Arc<Store>,
    rebase: crate::rebase::RebaseCtx,
    mut rx: mpsc::UnboundedReceiver<Committed>,
    max: usize,
    fatal: Arc<Fatal>,
    runtime: Option<Arc<crate::secrets::SecretRuntime>>,
    hold: Option<(crate::TestHold, Arc<dyn kronik_core::env::Fs>)>,
    cut: Arc<records::AppliedCut>,
    clock: Arc<dyn kronik_core::env::Clock>,
) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < max {
            match rx.try_recv() {
                Ok(c) => batch.push(c),
                Err(_) => break,
            }
        }
        // Test hook: a turn's record is in the log and not applied.
        if let Some((hold, fs)) = &hold
            && batch
                .iter()
                .any(|c| matches!(c.record, Record::TurnRecord(_)))
        {
            crate::test_hold(
                Some(hold),
                fs,
                crate::HoldPoint::RecordAppended,
                clock.as_ref(),
            )
            .await;
        }
        let current = match &runtime {
            Some(runtime) => match runtime
                .begin_native_current_apply(&batch, &store, &rebase.reader)
                .await
            {
                Ok(current) => Some(current),
                // Availability-class publication failures are cache
                // maintenance, not durability: the records still apply, the
                // certified catalogue stays retired (reads stall fail-closed)
                // and the background rebuild retries. Corruption-class
                // failures stay fatal.
                Err(error)
                    if matches!(
                        error.code,
                        ErrorCode::SecretUnavailable | ErrorCode::Unavailable
                    ) =>
                {
                    tracing::warn!(
                        lsn = batch[0].lsn,
                        error = %error.message,
                        "native-current prepare unavailable; applying without the certified capture and retrying the rebuild"
                    );
                    runtime.schedule_rebuild();
                    None
                }
                Err(error) => {
                    fatal.set(format!(
                        "preparing current secret data at lsn {}: {}",
                        batch[0].lsn, error.message
                    ));
                    return;
                }
            },
            None => None,
        };
        if let Some(last) = batch.last() {
            cut.stage(last.lsn, last.pos);
        }
        if let Err(e) = rebase.apply(&store, &mut batch).await {
            cut.clear_staged();
            fatal.set(format!("applying lsn {}: {e}", batch[0].lsn));
            return;
        }
        cut.publish_staged();
        // The cache is the applied projection: applied secret rows register
        // into it as they apply (the certification's registry is fed by the
        // applier, not by later store queries racing the applier's lag).
        if let Some(runtime) = &runtime {
            for committed in &batch {
                if let Record::SecretVersion(row) = &committed.record {
                    runtime.register_applied(row.clone());
                }
            }
        }
        let current_cut = current
            .as_ref()
            .and_then(|current| current.as_ref())
            .map_or(0, |current| current.cut());
        if let (Some(runtime), Some(Some(current))) = (&runtime, current)
            && let Err(error) = runtime.finish_native_current_apply(current, &store)
        {
            // Availability-class: as above — degrade to uncertified and let
            // the background rebuild retry; corruption-class stays fatal.
            if matches!(
                error.code,
                ErrorCode::SecretUnavailable | ErrorCode::Unavailable
            ) {
                tracing::warn!(
                    lsn = batch[0].lsn,
                    error = %error.message,
                    "native-current publish unavailable; abandoning the in-flight apply bookkeeping and retrying the rebuild"
                );
                runtime.abandon_in_flight_apply(current_cut, store.applied.get());
                runtime.schedule_rebuild();
                continue;
            }
            fatal.set(format!(
                "publishing current secret data at lsn {}: {}",
                batch[0].lsn, error.message
            ));
            return;
        }
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    fn manifest(routes: &[(&str, &str)]) -> pb::Manifest {
        pb::Manifest {
            kind: "chat".into(),
            schema_version: 0,
            routes: routes
                .iter()
                .map(|(method, pattern)| pb::Route {
                    method: (*method).into(),
                    pattern: (*pattern).into(),
                })
                .collect(),
            capabilities: vec![],
        }
    }

    fn code(r: Result<(), ApiError>) -> Option<ErrorCode> {
        r.err().map(|e| e.code)
    }

    /// M24 §2.5: the pseudo-methods are route methods; SSE and GET on one
    /// pattern conflict within a manifest, WEBSOCKET and GET may share one.
    #[test]
    fn connection_routes_in_one_manifest() {
        let ok = |routes: &[(&str, &str)]| code(validate_manifest(&manifest(routes)));
        assert_eq!(
            ok(&[
                ("WEBSOCKET", "/chat/{key}/ws"),
                ("SSE", "/chat/{key}/events"),
                ("GET", "/chat/{key}/ws"),
                ("HEAD", "/chat/{key}/events"),
            ]),
            None
        );
        assert_eq!(
            ok(&[
                ("SSE", "/chat/{key}/events"),
                ("GET", "/chat/{room}/events")
            ]),
            Some(ErrorCode::RouteConflict)
        );
        assert_eq!(
            ok(&[
                ("GET", "/chat/{key}"),
                ("POST", "/x"),
                ("SSE", "/chat/{id}")
            ]),
            Some(ErrorCode::RouteConflict)
        );
        assert_eq!(
            ok(&[
                ("WEBSOCKET", "/chat/{key}/ws"),
                ("WEBSOCKET", "/chat/{k}/ws")
            ]),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(ok(&[("CONNECT", "/chat")]), Some(ErrorCode::BadRequest));
        assert_eq!(ok(&[("websocket", "/chat")]), Some(ErrorCode::BadRequest));
    }

    /// Issue #121: the host buffers a turn fills are bounded by its kind's
    /// memory limit, the same 64 MiB per-turn limit as its linear memories.
    #[test]
    fn the_host_budget_follows_the_memory_limit() {
        let mut limits = KindLimits::default();
        assert_eq!(turn_limits(&limits).host_bytes, 64 << 20);
        limits.memory_bytes = 128 << 20;
        assert_eq!(turn_limits(&limits).host_bytes, 128 << 20);
    }

    #[test]
    fn methods_conflict_on_the_same_requests() {
        assert!(methods_conflict("GET", "GET"));
        assert!(methods_conflict("WEBSOCKET", "WEBSOCKET"));
        assert!(methods_conflict("SSE", "SSE"));
        assert!(methods_conflict("SSE", "GET"));
        assert!(methods_conflict("GET", "SSE"));
        assert!(!methods_conflict("WEBSOCKET", "GET"));
        assert!(!methods_conflict("WEBSOCKET", "SSE"));
        assert!(!methods_conflict("SSE", "HEAD"));
        assert!(!methods_conflict("POST", "GET"));
    }

    /// ADR 0113: connection routes need the `connection-handler` export.
    #[test]
    fn connection_routes_need_the_export() {
        let m = manifest(&[("GET", "/chat/{key}"), ("SSE", "/chat/{key}/events")]);
        assert_eq!(code(check_connection_export(&m, true)), None);
        let err = check_connection_export(&m, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest);
        assert_eq!(
            err.message,
            "kind chat declares WebSocket or SSE routes but its component does not export \
             kronik:actor/connection-handler; build it with an SDK from v0.5"
        );
        let plain = manifest(&[("GET", "/chat/{key}")]);
        assert_eq!(code(check_connection_export(&plain, false)), None);
    }
}
