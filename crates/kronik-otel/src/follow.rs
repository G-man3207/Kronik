//! Following the committed log for an export stream (m28-otel §3.6, §4.6,
//! ADR 0084): read records after the stream's cursor in batches, hand them
//! to a [`Sink`], and advance and save the cursor only once the sink
//! delivered them. At least once, in LSN order; off the turn path (an
//! `env.spawn` task of `kronik serve` that only reads).

use std::io;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use kronik_core::env::{Env, JoinHandle};
use kronik_core::ids::Lsn;
use kronik_log::Committed;
use kronik_proto::log::v1 as pb;
use kronik_sched::{ExportResume, Node, ShardReader, ShardRecordPage};

use crate::cursor::{Control, Cursors, Entry, Generation};

/// What a sink did with a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Acknowledged: the cursor moves past the batch.
    Delivered,
    /// Acknowledged, but the batch was one page of its records and more of
    /// them follow (#1634): the cursor stays, the sink's checkpoint at that
    /// same cursor saves how far the page went, and the same records are
    /// prepared again for their next page.
    Partial,
    /// Refused for good (OTLP 400): the cursor moves past it, counted in
    /// `kronik_export_dropped_total`. `code` is shown in the status.
    Dropped { code: String },
    /// Not delivered: tried again after `after` (`Retry-After`) or the
    /// backoff, counted in `kronik_export_errors_total`.
    Retry {
        code: String,
        after: Option<Duration>,
    },
}

/// Where a stream's records go.
pub trait Sink: Send {
    /// What [`Sink::deliver`] sends, built once per batch and kept across
    /// retries, so `prepare` may move the sink's state forward. A batch whose
    /// publication went stale is prepared again and resumes only if the two
    /// are equal, so equality is about what they disclose, not about when they
    /// were prepared.
    type Batch: Send + Sync + PartialEq;

    /// Builds the delivery for committed records, in LSN order. Never
    /// called with an empty batch. Failure must leave sink state unchanged;
    /// the follower retries without advancing its cursor.
    fn prepare(
        &mut self,
        records: &[(pb::ActorSource, Committed)],
        generation: Generation,
        reader: &ShardReader,
        snapshot: &CertifiedSecretSnapshot,
        original: AuthLease,
    ) -> impl Future<Output = Result<Self::Batch, String>> + Send;

    /// Sends a prepared batch; called again with the same batch on retry.
    fn deliver(
        &mut self,
        batch: &Self::Batch,
        original: AuthLease,
    ) -> impl Future<Output = Delivery> + Send;

    /// Stages durable resume metadata without publishing its cursor. A retry
    /// must keep the same candidate until publication succeeds.
    fn checkpoint(
        &mut self,
        _lsn: Lsn,
    ) -> impl Future<Output = Result<serde_json::Value, String>> + Send {
        async { Ok(serde_json::Value::Null) }
    }

    /// The manifest now durably selects the staged state and generation.
    fn committed(&mut self, _lsn: Lsn, _generation: Generation, _rewind_pending: bool) {}

    /// Retention deleted `from..=to` before the stream read it. Called
    /// before the next batch; the cursor moves past the gap only once this
    /// returns Ok. Err is a stable code for the status; the follower keeps
    /// the cursor before the gap and calls it again after a backoff.
    fn gap(
        &mut self,
        _from: Lsn,
        _to: Lsn,
        original: AuthLease,
    ) -> impl Future<Output = Result<(), String>> + Send {
        async move {
            original
                .check()
                .map_err(|error| error.code.as_str().to_owned())
        }
    }

    /// The stream has delivered everything applied: called before the
    /// follower waits for more and again when the wait ends, so that what
    /// a sink ages (the audit hold) does not age while nothing lags.
    fn caught_up(&mut self) {}

    /// The cursor moved back (or on) to `to` (`kronik export rewind`):
    /// called before the next batch, so that a sink's state is rebuilt as
    /// it was after `to`.
    fn rewind(
        &mut self,
        _to: Lsn,
        _generation: Generation,
        _reader: &ShardReader,
    ) -> impl Future<Output = Result<(), String>> + Send {
        async { Ok(()) }
    }

    /// Test seam: the follower has captured the reader of its next batch and
    /// has not read the page from it yet. A test commits a configuration
    /// change here to overtake the reader.
    #[doc(hidden)]
    fn reader_captured(&mut self) {}
}

/// Another shard's committed log, as its node reads it for this one (M16,
/// ADR 0176). A follower of it makes its batches on this node, with this
/// node's secrets, disclosure checks and cursors.
pub trait ShardLog: Send + Sync {
    /// The last LSN this member knows the shard's group committed.
    fn committed(&self) -> Option<Lsn>;
    /// The shard's committed records after `after`, at most a page of them;
    /// from the start of what its log keeps when retention deleted
    /// `after + 1`, so that the follower sees the gap.
    fn records(
        &self,
        after: Lsn,
    ) -> BoxFuture<'static, Result<Vec<(pb::ActorSource, Committed)>, ApiError>>;
}

/// A stream's progress, as `kronik export status` shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    /// The last LSN delivered.
    pub cursor: Lsn,
    pub last_success_wall_ms: Option<u64>,
    /// When the follower, or the supervisor that runs it, last started: the
    /// stall's start before a first success.
    pub started_wall_ms: Option<u64>,
    /// The last failure's code (`http_503`, `connect`, ...), never its text,
    /// which can contain the URL.
    pub last_error: Option<String>,
    /// Ranges retention deleted before the stream read them.
    pub gaps: u64,
}

/// One export stream: its settings for the status, its progress, and the
/// rewind requests the follower picks up.
pub struct Stream {
    /// `traces` or `audit`: the cursor's name and the metrics' label.
    pub name: Arc<str>,
    pub enabled: bool,
    /// The sink's or endpoint's scheme and host only ([`crate::http::scheme_host`]).
    pub sink: String,
    progress: Mutex<Progress>,
    cursors: Arc<Cursors>,
    control: Arc<tokio::sync::Mutex<()>>,
    rewound: tokio::sync::Notify,
    audit: bool,
    stopping: AtomicBool,
    stopped: tokio::sync::Notify,
    tasks: Mutex<Vec<Arc<tokio::sync::Mutex<OwnedTask>>>>,
}

struct OwnedTask {
    handle: Option<JoinHandle<()>>,
    result: Option<Result<(), ApiError>>,
}

impl Stream {
    pub fn new(
        name: impl Into<Arc<str>>,
        enabled: bool,
        sink: String,
        cursor: Lsn,
        cursors: Arc<Cursors>,
    ) -> Arc<Stream> {
        Self::new_kind(name.into(), enabled, sink, cursor, cursors, false)
    }

    /// Audit streams explicitly participate in retention and rewind pinning.
    pub fn new_audit(
        name: impl Into<Arc<str>>,
        enabled: bool,
        sink: String,
        cursor: Lsn,
        cursors: Arc<Cursors>,
    ) -> Arc<Stream> {
        Self::new_kind(name.into(), enabled, sink, cursor, cursors, true)
    }

    fn new_kind(
        name: Arc<str>,
        enabled: bool,
        sink: String,
        cursor: Lsn,
        cursors: Arc<Cursors>,
        audit: bool,
    ) -> Arc<Stream> {
        Arc::new(Stream {
            name,
            enabled,
            sink,
            progress: Mutex::new(Progress {
                cursor,
                ..Progress::default()
            }),
            cursors,
            control: Arc::new(tokio::sync::Mutex::new(())),
            rewound: tokio::sync::Notify::new(),
            audit,
            stopping: AtomicBool::new(false),
            stopped: tokio::sync::Notify::new(),
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn progress(&self) -> Progress {
        lock(&self.progress).clone()
    }

    pub fn is_audit(&self) -> bool {
        self.audit
    }

    pub fn is_for_cursors(&self, cursors: &Arc<Cursors>) -> bool {
        Arc::ptr_eq(&self.cursors, cursors)
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub async fn stopped(&self) {
        let stopped = self.stopped.notified();
        tokio::pin!(stopped);
        stopped.as_mut().enable();
        if self.is_stopping() {
            return;
        }
        stopped.await;
    }

    /// Register the actual worker or supervisor before publishing this stream.
    pub fn own_task(&self, handle: JoinHandle<()>) {
        lock(&self.tasks).push(Arc::new(tokio::sync::Mutex::new(OwnedTask {
            handle: Some(handle),
            result: None,
        })));
    }

    /// Concurrent or cancelled stop callers share the same real task completion.
    pub async fn stop_and_join(&self) -> Result<(), ApiError> {
        self.stopping.store(true, Ordering::Release);
        self.stopped.notify_waiters();
        let mut index = 0;
        let mut failure = None;
        loop {
            let task = lock(&self.tasks).get(index).cloned();
            let Some(task) = task else { break };
            let mut task = task.lock().await;
            if task.result.is_none() {
                let completed = match task.handle.as_mut() {
                    Some(handle) => handle.await.is_some(),
                    None => false,
                };
                let result = if completed {
                    Ok(())
                } else {
                    Err(ApiError::new(
                        ErrorCode::Unavailable,
                        "the export worker stopped without completing",
                    ))
                };
                task.handle = None;
                task.result = Some(result);
            }
            if let Some(Err(error)) = &task.result {
                failure.get_or_insert_with(|| error.clone());
            }
            index += 1;
        }
        drop(self.control.lock().await);
        failure.map_or(Ok(()), Err)
    }

    pub async fn control_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.control.lock().await
    }

    /// Capture the real native cut before this control-only owned initialization.
    pub async fn initialize_native_cursor(
        self: &Arc<Self>,
        node: &Arc<Node>,
        candidate: Entry,
        original: AuthLease,
    ) -> Result<Entry, ApiError> {
        original.check()?;
        if self.is_stopping() {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "the export stream is stopping",
            ));
        }
        let reader = Arc::new(node.capture_system_export_reader().await?);
        let kronik_core::ids::SourcePos::Actor {
            shard: None,
            lsn: head,
        } = reader.point().source
        else {
            return Err(ApiError::new(
                ErrorCode::StorageCorrupt,
                "the native initializer captured a different source domain",
            ));
        };
        if candidate.lsn > head {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "the initial cursor is ahead of its actual captured native source",
            ));
        }
        let held = tokio::select! {
            biased;
            () = self.stopped() => return Err(ApiError::new(ErrorCode::Unavailable, "the export stream is stopping")),
            () = original.cancelled() => {
                original.check()?;
                return Err(ApiError::new(ErrorCode::Unauthenticated, "initial export authority was revoked"));
            },
            held = self.control.clone().lock_owned() => held,
        };
        reader.check()?;
        let (stream, retained_reader, retained_original) =
            (self.clone(), reader.clone(), original.clone());
        let mut job = Some(async move {
            let (_control, _reader, _original) = (held, retained_reader, retained_original);
            if stream.is_stopping() {
                return Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the export stream is stopping",
                ));
            }
            // Do not replace a rewind or checkpoint published after the initial absence observation.
            if let Some(existing) = stream.cursors.get(stream.name.as_ref()) {
                return Ok(existing);
            }
            stream
                .cursors
                .save(stream.name.as_ref(), candidate)
                .await
                .map_err(|_| {
                    ApiError::new(
                        ErrorCode::Unavailable,
                        "the initial export cursor could not be made durable",
                    )
                })?;
            stream.cursors.get(stream.name.as_ref()).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Internal,
                    "the durable initial export cursor is missing",
                )
            })
        });
        let mut denial = Some(ApiError::new(
            ErrorCode::Unavailable,
            "the stream or captured source changed before initial cursor admission",
        ));
        let mut accepted = None;
        original.admit(&mut || {
            if self.is_stopping() || !reader.data_is_live_under_publication() {
                return Err(denial.take().unwrap_or_else(|| ApiError {
                    code: ErrorCode::Internal,
                    message: String::new(),
                    hint: None,
                }));
            }
            let job = job.take().ok_or_else(|| ApiError {
                code: ErrorCode::Internal,
                message: String::new(),
                hint: None,
            })?;
            accepted = Some(node.env().spawn("export-initialize", job));
            Ok(())
        })?;
        let saved = accepted
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Internal,
                    "initial cursor authority did not enqueue the operation",
                )
            })?
            .await
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Unavailable,
                    "the initial export cursor task did not complete",
                )
            })??;
        self.update(|progress| progress.cursor = saved.lsn);
        Ok(saved)
    }

    /// Durably requests a new replay generation before waking the follower.
    /// The owned task completes even if the operator stops waiting.
    pub async fn rewind(
        self: &Arc<Self>,
        node: &Arc<Node>,
        to: Lsn,
        original: AuthLease,
    ) -> Result<(), ApiError> {
        if self.is_stopping() {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "the export stream is stopping",
            ));
        }
        let held = tokio::select! {
            biased;
            () = original.cancelled() => {
                original.check()?;
                return Err(ApiError::new(ErrorCode::Unauthenticated, "the original rewind request was revoked"));
            },
            () = self.stopped() => return Err(ApiError::new(ErrorCode::Unavailable, "the export stream is stopping")),
            held = self.control.clone().lock_owned() => held,
        };
        original.check()?;
        let current = self.cursors.get(self.name.as_ref()).unwrap_or_default();
        let generation = loop {
            let generation = node.env().random_bytes()?;
            if generation != [0; 16]
                && generation != current.generation()
                && current
                    .pending_rewind()
                    .is_none_or(|r| r.generation != generation)
            {
                break generation;
            }
        };
        let (stream, worker) = (self.clone(), node.clone());
        let result = node
            .authorized_effect(original, move || async move {
                let _control = held;
                if stream.is_stopping() {
                    return Err(ApiError::new(
                        ErrorCode::Unavailable,
                        "the export stream is stopping",
                    ));
                }
                let audit = stream.is_audit();
                if audit {
                    worker
                        .retention_hold()
                        .rewind(generation, to, worker.env().clock.wall_ms());
                }
                let result = stream
                    .cursors
                    .request_rewind(stream.name.as_ref(), generation, to)
                    .await;
                match &result {
                    Ok(pending) => {
                        if audit {
                            worker.retention_hold().rewind(
                                pending.generation,
                                pending.to,
                                worker.env().clock.wall_ms(),
                            );
                        }
                        stream.rewound.notify_one();
                    }
                    Err(_) if audit => {
                        let saved = stream.cursors.get(stream.name.as_ref()).unwrap_or_default();
                        worker.retention_hold().restore_control(
                            generation,
                            saved.pending_rewind().map(|r| (r.generation, r.to)),
                            saved.lsn,
                            worker.env().clock.wall_ms(),
                        );
                    }
                    Err(_) => {}
                }
                Ok(result)
            })
            .await?;
        // The durable rewind is the admission's whole effect: its pending
        // generation stays in the cursor, so the caller only needs success.
        result.map(|_| ()).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidInput {
                ApiError::new(
                    ErrorCode::BadRequest,
                    "the rewind no longer matches the durable export cursor",
                )
            } else {
                ApiError::new(
                    ErrorCode::Unavailable,
                    "the export rewind could not be made durable",
                )
            }
        })
    }

    fn update(&self, f: impl FnOnce(&mut Progress)) {
        f(&mut lock(&self.progress));
    }
}

use kronik_core::{
    authority::{AuthLease, Authority},
    env::BoxFuture,
    error::{ApiError, ErrorCode},
    sync::lock,
};
use kronik_sched::secrets::{CertifiedSecretSnapshot, SecretSnapshotPublication};

enum Projection {
    Checkpoint,
    Records(
        Arc<ShardReader>,
        Arc<CertifiedSecretSnapshot>,
        SecretSnapshotPublication,
    ),
}

pub struct RetainedDisclosure {
    original: AuthLease,
    projection: Projection,
}
impl RetainedDisclosure {
    /// A fresh denial keeps concurrent admissions independent: constructing it
    /// touches no shared state and only a refused admission pays for its strings.
    fn denied(&self) -> ApiError {
        ApiError::new(
            ErrorCode::Unavailable,
            match &self.projection {
                Projection::Checkpoint => "the original native checkpoint admission is unavailable",
                Projection::Records(..) => {
                    "the retained native secret snapshot changed before publication"
                }
            },
        )
    }

    /// The snapshot and publication come from ONE native_secret_snapshot_with_publication call.
    pub fn native(
        reader: Arc<ShardReader>,
        snapshot: Arc<CertifiedSecretSnapshot>,
        publication: SecretSnapshotPublication,
        original: AuthLease,
    ) -> AuthLease {
        Arc::new(Self {
            original,
            projection: Projection::Records(reader, snapshot, publication),
        })
    }

    /// Private configured lifecycle/control publication, not a disclosure escape.
    pub(crate) fn native_checkpoint(original: AuthLease) -> AuthLease {
        Arc::new(Self {
            original,
            projection: Projection::Checkpoint,
        })
    }
}

impl Authority for RetainedDisclosure {
    fn check(&self) -> Result<(), ApiError> {
        self.original.check()?;
        match &self.projection {
            Projection::Checkpoint => Ok(()),
            Projection::Records(reader, _snapshot, publication) => {
                reader.check()?;
                publication.check_current()
            }
        }
    }
    fn cancelled(&self) -> BoxFuture<'static, ()> {
        self.original.cancelled()
    }
    fn admit(&self, effect: &mut dyn FnMut() -> Result<(), ApiError>) -> Result<(), ApiError> {
        self.original.admit(&mut || match &self.projection {
            Projection::Checkpoint => effect(),
            Projection::Records(reader, _snapshot, publication) => {
                if !reader.data_is_live_under_publication() {
                    return Err(self.denied());
                }
                publication.with_current_publication(|| self.denied(), &mut *effect)
            }
        })
    }
}

#[cfg(test)]
mod retained_file_tests {
    // The fixtures race real time and spawned tasks around admitted work:
    // the direct calls are the harness, not daemon paths.
    #![allow(clippy::disallowed_methods)]

    use super::*;
    use kronik_core::env::Env;
    use kronik_proto::log::v1 as pb;
    use std::time::Duration;

    /// Wait for a certified inventory between background passes. A pass
    /// still in progress can retire a publication or race a manual refresh.
    async fn settled(node: &kronik_sched::Node) {
        tokio::time::timeout(Duration::from_secs(5), node.secret_cycle_settled())
            .await
            .expect("the secret cycle did not settle");
    }

    /// A local node on `data` holding the secret `name` = `value`, set by the
    /// local operator with `reason`. Returns the node, the operator's
    /// authority, the audit the secret was set with, and the secret's version.
    async fn node_with_secret(
        data: &std::path::Path,
        name: &str,
        value: &[u8],
        reason: &str,
    ) -> (Arc<kronik_sched::Node>, AuthLease, pb::Audit, u64) {
        let node = kronik_sched::start_local(
            Env::real(tokio::runtime::Handle::current()),
            data,
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let original = node.local_operator_authority().unwrap();
        let audit = pb::Audit {
            token_id: "unix:uid=0".into(),
            reason: reason.into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        let stored = node
            .secret_set(name, value.to_vec(), &audit, false, original.clone())
            .await
            .unwrap()
            .unwrap();
        (node, original, audit, stored.version)
    }

    /// A sink that keeps what it prepared and delivered, and refuses its
    /// first delivery the way a refused admission does.
    #[derive(Default, Clone)]
    struct Probe {
        prepared: Arc<Mutex<Vec<(Lsn, Lsn)>>>,
        delivered: Arc<Mutex<Vec<(Lsn, Lsn)>>>,
        refuse_first: Arc<AtomicBool>,
        captured: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl Sink for Probe {
        type Batch = (Lsn, Lsn);

        async fn prepare(
            &mut self,
            records: &[(pb::ActorSource, Committed)],
            _generation: Generation,
            _reader: &ShardReader,
            _snapshot: &CertifiedSecretSnapshot,
            _original: AuthLease,
        ) -> Result<(Lsn, Lsn), String> {
            let batch = (
                records.first().map_or(0, |(_, c)| c.lsn),
                records.last().map_or(0, |(_, c)| c.lsn),
            );
            lock(&self.prepared).push(batch);
            Ok(batch)
        }

        async fn deliver(&mut self, batch: &(Lsn, Lsn), _original: AuthLease) -> Delivery {
            if self.refuse_first.swap(false, Ordering::SeqCst) {
                return Delivery::Retry {
                    code: ErrorCode::Unavailable.as_str().into(),
                    after: Some(Duration::from_millis(5)),
                };
            }
            lock(&self.delivered).push(*batch);
            Delivery::Delivered
        }

        fn reader_captured(&mut self) {
            self.captured.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_refused_delivery_is_prepared_again_from_the_same_cursor() {
        let data = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(
            env.clone(),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let original = node.local_operator_authority().unwrap();
        let audit = pb::Audit {
            token_id: "unix:uid=0".into(),
            reason: "records to follow".into(),
            wall_time_ms: env.clock.wall_ms(),
        };
        for name in ["first", "second"] {
            node.secret_set(
                name,
                name.as_bytes().to_vec(),
                &audit,
                false,
                original.clone(),
            )
            .await
            .unwrap()
            .unwrap();
        }
        settled(&node).await;
        let applied = node.applied_lsn();
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new("probe", true, String::new(), 0, cursors);
        let probe = Probe::default();
        probe.refuse_first.store(true, Ordering::SeqCst);
        stream.own_task(env.spawn(
            "probe-follow",
            follow(
                node.clone(),
                stream.clone(),
                Options {
                    batch: 1,
                    interval: Duration::from_millis(10),
                },
                probe.clone(),
                original,
            ),
        ));
        env.timeout(Duration::from_secs(20), async {
            while stream.progress().cursor < applied {
                env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        stream.stop_and_join().await.unwrap();
        // The refused batch was prepared again from the same cursor, and
        // came out the same: the cursor is durable, so a batch is a function
        // of it.
        let prepared = lock(&probe.prepared).clone();
        assert_eq!(
            prepared.get(..2),
            Some(&[(1, 1), (1, 1)][..]),
            "{prepared:?}"
        );
        // Every record is delivered once and in order: no line lost, none
        // twice, whatever the refused delivery did.
        let delivered = lock(&probe.delivered).clone();
        assert!(
            delivered.len() as u64 >= applied
                && delivered
                    .iter()
                    .zip(1..)
                    .all(|(batch, lsn)| *batch == (lsn, lsn)),
            "{delivered:?} after {applied} records"
        );
    }

    /// Another shard's log, read from the node's own, whose leader cannot
    /// send the page that starts at `at` (#1516).
    struct Oversized {
        node: Arc<kronik_sched::Node>,
        at: Lsn,
        asked: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ShardLog for Oversized {
        fn committed(&self) -> Option<Lsn> {
            Some(self.node.applied_lsn())
        }

        fn records(
            &self,
            after: Lsn,
        ) -> BoxFuture<'static, Result<Vec<(pb::ActorSource, Committed)>, ApiError>> {
            let (node, at, asked) = (self.node.clone(), self.at, self.asked.clone());
            Box::pin(async move {
                if after + 1 == at {
                    asked.fetch_add(1, Ordering::SeqCst);
                    return Err(ApiError::new(
                        ErrorCode::PayloadTooLarge,
                        "a page too large to send",
                    ));
                }
                let reader = node.capture_system_export_reader().await?;
                Ok(reader
                    .local_export_page(after, 1, BATCH_BYTES)
                    .await?
                    .records)
            })
        }
    }

    // #1516: a page another shard's leader cannot send is not asked for again
    // and again from the same cursor. The stream shows the code and waits
    // until a replay, which reads from the replayed cursor and waits at the
    // record again.
    #[tokio::test]
    async fn a_page_too_large_to_send_waits_for_a_replay() {
        let data = tempfile::tempdir().unwrap();
        let (node, original, audit, _) =
            node_with_secret(data.path(), "first", b"first", "records to follow").await;
        node.secret_set(
            "second",
            b"second".to_vec(),
            &audit,
            false,
            original.clone(),
        )
        .await
        .unwrap()
        .unwrap();
        settled(&node).await;
        let env = node.env().clone();
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new("probe", true, String::new(), 0, cursors);
        let probe = Probe::default();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shard: Arc<dyn ShardLog> = Arc::new(Oversized {
            node: node.clone(),
            at: 2,
            asked: asked.clone(),
        });
        stream.own_task(env.spawn(
            "probe-follow",
            follow_log(
                node.clone(),
                Some(shard),
                stream.clone(),
                Options {
                    batch: 1,
                    interval: Duration::from_millis(10),
                },
                probe.clone(),
                original.clone(),
            ),
        ));
        let asked_for = |n: usize| {
            let (env, asked) = (env.clone(), asked.clone());
            async move {
                env.timeout(Duration::from_secs(20), async {
                    while asked.load(Ordering::SeqCst) < n {
                        env.clock.sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
        };
        asked_for(1).await;
        // A read that failed otherwise is asked for again after FIRST_BACKOFF.
        env.clock.sleep(FIRST_BACKOFF * 2).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1, "asked again");
        let progress = stream.progress();
        assert_eq!(progress.cursor, 1);
        assert_eq!(progress.last_error.as_deref(), Some("PAYLOAD_TOO_LARGE"));

        stream.rewind(&node, 0, original).await.unwrap();
        asked_for(2).await;
        stream.stop_and_join().await.unwrap();
        assert_eq!(lock(&probe.delivered).clone(), [(1, 1), (1, 1)]);
    }

    /// A sink that delivers the record at `at` in `pages` pages (#1634). A
    /// page's delivery is `Partial` until the last one, and the page it
    /// prepares moves on only once the follower's checkpoint after a
    /// `Partial` is committed, as a webhook's subindex does.
    #[derive(Clone, Default)]
    struct Paged {
        at: Lsn,
        pages: u32,
        page: Arc<std::sync::atomic::AtomicU32>,
        partial: Arc<AtomicBool>,
        delivered: Arc<Mutex<Vec<(Lsn, u32)>>>,
        committed: Arc<Mutex<Vec<Lsn>>>,
    }
    impl Sink for Paged {
        type Batch = (Lsn, u32);

        async fn prepare(
            &mut self,
            records: &[(pb::ActorSource, Committed)],
            _generation: Generation,
            _reader: &ShardReader,
            _snapshot: &CertifiedSecretSnapshot,
            _original: AuthLease,
        ) -> Result<(Lsn, u32), String> {
            let lsn = records.first().map_or(0, |(_, c)| c.lsn);
            let page = if lsn == self.at {
                self.page.load(Ordering::SeqCst)
            } else {
                0
            };
            Ok((lsn, page))
        }

        async fn deliver(&mut self, batch: &(Lsn, u32), _original: AuthLease) -> Delivery {
            lock(&self.delivered).push(*batch);
            let more = batch.0 == self.at && batch.1 + 1 < self.pages;
            self.partial.store(more, Ordering::SeqCst);
            if more {
                Delivery::Partial
            } else {
                Delivery::Delivered
            }
        }

        fn committed(&mut self, lsn: Lsn, _generation: Generation, _rewind_pending: bool) {
            lock(&self.committed).push(lsn);
            if self.partial.swap(false, Ordering::SeqCst) {
                self.page.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    // #1634: a delivery of one page of its record keeps the cursor before
    // that record. The follower checkpoints there, prepares the record again
    // for its next page, and moves past it after the last page.
    #[tokio::test]
    async fn a_partial_delivery_prepares_the_same_record_for_its_next_page() {
        let data = tempfile::tempdir().unwrap();
        let (node, original, audit, _) =
            node_with_secret(data.path(), "first", b"first", "records to follow").await;
        node.secret_set(
            "second",
            b"second".to_vec(),
            &audit,
            false,
            original.clone(),
        )
        .await
        .unwrap()
        .unwrap();
        settled(&node).await;
        let applied = node.applied_lsn();
        assert!(applied >= 3, "{applied}");
        let env = node.env().clone();
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new("paged", true, String::new(), 0, cursors);
        let sink = Paged {
            at: 2,
            pages: 3,
            ..Paged::default()
        };
        stream.own_task(env.spawn(
            "paged-follow",
            follow(
                node.clone(),
                stream.clone(),
                Options {
                    batch: 1,
                    interval: Duration::from_millis(10),
                },
                sink.clone(),
                original,
            ),
        ));
        env.timeout(Duration::from_secs(20), async {
            while stream.progress().cursor < applied {
                env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        stream.stop_and_join().await.unwrap();
        let delivered = lock(&sink.delivered).clone();
        let mut pages: Vec<(Lsn, u32)> = (1..=applied).map(|lsn| (lsn, 0)).collect();
        pages.splice(2..2, [(2, 1), (2, 2)]);
        assert!(delivered.starts_with(&pages), "{delivered:?}");
        // The first two pages are checkpointed at the cursor before record 2.
        let committed = lock(&sink.committed).clone();
        let mut cursors: Vec<Lsn> = (1..=applied).collect();
        cursors.splice(1..1, [1, 1]);
        assert!(committed.starts_with(&cursors), "{committed:?}");
        assert!(stream.progress().last_error.is_none());
    }

    /// A sink whose record at `at` holds one event too large to deliver.
    #[derive(Clone, Default)]
    struct Oversize {
        at: Lsn,
        asked: Arc<std::sync::atomic::AtomicUsize>,
        delivered: Arc<Mutex<Vec<Lsn>>>,
    }
    impl Sink for Oversize {
        type Batch = Lsn;

        async fn prepare(
            &mut self,
            records: &[(pb::ActorSource, Committed)],
            _generation: Generation,
            _reader: &ShardReader,
            _snapshot: &CertifiedSecretSnapshot,
            _original: AuthLease,
        ) -> Result<Lsn, String> {
            let lsn = records.first().map_or(0, |(_, c)| c.lsn);
            if lsn == self.at {
                self.asked.fetch_add(1, Ordering::SeqCst);
                return Err(TOO_LARGE.into());
            }
            Ok(lsn)
        }

        async fn deliver(&mut self, batch: &Lsn, _original: AuthLease) -> Delivery {
            lock(&self.delivered).push(*batch);
            Delivery::Delivered
        }
    }

    // #1634: a record with an event too large to deliver is not prepared
    // again on a timer. The stream shows `webhook_limit` and waits at it
    // until a replay, which prepares it again and waits there again.
    #[tokio::test]
    async fn an_event_too_large_to_deliver_waits_for_a_replay() {
        let data = tempfile::tempdir().unwrap();
        let (node, original, audit, _) =
            node_with_secret(data.path(), "first", b"first", "records to follow").await;
        node.secret_set(
            "second",
            b"second".to_vec(),
            &audit,
            false,
            original.clone(),
        )
        .await
        .unwrap()
        .unwrap();
        settled(&node).await;
        let env = node.env().clone();
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new("oversize", true, String::new(), 0, cursors);
        let sink = Oversize {
            at: 2,
            ..Oversize::default()
        };
        stream.own_task(env.spawn(
            "oversize-follow",
            follow(
                node.clone(),
                stream.clone(),
                Options {
                    batch: 1,
                    interval: Duration::from_millis(10),
                },
                sink.clone(),
                original.clone(),
            ),
        ));
        let asked_for = |n: usize| {
            let (env, asked) = (env.clone(), sink.asked.clone());
            async move {
                env.timeout(Duration::from_secs(20), async {
                    while asked.load(Ordering::SeqCst) < n {
                        env.clock.sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
        };
        asked_for(1).await;
        // Any other preparation failure is retried after MAX_PREPARE_BACKOFF.
        env.clock.sleep(MAX_PREPARE_BACKOFF * 2).await;
        assert_eq!(sink.asked.load(Ordering::SeqCst), 1, "prepared again");
        let progress = stream.progress();
        assert_eq!(progress.cursor, 1);
        assert_eq!(progress.last_error.as_deref(), Some(TOO_LARGE));

        stream.rewind(&node, 0, original).await.unwrap();
        asked_for(2).await;
        stream.stop_and_join().await.unwrap();
        assert_eq!(lock(&sink.delivered).clone(), [1, 1]);
    }

    /// Another shard's log, served from records read before the test looks,
    /// whose group committed one record more than its node serves.
    struct Served {
        records: Vec<(pb::ActorSource, Committed)>,
    }

    impl ShardLog for Served {
        fn committed(&self) -> Option<Lsn> {
            self.records.last().map(|(_, record)| record.lsn + 1)
        }

        fn records(
            &self,
            after: Lsn,
        ) -> BoxFuture<'static, Result<Vec<(pb::ActorSource, Committed)>, ApiError>> {
            let page = self
                .records
                .iter()
                .filter(|(_, record)| record.lsn > after)
                .take(1)
                .cloned()
                .collect();
            Box::pin(std::future::ready(Ok(page)))
        }
    }

    // #1535: a batch of another shard is checked against this node's reader,
    // which reads none of this node's log. Its capture opens no segment
    // before the head: not for the shard's first gap, not for each record,
    // and not for each empty page while the shard's group has committed more
    // than its node serves.
    #[tokio::test]
    async fn another_shards_batches_open_none_of_this_nodes_earlier_segments() {
        use kronik_core::env::OpenMode;
        use kronik_core::env::test_fs::{FsCall, Then, hooked};
        let data = tempfile::tempdir().unwrap();
        let real = Env::real(tokio::runtime::Handle::current());
        let armed = Arc::new(AtomicBool::new(false));
        let opens = Arc::new(Mutex::new(Vec::new()));
        let env = Env {
            fs: hooked(real.fs.clone(), {
                let (armed, opens) = (armed.clone(), opens.clone());
                move |call| {
                    if armed.load(Ordering::SeqCst)
                        && let FsCall::Open(path, OpenMode::Read) = call
                        && let Some(start) = path
                            .extension()
                            .filter(|extension| *extension == "seg")
                            .and_then(|_| path.file_stem()?.to_str()?.parse::<Lsn>().ok())
                    {
                        lock(&opens).push(start);
                    }
                    Then::Forward
                }
            }),
            ..real
        };
        let node = kronik_sched::start_local(
            env.clone(),
            data.path(),
            kronik_sched::NodeConfig {
                segment_max_bytes: Some(4096),
                ..kronik_sched::NodeConfig::default()
            },
        )
        .await
        .unwrap();
        let original = node.local_operator_authority().unwrap();
        for n in 0..40 {
            node.record_audit_event_authorized(
                "test.export.read",
                &n.to_string(),
                [("padding".to_owned(), "x".repeat(512))].into(),
                pb::Audit {
                    token_id: "unix:uid=0".into(),
                    reason: "segments for the reader to hold".into(),
                    wall_time_ms: env.clock.wall_ms(),
                },
                original.clone(),
            )
            .await
            .unwrap();
        }
        settled(&node).await;
        let starts = node.reader().starts().await.unwrap();
        assert!(starts.len() > 4, "{starts:?}");
        let head = *starts.last().unwrap();
        // Shard 1's log keeps records 3 to 8: its first batch is a gap.
        let records: Vec<_> = node
            .capture_system_export_reader()
            .await
            .unwrap()
            .local_export_page(2, 6, BATCH_BYTES)
            .await
            .unwrap()
            .records
            .into_iter()
            .map(|(mut source, record)| {
                source.shard = Some(1);
                (source, record)
            })
            .collect();
        let last = records.last().unwrap().1.lsn;
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new("probe", true, String::new(), 0, cursors);
        let probe = Probe::default();
        armed.store(true, Ordering::SeqCst);
        stream.own_task(env.spawn(
            "probe-follow",
            follow_log(
                node.clone(),
                Some(Arc::new(Served { records })),
                stream.clone(),
                Options {
                    batch: 1,
                    interval: Duration::from_millis(10),
                },
                probe.clone(),
                original,
            ),
        ));
        env.timeout(Duration::from_secs(20), async {
            while stream.progress().cursor < last {
                env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let captured = probe.captured.load(Ordering::SeqCst);
        env.clock.sleep(MIN_IDLE_TICK * 6).await;
        stream.stop_and_join().await.unwrap();
        armed.store(false, Ordering::SeqCst);

        let delivered: Vec<_> = (3..=last).map(|lsn| (lsn, lsn)).collect();
        assert_eq!(lock(&probe.delivered).clone(), delivered);
        assert_eq!(stream.progress().gaps, 1);
        assert!(
            probe.captured.load(Ordering::SeqCst) >= captured + 3,
            "the empty pages captured no reader"
        );
        let opens = lock(&opens).clone();
        assert!(
            opens.iter().all(|start| *start >= head),
            "segments before the head {head} were opened: {opens:?}"
        );
    }

    async fn padded_audit_events(node: &kronik_sched::Node, original: &AuthLease, count: usize) {
        for n in 0..count {
            node.record_audit_event_authorized(
                "test.export.read",
                &n.to_string(),
                [("padding".to_owned(), "x".repeat(512))].into(),
                pb::Audit {
                    token_id: "unix:uid=0".into(),
                    reason: "segments for the follower to cross".into(),
                    wall_time_ms: node.env().clock.wall_ms(),
                },
                original.clone(),
            )
            .await
            .unwrap();
        }
    }

    async fn caught_up(node: &kronik_sched::Node, stream: &Stream) {
        let applied = node.applied_lsn();
        let env = node.env();
        env.timeout(Duration::from_secs(20), async {
            while stream.progress().cursor < applied {
                env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    /// #2066: the retention-gap check before each batch looks up the oldest
    /// segment it knows instead of listing the log. Across dozens of segments
    /// and a batch per record, each batch lists the log once, for its reader,
    /// and the check lists it once in all, then once more after retention
    /// deleted that segment.
    #[tokio::test]
    async fn the_gap_check_lists_the_log_once_and_again_after_retention() {
        use kronik_core::env::test_fs::{FsCall, Then, hooked};
        let data = tempfile::tempdir().unwrap();
        let real = Env::real(tokio::runtime::Handle::current());
        let listed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let env = Env {
            fs: hooked(real.fs.clone(), {
                let listed = listed.clone();
                move |call| {
                    if let FsCall::ReadDir(dir) = call
                        && dir.ends_with("log")
                    {
                        listed.fetch_add(1, Ordering::SeqCst);
                    }
                    Then::Forward
                }
            }),
            ..real
        };
        let node = kronik_sched::start_local(
            env.clone(),
            data.path(),
            kronik_sched::NodeConfig {
                segment_max_bytes: Some(1),
                ..kronik_sched::NodeConfig::default()
            },
        )
        .await
        .unwrap();
        let original = node.local_operator_authority().unwrap();
        padded_audit_events(&node, &original, 40).await;
        settled(&node).await;
        let starts = node.reader().starts().await.unwrap();
        assert!(starts.len() >= 20, "{starts:?}");
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new("listings", true, String::new(), 0, cursors);
        let probe = Probe::default();
        let listings = || listed.load(Ordering::SeqCst);
        let batches = || probe.captured.load(Ordering::SeqCst);
        let before = listings();
        stream.own_task(env.spawn(
            "listings-follow",
            follow(
                node.clone(),
                stream.clone(),
                Options {
                    batch: 1,
                    interval: Duration::from_millis(10),
                },
                probe.clone(),
                original.clone(),
            ),
        ));
        caught_up(&node, &stream).await;
        assert!(batches() >= 20, "{} batches", batches());
        assert_eq!(listings() - before, batches() + 1);

        for start in &starts[..2] {
            kronik_log::delete_segment(node.reader().dir(), *start).unwrap();
        }
        let (before, done) = (listings(), batches());
        padded_audit_events(&node, &original, 5).await;
        caught_up(&node, &stream).await;
        stream.stop_and_join().await.unwrap();
        assert!(batches() >= done + 5, "{} batches", batches() - done);
        assert_eq!(listings() - before, batches() - done + 1);
        let delivered: Vec<_> = (1..=stream.progress().cursor)
            .map(|lsn| (lsn, lsn))
            .collect();
        assert_eq!(lock(&probe.delivered).clone(), delivered);
        assert_eq!(stream.progress().gaps, 0);
    }

    // Source fixture for the existing Root Node::secret_hmac(..., OriginalLAST)
    // immutable FILE port. No provider echo or general-resolver cache grants.
    #[tokio::test]
    async fn real_file_mac_uses_the_owned_guard_without_cache_reentrancy_or_cache_echo() {
        let data = tempfile::tempdir().unwrap();
        let key = b"actual-file-mac-key";
        let (node, original, _, version) =
            node_with_secret(data.path(), "m28-file-mac", key, "actual native FILE MAC").await;
        let identity = node
            .secret_identity(node.branch(), "m28-file-mac", version)
            .await
            .unwrap();
        settled(&node).await;
        let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
        let held = Arc::downgrade(&snapshot);
        let reader = Arc::new(node.capture_system_export_reader().await.unwrap());
        let guard = RetainedDisclosure::native(reader, snapshot, publication, original.clone());
        let owned = guard.clone();
        drop(guard);
        assert!(held.upgrade().is_some());
        let mac = tokio::time::timeout(
            Duration::from_secs(2),
            node.secret_hmac(node.branch(), &identity, b"message", owned.clone()),
        )
        .await
        .expect("a real FILE fetch and final MAC admission must not relock the held cache")
        .unwrap();
        let expected: [u8; 32] = kronik_effects::crypto::hmac_sha256(key, b"message")
            .try_into()
            .unwrap();
        assert_eq!(mac, expected);

        // Delete directly in the FILE store. This retires the publication
        // and denies signing, but keeps the encrypted value for scrubbing.
        let physical: u64 = identity.source_version.parse().unwrap();
        assert!(
            node.secrets()
                .unwrap()
                .delete("m28-file-mac", physical, node.env().clock.wall_ms())
                .unwrap()
                > 0
        );
        assert!(
            node.secrets()
                .unwrap()
                .version("m28-file-mac", physical)
                .unwrap()
                .is_none()
        );
        assert!(
            node.secrets()
                .unwrap()
                .values()
                .unwrap()
                .iter()
                .any(|(name, bytes)| name == "m28-file-mac" && bytes.as_slice() == key)
        );
        original.check().unwrap();
        assert_eq!(
            owned.check().unwrap_err().code,
            ErrorCode::SecretUnavailable
        );
        assert!(node.native_secret_snapshot().is_err());

        // No deletion was reserved in the ledger, so the store's deletion
        // floor suffices to recertify the scrub inventory. Let the cycle
        // woken by the read above record VersionGone before the explicit
        // refresh captures the cache revision (#1796).
        settled(&node).await;
        node.refresh_secret_inventory(original).await.unwrap();
        assert!(
            node.secret_values()
                .unwrap()
                .iter()
                .any(|(name, bytes)| name == "m28-file-mac" && bytes.as_slice() == key)
        );

        // A new certificate cannot revive the guard that held the old one.
        let denied = tokio::time::timeout(
            Duration::from_secs(2),
            node.secret_hmac(node.branch(), &identity, b"message", owned.clone()),
        )
        .await
        .expect("FILE failure observation must not reenter the retained cache fence");
        assert_eq!(denied.unwrap_err().code, ErrorCode::SecretUnavailable);
        assert!(held.upgrade().is_some());
        drop(owned);
        assert!(held.upgrade().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_disclosures_wait_for_admission_instead_of_denying_the_stream() {
        // The event SSE body admits one queued frame while its pump admits the
        // next. Both share this retained lease; the second must defer to the
        // original publication fence, not fail with a spurious UNAVAILABLE.
        let data = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            Env::real(tokio::runtime::Handle::current()),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let guarded =
            RetainedDisclosure::native_checkpoint(node.local_operator_authority().unwrap());
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let (second, second_rx) = std::sync::mpsc::channel();
        let first_guard = guarded.clone();
        let first = std::thread::spawn(move || {
            let mut called = false;
            let result = first_guard.admit(&mut || {
                called = true;
                entered.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            });
            (result, called)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the first admission never entered its publication fence");
        let second_guard = guarded.clone();
        let waiter = std::thread::spawn(move || {
            let mut called = false;
            let result = second_guard.admit(&mut || {
                called = true;
                Ok(())
            });
            second
                .send((result.map_err(|error| error.code), called))
                .unwrap();
        });
        // The old take-one-denial-slot guard returned here at once. A serialized
        // admission can only return after the first effect leaves its fence.
        let early = second_rx.recv_timeout(Duration::from_millis(250));
        release.send(()).unwrap();
        let (result, called) = first.join().unwrap();
        result.unwrap();
        assert!(called);
        if let Ok(outcome) = early {
            waiter.join().unwrap();
            panic!("a concurrent disclosure admission was denied instead of waiting: {outcome:?}");
        }
        let (result, called) = second_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the second admission never completed");
        assert_eq!(result, Ok(()));
        assert!(called, "the second admission returned without its effect");
        waiter.join().unwrap();
    }

    #[tokio::test]
    async fn refreshed_same_facts_require_fresh_preparation_before_a_real_post() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let data = tempfile::tempdir().unwrap();
        let (node, original, _, _) = node_with_secret(
            data.path(),
            "publication",
            b"wire-publication-needle",
            "native output publication",
        )
        .await;
        let render = |snapshot: &CertifiedSecretSnapshot| {
            bytes::Bytes::from(kronik_sched::scrub::for_log(
                "detail: wire-publication-needle",
                Some(&kronik_sched::effects::secret_patterns(&snapshot.values)),
            ))
        };
        let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
        let prepared = render(&snapshot);
        let fingerprint = snapshot.fingerprint;
        let reader = Arc::new(node.capture_system_export_reader().await.unwrap());
        let stale = RetainedDisclosure::native(reader, snapshot, publication, original.clone());
        node.refresh_secret_inventory(original.clone())
            .await
            .unwrap();
        let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
        assert_eq!(fingerprint, snapshot.fingerprint);
        // A retired certificate is a secret-source change, not a generic outage.
        assert_eq!(
            stale.check().unwrap_err().code,
            ErrorCode::SecretUnavailable
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/audit", listener.local_addr().unwrap());
        let blocked = tokio::time::timeout(
            Duration::from_secs(2),
            crate::http::post(
                &node,
                url.clone(),
                Vec::new(),
                "text/plain",
                prepared.clone(),
                stale,
            ),
        )
        .await
        .expect("a retired publication must refuse before external I/O");
        assert_eq!(blocked.err(), Some(ErrorCode::Unavailable.as_str()));
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );

        let prepared_again = render(&snapshot);
        assert_eq!(prepared_again, prepared);
        let held = Arc::downgrade(&snapshot);
        let reader = Arc::new(node.capture_system_export_reader().await.unwrap());
        let held_reader = Arc::downgrade(&reader);
        let retained = RetainedDisclosure::native(reader, snapshot, publication, original);
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (headers_sent, headers_seen) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(2), async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                let mut length = None;
                loop {
                    line.clear();
                    assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut received = vec![0; length.unwrap()];
                socket.read_exact(&mut received).await.unwrap();
                socket
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\nconnection: close\r\n\r\n")
                    .await
                    .unwrap();
                headers_sent.send(()).unwrap();
                released.await.unwrap();
                socket.get_mut().write_all(b"x").await.unwrap();
                received
            })
            .await
            .expect("the admitted exact request must finish")
        });
        let client_node = node.clone();
        let body = prepared_again.clone();
        let client = tokio::spawn(async move {
            crate::http::post(&client_node, url, Vec::new(), "text/plain", body, retained).await
        });
        tokio::time::timeout(Duration::from_secs(2), headers_seen)
            .await
            .unwrap()
            .unwrap();
        client.abort();
        let Err(error) = client.await else {
            panic!("the caller task must be cancelled");
        };
        assert!(error.is_cancelled());
        assert!(
            held.upgrade().is_some(),
            "the actual admitted job must own its snapshot through EOF"
        );
        assert!(
            held_reader.upgrade().is_some(),
            "the admitted job also owns the actual held source files through EOF"
        );
        release.send(()).unwrap();
        let received = server.await.unwrap();
        assert_eq!(received, prepared_again);
        assert!(
            !std::str::from_utf8(&received)
                .unwrap()
                .contains("wire-publication-needle")
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while held.upgrade().is_some() || held_reader.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finishing the owned response must release the retained snapshot");
        node.stop_native_execution().unwrap();
    }

    #[tokio::test]
    async fn a_fresh_certificate_cannot_authorize_an_old_readers_configuration_epoch() {
        let data = tempfile::tempdir().unwrap();
        let (node, original, audit, _) = node_with_secret(
            data.path(),
            "reader-epoch",
            b"held-reader-epoch-needle",
            "actual source configuration change",
        )
        .await;
        let stale = Arc::new(node.capture_system_export_reader().await.unwrap());
        let mode = if node.privacy_mode().0 == pb::PrivacyState::On {
            pb::PrivacyState::Off
        } else {
            pb::PrivacyState::On
        };
        assert!(
            node.set_privacy_mode(mode, audit, false, original.clone())
                .await
                .unwrap()
                .changed
        );
        node.refresh_secret_inventory(original.clone())
            .await
            .unwrap();
        let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
        original.check().unwrap();
        publication.check_current().unwrap();
        assert!(!stale.data_is_live_under_publication());
        let guarded = RetainedDisclosure::native(stale, snapshot, publication, original.clone());
        let mut published = false;
        assert!(
            guarded
                .admit(&mut || {
                    published = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!published);
        let fresh = Arc::new(node.capture_system_export_reader().await.unwrap());
        let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
        let guarded = RetainedDisclosure::native(fresh, snapshot, publication, original);
        guarded
            .admit(&mut || {
                published = true;
                Ok(())
            })
            .unwrap();
        assert!(published);
    }

    #[tokio::test]
    async fn stopping_joins_the_real_owned_http_worker_through_held_response_eof() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let data = tempfile::tempdir().unwrap();
        let (node, original, _, _) = node_with_secret(
            data.path(),
            "owned-eof",
            b"actual-eof-held-needle",
            "actual stopped worker EOF ownership",
        )
        .await;
        let env = node.env().clone();
        let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
        let held = Arc::downgrade(&snapshot);
        let cursors = Arc::new(Cursors::load(env.clone(), data.path()).await.unwrap());
        let stream = Stream::new(
            "events-held-response".to_owned(),
            true,
            String::new(),
            0,
            cursors,
        );
        let reader = Arc::new(node.capture_system_export_reader().await.unwrap());
        let guard = RetainedDisclosure::native(reader, snapshot, publication, original);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (received, request_received) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert!(socket.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(body, b"actual transport data");
            socket
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            received.send(()).unwrap();
            released.await.unwrap();
            socket.get_mut().write_all(b"OK").await.unwrap();
            socket.get_mut().shutdown().await.unwrap();
        });
        let completed = Arc::new(AtomicBool::new(false));
        let done = completed.clone();
        stream.own_task(env.spawn("export-held-response-worker", async move {
            let response = crate::http::post(
                &node,
                format!("http://{address}/actual-transport"),
                Vec::new(),
                "application/octet-stream",
                bytes::Bytes::from_static(b"actual transport data"),
                guard,
            )
            .await
            .unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body.as_ref(), b"OK");
            done.store(true, Ordering::SeqCst);
        }));
        request_received.await.unwrap();
        let stopped = stream.stop_and_join();
        tokio::pin!(stopped);
        tokio::select! {
            biased;
            result = stopped.as_mut() => panic!("stop detached an admitted real HTTP response before EOF: {result:?}"),
            () = stream.stopped() => {},
        }
        tokio::select! {
            biased;
            result = stopped.as_mut() => panic!("stop returned while the owned HTTP body was still held: {result:?}"),
            () = tokio::task::yield_now() => {},
        }
        assert!(!completed.load(Ordering::SeqCst));
        assert!(held.upgrade().is_some());
        release.send(()).unwrap();
        stopped.await.unwrap();
        server.await.unwrap();
        assert!(completed.load(Ordering::SeqCst));
        assert!(held.upgrade().is_none());
    }
}

/// Batching of a follower.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// At most this many records per batch.
    pub batch: u64,
    /// A smaller batch waits this long for more records.
    pub interval: Duration,
}

pub const FIRST_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Preparation retries (secret inventory, reader, projection) stay fast: the
/// documented fail-closed windows close in milliseconds, and a stream whose
/// interval is 100 ms must not back off a whole minute for them. That includes
/// a reader that a configuration commit overtook between its capture and its
/// read. Only gap and checkpoint work, and a page read that failed on its own,
/// use [`MAX_BACKOFF`].
pub const MAX_PREPARE_BACKOFF: Duration = Duration::from_secs(1);
/// A `Retry-After` longer than this is cut to it.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);
/// The [`Sink::prepare`] error of records that hold one event larger than a
/// delivery may carry (a webhook's 1 MiB). Preparing them again gives the
/// same error, so the stream shows it and waits at them until a replay or a
/// restart, as at a page another shard cannot send (#1516, #1634).
pub const TOO_LARGE: &str = "webhook_limit";
/// At most this many encoded record bytes per batch (review M3): a
/// backlog of large turn records must not pile up in memory (a record can
/// be 128 MiB). A larger record goes alone.
pub const BATCH_BYTES: usize = 4 << 20;
/// An idle follower wakes at least this far apart.
const MIN_IDLE_TICK: Duration = Duration::from_millis(100);

/// Runs [`follow`] as a task of its own with the sink `make` builds from
/// the stream's saved state. After a worker failure, backs off and restarts
/// from the saved cursor and state. The stream's stall counts from this
/// start, so a stream that cannot save its cursors and starts no follower
/// still shows it.
///
/// With `shard`, the stream follows that shard's log instead of the node's
/// own ([`ShardLog`]).
pub async fn supervise<S, F, Fut>(
    node: Arc<Node>,
    shard: Option<Arc<dyn ShardLog>>,
    stream: Arc<Stream>,
    opts: Options,
    mut make: F,
    original: AuthLease,
) where
    S: Sink + 'static,
    F: FnMut(Entry) -> Fut + Send,
    Fut: Future<Output = Result<S, String>> + Send,
{
    let env = node.env().clone();
    let cursors = stream.cursors.clone();
    let mut backoff = FIRST_BACKOFF;
    stream.update(|p| p.started_wall_ms = Some(env.clock.wall_ms()));
    loop {
        if stream.is_stopping() || original.check().is_err() {
            return;
        }
        let saved = cursors.get(stream.name.as_ref()).unwrap_or_else(|| Entry {
            lsn: stream.progress().cursor,
            ..Entry::default()
        });
        stream.update(|p| p.cursor = saved.lsn);
        let stable = cursors.clone();
        let sink = match node
            .authorized_effect(original.clone(), move || async move {
                Ok(stable.stabilize().await)
            })
            .await
        {
            Ok(Ok(())) => make(saved).await,
            _ => Err("cursor_save".into()),
        };
        if stream.is_stopping() {
            return;
        }
        let sink = match sink {
            Ok(sink) => sink,
            Err(code) => {
                stream.update(|p| p.last_error = Some(code));
                kronik_metrics::inc(
                    "kronik_export_errors_total",
                    &[("stream", stream.name.as_ref())],
                );
                pause(&env, &stream, backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        let task = env.spawn(
            "export-follow",
            follow_log(
                node.clone(),
                shard.clone(),
                stream.clone(),
                opts,
                sink,
                original.clone(),
            ),
        );
        // Stop or original revocation completes normally; only a lost worker
        // receipt is restarted from the durable cursor.
        if task.await.is_some() {
            return;
        }
        tracing::error!(
            stream = stream.name.as_ref(),
            "export: the exporter task died; restarting it from the saved cursor"
        );
        kronik_metrics::inc(
            "kronik_export_errors_total",
            &[("stream", stream.name.as_ref())],
        );
        stream.update(|p| p.last_error = Some("panic".into()));
        pause(&env, &stream, backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Why a step of [`follow`] ends the current batch early.
enum Next {
    /// The stream is stopping: `follow` returns.
    Stop,
    /// A rewind was requested, or the wait should start over: `follow`
    /// continues its `'records` loop.
    Restart,
}

/// Follows the configured native reader until stop or original revocation.
pub async fn follow<S: Sink + 'static>(
    node: Arc<Node>,
    stream: Arc<Stream>,
    opts: Options,
    sink: S,
    original: AuthLease,
) {
    follow_log(node, None, stream, opts, sink, original).await;
}

/// [`follow`] of the node's own log, or of `shard`'s.
async fn follow_log<S: Sink + 'static>(
    node: Arc<Node>,
    shard: Option<Arc<dyn ShardLog>>,
    stream: Arc<Stream>,
    opts: Options,
    sink: S,
    original: AuthLease,
) {
    let shard = shard.as_deref();
    let env = node.env().clone();
    // Owned checkpoint jobs retain their real sink state if the follower stops waiting.
    let sink = Arc::new(tokio::sync::Mutex::new(sink));
    let control = RetainedDisclosure::native_checkpoint(original.clone());
    let name = stream.name.as_ref();
    let labels = [("stream", name)];
    let batch = opts.batch.max(1);
    let mut entry = stream.cursors.get(name).unwrap_or_else(|| Entry {
        lsn: stream.progress().cursor,
        ..Entry::default()
    });
    let mut noticed = entry.lsn;
    let mut oldest = None;
    let mut gap_backoff = FIRST_BACKOFF;
    let mut prepare_backoff = FIRST_BACKOFF;
    let mut resume: Option<ExportResume> = None;
    stream.update(|p| p.started_wall_ms = Some(env.clock.wall_ms()));
    let lag = |cursor: Lsn| {
        kronik_metrics::set(
            "kronik_export_lag_records",
            &labels,
            applied(&node, shard).saturating_sub(cursor) as f64,
        );
    };
    'records: loop {
        if stream.is_stopping() || original.check().is_err() {
            return;
        }
        if rewind_requested(&stream, entry.generation()) {
            // A management request cannot supersede the first generation
            // checkpoint while its manifest publication is being retried.
            let _control = tokio::select! {
                biased;
                () = stream.stopped() => return,
                control = stream.control.lock() => control,
            };
            let pending = stream.cursors.get(name).and_then(|e| e.pending_rewind());
            if let Some(pending) = pending.filter(|r| r.generation != entry.generation()) {
                let reader = match capture(&node, shard, None).await {
                    Ok(reader) => reader,
                    Err(error) => {
                        failure(&stream, error.code.as_str().to_owned());
                        drop(_control);
                        pause(&env, &stream, prepare_backoff).await;
                        continue;
                    }
                };
                if let Err(code) = sink
                    .lock()
                    .await
                    .rewind(pending.to, pending.generation, &reader)
                    .await
                {
                    failure(&stream, code);
                    drop(_control);
                    pause(&env, &stream, prepare_backoff).await;
                    prepare_backoff = (prepare_backoff * 2).min(MAX_PREPARE_BACKOFF);
                    continue;
                }
                let candidate = Entry {
                    lsn: pending.to,
                    control: Some(Control::new(pending.generation)),
                    ..Entry::default()
                };
                match checkpoint(&node, &stream, &sink, candidate, control.clone()).await {
                    Ok(saved) => {
                        entry = saved;
                        noticed = entry.lsn;
                        resume = None;
                        prepare_backoff = FIRST_BACKOFF;
                    }
                    Err(code) => {
                        failure(&stream, code);
                        drop(_control);
                        pause(&env, &stream, prepare_backoff).await;
                        prepare_backoff = (prepare_backoff * 2).min(MAX_PREPARE_BACKOFF);
                        continue;
                    }
                }
            }
        }
        let cursor = entry.lsn;
        let generation = entry.generation();
        let end = cursor.saturating_add(batch);
        match wait_for_batch(&node, shard, &stream, &sink, &opts, cursor, end).await {
            Ok(()) => {}
            Err(Next::Stop) => return,
            Err(Next::Restart) => continue,
        }
        let gap = match gap_after(
            &node,
            shard,
            &sink,
            &stream,
            cursor,
            &mut oldest,
            &mut noticed,
            &mut gap_backoff,
            control.clone(),
        )
        .await
        {
            Ok(gap) => gap,
            Err(()) => continue,
        };
        if let Some(to) = gap {
            let candidate = Entry {
                lsn: to,
                control: entry.control,
                ..Entry::default()
            };
            match checkpoint_until_saved(
                &node,
                &stream,
                &sink,
                &candidate,
                generation,
                &control,
                prepare_backoff,
            )
            .await
            {
                Ok(saved) => {
                    entry = saved;
                    resume = None;
                    continue 'records;
                }
                Err(Next::Stop) => return,
                Err(Next::Restart) => continue 'records,
            }
        }
        let upto = applied(&node, shard).min(end);
        let (snapshot, publication) = match node.native_secret_snapshot_with_publication() {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    message = %error.message,
                    "export secret inventory unavailable"
                );
                failure(&stream, error.code.as_str().to_owned());
                pause(&env, &stream, prepare_backoff).await;
                prepare_backoff = (prepare_backoff * 2).min(MAX_PREPARE_BACKOFF);
                continue;
            }
        };
        let reader = match capture(&node, shard, resume).await {
            Ok(reader) => Arc::new(reader),
            Err(error) => {
                failure(&stream, error.code.as_str().to_owned());
                pause(&env, &stream, prepare_backoff).await;
                continue;
            }
        };
        // The seam never makes the follower wait for the sink.
        if let Ok(mut sink) = sink.try_lock() {
            sink.reader_captured();
        }
        let max = usize::try_from(batch).unwrap_or(usize::MAX);
        let page = match read_page(shard, &reader, cursor, max).await {
            Ok(page) => page,
            Err(error) => {
                failure(&stream, error.code.as_str().to_owned());
                // Another shard's leader read a page too large to send, and
                // would read the same one again: the stream waits at that
                // record, its code in the status, until a replay or a
                // restart, as on a disclosure conflict, and does not ask for
                // it again and again (#1516). It holds no reader meanwhile.
                if error.code == ErrorCode::PayloadTooLarge {
                    drop((reader, snapshot, publication));
                    tokio::select! {
                        biased;
                        () = stream.stopped() => return,
                        () = original.cancelled() => return,
                        () = stream.rewound.notified() => continue,
                    }
                }
                // A reader is good for the configuration and the execution it
                // was captured under. When either moved since, as when a
                // configuration commit lands between the capture and this
                // read, the error says nothing about the log: capture again at
                // the pace of the other preparation retries, which also keeps
                // a reader that is stale every time from becoming a hot loop.
                // So does another shard's node that did not answer, as while
                // the shard elects a leader. A read of the node's own log that
                // failed on its own keeps the long pause.
                let stale = reader.check().is_err() || shard.is_some();
                pause(
                    &env,
                    &stream,
                    if stale { prepare_backoff } else { MAX_BACKOFF },
                )
                .await;
                continue;
            }
        };
        let mut retained = RetainedDisclosure::native(
            reader.clone(),
            snapshot.clone(),
            publication,
            original.clone(),
        );
        let records = page.records;
        let Some(first) = records.first().map(|(_, record)| record.lsn) else {
            // Another shard's group can commit before its node applies.
            if shard.is_some() {
                pause(&env, &stream, opts.interval.max(MIN_IDLE_TICK)).await;
            }
            continue;
        };
        if first > cursor.saturating_add(1) {
            if !report_gap(
                &env,
                &sink,
                &stream,
                cursor.saturating_add(1),
                first - 1,
                &mut noticed,
                &mut gap_backoff,
                control.clone(),
            )
            .await
            {
                continue;
            }
            // Save the skipped range before preparing later records.
            let candidate = Entry {
                lsn: first - 1,
                control: entry.control,
                ..Entry::default()
            };
            match checkpoint_until_saved(
                &node,
                &stream,
                &sink,
                &candidate,
                generation,
                &control,
                prepare_backoff,
            )
            .await
            {
                Ok(saved) => {
                    entry = saved;
                    resume = None;
                    continue 'records;
                }
                Err(Next::Stop) => return,
                Err(Next::Restart) => continue 'records,
            }
        }
        let upto = records.last().map_or(upto, |(_, record)| record.lsn);
        let count = records.len() as u64;
        let prepared = sink
            .lock()
            .await
            .prepare(&records, generation, &reader, &snapshot, retained.clone())
            .await;
        let mut prepared = match prepared {
            Ok(batch) => {
                prepare_backoff = FIRST_BACKOFF;
                batch
            }
            Err(code) => {
                let held = code == TOO_LARGE;
                failure(&stream, code);
                lag(cursor);
                // The same records would fail the same way: wait at them,
                // holding neither a reader nor the records, until a replay
                // or a restart (#1634).
                if held {
                    drop((reader, retained, snapshot, records));
                    tokio::select! {
                        biased;
                        () = stream.stopped() => return,
                        () = original.cancelled() => return,
                        () = stream.rewound.notified() => continue,
                    }
                }
                pause(&env, &stream, prepare_backoff).await;
                prepare_backoff = (prepare_backoff * 2).min(MAX_PREPARE_BACKOFF);
                continue;
            }
        };
        drop(snapshot);
        let mut backoff = FIRST_BACKOFF;
        let mut disclosure_conflict = false;
        // The last delivery was refused at admission, which is where the
        // retained publication is judged for the last time: whatever the
        // check says, it is not the publication to deliver with.
        let mut refused = false;
        let mut partial = false;
        loop {
            if stream.is_stopping() {
                return;
            }
            if rewind_requested(&stream, generation) {
                continue 'records;
            }
            if disclosure_conflict {
                tokio::select! {
                    biased;
                    () = stream.stopped() => return,
                    () = original.cancelled() => return,
                    () = stream.rewound.notified() => continue,
                }
            }
            if refused || retained.check().is_err() {
                if stream.is_stopping() || original.check().is_err() {
                    return;
                }
                let (refreshed, replacement) = match reprepare(
                    &node,
                    shard,
                    &sink,
                    &records,
                    cursor,
                    generation,
                    original.clone(),
                )
                .await
                {
                    Ok(prepared) => prepared,
                    Err(code) => {
                        disclosure_conflict = code == "disclosure_conflict";
                        failure(&stream, code);
                        if !disclosure_conflict {
                            pause(&env, &stream, backoff).await;
                        }
                        continue;
                    }
                };
                if refreshed != prepared {
                    failure(&stream, "disclosure_conflict".into());
                    disclosure_conflict = true;
                    continue;
                }
                prepared = refreshed;
                retained = replacement;
            }
            // Stop and rewind must not detach an already admitted owned send before its EOF.
            let delivery = sink.lock().await.deliver(&prepared, retained.clone()).await;
            if stream.is_stopping() {
                return;
            }
            match delivery {
                Delivery::Delivered => break,
                Delivery::Partial => {
                    partial = true;
                    break;
                }
                Delivery::Dropped { code } => {
                    tracing::warn!(
                        stream = name,
                        code,
                        from = cursor + 1,
                        upto,
                        "export: the sink refused a batch; skipped"
                    );
                    kronik_metrics::add("kronik_export_dropped_total", &labels, count);
                    stream.update(|p| p.last_error = Some(code));
                    break;
                }
                Delivery::Retry { code, after } => {
                    refused = code == ErrorCode::Unavailable.as_str();
                    failure(&stream, code);
                    lag(cursor);
                    let wait = after.map_or(backoff, |a| a.min(MAX_RETRY_AFTER));
                    let asleep = env.clock.sleep(wait);
                    tokio::pin!(asleep);
                    loop {
                        if stream.is_stopping() {
                            return;
                        }
                        let _ = gap_after(
                            &node,
                            shard,
                            &sink,
                            &stream,
                            upto,
                            &mut oldest,
                            &mut noticed,
                            &mut gap_backoff,
                            control.clone(),
                        )
                        .await;
                        tokio::select! {
                                    biased;
                                    () = stream.stopped() => return,
                                    () = stream.rewound.notified() => {
                                        if stream.is_stopping() { return; }
                        if rewind_requested(&stream, generation) {
                                            continue 'records;
                                        }
                                    }
                                    () = &mut asleep => break,
                                    () = env.clock.sleep(FIRST_BACKOFF) => lag(cursor),
                                }
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
        // A successful remote delivery is frozen while local persistence
        // retries: do not prepare/post a later batch or lose staged metadata.
        loop {
            if stream.is_stopping() {
                return;
            }
            if rewind_requested(&stream, generation) {
                continue 'records;
            }
            if disclosure_conflict {
                tokio::select! {
                    biased;
                    () = stream.stopped() => return,
                    () = original.cancelled() => return,
                    () = stream.rewound.notified() => continue,
                }
            }
            if retained.check().is_err() {
                if stream.is_stopping() || original.check().is_err() {
                    return;
                }
                let (refreshed, replacement) = match reprepare(
                    &node,
                    shard,
                    &sink,
                    &records,
                    cursor,
                    generation,
                    original.clone(),
                )
                .await
                {
                    Ok(prepared) => prepared,
                    Err(code) => {
                        disclosure_conflict = code == "disclosure_conflict";
                        failure(&stream, code);
                        if !disclosure_conflict {
                            pause(&env, &stream, prepare_backoff).await;
                        }
                        continue;
                    }
                };
                if refreshed != prepared {
                    failure(&stream, "disclosure_conflict".into());
                    disclosure_conflict = true;
                    continue;
                }
                prepared = refreshed;
                retained = replacement;
            }
            // A page stays at the cursor: its records are read again for
            // their next page.
            let candidate = Entry {
                lsn: if partial { cursor } else { upto },
                control: entry.control,
                ..Entry::default()
            };
            match checkpoint(&node, &stream, &sink, candidate, retained.clone()).await {
                Ok(saved) => {
                    entry = saved;
                    resume = if partial {
                        records.first().map(|(_, record)| ExportResume::at(record))
                    } else {
                        records
                            .last()
                            .map(|(_, record)| ExportResume::after(record))
                    };
                    break;
                }
                Err(code) => {
                    failure(&stream, code);
                    pause(&env, &stream, prepare_backoff).await;
                    prepare_backoff = (prepare_backoff * 2).min(MAX_PREPARE_BACKOFF);
                }
            }
        }
        if partial {
            // The records are not done: a gap found after them while a page
            // was retried does not cover them. If retention deletes them
            // before their next page, that gap starts at the cursor (#1634).
            noticed = noticed.min(cursor);
            continue;
        }
        kronik_metrics::add("kronik_export_records_total", &labels, count);
        lag(entry.lsn);
    }
}

/// The last LSN the followed log holds: the node's applied LSN, or what
/// this member knows `shard`'s group committed.
fn applied(node: &Node, shard: Option<&dyn ShardLog>) -> Lsn {
    shard.map_or_else(|| node.applied_lsn(), |log| log.committed().unwrap_or(0))
}

/// Resolves once the followed log holds `lsn`.
async fn wait_applied(node: &Node, shard: Option<&dyn ShardLog>, lsn: Lsn) {
    let Some(log) = shard else {
        return node.store().applied.wait(lsn).await;
    };
    while log.committed().unwrap_or(0) < lsn {
        node.env().clock.sleep(MIN_IDLE_TICK).await;
    }
}

/// This node's reader for a batch of the followed log. Another shard's
/// records come from that shard's node, and this node's reader is only their
/// disclosure check, which reads none of this node's segments (#1535): an
/// offset in another shard's log is no place in this node's.
async fn capture(
    node: &Arc<Node>,
    shard: Option<&dyn ShardLog>,
    resume: Option<ExportResume>,
) -> Result<ShardReader, ApiError> {
    match shard {
        Some(_) => node.capture_system_export_reader().await,
        None => node.capture_export_reader(resume).await,
    }
}

/// The followed log's records after `cursor`, at most `max` of them:
/// `reader`'s, or `shard`'s as its node read them.
async fn read_page(
    shard: Option<&dyn ShardLog>,
    reader: &ShardReader,
    cursor: Lsn,
    max: usize,
) -> Result<ShardRecordPage, ApiError> {
    let Some(log) = shard else {
        return reader.local_export_page(cursor, max, BATCH_BYTES).await;
    };
    let mut records = log.records(cursor).await?;
    records.truncate(max);
    // The batch is disclosed under this node's reader, as an event page of
    // that shard is (ADR 0176).
    reader.check()?;
    Ok(ShardRecordPage {
        scanned_through: records.last().map_or(cursor, |(_, record)| record.lsn),
        records,
        retention_gap: None,
    })
}

/// Waits until the log holds a record after `cursor`, then at most
/// `opts.interval` for it to reach `end`.
async fn wait_for_batch<S: Sink>(
    node: &Node,
    shard: Option<&dyn ShardLog>,
    stream: &Stream,
    sink: &Arc<tokio::sync::Mutex<S>>,
    opts: &Options,
    cursor: Lsn,
    end: Lsn,
) -> Result<(), Next> {
    let env = node.env();
    if applied(node, shard) <= cursor {
        sink.lock().await.caught_up();
        let tick = opts.interval.max(MIN_IDLE_TICK);
        tokio::select! {
            biased;
            () = stream.stopped() => return Err(Next::Stop),
            () = stream.rewound.notified() => return Err(Next::Restart),
            woke = env.timeout(tick, wait_applied(node, shard, cursor.saturating_add(1))) => {
                if woke.is_err() {
                    return Err(Next::Restart);
                }
            }
        }
        sink.lock().await.caught_up();
    }
    if applied(node, shard) < end {
        tokio::select! {
            biased;
            () = stream.stopped() => return Err(Next::Stop),
            () = stream.rewound.notified() => return Err(Next::Restart),
            _ = env.timeout(opts.interval, wait_applied(node, shard, end)) => {}
        }
    }
    Ok(())
}

/// Saves `candidate` as the stream's cursor, retrying after
/// `prepare_backoff`, until it is saved or the stream stops or rewinds.
async fn checkpoint_until_saved<S: Sink + 'static>(
    node: &Node,
    stream: &Stream,
    sink: &Arc<tokio::sync::Mutex<S>>,
    candidate: &Entry,
    generation: Generation,
    control: &AuthLease,
    prepare_backoff: Duration,
) -> Result<Entry, Next> {
    loop {
        if stream.is_stopping() {
            return Err(Next::Stop);
        }
        if rewind_requested(stream, generation) {
            return Err(Next::Restart);
        }
        match checkpoint(node, stream, sink, candidate.clone(), control.clone()).await {
            Ok(saved) => return Ok(saved),
            Err(code) => {
                failure(stream, code);
                pause(node.env(), stream, prepare_backoff).await;
            }
        }
    }
}

/// Retention deleted `from..=to` before the stream read it: logged, handed
/// to the sink and, once the sink recorded it, counted. False after a
/// failed record, once the backoff passed: the caller keeps its cursor
/// before the gap and tries again, so a restart still sees the gap.
#[allow(clippy::too_many_arguments)]
async fn report_gap<S: Sink>(
    env: &Env,
    sink: &Arc<tokio::sync::Mutex<S>>,
    stream: &Stream,
    from: Lsn,
    to: Lsn,
    noticed: &mut Lsn,
    backoff: &mut Duration,
    original: AuthLease,
) -> bool {
    let from = from.max(noticed.saturating_add(1));
    if from > to {
        return true;
    }
    tracing::warn!(
        stream = stream.name.as_ref(),
        from,
        to,
        "export: retention deleted records before they were exported"
    );
    let labels = [("stream", stream.name.as_ref())];
    if let Err(code) = sink.lock().await.gap(from, to, original).await {
        tracing::warn!(
            stream = stream.name.as_ref(),
            code,
            from,
            to,
            "export: recording a gap failed; retrying"
        );
        kronik_metrics::inc("kronik_export_errors_total", &labels);
        stream.update(|p| p.last_error = Some(code));
        pause(env, stream, *backoff).await;
        *backoff = (*backoff * 2).min(MAX_BACKOFF);
        return false;
    }
    *backoff = FIRST_BACKOFF;
    *noticed = to;
    kronik_metrics::inc("kronik_export_gaps_total", &labels);
    stream.update(|p| p.gaps += 1);
    true
}

fn rewind_requested(stream: &Stream, generation: Generation) -> bool {
    stream
        .cursors
        .get(stream.name.as_ref())
        .and_then(|e| e.pending_rewind())
        .is_some_and(|r| r.generation != generation)
}

fn failure(stream: &Stream, code: String) {
    tracing::warn!(
        stream = stream.name.as_ref(),
        code,
        "export failed; retrying"
    );
    kronik_metrics::inc(
        "kronik_export_errors_total",
        &[("stream", stream.name.as_ref())],
    );
    stream.update(|p| p.last_error = Some(code));
}

async fn pause(env: &Env, stream: &Stream, duration: Duration) {
    tokio::select! {
        biased;
        () = stream.stopped() => {}
        () = stream.rewound.notified() => {}
        () = env.clock.sleep(duration) => {}
    }
}

/// The last LSN of the retention gap after `after`, once the sink recorded
/// it, or `None` when there is none. `oldest` is the first segment of the
/// last listing: while it is still there and starts at or before
/// `after + 1`, there is no gap, and a batch looks it up instead of listing
/// every segment (#2066). Only a listing finds a gap.
#[allow(clippy::too_many_arguments)]
async fn gap_after<S: Sink>(
    node: &Node,
    shard: Option<&dyn ShardLog>,
    sink: &Arc<tokio::sync::Mutex<S>>,
    stream: &Stream,
    after: Lsn,
    oldest: &mut Option<Lsn>,
    noticed: &mut Lsn,
    backoff: &mut Duration,
    original: AuthLease,
) -> Result<Option<Lsn>, ()> {
    // Another shard's batch shows its gap: its records start after it.
    if shard.is_some() {
        return Ok(None);
    }
    if let Some(start) = oldest.filter(|start| *start <= after.saturating_add(1))
        && matches!(node.reader().has_segment(start).await, Ok(true))
    {
        return Ok(None);
    }
    let first = match node.reader().starts().await {
        Ok(starts) => starts.first().copied(),
        Err(_) => {
            failure(stream, "log_read".into());
            pause(node.env(), stream, *backoff).await;
            return Err(());
        }
    };
    *oldest = first;
    let Some(first) = first.filter(|first| *first > after.saturating_add(1)) else {
        return Ok(None);
    };
    if report_gap(
        node.env(),
        sink,
        stream,
        after.saturating_add(1),
        first - 1,
        noticed,
        backoff,
        original,
    )
    .await
    {
        Ok(Some(first - 1))
    } else {
        Err(())
    }
}

async fn reprepare<S: Sink>(
    node: &Arc<Node>,
    shard: Option<&dyn ShardLog>,
    sink: &Arc<tokio::sync::Mutex<S>>,
    records: &[(pb::ActorSource, Committed)],
    cursor: Lsn,
    generation: Generation,
    original: AuthLease,
) -> Result<(S::Batch, AuthLease), String> {
    original
        .check()
        .map_err(|error| error.code.as_str().to_owned())?;
    let through = records
        .last()
        .ok_or_else(|| "STORAGE_CORRUPT".to_owned())?
        .1
        .lsn;
    let (snapshot, publication) = node
        .native_secret_snapshot_with_publication()
        .map_err(|error| error.code.as_str().to_owned())?;
    let resume = records.first().map(|(_, record)| ExportResume::at(record));
    let reader = Arc::new(
        capture(node, shard, resume)
            .await
            .map_err(|error| error.code.as_str().to_owned())?,
    );
    let page = read_page(shard, &reader, cursor, records.len())
        .await
        .map_err(|error| error.code.as_str().to_owned())?;
    if page.retention_gap.is_some()
        || page.scanned_through != through
        || page.records.len() != records.len()
        || page
            .records
            .first()
            .is_none_or(|(_, record)| record.lsn != cursor.saturating_add(1))
    {
        return Err("disclosure_conflict".into());
    }
    let retained =
        RetainedDisclosure::native(reader.clone(), snapshot.clone(), publication, original);
    retained
        .check()
        .map_err(|error| error.code.as_str().to_owned())?;
    let mut sink = sink.lock().await;
    sink.rewind(cursor, generation, &reader).await?;
    let prepared = sink
        .prepare(
            &page.records,
            generation,
            &reader,
            &snapshot,
            retained.clone(),
        )
        .await?;
    Ok((prepared, retained))
}

async fn checkpoint<S: Sink + 'static>(
    node: &Node,
    stream: &Stream,
    sink: &Arc<tokio::sync::Mutex<S>>,
    mut entry: Entry,
    original: AuthLease,
) -> Result<Entry, String> {
    let owned_sink = sink.clone();
    let lsn = entry.lsn;
    entry.state = node
        .authorized_effect(original.clone(), move || async move {
            Ok(owned_sink.lock().await.checkpoint(lsn).await)
        })
        .await
        .map_err(|error| error.code.as_str().to_owned())??;
    let mut backoff = FIRST_BACKOFF;
    loop {
        if stream.is_stopping() {
            return Err("export_stopping".into());
        }
        let cursors = stream.cursors.clone();
        let candidate = entry.clone();
        let name = stream.name.clone();
        let saved = node
            .authorized_effect(original.clone(), move || async move {
                Ok(cursors.advance(name.as_ref(), candidate).await)
            })
            .await;
        match saved {
            Ok(Ok(saved)) => {
                sink.lock().await.committed(
                    saved.lsn,
                    saved.generation(),
                    saved.pending_rewind().is_some(),
                );
                stream.update(|p| {
                    p.cursor = saved.lsn;
                    p.last_success_wall_ms = Some(node.env().clock.wall_ms());
                });
                return Ok(saved);
            }
            Err(error) if original.check().is_err() => return Err(error.code.as_str().to_owned()),
            _ => {
                failure(stream, "cursor_save".into());
                pause(node.env(), stream, backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}
