//! #1427, #2029: an input whose turn had not begun when the node lost its
//! shard's leadership did not run here, wherever the stop found it: it is
//! answered as not queued, so its sender sends it to the next leader. One
//! that can have a record in the log leaves `not_queued` unset, and so does a
//! re-run, whose turn began before.
//!
//! #1646: an outbox's batches fit the cluster port.
//!
//! #2448: a node that stops, with the process or the member's shard, logs
//! no storage failure.

#![allow(clippy::disallowed_methods)]

use std::sync::atomic::AtomicBool;

use kronik_core::env::Env;

use super::*;
use crate::test_support::{COUNTER, audit, env, revocable, run};
use crate::{BlobsConfig, SwitchHold, start_local};

#[path = "../../../tests/common/leader.rs"]
mod leader;

const MEDIA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/media.wasm");
const COUNTER_BUDGET: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-budget.wasm"
);
/// Counter with a later schema version: an actor's first turn migrates it.
const COUNTER_SCHEMA1: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-schema1.wasm"
);

/// An operator's message.
fn operator_message(name: &str, body: &str) -> pb::Input {
    pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(pb::Message {
                name: name.into(),
                body: Some(pb::Sealable::new_plain(None, body)),
                ..Default::default()
            }),
            ..Default::default()
        })),
    }
}

/// An input for `counter/a` that no lease holds, past the checks before its
/// queue.
fn queue(node: &Node, rerun: Option<Rerun>) -> oneshot::Receiver<Result<TurnResult, ApiError>> {
    let (tx, rx) = oneshot::channel();
    let job = Job {
        input: operator_message("increment", ""),
        probe: None,
        causal_key: kronik_core::causal::root("r".into()),
        parent_time: 0,
        subject: None,
        reply: Some(tx),
        rerun,
        origin: OperationOrigin::Internal,
        born: node.born_now(),
    };
    node.enqueue_local(ActorRef::parse("counter/a").unwrap(), job);
    rx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turn_the_halt_kept_from_beginning_is_answered_not_queued() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let node = start_local(env, dir.path(), NodeConfig::default())
        .await
        .unwrap();
    node.halt("shard 1's leadership went".into());

    let done = node
        .finish_remote(queue(&node, None), Check::default())
        .await;
    assert!(done.not_queued, "{done:?}");
    assert_eq!(done.error_code, "NOT_LEADER", "{done:?}");

    let rerun = Rerun {
        begin: pb::TurnBegin::default(),
        recorded: Vec::new(),
    };
    let done = node
        .finish_remote(queue(&node, Some(rerun)), Check::default())
        .await;
    assert!(!done.not_queued, "{done:?}");
    assert_eq!(done.error_code, "UNAVAILABLE", "{done:?}");
}

/// The spawner of a shard's node. Closing `stopped` drops the actors'
/// workers and the log writer, as the end of the node's scope does
/// (kronik-cluster's `scoped`). The node never hears why its log writer
/// closed.
struct Tasks {
    real: Arc<dyn kronik_core::env::Spawner>,
    stopped: Arc<Semaphore>,
}

impl kronik_core::env::Spawner for Tasks {
    fn spawn(&self, name: &'static str, task: BoxFuture<'static, ()>) {
        let stopped = self.stopped.clone();
        let task: BoxFuture<'static, ()> = match name {
            "actor" | "log-writer" => Box::pin(async move {
                tokio::select! {
                    biased;
                    _ = stopped.acquire() => {}
                    () = task => {}
                }
            }),
            "log-fatal" => Box::pin(std::future::pending()),
            _ => task,
        };
        self.real.spawn(name, task);
    }

    fn spawn_blocking(&self, name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) {
        self.real.spawn_blocking(name, job);
    }
}

/// A shard's leader that loses the shard step by step. The tests run on one
/// thread, so nothing happens between two steps without an await.
struct Shard {
    node: Arc<Node>,
    hold: Arc<SwitchHold>,
    leader: Arc<leader::Leader>,
    tasks: Arc<Tasks>,
    _dir: tempfile::TempDir,
}

const WENT: &str = "the shard's leadership went";

impl Shard {
    /// With counter deployed, and room for one turn at a time.
    async fn start() -> Shard {
        let dir = tempfile::tempdir().unwrap();
        let real = env();
        let tasks = Arc::new(Tasks {
            real: real.spawner.clone(),
            stopped: Arc::new(Semaphore::new(0)),
        });
        let (leader, replication) = leader::Leader::new();
        let hold = Arc::new(SwitchHold::default());
        let config = NodeConfig {
            concurrency: 1,
            replication: Some(replication),
            test_hold_switch: Some(hold.clone()),
            blobs: Some(BlobsConfig::default()),
            ..NodeConfig::default()
        };
        let env = Env {
            spawner: tasks.clone(),
            ..real
        };
        let node = start_local(env, dir.path(), config).await.unwrap();
        let shard = Shard {
            node,
            hold,
            leader,
            tasks,
            _dir: dir,
        };
        shard.deploy(COUNTER).await;
        shard
    }

    async fn deploy(&self, guest: &str) {
        let code = std::fs::read(guest).unwrap();
        self.hold.release.add_permits(1);
        let authority = self.node.local_operator_authority().unwrap();
        let deployed = self.node.deploy(&code, audit(), false, authority).await;
        deployed.unwrap();
    }

    /// An operator's message for `actor` that another shard's node sends,
    /// and its answer.
    fn send(&self, actor: &str, name: &str) -> tokio::task::JoinHandle<RemoteDone> {
        self.send_with(actor, name, "")
    }

    fn send_with(
        &self,
        actor: &str,
        name: &str,
        body: &str,
    ) -> tokio::task::JoinHandle<RemoteDone> {
        let job = RemoteJob {
            to: Some(ActorRef::parse(actor).unwrap().to_pb()),
            input: Some(operator_message(name, body)),
            causal_key: Some(kronik_core::causal::root("r".into())),
            ..RemoteJob::default()
        };
        let node = self.node.clone();
        tokio::spawn(async move { node.run_remote(vec![job]).await.remove(0) })
    }

    /// Waits until a message for `counter/a` is in its queue.
    async fn queued(&self) {
        let actor = ActorRef::parse("counter/a").unwrap();
        until(|| self.node.queued_jobs(&actor) == 1).await;
    }

    /// The majority follows another leader: the log writer closes.
    async fn lose(&self) {
        self.stop_log(Stop::LostLeadership(WENT.into())).await;
    }

    async fn stop_log(&self, why: Stop) {
        self.leader.commits.send(Err(why)).unwrap();
        until(|| self.node.local_operator_authority().is_err()).await;
    }

    /// The last LSN in the log.
    fn persisted(&self) -> u64 {
        self.leader.persisted.load(Ordering::SeqCst)
    }

    /// The answer to a message for `actor`, when the leadership goes with the
    /// first record the message makes in the log and not on a majority.
    async fn lose_with_a_record_in_doubt(&self, actor: &str) -> RemoteDone {
        self.leader.hold.store(true, Ordering::SeqCst);
        let before = self.persisted();
        let message = self.send(actor, "increment");
        until(|| self.persisted() > before).await;
        self.lose().await;
        answer(message).await.unwrap()
    }
}

async fn until(happened: impl Fn() -> bool) {
    let wait = async {
        while !happened() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .expect("it did not happen");
}

/// The answer, which a test must not wait for without end.
async fn answer<T>(waiting: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .expect("no answer")
}

/// The sender sends the input to the shard's next leader.
fn did_not_run_here(done: &RemoteDone) {
    assert!(done.not_queued, "{done:?}");
    assert_eq!(done.error_code, "NOT_LEADER", "{done:?}");
    assert_eq!(done.error_message, NOT_BEGUN, "{done:?}");
}

/// The sender does not send the input again, and says that it may have run.
fn may_have_run(done: &RemoteDone) {
    assert!(!done.not_queued, "{done:?}");
    assert_eq!(done.error_code, "UNAVAILABLE", "{done:?}");
}

/// #2029: the log writer closed, and the node has not heard why.
#[tokio::test]
async fn a_message_taken_once_the_log_writer_closed_did_not_run_here() {
    let shard = Shard::start().await;
    let drain = shard.node.drain(Duration::from_secs(20)).await.unwrap();
    let message = shard.send("counter/a", "increment");
    shard.queued().await;
    shard.lose().await;
    assert!(lock(&shard.node.fatal.msg).is_none());
    drop(drain);
    did_not_run_here(&answer(message).await.unwrap());
}

/// #2029: `Node::halt` has stopped the node and not emptied its queues yet.
#[tokio::test]
async fn a_message_taken_before_the_halt_empties_its_queue_did_not_run_here() {
    let shard = Shard::start().await;
    let drain = shard.node.drain(Duration::from_secs(20)).await.unwrap();
    let message = shard.send("counter/a", "increment");
    shard.queued().await;
    shard.node.fatal.set(Stop::LostLeadership(WENT.into()));
    drop(drain);
    did_not_run_here(&answer(message).await.unwrap());
}

/// Woken when the node's lifetime ends: whether the node can tell why.
struct Reason {
    node: Arc<Node>,
    known: AtomicBool,
}

impl std::task::Wake for Reason {
    fn wake(self: Arc<Self>) {
        let known = self.node.fatal().is_some();
        self.known.store(known, Ordering::SeqCst);
    }
}

/// #2029: whoever finds the node's lifetime over can tell why.
#[tokio::test]
async fn a_halt_does_not_end_the_lifetime_before_its_reason_is_known() {
    let shard = Shard::start().await;
    let reason = Arc::new(Reason {
        node: shard.node.clone(),
        known: AtomicBool::new(false),
    });
    let waker = reason.clone().into();
    let mut over = shard.node.local_operator_authority().unwrap().cancelled();
    let mut context = std::task::Context::from_waker(&waker);
    assert!(over.as_mut().poll(&mut context).is_pending());
    shard.node.halt(WENT.into());
    assert!(over.as_mut().poll(&mut context).is_ready());
    assert!(reason.known.load(Ordering::SeqCst));
}

/// #2029: the log's storage failed, and the member halts the node before the
/// node has heard so. The failure is still why it stopped.
#[tokio::test]
async fn a_halt_does_not_hide_that_the_storage_failed() {
    let shard = Shard::start().await;
    shard.stop_log(Stop::Failed("the disk failed".into())).await;
    shard.node.halt(WENT.into());
    assert_eq!(shard.node.fatal().as_deref(), Some("the disk failed"));
}

/// The events logged on the thread that holds its guard, one line each.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Lines {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Line(String);
        impl tracing::field::Visit for Line {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 += &format!("{}={value:?} ", field.name());
            }
        }
        let mut line = Line(format!("{} ", event.metadata().level()));
        event.record(&mut line);
        lock(&self.0).push(line.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// #2448: the member halts the shard's node, and the end of the node's scope
/// drops its log writer or refuses its next write; or the process ends, and
/// its runtime drops the writer first. An append that waited for a majority,
/// one after and a start step fail, and the node logs once why it stopped:
/// never as a storage failure.
#[tokio::test]
async fn stopping_the_node_logs_no_storage_failure() {
    const DROPPED: &str = "its task was dropped";
    const REFUSED: &str = "the shard's node was stopped";
    let term = || {
        Record::ClusterTerm(pb::ClusterTerm {
            term: 1,
            leader: 1,
            wall_time_ms: 0,
        })
    };
    for (halted, ended) in [(true, DROPPED), (false, DROPPED), (true, REFUSED)] {
        let lines = Lines::default();
        let _guard = tracing::subscriber::set_default(lines.clone());
        let shard = Shard::start().await;
        shard.leader.hold.store(true, Ordering::SeqCst);
        let before = shard.persisted();
        let node = shard.node.clone();
        let waiting = tokio::spawn(async move { node.append_cluster_record(term()).await });
        until(|| shard.persisted() > before).await;
        if halted {
            shard.node.halt(WENT.into());
        }
        if ended == DROPPED {
            shard.tasks.stopped.close();
        } else {
            shard.stop_log(Stop::Failed(REFUSED.into())).await;
        }
        let waited = answer(waiting).await.unwrap().unwrap_err();
        let after = shard.node.append_cluster_record(term()).await.unwrap_err();
        let step = shard
            .node
            .start_failure(StartError::Corrupt("a start step".into()));
        {
            let lines = lock(&lines.0);
            let failure = lines.iter().any(|l| l.contains("storage failure"));
            let stops = lines
                .iter()
                .filter(|l| l.contains("the node stops"))
                .count();
            assert!(
                !failure && stops == 1,
                "{ended}, halted {halted}: {lines:#?}"
            );
        }
        for e in [waited, after] {
            assert_eq!(e.code, ErrorCode::Unavailable, "{e:?}");
            assert!(e.message.contains(ended), "{e:?}");
        }
        let why = shard.node.fatal().unwrap();
        let want = if halted { WENT } else { ended };
        assert!(why.contains(want), "{ended}, halted {halted}: {why}");
        let StartError::Fatal(stop) = &step else {
            panic!("{step}");
        };
        assert_eq!(stop.to_string(), why);
        assert_eq!(stop.is_lost_leadership(), halted);
        assert!(!step.to_string().contains("storage failure"), "{step}");
    }
}

#[tokio::test]
async fn unfinished_startup_logs_by_the_writers_stop_class() {
    for (stop, level) in [
        (Stop::LostLeadership(WENT.into()), "DEBUG"),
        (Stop::Failed(WENT.into()), "ERROR"),
    ] {
        let shard = Shard::start().await;
        let startup = NativeStartupGuard(Some(shard.node.clone()));
        shard.stop_log(stop).await;
        let lines = Lines::default();
        tracing::subscriber::with_default(lines.clone(), || drop(startup));
        let lines = lock(&lines.0);
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert!(lines[0].starts_with(level), "{lines:#?}");
    }
}

/// #2029: a worker took the message, and it waits for a code switch.
#[tokio::test]
async fn a_message_halted_at_the_switch_gate_did_not_run_here() {
    let shard = Shard::start().await;
    let switch = shard.node.gate.switch().await;
    let message = shard.send("counter/a", "increment");
    until(|| shard.hold.arrived.load(Ordering::SeqCst) == 1).await;
    shard.node.halt(WENT.into());
    did_not_run_here(&answer(message).await.unwrap());
    drop(switch);
}

/// #2029: a worker took the message, and it waits for another turn's permit.
#[tokio::test]
async fn a_message_halted_while_it_waits_for_a_permit_did_not_run_here() {
    let shard = Shard::start().await;
    let permit = shard.node.permits.acquire().await.unwrap();
    let message = shard.send("counter/a", "increment");
    until(|| shard.node.running_turns() == 1).await;
    shard.node.halt(WENT.into());
    did_not_run_here(&answer(message).await.unwrap());
    drop(permit);
}

/// #2029: the end of the node's scope drops the worker before it can answer.
#[tokio::test]
async fn a_message_whose_worker_is_dropped_by_the_halt_did_not_run_here() {
    let shard = Shard::start().await;
    let permit = shard.node.permits.acquire().await.unwrap();
    let message = shard.send("counter/a", "increment");
    until(|| shard.node.running_turns() == 1).await;
    shard.node.halt(WENT.into());
    shard.tasks.stopped.close();
    did_not_run_here(&answer(message).await.unwrap());
    drop(permit);
}

/// #2029: the turn's guest ran and met a full blob store, so nothing of it is
/// in the log. It waits for room to run again (ADR 0117 §9).
#[tokio::test]
async fn a_message_halted_while_it_waits_for_blob_room_did_not_run_here() {
    let shard = Shard::start().await;
    shard.deploy(MEDIA).await;
    shard.node.blob_store().unwrap().set_reserve(u64::MAX);
    let message = shard.send("media/a", "write?size=5000");
    let (probe, permits) = (&shard.node.probe, &shard.node.permits);
    until(|| probe.turns_run.load(Ordering::SeqCst) == 1 && permits.available_permits() == 1).await;
    shard.node.halt(WENT.into());
    shard.tasks.stopped.close();
    did_not_run_here(&answer(message).await.unwrap());
}

/// #2029: an input that passed the checks before its queue just before the
/// halt, and reaches the queue after the halt emptied it. No worker comes.
#[tokio::test]
async fn an_input_queued_after_the_halt_did_not_run_here() {
    let shard = Shard::start().await;
    shard.node.halt(WENT.into());
    shard.tasks.stopped.close();
    let input = queue(&shard.node, None);
    let done = shard.node.finish_remote(input, Check::default());
    did_not_run_here(&answer(done).await);
}

/// #2029: a call or a connection's input has no lease that the halt ends: it
/// gets its permit from a turn the halt stopped, and must not begin then.
#[tokio::test]
async fn an_input_without_a_lease_does_not_begin_after_the_halt() {
    let shard = Shard::start().await;
    let permit = shard.node.permits.acquire().await.unwrap();
    let input = queue(&shard.node, None);
    until(|| shard.node.running_turns() == 1).await;
    shard.node.halt(WENT.into());
    drop(permit);
    let done = shard.node.finish_remote(input, Check::default());
    did_not_run_here(&answer(done).await);
}

/// #2029: shard 0's own operator is told the same, not that the request was
/// revoked.
#[tokio::test]
async fn a_local_send_queued_at_the_halt_did_not_run_here() {
    let shard = Shard::start().await;
    let drain = shard.node.drain(Duration::from_secs(20)).await.unwrap();
    let node = shard.node.clone();
    let message = pb::Message {
        name: "increment".into(),
        ..Default::default()
    };
    let authority = node.local_operator_authority().unwrap();
    let actor = ActorRef::parse("counter/a").unwrap();
    let sent =
        tokio::spawn(async move { node.send(actor, message, audit(), false, authority).await });
    shard.queued().await;
    shard.lose().await;
    let error = answer(sent).await.unwrap().unwrap_err();
    assert!(is_not_begun(&error), "{error:?}");
    drop(drain);
}

/// #2029: the log has the record of `counter/a`'s turn, or of the failed turn
/// of a kind nobody deployed, and no majority answered for it: the next leader
/// may have it.
#[tokio::test]
async fn a_turn_whose_record_is_in_doubt_may_have_run() {
    for actor in ["counter/a", "nobody/a"] {
        let shard = Shard::start().await;
        may_have_run(&shard.lose_with_a_record_in_doubt(actor).await);
    }
}

/// #2029: the input cannot run, as nobody deployed its kind, and the record
/// that says so waits for an erasure.
#[tokio::test]
async fn an_input_halted_before_its_failure_is_recorded_did_not_run_here() {
    let shard = Shard::start().await;
    let erasure = shard.node.erase_lock.write().await;
    let message = shard.send("nobody/a", "increment");
    until(|| shard.hold.arrived.load(Ordering::SeqCst) == 1).await;
    shard.node.halt(WENT.into());
    drop(erasure);
    did_not_run_here(&answer(message).await.unwrap());
}

/// #2029: the turn's guest ended, and its record waits behind the 64 that the
/// log takes from requests at a time. Nobody revoked its request.
#[tokio::test]
async fn a_turn_halted_while_its_record_waits_for_the_log_may_have_run() {
    let shard = Shard::start().await;
    shard.leader.hold.store(true, Ordering::SeqCst);
    let before = shard.persisted();
    for n in 0..64 {
        shard.send(&format!("counter/{n}"), "increment");
    }
    until(|| shard.persisted() == before + 64).await;
    let message = shard.send("counter/a", "increment");
    let (probe, permits) = (&shard.node.probe, &shard.node.permits);
    until(|| probe.turns_run.load(Ordering::SeqCst) == 65 && permits.available_permits() == 1)
        .await;
    shard.lose().await;
    may_have_run(&answer(message).await.unwrap());
}

/// #2029: the turn's `TurnBegin` is in the log, so the next leader runs the
/// turn again. Its sender must not hear to free disk space and retry.
#[tokio::test]
async fn an_open_turn_halted_at_a_full_blob_store_may_have_run() {
    use tokio::io::AsyncWriteExt as _;

    let shard = Shard::start().await;
    shard.deploy(MEDIA).await;
    let authority = shard.node.local_operator_authority().unwrap();
    let recorded = kronik_effects::InForks::Recorded;
    let (kind, capability) = ("media", "http:127.0.0.1");
    let granted = shard.node.grant(
        kind,
        capability,
        None,
        None,
        recorded,
        audit(),
        false,
        authority,
    );
    granted.await.unwrap();
    shard.node.blob_store().unwrap().set_reserve(u64::MAX);
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", server.local_addr().unwrap());
    let message = shard.send_with("media/a", "fetch-write?size=5000", &url);
    let (mut request, _) = answer(server.accept()).await.unwrap();
    shard.leader.hold.store(true, Ordering::SeqCst);
    let before = shard.persisted();
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
    request.write_all(response).await.unwrap();
    until(|| shard.persisted() > before).await;
    shard.leader.commits.send(Ok(shard.persisted())).unwrap();
    shard.node.halt(WENT.into());
    may_have_run(&answer(message).await.unwrap());
}

/// #2029: the record in doubt is the actor's migration. The message that
/// needs it first has not begun.
#[tokio::test]
async fn a_message_behind_a_migration_in_doubt_did_not_run_here() {
    let shard = Shard::start().await;
    shard.deploy(COUNTER_SCHEMA1).await;
    did_not_run_here(&shard.lose_with_a_record_in_doubt("counter/a").await);
}

/// Shard 1's cluster port. With a receiver it delivers the jobs and can
/// lose the answer. Otherwise it checks request size and batch order.
#[derive(Default)]
struct Port {
    batches: std::sync::Mutex<Vec<Vec<String>>>,
    barrier: AtomicU64,
    receiver: Option<Arc<Node>>,
    lose_reply: Mutex<Option<oneshot::Sender<usize>>>,
    release_reply: Mutex<Option<oneshot::Receiver<()>>>,
    bytes: AtomicU64,
}

impl ClusterLink for Port {
    fn shards(&self) -> u32 {
        2
    }

    fn shard_of(&self, actor: &ActorRef) -> u32 {
        u32::from(actor.key != "sender")
    }

    fn barrier_epoch(&self) -> u64 {
        self.barrier.load(Ordering::SeqCst)
    }

    fn run(
        &self,
        _shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>> {
        let n = jobs.len();
        assert!(n <= BATCH);
        let bytes = jobs.iter().map(RemoteJob::encoded_len).sum::<usize>();
        assert!(n == 1 || bytes <= BATCH_BYTES);
        self.bytes.fetch_add(bytes as u64, Ordering::SeqCst);
        if let Some(receiver) = self.receiver.clone() {
            let lost = lock(&self.lose_reply).take();
            let release = lock(&self.release_reply).take();
            return Box::pin(async move {
                let answers = receiver.run_remote(jobs).await;
                let bytes = answers.iter().map(RemoteDone::encoded_len).sum::<usize>();
                if let Some(sent) = lost {
                    sent.send(bytes).unwrap();
                    if let Some(release) = release {
                        release.await.unwrap();
                    } else if bytes <= 64 << 20 {
                        return std::future::pending().await;
                    }
                }
                if bytes > 64 << 20 {
                    return Err(ApiError::new(ErrorCode::PayloadTooLarge, "member answer"));
                }
                Ok(answers)
            });
        }
        // `/run`'s body: each job's tag, length and bytes.
        let body: usize = jobs
            .iter()
            .map(|j| 1 + prost::length_delimiter_len(j.encoded_len()) + j.encoded_len())
            .sum();
        let ids: Vec<String> = jobs
            .iter()
            .filter_map(|j| j.input.as_ref().and_then(mailbox_message))
            .collect();
        let mut batches = lock(&self.batches);
        let again = ids
            .iter()
            .find(|id| batches.iter().flatten().any(|s| s == *id));
        assert!(again.is_none(), "{again:?} was sent again");
        batches.push(ids);
        Box::pin(async move {
            if body > 64 << 20 {
                return Err(ApiError::new(
                    ErrorCode::PayloadTooLarge,
                    format!("a body of {body} bytes"),
                ));
            }
            Ok(vec![RemoteDone::default(); n])
        })
    }

    fn pace(&self, _key: String, _rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn secrets(&self) -> BoxFuture<'static, Result<Arc<SecretStore>, ApiError>> {
        Box::pin(async { Err(internal("no secrets here")) })
    }

    fn secret(
        &self,
        _query: crate::secrets::SecretQuery,
    ) -> BoxFuture<'static, Result<crate::secrets::SecretAnswer, ApiError>> {
        Box::pin(async { Err(internal("no secrets here")) })
    }

    fn privacy(
        &self,
        _shard: u32,
        _query: PrivacyQuery,
    ) -> BoxFuture<'static, Result<PrivacyAnswer, ApiError>> {
        Box::pin(async { Err(internal("no privacy here")) })
    }

    fn gateway(&self, _call: GatewayCall) -> BoxFuture<'static, Result<GatewayAnswer, ApiError>> {
        Box::pin(async { Err(internal("no gateway here")) })
    }
}

fn sender_config(dir: &std::path::Path, port: Arc<Port>) -> NodeConfig {
    NodeConfig {
        cluster: Some(crate::Cluster {
            link: port,
            code: crate::shared_code(dir, 2).unwrap(),
            permits: Arc::new(Semaphore::new(2)),
            snapshots: Arc::new(Semaphore::new(1)),
            keystore: Arc::default(),
        }),
        ..NodeConfig::default()
    }
}

async fn promotion(dir: &std::path::Path) -> (Arc<Node>, Arc<Port>, CodeSwitch) {
    let port = Arc::new(Port::default());
    let zero = start_local(env(), dir, sender_config(dir, port.clone()))
        .await
        .unwrap();
    zero.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        zero.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let version = zero.deployed("counter").unwrap();
    let switch = CodeSwitch {
        kinds: vec![version.clone()],
        pinned: vec![version],
        cause: pb::DeploymentCause::Promote,
        verified_through_lsn: zero.applied_lsn(),
        proposal_id: "cross-shard".into(),
        rollback_of_epoch: 0,
    };
    (zero, port, switch)
}

fn latest_deployment(node: &Node) -> (Lsn, pb::Deployment) {
    node.store().db().deployments().unwrap().pop().unwrap()
}

#[tokio::test]
async fn copied_promotion_counts_local_roots_through_the_switch_and_only_once() {
    let dir = tempfile::tempdir().unwrap();
    let (zero, port, switch) = promotion(dir.path()).await;
    let hold = Arc::new(SwitchHold::default());
    let config = NodeConfig {
        shard: 1,
        cluster: zero.cfg.cluster.clone(),
        test_hold_switch: Some(hold.clone()),
        ..NodeConfig::default()
    };
    let one = crate::start_shard(env(), &dir.path().join("shards/1"), config, None)
        .await
        .unwrap();
    one.copy_config(Record::Deployment(latest_deployment(&zero).1))
        .await
        .unwrap();
    let current = zero.epoch();
    port.barrier.store(current, Ordering::SeqCst);
    let covered = answer(one.send(
        ActorRef::new("counter", "covered").unwrap(),
        pb::Message {
            name: "increment".into(),
            ..Default::default()
        },
        audit(),
        false,
        one.local_operator_authority().unwrap(),
    ))
    .await
    .unwrap()
    .unwrap();
    let positions = vec![switch.verified_through_lsn, covered.turn_id.lsn];
    let (epoch, lsn, gap) = zero
        .switch_cluster_code(
            switch,
            positions.clone(),
            current,
            audit(),
            false,
            zero.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!((epoch, gap), (current + 1, 0));
    let (saved, deployment) = latest_deployment(&zero);
    assert_eq!(saved, lsn);
    assert_eq!(deployment.verified_through_lsn, positions[0]);
    assert_eq!(deployment.verified_shards, positions);
    assert_eq!(deployment.unverified_inputs, 0);

    for invalid in [vec![positions[0]], vec![positions[0], u64::MAX]] {
        let mut bad = deployment.clone();
        bad.verified_shards = invalid;
        let err = one.copy_config(Record::Deployment(bad)).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ProposalStale);
        assert_eq!(one.epoch(), current);
    }

    hold.park_turn_commit.store(true, Ordering::SeqCst);
    let sent = queue(&one, None);
    until(|| hold.turn_commit_parked.load(Ordering::SeqCst) == 1).await;
    let copying = {
        let one = one.clone();
        let record = Record::Deployment(deployment.clone());
        tokio::spawn(async move { one.copy_config(record).await })
    };
    until(|| {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::pin!(one.gate.commit())
            .as_mut()
            .poll(&mut context)
            .is_pending()
            || copying.is_finished()
    })
    .await;
    assert!(!copying.is_finished());
    hold.park_turn_commit.store(false, Ordering::SeqCst);
    hold.turn_commit_release.add_permits(1);
    let turn = answer(sent).await.unwrap().unwrap();
    let copied = answer(copying).await.unwrap().unwrap().unwrap();
    assert!(positions[1] < turn.turn_id.lsn && turn.turn_id.lsn < copied);
    let (saved, local) = latest_deployment(&one);
    assert_eq!(saved, copied);
    assert_eq!(local.epoch, epoch);
    assert_eq!(local.verified_shards, positions);
    assert_eq!(local.verified_through_lsn, positions[1]);
    assert_eq!(local.unverified_inputs, 1);
    assert!(!one.barrier_allows(epoch));
    port.barrier.store(epoch, Ordering::SeqCst);
    assert!(one.barrier_allows(epoch));
    assert_eq!(
        one.copy_config(Record::Deployment(deployment.clone()))
            .await
            .unwrap(),
        None
    );

    let mut legacy = deployment;
    legacy.verified_shards.clear();
    legacy.epoch += 1;
    legacy.unverified_inputs = 7;
    one.copy_config(Record::Deployment(legacy.clone()))
        .await
        .unwrap();
    assert_eq!(latest_deployment(&one).1, legacy);
}

#[tokio::test]
async fn cluster_promotion_requires_authority_current_pins_and_complete_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let (zero, _, switch) = promotion(dir.path()).await;
    let epoch = zero.epoch();
    let through = switch.verified_through_lsn;
    let covered = vec![through, 0];
    let owner = || zero.local_operator_authority().unwrap();
    let mut stale = switch.clone();
    stale.pinned[0].code_hash.clear();
    let mut ahead = switch.clone();
    ahead.verified_through_lsn = u64::MAX;
    for dry_run in [true, false] {
        let err = zero
            .switch_code(switch.clone(), audit(), dry_run, owner())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProposalStale);
        for (request, positions) in [
            (switch.clone(), vec![]),
            (switch.clone(), vec![through]),
            (switch.clone(), vec![through, 0, 0]),
            (switch.clone(), vec![through + 1, 0]),
            (ahead.clone(), vec![u64::MAX, 0]),
            (stale.clone(), covered.clone()),
        ] {
            let err = zero
                .switch_cluster_code(request, positions, epoch, audit(), dry_run, owner())
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::ProposalStale);
        }
    }
    let dry = zero
        .switch_cluster_code(
            switch.clone(),
            covered.clone(),
            epoch,
            audit(),
            true,
            owner(),
        )
        .await
        .unwrap();
    assert_eq!(dry, (epoch + 1, 0, 0));
    assert_eq!(zero.applied_lsn(), through);

    let held = zero.deploy_lock.clone().lock_owned().await;
    let authority = revocable::Revocable::new();
    let mut revoked = std::pin::pin!(zero.switch_cluster_code(
        switch.clone(),
        covered.clone(),
        epoch,
        audit(),
        false,
        authority.lease()
    ));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(revoked.as_mut().poll(&mut context).is_pending());
    authority.revoke();
    assert_eq!(
        answer(revoked).await.unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    let rollback = CodeSwitch {
        cause: pb::DeploymentCause::Rollback,
        rollback_of_epoch: epoch,
        proposal_id: String::new(),
        ..switch.clone()
    };
    let mut rollback = std::pin::pin!(zero.switch_code(rollback, audit(), false, owner()));
    let mut promote =
        std::pin::pin!(zero.switch_cluster_code(switch, covered, epoch, audit(), false, owner()));
    assert!(rollback.as_mut().poll(&mut context).is_pending());
    assert!(promote.as_mut().poll(&mut context).is_pending());
    drop(held);
    let (rolled_back, rejected) = tokio::join!(rollback, promote);
    assert_eq!(rolled_back.unwrap().0, epoch + 1);
    assert_eq!(rejected.unwrap_err().code, ErrorCode::ProposalStale);
    assert_eq!(zero.epoch(), epoch + 1);
}

fn pending(node: &Node) -> i64 {
    node.store
        .db()
        .conn()
        .query_row("SELECT count(*) FROM mailbox", [], |r| r.get(0))
        .unwrap()
}

async fn message_ids(node: &Node, sent: bool) -> Vec<String> {
    let mut ids = Vec::new();
    let mailbox_lsn = node.store.db().applied_lsn().unwrap();
    node.reader()
        .read(1, mailbox_lsn, |c| {
            if let Record::TurnRecord(t) = c.record {
                if sent {
                    ids.extend(t.messages.into_iter().map(|m| m.message_id));
                } else if let Some(id) = t.input.as_ref().and_then(mailbox_message) {
                    ids.push(id);
                }
            }
            Ok(())
        })
        .await
        .unwrap();
    ids
}

async fn send_batch(node: &Node) {
    let result = answer(node.send(
        ActorRef::parse("counter/sender").unwrap(),
        pb::Message {
            name: "budget".into(),
            body: Some(pb::Sealable::new_plain(None, "send 32 65536")),
            ..Default::default()
        },
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    ))
    .await
    .unwrap()
    .unwrap();
    assert!(result.committed(), "{:?}", result.outcome);
}

#[test]
fn a_slow_local_actor_keeps_payloads_in_the_mailbox_across_restart_and_rebase() {
    use kronik_store::sql::{FileOpener, SqlPool};
    use rusqlite::trace::{TraceEvent, TraceEventCodes};

    let dir = tempfile::tempdir().unwrap();
    let sink = ActorRef::parse("counter/sink").unwrap();
    let check_queue = |node: &Node| {
        assert_eq!(pending(node), 256);
        let actors = lock(&node.actors);
        let queue = &actors[&sink].queue;
        assert_eq!(queue.len(), 256);
        let bytes: usize = queue
            .iter()
            .filter_map(Queued::ready)
            .map(|job| job.input.encoded_len())
            .sum();
        assert_eq!(bytes, 0, "queued payload bytes");
    };
    let sent = run(async {
        let node = start_local(env(), dir.path(), NodeConfig::default())
            .await
            .unwrap();
        node.deploy(
            &std::fs::read(COUNTER_BUDGET).unwrap(),
            audit(),
            false,
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
        node.hold_actor(&sink, ActorHold::Delivery);
        for _ in 0..8 {
            send_batch(&node).await;
        }
        check_queue(&node);
        message_ids(&node, true).await
    });
    run(async {
        let branch = dir.path().join("branches/main");
        let mut state = rusqlite::Connection::open(branch.join("state.db")).unwrap();
        let queries = Arc::new(AtomicU64::new(0));
        let count = queries.clone();
        state
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event
                        && sql.contains("mailbox")
                    {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                }),
            )
            .unwrap();
        let pool = SqlPool::for_node(Arc::new(FileOpener {
            root: branch.join("sql"),
        }));
        let (park, rx) = crate::StartupPark::new();
        let config = NodeConfig {
            test_hold_open_connections: Some(park.clone()),
            ..NodeConfig::default()
        };
        let parts = NodeParts {
            env: env(),
            log: LogConfig::new(branch.join("log"), config.branch.clone()),
            store: Store::open(state, pool).unwrap(),
            code: crate::shared_code(dir.path(), config.concurrency).unwrap(),
            config,
            secrets: None,
            sealer: None,
            key_source: None,
            ownership: None,
            blobs: None,
        };
        queries.store(0, Ordering::Relaxed);
        let (node, drain) = tokio::join!(Node::start(parts), async {
            let node = rx.await.unwrap().upgrade().unwrap();
            let drain = node.drain(Duration::from_secs(10)).await.unwrap();
            park.go();
            drain
        });
        let node = node.unwrap();
        assert_eq!(
            queries.load(Ordering::Relaxed),
            1,
            "restart mailbox queries"
        );
        check_queue(&node);
        queries.store(0, Ordering::Relaxed);
        node.reload_after_rebase().unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 1, "rebase mailbox queries");
        check_queue(&node);
        drop(drain);
        until(|| pending(&node) == 0).await;
        assert_eq!(message_ids(&node, false).await, sent);
        let stored = node
            .store
            .db()
            .kv_get("counter", "sink", "stored")
            .unwrap()
            .unwrap();
        assert_eq!(stored.len(), 65536);
        assert!(stored.iter().all(|&b| b == b'x'));
    });
}

/// #2262: the receiver commits the first batch but withholds its answer.
/// Ten turns can still commit their sends. A restart loses the answer and
/// retries that batch against the receiver's delivery records.
#[test]
fn a_slow_shard_keeps_the_backlog_in_the_mailbox() {
    for restart in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let start = |lose_reply, release_reply| async {
            let one = start_local(env(), &dir.path().join("receiver"), NodeConfig::default())
                .await
                .unwrap();
            let port = Arc::new(Port {
                receiver: Some(one.clone()),
                lose_reply: Mutex::new(lose_reply),
                release_reply: Mutex::new(release_reply),
                ..Port::default()
            });
            let zero = start_local(env(), dir.path(), sender_config(dir.path(), port.clone()))
                .await
                .unwrap();
            (zero, one, port)
        };
        let sent = run(async {
            let (ready, held) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let (zero, one, port) = start(Some(ready), (!restart).then_some(wait)).await;
            for (node, guest) in [(&one, COUNTER), (&zero, COUNTER_BUDGET)] {
                node.deploy(
                    &std::fs::read(guest).unwrap(),
                    audit(),
                    false,
                    node.local_operator_authority().unwrap(),
                )
                .await
                .unwrap();
            }
            port.barrier.store(zero.epoch(), Ordering::SeqCst);
            send_batch(&zero).await;
            answer(held).await.unwrap();
            let first_bytes = port.bytes.load(Ordering::SeqCst);
            assert!((1..=BATCH_BYTES as u64).contains(&first_bytes));
            assert_eq!(pending(&zero), 32);
            for _ in 1..10 {
                send_batch(&zero).await;
            }
            assert_eq!(pending(&zero), 320);
            assert_eq!(port.bytes.load(Ordering::SeqCst), first_bytes);
            {
                let outboxes = lock(&zero.outboxes.to);
                let wake: &mpsc::Sender<()> = &outboxes[&1];
                assert_eq!(wake.max_capacity(), 1);
                assert_eq!(wake.capacity(), 0);
            }
            let sent = message_ids(&zero, true).await;
            assert_eq!(sent.len(), 320);
            if !restart {
                release.send(()).unwrap();
                until(|| pending(&zero) == 0).await;
                assert_eq!(message_ids(&one, false).await, sent);
            }
            sent
        });
        if restart {
            run(async {
                let (zero, one, _) = start(None, None).await;
                until(|| pending(&zero) == 0).await;
                assert_eq!(message_ids(&one, false).await, sent);
            });
        }
    }
}

/// #1646: the cluster port takes a `/run` body of at most 64 MiB. Seventy
/// messages of the default 1 MiB limit go in batches it takes, each once
/// and in order, and one message the port cannot take alone is refused
/// without holding back the message behind it. The deliveries are recorded
/// for every message but that one, whose row stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_for_another_shard_goes_in_batches_the_port_takes() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let node = start_local(env.clone(), dir.path(), NodeConfig::default())
        .await
        .unwrap();
    let mut sent: Vec<String> = (0..70).map(|i| format!("m{i}")).collect();
    sent.extend(["huge".to_owned(), "last".to_owned()]);
    for ids in sent.chunks(70) {
        let messages = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let bytes = match id.as_str() {
                    "huge" => 64 << 20,
                    "last" => 1,
                    _ => 1 << 20,
                };
                pb::OutboundMessage {
                    message_id: id.clone(),
                    ordinal: i as u32,
                    to: Some(ActorRef::parse("counter/sink").unwrap().to_pb()),
                    msg: Some(pb::Message {
                        name: "store".into(),
                        body: Some(pb::Sealable::new_plain(None, vec![7; bytes])),
                        ..Default::default()
                    }),
                }
            })
            .collect();
        node.commit(Record::TurnRecord(pb::TurnRecord {
            execution_id: ids[0].clone(),
            actor: Some(ActorRef::parse("counter/sender").unwrap().to_pb()),
            causal_key: Some(causal::root(ids[0].clone())),
            input: Some(operator_message("send", "")),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            messages,
            ..Default::default()
        }))
        .await
        .unwrap();
    }

    let port = Port::default();
    let mut cursor = MailboxCursor::default();
    let outbox = node.outbox(&port, 1, &mut cursor, node.delivery_epoch());
    env.timeout(Duration::from_secs(30), outbox)
        .await
        .expect("the outbox stalled")
        .unwrap();
    assert_eq!(node.store.db().mailbox().unwrap()[0].message_id, "huge");

    let batches = lock(&port.batches).clone();
    assert_eq!(batches.concat(), sent, "{batches:?}");
    let mut delivered = Vec::new();
    let read = node.reader().read(1, node.applied_lsn(), |c| {
        if let Record::OutboxDelivered(o) = c.record {
            assert_eq!(o.shard, 1);
            delivered.extend(o.message_ids);
        }
        Ok(())
    });
    read.await.unwrap();
    sent.retain(|id| id != "huge");
    assert_eq!(delivered, sent);
}

/// Install the replacement under the same gates as a drained participant.
async fn replace_mailbox(
    node: &Node,
    base_lsn: Lsn,
    through: [Lsn; 2],
    staged: Option<pb::TurnRecord>,
) {
    use pb::state_rebase::Part;

    let record = |part| {
        Record::StateRebase(pb::StateRebase {
            rebase_id: "delivery-switch".into(),
            part: Some(part),
        })
    };
    let lsn = match staged {
        Some(turn) => node
            .commit(record(Part::Turn(pb::RebasedTurn {
                fork_lsn: 1,
                record: Some(turn),
            })))
            .await
            .unwrap(),
        None => 0,
    };
    let _delivery = node.delivery_gate.write().await;
    let _switch = node.gate.switch().await;
    let verified = through[node.shard() as usize];
    node.commit(record(Part::Switch(pb::RebaseSwitch {
        base_lsn,
        rolled_back_epoch: 1,
        verified_through_lsn: verified,
        first_turn_lsn: lsn,
        last_turn_lsn: lsn,
        turns: u64::from(lsn != 0),
        deployment: Some(pb::Deployment {
            epoch: 2,
            cause: pb::DeploymentCause::Rollback as i32,
            rollback_of_epoch: 1,
            proposal_id: "r-delivery".into(),
            verified_shards: through.to_vec(),
            verified_through_lsn: verified,
            ..Default::default()
        }),
        ..Default::default()
    })))
    .await
    .unwrap();
    node.install_code(Vec::new(), 2);
    node.reload_after_rebase().unwrap();
}

/// #1071: the old send reached `old` and its reply is still on the wire.
/// The fork sends to `sink` at the very same ordinal; no turn took that send.
#[tokio::test]
async fn a_delayed_delivery_and_ack_cannot_consume_the_replacement_send() {
    let dir = tempfile::tempdir().unwrap();
    let one = start_local(
        env(),
        &dir.path().join("receiver"),
        NodeConfig {
            shard: 1,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    one.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        one.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let (sent, held) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    let port = Arc::new(Port {
        receiver: Some(one.clone()),
        lose_reply: Mutex::new(Some(sent)),
        release_reply: Mutex::new(Some(wait)),
        ..Port::default()
    });
    let zero = start_local(env(), dir.path(), sender_config(dir.path(), port.clone()))
        .await
        .unwrap();
    let base = [zero.applied_lsn(), one.applied_lsn()];
    let key = causal::root("outbox".into());
    let id = causal::message_id(&key, 0);
    let sink = ActorRef::parse("counter/sink").unwrap();
    let mut turn = pb::TurnRecord {
        actor: Some(ActorRef::parse("counter/sender").unwrap().to_pb()),
        execution_id: "send".into(),
        causal_key: Some(key),
        input: Some(operator_message("send", "")),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        messages: vec![pb::OutboundMessage {
            to: Some(ActorRef::parse("counter/old").unwrap().to_pb()),
            msg: Some(pb::Message {
                name: "increment".into(),
                body: Some(pb::Sealable::new_plain(None, "")),
                ..Default::default()
            }),
            message_id: id.clone(),
            ordinal: 0,
        }],
        ..Default::default()
    };
    zero.commit(Record::TurnRecord(turn.clone())).await.unwrap();
    let row = zero.store.db().mailbox_message(&id).unwrap();
    let delayed = zero.outbox_job(row, zero.delivery_epoch()).1;
    let mut cursor = MailboxCursor::default();
    let old = zero.outbox(&*port, 1, &mut cursor, zero.delivery_epoch());
    tokio::pin!(old);
    tokio::select! {
        biased;
        result = &mut old => panic!("delivery ended before its reply: {result:?}"),
        result = answer(held) => { result.unwrap(); }
    }
    assert!(one.store.db().delivery(&id).unwrap().is_some());

    let receiver = one.drain(Duration::from_secs(5)).await.unwrap();
    one.hold_actor(&sink, ActorHold::Delivery);
    let sender = zero.drain(Duration::from_secs(5)).await.unwrap();
    let through = [zero.applied_lsn(), one.applied_lsn()];
    replace_mailbox(&one, base[1], through, None).await;
    turn.messages[0].to = Some(sink.to_pb());
    replace_mailbox(&zero, base[0], through, Some(turn)).await;
    port.barrier.store(2, Ordering::SeqCst);
    drop(sender);
    assert!(one.store.db().delivery(&id).unwrap().is_none());
    let refused = answer(one.run_remote(vec![delayed])).await.remove(0);
    assert!(refused.not_queued && refused.error_code == "UNAVAILABLE");
    release.send(()).unwrap();
    answer(old).await.unwrap();
    until(|| one.queued_jobs(&sink) == 1).await;
    assert_eq!(zero.store.db().mailbox_message(&id).unwrap().to, sink);
    drop(receiver);
    until(|| pending(&zero) == 0).await;
    let db = one.store.db();
    assert_eq!(db.kv_get("counter", "sink", "n").unwrap().unwrap(), b"1");
    assert!(db.actor("counter", "old").unwrap().is_none());
}

#[tokio::test]
async fn queued_and_delayed_calls_and_probes_cannot_fence_the_new_generation() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(env(), dir.path(), NodeConfig::default())
        .await
        .unwrap();
    let actor = ActorRef::parse("counter/callee").unwrap();
    let probe = RemoteJob {
        to: Some(actor.to_pb()),
        probe_call: "probe".into(),
        ..Default::default()
    };
    let call = RemoteJob {
        to: Some(actor.to_pb()),
        causal_key: Some(causal::root("call".into())),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::Call as i32,
                message_id: "call".into(),
                sender: Some(ActorRef::parse("counter/sender").unwrap().to_pb()),
                msg: Some(pb::Message {
                    name: "increment".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }),
        ..Default::default()
    };
    let pause = node.drain(Duration::from_secs(5)).await.unwrap();
    drop(node.start_remote(call.clone()).unwrap());
    drop(node.start_remote(probe.clone()).unwrap());
    assert_eq!(node.queued_jobs(&actor), 2);
    replace_mailbox(&node, 0, [node.applied_lsn(), 0], None).await;
    drop(pause);
    for done in answer(node.run_remote(vec![probe, call])).await {
        assert!(done.not_queued && done.error_code == "UNAVAILABLE");
    }
    until(|| node.actors_idle()).await;
    let db = node.store.db();
    assert!(db.probe_call("probe", "").unwrap().is_none());
    assert!(db.probe_call("call", "").unwrap().is_none());
}

#[test]
fn lost_acknowledgement_after_commit_survives_receiver_compaction() {
    redeliver_after_compaction(0);
}

#[test]
fn oversized_member_answer_survives_receiver_compaction() {
    redeliver_after_compaction(64);
}

fn redeliver_after_compaction(big_replies: u32) {
    let source = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let start = |lose_reply| async {
        let receiver = start_local(
            env(),
            dest.path(),
            NodeConfig {
                shard: 1,
                segment_max_bytes: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let link = Arc::new(Port {
            receiver: Some(receiver.clone()),
            lose_reply: Mutex::new(lose_reply),
            ..Default::default()
        });
        let sender = start_local(
            env(),
            source.path(),
            NodeConfig {
                cluster: Some(Cluster {
                    link,
                    code: crate::shared_code(source.path(), 2).unwrap(),
                    permits: Arc::new(Semaphore::new(2)),
                    snapshots: Arc::new(Semaphore::new(1)),
                    keystore: Arc::default(),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        (sender, receiver)
    };
    let turns = |node: &Node| {
        let db = node.store().db();
        assert_eq!(db.kv_get("counter", "sink", "n").unwrap().unwrap(), b"1");
        db.actor("counter", "sink").unwrap().unwrap().turns
    };
    let count = u64::from(big_replies) + 1;
    runtime().block_on(async {
        let (tx, rx) = oneshot::channel();
        let (sender, receiver) = start(Some(tx)).await;
        let owner = || receiver.local_operator_authority().unwrap();
        receiver
            .deploy(&std::fs::read(COUNTER).unwrap(), audit(), false, owner())
            .await
            .unwrap();
        let key = causal::root("outbox".into());
        let messages = (0..=big_replies)
            .map(|ordinal| {
                let (name, body) = if ordinal == 0 {
                    ("increment", "")
                } else {
                    ("big", "1048576")
                };
                pb::OutboundMessage {
                    to: Some(ActorRef::parse("counter/sink").unwrap().to_pb()),
                    msg: Some(pb::Message {
                        name: name.into(),
                        body: Some(pb::Sealable::new_plain(None, body)),
                        ..Default::default()
                    }),
                    ordinal,
                    message_id: causal::message_id(&key, ordinal),
                }
            })
            .collect();
        sender
            .commit(Record::TurnRecord(pb::TurnRecord {
                actor: Some(ActorRef::parse("counter/source").unwrap().to_pb()),
                execution_id: "send".into(),
                causal_key: Some(key),
                engine_version: kronik_runtime::ENGINE_VERSION.into(),
                input: Some(operator_message("send", "")),
                outcome: Some(pb::Outcome {
                    kind: pb::OutcomeKind::Committed as i32,
                    ..Default::default()
                }),
                messages,
                ..Default::default()
            }))
            .await
            .unwrap();
        let rows = sender.store().db().mailbox_entries(|_| true).unwrap();
        for row in rows {
            sender.enqueue_mailbox(row.to, row.message_id);
        }
        let bytes = answer(rx).await.unwrap();
        assert_eq!(bytes > 64 << 20, big_replies != 0, "reply: {bytes} bytes");
        assert_eq!(turns(&receiver), count);
        let delivered = receiver.applied_lsn();
        receiver.snapshot("manual", owner()).await.unwrap();
        let mut storage = receiver.storage_config().unwrap().clone();
        storage.history = Duration::ZERO;
        for _ in 0..2 {
            let mark = receiver.store().db().time_hwm().unwrap();
            while receiver.store().db().time_hwm().unwrap() <= mark {
                tokio::time::sleep(Duration::from_millis(2)).await;
                receiver
                    .send(
                        ActorRef::parse("counter/tick").unwrap(),
                        pb::Message {
                            name: "increment".into(),
                            ..Default::default()
                        },
                        audit(),
                        false,
                        owner(),
                    )
                    .await
                    .unwrap();
            }
        }
        let first = receiver.compact(&storage).unwrap();
        assert!(first > delivered, "first {first}, delivered {delivered}");
        assert_eq!(sender.store().db().mailbox().unwrap().len() as u64, count);
        if big_replies != 0 {
            receiver.snapshot("manual", owner()).await.unwrap();
        }
    });
    if big_replies != 0 {
        crate::snapshots::discard_state(dest.path(), "main").unwrap();
    }
    runtime().block_on(async {
        let (sender, receiver) = start(None).await;
        until(|| sender.store().db().mailbox().unwrap().is_empty()).await;
        assert_eq!(turns(&receiver), count);
    });
}

struct CompileJobs {
    real: Arc<dyn kronik_core::env::Spawner>,
    compiled: std::path::PathBuf,
    seen: Arc<Notify>,
}

impl kronik_core::env::Spawner for CompileJobs {
    fn spawn(&self, name: &'static str, task: BoxFuture<'static, ()>) {
        self.real.spawn(name, task);
    }

    fn spawn_blocking(&self, name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) {
        if name != "compile" {
            return self.real.spawn_blocking(name, job);
        }
        let (compiled, seen) = (self.compiled.clone(), self.seen.clone());
        self.real.spawn_blocking(
            name,
            Box::new(move || {
                let before = compiled.exists();
                job();
                if !before && compiled.exists() {
                    seen.notify_one();
                }
            }),
        );
    }
}

/// #1993: a compile on an async worker held the member's Raft tasks for
/// longer than an election timeout, and shard 0's leader lost its quorum.
#[tokio::test]
async fn a_copied_deployment_compiles_off_the_async_workers() {
    let env = Env::real(tokio::runtime::Handle::current());
    let leader = tempfile::tempdir().unwrap();
    let zero = start_local(env.clone(), leader.path(), NodeConfig::default())
        .await
        .unwrap();
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/guests/counter.wasm"
    ))
    .unwrap();
    let audit = pb::Audit::default();
    let authority = zero.local_operator_authority().unwrap();
    let deployed = zero.deploy(&wasm, audit, false, authority).await.unwrap();
    let mut records = Vec::new();
    let keep = |c: kronik_log::Committed| {
        records.push(c.record);
        Ok(())
    };
    let reader = zero.reader();
    reader.read(deployed.lsn, deployed.lsn, keep).await.unwrap();
    let deployment = records.remove(0);

    let member = tempfile::tempdir().unwrap();
    let hash = deployed.code_hash.hex();
    let code = member.path().join("code");
    std::fs::create_dir(&code).unwrap();
    std::fs::write(code.join(format!("{hash}.wasm")), &wasm).unwrap();
    let engine = kronik_runtime::ENGINE_VERSION;
    let seen = Arc::new(Notify::new());
    let env = Env {
        spawner: Arc::new(CompileJobs {
            real: env.spawner.clone(),
            compiled: code.join(format!("{hash}.{engine}.cwasm")),
            seen: seen.clone(),
        }),
        ..env
    };
    let config = NodeConfig {
        shard: 1,
        cluster: Some(crate::Cluster {
            link: Arc::new(Port::default()),
            code: crate::shared_code(member.path(), 1).unwrap(),
            permits: Arc::new(tokio::sync::Semaphore::new(1)),
            snapshots: Arc::new(tokio::sync::Semaphore::new(1)),
            keystore: Arc::default(),
        }),
        ..NodeConfig::default()
    };
    let one = crate::start_shard(env, &member.path().join("shards/1"), config, None)
        .await
        .unwrap();
    one.copy_config(deployment).await.unwrap().unwrap();
    answer(seen.notified()).await;
}
