//! #1427: once a node lost its shard's leadership, an input another shard
//! sent that it dequeues and then stops at `run_job`'s entry did not begin:
//! it is answered as not queued, so its sender sends it to the next leader.
//! A re-run's turn began before: its answer leaves `not_queued` unset.
//!
//! #1646: an outbox's batches fit the cluster port.

use std::sync::atomic::AtomicBool;

use kronik_core::env::Env;

use super::*;
use crate::start_local;

/// An operator's message for `counter/a`, queued as `run_remote` queues it.
fn queue(node: &Node, rerun: Option<Rerun>) -> oneshot::Receiver<Result<TurnResult, ApiError>> {
    let (tx, rx) = oneshot::channel();
    let input = pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(pb::Message {
                name: "increment".into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };
    let job = Job {
        input,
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

/// Shard 1's leader behind the cluster port, which refuses a `/run` body
/// over 64 MiB with `PAYLOAD_TOO_LARGE`, as `kronik`'s link does, and runs
/// the rest. It keeps the message ids of each batch it was given, and
/// fails the test when one comes again: it answers nothing that is worth
/// another try.
#[derive(Default)]
struct Port {
    batches: std::sync::Mutex<Vec<Vec<String>>>,
}

impl ClusterLink for Port {
    fn shards(&self) -> u32 {
        2
    }

    fn shard_of(&self, _actor: &ActorRef) -> u32 {
        1
    }

    fn barrier_epoch(&self) -> u64 {
        0
    }

    fn run(
        &self,
        _shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>> {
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
        let n = jobs.len();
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

/// A message of `bytes` bytes to `counter/sink` on shard 1, as the outbox
/// takes it.
fn message(id: &str, bytes: usize) -> (RemoteJob, String) {
    let input = pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Actor as i32,
            message_id: id.into(),
            msg: Some(pb::Message {
                name: "store".into(),
                body: Some(pb::Sealable::new_plain(None, vec![7; bytes])),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };
    let job = RemoteJob {
        to: Some(ActorRef::parse("counter/sink").unwrap().to_pb()),
        input: Some(input),
        ..RemoteJob::default()
    };
    (job, id.to_owned())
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
    let (tx, rx) = mpsc::unbounded_channel();
    for id in &sent {
        let bytes = match id.as_str() {
            "huge" => 64 << 20,
            "last" => 1,
            _ => 1 << 20,
        };
        tx.send(message(id, bytes)).unwrap();
    }
    drop(tx);

    let port = Arc::new(Port::default());
    let outbox = node.clone().outbox(port.clone(), 1, rx);
    env.timeout(Duration::from_secs(30), outbox)
        .await
        .expect("the outbox stalled");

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

struct CompileJobs {
    real: Arc<dyn kronik_core::env::Spawner>,
    compiled: std::path::PathBuf,
    seen: Arc<AtomicBool>,
}

impl kronik_core::env::Spawner for CompileJobs {
    fn spawn(&self, name: &'static str, task: BoxFuture<'static, ()>) {
        self.real.spawn(name, task);
    }

    fn spawn_blocking(&self, name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) {
        let (compiled, seen) = (self.compiled.clone(), self.seen.clone());
        self.real.spawn_blocking(
            name,
            Box::new(move || {
                let before = compiled.exists();
                job();
                if !before && compiled.exists() {
                    seen.store(true, Ordering::SeqCst);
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
    let seen = Arc::new(AtomicBool::new(false));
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
    assert!(seen.load(Ordering::SeqCst));
}
