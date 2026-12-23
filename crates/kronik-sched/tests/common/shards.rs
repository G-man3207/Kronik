//! The nodes of shards 0 and 1 of a cluster of two in one process, with the
//! cluster port between them as function calls, which a test can break.
//! `kronik-api`'s tests include it too.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::env::{BoxFuture, Env};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::ActorRef;
use kronik_privacy::SecretStore;
use kronik_privacy::sealer::{KeystoreSlot, Sealer};
use kronik_proto::log::v1 as pb;
use kronik_sched::secrets::{SecretAnswer, SecretQuery};
use kronik_sched::snapshots::StorageConfig;
use kronik_sched::{
    ClusterLink, GatewayAnswer, GatewayCall, Node, NodeConfig, PrivacyAnswer, PrivacyQuery,
    RemoteDone, RemoteJob, TestHold,
};
use prost::Message as _;

/// The cluster port. An actor whose key starts with `one` is shard 1's.
#[derive(Default)]
pub struct Link {
    nodes: Mutex<Vec<Weak<Node>>>,
    pub next_run_fault: Mutex<Option<RunFault>>,
    pub probes_down: AtomicBool,
    /// Awaited by the next `run` once the sender has handed its jobs over,
    /// before the shard's node has them.
    pub before_next_run: Mutex<Option<BoxFuture<'static, ()>>>,
    /// The member's copy of the API tokens ([`ClusterLink::operator`]);
    /// without it every token is refused.
    pub operators: Mutex<Option<Operators>>,
    pub shards: AtomicU32,
    barrier: AtomicU64,
    /// Calls to the gateway do not get there.
    pub gateway_down: AtomicBool,
    /// Calls to the gateway get there, and their answers are lost.
    pub answers_lost: AtomicBool,
    /// A turn's delivery to the hub does not get there. Other calls do, so
    /// an open can commit and then wait to be settled (#1239).
    pub deliver_down: AtomicBool,
    /// Shard 1 has no leader.
    pub one_down: AtomicBool,
    /// A frame's turn fails inside its shard, without a record.
    pub frames_fail: AtomicBool,
    /// The frames that failed so.
    pub failed_frames: AtomicU32,
    /// While above 0, a close's turn on shard 1 fails there without a
    /// record (`NodeConfig::test_fail_closes`).
    pub fail_closes: Arc<AtomicU32>,
    /// The asks for a key or the keystore that were refused for now
    /// (`UNAVAILABLE`), as shard 0 refuses a key of a subject whose erasure
    /// the asking shard has not copied yet.
    pub keys_refused: Arc<AtomicU32>,
}

pub type Operators = Arc<dyn Fn(&str, AuthLease) -> Result<AuthLease, ApiError> + Send + Sync>;

pub enum RunFault {
    HoldAnswer,
    DelayCall(tokio::sync::oneshot::Sender<Vec<RemoteJob>>),
    NoLeader,
    LoseAnswer,
    DuplicateAnswer,
    Internal,
    /// Deliver the batch to the other shard, so its node refuses with
    /// `NOT_LEADER` before enqueue.
    NotOnShard,
    /// A leader's refusal before enqueue, without running the turn.
    NotQueued,
    /// The blobs of the batch's inputs could not be brought to the shard,
    /// before `run_remote` (#1415).
    NotBrought,
}

fn is_frame(job: &RemoteJob) -> bool {
    use pb::connection_input::Event;
    let Some(pb::input::Kind::Connection(c)) = job.input.as_ref().and_then(|i| i.kind.as_ref())
    else {
        return false;
    };
    matches!(c.event, Some(Event::Frame(_)))
}

fn lost() -> ApiError {
    ApiError::new(ErrorCode::Unavailable, "lost")
}

impl Link {
    fn node(&self, shard: u32) -> Result<Arc<Node>, ApiError> {
        let nodes = self.nodes.lock().unwrap();
        nodes
            .get(shard as usize)
            .and_then(Weak::upgrade)
            .ok_or_else(|| ApiError::new(ErrorCode::NotLeader, "no leader"))
    }

    /// Another node is shard `shard`'s from here on.
    pub fn replace(&self, shard: u32, node: &Arc<Node>) {
        self.nodes.lock().unwrap()[shard as usize] = Arc::downgrade(node);
    }
}

impl ClusterLink for Link {
    fn shards(&self) -> u32 {
        self.shards.load(Ordering::SeqCst)
    }

    fn shard_of(&self, actor: &ActorRef) -> u32 {
        u32::from(actor.key.starts_with("one"))
    }

    fn barrier_epoch(&self) -> u64 {
        self.barrier.load(Ordering::SeqCst)
    }

    fn rebase(
        &self,
        cmd: kronik_sched::RebaseCommand,
    ) -> BoxFuture<'static, Result<bool, ApiError>> {
        let node = self.node(cmd.shard);
        Box::pin(async move {
            let node = node?;
            node.receive_rebase(cmd, node.local_operator_authority()?)
                .await
        })
    }

    fn run(
        &self,
        shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>> {
        if self.probes_down.load(Ordering::SeqCst) && jobs.iter().any(|j| !j.probe_call.is_empty())
        {
            return Box::pin(async { Err(lost()) });
        }
        let down = shard == 1 && self.one_down.load(Ordering::SeqCst);
        let node = self.node(if down { u32::MAX } else { shard });
        if self.frames_fail.load(Ordering::SeqCst) && jobs.iter().all(is_frame) {
            self.failed_frames
                .fetch_add(jobs.len() as u32, Ordering::SeqCst);
            let failed = RemoteDone {
                error_code: ErrorCode::Internal.as_str().into(),
                ..RemoteDone::default()
            };
            return Box::pin(async move { Ok(vec![failed; jobs.len()]) });
        }
        let fault = self.next_run_fault.lock().unwrap().take();
        let before = self.before_next_run.lock().unwrap().take();
        let node = if matches!(fault, Some(RunFault::NotOnShard)) {
            self.node(shard ^ 1)
        } else {
            node
        };
        Box::pin(async move {
            if let Some(before) = before {
                before.await;
            }
            if matches!(fault, Some(RunFault::NoLeader)) {
                return Err(ApiError::new(ErrorCode::NotLeader, "no leader"));
            }
            if matches!(fault, Some(RunFault::NotQueued)) {
                let refused = RemoteDone {
                    error_code: ErrorCode::Internal.as_str().into(),
                    error_message: "delivery lookup failed".into(),
                    not_queued: true,
                    ..RemoteDone::default()
                };
                return Ok(vec![refused; jobs.len()]);
            }
            if matches!(fault, Some(RunFault::NotBrought)) {
                let e = ApiError::new(
                    ErrorCode::Unavailable,
                    "bringing an input's blobs to shard 1: connection refused",
                );
                return Ok(vec![RemoteDone::refused(&e); jobs.len()]);
            }
            if let Some(RunFault::DelayCall(sender)) = fault {
                sender.send(jobs).unwrap();
                return std::future::pending().await;
            }
            let mut answer = node?.run_remote(jobs).await;
            match fault {
                Some(RunFault::HoldAnswer) => return std::future::pending().await,
                Some(RunFault::LoseAnswer) => return Err(lost()),
                Some(RunFault::DuplicateAnswer) => answer.extend_from_within(..),
                Some(RunFault::Internal) => {
                    answer[0] = RemoteDone {
                        error_code: ErrorCode::Internal.as_str().into(),
                        error_message: "cannot return the result".into(),
                        ..RemoteDone::default()
                    };
                }
                _ => {}
            }
            Ok(answer)
        })
    }

    fn pace(&self, _key: String, _rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn secrets(&self) -> BoxFuture<'static, Result<Arc<SecretStore>, ApiError>> {
        Box::pin(async { Err(lost()) })
    }

    fn secret(&self, _query: SecretQuery) -> BoxFuture<'static, Result<SecretAnswer, ApiError>> {
        Box::pin(async { Err(lost()) })
    }

    /// Over the wire, as the cluster port takes it. Shard 1's copy of the
    /// keystore is shard 0's own.
    fn privacy(
        &self,
        shard: u32,
        query: PrivacyQuery,
    ) -> BoxFuture<'static, Result<PrivacyAnswer, ApiError>> {
        let down = shard == 1 && self.one_down.load(Ordering::SeqCst);
        let node = self.node(if down { u32::MAX } else { shard });
        let refused = self.keys_refused.clone();
        Box::pin(async move {
            let key = query.is_short();
            let query = PrivacyQuery::decode(query.encode_to_vec().as_slice()).unwrap();
            let answer = node?.answer_privacy(query).await.encode_to_vec();
            let answer = PrivacyAnswer::decode(answer.as_slice()).unwrap();
            let code = answer.clone().result().err().map(|e| e.code);
            if key && code == Some(ErrorCode::Unavailable) {
                refused.fetch_add(1, Ordering::SeqCst);
            }
            Ok(answer)
        })
    }

    fn gateway(&self, call: GatewayCall) -> BoxFuture<'static, Result<GatewayAnswer, ApiError>> {
        let deliver = matches!(
            call.ask,
            Some(kronik_sched::connections::remote::Ask::Deliver(_))
        );
        let down = self.gateway_down.load(Ordering::SeqCst)
            || (deliver && self.deliver_down.load(Ordering::SeqCst));
        let answer_lost = self.answers_lost.load(Ordering::SeqCst);
        let node = self.node(0);
        Box::pin(async move {
            if down {
                return Err(ApiError::new(ErrorCode::NotLeader, "no leader"));
            }
            let answer = node?.hub().answer(call).await?;
            if answer_lost { Err(lost()) } else { Ok(answer) }
        })
    }

    fn operator(&self, token: &str, execution: AuthLease) -> Result<AuthLease, ApiError> {
        match self.operators.lock().unwrap().as_ref() {
            Some(operators) => operators(token, execution),
            None => Err(ApiError::new(ErrorCode::Unauthenticated, "no tokens")),
        }
    }
}

pub struct Two {
    pub link: Arc<Link>,
    pub zero: Arc<Node>,
    pub one: Arc<Node>,
    config: NodeConfig,
}

impl Two {
    pub async fn start(dir: &Path) -> Two {
        Two::start_with(dir, None).await
    }

    /// Logs with segments of this size.
    pub async fn start_with(dir: &Path, segment_max_bytes: Option<u64>) -> Two {
        Two::start_holding(dir, segment_max_bytes, None, None).await
    }

    /// With `hold` on shard 1's node, and `replication` of its log.
    pub async fn start_holding(
        dir: &Path,
        segment_max_bytes: Option<u64>,
        hold: Option<TestHold>,
        replication: Option<kronik_log::Replicated>,
    ) -> Two {
        Two::try_start_holding(dir, segment_max_bytes, hold, replication, Arc::default())
            .await
            .unwrap()
    }

    /// Both nodes on a directory that has served, or why one did not start:
    /// shard 0's starts first, and stays started only with shard 1's.
    pub async fn try_start(dir: &Path) -> Result<Two, kronik_sched::StartError> {
        Two::try_start_holding(dir, None, None, None, Arc::default()).await
    }

    pub async fn try_start_holding(
        dir: &Path,
        segment_max_bytes: Option<u64>,
        hold: Option<TestHold>,
        replication: Option<kronik_log::Replicated>,
        recovery_roots: Arc<BTreeSet<String>>,
    ) -> Result<Two, kronik_sched::StartError> {
        let link = Arc::new(Link::default());
        let keystore = Arc::new(KeystoreSlot::default());
        let config = NodeConfig {
            concurrency: 4,
            segment_max_bytes,
            recovery_roots,
            cluster: Some(kronik_sched::Cluster {
                link: link.clone(),
                code: kronik_sched::shared_code(dir, 4).unwrap(),
                permits: Arc::new(tokio::sync::Semaphore::new(4)),
                snapshots: Arc::new(tokio::sync::Semaphore::new(1)),
                keystore: keystore.clone(),
            }),
            ..NodeConfig::default()
        };
        link.shards.store(2, Ordering::SeqCst);
        let env = Env::real(tokio::runtime::Handle::current());
        let zero = kronik_sched::start_local(env.clone(), dir, config.clone()).await?;
        let one = kronik_sched::start_shard(
            env,
            &dir.join("shards/1"),
            NodeConfig {
                shard: 1,
                storage: Some(StorageConfig::new(dir.join("shards/1"))),
                test_hold: hold,
                test_fail_closes: Some(link.fail_closes.clone()),
                replication,
                ..config.clone()
            },
            Some(Arc::new(Sealer::shared(keystore))),
        )
        .await?;
        *link.nodes.lock().unwrap() = vec![Arc::downgrade(&zero), Arc::downgrade(&one)];
        link.barrier.store(zero.epoch(), Ordering::SeqCst);
        Ok(Two {
            link,
            zero,
            one,
            config,
        })
    }

    /// A new node for shard 0, with a log of its own in `dir`.
    pub async fn another_zero(&self, dir: &Path) -> Arc<Node> {
        let env = Env::real(tokio::runtime::Handle::current());
        self.link.shards.store(1, Ordering::SeqCst);
        let config = NodeConfig {
            cluster: self.config.cluster.clone(),
            ..NodeConfig::default()
        };
        let node = kronik_sched::start_local(env, dir, config).await.unwrap();
        self.link.shards.store(2, Ordering::SeqCst);
        node
    }

    /// A new node for shard 1, with a log of its own in `dir` and shard 0's
    /// configuration: the shard's next leader.
    pub async fn another_one(&self, dir: &Path) -> Arc<Node> {
        let env = Env::real(tokio::runtime::Handle::current());
        let keystore = self.config.cluster.as_ref().unwrap().keystore.clone();
        let config = NodeConfig {
            shard: 1,
            storage: Some(StorageConfig::new(dir.to_path_buf())),
            ..self.config.clone()
        };
        let sealer = Some(Arc::new(Sealer::shared(keystore)));
        let node = kronik_sched::start_shard(env, dir, config, sealer)
            .await
            .unwrap();
        self.copy_to(&node).await;
        node
    }

    /// Copies shard 0's configuration to shard 1 and raises the barrier, as
    /// the members do.
    pub async fn copy(&self) {
        self.copy_to(&self.one).await;
    }

    async fn copy_to(&self, one: &Node) {
        let mut records = Vec::new();
        let last = self.zero.applied_lsn();
        let read = self.zero.reader().read(1, last, |c| {
            records.push(c.record);
            Ok(())
        });
        read.await.unwrap();
        for record in records {
            if kronik_sched::copied_epoch(&record).is_some() {
                one.copy_config(record).await.unwrap();
            }
        }
        assert_eq!(one.epoch(), self.zero.epoch());
        self.link.barrier.store(self.zero.epoch(), Ordering::SeqCst);
    }

    /// Deploys the room, which may send now, on both shards.
    pub async fn deploy_room(&self, room: &[u8]) {
        let audit = || pb::Audit {
            token_id: "test".into(),
            reason: "test".into(),
            wall_time_ms: 0,
        };
        let owner = || self.zero.local_operator_authority().unwrap();
        let deploy = self.zero.deploy(room, audit(), false, owner());
        deploy.await.unwrap();
        let recorded = kronik_effects::InForks::Recorded;
        let capability = "connection:send-now";
        self.zero
            .grant(
                "room",
                capability,
                None,
                None,
                recorded,
                audit(),
                false,
                owner(),
            )
            .await
            .unwrap();
        let limits = pb::Limits {
            kind: "room".into(),
            effect_timeout_ms: Some(1000),
            ..Default::default()
        };
        self.zero
            .set_limits(limits, audit(), false, owner())
            .await
            .unwrap();
        self.copy().await;
    }

    pub fn room_one() -> ActorRef {
        ActorRef {
            kind: "room".into(),
            key: "one".into(),
        }
    }
}

/// Waits up to 20 s for `f`.
pub async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..2000 {
        if f() {
            return;
        }
        #[allow(clippy::disallowed_methods)]
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what} did not happen");
}
