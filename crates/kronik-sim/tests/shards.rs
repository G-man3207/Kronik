//! The shards of a cluster (M16 §8), each a node of its own on a simulated
//! disk, as the members that lead them run them: clients ask counters on
//! every shard to forward an increment to a counter on another shard, each
//! under an idempotency key, retried until answered; shards crash with their
//! unsynced writes lost or torn (a leader change, as far as the other shards
//! see), fsyncs fail, calls between shards and their answers are lost,
//! duplicated and delayed, and wall clocks jump up to 30 s either way. An
//! operator changes shard 0's configuration; the others copy it, and a
//! barrier lets an epoch's turns start once every shard has it, as the
//! member runtime does (`crates/kronik/src/cluster.rs`). Raft itself is
//! `cluster.rs`'s; here a shard's log is one replica.
//!
//! Invariants, per seed:
//! - every acknowledged forward incremented its source once and its target
//!   once: no message between shards lost or delivered twice;
//! - no turn starts under an epoch before the barrier of that epoch, and
//!   none under an epoch its shard's log does not hold yet;
//! - an actor's logical time never goes back, and a message's receiver runs
//!   no earlier than its sender.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_core::env::{BoxFuture, Clock, Env};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, Lsn};
use kronik_gateway::{Gateway, GatewayConfig, HttpRequest};
use kronik_log::{LogConfig, LogReader};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use kronik_sched::{ClusterLink, Node, NodeConfig, NodeParts, RemoteDone, RemoteJob};
use kronik_sim::bao::SimNet;
use kronik_sim::exec::{Executor, Handle, NodeId as Pid, RunEnd};
use kronik_sim::fs::{CrashModel, Disk, DiskFaults, SimFs};
use kronik_sim::scenario::COUNTER;
use kronik_sim::{SimClock, SimEntropy, SimProcs, SimRng, SimSpawner};
use kronik_store::Store;
use kronik_store::sql::{MemOpener, SqlPool};
use tokio::sync::oneshot;

const SEEDS: u64 = 8;
const SHARDS: u32 = 3;
/// The clients, the operator, the copier and the watcher.
const OUTSIDE: Pid = 1;
const FAULTS: Duration = Duration::from_secs(40);
const LOSS: f64 = 0.03;
const DUPLICATE: f64 = 0.03;
const FSYNC_ERROR: f64 = 0.0005;
const SOURCES: u64 = 6;
const TARGETS: u64 = 6;
const CLIENTS: u64 = 3;

fn log_dir() -> PathBuf {
    PathBuf::from("/shard/log")
}

fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "sim".into(),
        reason: "shards".into(),
        wall_time_ms: 0,
    }
}

fn shard_of(kind: &str, key: &str) -> u32 {
    kronik_core::ids::shard_of(
        &ActorRef {
            kind: kind.into(),
            key: key.into(),
        },
        SHARDS,
    )
}

/// A turn in a log, from its `TurnBegin` (a turn with effects) or its
/// `TurnRecord`: its epoch, actor key, logical time and causal root.
fn turn(record: &Record) -> Option<(u64, String, u64, String)> {
    let (epoch, actor, time, key) = match record {
        Record::TurnBegin(b) => (b.config_epoch, &b.actor, b.logical_time_ms, &b.causal_key),
        Record::TurnRecord(t) => (t.config_epoch, &t.actor, t.logical_time_ms, &t.causal_key),
        _ => return None,
    };
    Some((
        epoch,
        actor.as_ref().map(|a| a.key.clone()).unwrap_or_default(),
        time,
        key.as_ref().map(|k| k.root.clone()).unwrap_or_default(),
    ))
}

/// One shard: its disk and wall clock survive its processes.
struct Seat {
    disk: Arc<Mutex<Disk>>,
    wall_offset: Arc<AtomicI64>,
    pid: Option<Pid>,
    node: Option<Arc<Node>>,
    gateway: Option<Arc<Gateway>>,
    /// The watcher's next LSN in this shard's log.
    watched: Lsn,
}

struct World {
    seed: u64,
    handle: Handle,
    rng: SimRng,
    code: Arc<CodeStore>,
    seats: Mutex<BTreeMap<u32, Seat>>,
    next_pid: Mutex<Pid>,
    /// The last barrier: shard 0's committed `ClusterBarrier`.
    barrier: AtomicU64,
    /// Shard 0's configuration records, by epoch, as the member's book has
    /// them: read from shard 0's log up to its applied (durable) LSN.
    configs: Mutex<BTreeMap<u64, Record>>,
    configs_read: AtomicU64,
    /// Per shard, the epochs its log holds, with their LSNs.
    reports: Mutex<BTreeMap<u32, BTreeMap<u64, Lsn>>>,
    /// Acknowledged forwards: (source key, target key).
    acked: Mutex<Vec<(String, String)>>,
    breaches: Mutex<Vec<String>>,
    events: Mutex<Vec<String>>,
    quiet: AtomicBool,
    clients_done: AtomicU64,
    done: AtomicBool,
}

/// The cluster port, from the shard nodes' side.
struct Link(Arc<World>);

impl ClusterLink for Link {
    fn shards(&self) -> u32 {
        SHARDS
    }

    fn shard_of(&self, actor: &ActorRef) -> u32 {
        kronik_core::ids::shard_of(actor, SHARDS)
    }

    fn barrier_epoch(&self) -> u64 {
        self.0.barrier.load(Ordering::Acquire)
    }

    /// No grant here has a rate.
    fn pace(&self, _key: String, _rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn run(
        &self,
        shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>> {
        let w = self.0.clone();
        Box::pin(async move {
            let lost = || ApiError::new(ErrorCode::Unavailable, "the call was lost");
            w.handle
                .sleep(
                    w.rng
                        .duration(Duration::from_millis(1), Duration::from_millis(20)),
                )
                .await;
            if w.rng.chance(LOSS) {
                return Err(lost());
            }
            let copies = if w.rng.chance(DUPLICATE) { 2 } else { 1 };
            let mut answer = None;
            for _ in 0..copies {
                let jobs = jobs.clone();
                // No answer timeout, as `/run/<s>` has none (ADR 0173): the
                // shard's crash (a leader change, here) ends the wait.
                let ran = w
                    .on_shard(shard, None, move |node| {
                        Box::pin(async move { node.run_remote(jobs).await })
                    })
                    .await;
                answer = answer.or(ran);
            }
            let Some(dones) = answer else {
                return Err(ApiError::new(
                    ErrorCode::NotLeader,
                    format!("shard {shard} does not answer"),
                ));
            };
            if w.rng.chance(LOSS) {
                return Err(lost());
            }
            Ok(dones)
        })
    }
}

impl World {
    fn breach(&self, msg: String) {
        self.event(format!("BREACH {msg}"));
        self.breaches.lock().unwrap().push(msg);
    }

    fn event(&self, msg: String) {
        let now = self.handle.now().as_millis();
        self.events.lock().unwrap().push(format!("{now} ms: {msg}"));
    }

    fn pid(&self) -> Pid {
        let mut next = self.next_pid.lock().unwrap();
        *next += 1;
        *next
    }

    fn node(&self, s: u32) -> Option<(Pid, Arc<Node>)> {
        let seats = self.seats.lock().unwrap();
        let seat = &seats[&s];
        Some((seat.pid?, seat.node.clone()?))
    }

    /// Runs `f` on shard `s`'s process, as a call over the cluster port
    /// does: `None` when the shard does not run, dies first or takes longer
    /// than `limit`.
    async fn on_shard<T: Send + 'static>(
        self: &Arc<Self>,
        s: u32,
        limit: Option<Duration>,
        f: impl FnOnce(Arc<Node>) -> BoxFuture<'static, T>,
    ) -> Option<T> {
        let (pid, node) = self.node(s)?;
        let (tx, rx) = oneshot::channel();
        let fut = f(node);
        self.handle.spawn(
            pid,
            "rpc",
            Box::pin(async move {
                let _ = tx.send(fut.await);
            }),
        );
        let Some(limit) = limit else {
            return rx.await.ok();
        };
        let sleep = self.handle.sleep(limit);
        tokio::select! {
            biased;
            r = rx => r.ok(),
            () = sleep => None,
        }
    }

    fn env(&self, s: u32, pid: Pid) -> Env {
        let seats = self.seats.lock().unwrap();
        let seat = &seats[&s];
        let clock: Arc<dyn Clock> = Arc::new(SimClock {
            exec: self.handle.clone(),
            wall_base_ms: 1_700_000_000_000,
            wall_offset_ms: seat.wall_offset.clone(),
        });
        Env {
            clock: clock.clone(),
            spawner: Arc::new(SimSpawner {
                exec: self.handle.clone(),
                node: pid,
            }),
            entropy: Arc::new(SimEntropy(SimRng::new(
                self.seed ^ u64::from(pid),
                b"entropy",
            ))),
            fs: Arc::new(SimFs::new(
                seat.disk.clone(),
                clock.clone(),
                SimRng::new(self.seed ^ u64::from(pid), b"fs"),
                DiskFaults {
                    crash_model: CrashModel::PrefixTorn,
                    fsync_error: FSYNC_ERROR,
                },
            )),
            net: Arc::new(SimNet {
                bao: None,
                service: None,
            }),
            procs: Arc::new(SimProcs { clock }),
        }
    }

    /// Starts shard `s`'s node on its disk, with an empty in-memory state
    /// store: it recovers from the log.
    fn start(self: &Arc<Self>, s: u32) {
        let pid = self.pid();
        {
            let mut seats = self.seats.lock().unwrap();
            let seat = seats.get_mut(&s).unwrap();
            seat.pid = Some(pid);
            seat.watched = 1;
        }
        let env = self.env(s, pid);
        let w = self.clone();
        self.event(format!("shard {s} starts as process {pid}"));
        self.handle.spawn(
            pid,
            "shard",
            Box::pin(async move {
                let conn = rusqlite::Connection::open_in_memory().unwrap();
                let store =
                    Store::open(conn, SqlPool::new(Arc::new(MemOpener), usize::MAX)).unwrap();
                let mut log = LogConfig::new(log_dir(), "main");
                log.segment_max_bytes = 256 * 1024;
                let parts = NodeParts {
                    env: env.clone(),
                    config: NodeConfig {
                        shard: s,
                        concurrency: 4,
                        apply_batch: 64,
                        startup_decode_width: Some(4),
                        cluster: Some(kronik_sched::Cluster {
                            link: Arc::new(Link(w.clone())),
                            code: w.code.clone(),
                            permits: Arc::new(tokio::sync::Semaphore::new(4)),
                        }),
                        ..NodeConfig::default()
                    },
                    log,
                    store,
                    code: w.code.clone(),
                    secrets: None,
                    sealer: None,
                    key_source: None,
                    ownership: None,
                    blobs: None,
                };
                let node = match Node::start(parts).await {
                    Ok(n) => n,
                    Err(e) => {
                        w.event(format!("shard {s} failed to start: {e}"));
                        w.kill(s, false);
                        return;
                    }
                };
                w.event(format!("shard {s} recovered at lsn {}", node.applied_lsn()));
                let gateway = Arc::new(Gateway::new(node.clone(), GatewayConfig::default()));
                {
                    let mut seats = w.seats.lock().unwrap();
                    let seat = seats.get_mut(&s).unwrap();
                    if seat.pid != Some(pid) {
                        return;
                    }
                    seat.node = Some(node.clone());
                    seat.gateway = Some(gateway);
                }
                let why = node.wait_fatal().await;
                w.event(format!("shard {s} stopped: {why}"));
                w.kill(s, false);
            }),
        );
    }

    fn kill(&self, s: u32, power: bool) {
        let (pid, disk) = {
            let mut seats = self.seats.lock().unwrap();
            let seat = seats.get_mut(&s).unwrap();
            seat.node = None;
            seat.gateway = None;
            (seat.pid.take(), seat.disk.clone())
        };
        if let Some(pid) = pid {
            self.handle.kill_node(pid);
        }
        if power {
            disk.lock().unwrap().crash(
                CrashModel::PrefixTorn,
                &SimRng::new(self.rng.u64(), b"power"),
            );
        }
        self.event(format!("shard {s} dies (power loss: {power})"));
    }

    /// Reads shard `s`'s log from `from` on a process of the outside.
    async fn read(self: &Arc<Self>, s: u32, from: Lsn, to: Lsn) -> Vec<(Lsn, Record)> {
        let env = self.env(s, OUTSIDE);
        let mut out = Vec::new();
        let _ = LogReader::new(env, log_dir(), "main")
            .read(from, to, |c| {
                out.push((c.lsn, c.record));
                Ok(())
            })
            .await;
        out
    }

    /// One HTTP request to the shard of `key`'s counter; `None` when it
    /// got no answer.
    async fn request(
        self: &Arc<Self>,
        method: &str,
        key: &str,
        op: Option<&str>,
        body: &str,
        idem: Option<&str>,
    ) -> Option<(u16, String)> {
        let s = shard_of("counter", key);
        let gateway = self.seats.lock().unwrap()[&s].gateway.clone()?;
        let req = HttpRequest {
            method: method.into(),
            path: match op {
                Some(op) => format!("/counter/{key}/{op}"),
                None => format!("/counter/{key}"),
            },
            query: String::new(),
            headers: idem
                .map(|i| vec![("Idempotency-Key".to_owned(), i.to_owned())])
                .unwrap_or_default(),
            body: body.as_bytes().to_vec(),
            peer: None,
        };
        let res = self
            .on_shard(s, Some(Duration::from_secs(20)), move |_| {
                Box::pin(async move { gateway.handle(req).await })
            })
            .await?;
        Some((res.status, String::from_utf8_lossy(&res.body).into_owned()))
    }
}

/// A client: forwards from its sources to the targets, each retried under
/// its idempotency key until answered.
async fn client(w: Arc<World>, c: u64) {
    while w.barrier.load(Ordering::Acquire) == 0 {
        w.handle.sleep(Duration::from_millis(50)).await;
    }
    let mut n = 0u64;
    while !w.quiet.load(Ordering::Relaxed) {
        n += 1;
        let src = format!("s{}", w.rng.below(SOURCES));
        let dst = format!("t{}", w.rng.below(TARGETS));
        let idem = format!("c{c}-{n}");
        let mut tries = 0;
        loop {
            tries += 1;
            match w
                .request("POST", &src, Some("forward"), &dst, Some(&idem))
                .await
            {
                Some((200, _)) => {
                    w.acked.lock().unwrap().push((src.clone(), dst.clone()));
                    break;
                }
                Some((status, body)) if status < 500 && status != 409 && status != 429 => {
                    w.breach(format!(
                        "forward {idem} from {src} to {dst}: {status} {body}"
                    ));
                    break;
                }
                _ => {}
            }
            if tries > 2000 {
                w.breach(format!("forward {idem} never answered"));
                break;
            }
            w.handle.sleep(Duration::from_millis(100)).await;
        }
        w.handle
            .sleep(
                w.rng
                    .duration(Duration::from_millis(5), Duration::from_millis(60)),
            )
            .await;
    }
    w.clients_done.fetch_add(1, Ordering::AcqRel);
}

/// The operator: deploys the counter on shard 0, then changes its limits
/// now and then: each a new configuration epoch.
async fn operator(w: Arc<World>) {
    let mut fuel = 1_000_000_000u64;
    while !w.quiet.load(Ordering::Relaxed) {
        w.handle.sleep(Duration::from_millis(300)).await;
        let Some((_, node)) = w.node(0) else { continue };
        let Ok(authority) = node.local_operator_authority() else {
            continue;
        };
        if !node.kind_exists("counter") {
            let r = w
                .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                    Box::pin(async move {
                        n.deploy(COUNTER, audit(), false, authority)
                            .await
                            .map(|_| ())
                    })
                })
                .await;
            w.event(format!("deploy: {:?}", r.map(|r| r.map_err(|e| e.code))));
            continue;
        }
        if w.rng.chance(0.15) {
            fuel += 1;
            let limits = pb::Limits {
                kind: "counter".into(),
                fuel: Some(fuel),
                ..Default::default()
            };
            let r = w
                .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                    Box::pin(async move {
                        n.set_limits(limits, audit(), false, authority)
                            .await
                            .map(|r| r.0)
                    })
                })
                .await;
            w.event(format!("limits: {:?}", r.map(|r| r.map_err(|e| e.code))));
        }
    }
}

/// The member runtime's part: shard 0's configuration as its book has it,
/// copied to the other shards in order; the epochs each shard's log holds;
/// and the barrier of the highest epoch every shard holds.
async fn copier(w: Arc<World>) {
    // A barrier waits a while once every shard holds its epoch, as one
    // behind a slow member does: the turns its epoch holds back stay held
    // long enough for the watcher to see one that was not.
    let mut due: Option<(u64, Duration)> = None;
    while !w.done.load(Ordering::Relaxed) {
        w.handle.sleep(Duration::from_millis(50)).await;
        if let Some((_, node)) = w.node(0) {
            let applied = node.applied_lsn();
            let from = w.configs_read.load(Ordering::Acquire) + 1;
            if applied >= from {
                for (_, record) in w.read(0, from, applied).await {
                    if let Some(e) = kronik_sched::copied_epoch(&record) {
                        w.configs.lock().unwrap().insert(e, record);
                    }
                }
                w.configs_read.store(applied, Ordering::Release);
            }
        }
        let barrier = w.barrier.load(Ordering::Acquire);
        for s in 0..SHARDS {
            let configs: Vec<Record> = w.configs.lock().unwrap().values().cloned().collect();
            let held = w
                .on_shard(s, Some(Duration::from_secs(5)), move |node| {
                    Box::pin(async move {
                        if s > 0 {
                            for r in configs {
                                if kronik_sched::copied_epoch(&r).unwrap_or(0) > node.epoch()
                                    && node.copy_config(r).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        let mut held = Vec::new();
                        for e in barrier + 1..=node.epoch() {
                            if let Ok(Some(lsn)) = node.epoch_lsn(e) {
                                held.push((e, lsn));
                            }
                        }
                        held
                    })
                })
                .await;
            if let Some(held) = held {
                w.reports.lock().unwrap().entry(s).or_default().extend(held);
            }
        }
        let reports = w.reports.lock().unwrap();
        let top = (0..SHARDS)
            .map(|s| {
                reports
                    .get(&s)
                    .and_then(|r| r.keys().next_back().copied())
                    .unwrap_or(0)
            })
            .min()
            .unwrap_or(0);
        drop(reports);
        if top > barrier {
            let now = w.handle.now();
            match due {
                Some((epoch, at)) if epoch == top && now >= at => {
                    w.barrier.store(top, Ordering::Release);
                    w.event(format!("barrier {top}"));
                    due = None;
                }
                Some((epoch, _)) if epoch == top => {}
                _ => {
                    let wait = w.rng.duration(Duration::ZERO, Duration::from_millis(1500));
                    due = Some((top, now + wait));
                }
            }
        }
    }
}

/// Reads every running shard's log as it grows: a turn that began under an
/// epoch the barrier had not reached is a breach (the barrier only rises,
/// and the record is written after the turn started).
async fn watcher(w: Arc<World>) {
    while !w.done.load(Ordering::Relaxed) {
        w.handle.sleep(Duration::from_millis(25)).await;
        for s in 0..SHARDS {
            let from = {
                let seats = w.seats.lock().unwrap();
                let seat = &seats[&s];
                if seat.node.is_none() {
                    continue;
                }
                seat.watched
            };
            let barrier = w.barrier.load(Ordering::Acquire);
            let entries = w.read(s, from, Lsn::MAX).await;
            for (lsn, record) in &entries {
                if let Some((epoch, actor, ..)) = turn(record)
                    && epoch > barrier
                {
                    w.breach(format!(
                        "shard {s} lsn {lsn}: {actor}'s turn began under epoch {epoch} before \
                         its barrier (the barrier is at {barrier})"
                    ));
                }
            }
            if let Some((last, _)) = entries.last() {
                let mut seats = w.seats.lock().unwrap();
                let seat = seats.get_mut(&s).unwrap();
                if seat.watched == from {
                    seat.watched = last + 1;
                }
            }
        }
    }
}

/// Faults, then a calm in which every shard runs until the targets have
/// every forward.
async fn chaos(w: Arc<World>) {
    let mut down: BTreeMap<u32, Duration> = BTreeMap::new();
    while w.handle.now() < FAULTS {
        w.handle
            .sleep(
                w.rng
                    .duration(Duration::from_millis(200), Duration::from_millis(900)),
            )
            .await;
        let now = w.handle.now();
        for s in 0..SHARDS {
            let running = w.seats.lock().unwrap()[&s].pid.is_some();
            if !running && down.get(&s).is_none_or(|t| *t <= now) {
                down.remove(&s);
                w.start(s);
            }
        }
        let s = w.rng.below(u64::from(SHARDS)) as u32;
        match w.rng.below(10) {
            0 | 1 if down.is_empty() => {
                w.kill(s, w.rng.chance(0.6));
                down.insert(
                    s,
                    now + w
                        .rng
                        .duration(Duration::from_millis(100), Duration::from_secs(3)),
                );
            }
            2 => {
                let jump = w.rng.below(30_000) as i64;
                let back = w.rng.chance(0.6);
                w.seats.lock().unwrap()[&s]
                    .wall_offset
                    .fetch_add(if back { -jump } else { jump }, Ordering::Relaxed);
                w.event(format!(
                    "shard {s}'s wall clock jumps {} {jump} ms",
                    if back { "back" } else { "forward" }
                ));
            }
            _ => {}
        }
    }
    w.quiet.store(true, Ordering::Relaxed);
    w.event("the faults stop".into());
    let calm = w.handle.now();
    let restart = |w: &Arc<World>| {
        for s in 0..SHARDS {
            if w.seats.lock().unwrap()[&s].pid.is_none() {
                w.start(s);
            }
        }
    };
    while w.clients_done.load(Ordering::Acquire) < CLIENTS {
        restart(&w);
        w.handle.sleep(Duration::from_millis(100)).await;
    }
    // Every target holds its forwards once the outboxes drain.
    let mut want: BTreeMap<String, u64> = BTreeMap::new();
    let mut sources: BTreeMap<String, u64> = BTreeMap::new();
    for (src, dst) in w.acked.lock().unwrap().iter() {
        *want.entry(dst.clone()).or_default() += 1;
        *sources.entry(src.clone()).or_default() += 1;
    }
    want.extend(sources);
    loop {
        restart(&w);
        let mut have = BTreeMap::new();
        for key in want.keys() {
            if let Some((200, body)) = w.request("GET", key, None, "", None).await {
                have.insert(key.clone(), body.trim().parse::<u64>().unwrap_or(u64::MAX));
            }
        }
        if have == want {
            break;
        }
        let over: Vec<_> = have
            .iter()
            .filter(|(k, v)| **v != u64::MAX && **v > want[*k])
            .collect();
        if !over.is_empty() {
            w.breach(format!(
                "counters above their acknowledged forwards: {over:?} (want {want:?})"
            ));
            break;
        }
        if w.handle.now() > calm + Duration::from_secs(90) {
            w.breach(format!(
                "the counters did not settle: have {have:?}, want {want:?}"
            ));
            break;
        }
        w.handle.sleep(Duration::from_millis(200)).await;
    }
    w.done.store(true, Ordering::Relaxed);
}

fn code() -> Arc<CodeStore> {
    static CODE: std::sync::OnceLock<Arc<CodeStore>> = std::sync::OnceLock::new();
    CODE.get_or_init(|| {
        let engine = build_engine(PoolSize { concurrency: 16 }).unwrap();
        let code = CodeStore::new(engine, None).unwrap();
        code.add(COUNTER).unwrap();
        Arc::new(code)
    })
    .clone()
}

fn run_seed(seed: u64) {
    let exec = Executor::new(seed);
    let handle = exec.handle();
    let w = Arc::new(World {
        seed,
        handle: handle.clone(),
        rng: SimRng::new(seed, b"shards"),
        code: code(),
        seats: Mutex::new(
            (0..SHARDS)
                .map(|s| {
                    (
                        s,
                        Seat {
                            disk: Arc::new(Mutex::new(Disk::default())),
                            wall_offset: Arc::new(AtomicI64::new(0)),
                            pid: None,
                            node: None,
                            gateway: None,
                            watched: 1,
                        },
                    )
                })
                .collect(),
        ),
        next_pid: Mutex::new(OUTSIDE),
        barrier: AtomicU64::new(0),
        configs: Mutex::new(BTreeMap::new()),
        configs_read: AtomicU64::new(0),
        reports: Mutex::new(BTreeMap::new()),
        acked: Mutex::new(Vec::new()),
        breaches: Mutex::new(Vec::new()),
        events: Mutex::new(Vec::new()),
        quiet: AtomicBool::new(false),
        clients_done: AtomicU64::new(0),
        done: AtomicBool::new(false),
    });
    for s in 0..SHARDS {
        w.start(s);
    }
    for c in 0..CLIENTS {
        handle.spawn(OUTSIDE, "client", Box::pin(client(w.clone(), c)));
    }
    handle.spawn(OUTSIDE, "operator", Box::pin(operator(w.clone())));
    handle.spawn(OUTSIDE, "copier", Box::pin(copier(w.clone())));
    handle.spawn(OUTSIDE, "watcher", Box::pin(watcher(w.clone())));
    handle.spawn(OUTSIDE, "chaos", Box::pin(chaos(w.clone())));
    let done = w.clone();
    let end = exec.run(2_000_000_000, move || done.done.load(Ordering::Relaxed));
    let story = || {
        let e = w.events.lock().unwrap();
        e[e.len().saturating_sub(200)..].join("\n")
    };
    assert_eq!(
        end,
        RunEnd::Stopped,
        "seed {seed}: the run did not end\n{}",
        story()
    );

    // Every shard's log, once its node is gone.
    let mut logs = BTreeMap::new();
    for s in 0..SHARDS {
        w.kill(s, false);
        let out = Arc::new(Mutex::new(None));
        let (o, w2) = (out.clone(), w.clone());
        handle.spawn(
            OUTSIDE,
            "read",
            Box::pin(async move {
                let entries = w2.read(s, 1, Lsn::MAX).await;
                *o.lock().unwrap() = Some(entries);
            }),
        );
        let o = out.clone();
        exec.run(50_000_000, move || o.lock().unwrap().is_some());
        logs.insert(s, out.lock().unwrap().take().unwrap());
    }
    let mut breaches = w.breaches.lock().unwrap().clone();
    // A turn's epoch is one its shard's log holds; an actor's logical time
    // never goes back; a message's receiver runs no earlier than its sender.
    let mut sent_at: BTreeMap<String, u64> = BTreeMap::new();
    let mut received: Vec<(String, u64, String)> = Vec::new();
    for (s, log) in &logs {
        let mut held = 0;
        let mut last: BTreeMap<String, u64> = BTreeMap::new();
        for (lsn, record) in log {
            if let Some(e) = kronik_sched::copied_epoch(record) {
                held = held.max(e);
            }
            let Some((epoch, actor, t, root)) = turn(record) else {
                continue;
            };
            if epoch > held {
                breaches.push(format!(
                    "shard {s} lsn {lsn}: {actor}'s turn under epoch {epoch}, the log holds {held}"
                ));
            }
            if let Some(before) = last.insert(actor.clone(), t)
                && t < before
            {
                breaches.push(format!(
                    "shard {s} lsn {lsn}: {actor}'s logical time went back from {before} to {t}"
                ));
            }
            if actor.starts_with('s') {
                sent_at.insert(root, t);
            } else if actor.starts_with('t') {
                received.push((root, t, format!("shard {s} lsn {lsn} ({actor})")));
            }
        }
    }
    for (root, t, at) in &received {
        if let Some(sent) = sent_at.get(root)
            && t < sent
        {
            breaches.push(format!("{at}: ran at {t}, before its sender at {sent}"));
        }
    }
    assert!(
        breaches.is_empty(),
        "seed {seed}: {breaches:#?}\n{}",
        story()
    );
    let acked = w.acked.lock().unwrap().len();
    let barrier = w.barrier.load(Ordering::Acquire);
    assert!(
        acked > 50,
        "seed {seed}: only {acked} forwards acknowledged\n{}",
        story()
    );
    let deaths = story().matches("dies").count();
    println!(
        "seed {seed}: {acked} forwards, barrier at epoch {barrier}, log entries {:?}, {deaths} deaths in the last events",
        logs.values().map(Vec::len).collect::<Vec<_>>()
    );
}

#[test]
fn messages_between_shards_arrive_once_and_epochs_switch_together() {
    let seeds: Vec<u64> = match std::env::var("KRONIK_SIM_SEED") {
        Ok(s) => vec![s.parse().unwrap()],
        Err(_) => (0..SEEDS).collect(),
    };
    for seed in seeds {
        run_seed(seed);
    }
}
