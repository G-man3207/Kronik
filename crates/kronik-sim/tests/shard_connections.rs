//! Connections of actors on every shard of a cluster (M24 §17, ADR 0180):
//! shard 0's node is the gateway and its hub holds the connections, each
//! shard a node of its own on a simulated disk, as in `shards.rs`. Clients
//! open WebSocket and SSE connections to rooms of every shard, send frames,
//! and close, vanish or are closed; shards crash with their unsynced writes
//! lost or torn (a leader change, as far as the others see; for shard 0, a
//! lost gateway), fsyncs fail, and calls between shards and to the gateway,
//! and their answers, are lost, duplicated and delayed.
//!
//! Invariants, per seed:
//! - an accepted connection gets exactly one close input, its last input,
//!   and is open on its shard while the gateway holds it;
//! - its frame inputs have the seqs 0 to n-1 in log order, whatever was
//!   lost, doubled or crashed, and n is what its client sent when the
//!   client closed it; only a frame that its shard refused, or whose turn
//!   failed there without a record, stops them short, and the close is then
//!   `unavailable`, also one its client asked for first (ADR 0180, point 2);
//! - a client gets a connection's frames in strictly increasing seq, each
//!   one that its owner's log holds (or a send-now of it), and all of them
//!   up to the last one it got;
//! - a connection survives a change of its shard's leader; after a change of
//!   the gateway none is left open, and in each room the last gateway's
//!   connections close before the new one's open.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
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
use kronik_sched::connections::RecordingTransport;
use kronik_sched::secrets::{SecretAnswer, SecretQuery};
use kronik_sched::{
    ClusterLink, GatewayAnswer, GatewayCall, Node, NodeConfig, NodeParts, PrivacyAnswer,
    PrivacyQuery, RemoteDone, RemoteJob,
};
use kronik_sim::bao::SimNet;
use kronik_sim::exec::{Executor, Handle, NodeId as Pid, RunEnd};
use kronik_sim::fs::{CrashModel, Disk, DiskFaults, SimFs};
use kronik_sim::scenario::ROOM;
use kronik_sim::{SimClock, SimEntropy, SimProcs, SimRng, SimSpawner, sim_seeds};
use kronik_store::Store;
use kronik_store::sql::{MemOpener, SqlPool};
use prost::Message as _;
use tokio::sync::oneshot;

const SEEDS: u64 = 8;
const SHARDS: u32 = 3;
/// The clients, the operator and the faults.
const OUTSIDE: Pid = 1;
const FAULTS: Duration = Duration::from_secs(40);
const LOSS: f64 = 0.03;
const DUPLICATE: f64 = 0.05;
const FSYNC_ERROR: f64 = 0.0005;
/// Rooms per shard.
const ROOMS: usize = 2;
const CLIENTS: u64 = 6;
/// The wall clock at the run's start: a turn's logical time is the run's
/// time on top of it.
const WALL_BASE_MS: u64 = 1_700_000_000_000;

fn log_dir() -> PathBuf {
    PathBuf::from("/shard/log")
}

fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "sim".into(),
        reason: "connections".into(),
        wall_time_ms: 0,
    }
}

fn shard_of(room: &str) -> u32 {
    let actor = ActorRef {
        kind: "room".into(),
        key: room.into(),
    };
    kronik_core::ids::shard_of(&actor, SHARDS)
}

/// A room of any shard.
fn room(rng: &SimRng) -> String {
    let shard = rng.below(u64::from(SHARDS)) as u32;
    let nth = rng.below(ROOMS as u64) as usize;
    (0..)
        .map(|i| format!("r{i}"))
        .filter(|r| shard_of(r) == shard)
        .nth(nth)
        .unwrap()
}

fn text(s: &str) -> pb::Frame {
    pb::Frame {
        kind: pb::frame::Kind::Text as i32,
        data: Some(pb::Sealable::new_plain(None, s.as_bytes().to_vec())),
        event: String::new(),
        id: String::new(),
    }
}

/// One shard: its disk survives its processes.
struct Seat {
    disk: Arc<Mutex<Disk>>,
    pid: Option<Pid>,
    node: Option<Arc<Node>>,
    gateway: Option<Arc<Gateway>>,
}

/// A connection a client was told is open.
struct Session {
    id: String,
    room: String,
    transport: Arc<RecordingTransport>,
    /// The process of shard 0's node that holds it.
    gateway: Pid,
    sent: u64,
    /// When the client closed it, and the gateway took the close.
    closed: Option<Duration>,
    /// The processes of its shard while its client used it.
    leaders: BTreeSet<Pid>,
}

struct World {
    seed: u64,
    handle: Handle,
    rng: SimRng,
    code: Arc<CodeStore>,
    seats: Mutex<BTreeMap<u32, Seat>>,
    next_pid: Mutex<Pid>,
    barrier: AtomicU64,
    sessions: Mutex<Vec<Session>>,
    /// When the processes died.
    died: Mutex<BTreeMap<Pid, Duration>>,
    /// When the processes' nodes took calls, and their shards.
    up: Mutex<BTreeMap<Pid, (u32, Duration)>>,
    breaches: Mutex<Vec<String>>,
    events: Mutex<Vec<String>>,
    quiet: AtomicBool,
    clients_done: AtomicU64,
    done: AtomicBool,
}

/// The cluster port, from the shard nodes' side.
struct Link(Arc<World>);

fn lost() -> ApiError {
    ApiError::new(ErrorCode::Unavailable, "the call was lost")
}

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

    fn secrets(&self) -> BoxFuture<'static, Result<Arc<kronik_privacy::SecretStore>, ApiError>> {
        Box::pin(async { Err(lost()) })
    }

    fn secret(&self, _query: SecretQuery) -> BoxFuture<'static, Result<SecretAnswer, ApiError>> {
        Box::pin(async { Err(lost()) })
    }

    fn pace(&self, _key: String, _rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn run(
        &self,
        shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>> {
        // An open is not deduplicated on its way (§4.2).
        let open = jobs.iter().any(|j| !j.gateway.is_empty());
        self.0.clone().call(shard, !open, None, move |node| {
            let jobs = jobs.clone();
            Box::pin(async move { node.run_remote(jobs).await })
        })
    }

    /// Privacy mode is off here (`shards.rs`).
    fn privacy(
        &self,
        _shard: u32,
        _query: PrivacyQuery,
    ) -> BoxFuture<'static, Result<PrivacyAnswer, ApiError>> {
        Box::pin(async { Err(ApiError::new(ErrorCode::NotLeader, "no keystore")) })
    }

    fn gateway(&self, call: GatewayCall) -> BoxFuture<'static, Result<GatewayAnswer, ApiError>> {
        // A send-now goes out at most once; what else the hub takes, once.
        let twice = call.wait().is_zero();
        let limit = Some(Duration::from_secs(5) + call.wait());
        self.0.clone().call(0, twice, limit, move |node| {
            // Over the wire, as the cluster port takes it.
            let call = GatewayCall::decode(call.encode_to_vec().as_slice()).unwrap();
            Box::pin(async move {
                let answer = node.hub().answer(call).await.unwrap().encode_to_vec();
                GatewayAnswer::decode(answer.as_slice()).unwrap()
            })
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

    fn node(&self, s: u32) -> Option<(Pid, Arc<Node>)> {
        let seats = self.seats.lock().unwrap();
        let seat = &seats[&s];
        Some((seat.pid?, seat.node.clone()?))
    }

    /// Runs `f` on process `pid` of shard `s`: `None` when it is gone, dies
    /// first or takes longer than `limit`.
    async fn on<T: Send + 'static>(
        self: &Arc<Self>,
        s: u32,
        pid: Pid,
        limit: Option<Duration>,
        f: impl FnOnce(Arc<Node>) -> BoxFuture<'static, T>,
    ) -> Option<T> {
        let (now, node) = self.node(s)?;
        if now != pid {
            return None;
        }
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

    /// A call over the cluster port to shard `s`'s node: delayed, lost, or
    /// delivered `twice` now and then, its answer lost.
    fn call<T: Send + 'static>(
        self: Arc<Self>,
        s: u32,
        twice: bool,
        limit: Option<Duration>,
        f: impl Fn(Arc<Node>) -> BoxFuture<'static, T> + Send + Sync + 'static,
    ) -> BoxFuture<'static, Result<T, ApiError>> {
        Box::pin(async move {
            let delay = self
                .rng
                .duration(Duration::from_millis(1), Duration::from_millis(20));
            self.handle.sleep(delay).await;
            if self.rng.chance(LOSS) {
                return Err(lost());
            }
            let Some((pid, _)) = self.node(s) else {
                return Err(ApiError::new(
                    ErrorCode::NotLeader,
                    format!("shard {s} has no leader"),
                ));
            };
            if twice && self.rng.chance(DUPLICATE) {
                let _ = self.on(s, pid, limit, &f).await;
            }
            match self.on(s, pid, limit, &f).await {
                Some(answer) if !self.rng.chance(LOSS) => Ok(answer),
                _ => Err(lost()),
            }
        })
    }

    fn env(&self, s: u32, pid: Pid) -> Env {
        let clock: Arc<dyn Clock> = Arc::new(SimClock {
            exec: self.handle.clone(),
            wall_base_ms: WALL_BASE_MS,
            wall_offset_ms: Arc::new(AtomicI64::new(0)),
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
                self.seats.lock().unwrap()[&s].disk.clone(),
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
        let pid = {
            let mut next = self.next_pid.lock().unwrap();
            *next += 1;
            *next
        };
        self.seats.lock().unwrap().get_mut(&s).unwrap().pid = Some(pid);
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
                            snapshots: Arc::new(tokio::sync::Semaphore::new(1)),
                            keystore: Arc::default(),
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
                w.up.lock().unwrap().insert(pid, (s, w.handle.now()));
                let why = node.wait_fatal().await;
                w.event(format!("shard {s} stopped: {why}"));
                w.kill(s, false);
            }),
        );
    }

    /// How long nodes of shard `s` took calls between `from` and `to`: a
    /// gateway takes a connection's close only to a node of its owner, so
    /// the time it has for that passes only while one runs.
    fn led(&self, s: u32, from: Duration, to: Duration) -> Duration {
        let died = self.died.lock().unwrap();
        let up = self.up.lock().unwrap();
        up.iter()
            .filter(|(_, (shard, _))| *shard == s)
            .map(|(pid, (_, start))| {
                let end = died.get(pid).map_or(to, |d| (*d).min(to));
                end.saturating_sub((*start).max(from))
            })
            .sum()
    }

    /// Starts the shards that are down.
    fn revive(self: &Arc<Self>) {
        for s in 0..SHARDS {
            if self.seats.lock().unwrap()[&s].pid.is_none() {
                self.start(s);
            }
        }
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
            self.died.lock().unwrap().insert(pid, self.handle.now());
        }
        if power {
            disk.lock().unwrap().crash(
                CrashModel::PrefixTorn,
                &SimRng::new(self.rng.u64(), b"power"),
            );
        }
        self.event(format!("shard {s} dies (power loss: {power})"));
    }

    /// Reads shard `s`'s log on a process of the outside.
    async fn read(self: &Arc<Self>, s: u32) -> Vec<(Lsn, Record)> {
        let env = self.env(s, OUTSIDE);
        let mut out = Vec::new();
        let _ = LogReader::new(env, log_dir(), "main")
            .read(1, Lsn::MAX, |c| {
                out.push((c.lsn, c.record));
                Ok(())
            })
            .await;
        out
    }

    async fn pause(&self, from: u64, to: u64) {
        let wait = self
            .rng
            .duration(Duration::from_millis(from), Duration::from_millis(to));
        self.handle.sleep(wait).await;
    }
}

/// Deploys the room on shard 0 and gives every shard its configuration; a
/// later epoch switch is `shards.rs`'s.
async fn configure(w: &Arc<World>) {
    let mut ready = false;
    while !ready {
        w.handle.sleep(Duration::from_millis(100)).await;
        // A failed fsync stopped it.
        w.revive();
        let Some((pid, node)) = w.node(0) else {
            continue;
        };
        let Ok(authority) = node.local_operator_authority() else {
            continue;
        };
        ready = w
            .on(0, pid, Some(Duration::from_secs(20)), move |n| {
                Box::pin(async move {
                    if !n.kind_exists("room") {
                        n.deploy(ROOM, audit(), false, authority.clone()).await?;
                    }
                    n.grant(
                        "room",
                        "connection:send-now",
                        None,
                        None,
                        kronik_effects::InForks::Recorded,
                        audit(),
                        false,
                        authority,
                    )
                    .await
                    .map(|_| ())
                })
            })
            .await
            .is_some_and(|r| r.is_ok());
    }
    let mut epoch = 0;
    let records = w.read(0).await;
    for (_, record) in records {
        let Some(e) = kronik_sched::copied_epoch(&record) else {
            continue;
        };
        epoch = e;
        for s in 1..SHARDS {
            let mut held = false;
            while !held {
                w.handle.sleep(Duration::from_millis(20)).await;
                w.revive();
                let Some((pid, _)) = w.node(s) else { continue };
                let record = record.clone();
                held = w
                    .on(s, pid, None, move |n| {
                        Box::pin(async move { n.copy_config(record).await.is_ok() })
                    })
                    .await
                    .unwrap_or(false);
            }
        }
    }
    w.barrier.store(epoch, Ordering::Release);
    w.event(format!("barrier {epoch}"));
}

/// Opens a connection and attaches its transport, as the gateway's server
/// does. `None`: refused, failed, or the gateway died.
async fn open(w: &Arc<World>, client: u64, n: u64, sse: bool) -> Option<Session> {
    let room = room(&w.rng);
    let (pid, _) = w.node(0)?;
    let gateway = w.seats.lock().unwrap()[&0].gateway.clone()?;
    let mut headers = Vec::new();
    let path = if sse {
        headers.push(("accept".into(), "text/event-stream".into()));
        format!("/room/{room}/events")
    } else {
        headers.extend([
            ("upgrade".into(), "websocket".into()),
            ("connection".into(), "Upgrade".into()),
            ("sec-websocket-version".into(), "13".into()),
            (
                "sec-websocket-key".into(),
                "dGhlIHNhbXBsZSBub25jZQ==".into(),
            ),
        ]);
        format!("/room/{room}/ws")
    };
    let deny = if w.rng.chance(0.05) { "&deny=1" } else { "" };
    let req = HttpRequest {
        method: "GET".into(),
        path,
        query: format!("user=c{client}n{n}{deny}"),
        headers,
        body: Vec::new(),
        peer: None,
    };
    let limit = Some(Duration::from_secs(45));
    let opened = w
        .on(0, pid, limit, move |node| {
            Box::pin(async move {
                let id = gateway.open_connection(req).await.connection?;
                let transport = RecordingTransport::attach(node.hub(), &id).ok()?;
                Some((id, transport))
            })
        })
        .await?;
    let (id, transport) = opened?;
    w.event(format!(
        "{id} of room/{room} (shard {}) opens",
        shard_of(&room)
    ));
    Some(Session {
        id,
        room,
        transport,
        gateway: pid,
        sent: 0,
        closed: None,
        leaders: BTreeSet::new(),
    })
}

/// Whether the session's client got a frame with `data`.
fn got(s: &Session, data: &str) -> bool {
    let recording = s.transport.recording();
    recording
        .frames
        .iter()
        .any(|(_, f)| *f == text(data) || frame_data(f) == data.as_bytes())
}

fn frame_data(f: &pb::Frame) -> &[u8] {
    match f.data.as_ref().and_then(|d| d.value.as_ref()) {
        Some(pb::sealable::Value::Plain(b)) => b,
        _ => &[],
    }
}

impl Session {
    fn ended(&self, w: &World) -> bool {
        self.transport.recording().closed.is_some()
            || w.node(0).is_none_or(|(pid, _)| pid != self.gateway)
    }

    fn look(&mut self, w: &World) {
        if let Some((pid, _)) = w.node(shard_of(&self.room)) {
            self.leaders.insert(pid);
        }
    }

    async fn send(&mut self, w: &Arc<World>, frame: &str) {
        self.look(w);
        if self.ended(w) {
            return;
        }
        let (id, frame) = (self.id.clone(), text(frame));
        let taken = w
            .on(0, self.gateway, None, move |node| {
                Box::pin(async move { node.hub().incoming(&id, frame).await })
            })
            .await;
        if taken.is_some() {
            self.sent += 1;
        }
    }
}

/// A client: opens connections one after the other, sends frames, and
/// leaves when an echo of its last frame is back, or without waiting.
async fn client(w: Arc<World>, c: u64) {
    while w.barrier.load(Ordering::Acquire) == 0 {
        w.handle.sleep(Duration::from_millis(50)).await;
    }
    let mut n = 0u64;
    while !w.quiet.load(Ordering::Relaxed) {
        n += 1;
        w.pause(5, 200).await;
        let sse = w.rng.chance(0.2);
        let Some(mut s) = open(&w, c, n, sse).await else {
            continue;
        };
        for f in 0..w.rng.below(30) {
            let tag = format!("c{c}n{n}f{f}");
            let frame = match w.rng.below(20) {
                _ if sse => break,
                0..=5 => format!("say {tag}"),
                6..=10 => format!("echo {tag}"),
                11..=12 => format!("stream-safe {}", 1 + w.rng.below(3)),
                13..=14 => format!("now-to {} {tag}", s.id),
                15 => "fail".into(),
                16 => "trap".into(),
                17 => format!("burst {} 8", 1 + w.rng.below(8)),
                18 if w.rng.chance(0.2) => "bye".into(),
                _ => format!("send-to {} {tag}", s.id),
            };
            s.send(&w, &frame).await;
            w.pause(1, 150).await;
        }
        // The echo of the last frame: what was sent and buffered before it
        // got through, whoever led the shard meanwhile.
        if !sse && w.rng.chance(0.7) {
            let last = format!("last c{c}n{n}");
            s.send(&w, &format!("echo {last}")).await;
            let deadline = w.handle.now() + Duration::from_secs(60);
            while !got(&s, &last) && !s.ended(&w) {
                if w.handle.now() > deadline {
                    w.breach(format!("{} did not get {last:?}", s.id));
                    break;
                }
                s.look(&w);
                w.handle.sleep(Duration::from_millis(20)).await;
            }
        } else if sse {
            w.pause(10, 2000).await;
            s.look(&w);
        }
        if !s.ended(&w) {
            let close = w.rng.chance(0.7).then(|| (1000, "done".to_owned()));
            let t = s.transport.clone();
            let closed = w
                .on(0, s.gateway, None, move |_| {
                    Box::pin(async move { t.client_close(close) })
                })
                .await;
            s.closed = closed.map(|()| w.handle.now());
        }
        w.sessions.lock().unwrap().push(s);
    }
    w.clients_done.fetch_add(1, Ordering::AcqRel);
}

/// Faults, then a calm in which every shard runs until none has a
/// connection open.
async fn chaos(w: Arc<World>) {
    configure(&w).await;
    let mut down: BTreeMap<u32, Duration> = BTreeMap::new();
    while w.handle.now() < FAULTS {
        w.pause(200, 900).await;
        let now = w.handle.now();
        for s in 0..SHARDS {
            let running = w.seats.lock().unwrap()[&s].pid.is_some();
            if !running && down.get(&s).is_none_or(|t| *t <= now) {
                down.remove(&s);
                w.start(s);
            }
        }
        // The gateway less often: it takes every connection with it.
        let s = match w.rng.below(20) {
            0..=2 => 1,
            3..=5 => 2,
            6 => 0,
            _ => continue,
        };
        if down.is_empty() {
            w.kill(s, w.rng.chance(0.6));
            let wait = w
                .rng
                .duration(Duration::from_millis(100), Duration::from_secs(3));
            down.insert(s, now + wait);
        }
    }
    w.quiet.store(true, Ordering::Relaxed);
    w.event("the faults stop".into());
    let calm = w.handle.now();
    loop {
        w.revive();
        w.handle.sleep(Duration::from_millis(200)).await;
        let mut open = Vec::new();
        for s in 0..SHARDS {
            match w.node(s) {
                Some((_, node)) => {
                    let rows = node.store().db().open_connections().unwrap();
                    open.extend(rows.into_iter().map(|r| (s, r.id)));
                    if s == 0 && node.hub().live() > 0 {
                        open.push((s, format!("{} held", node.hub().live())));
                    }
                }
                None => open.push((s, "down".into())),
            }
        }
        if open.is_empty() && w.clients_done.load(Ordering::Acquire) == CLIENTS {
            break;
        }
        if w.handle.now() > calm + Duration::from_secs(120) {
            w.breach(format!("connections are left open: {open:?}"));
            break;
        }
    }
    w.done.store(true, Ordering::Relaxed);
}

fn code() -> Arc<CodeStore> {
    static CODE: std::sync::OnceLock<Arc<CodeStore>> = std::sync::OnceLock::new();
    CODE.get_or_init(|| {
        let engine = build_engine(PoolSize { concurrency: 16 }).unwrap();
        let code = CodeStore::new(engine, None).unwrap();
        code.add(ROOM).unwrap();
        Arc::new(code)
    })
    .clone()
}

/// What the shards' logs say about a connection.
#[derive(Default)]
struct Logged {
    accepted: Vec<Lsn>,
    frames: Vec<u64>,
    /// Each close, with when its turn ran.
    closes: Vec<(Lsn, Duration, pb::ConnectionClose)>,
    /// An input after its close.
    after_close: bool,
    /// The committed frames by seq, and the seqs of its send-nows.
    sends: BTreeMap<u64, pb::Frame>,
    now: BTreeSet<u64>,
}

fn logged(logs: &BTreeMap<u32, Vec<(Lsn, Record)>>) -> BTreeMap<String, Logged> {
    use pb::connection_input::Event;
    let mut out: BTreeMap<String, Logged> = BTreeMap::new();
    for (lsn, record) in logs.values().flatten() {
        let effects = match record {
            Record::TurnRecord(t) => t.effects.as_slice(),
            Record::EffectResult(r) => r.effect.as_slice(),
            _ => continue,
        };
        for e in effects.iter().filter(|e| e.kind == "connection.send-now") {
            if let Some(pb::sealable::Value::Plain(b)) =
                e.request.as_ref().and_then(|r| r.value.as_ref())
                && let Ok(req) = pb::ConnectionSendRequest::decode(b.as_slice())
            {
                out.entry(req.connection).or_default().now.insert(req.seq);
            }
        }
        let Record::TurnRecord(t) = record else {
            continue;
        };
        let committed = t
            .outcome
            .as_ref()
            .is_some_and(|o| o.kind == pb::OutcomeKind::Committed as i32);
        for op in t.connection_ops.iter().filter(|_| committed) {
            if let Some(pb::connection_op::Op::Send(frame)) = &op.op {
                for (id, seq) in op.connections.iter().zip(&op.seqs) {
                    let c = out.entry(id.clone()).or_default();
                    c.sends.insert(*seq, frame.clone());
                }
            }
        }
        let Some(pb::input::Kind::Connection(input)) =
            t.input.as_ref().and_then(|i| i.kind.as_ref())
        else {
            continue;
        };
        let c = out.entry(input.connection.clone()).or_default();
        c.after_close |= !c.closes.is_empty();
        match &input.event {
            Some(Event::Open(_)) => {
                let accept = t.outcome.as_ref().and_then(|o| o.output.as_ref());
                if committed && matches!(accept, Some(pb::outcome::Output::Accept(_))) {
                    c.accepted.push(*lsn);
                }
            }
            Some(Event::Frame(f)) => c.frames.push(f.seq),
            Some(Event::Close(close)) => {
                let at = t.logical_time_ms.saturating_sub(WALL_BASE_MS);
                c.closes
                    .push((*lsn, Duration::from_millis(at), close.clone()));
            }
            None => {}
        }
    }
    out
}

/// Returns how many connections survived a change of their shard's leader.
fn run_seed(seed: u64) -> usize {
    let exec = Executor::new(seed);
    let handle = exec.handle();
    let seat = || Seat {
        disk: Arc::new(Mutex::new(Disk::default())),
        pid: None,
        node: None,
        gateway: None,
    };
    let w = Arc::new(World {
        seed,
        handle: handle.clone(),
        rng: SimRng::new(seed, b"shard-connections"),
        code: code(),
        seats: Mutex::new((0..SHARDS).map(|s| (s, seat())).collect()),
        next_pid: Mutex::new(OUTSIDE),
        barrier: AtomicU64::new(0),
        sessions: Mutex::new(Vec::new()),
        died: Mutex::new(BTreeMap::new()),
        up: Mutex::new(BTreeMap::new()),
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
    let mut logs = BTreeMap::new();
    for s in 0..SHARDS {
        w.kill(s, false);
        let out = Arc::new(Mutex::new(None));
        let (o, w2) = (out.clone(), w.clone());
        handle.spawn(
            OUTSIDE,
            "read",
            Box::pin(async move {
                let entries = w2.read(s).await;
                *o.lock().unwrap() = Some(entries);
            }),
        );
        let o = out.clone();
        exec.run(50_000_000, move || o.lock().unwrap().is_some());
        logs.insert(s, out.lock().unwrap().take().unwrap());
    }
    let mut breaches = w.breaches.lock().unwrap().clone();
    let facts = logged(&logs);
    let mut accepted = [0usize; SHARDS as usize];
    for (id, c) in &facts {
        if c.accepted.is_empty() {
            if !c.frames.is_empty() || !c.closes.is_empty() {
                breaches.push(format!("{id} has inputs and no open"));
            }
            continue;
        }
        if c.accepted.len() != 1 || c.closes.len() != 1 || c.after_close {
            breaches.push(format!(
                "{id}: accepted at {:?}, {} closes, an input after its close: {}",
                c.accepted,
                c.closes.len(),
                c.after_close
            ));
        }
        if !c.frames.iter().copied().eq(0..c.frames.len() as u64) {
            breaches.push(format!("{id}: frame inputs {:?}", c.frames));
        }
    }
    let (mut survived, mut restarted, mut frames) = (0, 0, 0);
    let none = Logged::default();
    for s in w.sessions.lock().unwrap().iter() {
        let c = facts.get(&s.id).unwrap_or(&none);
        let shard = shard_of(&s.room);
        accepted[shard as usize] += 1;
        let cause = c.closes.first().map(|(_, _, c)| c.cause());
        if cause == Some(pb::CloseCause::Restart) && shard > 0 {
            restarted += 1;
        }
        if s.closed.is_some() && shard > 0 && s.leaders.len() > 1 {
            survived += 1;
        }
        // A gateway that lives on takes its client's close to the owner, and
        // no shard closes the connection for a lost one before. A frame
        // that its shard refused, or whose turn failed there without a
        // record, makes it `unavailable` (ADR 0180, point 2), and the frames
        // after it do not run.
        let died =
            (w.died.lock().unwrap().get(&s.gateway).copied()).unwrap_or_else(|| w.handle.now());
        let refused =
            cause == Some(pb::CloseCause::Unavailable) && (c.frames.len() as u64) < s.sent;
        let at = c.closes.first().map(|(_, at, _)| *at);
        if let Some(closed) = s.closed
            && (w.led(shard, closed, died) > Duration::from_secs(15)
                || at.is_some_and(|t| t < died))
            && cause != Some(pb::CloseCause::Client)
            && !refused
        {
            breaches.push(format!("{}: its client closed it: {cause:?}", s.id));
        }
        if c.frames.len() as u64 > s.sent
            || (s.closed.is_some()
                && cause == Some(pb::CloseCause::Client)
                && c.frames.len() as u64 != s.sent)
        {
            breaches.push(format!(
                "{}: its client sent {} frames, {} ran (closed by {cause:?})",
                s.id,
                s.sent,
                c.frames.len()
            ));
        }
        let got = s.transport.recording().frames;
        frames += got.len();
        if !got.windows(2).all(|p| p[0].0 < p[1].0) {
            breaches.push(format!("{}: frames out of order", s.id));
        }
        let seqs: BTreeSet<u64> = got.iter().map(|(seq, _)| *seq).collect();
        for (seq, frame) in &got {
            let logged = c.sends.get(seq).is_some_and(|f| f == frame);
            if !logged && !c.now.contains(seq) {
                breaches.push(format!("{}: frame {seq} is in no log", s.id));
            }
        }
        // Nothing before the last frame it got is missing, and nothing at
        // all that its close says was written.
        let written = match c.closes.first() {
            Some((_, _, close)) if close.frames_written_known => close.frames_written,
            _ => got.last().map_or(0, |(seq, _)| seq + 1),
        };
        let missing: Vec<u64> = (c.sends.range(..written))
            .map(|(seq, _)| *seq)
            .filter(|seq| !seqs.contains(seq))
            .collect();
        if !missing.is_empty() {
            breaches.push(format!("{}: frames {missing:?} never came", s.id));
        }
    }
    let sessions = w.sessions.lock().unwrap();
    for s in sessions.iter() {
        let opened = facts.get(&s.id).and_then(|c| c.accepted.first());
        for before in sessions.iter() {
            let closed = facts.get(&before.id).and_then(|c| c.closes.first());
            if before.room == s.room
                && before.gateway < s.gateway
                && closed.map(|(lsn, _, _)| lsn) > opened
            {
                breaches.push(format!(
                    "{} opened at {opened:?}, before {} of the last gateway closed",
                    s.id, before.id
                ));
            }
        }
    }
    assert!(
        breaches.is_empty(),
        "seed {seed}: {breaches:#?}\n{}",
        story()
    );
    assert!(
        accepted.iter().all(|n| *n > 5),
        "seed {seed}: connections {accepted:?} by shard\n{}",
        story()
    );
    println!(
        "seed {seed}: connections {accepted:?} by shard, {survived} survived a change of their \
         shard's leader, {restarted} ended with their gateway, {frames} frames to clients"
    );
    survived
}

#[test]
fn connections_to_every_shard_keep_their_order_across_leader_changes() {
    let seeds = sim_seeds(SEEDS);
    let one = seeds.end - seeds.start == 1;
    let survived: usize = seeds.map(run_seed).sum();
    assert!(
        survived > 0 || one,
        "no connection survived a change of its shard's leader"
    );
}
