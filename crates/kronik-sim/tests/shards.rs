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
//! The operator also sets, replaces and deletes a secret on shard 0, and
//! links another to a simulated OpenBao that only shard 0 reaches and that
//! rotates it. Clients make counters of every shard HMAC with them, and
//! reveal the first and send it to a counter of another shard (#1069). The
//! nodes of shards above 0 read the first's values from the member's copy of
//! shard 0's store, which is out of reach now and then, or ask shard 0's node.
//!
//! Clients write values of a few subjects and send them to counters of every
//! shard, while the operator turns privacy mode on and erases the subjects,
//! now and then with a shard's crash right after (#1070). An erasure answers
//! `UNAVAILABLE` while a shard is down (ADR 0181); if every one did, the
//! operator erases a subject once the faults stop. Shard 0's node has
//! the keystore; the nodes of the others read their member's copy of it,
//! which is as old as what the member last needed of shard 0.
//!
//! Invariants, per seed:
//! - every acknowledged forward incremented its source once and its target
//!   once: no message between shards lost or delivered twice;
//! - no turn starts under an epoch before the barrier of that epoch, and
//!   none under an epoch its shard's log does not hold yet;
//! - an actor's logical time never goes back, and a message's receiver runs
//!   no earlier than its sender;
//! - a turn on a shard above 0 uses the version of the first secret in force
//!   at its epoch, and a MAC is made with the value of the version its record
//!   names; no shard's log holds a value;
//! - every shard's log has shard 0's privacy modes and erasures, in order;
//!   behind the record that turned the mode on, every value of a subject is
//!   sealed, with a key of shard 0's keystore; behind an erasure, none is
//!   sealed with a key it erased (I7); and none with a newer key is in a log
//!   before the erasure is. No shard's state has an erased value.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "shards/calls.rs"]
mod calls;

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
use kronik_privacy::keystore::{KeyLookup, Keystore};
use kronik_privacy::sealer::{KeystoreSlot, Sealer, is_erased};
use kronik_privacy::secret_backend::config::{Definition, Settings};
use kronik_privacy::{MasterKey, SecretStore};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use kronik_sched::secrets::{SecretAnswer, SecretCacheData, SecretQuery};
use kronik_sched::{
    ClusterLink, GatewayAnswer, GatewayCall, Node, NodeConfig, NodeParts, PrivacyAnswer,
    PrivacyQuery, RemoteDone, RemoteJob,
};
use kronik_sim::bao::{self, SimBao, SimNet};
use kronik_sim::exec::{Executor, Handle, NodeId as Pid, RunEnd};
use kronik_sim::fs::{CrashModel, Disk, DiskFaults, SimFs};
use kronik_sim::scenario::COUNTER;
use kronik_sim::{SimClock, SimEntropy, SimProcs, SimRng, SimSpawner, sim_seeds};
use kronik_store::Store;
use kronik_store::sql::{MemOpener, SqlPool};
use prost::Message as _;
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
const SECRET: &str = "token";
/// The secret linked to OpenBao, its path there and the file with the token.
const LINKED: &str = "linked";
const BAO_PATH: &str = "payments/linked";
const TOKEN_FILE: &str = "/etc/kronik/credentials/bao.token";
const SUBJECTS: [&str; 3] = ["user:1", "user:2", "user:3"];
/// What a value of a subject begins with.
const PERSONAL: &str = "personal-";
/// The counters that `counter/p*` send a subject's value to.
const NOTED: u64 = 4;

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

/// Shard 0's `[secrets]` names the OpenBao; the others have no backend.
fn secret_settings(s: u32) -> Settings {
    let bao = Definition::Openbao {
        address: bao::ADDRESS.into(),
        allowed_refs: vec!["secret/payments/".into()],
        auth: "token".into(),
        token_file: Some(TOKEN_FILE.into()),
        role_id_file: None,
        secret_id_file: None,
        cert_file: None,
        key_file: None,
        ca_file: None,
        auth_mount: None,
        role: None,
    };
    Settings {
        backends: (s == 0).then(|| ("bao".into(), bao)).into_iter().collect(),
        refresh: Duration::from_secs(2),
        ..Settings::default()
    }
}

/// A turn in a log, from its `TurnBegin` (a turn with effects) or its
/// `TurnRecord`: its epoch, actor key and logical time.
fn turn(record: &Record) -> Option<(u64, &str, u64)> {
    let (epoch, actor, time) = match record {
        Record::TurnBegin(b) => (b.config_epoch, &b.actor, b.logical_time_ms),
        Record::TurnRecord(t) => (t.config_epoch, &t.actor, t.logical_time_ms),
        _ => return None,
    };
    Some((epoch, actor.as_ref().map_or("", |a| &a.key), time))
}

/// One shard: its disk and wall clock survive its processes.
struct Seat {
    disk: Arc<Mutex<Disk>>,
    wall_offset: Arc<AtomicI64>,
    /// The copy of shard 0's keystore of the member that leads the shard.
    keystore: Arc<KeystoreSlot>,
    pid: Option<Pid>,
    node: Option<Arc<Node>>,
    gateway: Option<Arc<Gateway>>,
    /// The watcher's next LSN in this shard's log.
    watched: Lsn,
}

struct World {
    seed: u64,
    calls: Option<calls::Scenario>,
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
    /// Acknowledged forwards by ingress key: (source key, target key).
    acked: Mutex<BTreeMap<String, (String, String)>>,
    /// Shard 0's data directory, for its secret store and its keystore.
    vault: tempfile::TempDir,
    bao: Arc<SimBao>,
    /// The values the operator gave the secrets, whatever became of them.
    values: Mutex<Vec<String>>,
    /// Answered HMACs with the secret: data and MAC.
    macs: Mutex<Vec<(String, String)>>,
    /// The subjects' values that were written and answered.
    noted: AtomicU64,
    breaches: Mutex<Vec<String>>,
    events: Mutex<Vec<String>>,
    quiet: AtomicBool,
    clients_done: AtomicU64,
    done: AtomicBool,
}

/// The cluster port, from the side of the node of a shard.
struct Link(Arc<World>, u32);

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

    fn secrets(&self) -> BoxFuture<'static, Result<Arc<SecretStore>, ApiError>> {
        let w = self.0.clone();
        Box::pin(async move {
            if w.rng.chance(0.2) {
                return Err(ApiError::new(ErrorCode::Unavailable, "no copy"));
            }
            Ok(Arc::new(w.copy()))
        })
    }

    fn secret(&self, query: SecretQuery) -> BoxFuture<'static, Result<SecretAnswer, ApiError>> {
        let w = self.0.clone();
        Box::pin(async move {
            let lost = || ApiError::new(ErrorCode::Unavailable, "the question was lost");
            if w.rng.chance(LOSS) {
                return Err(lost());
            }
            let answer = w
                .on_shard(0, Some(Duration::from_secs(5)), move |node| {
                    Box::pin(async move { node.answer_secret(query).await })
                })
                .await;
            match answer {
                Some(answer) if !w.rng.chance(LOSS) => Ok(answer),
                _ => Err(lost()),
            }
        })
    }

    fn privacy(
        &self,
        shard: u32,
        query: PrivacyQuery,
    ) -> BoxFuture<'static, Result<PrivacyAnswer, ApiError>> {
        let (w, me) = (self.0.clone(), self.1);
        Box::pin(async move {
            let lost = || ApiError::new(ErrorCode::Unavailable, "the question was lost");
            if w.rng.chance(LOSS) {
                return Err(lost());
            }
            let limit = Some(Duration::from_secs(5));
            let ask = w.on_shard(shard, limit, move |node| {
                Box::pin(async move { node.answer_privacy(query).await })
            });
            match ask.await {
                Some(answer) if !w.rng.chance(LOSS) => {
                    if answer.lsn > 0 {
                        w.sync_keystore(me);
                    }
                    Ok(answer)
                }
                _ => Err(lost()),
            }
        })
    }

    /// No actor here has connections (`shard_connections.rs`).
    fn gateway(&self, _call: GatewayCall) -> BoxFuture<'static, Result<GatewayAnswer, ApiError>> {
        Box::pin(async { Err(ApiError::new(ErrorCode::NotLeader, "no gateway")) })
    }

    /// No grant here has a rate.
    fn pace(&self, _key: String, _rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn run(
        &self,
        shard: u32,
        mut jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>> {
        let w = self.0.clone();
        w.bring_keys(shard, &mut jobs);
        Box::pin(async move {
            let lost = || ApiError::new(ErrorCode::Unavailable, "the call was lost");
            w.handle
                .sleep(
                    w.rng
                        .duration(Duration::from_millis(1), Duration::from_millis(20)),
                )
                .await;
            if let Some(calls) = &w.calls {
                return calls.run(&w, shard, jobs).await;
            }
            if w.rng.chance(LOSS) {
                return Err(lost());
            }
            let copies = if w.rng.chance(DUPLICATE) { 2 } else { 1 };
            let mut answer = None;
            for _ in 0..copies {
                let jobs = jobs.clone();
                // No answer timeout, as `/run/<s>` has none (ADR 0173): the
                // shard's crash (a leader change, here) ends the wait.
                let ran = w.deliver(shard, jobs).await;
                answer = answer.or(ran);
            }
            let dones = answer.ok_or_else(lost)?;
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

    fn master() -> MasterKey {
        MasterKey::from_bytes([7; 32]).unwrap()
    }

    fn new_value(&self) -> String {
        let mut values = self.values.lock().unwrap();
        let value = format!("sim-secret-value-{}", values.len() + 1);
        values.push(value.clone());
        value
    }

    /// The member's copy of shard 0's secret store.
    fn copy(&self) -> SecretStore {
        let conn = rusqlite::Connection::open_with_flags(
            self.vault.path().join("keys/secrets.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        SecretStore::open_readonly(conn, &Self::master()).unwrap()
    }

    /// The keystore of shard 0, as it has it on disk.
    fn keystore(&self) -> Option<Keystore> {
        let conn = rusqlite::Connection::open_with_flags(
            self.vault.path().join("keys/keystore.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .ok()?;
        Keystore::open_readonly(conn, &Self::master()).ok()
    }

    fn slot(&self, s: u32) -> Arc<KeystoreSlot> {
        self.seats.lock().unwrap()[&s].keystore.clone()
    }

    /// The member that leads shard `s` has shard 0's log as it is now.
    fn sync_keystore(&self, s: u32) {
        if s == 0 {
            return;
        }
        let keystore = self.keystore().unwrap();
        // A leader announces no keystore that has had no key.
        if keystore.revision().unwrap() == 0 {
            return;
        }
        let backup = keystore.export_backup([1; 24]).unwrap();
        let copy = Keystore::copy_of_backup(&Self::master(), &backup).unwrap();
        self.slot(s).set(Arc::new(copy));
    }

    /// As the member that leads shard `s` waits for the keys of its input.
    fn bring_keys(&self, s: u32, jobs: &mut [RemoteJob]) {
        let copy = self.slot(s).get();
        let mut missing = false;
        for job in jobs {
            kronik_proto::sealables::input_mut(job.input.as_mut(), &mut |v| {
                if let (Some(subject), Some(pb::sealable::Value::Sealed(sealed))) =
                    (&v.subject, &v.value)
                {
                    missing |= copy.as_ref().is_none_or(|copy| {
                        let key = copy.key(subject, sealed.key_version).unwrap();
                        matches!(key, KeyLookup::Missing)
                    });
                }
            });
        }
        if missing {
            self.sync_keystore(s);
        }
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

    async fn deliver(
        self: &Arc<Self>,
        shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> Option<Vec<RemoteDone>> {
        self.on_shard(shard, None, move |node| {
            Box::pin(async move { node.run_remote(jobs).await })
        })
        .await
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
                    fsync_error: if self.calls.is_some() {
                        0.0
                    } else {
                        FSYNC_ERROR
                    },
                },
            )),
            net: Arc::new(SimNet {
                bao: (s == 0).then(|| self.bao.clone()),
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
                log.mutation = w.calls.as_ref().and_then(|calls| calls.mutation(s));
                // The secret store and the keystore are shard 0's, and
                // survive its crashes.
                let (secrets, ownership, sealer, keystore) = if s == 0 {
                    let Ok(owner) = kronik_privacy::key_source::lock_data(w.vault.path()) else {
                        w.event("shard 0's data directory is still locked".into());
                        w.kill(s, false);
                        return;
                    };
                    let store =
                        SecretStore::open_owned(&owner, &World::master(), SecretCacheData::new())
                            .unwrap();
                    let keystore = Keystore::open_owned(&owner, &World::master()).unwrap();
                    let sealer = Sealer::new(keystore);
                    (Some(store), Some(owner), sealer, Arc::default())
                } else {
                    let link = Link(w.clone(), s);
                    loop {
                        let query = PrivacyQuery::keystore();
                        let answer = link.privacy(0, query).await;
                        if answer.and_then(PrivacyAnswer::result).is_ok() {
                            break;
                        }
                        w.handle.sleep(Duration::from_millis(200)).await;
                    }
                    let slot = w.slot(s);
                    (None, None, Sealer::shared(slot.clone()), slot)
                };
                let parts = NodeParts {
                    env: env.clone(),
                    config: NodeConfig {
                        shard: s,
                        concurrency: 4,
                        apply_batch: 64,
                        startup_decode_width: Some(4),
                        secret_settings: secret_settings(s),
                        cluster: Some(kronik_sched::Cluster {
                            link: Arc::new(Link(w.clone(), s)),
                            code: w.code.clone(),
                            permits: Arc::new(tokio::sync::Semaphore::new(4)),
                            snapshots: Arc::new(tokio::sync::Semaphore::new(1)),
                            keystore,
                        }),
                        ..NodeConfig::default()
                    },
                    log,
                    store,
                    code: w.code.clone(),
                    secrets,
                    sealer: Some(Arc::new(sealer)),
                    key_source: None,
                    ownership,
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
                    w.acked.lock().unwrap().insert(idem, (src, dst));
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

/// A client of the secret: HMACs with it on counters of every shard, and
/// counters that reveal it, keep it and send it to `counter/sink`. Any answer
/// to the latter will do: what it wrote is what is checked.
async fn secret_client(w: Arc<World>) {
    while w.barrier.load(Ordering::Acquire) == 0 {
        w.handle.sleep(Duration::from_millis(50)).await;
    }
    let mut n = 0u64;
    while !w.quiet.load(Ordering::Relaxed) {
        n += 1;
        let key = format!("h{}", w.rng.below(SOURCES));
        let (op, data) = match w.rng.below(3) {
            0 => ("hmac", format!("{SECRET}\ndata-{n}")),
            1 => ("hmac", format!("{LINKED}\ndata-{n}")),
            _ => ("reveal-persist", SECRET.to_owned()),
        };
        let answer = w
            .request("POST", &key, Some(op), &data, Some(&format!("h-{n}")))
            .await;
        if let Some((200, body)) = answer
            && op == "hmac"
        {
            w.macs
                .lock()
                .unwrap()
                .push((format!("data-{n}"), body.trim().to_owned()));
        }
        w.handle
            .sleep(
                w.rng
                    .duration(Duration::from_millis(5), Duration::from_millis(120)),
            )
            .await;
    }
    w.clients_done.fetch_add(1, Ordering::AcqRel);
}

/// A client with values of a few subjects: counters of every shard note
/// them, and send one on to counters of every shard.
async fn subject_client(w: Arc<World>) {
    while w.barrier.load(Ordering::Acquire) == 0 {
        w.handle.sleep(Duration::from_millis(50)).await;
    }
    let mut n = 0u64;
    while !w.quiet.load(Ordering::Relaxed) {
        n += 1;
        let key = format!("p{}", w.rng.below(SOURCES));
        let subject = SUBJECTS[w.rng.below(SUBJECTS.len() as u64) as usize];
        let (name, body) = match w.rng.below(2) {
            0 => ("note", format!("{PERSONAL}{n}")),
            _ => ("fanout", NOTED.to_string()),
        };
        let msg = pb::Message {
            name: name.into(),
            content_type: "text/plain".into(),
            body: Some(pb::Sealable::new_plain(
                Some(subject.into()),
                body.into_bytes(),
            )),
            ..Default::default()
        };
        let s = shard_of("counter", &key);
        let sent = w.on_shard(s, Some(Duration::from_secs(20)), move |node| {
            Box::pin(async move {
                let to = ActorRef {
                    kind: "counter".into(),
                    key,
                };
                let owner = node.local_operator_authority()?;
                node.send(to, msg, audit(), false, owner).await
            })
        });
        if let Some(Ok(_)) = sent.await {
            w.noted.fetch_add(1, Ordering::Relaxed);
        }
        w.handle
            .sleep(
                w.rng
                    .duration(Duration::from_millis(5), Duration::from_millis(120)),
            )
            .await;
    }
    w.clients_done.fetch_add(1, Ordering::AcqRel);
}

/// The operator turns privacy mode on, then erases a subject, and a shard
/// may die before the others have copied it.
async fn privacy_step(w: &Arc<World>, node: &Node) {
    let Ok(authority) = node.local_operator_authority() else {
        return;
    };
    let on = pb::PrivacyState::On;
    if node.privacy_mode().0 != on {
        let r = w
            .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                Box::pin(async move {
                    let set = n.set_privacy_mode(on, audit(), false, authority);
                    set.await.map(|c| c.epoch)
                })
            })
            .await;
        w.event(format!("mode on: {:?}", r.map(|r| r.map_err(|e| e.code))));
        return;
    }
    let subject = SUBJECTS[w.rng.below(SUBJECTS.len() as u64) as usize];
    let (dies, after) = (w.rng.chance(0.6), w.rng.below(150));
    if dies {
        let (w, s) = (w.clone(), w.rng.below(u64::from(SHARDS)) as u32);
        let handle = w.handle.clone();
        handle.spawn(
            OUTSIDE,
            "crash",
            Box::pin(async move {
                w.handle.sleep(Duration::from_millis(after)).await;
                if !w.quiet.load(Ordering::Relaxed) {
                    w.kill(s, true);
                }
            }),
        );
    }
    let r = w
        .on_shard(0, Some(Duration::from_secs(20)), move |n| {
            Box::pin(async move {
                let erase = n.erase_subject(subject, audit(), false, authority);
                erase.await.map(|d| (d.epoch, d.key_version))
            })
        })
        .await;
    w.event(format!(
        "erase {subject} (a shard dies: {dies}): {:?}",
        r.map(|r| r.map_err(|e| e.code))
    ));
}

/// The operator: deploys the counter on shard 0, then changes its limits
/// and the secret now and then: each a new configuration epoch.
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
        let ungranted = [
            format!("secret:{SECRET}"),
            format!("secret-reveal:{SECRET}"),
            format!("secret:{LINKED}"),
        ]
        .into_iter()
        .find(|c| node.config_now().grant("counter", c).is_none());
        if let Some(capability) = ungranted {
            let r = w
                .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                    Box::pin(async move {
                        let recorded = kronik_effects::InForks::Recorded;
                        n.grant(
                            "counter",
                            &capability,
                            None,
                            None,
                            recorded,
                            audit(),
                            false,
                            authority,
                        )
                        .await
                        .map(|_| ())
                    })
                })
                .await;
            w.event(format!("grant: {:?}", r.map(|r| r.map_err(|e| e.code))));
            continue;
        }
        if !node.config_now().secret_is_linked(LINKED) {
            w.bao.put(BAO_PATH, &w.new_value());
            let r = w
                .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                    Box::pin(async move {
                        let path = format!("secret/{BAO_PATH}#key");
                        n.secret_link(LINKED, "bao", &path, &audit(), false, authority)
                            .await
                            .map(|(link, _)| link.epoch)
                    })
                })
                .await;
            w.event(format!("link: {:?}", r.map(|r| r.map_err(|e| e.code))));
            continue;
        }
        if w.rng.chance(0.15) {
            privacy_step(&w, &node).await;
            continue;
        }
        if w.rng.chance(0.1) {
            let version = w.bao.put(BAO_PATH, &w.new_value());
            w.event(format!("OpenBao rotates to version {version}"));
        }
        if w.rng.chance(0.15) {
            let value = w.new_value();
            let delete = w.rng.chance(0.2);
            let r = w
                .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                    Box::pin(async move {
                        if delete {
                            return n
                                .secret_delete(SECRET, &audit(), false, authority)
                                .await
                                .map(|_| None);
                        }
                        n.secret_set(SECRET, value.into_bytes(), &audit(), false, authority)
                            .await
                            .map(|m| m.map(|m| m.version))
                    })
                })
                .await;
            w.event(format!(
                "secret (delete: {delete}): {:?}",
                r.map(|r| r.map_err(|e| e.code))
            ));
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
            let mut configs: Vec<Record> = w.configs.lock().unwrap().values().cloned().collect();
            if let Some((_, node)) = w.node(s) {
                configs.retain(|r| kronik_sched::copied_epoch(r).unwrap_or(0) > node.epoch());
            }
            // A member has the keys that a record of shard 0 needs first.
            if s > 0 && !configs.is_empty() {
                w.sync_keystore(s);
            }
            let held = w
                .on_shard(s, Some(Duration::from_secs(5)), move |node| {
                    Box::pin(async move {
                        if s > 0 {
                            for r in configs {
                                if node.copy_config(r).await.is_err() {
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
    while w.clients_done.load(Ordering::Acquire) < CLIENTS + 2 {
        restart(&w);
        w.handle.sleep(Duration::from_millis(100)).await;
    }
    // Every target holds its forwards once the outboxes drain.
    let mut want: BTreeMap<String, u64> = BTreeMap::new();
    let mut sources: BTreeMap<String, u64> = BTreeMap::new();
    for (src, dst) in w.acked.lock().unwrap().values() {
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
    erase_after_faults(&w, calm + Duration::from_secs(120)).await;
    // Every shard holds shard 0's epoch, and what its erasures delete is
    // gone from its state.
    loop {
        restart(&w);
        let left = erased_rows(&w).await;
        if left.as_ref().is_some_and(Vec::is_empty) {
            break;
        }
        if w.handle.now() > calm + Duration::from_secs(180) {
            w.breach(format!("the erasures did not settle: {left:?}"));
            break;
        }
        w.handle.sleep(Duration::from_millis(200)).await;
    }
    w.done.store(true, Ordering::Relaxed);
}

/// Erases a subject on shard 0, retried as a client would until `until`,
/// unless an erasure is in its log already: every erasure of the operator
/// can meet a shard that is down and answer `UNAVAILABLE` (ADR 0181), and
/// each run must still check one.
async fn erase_after_faults(w: &Arc<World>, until: Duration) {
    while w.handle.now() < until {
        if let Some((_, node)) = w.node(0) {
            if !node.store().db().erasures().unwrap().is_empty() {
                return;
            }
            if let Ok(authority) = node.local_operator_authority() {
                let r = w
                    .on_shard(0, Some(Duration::from_secs(20)), move |n| {
                        Box::pin(async move {
                            let erase = n.erase_subject(SUBJECTS[0], audit(), false, authority);
                            erase.await.map(|d| (d.epoch, d.key_version))
                        })
                    })
                    .await
                    .map(|r| r.map_err(|e| e.code));
                w.event(format!("erase {} after the faults: {r:?}", SUBJECTS[0]));
                if let Some(Ok(_)) = r {
                    return;
                }
            }
        }
        w.handle.sleep(Duration::from_millis(200)).await;
    }
}

/// The erased values in the shards' states; `None` while a shard has not
/// copied shard 0's configuration.
async fn erased_rows(w: &World) -> Option<Vec<String>> {
    let (_, zero) = w.node(0)?;
    let mut left = Vec::new();
    for s in 0..SHARDS {
        let (_, node) = w.node(s)?;
        if node.epoch() != zero.epoch() || w.barrier.load(Ordering::Acquire) != zero.epoch() {
            return None;
        }
        let db = node.store().db();
        let erased = db.erasures().unwrap();
        let keys = (0..SOURCES).map(|n| format!("p{n}"));
        for key in keys.chain((0..NOTED).map(|n| format!("f{n}"))) {
            let Some((value, _)) = db.kv_get_written("counter", &key, "last").unwrap() else {
                continue;
            };
            let subject = value.subject.clone().unwrap_or_default();
            let Some((_, through)) = erased.iter().find(|(s, _)| *s == subject) else {
                continue;
            };
            let has = match &value.value {
                Some(pb::sealable::Value::Sealed(_)) if is_erased(&value) => false,
                Some(pb::sealable::Value::Sealed(v)) => v.key_version <= *through,
                _ => true,
            };
            if has {
                left.push(format!("shard {s}: {key} has a value of {subject}"));
            }
        }
    }
    Some(left)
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

/// The secrets' invariants over every shard's log. Returns the HMACs that
/// turns of shards above 0 made with each secret, and the scrubbed messages
/// `counter/sink` got from other shards.
fn check_secrets(
    w: &World,
    logs: &BTreeMap<u32, Vec<(Lsn, Record)>>,
    breaches: &mut Vec<String>,
) -> (usize, usize, usize) {
    let store = w.copy();
    let values = w.values.lock().unwrap().clone();
    let macs: BTreeMap<_, _> = w
        .macs
        .lock()
        .unwrap()
        .iter()
        .map(|(data, mac)| (blake3::hash(data.as_bytes()), (data.clone(), mac.clone())))
        .map(|(hash, answer)| (*hash.as_bytes(), answer))
        .collect();
    let sources: BTreeMap<(String, u64), u64> = logs[&0]
        .iter()
        .filter_map(|(_, record)| match record {
            Record::SecretVersion(v) if !v.name.is_empty() => Some((
                (v.name.clone(), v.version),
                v.source_version.parse().unwrap(),
            )),
            _ => None,
        })
        .collect();
    let (mut used, mut linked, mut scrubbed) = (0, 0, 0);
    for (s, log) in logs {
        // (epoch, version, deleted) of the first secret, as this log has them.
        let mut versions: Vec<(u64, u64, bool)> = Vec::new();
        for (lsn, record) in log {
            let at = format!("shard {s} lsn {lsn}");
            let bytes = record.encode();
            let held = |v: &&String| bytes.windows(v.len()).any(|b| b == v.as_bytes());
            if let Some(v) = values.iter().find(held) {
                breaches.push(format!("{at} holds the value {v}"));
            }
            if let Record::SecretVersion(v) = record
                && v.epoch > 0
            {
                versions.push((v.epoch, v.version, v.deleted));
            }
            let Record::TurnRecord(t) = record else {
                continue;
            };
            let sink = t.actor.as_ref().is_some_and(|a| a.key == "sink");
            if sink && bytes.windows(8).any(|b| b == b"[secret:") {
                scrubbed += 1;
            }
            for e in &t.effects {
                let ok = e.status == pb::EffectStatus::Ok as i32;
                if *s == 0 || e.kind != "crypto.hmac-sha256" || !ok {
                    continue;
                }
                let Some(pb::sealable::Value::Plain(request)) =
                    e.request.as_ref().and_then(|r| r.value.as_ref())
                else {
                    panic!("{at}: an effect without its request");
                };
                let request = pb::CryptoEffectRequest::decode(request.as_slice()).unwrap();
                let secret = request.secret.unwrap();
                let version = secret.resolved_version().unwrap();
                let in_force = versions.iter().rfind(|v| v.0 <= t.config_epoch);
                if secret.name == LINKED {
                    linked += 1;
                } else if in_force.is_some_and(|v| v.1 == version && !v.2) {
                    used += 1;
                } else {
                    breaches.push(format!(
                        "{at}: version {version} used under epoch {}, {in_force:?} is in force",
                        t.config_epoch
                    ));
                }
                let source = sources[&(secret.name.clone(), version)];
                let value = if secret.name == LINKED {
                    w.bao.value(BAO_PATH, source).unwrap().into_bytes()
                } else {
                    let stored = store.retained_version_for_scrub(SECRET, source);
                    stored.unwrap().unwrap().value
                };
                let hash: [u8; 32] = request.data_hash.as_slice().try_into().unwrap();
                if let Some((data, mac)) = macs.get(&hash)
                    && *mac
                        != kronik_core::ids::hex(&kronik_effects::crypto::hmac_sha256(
                            &value,
                            data.as_bytes(),
                        ))
                {
                    breaches.push(format!("{at}: a MAC of another value"));
                }
            }
        }
    }
    (used, linked, scrubbed)
}

/// The privacy invariants over every shard's log. Returns how many erasures
/// there were, and how many sealed values the shards above 0 have.
fn check_privacy(
    w: &World,
    logs: &BTreeMap<u32, Vec<(Lsn, Record)>>,
    breaches: &mut Vec<String>,
) -> (usize, usize) {
    let keystore = w.keystore().unwrap();
    let modes = |log: &[(Lsn, Record)]| {
        let mut out = Vec::new();
        for (_, record) in log {
            match record {
                Record::PrivacyMode(m) => out.push((m.epoch, String::new(), 0)),
                Record::Erasure(e) => out.push((e.epoch, e.subject.clone(), e.key_version)),
                _ => {}
            }
        }
        out
    };
    let want = modes(&logs[&0]);
    let mut sealed = 0;
    for (s, log) in logs {
        if modes(log) != want {
            breaches.push(format!(
                "shard {s} has {:?}, shard 0 has {want:?}",
                modes(log)
            ));
        }
        let mut on = false;
        let mut erased: Vec<(String, u32)> = Vec::new();
        for (lsn, record) in log {
            match record {
                Record::PrivacyMode(m) => on = m.mode == pb::PrivacyState::On as i32,
                Record::Erasure(e) => erased.push((e.subject.clone(), e.key_version)),
                _ => {}
            }
            let at = format!("shard {s} lsn {lsn}");
            let bytes = record.encode();
            if on
                && bytes
                    .windows(PERSONAL.len())
                    .any(|b| b == PERSONAL.as_bytes())
            {
                breaches.push(format!("{at} holds a subject's value"));
            }
            kronik_proto::sealables::record_mut(&mut record.clone(), &mut |v| {
                let Some(subject) = v.subject.clone() else {
                    return;
                };
                let known = erased.iter().filter(|(of, _)| *of == subject);
                let version = match &v.value {
                    Some(pb::sealable::Value::Sealed(_)) if is_erased(v) => return,
                    Some(pb::sealable::Value::Sealed(v)) => v.key_version,
                    _ if on => {
                        return breaches.push(format!("{at}: a plain value of {subject}"));
                    }
                    _ => return,
                };
                sealed += usize::from(*s > 0);
                if !on {
                    breaches.push(format!("{at}: a sealed value of {subject} in off mode"));
                }
                if matches!(keystore.key(&subject, version).unwrap(), KeyLookup::Missing) {
                    breaches.push(format!("{at}: {subject}'s key {version} is lost"));
                }
                if known.clone().any(|(_, through)| version <= *through) {
                    breaches.push(format!("{at}: {subject}'s erased key {version}"));
                }
                let before = want
                    .iter()
                    .filter(|(_, of, v)| *of == subject && *v < version);
                if known.filter(|(_, v)| *v < version).count() < before.count() {
                    breaches.push(format!(
                        "{at}: {subject}'s key {version}, before the erasure that it came after"
                    ));
                }
            });
        }
    }
    // A value that a counter sent on is under its subject's same key where it
    // arrived, or the tombstone: an erasure in between made no new one of it.
    let key = |m: Option<&pb::Message>| {
        let body = m.and_then(|m| m.body.as_ref())?;
        match &body.value {
            Some(pb::sealable::Value::Sealed(v)) => {
                Some((!is_erased(body)).then_some(v.key_version))
            }
            _ => None,
        }
    };
    let turns = || {
        logs.values().flatten().filter_map(|(_, r)| match r {
            Record::TurnRecord(t) => Some(t),
            _ => None,
        })
    };
    let sent: BTreeMap<&str, Option<u32>> = turns()
        .flat_map(|t| &t.messages)
        .filter_map(|m| Some((m.message_id.as_str(), key(m.msg.as_ref())?)))
        .collect();
    for t in turns() {
        if let Some(pb::input::Kind::Message(m)) = t.input.as_ref().and_then(|i| i.kind.as_ref())
            && let Some(before) = sent.get(m.message_id.as_str())
            && let Some(Some(after)) = key(m.msg.as_ref())
            && *before != Some(after)
        {
            breaches.push(format!(
                "message {} was sent under key {before:?} and taken under key {after}",
                m.message_id
            ));
        }
    }
    let erasures = want.iter().filter(|(_, subject, _)| !subject.is_empty());
    (erasures.count(), sealed)
}

fn check_forwards<'a>(
    mut acked: BTreeMap<String, (String, String)>,
    turns: impl Iterator<Item = (u32, &'a pb::TurnRecord)>,
    breaches: &mut Vec<String>,
) {
    use pb::input::Kind;

    let mut sent = BTreeMap::new();
    let mut received = Vec::new();
    for (shard, t) in turns {
        let Some(actor) = &t.actor else { continue };
        let committed = t.outcome.as_ref().map(|o| o.kind()) == Some(pb::OutcomeKind::Committed);
        match t.input.as_ref().and_then(|i| i.kind.as_ref()) {
            Some(Kind::Http(h)) if actor.key.starts_with('s') && h.method == "POST" => {
                let key = &h.idempotency_key;
                let Some((src, dst)) = acked.remove(key) else {
                    breaches.push(format!("unexpected or repeated forward {key}"));
                    continue;
                };
                let [message] = t.messages.as_slice() else {
                    breaches.push(format!("forward {key} sent {} messages", t.messages.len()));
                    continue;
                };
                if !committed
                    || actor.kind != "counter"
                    || actor.key != src
                    || !message
                        .to
                        .as_ref()
                        .is_some_and(|a| a.kind == "counter" && a.key == dst)
                {
                    breaches.push(format!(
                        "expected committed forward {key} from {src} to {dst}"
                    ));
                }
                let id = &message.message_id;
                if id.is_empty() || sent.insert(id, (shard, t, message)).is_some() {
                    breaches.push(format!(
                        "forward {key} has empty or repeated message id {id}"
                    ));
                }
            }
            Some(Kind::Message(m))
                if actor.key.starts_with('t')
                    || m.sender.as_ref().is_some_and(|a| a.key.starts_with('s')) =>
            {
                if !committed || m.source() != pb::MessageSource::Actor {
                    breaches.push(format!("{} is not a committed actor message", m.message_id));
                }
                received.push((shard, t, m));
            }
            _ => {}
        }
    }
    let mut crossed = false;
    for (shard, t, m) in received {
        let id = &m.message_id;
        let Some((from, sender, message)) = sent.remove(id) else {
            breaches.push(format!("unexpected or repeated delivery {id}"));
            continue;
        };
        crossed |= from != shard;
        let root = sender.causal_key.as_ref().map(|k| &k.root);
        if t.actor != message.to
            || m.sender != sender.actor
            || root.is_none_or(String::is_empty)
            || t.causal_key.as_ref().map(|k| &k.root) != root
        {
            breaches.push(format!(
                "delivery {id} has the wrong sender, target or root"
            ));
        }
        if t.logical_time_ms < sender.logical_time_ms {
            breaches.push(format!(
                "delivery {id} ran at {}, before its sender at {}",
                t.logical_time_ms, sender.logical_time_ms
            ));
        }
    }
    for key in acked.keys() {
        breaches.push(format!("acknowledged forward {key} missing"));
    }
    for id in sent.keys() {
        breaches.push(format!("delivery {id} missing"));
    }
    if !crossed {
        breaches.push("no forward crossed shards".into());
    }
}

#[test]
fn planted_lost_and_repeated_deliveries_with_unchanged_counters() {
    let src = ActorRef::parse("counter/s0").unwrap().to_pb();
    let dst = ActorRef::parse("counter/t0").unwrap().to_pb();
    let acked = ["a", "b"].map(|id| (id.to_owned(), (src.key.clone(), dst.key.clone())));
    let [(a, first), (b, second)] = ["a", "b"].map(|id| {
        let message = pb::OutboundMessage {
            message_id: id.into(),
            to: Some(dst.clone()),
            ..Default::default()
        };
        let received = pb::TurnRecord {
            actor: Some(dst.clone()),
            input: Some(kronik_store::db::message_input(
                pb::MessageSource::Actor,
                &src,
                &message,
                0,
                "",
            )),
            causal_key: Some(kronik_core::causal::root(id.into())),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let sent = pb::TurnRecord {
            actor: Some(src.clone()),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Http(pb::HttpInput {
                    method: "POST".into(),
                    idempotency_key: id.into(),
                    ..Default::default()
                })),
            }),
            messages: vec![message],
            ..received.clone()
        };
        (sent, received)
    });
    let check = |last: &pb::TurnRecord| {
        let mut breaches = Vec::new();
        check_forwards(
            BTreeMap::from(acked.clone()),
            [(1, &first), (1, last), (0, &a), (0, &b)].into_iter(),
            &mut breaches,
        );
        breaches
    };
    assert!(check(&second).is_empty());
    let breaches = check(&first);
    assert!(breaches.iter().any(|b| b.contains("repeated delivery a")));
    assert!(breaches.iter().any(|b| b.contains("delivery b missing")));
}

fn start_world(seed: u64, calls: Option<calls::Scenario>) -> (Executor, Arc<World>) {
    let exec = Executor::new(seed);
    let handle = exec.handle();
    let clock = Arc::new(SimClock {
        exec: handle.clone(),
        wall_base_ms: 1_700_000_000_000,
        wall_offset_ms: Arc::new(AtomicI64::new(0)),
    });
    let w = Arc::new(World {
        seed,
        calls,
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
                            keystore: Arc::default(),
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
        acked: Mutex::new(BTreeMap::new()),
        vault: tempfile::tempdir().unwrap(),
        bao: SimBao::new(clock, SimRng::new(seed, b"bao")),
        values: Mutex::new(Vec::new()),
        macs: Mutex::new(Vec::new()),
        noted: AtomicU64::new(0),
        breaches: Mutex::new(Vec::new()),
        events: Mutex::new(Vec::new()),
        quiet: AtomicBool::new(false),
        clients_done: AtomicU64::new(0),
        done: AtomicBool::new(false),
    });
    w.seats.lock().unwrap()[&0]
        .disk
        .lock()
        .unwrap()
        .install(std::path::Path::new(TOKEN_FILE), bao::TOKEN.as_bytes());
    for s in 0..SHARDS {
        w.start(s);
    }
    (exec, w)
}

/// Returns how many HMACs the shards above 0 made with the first secret, and
/// how many scrubbed messages the run had.
fn run_seed(seed: u64) -> (usize, usize) {
    let (exec, w) = start_world(seed, None);
    let handle = exec.handle();
    for c in 0..CLIENTS {
        handle.spawn(OUTSIDE, "client", Box::pin(client(w.clone(), c)));
    }
    handle.spawn(OUTSIDE, "secrets", Box::pin(secret_client(w.clone())));
    handle.spawn(OUTSIDE, "subjects", Box::pin(subject_client(w.clone())));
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
    let acked = std::mem::take(&mut *w.acked.lock().unwrap());
    let count = acked.len();
    let turns = logs.iter().flat_map(|(&s, log)| {
        log.iter()
            .filter_map(move |(_, r)| r.turn().map(|t| (s, t)))
    });
    check_forwards(acked, turns, &mut breaches);
    for (s, log) in &logs {
        let mut held = 0;
        let mut last = BTreeMap::new();
        for (lsn, record) in log {
            if let Some(e) = kronik_sched::copied_epoch(record) {
                held = held.max(e);
            }
            let Some((epoch, actor, t)) = turn(record) else {
                continue;
            };
            if epoch > held {
                breaches.push(format!(
                    "shard {s} lsn {lsn}: {actor}'s turn under epoch {epoch}, the log holds {held}"
                ));
            }
            if let Some(before) = last.insert(actor, t)
                && t < before
            {
                breaches.push(format!(
                    "shard {s} lsn {lsn}: {actor}'s logical time went back from {before} to {t}"
                ));
            }
        }
    }
    let (used, linked, scrubbed) = check_secrets(&w, &logs, &mut breaches);
    let (erasures, sealed) = check_privacy(&w, &logs, &mut breaches);
    assert!(
        breaches.is_empty(),
        "seed {seed}: {breaches:#?}\n{}",
        story()
    );
    assert!(
        linked > 0,
        "seed {seed}: no HMAC with the linked secret above shard 0\n{}",
        story()
    );
    let noted = w.noted.load(Ordering::Relaxed);
    assert!(
        erasures > 0 && sealed > 20 && noted > 20,
        "seed {seed}: {erasures} erasures, {sealed} sealed values above shard 0, {noted} notes\n{}",
        story()
    );
    let barrier = w.barrier.load(Ordering::Acquire);
    assert!(
        count > 50,
        "seed {seed}: only {count} forwards acknowledged\n{}",
        story()
    );
    let deaths = story().matches("dies").count();
    println!(
        "seed {seed}: {count} forwards, {used} and {linked} HMACs above shard 0, {scrubbed} scrubbed messages, \
         {erasures} erasures, {sealed} sealed values above shard 0 of {noted} notes, barrier at epoch {barrier}, log entries {:?}, {deaths} deaths in the last events",
        logs.values().map(Vec::len).collect::<Vec<_>>()
    );
    (used, scrubbed)
}

/// The uses of the first secret are counted over the range, not per seed: the
/// operator deletes it too, and a seed can have no request that uses it while
/// it is there.
#[test]
fn messages_between_shards_arrive_once_and_epochs_switch_together() {
    let seeds = sim_seeds(SEEDS);
    let one = seeds.end - seeds.start == 1;
    let (used, scrubbed) = seeds
        .map(run_seed)
        .fold((0, 0), |(u, s), (su, ss)| (u + su, s + ss));
    assert!(
        used > 0 || one,
        "no HMAC with the first secret above shard 0"
    );
    assert!(
        scrubbed > 0 || one,
        "no counter sent the first secret on to another shard"
    );
}
