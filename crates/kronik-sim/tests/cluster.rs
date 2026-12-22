//! Three Raft replicas of a group (kronik-cluster, M16) on simulated disks
//! and a simulated network: members crash with their unsynced writes lost,
//! kept or torn, fsyncs fail, a member is cut off, messages are lost,
//! duplicated and reordered, and wall clocks jump. A client proposes entries
//! to whichever member leads. Each seed checks the invariants:
//!
//! - no two members lead the same term;
//! - a member's commit index never goes back while its process runs;
//! - every entry a leader acknowledged (committed at a majority) is in every
//!   replica's log at its LSN once the faults stop;
//! - the replicas' logs are identical entry by entry.
//!
//! On odd seeds retention deletes the leader's old segments, the followers
//! trim after it, and a member that was away too long installs the leader's
//! base (a snapshot's LSN): the logs are then identical from where the
//! shortest starts.
//!
//! A follower fetches before it writes an append (ADR 0170): the fetch is
//! mostly ready at once, else it fails or takes a while and then may fail,
//! and a failed fetch drops the append for the leader to send again.
//!
//! `KRONIK_SIM_SEEDS=A..B` runs a range of seeds and `KRONIK_SIM_SEED=N`
//! one; `scripts/cluster-sim.sh` splits a range across processes. A replica
//! that answers an append before its fsync, a planted bug, must fail some
//! seed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use kronik_cluster::group::{BeforeWrite, Group, GroupConfig, Outbox};
use kronik_cluster::raft::{self, Envelope, Membership, NodeId as Member, Persistent, Role};
use kronik_cluster::wire::{self, GroupId};
use kronik_core::env::{BoxFuture, Clock, Env};
use kronik_core::ids::Lsn;
use kronik_log::{LogConfig, LogReader, Mutation};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sim::bao::SimNet;
use kronik_sim::exec::{Executor, Handle, NodeId as Pid, RunEnd};
use kronik_sim::fs::{CrashModel, Disk, DiskFaults, SimFs};
use kronik_sim::{SimClock, SimEntropy, SimProcs, SimRng, SimSpawner, sim_seeds};

const SEEDS: u64 = 16;
const MEMBERS: Member = 3;
/// How long the faults go on, in virtual time.
const FAULTS: Duration = Duration::from_secs(60);
const CLIENT: Pid = 1;
const LOSS: f64 = 0.02;
const DUPLICATE: f64 = 0.01;
const FSYNC_ERROR: f64 = 0.0005;
const FETCH_ERROR: f64 = 0.05;
const SLOW_FETCH: f64 = 0.1;
const SLOW_FETCH_ERROR: f64 = 0.3;

/// One member: its disk and wall clock survive its processes.
struct Seat {
    disk: Arc<Mutex<Disk>>,
    wall_offset: Arc<AtomicI64>,
    /// The process that runs it now, if it runs.
    pid: Option<Pid>,
    group: Option<Group>,
}

struct World {
    seed: u64,
    /// The planted bug the replicas' logs run with, if any.
    mutation: Option<Mutation>,
    handle: Handle,
    rng: SimRng,
    seats: Mutex<BTreeMap<Member, Seat>>,
    next_pid: Mutex<Pid>,
    /// Members cut off from all others.
    isolated: Mutex<BTreeSet<Member>>,
    /// Invariant breaches, reported at the end.
    breaches: Mutex<Vec<String>>,
    leaders: Mutex<BTreeMap<u64, Member>>,
    acked: Mutex<BTreeMap<Lsn, String>>,
    /// The client stops proposing, and says when it has.
    quiet: AtomicBool,
    client_idle: AtomicBool,
    done: AtomicBool,
    events: Mutex<Vec<String>>,
    /// Fetches that failed, so that their appends were dropped.
    failed_fetches: AtomicU64,
}

struct Port {
    world: Arc<World>,
    me: Member,
}

impl Outbox for Port {
    fn send(&self, _group: GroupId, mut env: Envelope, entries: Bytes) {
        env.from = self.me;
        let w = &self.world;
        if w.cut(env.from, env.to) || w.rng.chance(LOSS) {
            return;
        }
        let copies = if w.rng.chance(DUPLICATE) { 2 } else { 1 };
        let Some(pid) = w.pid(env.to) else {
            return;
        };
        for _ in 0..copies {
            let delay = w
                .rng
                .duration(Duration::from_millis(1), Duration::from_millis(25));
            let sleep = w.handle.sleep(delay);
            let world = w.clone();
            let env = env.clone();
            let entries = entries.clone();
            // On the receiver's process: what is in flight to a process that
            // dies is gone with it.
            w.handle.spawn(
                pid,
                "net",
                Box::pin(async move {
                    sleep.await;
                    if world.cut(env.from, env.to) {
                        return;
                    }
                    if let Some(g) = world.group(env.to) {
                        g.deliver(env, entries);
                    }
                }),
            );
        }
    }

    // The simulated groups never replace a segment.
    fn recall(&self, _group: GroupId, _first: Lsn, _last: Lsn) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    // Nor transfer their leadership.
    fn withdraw_timeout_now(&self, _group: GroupId) {}
}

impl World {
    fn cut(&self, a: Member, b: Member) -> bool {
        let iso = self.isolated.lock().unwrap();
        iso.contains(&a) || iso.contains(&b)
    }

    fn pid(&self, m: Member) -> Option<Pid> {
        self.seats.lock().unwrap().get(&m).and_then(|s| s.pid)
    }

    fn group(&self, m: Member) -> Option<Group> {
        self.seats
            .lock()
            .unwrap()
            .get(&m)
            .and_then(|s| s.group.clone())
    }

    fn breach(&self, msg: String) {
        self.breaches.lock().unwrap().push(msg);
    }

    fn event(&self, msg: String) {
        let now = self.handle.now().as_millis();
        self.events.lock().unwrap().push(format!("{now} ms: {msg}"));
    }

    fn env(&self, m: Member, pid: Pid) -> Env {
        let seats = self.seats.lock().unwrap();
        let seat = &seats[&m];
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

    /// Starts a process for member `m` on its disk: it opens the group
    /// (after writing the initial configuration on first start) and ticks it.
    fn start(self: &Arc<Self>, m: Member, first: bool) {
        let pid = {
            let mut next = self.next_pid.lock().unwrap();
            *next += 1;
            *next
        };
        self.seats.lock().unwrap().get_mut(&m).unwrap().pid = Some(pid);
        let env = self.env(m, pid);
        let world = self.clone();
        self.event(format!("member {m} starts as process {pid}"));
        self.handle.spawn(
            pid,
            "member",
            Box::pin(async move {
                let state = PathBuf::from("/member/raft.state");
                if first {
                    if let Err(e) = env.fs.create_dir_all(PathBuf::from("/member")).await {
                        world.event(format!("member {m}: making its directory failed: {e}"));
                        return;
                    }
                    let p = Persistent {
                        configs: vec![(0, Membership::voters(1..=MEMBERS))],
                        ..Persistent::default()
                    };
                    if let Err(e) = wire::save_state(&env, &state, &p).await {
                        world.event(format!("member {m}: writing its first state failed: {e}"));
                        return;
                    }
                }
                let mut log = LogConfig::new(PathBuf::from("/member/log"), "main");
                log.group_commit_window = Duration::ZERO;
                log.mutation = world.mutation;
                log.segment_max_bytes = if world.retains() { 1024 } else { 64 * 1024 };
                let mut rc = raft::Config::new(m, world.rng.u64());
                rc.election_ticks = 10;
                let opened = Group::open(
                    &env,
                    GroupConfig {
                        id: 0,
                        log,
                        state,
                        raft: rc,
                        committed: 0,
                        deliver_from: None,
                        before_write: Some(world.fetch()),
                        follower_log: None,
                        cache_bytes: kronik_cluster::group::CACHE_BYTES,
                    },
                    Arc::new(Port {
                        world: world.clone(),
                        me: m,
                    }),
                )
                .await;
                let group = match opened {
                    Ok(g) => g,
                    Err(e) => {
                        // A failed fsync while opening: the service manager
                        // starts it again.
                        world.event(format!("member {m} failed to open: {e}"));
                        world.seats.lock().unwrap().get_mut(&m).unwrap().pid = None;
                        return;
                    }
                };
                world.seats.lock().unwrap().get_mut(&m).unwrap().group = Some(group.clone());
                if world.retains() {
                    let w = world.clone();
                    world.handle.spawn(
                        pid,
                        "retention",
                        Box::pin(async move { retention(w, m).await }),
                    );
                }
                let mut commit = 0;
                loop {
                    env.clock.sleep(Duration::from_millis(10)).await;
                    group.tick();
                    let s = group.status();
                    if s.commit < commit {
                        world.breach(format!(
                            "member {m}: commit went back from {commit} to {}",
                            s.commit
                        ));
                    }
                    commit = s.commit;
                    if s.role == Some(Role::Leader) {
                        let mut leaders = world.leaders.lock().unwrap();
                        let first = *leaders.entry(s.term).or_insert(m);
                        if first != m {
                            world.breach(format!(
                                "term {}: members {first} and {m} both lead",
                                s.term
                            ));
                        }
                    }
                }
            }),
        );
    }

    /// The process of `m` dies. With `power`, the disk loses, keeps or
    /// tears what was not fsynced; without it, the page cache survives.
    fn kill(&self, m: Member, power: bool) {
        let pid = {
            let mut seats = self.seats.lock().unwrap();
            let seat = seats.get_mut(&m).unwrap();
            seat.group = None;
            seat.pid.take()
        };
        if let Some(pid) = pid {
            self.handle.kill_node(pid);
        }
        if power {
            let disk = self.seats.lock().unwrap()[&m].disk.clone();
            disk.lock().unwrap().crash(
                CrashModel::PrefixTorn,
                &SimRng::new(self.rng.u64(), b"power"),
            );
        }
        self.event(format!("member {m} dies (power loss: {power})"));
    }

    fn retains(&self) -> bool {
        self.seed % 2 == 1
    }

    /// A follower's fetch before it writes an append with entries.
    fn fetch(self: &Arc<Self>) -> BeforeWrite {
        let w = self.clone();
        Arc::new(move |_from, _entries| {
            let fail = |w: &World| {
                w.failed_fetches.fetch_add(1, Ordering::Relaxed);
                Err("the fetch failed".to_owned())
            };
            if w.rng.chance(FETCH_ERROR) {
                let r = fail(&w);
                return Box::pin(async move { r });
            }
            if !w.rng.chance(SLOW_FETCH) {
                return Box::pin(async { Ok(()) });
            }
            let sleep = w.handle.sleep(
                w.rng
                    .duration(Duration::from_millis(1), Duration::from_millis(400)),
            );
            let fails = w.rng.chance(SLOW_FETCH_ERROR);
            let w = w.clone();
            Box::pin(async move {
                sleep.await;
                if fails { fail(&w) } else { Ok(()) }
            })
        })
    }

    fn leader(&self) -> Option<(Member, Group)> {
        let seats = self.seats.lock().unwrap();
        seats.iter().find_map(|(m, s)| {
            let g = s.group.as_ref()?;
            let st = g.status();
            (st.role == Some(Role::Leader) && st.ready && st.fatal.is_none())
                .then(|| (*m, g.clone()))
        })
    }
}

async fn within<T>(h: &Handle, d: Duration, f: impl std::future::Future<Output = T>) -> Option<T> {
    let sleep = h.sleep(d);
    tokio::select! {
        biased;
        v = f => Some(v),
        () = sleep => None,
    }
}

/// Retention on member `m`: a leader keeps its last entries only; a follower
/// trims after the leader it can reach, or takes its base when that is past
/// what it has.
async fn retention(w: Arc<World>, m: Member) {
    loop {
        let nap = w
            .rng
            .duration(Duration::from_millis(100), Duration::from_millis(600));
        w.handle.sleep(nap).await;
        let (Some(me), Some((l, leader))) = (w.group(m), w.leader()) else {
            continue;
        };
        let first = leader.commit().saturating_sub(30).max(1);
        if l == m {
            let _ = me.trim(first).await;
            continue;
        }
        // The leader's answer to a follower's request, at the follower.
        let Ok(base) = leader.trim(0).await else {
            continue;
        };
        if w.cut(l, m) {
            continue;
        }
        if me.commit() >= base.index {
            let _ = me.trim(base.index + 1).await;
        } else if let Ok(true) = me.install(base.clone()).await {
            w.event(format!("member {m} installed the base {}", base.index));
        }
    }
}

/// The client: proposes numbered entries to the leader it finds.
async fn client(w: Arc<World>) {
    let mut n = 0u64;
    while !w.quiet.load(Ordering::Relaxed) {
        if let Some((_, g)) = w.leader() {
            n += 1;
            let text = format!("w{n}");
            let record = Record::Policy(pb::Policy {
                epoch: 1,
                rules_toml: text.clone(),
                ..Default::default()
            });
            if let Some(Ok(lsn)) =
                within(&w.handle, Duration::from_secs(2), g.propose(record)).await
                && let Some(before) = w.acked.lock().unwrap().insert(lsn, text.clone())
            {
                w.breach(format!("lsn {lsn} acknowledged twice: {before} and {text}"));
            }
        }
        w.handle.sleep(Duration::from_millis(15)).await;
    }
    w.client_idle.store(true, Ordering::Relaxed);
}

/// The faults, then a calm in which every member runs and is connected.
async fn chaos(w: Arc<World>) {
    let mut down: BTreeMap<Member, Duration> = BTreeMap::new();
    let mut healed_at = Duration::ZERO;
    while w.handle.now() < FAULTS {
        w.handle
            .sleep(
                w.rng
                    .duration(Duration::from_millis(200), Duration::from_millis(900)),
            )
            .await;
        let now = w.handle.now();
        // The service manager: a member whose process stopped (a failed
        // fsync is fatal) or whose downtime ended starts again.
        for m in 1..=MEMBERS {
            let fatal = w.group(m).and_then(|g| g.status().fatal);
            if let Some(why) = fatal {
                w.event(format!("member {m} stopped: {why}"));
                w.kill(m, false);
                down.insert(m, now + Duration::from_millis(500));
            }
            if w.pid(m).is_none() && down.get(&m).is_none_or(|t| *t <= now) {
                down.remove(&m);
                w.start(m, false);
            }
        }
        if now >= healed_at && !w.isolated.lock().unwrap().is_empty() {
            w.isolated.lock().unwrap().clear();
            w.event("the network heals".into());
        }
        let m = 1 + w.rng.below(MEMBERS);
        match w.rng.below(10) {
            0 | 1 if down.len() < 2 => {
                let power = w.rng.chance(0.6);
                w.kill(m, power);
                down.insert(
                    m,
                    now + w
                        .rng
                        .duration(Duration::from_millis(100), Duration::from_secs(4)),
                );
            }
            2 | 3 if w.isolated.lock().unwrap().is_empty() => {
                w.isolated.lock().unwrap().insert(m);
                healed_at = now
                    + w.rng
                        .duration(Duration::from_millis(300), Duration::from_secs(5));
                w.event(format!("member {m} is cut off"));
            }
            4 => {
                let jump = w.rng.below(30_000) as i64;
                let back = w.rng.chance(0.7);
                let seats = w.seats.lock().unwrap();
                seats[&m]
                    .wall_offset
                    .fetch_add(if back { -jump } else { jump }, Ordering::Relaxed);
                drop(seats);
                w.event(format!(
                    "member {m}'s wall clock jumps {} {jump} ms",
                    if back { "back" } else { "forward" }
                ));
            }
            _ => {}
        }
    }
    // The calm: everything runs, nothing is cut, and once the client has
    // stopped, the replicas must agree.
    w.isolated.lock().unwrap().clear();
    w.quiet.store(true, Ordering::Relaxed);
    w.event("the faults stop".into());
    while !w.client_idle.load(Ordering::Relaxed) {
        w.handle.sleep(Duration::from_millis(50)).await;
    }
    let calm = w.handle.now();
    loop {
        for m in 1..=MEMBERS {
            if w.group(m).and_then(|g| g.status().fatal).is_some() {
                w.kill(m, false);
            }
            if w.pid(m).is_none() {
                w.start(m, false);
            }
        }
        let statuses: Vec<_> = (1..=MEMBERS)
            .filter_map(|m| w.group(m).map(|g| g.status()))
            .collect();
        let top = w
            .acked
            .lock()
            .unwrap()
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0);
        let settled = statuses.len() == MEMBERS as usize
            && statuses.iter().any(|s| s.ready)
            && statuses
                .iter()
                .all(|s| s.commit == statuses[0].commit && s.last == s.commit && s.commit >= top);
        if settled {
            break;
        }
        if w.handle.now() > calm + Duration::from_secs(60) {
            w.breach(format!(
                "no agreement 60 s after the faults stopped: {statuses:?}"
            ));
            break;
        }
        w.handle.sleep(Duration::from_millis(100)).await;
    }
    w.done.store(true, Ordering::Relaxed);
}

#[derive(Debug, PartialEq)]
enum AckFailure {
    TooFew(usize),
    Lost {
        lsn: Lsn,
        expected: String,
        recovered: Option<Box<Record>>,
    },
}

fn check_acknowledgements(
    acked: &BTreeMap<Lsn, String>,
    log: &[(Lsn, Record)],
    retains: bool,
) -> Result<(), AckFailure> {
    let minimum = if retains { 6 } else { 21 };
    if acked.len() < minimum {
        return Err(AckFailure::TooFew(acked.len()));
    }
    for (&lsn, expected) in acked {
        let recovered = log
            .binary_search_by_key(&lsn, |(l, _)| *l)
            .ok()
            .map(|i| &log[i].1);
        if !matches!(recovered, Some(Record::Policy(p)) if &p.rules_toml == expected) {
            return Err(AckFailure::Lost {
                lsn,
                expected: expected.clone(),
                recovered: recovered.cloned().map(Box::new),
            });
        }
    }
    Ok(())
}

/// Runs one seed; returns its installs and failed fetches.
fn run_seed(seed: u64, mutation: Option<Mutation>) -> Result<(usize, u64), AckFailure> {
    let exec = Executor::new(seed);
    let handle = exec.handle();
    let world = Arc::new(World {
        seed,
        mutation,
        handle: handle.clone(),
        rng: SimRng::new(seed, b"cluster"),
        seats: Mutex::new(
            (1..=MEMBERS)
                .map(|m| {
                    (
                        m,
                        Seat {
                            disk: Arc::new(Mutex::new(Disk::default())),
                            wall_offset: Arc::new(AtomicI64::new(0)),
                            pid: None,
                            group: None,
                        },
                    )
                })
                .collect(),
        ),
        next_pid: Mutex::new(CLIENT),
        isolated: Mutex::new(BTreeSet::new()),
        breaches: Mutex::new(Vec::new()),
        leaders: Mutex::new(BTreeMap::new()),
        acked: Mutex::new(BTreeMap::new()),
        quiet: AtomicBool::new(false),
        client_idle: AtomicBool::new(false),
        done: AtomicBool::new(false),
        events: Mutex::new(Vec::new()),
        failed_fetches: AtomicU64::new(0),
    });
    for m in 1..=MEMBERS {
        world.start(m, true);
    }
    handle.spawn(CLIENT, "client", Box::pin(client(world.clone())));
    handle.spawn(CLIENT, "chaos", Box::pin(chaos(world.clone())));
    let w = world.clone();
    let end = exec.run(400_000_000, move || w.done.load(Ordering::Relaxed));
    let story = || world.events.lock().unwrap().join("\n");
    assert_eq!(
        end,
        RunEnd::Stopped,
        "seed {seed}: the run did not end\n{}",
        story()
    );

    // Every replica's log, read by a process of its own on its disk.
    let mut logs = BTreeMap::new();
    for m in 1..=MEMBERS {
        world.kill(m, false);
        let pid = {
            let mut next = world.next_pid.lock().unwrap();
            *next += 1;
            *next
        };
        let env = world.env(m, pid);
        let out = Arc::new(Mutex::new(None));
        let o = out.clone();
        handle.spawn(
            pid,
            "read",
            Box::pin(async move {
                let mut entries = Vec::new();
                let r = LogReader::new(env, PathBuf::from("/member/log"), "main")
                    .read(1, Lsn::MAX, |c| {
                        entries.push((c.lsn, c.record));
                        Ok(())
                    })
                    .await;
                *o.lock().unwrap() = Some(r.map(|()| entries));
            }),
        );
        let o = out.clone();
        exec.run(50_000_000, move || o.lock().unwrap().is_some());
        let entries = out.lock().unwrap().take().unwrap();
        logs.insert(
            m,
            entries.unwrap_or_else(|e| panic!("seed {seed}: member {m}: {e}")),
        );
    }
    let breaches = world.breaches.lock().unwrap().clone();
    assert!(
        breaches.is_empty(),
        "seed {seed}: {breaches:#?}\n{}",
        story()
    );
    if world.retains() {
        let from = logs.values().filter_map(|l| l.first()).map(|(lsn, _)| *lsn);
        let from = from.max().unwrap_or(1);
        assert!(from > 1, "seed {seed}: retention deleted nothing");
        for log in logs.values_mut() {
            log.retain(|(lsn, _)| *lsn >= from);
        }
        world.acked.lock().unwrap().retain(|lsn, _| *lsn >= from);
    }
    let first = &logs[&1];
    for (m, log) in &logs {
        if log != first {
            let at = log
                .iter()
                .zip(first.iter())
                .position(|(a, b)| a != b)
                .unwrap_or(log.len().min(first.len()));
            panic!(
                "seed {seed}: member {m}'s log differs from member 1's at entry {at} \
                 (lengths {} and {}): {:?} against {:?}\n{}",
                log.len(),
                first.len(),
                log.get(at),
                first.get(at),
                story()
            );
        }
    }
    let acked = world.acked.lock().unwrap();
    check_acknowledgements(&acked, first, world.retains()).inspect_err(|_| {
        if mutation.is_none() {
            eprintln!("{}", story());
        }
    })?;
    let crashes = story().matches("dies").count();
    let installs = story().matches("installed the base").count();
    let failed = world.failed_fetches.load(Ordering::Relaxed);
    println!(
        "seed {seed}: {} acknowledged, {} entries, {} terms, {crashes} deaths, {installs} installs, \
         {failed} failed fetches",
        acked.len(),
        first.len(),
        world.leaders.lock().unwrap().len(),
    );
    Ok((installs, failed))
}

#[test]
fn replicas_agree_and_keep_what_they_acknowledged_under_faults() {
    let seeds = sim_seeds(SEEDS);
    let some = seeds.end - seeds.start > 1;
    let (installs, failed) = seeds
        .map(|seed| run_seed(seed, None).unwrap_or_else(|e| panic!("seed {seed}: {e:?}")))
        .fold((0, 0), |(i, f), (si, sf)| (i + si, f + sf));
    assert!(installs > 0 || !some, "no member installed a snapshot");
    assert!(failed > 0 || !some, "no fetch failed");
}

#[test]
fn too_few_acknowledgements_do_not_prove_loss() {
    for (retains, count) in [(true, 5), (false, 20)] {
        let acked = (1..=count).map(|n| (n, format!("w{n}"))).collect();
        assert_eq!(
            check_acknowledgements(&acked, &[], retains),
            Err(AckFailure::TooFew(acked.len()))
        );
    }
}

#[test]
fn lost_acknowledgement_identifies_the_recovered_entry() {
    let acked = (10..=15).map(|n| (n, format!("w{n}"))).collect();
    let mut log: Vec<_> = (10..=15)
        .map(|n| {
            let record = Record::Policy(pb::Policy {
                rules_toml: format!("w{n}"),
                ..Default::default()
            });
            (n, record)
        })
        .collect();
    assert_eq!(check_acknowledgements(&acked, &log, true), Ok(()));
    log[2].1 = log[3].1.clone();
    assert_eq!(
        check_acknowledgements(&acked, &log, true),
        Err(AckFailure::Lost {
            lsn: 12,
            expected: "w12".into(),
            recovered: Some(Box::new(log[2].1.clone())),
        })
    );
    log.remove(2);
    assert_eq!(
        check_acknowledgements(&acked, &log, true),
        Err(AckFailure::Lost {
            lsn: 12,
            expected: "w12".into(),
            recovered: None,
        })
    );
}

/// The planted bug: every replica answers an append before its fsync, so a
/// power loss can take an entry that a majority acknowledged. The check of
/// acknowledged entries must report it for some seed.
#[test]
fn planted_a_replica_that_answers_before_its_fsync_loses_an_acknowledged_entry() {
    for seed in 0..SEEDS {
        match run_seed(seed, Some(Mutation::AckBeforeFsync)) {
            Ok(_) => continue,
            Err(AckFailure::TooFew(n)) => panic!("seed {seed}: only {n} entries acknowledged"),
            Err(AckFailure::Lost {
                lsn,
                expected,
                recovered,
            }) => {
                println!(
                    "seed {seed}: acknowledged {expected} at lsn {lsn}, recovered {recovered:?}"
                );
                return;
            }
        }
    }
    panic!("no seed of 0..{SEEDS} caught the planted bug");
}
