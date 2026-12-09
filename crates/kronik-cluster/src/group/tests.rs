// Three replicas in one process on real files, over an in-memory network
// that tests can cut. Ticks come from a tokio task.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kronik_log::{Committed, Log, LogReader};

use super::*;

#[derive(Default)]
struct Net {
    groups: StdMutex<BTreeMap<NodeId, Group>>,
    cut: StdMutex<BTreeSet<NodeId>>,
    /// Messages whose `POST /raft` frame was over the body limit.
    refused: AtomicU64,
    /// No replica ticks while this is set.
    still: AtomicBool,
}

struct Port {
    net: Arc<Net>,
    me: NodeId,
}

impl Outbox for Port {
    fn send(&self, group: GroupId, mut env: Envelope, entries: Bytes) {
        let cut = self.net.cut.lock().unwrap();
        if cut.contains(&self.me) || cut.contains(&env.to) {
            return;
        }
        // The receiver refuses a frame over its limit, as the transport's.
        let frame = wire::Frame {
            version: wire::FRAME_VERSION,
            messages: vec![wire::encode(group, &env, entries.clone())],
        };
        if prost::Message::encoded_len(&frame) > wire::RAFT_MAX_BODY {
            self.net.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        env.from = self.me;
        if let Some(g) = self.net.groups.lock().unwrap().get(&env.to) {
            g.deliver(env, entries);
        }
    }
}

struct Cluster {
    env: Env,
    net: Arc<Net>,
    dirs: Vec<tempfile::TempDir>,
}

fn policy(n: u32) -> Record {
    Record::Policy(pb::Policy {
        rules_toml: format!("rule {n}"),
        ..Default::default()
    })
}

fn log_cfg(dir: &std::path::Path) -> LogConfig {
    let mut c = LogConfig::new(dir.join("log"), "main");
    c.group_commit_window = Duration::ZERO;
    c.segment_max_bytes = 400;
    c
}

async fn open(
    env: &Env,
    net: &Arc<Net>,
    dir: &std::path::Path,
    id: NodeId,
    deliver_from: Lsn,
    before_write: Option<BeforeWrite>,
) -> Group {
    open_cached(env, net, dir, id, deliver_from, before_write, CACHE_BYTES).await
}

/// [`open`], keeping `cache_bytes` of recent entries in memory.
async fn open_cached(
    env: &Env,
    net: &Arc<Net>,
    dir: &std::path::Path,
    id: NodeId,
    deliver_from: Lsn,
    before_write: Option<BeforeWrite>,
    cache_bytes: usize,
) -> Group {
    let mut raft = raft::Config::new(id, 42);
    raft.election_ticks = 10;
    Group::open(
        env,
        GroupConfig {
            id: 0,
            log: log_cfg(dir),
            state: dir.join("raft.state"),
            raft,
            committed: 0,
            deliver_from: Some(deliver_from),
            before_write,
            cache_bytes,
        },
        Arc::new(Port {
            net: net.clone(),
            me: id,
        }),
    )
    .await
    .unwrap()
}

impl Cluster {
    async fn start(n: u64) -> Cluster {
        Cluster::start_with(n, |_| None).await
    }

    /// Replica `id` runs `before_write(id)` before it writes an append.
    async fn start_with(n: u64, before_write: impl Fn(NodeId) -> Option<BeforeWrite>) -> Cluster {
        Cluster::start_cached(n, CACHE_BYTES, before_write).await
    }

    /// [`Cluster::start_with`], each replica keeping `cache_bytes` of recent
    /// entries in memory.
    async fn start_cached(
        n: u64,
        cache_bytes: usize,
        before_write: impl Fn(NodeId) -> Option<BeforeWrite>,
    ) -> Cluster {
        let env = Env::real(tokio::runtime::Handle::current());
        let net = Arc::new(Net::default());
        let mut dirs = Vec::new();
        for id in 1..=n {
            let dir = tempfile::tempdir().unwrap();
            let p = Persistent {
                configs: vec![(0, Membership::voters(1..=n))],
                ..Persistent::default()
            };
            wire::save_state(&env, &dir.path().join("raft.state"), &p)
                .await
                .unwrap();
            let hook = before_write(id);
            let g = open_cached(&env, &net, dir.path(), id, 0, hook, cache_bytes).await;
            net.groups.lock().unwrap().insert(id, g);
            dirs.push(dir);
        }
        let ticking = net.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if ticking.still.load(Ordering::Relaxed) {
                    continue;
                }
                let groups: Vec<Group> = ticking.groups.lock().unwrap().values().cloned().collect();
                for g in groups {
                    g.tick();
                }
            }
        });
        Cluster { env, net, dirs }
    }

    fn group(&self, id: NodeId) -> Group {
        self.net.groups.lock().unwrap()[&id].clone()
    }

    async fn leader(&self) -> NodeId {
        for _ in 0..500 {
            let groups: Vec<(NodeId, Group)> = self
                .net
                .groups
                .lock()
                .unwrap()
                .iter()
                .map(|(id, g)| (*id, g.clone()))
                .collect();
            for (id, g) in groups {
                if g.status().ready && !self.net.cut.lock().unwrap().contains(&id) {
                    return id;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no ready leader");
    }

    async fn records(&self, id: NodeId) -> Vec<(Lsn, Record)> {
        let mut out = Vec::new();
        LogReader::new(
            self.env.clone(),
            self.dirs[(id - 1) as usize].path().join("log"),
            "main",
        )
        .read(1, Lsn::MAX, |c| {
            out.push((c.lsn, c.record));
            Ok(())
        })
        .await
        .unwrap();
        out
    }
}

async fn committed_until(g: &Group, lsn: Lsn) {
    tokio::time::timeout(Duration::from_secs(10), g.wait_for(|s| s.commit >= lsn))
        .await
        .expect("commit in time");
}

fn within<F: std::future::Future>(f: F) -> tokio::time::Timeout<F> {
    tokio::time::timeout(Duration::from_secs(30), f)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_replicas_elect_commit_and_deliver_in_order() {
    within(elect_commit_deliver()).await.expect("in time");
}

async fn elect_commit_deliver() {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let lsn = c.group(leader).propose(policy(1)).await.unwrap();
    assert_eq!(lsn, 2, "the leader's term entry is 1");
    let member = Record::ClusterMeta(pb::ClusterMeta {
        change: Some(pb::cluster_meta::Change::Member(pb::ClusterMember {
            node: 4,
            address: "a".into(),
            ..Default::default()
        })),
    });
    let lsn = c.group(leader).propose(member.clone()).await.unwrap();
    assert_eq!(lsn, 3);
    // Cluster and configuration records are delivered, in order.
    for id in 1..=3 {
        committed_until(&c.group(id), lsn).await;
        let (l1, r1) = c.group(id).next_committed().await;
        assert!(matches!(r1, Record::ClusterTerm(_)) && l1 == 1);
        let (l2, r2) = c.group(id).next_committed().await;
        assert_eq!((l2, &r2), (2, &policy(1)));
        let (l3, r3) = c.group(id).next_committed().await;
        assert_eq!((l3, &r3), (3, &member));
    }
    // A follower refuses its own proposals.
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    assert!(c.group(follower).propose(policy(2)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nodes_writer_commits_at_a_majority_and_stops_with_its_leadership() {
    within(writer_commits_and_stops()).await.expect("in time");
}

async fn writer_commits_and_stops() {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let g = c.group(leader);
    let append: AppendFn = Arc::new(|_| Box::pin(async { Err("unused".to_owned()) }));
    let replicated = g.attach_writer(append).await.unwrap();
    let mut cfg = log_cfg(c.dirs[(leader - 1) as usize].path());
    cfg.replication = Some(replicated);
    let (tx, mut applied) = mpsc::unbounded_channel::<Committed>();
    let (ftx, frx) = oneshot::channel();
    let (log, opened) = Log::open(&c.env, cfg, tx, ftx).await.unwrap();
    assert_eq!(opened.next_lsn, 2);
    for n in 1..=20 {
        let lsn = log.append(policy(n)).await.unwrap();
        assert_eq!(lsn, 1 + u64::from(n));
        assert_eq!(applied.recv().await.unwrap().lsn, lsn);
    }
    // A membership change through the writer: a learner that never answers
    // does not stop commits.
    let lsn = log
        .append(Record::ClusterConfig(pb::ClusterConfig {
            voters: vec![1, 2, 3],
            learners: vec![9],
        }))
        .await
        .unwrap();
    assert_eq!(g.status().membership.learners, [9].into());
    log.append(policy(99)).await.unwrap();
    for id in 1..=3 {
        committed_until(&c.group(id), lsn + 1).await;
    }
    let want = c.records(leader).await;
    assert_eq!(want.len(), 23);
    for id in (1..=3).filter(|id| *id != leader) {
        assert_eq!(c.records(id).await, want, "replica {id}");
    }

    // Cut the leader off: check-quorum deposes it, its writer fails what it
    // holds and stops.
    c.net.cut.lock().unwrap().insert(leader);
    let held = tokio::spawn({
        let log = log.clone();
        async move { log.append(policy(1000)).await }
    });
    let msg = tokio::time::timeout(Duration::from_secs(10), frx)
        .await
        .expect("the writer stops")
        .unwrap();
    // By the class the group chose, not by its words (#1179): the member
    // reopens the group as a follower, and the node answers NOT_LEADER.
    assert!(msg.is_lost_leadership(), "{msg}");
    let status = g.wait_for(|s| s.fatal.is_some()).await;
    assert_eq!(status.fatal.as_ref(), Some(&msg));
    assert!(status.restartable());
    let held = held.await.unwrap().unwrap_err();
    assert!(held.stop().is_lost_leadership(), "{held}");
    // The others elect a new leader that keeps everything committed.
    let new = c.leader().await;
    assert_ne!(new, leader);
    let lsn = c.group(new).propose(policy(2000)).await.unwrap();
    assert!(lsn >= 25);
    let after = c.records(new).await;
    assert_eq!(after[..23], want[..]);
}

#[test]
fn a_new_term_under_a_nodes_writer_is_a_lost_leadership() {
    // #1179: the stop of a leader whose node's writer owns the log when it
    // starts a new term is a lost leadership on purpose. The member reopens
    // the group as a follower, and the node, whose writer stops with this
    // class (`kronik_log::Stop`), answers what it holds NOT_LEADER.
    let stop = new_term_under_a_writer();
    assert!(stop.is_lost_leadership(), "{stop}");
    let status = GroupStatus {
        fatal: Some(stop),
        ..GroupStatus::default()
    };
    assert!(status.restartable());
    let failed = GroupStatus {
        fatal: Some(Stop::Failed("leadership in the words".into())),
        ..GroupStatus::default()
    };
    assert!(!failed.restartable());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_stops_naming_a_leader_it_no_longer_hears() {
    within(follower_drops_a_silent_leader())
        .await
        .expect("in time");
}

async fn follower_drops_a_silent_leader() {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let follower = c.group((1..=3).find(|id| *id != leader).unwrap());
    follower.wait_for(|s| s.live_leader == Some(leader)).await;
    c.net.cut.lock().unwrap().insert(leader);
    let cut = std::time::Instant::now();
    follower.wait_for(|s| s.live_leader != Some(leader)).await;
    // Ten ticks of 10 ms: an election timeout, with room for a slow host.
    assert!(
        cut.elapsed() < Duration::from_secs(2),
        "{:?}",
        cut.elapsed()
    );
}

/// The rules of a policy that a follower cannot write before it fetches
/// something from the leader, as a deployment's code.
const MARK: &str = "needs a fetch";

/// The followers' fetches: each waits until `open` is closed, as a fetch
/// from a leader that does not answer.
struct Fetches {
    open: tokio::sync::Semaphore,
    waiting: StdMutex<BTreeSet<NodeId>>,
}

impl Fetches {
    fn new() -> Arc<Fetches> {
        Arc::new(Fetches {
            open: tokio::sync::Semaphore::new(0),
            waiting: StdMutex::default(),
        })
    }

    fn hook(self: &Arc<Self>, me: NodeId) -> BeforeWrite {
        let f = self.clone();
        Arc::new(move |_from, entries: Bytes| {
            let f = f.clone();
            Box::pin(async move {
                if !entries.windows(MARK.len()).any(|w| w == MARK.as_bytes()) {
                    return Ok(());
                }
                f.waiting.lock().unwrap().insert(me);
                let _ = f.open.acquire().await;
                Ok(())
            })
        })
    }

    async fn both_wait(&self) {
        while self.waiting.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn marked() -> Record {
    Record::Policy(pb::Policy {
        rules_toml: MARK.into(),
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_fetch_holds_its_append_but_not_the_group() {
    within(slow_fetch()).await.expect("in time");
}

async fn slow_fetch() {
    let f = Fetches::new();
    let c = Cluster::start_with(3, |id| Some(f.hook(id))).await;
    let leader = c.leader().await;
    let term = c.group(leader).status().term;
    let g = c.group(leader);
    let proposal = tokio::spawn(async move { g.propose(marked()).await });
    f.both_wait().await;
    // Five election timeouts: the followers go on answering the leader, so
    // check-quorum keeps it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let status = c.group(leader).status();
    assert_eq!((status.role, status.term), (Some(Role::Leader), term));
    for id in (1..=3).filter(|id| *id != leader) {
        assert_eq!(c.group(id).status().live_leader, Some(leader), "{id}");
    }
    // The fetches end: the held append is written and commits.
    f.open.close();
    let lsn = proposal.await.unwrap().unwrap();
    for id in 1..=3 {
        committed_until(&c.group(id), lsn).await;
    }
    let want = c.records(leader).await;
    assert_eq!(want.last(), Some(&(lsn, marked())));
    for id in (1..=3).filter(|id| *id != leader) {
        assert_eq!(c.records(id).await, want, "replica {id}");
    }
    assert_eq!(c.group(leader).status().term, term);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followers_fetching_from_a_leader_that_stops_answering_elect_another() {
    within(fetch_from_a_silent_leader()).await.expect("in time");
}

async fn fetch_from_a_silent_leader() {
    let f = Fetches::new();
    let c = Cluster::start_with(3, |id| Some(f.hook(id))).await;
    let leader = c.leader().await;
    let g = c.group(leader);
    tokio::spawn(async move { g.propose(marked()).await });
    f.both_wait().await;
    // The leader stops answering while both followers fetch from it, and
    // their fetches never end: the others elect a leader all the same.
    c.net.cut.lock().unwrap().insert(leader);
    let cut = std::time::Instant::now();
    let new = c.leader().await;
    assert_ne!(new, leader);
    // Ten to twenty ticks of 10 ms and a vote, with room for a slow host.
    assert!(
        cut.elapsed() < Duration::from_secs(2),
        "{:?}",
        cut.elapsed()
    );
    // The follower's abandoned fetch does not hold the new leader's appends.
    let lsn = c.group(new).propose(policy(1)).await.unwrap();
    for id in (1..=3).filter(|id| *id != leader) {
        committed_until(&c.group(id), lsn).await;
    }
}

/// While `failing` is set, every follower's fetch for a marked append fails:
/// odd tries when first polled, even tries after a yield, from the held
/// fetch's task.
fn failing_fetch(
    failing: &Arc<std::sync::atomic::AtomicBool>,
    tries: &Arc<StdMutex<BTreeMap<NodeId, u32>>>,
    me: NodeId,
) -> BeforeWrite {
    let (failing, tries) = (failing.clone(), tries.clone());
    Arc::new(move |_from, entries: Bytes| {
        if !entries.windows(MARK.len()).any(|w| w == MARK.as_bytes())
            || !failing.load(Ordering::SeqCst)
        {
            return Box::pin(async { Ok(()) });
        }
        let mut tries = tries.lock().unwrap();
        let n = tries.entry(me).or_default();
        *n += 1;
        let held = *n % 2 == 0;
        Box::pin(async move {
            if held {
                tokio::task::yield_now().await;
            }
            Err("the fetch failed".to_owned())
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_whose_fetch_fails_writes_nothing_until_a_resend_succeeds() {
    within(failed_fetch()).await.expect("in time");
}

async fn failed_fetch() {
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let tries = Arc::new(StdMutex::new(BTreeMap::new()));
    let c = Cluster::start_with(3, |id| Some(failing_fetch(&failing, &tries, id))).await;
    let leader = c.leader().await;
    let followers: Vec<NodeId> = (1..=3).filter(|id| *id != leader).collect();
    let g = c.group(leader);
    let proposal = tokio::spawn(async move { g.propose(marked()).await });
    // Both followers' fetches fail at once and from a held fetch: the
    // leader sent the append again.
    while !proposal.is_finished()
        && followers
            .iter()
            .any(|id| tries.lock().unwrap().get(id).copied().unwrap_or(0) < 2)
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let status = c.group(leader).status();
    assert!(!proposal.is_finished(), "answered without a follower");
    assert!(status.commit < status.last, "{status:?}");
    for id in &followers {
        let s = c.group(*id).status();
        assert!(s.last < status.last, "follower {id}: {s:?}");
        let records = c.records(*id).await;
        assert!(
            !records.iter().any(|(_, r)| *r == marked()),
            "follower {id} wrote the append: {records:?}"
        );
    }
    // The fetches succeed: a resend is written and commits.
    failing.store(false, Ordering::SeqCst);
    let lsn = proposal.await.unwrap().unwrap();
    for id in 1..=3 {
        committed_until(&c.group(id), lsn).await;
        assert_eq!(c.records(id).await.last(), Some(&(lsn, marked())), "{id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_away_past_retention_catches_up_from_a_snapshot() {
    within(past_retention()).await.expect("in time");
}

async fn past_retention() {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let away = (1..=3).find(|id| *id != leader).unwrap();
    let near = 6 - leader - away;
    let g = c.group(leader);
    c.net.cut.lock().unwrap().insert(away);
    for n in 1..=60 {
        g.propose(policy(n)).await.unwrap();
    }
    let commit = g.commit();
    committed_until(&c.group(near), commit).await;
    let had = c.group(away).status().last;

    // Retention: whole segments, the same on the leader and the follower,
    // and never past the commit index.
    let base = g.trim(40).await.unwrap();
    assert!((had + 5..40).contains(&base.index), "{base:?}");
    assert_eq!((base.term, &base.membership.voters), (1, &[1, 2, 3].into()));
    assert_eq!(c.group(near).trim(40).await.unwrap(), base);
    assert!(c.group(near).trim(10_000).await.unwrap().index < commit);
    assert_eq!(c.group(away).trim(40).await.unwrap().index, 0);
    let first = base.index + 1;
    assert_eq!(c.records(leader).await[0].0, first);

    // Back, the replica hears the leader and gets nothing it cannot write.
    c.net.cut.lock().unwrap().remove(&away);
    g.wait_for(|s| s.peers.iter().any(|p| p.id == away && p.needs_snapshot))
        .await;
    assert_eq!(c.group(away).status().last, had);
    // With the snapshot it goes on from the leader's log.
    assert!(c.group(away).install(base.clone()).await.unwrap());
    committed_until(&c.group(away), commit).await;
    assert_eq!(c.records(away).await, c.records(leader).await);
    g.wait_for(|s| s.peers.iter().all(|p| !p.needs_snapshot))
        .await;
    assert!(!c.group(away).install(base.clone()).await.unwrap());
    assert!(!g.install(base.clone()).await.unwrap(), "not on a leader");
    // Only what comes after the snapshot is delivered.
    let (mut seen, until) = (Vec::new(), c.group(away).delivered());
    while let Some((lsn, _)) = c.group(away).try_committed() {
        seen.push(lsn);
    }
    assert_eq!(until, commit);
    seen.retain(|lsn| *lsn > had);
    assert_eq!(seen, (first..=commit).collect::<Vec<_>>());

    // It restarts there, and votes: without the third replica, the group
    // commits with it.
    c.group(away).stop();
    c.group(away).wait_for(|s| s.fatal.is_some()).await;
    let again = open(
        &c.env,
        &c.net,
        c.dirs[(away - 1) as usize].path(),
        away,
        commit,
        None,
    )
    .await;
    assert!(again.commit() >= base.index);
    c.net.groups.lock().unwrap().insert(away, again);
    c.net.cut.lock().unwrap().insert(near);
    let lsn = g.propose(policy(1000)).await.unwrap();
    committed_until(&c.group(away), lsn).await;
}

/// A cache for the two newest of these tests' entries: a replica reads what
/// is older from its log's files.
const SMALL_CACHE: usize = 64;

/// A follower that is behind what its leader keeps in memory is served from
/// the leader's disk, also once the segment it was first served from, then
/// the active one, has gained entries and closed (#1171).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_behind_the_cache_catches_up_across_a_segment_roll() {
    within(behind_the_cache()).await.expect("in time");
}

async fn behind_the_cache() {
    let c = Cluster::start_cached(3, SMALL_CACHE, |_| None).await;
    let leader = c.leader().await;
    let behind = (1..=3).find(|id| *id != leader).unwrap();
    let g = c.group(leader);
    let log = c.dirs[(leader - 1) as usize].path().join("log");
    let cut = |on: bool| {
        let mut cut = c.net.cut.lock().unwrap();
        if on {
            cut.insert(behind);
        } else {
            cut.remove(&behind);
        }
    };
    committed_until(&c.group(behind), 1).await;

    // It misses more than the cache holds, and gets it from the leader's
    // disk: from the active segment.
    cut(true);
    let mut last = 0;
    for n in 1..=5 {
        last = g.propose(policy(n)).await.unwrap();
    }
    assert_eq!(kronik_log::segment_starts(&log).unwrap(), [1]);
    cut(false);
    committed_until(&c.group(behind), last).await;

    // Away again, while that segment gains entries and closes.
    cut(true);
    let had = last;
    let mut more = 3;
    while more > 0 {
        last = g.propose(policy(last as u32)).await.unwrap();
        if kronik_log::segment_starts(&log).unwrap().len() > 1 {
            more -= 1;
        }
    }
    let starts = kronik_log::segment_starts(&log).unwrap();
    assert!(starts.len() == 2 && starts[1] > had + 3, "{starts:?}");
    cut(false);
    committed_until(&c.group(behind), last).await;
    assert_eq!(c.records(behind).await, c.records(leader).await);
}

/// A follower behind a few mebibytes of entries and then a record of
/// `MAX_RECORD` is sent that record alone: in one append with them it is
/// over the `/raft` body limit, the receiver refuses it, and the leader
/// packs the same append again (#1413). From the leader's disk, and from
/// a cache that holds the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_max_record_behind_other_entries_replicates() {
    for cache in [SMALL_CACHE, 256 << 20] {
        within(max_record_behind_others(cache))
            .await
            .expect("in time");
    }
}

async fn max_record_behind_others(cache: usize) {
    let c = Cluster::start_cached(3, cache, |_| None).await;
    let leader = c.leader().await;
    let behind = (1..=3).find(|id| *id != leader).unwrap();
    let g = c.group(leader);
    committed_until(&c.group(behind), 1).await;

    c.net.cut.lock().unwrap().insert(behind);
    let text = |len: usize| {
        Record::Policy(pb::Policy {
            rules_toml: "x".repeat(len),
            ..Default::default()
        })
    };
    for _ in 0..16 {
        g.propose(text(128 << 10)).await.unwrap();
    }
    let max = text(kronik_log::MAX_RECORD as usize - 5);
    assert_eq!(max.encoded_len(), kronik_log::MAX_RECORD as usize);
    // Writing and reading it outlasts these tests' 100 ms election timeout,
    // and check-quorum would depose a busy leader: time stands still while
    // the record moves, and the replies drive the catch-up.
    c.net.still.store(true, Ordering::Relaxed);
    let last = g.propose(max).await.unwrap();
    committed_until(&g, last).await;
    c.net.cut.lock().unwrap().remove(&behind);
    g.tick();
    let follower = c.group(behind);
    while follower.status().persisted < last {
        assert_eq!(c.net.refused.load(Ordering::Relaxed), 0, "refused for size");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    c.net.still.store(false, Ordering::Relaxed);

    committed_until(&follower, last).await;
    assert_eq!(c.net.refused.load(Ordering::Relaxed), 0);
    assert_eq!(c.records(behind).await, c.records(leader).await);
}

/// A privacy reseal rewrites a closed segment in place. A follower that
/// asks after [`Group::segment_rewritten`] is sent the file, not the
/// envelopes the group cached (#1254).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewritten_closed_segment_is_not_served_from_the_group_cache() {
    within(rewritten_segment_is_reread())
        .await
        .expect("in time");
}

fn policy_text(records: &[(Lsn, kronik_proto::Record)]) -> Vec<(Lsn, String)> {
    records
        .iter()
        .filter_map(|(lsn, record)| match record {
            kronik_proto::Record::Policy(p) => Some((*lsn, p.rules_toml.clone())),
            _ => None,
        })
        .collect()
}

async fn rewritten_segment_is_reread() {
    // Five voters: two can miss the rewrite and the leader still commits.
    let c = Cluster::start_cached(5, CACHE_BYTES, |_| None).await;
    let leader = c.leader().await;
    let mut others = (1..=5).filter(|id| *id != leader);
    let stale = others.next().unwrap();
    let fresh = others.next().unwrap();
    let g = c.group(leader);
    let log = c.dirs[(leader - 1) as usize].path().join("log");
    committed_until(&c.group(stale), 1).await;
    committed_until(&c.group(fresh), 1).await;
    c.net.cut.lock().unwrap().insert(stale);
    c.net.cut.lock().unwrap().insert(fresh);
    let mut last = 0;
    let mut n = 0u32;
    while kronik_log::segment_starts(&log).unwrap().len() < 2 {
        n += 1;
        last = g.propose(policy(n)).await.unwrap();
        assert!(n < 80, "the segment never closed");
    }
    let starts = kronik_log::segment_starts(&log).unwrap();
    let path = log.join(kronik_log::segment_name(starts[0]));
    kronik_log::rewrite_segment(&path, |_lsn, record| {
        let kronik_proto::Record::Policy(p) = record else {
            return Ok(false);
        };
        p.rules_toml.push_str("-resealed");
        Ok(true)
    })
    .unwrap();
    // The entry cache still holds the pre-rewrite envelopes.
    c.net.cut.lock().unwrap().remove(&stale);
    committed_until(&c.group(stale), last).await;
    let stale_policies = policy_text(&c.records(stale).await);
    assert!(
        !stale_policies.is_empty(),
        "the closed segment held no policy to rewrite"
    );
    assert!(
        stale_policies
            .iter()
            .all(|(_, text)| !text.ends_with("-resealed")),
        "the cache already served the rewritten file: {stale_policies:?}"
    );
    g.segment_rewritten(starts[0], starts[1] - 1).await;
    c.net.cut.lock().unwrap().remove(&fresh);
    committed_until(&c.group(fresh), last).await;
    let fresh_policies = policy_text(&c.records(fresh).await);
    assert_eq!(fresh_policies, policy_text(&c.records(leader).await));
    assert!(
        fresh_policies
            .iter()
            .any(|(_, text)| text.ends_with("-resealed")),
        "the follower was not sent the rewritten segment"
    );
    assert_ne!(fresh_policies, stale_policies);
}

/// The events logged on the thread that holds its guard, one line each.
#[derive(Clone, Default)]
struct Lines(Arc<StdMutex<Vec<String>>>);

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
        let mut line = Line(String::new());
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// An append whose entries are neither in memory nor in the log is dropped,
/// and the leader says for which follower and from which entry (#1171): once,
/// though the follower's answer to every heartbeat ends the same way. One
/// thread runs the replicas, so that its subscriber sees what they log.
#[tokio::test]
async fn an_append_without_its_entries_leaves_a_log_line() {
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    within(without_entries(lines)).await.expect("in time");
}

async fn without_entries(lines: Lines) {
    let c = Cluster::start_cached(3, SMALL_CACHE, |_| None).await;
    let leader = c.leader().await;
    let behind = (1..=3).find(|id| *id != leader).unwrap();
    let g = c.group(leader);
    let log = c.dirs[(leader - 1) as usize].path().join("log");
    let had = g.status().last;
    committed_until(&c.group(behind), had).await;
    c.net.cut.lock().unwrap().insert(behind);
    // The leader's first segment closes and goes behind the group's back, as
    // when a node's retention deletes it before the group has heard.
    let mut more = 3;
    while more > 0 {
        g.propose(policy(more)).await.unwrap();
        if kronik_log::segment_starts(&log).unwrap().len() > 1 {
            more -= 1;
        }
    }
    std::fs::remove_file(log.join(kronik_log::segment_name(1))).unwrap();
    c.net.cut.lock().unwrap().remove(&behind);
    let want = [
        "dropped an append".to_owned(),
        format!("to={behind} "),
        format!("first={} ", had + 1),
    ];
    let said = |line: &&String| want.iter().all(|w| line.contains(w));
    let count = || lines.0.lock().unwrap().iter().filter(said).count();
    for _ in 0..500 {
        if count() > 0 {
            // Ten more heartbeats, each with the follower's answer.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(c.group(behind).status().last, had, "it was sent nothing");
            assert_eq!(count(), 1, "{:#?}", lines.0.lock().unwrap());
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no line says so: {:#?}", lines.0.lock().unwrap());
}

/// A node's writer reserves a batch before it writes it. A batch that the
/// cache cannot hold is in no file yet when its append is due: that append is
/// dropped too, but nothing is wrong, no line says that the log lacks
/// entries, and the batch goes once it is written.
#[tokio::test]
async fn an_append_of_entries_not_yet_written_waits_without_a_log_line() {
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    within(reserved_not_written(lines)).await.expect("in time");
}

async fn reserved_not_written(lines: Lines) {
    let c = Cluster::start_cached(3, SMALL_CACHE, |_| None).await;
    let leader = c.leader().await;
    let g = c.group(leader);
    let append: AppendFn = Arc::new(|_| Box::pin(async { Err("unused".to_owned()) }));
    let writer = g.attach_writer(append).await.unwrap();
    let had = g.status().last;
    for id in 1..=3 {
        committed_until(&c.group(id), had).await;
    }
    // Four entries, reserved as a node's writer does before it writes them.
    let mut batch = Vec::new();
    for n in 1..=4 {
        kronik_log::encode_entry(had + n, &policy(n as u32), &mut batch);
    }
    let batch = Bytes::from(batch);
    let reserved = writer.hook.reserve(had + 1, 4, batch.clone());
    reserved.await.unwrap();
    // Ten heartbeats: the followers are sent nothing, and no line blames
    // the log.
    tokio::time::sleep(Duration::from_millis(100)).await;
    for id in (1..=3).filter(|id| *id != leader) {
        assert_eq!(c.group(id).status().last, had, "replica {id}");
    }
    let said = lines.0.lock().unwrap().clone();
    assert!(!said.iter().any(|l| l.contains("dropped")), "{said:#?}");
    // Written and fsynced, the batch goes and commits.
    let dir = c.dirs[(leader - 1) as usize].path();
    let (mut log, _) = Replica::open(&c.env, log_cfg(dir)).await.unwrap();
    assert_eq!(log.append(had + 1, batch).await.unwrap(), had + 4);
    writer.hook.persisted(had + 4);
    for id in 1..=3 {
        committed_until(&c.group(id), had + 4).await;
    }
}

/// A crash while a snapshot is installed leaves the state with the base and
/// a log that ends before it; a crash while retention deletes segments leaves
/// a log that starts after the state's base.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_opens_after_a_crash_between_its_state_and_its_log() {
    let env = Env::real(tokio::runtime::Handle::current());
    let net = Arc::new(Net::default());
    let dir = tempfile::tempdir().unwrap();
    let (mut replica, _) = Replica::open(&env, log_cfg(dir.path())).await.unwrap();
    for n in 1..=30 {
        replica.append_record(&policy(n)).await.unwrap();
    }
    let first = replica.trim(20, 99).await.unwrap();
    assert!(first > 1);
    drop(replica);
    let mut p = Persistent {
        term: 7,
        runs: vec![(1, 3), (first - 1, 5), (first + 1, 7)],
        configs: vec![(0, Membership::voters(1..=3))],
        ..Persistent::default()
    };
    let state = dir.path().join("raft.state");
    wire::save_state(&env, &state, &p).await.unwrap();
    let g = open(&env, &net, dir.path(), 1, 10_000, None).await;
    let base = g.trim(1).await.unwrap();
    assert_eq!((base.index, base.term), (first - 1, 5));
    g.wait_for(|s| (s.last, s.commit) == (30, first - 1)).await;
    g.stop();
    g.wait_for(|s| s.fatal.is_some()).await;

    // A state from before compaction names term 0 at a log's start.
    p.base = (first - 1, 0);
    wire::save_state(&env, &state, &p).await.unwrap();
    let g = open(&env, &net, dir.path(), 1, 10_000, None).await;
    let base = g.trim(1).await.unwrap();
    assert_eq!((base.index, base.term), (first - 1, 5));
    g.stop();
    g.wait_for(|s| s.fatal.is_some()).await;

    p.base = (1000, 7);
    p.runs = vec![(1000, 7)];
    p.configs = vec![(1000, Membership::voters(1..=3))];
    wire::save_state(&env, &state, &p).await.unwrap();
    let g = open(&env, &net, dir.path(), 1, 10_000, None).await;
    let base = g.trim(1).await.unwrap();
    assert_eq!((base.index, base.term), (1000, 7));
    g.wait_for(|s| (s.last, s.commit) == (1000, 1000)).await;
    let starts = kronik_log::segment_starts(&dir.path().join("log")).unwrap();
    assert_eq!(starts, [1001]);
}
