// Three replicas in one process on real files, over an in-memory network
// that tests can cut. Ticks come from a tokio task.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::time::Duration;

use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_log::{Committed, Log, LogReader};

use super::*;

/// Where the replacement of a segment is, as the deliveries see it.
const BEFORE: u8 = 0;
/// The group recalled the segment's appends ([`Outbox::recall`]).
const RECALLED: u8 = 1;
/// The new image is in place.
const INSTALLED: u8 = 2;

#[derive(Default)]
struct Net {
    groups: StdMutex<BTreeMap<NodeId, Group>>,
    cut: StdMutex<BTreeSet<NodeId>>,
    /// Messages whose `POST /raft` frame was over the body limit.
    refused: AtomicU64,
    /// No replica ticks while this is set.
    still: AtomicBool,
    /// Messages to these replicas wait in `held`, as on a link that has not
    /// sent them yet.
    hold: StdMutex<BTreeSet<NodeId>>,
    held: StdMutex<Vec<(GroupId, Envelope, Bytes)>>,
    /// What a recall then waits for, as for a frame already on its way.
    in_flight: StdMutex<Option<oneshot::Receiver<()>>>,
    /// [`BEFORE`], [`RECALLED`] or [`INSTALLED`].
    phase: AtomicU8,
    /// The policies appends delivered: to whom, at which LSN, their text and
    /// the phase then.
    delivered: StdMutex<Vec<(NodeId, Lsn, String, u8)>>,
    /// The append replies delivered: from whom, and whether the append was
    /// taken.
    replies: StdMutex<Vec<(NodeId, bool)>>,
}

impl Net {
    fn deliver(&self, env: Envelope, entries: Bytes) {
        if let Msg::AppendReply { ok, .. } = &env.msg {
            self.replies.lock().unwrap().push((env.from, *ok));
        }
        if let Msg::Append { prev_index, .. } = &env.msg {
            let phase = self.phase.load(Ordering::SeqCst);
            let mut delivered = self.delivered.lock().unwrap();
            for (lsn, bytes) in split_envelopes(prev_index + 1, &entries).unwrap() {
                let payload = bytes.get(kronik_log::ENVELOPE_LEN..).unwrap_or(&[]);
                if let Ok(Record::Policy(p)) = Record::decode(bytes[16], payload) {
                    delivered.push((env.to, lsn, p.rules_toml, phase));
                }
            }
        }
        if let Some(g) = self.groups.lock().unwrap().get(&env.to) {
            g.deliver(env, entries);
        }
    }

    /// Sends what waits for `id`, in order, and stops holding its messages.
    fn release(&self, id: NodeId) {
        let mut hold = self.hold.lock().unwrap();
        hold.remove(&id);
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut *self.held.lock().unwrap())
            .into_iter()
            .partition(|(_, env, _)| env.to == id);
        *self.held.lock().unwrap() = rest;
        for (_, env, entries) in mine {
            self.deliver(env, entries);
        }
    }

    /// No entry of `first ..= last` went out while that segment was being
    /// replaced, and none with its old image once the new one was in place.
    fn check_replacement(&self, first: Lsn, last: Lsn) {
        for (to, lsn, text, phase) in self.delivered.lock().unwrap().iter() {
            if !(first..=last).contains(lsn) {
                continue;
            }
            assert_ne!(
                *phase, RECALLED,
                "entry {lsn} went to {to} while its segment was being replaced"
            );
            assert!(
                *phase != INSTALLED || text.ends_with("-resealed"),
                "entry {lsn} went to {to} with its old image once the new one was in place"
            );
        }
    }
}

/// Whether `env` is an append with an entry in `first ..= last`.
fn has_entries_in(env: &Envelope, first: Lsn, last: Lsn) -> bool {
    matches!(&env.msg, Msg::Append { prev_index, terms, .. }
        if !terms.is_empty() && *prev_index < last && *prev_index + terms.len() as u64 >= first)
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
        let hold = self.net.hold.lock().unwrap();
        if hold.contains(&env.to) {
            self.net.held.lock().unwrap().push((group, env, entries));
            return;
        }
        self.net.deliver(env, entries);
    }

    fn recall(&self, group: GroupId, first: Lsn, last: Lsn) -> BoxFuture<'static, ()> {
        let _ =
            self.net
                .phase
                .compare_exchange(BEFORE, RECALLED, Ordering::SeqCst, Ordering::SeqCst);
        self.net
            .held
            .lock()
            .unwrap()
            .retain(|(g, env, _)| *g != group || !has_entries_in(env, first, last));
        let in_flight = self.net.in_flight.lock().unwrap().take();
        Box::pin(async move {
            if let Some(frame) = in_flight {
                let _ = frame.await;
            }
        })
    }

    fn withdraw_timeout_now(&self, group: GroupId) {
        self.net
            .held
            .lock()
            .unwrap()
            .retain(|(g, env, _)| *g != group || !matches!(env.msg, Msg::TimeoutNow { .. }));
    }
}

struct Cluster {
    env: Env,
    net: Arc<Net>,
    dirs: Vec<tempfile::TempDir>,
}

fn policy(n: u32) -> Record {
    Record::Policy(pb::Policy {
        epoch: 1,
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
            follower_log: None,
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
        Cluster::start_in(env, n, cache_bytes, before_write).await
    }

    /// [`Cluster::start_cached`], the replicas doing their I/O through `env`.
    async fn start_in(
        env: Env,
        n: u64,
        cache_bytes: usize,
        before_write: impl Fn(NodeId) -> Option<BeforeWrite>,
    ) -> Cluster {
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

    /// Proposes policies on `leader` until its first segment has closed.
    /// Time stands still meanwhile: with replicas cut off or held, a slow
    /// follower's fsync would outlast the election timeout and check-quorum
    /// would depose the leader.
    async fn close_first_segment(&self, leader: NodeId) -> Closed {
        let g = self.group(leader);
        let log = self.dirs[(leader - 1) as usize].path().join("log");
        let mut last = 0;
        let mut n = 0u32;
        let still = self.net.still.swap(true, Ordering::Relaxed);
        while kronik_log::segment_starts(&log).unwrap().len() < 2 {
            n += 1;
            last = g.propose(policy(n)).await.unwrap();
            assert!(n < 80, "the segment never closed");
        }
        self.net.still.store(still, Ordering::Relaxed);
        let starts = kronik_log::segment_starts(&log).unwrap();
        Closed {
            start: starts[0],
            through: starts[1] - 1,
            last,
            path: log.join(kronik_log::segment_name(starts[0])),
        }
    }

    /// The policies of `segment` in replica `id`'s log.
    async fn policies_in(&self, id: NodeId, segment: &Closed) -> Vec<(Lsn, String)> {
        policy_text(&self.records(id).await)
            .into_iter()
            .filter(|(lsn, _)| (segment.start..=segment.through).contains(lsn))
            .collect()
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

/// A leader's closed segment ([`Cluster::close_first_segment`]).
struct Closed {
    start: Lsn,
    through: Lsn,
    /// The last LSN proposed, in the next segment.
    last: Lsn,
    path: PathBuf,
}

/// A reseal's rewrite, as these tests make it: every policy of the segment
/// at `path` gains `-resealed`. Not installed yet.
fn resealed(path: &Path) -> kronik_log::PreparedRewrite {
    kronik_log::prepare_segment_rewrite(
        path,
        |_lsn, record| {
            let Record::Policy(p) = record else {
                return Ok(false);
            };
            p.rules_toml.push_str("-resealed");
            Ok(true)
        },
        |_| Ok(()),
    )
    .unwrap()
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
    for id in 1..=3 {
        committed_until(&c.group(id), lsn).await;
        let (l1, r1) = c.group(id).next_committed().await;
        assert!(matches!(r1, Record::ClusterTerm(_)) && l1 == 1);
        let (l2, r2) = c.group(id).next_committed().await;
        assert_eq!((l2, &r2), (2, &policy(1)));
        let (l3, r3) = c.group(id).next_committed().await;
        assert_eq!((l3, &r3), (3, &member));
    }
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    assert!(c.group(follower).propose(policy(2)).await.is_err());
}

/// Once two replicas are left, time stands still until the new leader's
/// proposal commits: a slow fsync of its follower would outlast the
/// election timeout, and check-quorum would depose it.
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
    let new = c.leader().await;
    assert_ne!(new, leader);
    c.net.still.store(true, Ordering::Relaxed);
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
        term: 2,
        role: Some(Role::Leader),
        fatal: Some(stop),
        ..GroupStatus::default()
    };
    assert!(status.restartable());
    assert!(!status.stopped_while_leading(1));
    let failed = GroupStatus {
        fatal: Some(Stop::Failed("leadership in the words".into())),
        ..status
    };
    assert!(!failed.restartable());
    assert!(!failed.stopped_while_leading(2));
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

/// A group opened again reports the term and voters it saved before its
/// first tick or message: a restarted member's status does not show every
/// member as joining a group of no voters in term 0 meanwhile (#2406).
#[tokio::test]
async fn a_reopened_group_reports_its_saved_state_before_its_first_step() {
    let env = Env::real(tokio::runtime::Handle::current());
    let dir = tempfile::tempdir().unwrap();
    let saved = Persistent {
        term: 3,
        configs: vec![(0, Membership::voters(1..=3))],
        ..Persistent::default()
    };
    wire::save_state(&env, &dir.path().join("raft.state"), &saved)
        .await
        .unwrap();
    let group = open(&env, &Arc::default(), dir.path(), 1, 0, None).await;
    let status = group.status();
    assert_eq!(
        (status.term, status.role, status.membership),
        (3, Some(Role::Follower), Membership::voters(1..=3))
    );
}

/// #1828: even when the learner wrote the promotion, losing its reply
/// cannot strand the old voter. Exercise each owner of the leader's log.
#[tokio::test]
async fn a_silent_second_voter_leaves_both_logs_usable() {
    for attached in [false, true] {
        within(lost_promotion_reply(attached))
            .await
            .expect("in time");
    }
}

async fn lost_promotion_reply(attached: bool) {
    let mut c = Cluster::start_cached(1, 0, |_| None).await;
    let g = c.group(c.leader().await);
    let dir = tempfile::tempdir().unwrap();
    let learner = open(&c.env, &c.net, dir.path(), 2, 0, None).await;
    c.dirs.push(dir);
    c.net.groups.lock().unwrap().insert(2, learner.clone());
    let before = Membership {
        voters: [1].into(),
        learners: [2].into(),
    };
    let added = g.change_membership(before.clone()).await.unwrap();
    committed_until(&learner, added).await;
    c.net.still.store(true, Ordering::Relaxed);
    let (tx, mut applied) = mpsc::unbounded_channel();
    let (fatal, _rx) = oneshot::channel();
    if attached {
        let writer = Arc::new(std::sync::OnceLock::<kronik_log::Log>::new());
        let slot = writer.clone();
        let append: AppendFn = Arc::new(move |record| {
            let log = slot.get().unwrap().clone();
            Box::pin(async move { log.append(record).await.map_err(|e| e.to_string()) })
        });
        let mut cfg = log_cfg(c.dirs[0].path());
        cfg.replication = Some(g.attach_writer(append).await.unwrap());
        let (log, _) = kronik_log::Log::open(&c.env, cfg, tx, fatal).await.unwrap();
        assert!(writer.set(log).is_ok());
    }
    let after = Membership::voters([1, 2]);
    c.net.hold.lock().unwrap().insert(1);
    let attempt = tokio::spawn({
        let g = g.clone();
        let after = after.clone();
        async move { g.change_membership(after).await }
    });
    let at = added + 1;
    learner.wait_for(|s| s.membership_index == at).await;
    assert_eq!(c.records(1).await.last().unwrap().0, added);
    assert_eq!(learner.status().commit, added);
    let term = g.status().term;
    for _ in 0..20 {
        g.tick();
    }
    assert!(
        attempt
            .await
            .unwrap()
            .unwrap_err()
            .contains("did not acknowledge")
    );
    committed_until(&g, at).await;
    let s = g.status();
    assert!(s.ready && s.term > term);
    assert_eq!((s.membership, s.membership_index), (before.clone(), added));
    assert_eq!(g.propose(policy(42)).await, Ok(at + 1));
    if attached {
        let replaced = applied.recv().await.unwrap();
        assert_eq!(replaced.lsn, at);
        assert!(matches!(replaced.record, Record::ClusterTerm(_)));
    }
    // Release the old success too. The new term conflicts with the
    // learner's configuration even though the LSN is the same.
    c.net.release(1);
    c.net.still.store(false, Ordering::Relaxed);
    committed_until(&learner, at + 1).await;
    // The test clock runs ten times faster than a member's. No ticks
    // between proposal and reply this time, regardless of disk speed.
    c.net.still.store(true, Ordering::Relaxed);
    assert_eq!(learner.status().membership, before);
    let log = c.records(1).await;
    assert_eq!(log, c.records(2).await);
    assert!(matches!(log[added as usize].1, Record::ClusterTerm(_)));
    assert_eq!(g.change_membership(after.clone()).await, Ok(at + 2));
    c.net.still.store(false, Ordering::Relaxed);
    committed_until(&learner, at + 2).await;
    assert_eq!(g.status().membership, after);
    assert_eq!(learner.status().membership, after);
}

/// #1540: a leader's status shows a configuration from when it appends it,
/// with its index, and its commit stays below that index until a majority of
/// the new voters holds the entry. `kronik cluster leave` waits for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configuration_shows_its_index_and_commits_only_on_a_majority() {
    within(configuration_held_from_a_voter())
        .await
        .expect("in time");
}

async fn configuration_held_from_a_voter() {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let mut followers = (1..=3).filter(|id| *id != leader);
    let (gone, slow) = (followers.next().unwrap(), followers.next().unwrap());
    let g = c.group(leader);
    for id in [gone, slow] {
        committed_until(&c.group(id), 1).await;
    }
    assert_eq!(g.status().membership_index, 0);
    // Check-quorum would depose a leader whose one other voter is silent:
    // time stands still while the voter's appends wait.
    c.net.still.store(true, Ordering::Relaxed);
    c.net.hold.lock().unwrap().insert(slow);
    let next = Membership::voters([leader, slow]);
    let change = tokio::spawn({
        let (g, next) = (g.clone(), next.clone());
        async move { g.change_membership(next).await.unwrap() }
    });
    let s = g.wait_for(|s| s.membership == next).await;
    assert!(
        s.commit < s.membership_index,
        "configuration {} committed ({}) without voter {slow}",
        s.membership_index,
        s.commit
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!change.is_finished() && g.status().commit < s.membership_index);

    c.net.release(slow);
    let at = change.await.unwrap();
    assert_eq!(at, s.membership_index);
    let s = g.wait_for(|s| s.commit >= at).await;
    assert_eq!((&s.membership, s.membership_index), (&next, at));
    c.net.still.store(false, Ordering::Relaxed);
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
        epoch: 1,
        rules_toml: MARK.into(),
        ..Default::default()
    })
}

/// Once the fetches go on, time stands still until the proposal commits, as
/// in [`a_replica_away_past_retention_catches_up_from_a_snapshot`].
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
    c.net.still.store(true, Ordering::Relaxed);
    f.open.close();
    let lsn = proposal.await.unwrap().unwrap();
    c.net.still.store(false, Ordering::Relaxed);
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
    failing.store(false, Ordering::SeqCst);
    let lsn = proposal.await.unwrap().unwrap();
    for id in 1..=3 {
        committed_until(&c.group(id), lsn).await;
        assert_eq!(c.records(id).await.last(), Some(&(lsn, marked())), "{id}");
    }
}

/// Time stands still while the leader commits with one follower: on a slow
/// disk an fsync of that follower can outlast these tests' 100 ms election
/// timeout, and check-quorum would depose the leader (#2406).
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
    c.net.still.store(true, Ordering::Relaxed);
    let term = g.status().term;
    for n in 1..=60 {
        g.propose(policy(n)).await.unwrap();
    }
    c.net.still.store(false, Ordering::Relaxed);
    let commit = g.commit();
    committed_until(&c.group(near), commit).await;
    let had = c.group(away).status().last;

    // Retention: whole segments, the same on the leader and the follower,
    // and never past the commit index.
    let base = g.trim(40).await.unwrap();
    assert!((had + 5..40).contains(&base.index), "{base:?}");
    assert_eq!(
        (base.term, &base.membership.voters),
        (term, &[1, 2, 3].into())
    );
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

#[tokio::test]
async fn a_follower_caches_only_its_own_part_of_a_shared_frame() {
    use prost::Message;

    let reads = Arc::new(AtomicU64::new(0));
    let count = reads.clone();
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs.clone(), move |call| {
        if matches!(call, FsCall::ReadAt { .. }) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        Then::Forward
    });
    let dir = tempfile::tempdir().unwrap();
    let net = Arc::new(Net::default());
    let g = open_cached(&env, &net, dir.path(), 2, 0, None, SMALL_CACHE).await;
    let append = |terms: Vec<u64>, rules: &[u32], commit| {
        let mut entries = Vec::new();
        for (i, &rule) in rules.iter().enumerate() {
            kronik_log::encode_entry(i as u64 + 1, &policy(rule), &mut entries);
        }
        let msg = Envelope {
            from: 1,
            to: 2,
            term: *terms.last().unwrap(),
            msg: Msg::Append {
                prev_index: 0,
                prev_term: 0,
                terms,
                configs: vec![],
                commit,
                probe: 0,
                matched: 0,
            },
        };
        wire::encode(0, &msg, Bytes::from(entries))
    };
    let mut busy = Vec::new();
    kronik_log::encode_entry(
        1,
        &Record::Policy(pb::Policy {
            epoch: 1,
            rules_toml: "x".repeat(1 << 20),
            ..Default::default()
        }),
        &mut busy,
    );
    let frame = wire::Frame {
        version: wire::FRAME_VERSION,
        messages: vec![
            wire::WireMessage {
                group: 1,
                entries: Bytes::from(busy),
                ..append(vec![1], &[1], 1)
            },
            append(vec![1, 1], &[1, 2], 1),
        ],
    };
    let storage: Arc<[u8]> = frame.encode_to_vec().into();
    let backing = Arc::downgrade(&storage);
    let mut decoded = wire::Frame::decode(Bytes::from_owner(storage)).unwrap();
    let quiet = decoded.messages.pop().unwrap();
    drop(decoded);
    assert!(backing.upgrade().is_some());
    let deliver = |message| {
        let (_, env, entries) = wire::decode(1, message).unwrap();
        g.deliver(env, entries);
    };
    reads.store(0, Ordering::Relaxed);
    deliver(quiet);
    committed_until(&g, 1).await;
    assert!(backing.upgrade().is_none(), "cache pinned the other shard");
    assert_eq!(g.try_committed(), Some((1, policy(1))));
    assert_eq!(reads.load(Ordering::Relaxed), 0);

    deliver(append(vec![1, 2, 2], &[1, 20, 30], 2));
    committed_until(&g, 2).await;
    assert_eq!(g.try_committed(), Some((2, policy(20))));

    reads.store(0, Ordering::Relaxed);
    deliver(append(vec![1, 2, 2, 2], &[1, 20, 30, 40], 4));
    committed_until(&g, 4).await;
    assert!(reads.load(Ordering::Relaxed) > 0, "no read after eviction");
    assert_eq!(g.try_committed(), Some((3, policy(30))));
    assert_eq!(g.try_committed(), Some((4, policy(40))));
}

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
/// a cache that holds the record. Time stands still from the cut on, as in
/// [`a_replica_away_past_retention_catches_up_from_a_snapshot`].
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
    c.net.still.store(true, Ordering::Relaxed);
    let text = |len: usize| {
        Record::Policy(pb::Policy {
            epoch: 1,
            rules_toml: "x".repeat(len),
            ..Default::default()
        })
    };
    for _ in 0..16 {
        g.propose(text(128 << 10)).await.unwrap();
    }
    // 5 bytes for the rules field's tag and length, 2 for the epoch.
    let max = text(kronik_log::MAX_RECORD as usize - 7);
    assert_eq!(max.encoded_len(), kronik_log::MAX_RECORD as usize);
    // Writing and reading it outlasts these tests' 100 ms election timeout,
    // and check-quorum would depose a busy leader: time stands still while
    // the record moves, and the replies drive the catch-up.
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

/// A follower behind more entries than one append holds catches up without
/// a refused append after each append that went short: the leader's cursor
/// follows the entries it sent, not the window it named (#1541). Time stands
/// still from the cut on, as in
/// [`a_replica_away_past_retention_catches_up_from_a_snapshot`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_past_one_append_is_not_refused_after_each_short_one() {
    for cache in [SMALL_CACHE, 256 << 20] {
        within(short_appends_catch_up(cache))
            .await
            .expect("in time");
    }
}

async fn short_appends_catch_up(cache: usize) {
    let c = Cluster::start_cached(3, cache, |_| None).await;
    let leader = c.leader().await;
    let behind = (1..=3).find(|id| *id != leader).unwrap();
    let g = c.group(leader);
    committed_until(&c.group(behind), 1).await;

    c.net.cut.lock().unwrap().insert(behind);
    c.net.still.store(true, Ordering::Relaxed);
    // About 1 MiB each: seven go in one append.
    let mut last = 0;
    for _ in 0..24 {
        let record = Record::Policy(pb::Policy {
            epoch: 1,
            rules_toml: "x".repeat(1 << 20),
            ..Default::default()
        });
        last = g.propose(record).await.unwrap();
    }
    committed_until(&g, last).await;
    // The replies alone drive the catch-up: no heartbeat sends past them.
    c.net.replies.lock().unwrap().clear();
    c.net.cut.lock().unwrap().remove(&behind);
    g.tick();
    let follower = c.group(behind);
    while follower.status().persisted < last {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    c.net.still.store(false, Ordering::Relaxed);

    let replies: Vec<bool> = c
        .net
        .replies
        .lock()
        .unwrap()
        .iter()
        .filter(|(from, _)| *from == behind)
        .map(|(_, ok)| *ok)
        .collect();
    // The first append after the cut starts past the follower's log, and
    // its refusal probes back. Every append from there on is taken.
    assert!(
        replies.iter().skip_while(|ok| !**ok).all(|ok| *ok),
        "an append was refused after one the follower took: {replies:?}"
    );
    assert_eq!(c.net.refused.load(Ordering::Relaxed), 0);
    committed_until(&follower, last).await;
}

/// A privacy reseal replaces a closed segment. A follower that asks after
/// [`Group::replace_segment`] is sent the file, not the envelopes the group
/// cached (#1254); one that stored the old envelopes before keeps them.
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
    // Five voters: two can miss the segment and the leader still commits.
    let c = Cluster::start_cached(5, CACHE_BYTES, |_| None).await;
    let leader = c.leader().await;
    let mut others = (1..=5).filter(|id| *id != leader);
    let stale = others.next().unwrap();
    let fresh = others.next().unwrap();
    committed_until(&c.group(fresh), 1).await;
    c.net.cut.lock().unwrap().insert(fresh);
    let segment = c.close_first_segment(leader).await;
    committed_until(&c.group(stale), segment.last).await;
    let stale_policies = c.policies_in(stale, &segment).await;
    assert!(
        !stale_policies.is_empty(),
        "the closed segment held no policy to rewrite"
    );
    let prepared = resealed(&segment.path);
    c.group(leader)
        .replace_segment(segment.start, segment.through, || prepared.install())
        .await
        .unwrap();
    // The entry cache held the old envelopes: the follower is sent the file.
    c.net.cut.lock().unwrap().remove(&fresh);
    committed_until(&c.group(fresh), segment.last).await;
    let fresh_policies = c.policies_in(fresh, &segment).await;
    assert_eq!(fresh_policies, c.policies_in(leader, &segment).await);
    assert!(
        fresh_policies
            .iter()
            .all(|(_, text)| text.ends_with("-resealed")),
        "the follower was not sent the rewritten segment: {fresh_policies:?}"
    );
    assert_eq!(c.policies_in(stale, &segment).await, stale_policies);
    assert!(
        stale_policies
            .iter()
            .all(|(_, text)| !text.ends_with("-resealed"))
    );
}

/// The gate of [`a_segment_is_replaced_only_after_a_send_that_read_it_has_gone`]:
/// the file whose read it stops, what it says once a read has stopped there,
/// and what lets that read go on.
type Gate = Arc<StdMutex<Option<(PathBuf, oneshot::Sender<()>, oneshot::Receiver<()>)>>>;

/// A reseal replaces a closed segment while the leader's driver is reading
/// it for a follower: the new image goes in place only once the append built
/// from the old one has gone, and nothing of the segment goes out between
/// then and the new image being in place. A follower that asks afterwards is
/// sent the new image (#1414).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_segment_is_replaced_only_after_a_send_that_read_it_has_gone() {
    within(replaced_after_a_send()).await.expect("in time");
}

async fn replaced_after_a_send() {
    let gate: Gate = Arc::default();
    let at_gate = gate.clone();
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs.clone(), move |call| {
        let FsCall::ReadAt { path, .. } = call else {
            return Then::Forward;
        };
        let mut armed = at_gate.lock().unwrap();
        if !armed.as_ref().is_some_and(|(at, _, _)| at == path) {
            return Then::Forward;
        }
        let Some((_, stopped, go_on)) = armed.take() else {
            return Then::Forward;
        };
        let _ = stopped.send(());
        Then::Wait(Box::pin(async move {
            go_on
                .await
                .map_err(|_| std::io::Error::other("the gate was dropped"))
        }))
    });
    // The cache holds two entries: the segment is read from the leader's file.
    let c = Cluster::start_in(env, 5, SMALL_CACHE, |_| None).await;
    let leader = c.leader().await;
    let mut others = (1..=5).filter(|id| *id != leader);
    let (reading, fresh) = (others.next().unwrap(), others.next().unwrap());
    for id in [reading, fresh] {
        committed_until(&c.group(id), 1).await;
        c.net.cut.lock().unwrap().insert(id);
    }
    let segment = c.close_first_segment(leader).await;
    let prepared = resealed(&segment.path);

    // The leader's driver reads the segment for `reading` and stops there.
    let (stopped, at_read) = oneshot::channel();
    let (go_on, gone_on) = oneshot::channel();
    *gate.lock().unwrap() = Some((segment.path.clone(), stopped, gone_on));
    c.net.cut.lock().unwrap().remove(&reading);
    at_read.await.unwrap();
    // A driver held there sends no heartbeat: no replica ticks meanwhile, or
    // one with the old image would be elected and send it.
    c.net.still.store(true, Ordering::Relaxed);
    let g = c.group(leader);
    let net = c.net.clone();
    let replacing = tokio::spawn(async move {
        g.replace_segment(segment.start, segment.through, move || {
            net.phase.store(INSTALLED, Ordering::SeqCst);
            prepared.install()
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        c.net.phase.load(Ordering::SeqCst),
        BEFORE,
        "the segment was replaced while the driver read its old image"
    );
    go_on.send(()).unwrap();
    replacing.await.unwrap().unwrap();
    c.net.still.store(false, Ordering::Relaxed);

    c.net.cut.lock().unwrap().remove(&fresh);
    for id in [reading, fresh] {
        committed_until(&c.group(id), segment.last).await;
    }
    c.net.check_replacement(segment.start, segment.through);
    let fresh_policies = c.policies_in(fresh, &segment).await;
    assert!(!fresh_policies.is_empty());
    assert_eq!(fresh_policies, c.policies_in(leader, &segment).await);
    assert!(
        fresh_policies
            .iter()
            .all(|(_, text)| text.ends_with("-resealed")),
        "{fresh_policies:?}"
    );
}

/// Appends of a closed segment that still wait on a follower's link when a
/// reseal replaces the segment are dropped there, and the leader sends none
/// of the segment until the new image is in place, also to a follower that
/// comes back meanwhile: followers that lacked the segment store the new
/// image (#1414).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn appends_queued_before_a_segment_is_replaced_are_recalled() {
    within(queued_appends_recalled()).await.expect("in time");
}

async fn queued_appends_recalled() {
    // The default cache: the leader holds the segment's old envelopes.
    let c = Cluster::start(5).await;
    let leader = c.leader().await;
    let mut others = (1..=5).filter(|id| *id != leader);
    let (queued, away) = (others.next().unwrap(), others.next().unwrap());
    for id in [queued, away] {
        committed_until(&c.group(id), 1).await;
    }
    // `queued`'s link takes the segment's appends and sends none yet;
    // `away` misses them.
    c.net.hold.lock().unwrap().insert(queued);
    c.net.cut.lock().unwrap().insert(away);
    let segment = c.close_first_segment(leader).await;
    let waiting = |c: &Cluster| {
        c.net
            .held
            .lock()
            .unwrap()
            .iter()
            .any(|(_, env, _)| has_entries_in(env, segment.start, segment.through))
    };
    assert!(waiting(&c), "no append of the segment waits on the link");
    let prepared = resealed(&segment.path);

    // A frame is on its way when the group recalls: the replacement waits.
    let (arrived, frame) = oneshot::channel();
    *c.net.in_flight.lock().unwrap() = Some(frame);
    let g = c.group(leader);
    let net = c.net.clone();
    let replacing = tokio::spawn(async move {
        g.replace_segment(segment.start, segment.through, move || {
            net.phase.store(INSTALLED, Ordering::SeqCst);
            prepared.install()
        })
        .await
    });
    for _ in 0..500 {
        if c.net.phase.load(Ordering::SeqCst) != BEFORE {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        c.net.phase.load(Ordering::SeqCst),
        RECALLED,
        "the segment was not recalled before it was replaced"
    );
    assert!(!waiting(&c), "an append of the segment still waits");
    c.net.cut.lock().unwrap().remove(&away);
    tokio::time::sleep(Duration::from_millis(200)).await;
    arrived.send(()).unwrap();
    replacing.await.unwrap().unwrap();

    c.net.release(queued);
    for id in [queued, away] {
        committed_until(&c.group(id), segment.last).await;
    }
    c.net.check_replacement(segment.start, segment.through);
    let new = c.policies_in(leader, &segment).await;
    assert!(new.iter().all(|(_, text)| text.ends_with("-resealed")));
    for id in [queued, away] {
        assert_eq!(c.policies_in(id, &segment).await, new, "replica {id}");
    }
}

/// The issue's case on a link (#1416): a transfer's `TimeoutNow` waits on
/// its target's link past the leader's election timeout, the leader gives the
/// transfer up and commits an entry with the third replica, and then the link
/// sends what waited, in order. The `TimeoutNow` is no longer among it, so the
/// target, whose log still ends where the leader's did, does not campaign, and
/// the leader keeps its term.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_given_up_transfer_withdraws_its_waiting_timeout_now() {
    within(withdrawn_timeout_now()).await.expect("in time");
}

async fn withdrawn_timeout_now() {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let target = (1..=3).find(|id| *id != leader).unwrap();
    let g = c.group(leader);
    let first = g.propose(policy(1)).await.unwrap();
    let caught_up = |s: &GroupStatus| {
        s.peers
            .iter()
            .any(|p| p.id == target && p.matched == first && s.last == first)
    };
    tokio::time::timeout(Duration::from_secs(10), g.wait_for(caught_up))
        .await
        .expect("the target catches up");
    let term = g.status().term;
    c.net.hold.lock().unwrap().insert(target);
    g.transfer_leadership(target);
    let waiting = |c: &Cluster| {
        c.net
            .held
            .lock()
            .unwrap()
            .iter()
            .any(|(_, env, _)| matches!(env.msg, Msg::TimeoutNow { .. }))
    };
    for _ in 0..500 {
        if waiting(&c) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(waiting(&c), "the TimeoutNow waits on the link");
    // Refused until the leader gives the transfer up.
    let next = loop {
        match g.propose(policy(2)).await {
            Ok(lsn) => break lsn,
            Err(e) => {
                assert!(e.contains("transferred"), "{e}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    assert!(
        !waiting(&c),
        "the given-up transfer's TimeoutNow still waits"
    );
    c.net.release(target);
    committed_until(&c.group(target), next).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s = g.status();
    assert_eq!((s.role, s.term), (Some(Role::Leader), term));
}

/// A leader whose node's writer hands it a batch while it makes a transfer,
/// and whose target has not been sent the entry before. Time stands still.
struct Handover {
    c: Cluster,
    leader: NodeId,
    target: NodeId,
    writer: kronik_log::Replicated,
    in_flight: Lsn,
    waiting: BoxFuture<'static, Result<Reservation, Stop>>,
}

async fn handover(third_away: bool) -> Handover {
    let c = Cluster::start(3).await;
    let leader = c.leader().await;
    let mut others = (1..=3).filter(|id| *id != leader);
    let (target, third) = (others.next().unwrap(), others.next().unwrap());
    let g = c.group(leader);
    let append: AppendFn = Arc::new(|_| Box::pin(async { Err("unused".to_owned()) }));
    let writer = g.attach_writer(append).await.unwrap();
    let in_flight = g.status().last + 1;
    committed_until(&c.group(target), in_flight - 1).await;
    c.net.still.store(true, Ordering::Relaxed);
    c.net.hold.lock().unwrap().insert(target);
    if third_away {
        c.net.cut.lock().unwrap().insert(third);
    }
    let batch = |lsn: Lsn| {
        let mut bytes = Vec::new();
        kronik_log::encode_entry(lsn, &policy(lsn as u32), &mut bytes);
        Bytes::from(bytes)
    };
    let reserved = writer.hook.reserve(in_flight, 1, batch(in_flight)).await;
    assert!(matches!(reserved, Ok(Reservation::Append)));
    writer.hook.persisted(in_flight);
    if !third_away {
        committed_until(&g, in_flight).await;
    }
    g.transfer_leadership(target);
    let next = in_flight + 1;
    let waiting = writer.hook.reserve(next, 1, batch(next));
    Handover {
        c,
        leader,
        target,
        writer,
        in_flight,
        waiting,
    }
}

/// #1999: the batch does not stop the group before the target has the entry,
/// its `TimeoutNow` and, with the third voter away, the old leader's vote.
/// The target leads without an election timeout, and has no such batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_hands_over_while_its_writer_appends() {
    for third_away in [false, true] {
        within(handed_over(third_away)).await.expect("in time");
    }
}

async fn handed_over(third_away: bool) {
    let h = handover(third_away).await;
    let old = h.c.group(h.leader);
    let term = old.status().term;
    h.c.net.release(h.target);
    let new = h.c.group(h.target);
    new.wait_for(|s| s.role == Some(Role::Leader)).await;
    let status = old.wait_for(|s| s.fatal.is_some()).await;
    assert!(status.restartable(), "{status:?}");
    assert!(!status.stopped_while_leading(term), "{status:?}");
    let refused = h.waiting.await.map(|_| ()).unwrap_err();
    assert_eq!(Some(refused), status.fatal);
    let records = h.c.records(h.target).await;
    let (lsn, last) = &records[h.in_flight as usize - 1];
    assert_eq!((*lsn, last), (h.in_flight, &policy(h.in_flight as u32)));
    assert!(matches!(
        records.get(h.in_flight as usize),
        None | Some((_, Record::ClusterTerm(_)))
    ));
}

/// #1999: a target that never answers costs the leader one election timeout,
/// however often the transfer is asked for meanwhile, and not its node: the
/// batch goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writers_batch_goes_on_once_the_transfer_is_given_up() {
    within(given_up()).await.expect("in time");
}

async fn given_up() {
    let h = handover(false).await;
    let g = h.c.group(h.leader);
    let term = g.status().term;
    for _ in 0..10 {
        g.transfer_leadership(h.target);
        g.tick();
    }
    assert!(matches!(h.waiting.await, Ok(Reservation::Append)));
    h.writer.hook.persisted(h.in_flight + 1);
    committed_until(&g, h.in_flight + 1).await;
    let s = g.status();
    assert_eq!((s.role, s.term, s.fatal), (Some(Role::Leader), term, None));
}

/// A replacement dropped before its install, as a reseal whose caller went
/// away, leaves no fence behind: the segment goes to followers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_dropped_midway_sends_the_segment_again() {
    within(dropped_replacement()).await.expect("in time");
}

async fn dropped_replacement() {
    let c = Cluster::start(5).await;
    let leader = c.leader().await;
    let away = (1..=5).find(|id| *id != leader).unwrap();
    committed_until(&c.group(away), 1).await;
    c.net.cut.lock().unwrap().insert(away);
    let segment = c.close_first_segment(leader).await;
    // The recall waits for a frame that never arrives.
    let (_never, frame) = oneshot::channel();
    *c.net.in_flight.lock().unwrap() = Some(frame);
    let g = c.group(leader);
    let replacing = tokio::spawn(async move {
        g.replace_segment(segment.start, segment.through, || panic!("installed"))
            .await
    });
    while c.net.phase.load(Ordering::SeqCst) == BEFORE {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    replacing.abort();
    assert!(replacing.await.unwrap_err().is_cancelled());
    c.net.cut.lock().unwrap().remove(&away);
    committed_until(&c.group(away), segment.last).await;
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
        let mut line = Line(format!("{} ", event.metadata().level()));
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn a_handover_logs_the_group_stop_at_info() {
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    within(handed_over(false)).await.expect("in time");
    let lines = lines.0.lock().unwrap();
    let mut stops = lines.iter().filter(|l| l.contains("raft group stopped"));
    let line = stops.next().expect("the old leader logged its stop");
    assert!(line.starts_with("INFO ") && line.contains(LOST), "{line}");
    assert!(stops.next().is_none(), "{lines:#?}");
}

#[tokio::test]
async fn a_failed_write_logs_the_group_stop_at_error() {
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    let mut env = Env::real(tokio::runtime::Handle::current());
    let full = Arc::new(AtomicBool::new(false));
    let fail = full.clone();
    env.fs = hooked(env.fs, move |call| {
        if matches!(call, FsCall::WriteAt { .. }) && fail.load(Ordering::SeqCst) {
            Then::Fail(std::io::Error::other("disk full"))
        } else {
            Then::Forward
        }
    });
    let c = Cluster::start_in(env, 1, CACHE_BYTES, |_| None).await;
    let group = c.group(c.leader().await);
    full.store(true, Ordering::SeqCst);
    let error = within(group.propose(policy(1))).await.unwrap().unwrap_err();
    assert!(error.contains("disk full"), "{error}");
    let lines = lines.0.lock().unwrap();
    assert!(
        lines.iter().any(|l| l.starts_with("ERROR ")
            && l.contains("raft group stopped")
            && l.contains("disk full")),
        "{lines:#?}"
    );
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
