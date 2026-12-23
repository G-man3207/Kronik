//! One replica of a Raft group: the core, its `raft.state`, its log and the
//! messages it sends (docs/design/m16-cluster.md §2–§4). One task drives it;
//! everything else talks to it through [`Group`].
//!
//! The log has one writer at a time. A follower, and a leader before its
//! node starts, writes through its [`Replica`]. Once a leader's node runs,
//! the node's log writer owns the files: it reserves each batch here
//! ([`Group::reserve`]) and learns the commit index from the channel it
//! attached ([`Group::attach_writer`]). A leader that loses its leadership
//! while a writer is attached cannot give the files back; the group then
//! stops and its member exits (ADR 0169).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use bytes::{Bytes, BytesMut};
use kronik_core::env::{BoxFuture, Env};
use kronik_core::ids::Lsn;
use kronik_log::{EnvelopeReader, LogConfig, Replica, Reservation, Stop, split_envelopes};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::raft::{
    self, Base, Envelope, Index, Membership, Msg, NodeId, PeerStatus, Persistent, Raft, Role, Step,
};
use crate::wire::{self, GroupId};

/// Where a group's messages go: the member's transport.
pub trait Outbox: Send + Sync + 'static {
    fn send(&self, group: GroupId, env: Envelope, entries: Bytes);
    /// Drops the appends of `group` with an entry in `first ..= last` that
    /// `send` was given and that have not started on their way, and resolves
    /// once none that has is still on its way: those entries' image is about
    /// to be replaced ([`Group::replace_segment`]).
    fn recall(&self, group: GroupId, first: Lsn, last: Lsn) -> BoxFuture<'static, ()>;
    /// Drops the `TimeoutNow` of `group` that `send` was given and that have
    /// not started on their way: the leader gave that transfer up and goes
    /// on appending, so its target must not campaign on it later (#1416).
    fn withdraw_timeout_now(&self, group: GroupId);
}

/// Appends a record through the node whose writer owns a leader's log.
pub type AppendFn = Arc<dyn Fn(Record) -> BoxFuture<'static, Result<Lsn, String>> + Send + Sync>;

/// The largest append message, in bytes of entries. One entry always goes,
/// and a larger one goes alone (#1413).
const MAX_MESSAGE_BYTES: usize = 8 << 20;
/// The cache of recent entries of a group that is the only one on its
/// member, in bytes.
pub const CACHE_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupStatus {
    pub term: u64,
    pub role: Option<Role>,
    pub leader: Option<NodeId>,
    /// The leader while this replica has heard from it within an election
    /// timeout ([`Raft::live_leader`]).
    pub live_leader: Option<NodeId>,
    pub commit: Index,
    pub last: Index,
    pub persisted: Index,
    /// The latest configuration in the log, in force here once appended.
    pub membership: Membership,
    /// The index of [`GroupStatus::membership`]. While `commit` is below it,
    /// the configuration may not be on a majority, and the one before it is
    /// still the committed one (#1540).
    pub membership_index: Index,
    pub peers: Vec<PeerStatus>,
    /// A leader whose first entry of its term committed.
    pub ready: bool,
    /// A leader that hands its leadership over, and takes no entries until
    /// that is done or given up.
    pub transferring: bool,
    /// A node's writer owns the log.
    pub writer: bool,
    /// Why the group stopped, if it did.
    pub fatal: Option<Stop>,
}

impl GroupStatus {
    /// A group that stopped while it led still has the role.
    pub fn leads(&self) -> bool {
        self.role == Some(Role::Leader) && self.fatal.is_none()
    }

    /// It stopped because it lost a leadership while a node's writer owned
    /// its log, or was told to stop ([`Stop::LostLeadership`]): opening it
    /// again from disk is the restart of a follower.
    pub fn restartable(&self) -> bool {
        self.fatal.as_ref().is_some_and(Stop::is_lost_leadership)
    }

    pub fn stopped_while_leading(&self, term: u64) -> bool {
        self.restartable() && self.role == Some(Role::Leader) && self.term == term
    }
}

/// The text a group's stop by a lost leadership starts with.
const LOST: &str = "leadership lost";

/// The stop of a leader that starts a new term while a node's writer owns
/// the log: the leadership the writer appends under went, and came back in
/// a term the writer knows nothing of. As for any other lost leadership, the
/// writer's appends are in doubt and the member follows on (#1179).
fn new_term_under_a_writer() -> Stop {
    Stop::LostLeadership("leadership changed while a node's writer owns the log".into())
}

pub struct GroupConfig {
    pub id: GroupId,
    pub log: LogConfig,
    pub state: PathBuf,
    pub raft: raft::Config,
    /// Entries known to be committed, such as the applied index.
    pub committed: Index,
    /// Hand the committed cluster records (`ClusterTerm`, `ClusterConfig`,
    /// `ClusterMeta`) after this LSN to [`Group::next_committed`].
    pub deliver_from: Option<Lsn>,
    /// Runs before a follower steps an append that carries entries, with
    /// the sender and the entries; an `Err` drops the message (the leader
    /// sends it again). The member fetches a deployment's code here.
    ///
    /// A hook with nothing to fetch should be ready when first polled: the
    /// driver polls it once. One that is not runs on a task of its own while
    /// the driver goes on ticking, voting and answering, and its append
    /// waits for it (ADR 0174). It is dropped, and the append with it, once
    /// the sender is no longer the leader this replica hears from in the
    /// append's term. A group has one such fetch at a time; other appends
    /// with entries are dropped meanwhile, and the leader sends them again.
    pub before_write: Option<BeforeWrite>,
    /// Side effects tied to the durable log, not to an attempted append.
    pub follower_log: Option<Arc<dyn FollowerLog>>,
    /// The bytes of recent entries kept in memory for followers.
    pub cache_bytes: usize,
}

/// See [`GroupConfig::before_write`].
pub type BeforeWrite =
    Arc<dyn Fn(NodeId, Bytes) -> BoxFuture<'static, Result<(), String>> + Send + Sync>;

/// Files prepared beside the driver for a possible truncation. Publish
/// them only if Raft actually replaces that suffix. A dropped fetch or
/// refused append drops the preparation too.
pub type BeforeTruncate = Box<dyn FnOnce() -> Result<(), String> + Send>;
type Prepared = Result<Option<BeforeTruncate>, String>;

/// The follower's copies of data that an erasure in its log removes.
pub trait FollowerLog: Send + Sync {
    /// After torn-tail recovery, before this replica can vote or lead.
    fn recover(&self) -> BoxFuture<'_, Result<(), String>>;
    /// Fetch what a cut at `at` would undo, including references in the
    /// replacement entries. A snapshot installation has no such entries.
    fn prepare_truncate(
        self: Arc<Self>,
        from: NodeId,
        at: Lsn,
        replacement: Option<(Lsn, Bytes)>,
    ) -> BoxFuture<'static, Prepared>;
    /// Only newly appended erasures, after fsync but before AppendReply.
    fn written(&self, erasures: Vec<(Lsn, pb::Erasure)>) -> BoxFuture<'_, Result<(), String>>;
}

/// How many segments go between two other inputs: each is a delete and a
/// directory's fsync, and a follower that answers no heartbeat for an
/// election timeout costs its leader the lease.
const TRIM_BATCH: usize = 8;

enum Input {
    Tick,
    Stop,
    Message(Box<Envelope>, Bytes),
    Reserve {
        first: Lsn,
        count: u64,
        entries: Bytes,
        done: oneshot::Sender<Result<Reservation, Stop>>,
    },
    Persisted(Lsn),
    Propose {
        record: Box<Record>,
        done: oneshot::Sender<Result<Lsn, String>>,
    },
    Membership {
        next: Membership,
        done: oneshot::Sender<Result<Lsn, String>>,
    },
    Transfer(NodeId),
    Trim {
        first: Lsn,
        done: oneshot::Sender<Result<Base, String>>,
    },
    Install {
        base: Base,
        repair: Option<BeforeTruncate>,
        observed: Option<(u64, u64)>,
        done: oneshot::Sender<Result<bool, String>>,
    },
    AttachWriter {
        commits: mpsc::UnboundedSender<Result<Lsn, Stop>>,
        append: AppendFn,
        done: oneshot::Sender<Result<(), String>>,
    },
    /// The running fetch ended: `None` when the driver gave it up.
    Fetched(Option<Prepared>),
    /// A closed segment's image is about to be replaced: send none of its
    /// entries until [`Input::SegmentRewritten`], and answer with the
    /// outbox's recall of those sent before ([`Group::replace_segment`]).
    FenceSegment {
        start: Lsn,
        through: Lsn,
        done: oneshot::Sender<BoxFuture<'static, ()>>,
    },
    /// A closed segment's image was replaced in place, or its replacement
    /// given up: drop it from the reader and the entry cache, lift its
    /// fence, then answer.
    SegmentRewritten {
        start: Lsn,
        through: Lsn,
        done: oneshot::Sender<()>,
    },
}

/// An append whose [`GroupConfig::before_write`] fetch runs off the driver.
/// Dropping it ends the fetch at its next await.
struct Held {
    env: Envelope,
    first: Lsn,
    entries: Bytes,
    _fetch: oneshot::Sender<()>,
}

/// Ends a [`Group::replace_segment`]'s fence when dropped.
struct Lift {
    tx: mpsc::UnboundedSender<Input>,
    start: Lsn,
    through: Lsn,
    done: Option<oneshot::Sender<()>>,
}

impl Drop for Lift {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = self.tx.send(Input::SegmentRewritten {
                start: self.start,
                through: self.through,
                done,
            });
        }
    }
}

struct Shared {
    status: Mutex<GroupStatus>,
    changed: Notify,
    commit: AtomicU64,
    /// A conflicting suffix can change the erasures without changing the
    /// length of the log or the term of the leader sending it.
    erasure_gen: AtomicU64,
    /// The last LSN handed to `next_committed`'s queue (or skipped).
    delivered: AtomicU64,
    /// Committed records not yet taken by [`Group::next_committed`].
    committed: Mutex<std::collections::VecDeque<(Lsn, Record)>>,
}

/// The handle to a group's task. Cheap to clone.
#[derive(Clone)]
pub struct Group {
    pub id: GroupId,
    follower_log: Option<Arc<dyn FollowerLog>>,
    tx: mpsc::UnboundedSender<Input>,
    shared: Arc<Shared>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Group {
    /// Opens the group's log and state and starts its task. A missing
    /// `raft.state` is a replica that has never been told its group: it
    /// waits for a leader to send it one.
    pub async fn open(
        env: &Env,
        cfg: GroupConfig,
        outbox: Arc<dyn Outbox>,
    ) -> Result<Group, String> {
        let mut p = wire::load_state(env, &cfg.state).await?.unwrap_or_default();
        let (mut replica, _) = Replica::open(env, cfg.log.clone())
            .await
            .map_err(|e| e.to_string())?;
        if p.base.0 >= replica.next_lsn() {
            // A crash between the state and the log of an install.
            replica
                .reset(p.base.0 + 1)
                .await
                .map_err(|e| e.to_string())?;
        }
        if let Some(log) = &cfg.follower_log {
            log.recover().await?;
        }
        let last = replica.next_lsn().saturating_sub(1);
        // Retention deleted segments since the state was saved, or before
        // this log was a group's: committed history of term 0. A state from
        // before compaction has term 0 for any base.
        p.base.0 = p.base.0.max(replica.first_lsn().saturating_sub(1));
        p.base.1 = p.term_of(p.base.0);
        // The records of that history are no cluster's.
        let history = if p.base.1 == 0 { p.base.0 } else { 0 };
        let deliver_from = cfg.deliver_from.map(|d| d.max(history));
        let raft = Raft::new(cfg.raft.clone(), p, last, cfg.committed);
        let shared = Arc::new(Shared {
            status: Mutex::new(GroupStatus::default()),
            changed: Notify::new(),
            commit: AtomicU64::new(raft.commit()),
            erasure_gen: AtomicU64::new(0),
            delivered: AtomicU64::new(deliver_from.unwrap_or(0)),
            committed: Mutex::new(Default::default()),
        });
        let (tx, rx) = mpsc::unbounded_channel();
        let driver = Driver {
            env: env.clone(),
            id: cfg.id,
            state_path: cfg.state,
            reader: EnvelopeReader::new(env.clone(), cfg.log.dir.clone()),
            raft,
            replica: Some(replica),
            writer: None,
            outbox,
            cache: Cache {
                limit: cfg.cache_bytes,
                ..Cache::default()
            },
            shared: shared.clone(),
            published: 0,
            applied: deliver_from.unwrap_or(Lsn::MAX),
            before_write: cfg.before_write,
            follower_log: cfg.follower_log.clone(),
            held: None,
            fetching: false,
            inputs: tx.downgrade(),
            pending: Vec::new(),
            promotion: None,
            waiting: None,
            was_leader: false,
            dropped: BTreeMap::new(),
            fenced: Vec::new(),
        };
        *lock(&shared.status) = driver.status();
        env.spawn("raft-group", Box::pin(driver.run(rx)));
        Ok(Group {
            id: cfg.id,
            follower_log: cfg.follower_log,
            tx,
            shared,
        })
    }

    fn send(&self, input: Input) {
        let _ = self.tx.send(input);
    }

    pub fn tick(&self) {
        self.send(Input::Tick);
    }

    /// Stops the group, as a restart of its member would; a node's writer
    /// that owns its log fails.
    pub fn stop(&self) {
        self.send(Input::Stop);
    }

    pub fn deliver(&self, env: Envelope, entries: Bytes) {
        self.send(Input::Message(Box::new(env), entries));
    }

    /// Replaces the image of the closed segment `start ..= through` with
    /// the one `install` puts in its place, and returns once the group
    /// sends the new image (#1414). A follower stores the envelopes it is
    /// sent and does not ask again, so none of the old image may reach one
    /// after `install`: the group stops sending these entries, its outbox
    /// drops the appends of them it still holds and waits for those on
    /// their way ([`Outbox::recall`]), and only then `install` runs. The
    /// entries go again once it has, read from the new file. A stopped
    /// group sends nothing, and `install` runs at once.
    pub async fn replace_segment<T>(
        &self,
        start: Lsn,
        through: Lsn,
        install: impl FnOnce() -> T,
    ) -> T {
        let (done, recalled) = oneshot::channel();
        let (lifted, rx) = oneshot::channel();
        // Lifts the fence even when this future is dropped before it ends.
        let lift = Lift {
            tx: self.tx.clone(),
            start,
            through,
            done: Some(lifted),
        };
        self.send(Input::FenceSegment {
            start,
            through,
            done,
        });
        if let Ok(recall) = recalled.await {
            recall.await;
        }
        let out = install();
        drop(lift);
        let _ = rx.await;
        out
    }

    pub fn status(&self) -> GroupStatus {
        lock(&self.shared.status).clone()
    }

    pub fn commit(&self) -> Lsn {
        self.shared.commit.load(Ordering::Acquire)
    }

    /// Waits until `f` holds for the status, re-checking on every change.
    pub async fn wait_for(&self, f: impl Fn(&GroupStatus) -> bool) -> GroupStatus {
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let status = self.status();
            if f(&status) {
                return status;
            }
            notified.await;
        }
    }

    /// The LSN through which committed cluster records were queued.
    pub fn delivered(&self) -> Lsn {
        self.shared.delivered.load(Ordering::Acquire)
    }

    /// A committed cluster record if one is queued.
    pub fn try_committed(&self) -> Option<(Lsn, Record)> {
        lock(&self.shared.committed).pop_front()
    }

    /// The next committed cluster record, for a group that delivers them.
    pub async fn next_committed(&self) -> (Lsn, Record) {
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(c) = lock(&self.shared.committed).pop_front() {
                return c;
            }
            notified.await;
        }
    }

    /// Appends `record` as this leader's, through the group's own log
    /// (the metadata group, or a shard before its node starts); resolves
    /// with its LSN once it commits.
    pub async fn propose(&self, record: Record) -> Result<Lsn, String> {
        let (done, rx) = oneshot::channel();
        self.send(Input::Propose {
            record: Box::new(record),
            done,
        });
        rx.await.map_err(|_| "the group stopped".to_owned())?
    }

    /// Changes the group's voters (by at most one) and learners; resolves
    /// once the change commits.
    pub async fn change_membership(&self, next: Membership) -> Result<Lsn, String> {
        let (done, rx) = oneshot::channel();
        self.send(Input::Membership { next, done });
        rx.await.map_err(|_| "the group stopped".to_owned())?
    }

    /// Hands the leadership to `to` once its log has caught up. A batch that
    /// a node's writer reserves meanwhile waits: it is refused when the
    /// leadership goes, and goes on when the leader gives the transfer up, an
    /// election timeout after it began. Until then another call does nothing.
    pub fn transfer_leadership(&self, to: NodeId) {
        self.send(Input::Transfer(to));
    }

    /// Deletes the closed segments of this replica's log that hold nothing
    /// from `first` on, as far as it has committed (and delivered), and
    /// returns the log's base then. A log that a node's writer owns keeps
    /// its files: the node's retention deleted what is below `first`.
    pub async fn trim(&self, first: Lsn) -> Result<Base, String> {
        let mut at = None;
        loop {
            let (done, rx) = oneshot::channel();
            self.send(Input::Trim { first, done });
            let base = rx.await.map_err(|_| "the group stopped".to_owned())??;
            if at.replace(base.index) == Some(base.index) {
                return Ok(base);
            }
        }
    }

    /// Replaces this replica's log with an empty one after `base`, which the
    /// group's leader committed and compacted, unless the log holds it or
    /// may still receive it ([`Raft::lacks`]; `false`). What stands for the
    /// entries is durable before the call.
    pub async fn install(&self, base: Base) -> Result<bool, String> {
        let (done, rx) = oneshot::channel();
        // The snapshot replaces the whole log. Its fetch may have skipped
        // a subject because of an erasure in the log about to go away.
        let (repair, observed) = if let Some(log) = &self.follower_log {
            let status = self.status();
            let leader = status.live_leader.ok_or("no leader for the snapshot")?;
            let generation = self.shared.erasure_gen.load(Ordering::Acquire);
            let repair = log.clone().prepare_truncate(leader, 1, None).await?;
            (repair, Some((status.term, generation)))
        } else {
            (None, None)
        };
        self.send(Input::Install {
            base,
            repair,
            observed,
            done,
        });
        rx.await.map_err(|_| "the group stopped".to_owned())?
    }

    /// Hands the log to a node's writer: this leader's first entry has
    /// committed, so everything in the log has. Returns the replication the
    /// writer is opened with.
    pub async fn attach_writer(&self, append: AppendFn) -> Result<kronik_log::Replicated, String> {
        let (commits, commits_rx) = mpsc::unbounded_channel();
        let (done, rx) = oneshot::channel();
        self.send(Input::AttachWriter {
            commits,
            append,
            done,
        });
        rx.await.map_err(|_| "the group stopped".to_owned())??;
        Ok(kronik_log::Replicated::new(
            Arc::new(Hook {
                group: self.clone(),
            }),
            commits_rx,
        ))
    }
}

/// The node writer's side of [`Group::attach_writer`].
struct Hook {
    group: Group,
}

impl kronik_log::Replication for Hook {
    fn reserve(
        &self,
        first: Lsn,
        count: u64,
        entries: Bytes,
    ) -> BoxFuture<'static, Result<Reservation, Stop>> {
        let (done, rx) = oneshot::channel();
        self.group.send(Input::Reserve {
            first,
            count,
            entries,
            done,
        });
        let group = self.group.clone();
        Box::pin(async move {
            // Unanswered: the group stopped before it read the reserve, and
            // its status says why.
            rx.await.map_err(|_| {
                group
                    .status()
                    .fatal
                    .unwrap_or_else(|| "the group stopped".into())
            })?
        })
    }

    fn persisted(&self, last: Lsn) {
        self.group.send(Input::Persisted(last));
    }
}

/// Recent envelopes by LSN, so that followers are served from memory.
#[derive(Default)]
struct Cache {
    batches: BTreeMap<Lsn, Box<[(Lsn, Bytes)]>>,
    bytes: usize,
    limit: usize,
}

impl Cache {
    fn get(&self, lsn: Lsn) -> Option<&Bytes> {
        let (&first, batch) = self.batches.range(..=lsn).next_back()?;
        let index = usize::try_from(lsn - first).ok()?;
        batch.get(index).map(|(_, bytes)| bytes)
    }

    fn insert(&mut self, lsn: Lsn, bytes: Bytes) {
        self.insert_batch(vec![(lsn, bytes)]);
    }

    fn insert_batch(&mut self, batch: Vec<(Lsn, Bytes)>) {
        let Some(&(first, _)) = batch.first() else {
            return;
        };
        let size = Self::size(&batch);
        if size > self.limit {
            return;
        }
        self.bytes += size;
        if let Some(old) = self.batches.insert(first, batch.into_boxed_slice()) {
            self.bytes -= Self::size(&old);
        }
        while self.bytes > self.limit {
            let Some((_, old)) = self.batches.pop_first() else {
                break;
            };
            self.bytes -= Self::size(&old);
        }
    }

    fn size(batch: &[(Lsn, Bytes)]) -> usize {
        batch.iter().map(|(_, b)| b.len()).sum()
    }

    fn cut(&mut self, from: Lsn) {
        self.drop_range(from, Lsn::MAX);
    }

    /// Drops whole allocations that overlap a truncated or rewritten range.
    fn drop_range(&mut self, from: Lsn, through: Lsn) {
        if through < from {
            return;
        }
        let start = self
            .batches
            .range(..=from)
            .next_back()
            .map_or(from, |(&first, _)| first);
        for (_, batch) in self.batches.extract_if(start..=through, |_, batch| {
            batch.last().is_some_and(|(last, _)| *last >= from)
        }) {
            self.bytes -= Self::size(&batch);
        }
    }
}

/// The sole voter's last reservation, not yet in its segment. Keep its
/// envelope even with a zero-sized cache: there is no disk copy to read.
struct Promotion {
    at: Lsn,
    bytes: Bytes,
    waiter: PromotionWaiter,
}

enum PromotionWaiter {
    Replica(oneshot::Sender<Result<Lsn, String>>),
    Writer(oneshot::Sender<Result<Reservation, Stop>>),
}

struct Driver {
    env: Env,
    id: GroupId,
    state_path: PathBuf,
    reader: EnvelopeReader,
    raft: Raft,
    replica: Option<Replica>,
    writer: Option<(mpsc::UnboundedSender<Result<Lsn, Stop>>, AppendFn)>,
    outbox: Arc<dyn Outbox>,
    cache: Cache,
    shared: Arc<Shared>,
    published: Lsn,
    /// The last record handed to `next_committed`; `Lsn::MAX` when the
    /// group does not deliver them.
    applied: Lsn,
    before_write: Option<BeforeWrite>,
    follower_log: Option<Arc<dyn FollowerLog>>,
    /// The append waiting for its fetch, if one does.
    held: Option<Held>,
    /// A fetch's task runs, held or given up. The next starts once it has
    /// ended, so that a group's hook never runs twice at once.
    fetching: bool,
    /// For a fetch's end; weak, so that the group still stops when its last
    /// handle goes.
    inputs: mpsc::WeakUnboundedSender<Input>,
    /// Proposals waiting for their commit.
    pending: Vec<(Lsn, oneshot::Sender<Result<Lsn, String>>)>,
    promotion: Option<Promotion>,
    /// A writer's [`Input::Reserve`] that came during a transfer. A refused
    /// writer stops, and its group with it: the target would not get the end
    /// of the log, and a transfer given up would still cost the leader its
    /// node (#1999).
    waiting: Option<Input>,
    was_leader: bool,
    /// The first entry of the append last reported as dropped, by follower:
    /// a follower that waits at one entry is reported once.
    dropped: BTreeMap<NodeId, Lsn>,
    /// The closed segments whose image is being replaced, as first and last
    /// entry: none of their entries is sent ([`Input::FenceSegment`]).
    fenced: Vec<(Lsn, Lsn)>,
}

impl Driver {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Input>) {
        while let Some(input) = self.next(&mut rx).await {
            let result = match self.handle(input).await {
                Ok(()) => self.flush().await,
                Err(e) => Err(e),
            };
            if let Err(e) = result {
                if e.is_lost_leadership() {
                    tracing::info!(group = self.id, error = %e, "raft group stopped");
                } else {
                    tracing::error!(group = self.id, error = %e, "raft group stopped");
                }
                if let Some((commits, _)) = &self.writer {
                    let _ = commits.send(Err(e.clone()));
                }
                for (_, done) in self.pending.drain(..) {
                    let _ = done.send(Err(e.to_string()));
                }
                let mut status = self.status();
                status.live_leader = None;
                status.fatal = Some(e);
                *lock(&self.shared.status) = status;
                self.shared.changed.notify_waiters();
                return;
            }
        }
    }

    /// What waited for a transfer goes first once that is given up.
    async fn next(&mut self, rx: &mut mpsc::UnboundedReceiver<Input>) -> Option<Input> {
        match self.waiting.take_if(|_| !self.raft.transferring()) {
            Some(reserve) => Some(reserve),
            None => rx.recv().await,
        }
    }

    async fn handle(&mut self, input: Input) -> Result<(), Stop> {
        match input {
            Input::Reserve { .. } if self.raft.transferring() => self.waiting = Some(input),
            Input::Tick => {
                let transferring = self.raft.transferring();
                self.raft.tick();
                if transferring && !self.raft.transferring() {
                    self.outbox.withdraw_timeout_now(self.id);
                }
            }
            Input::Stop => {
                return Err(Stop::LostLeadership(format!(
                    "{LOST}: the group was stopped"
                )));
            }
            Input::Message(env, entries) => {
                let env = *env;
                let first = match &env.msg {
                    Msg::Append {
                        prev_index, terms, ..
                    } => {
                        let n = kronik_log::envelopes_valid(prev_index + 1, &entries)
                            .map_err(|e| e.to_string());
                        if n != Ok(terms.len() as u64) {
                            tracing::warn!(
                                group = self.id,
                                from = env.from,
                                "dropped a malformed append"
                            );
                            return Ok(());
                        }
                        prev_index + 1
                    }
                    _ => 0,
                };
                let mut prepared = None;
                if first != 0
                    && !entries.is_empty()
                    && (self.before_write.is_some() || self.follower_log.is_some())
                {
                    // One fetch at a time: the leader sends this one again.
                    if self.fetching {
                        return Ok(());
                    }
                    // Polled once: with nothing to fetch, the hook is ready.
                    let mut fetch = self.fetch(&env, &entries);
                    match std::future::poll_fn(|cx| Poll::Ready(fetch.as_mut().poll(cx))).await {
                        Poll::Ready(Ok(repair)) => prepared = repair,
                        Poll::Ready(Err(e)) => {
                            tracing::warn!(group = self.id, from = env.from, error = %e, "an append waits");
                            return Ok(());
                        }
                        // From a leader not heard from yet (a new term's
                        // first message), it waits for the next heartbeat.
                        Poll::Pending if !self.hears(&env) => return Ok(()),
                        Poll::Pending => {
                            self.hold(env, first, entries, fetch);
                            return Ok(());
                        }
                    }
                }
                self.step_message(env, first, entries, prepared).await?;
            }
            Input::Fetched(result) => {
                self.fetching = false;
                let (Some(held), Some(result)) = (self.held.take(), result) else {
                    return Ok(());
                };
                match result {
                    Ok(prepared) => {
                        self.step_message(held.env, held.first, held.entries, prepared)
                            .await?
                    }
                    Err(e) => {
                        tracing::warn!(group = self.id, from = held.env.from, error = %e, "an append waits");
                    }
                }
            }
            Input::Reserve {
                first,
                count,
                entries,
                done,
            } => {
                if let Err(e) = self.reserve(first, count, &entries).await {
                    // The writer stops; this log's writer is gone. Refused
                    // because the leadership goes, the member follows on,
                    // and the writer stops with the same class.
                    let (writer, group) = if self.raft.role() != Role::Leader {
                        (
                            Stop::LostLeadership(e.clone()),
                            Stop::LostLeadership(format!(
                                "{LOST}: a node's append was refused: {e}"
                            )),
                        )
                    } else {
                        (
                            Stop::Failed(e.clone()),
                            Stop::Failed(format!("a node's append was refused: {e}")),
                        )
                    };
                    let _ = done.send(Err(writer));
                    return Err(group);
                }
                if self.raft.waiting_for_promotion() {
                    self.promotion = Some(Promotion {
                        at: first,
                        bytes: entries,
                        waiter: PromotionWaiter::Writer(done),
                    });
                } else {
                    let _ = done.send(Ok(Reservation::Append));
                }
            }
            Input::Persisted(lsn) => self.raft.local_persisted(lsn),
            Input::Propose { record, done } => self.propose(*record, done).await?,
            Input::Membership { next, done } => {
                if let Err(e) = self.raft.check_config(&next) {
                    let _ = done.send(Err(e.to_string()));
                    return Ok(());
                }
                let record = Record::ClusterConfig(pb::ClusterConfig {
                    voters: next.voters.iter().copied().collect(),
                    learners: next.learners.iter().copied().collect(),
                });
                self.propose(record, done).await?;
            }
            Input::Transfer(_) if self.raft.transferring() => {}
            Input::Transfer(to) => {
                if let Err(e) = self.raft.transfer_leadership(to) {
                    tracing::warn!(group = self.id, error = %e, "leadership transfer refused");
                }
            }
            Input::Trim { first, done } => {
                let first = match self.replica.as_mut() {
                    Some(replica) => {
                        let known = self.raft.commit().min(self.applied) + 1;
                        match replica.trim(first.min(known), TRIM_BATCH).await {
                            Ok(first) => first,
                            Err(e) => {
                                let _ = done.send(Err(e.to_string()));
                                return Ok(());
                            }
                        }
                    }
                    None => first,
                };
                self.raft.compact(first.saturating_sub(1));
                let _ = done.send(Ok(self.raft.base()));
            }
            Input::Install {
                base,
                repair,
                observed,
                done,
            } => {
                // A concurrent append could change which subjects the
                // snapshot must restore. Let the next pass prepare again.
                let stale = observed.is_some_and(|at| {
                    self.fetching
                        || at
                            != (
                                self.raft.term(),
                                self.shared.erasure_gen.load(Ordering::Acquire),
                            )
                });
                let lacks = !stale && self.raft.lacks(base.index, base.term);
                let result = match lacks {
                    true => {
                        if let Some(restore) = repair {
                            restore()?;
                            self.shared.erasure_gen.fetch_add(1, Ordering::Release);
                        }
                        self.install(base).await.map(|()| true)
                    }
                    false => Ok(false),
                };
                let failed = result.as_ref().err().cloned();
                let _ = done.send(result);
                if let Some(e) = failed {
                    return Err(e.into());
                }
            }
            Input::AttachWriter {
                commits,
                append,
                done,
            } => {
                if !self.raft.leader_ready() || self.replica.is_none() {
                    let _ = done.send(Err("not a ready leader".into()));
                    return Ok(());
                }
                let last = self.raft.last_index();
                if self.raft.commit() != last {
                    let _ = done.send(Err("the log holds uncommitted entries".into()));
                    return Ok(());
                }
                self.replica = None;
                let _ = commits.send(Ok(last));
                self.writer = Some((commits, append));
                let _ = done.send(Ok(()));
            }
            Input::FenceSegment {
                start,
                through,
                done,
            } => {
                self.fenced.push((start, through));
                let _ = done.send(self.outbox.recall(self.id, start, through));
            }
            Input::SegmentRewritten {
                start,
                through,
                done,
            } => {
                self.reader.forget_segment(start);
                self.cache.drop_range(start, through);
                if let Some(i) = self.fenced.iter().position(|f| *f == (start, through)) {
                    self.fenced.swap_remove(i);
                }
                let _ = done.send(());
            }
        }
        Ok(())
    }

    /// A cut can undo a previous fetch filter. Stage the missing files
    /// on the same cancellable task as the append's other prerequisites.
    fn fetch(&self, env: &Envelope, entries: &Bytes) -> BoxFuture<'static, Prepared> {
        let fetch = self
            .before_write
            .as_ref()
            .map(|hook| hook(env.from, entries.clone()));
        let repair = self.follower_log.as_ref().and_then(|log| {
            let Msg::Append {
                prev_index,
                prev_term,
                terms,
                ..
            } = &env.msg
            else {
                return None;
            };
            if env.term < self.raft.term()
                || self
                    .raft
                    .term_at(*prev_index)
                    .is_some_and(|t| t != *prev_term)
            {
                return None;
            }
            let at = self.raft.write_from(*prev_index, terms)?;
            (at <= self.raft.last_index()).then(|| {
                log.clone()
                    .prepare_truncate(env.from, at, Some((*prev_index + 1, entries.clone())))
            })
        });
        Box::pin(async move {
            if let Some(fetch) = fetch {
                fetch.await?;
            }
            match repair {
                Some(repair) => repair.await,
                None => Ok(None),
            }
        })
    }

    /// Steps a message whose entries, if any, have what they need.
    async fn step_message(
        &mut self,
        env: Envelope,
        first: Lsn,
        entries: Bytes,
        prepared: Option<BeforeTruncate>,
    ) -> Result<(), Stop> {
        let step = self.raft.step(env).map_err(|e| e.to_string())?;
        if let Step::Write {
            truncate,
            entries: range,
        } = step
        {
            self.write(truncate, range, first, entries, prepared)
                .await?;
        }
        Ok(())
    }

    /// Runs an append's pending fetch on a task of its own; the append waits
    /// in `held` until it ends or [`Driver::flush`] drops it.
    fn hold(
        &mut self,
        env: Envelope,
        first: Lsn,
        entries: Bytes,
        fetch: BoxFuture<'static, Prepared>,
    ) {
        self.fetching = true;
        let (handle, dropped) = oneshot::channel::<()>();
        let inputs = self.inputs.clone();
        self.env.spawn(
            "raft-fetch",
            Box::pin(async move {
                let result = tokio::select! {
                    biased;
                    result = fetch => Some(result),
                    _ = dropped => None,
                };
                if let Some(tx) = inputs.upgrade() {
                    let _ = tx.send(Input::Fetched(result));
                }
            }),
        );
        self.held = Some(Held {
            env,
            first,
            entries,
            _fetch: handle,
        });
    }

    /// Whether `env`'s sender leads this replica's term and was heard from
    /// within an election timeout.
    fn hears(&self, env: &Envelope) -> bool {
        env.term == self.raft.term() && self.raft.live_leader() == Some(env.from)
    }

    /// A leader's own record: through the node's writer once it owns the
    /// log (its reserve proposes it), else through the replica.
    /// A proposal through the writer, or this replica's own append. A
    /// proposal the core refuses (not the leader) fails alone; a failed write
    /// of an entry the core has reserved stops the group, as a failed log
    /// write stops a node: the entry is counted but not in the log.
    async fn propose(
        &mut self,
        record: Record,
        done: oneshot::Sender<Result<Lsn, String>>,
    ) -> Result<(), String> {
        if let Some((_, append)) = &self.writer {
            let append = append.clone();
            self.env.spawn(
                "raft-propose",
                Box::pin(async move {
                    let _ = done.send(append(record).await);
                }),
            );
            return Ok(());
        }
        let at = match self.reserve_own(&record) {
            Ok(at) => at,
            Err(e) => {
                let _ = done.send(Err(e));
                return Ok(());
            }
        };
        if self.raft.waiting_for_promotion() {
            let mut bytes = Vec::new();
            kronik_log::encode_entry(at, &record, &mut bytes);
            self.promotion = Some(Promotion {
                at,
                bytes: Bytes::from(bytes),
                waiter: PromotionWaiter::Replica(done),
            });
            return Ok(());
        }
        match self.append_own(at, record).await {
            Ok(lsn) => {
                self.pending.push((lsn, done));
                Ok(())
            }
            Err(e) => {
                let _ = done.send(Err(e.clone()));
                Err(e)
            }
        }
    }

    /// Reserve a node writer's batch and persist the state before it writes.
    /// A configuration has a batch of its own, so a held promotion can be
    /// replaced without discarding or renumbering any other record.
    async fn reserve(&mut self, first: Lsn, count: u64, entries: &Bytes) -> Result<(), String> {
        if self.writer.is_none() {
            return Err("no writer is attached".into());
        }
        let parts = split_envelopes(first, entries).map_err(|e| e.to_string())?;
        if parts.len() as u64 != count {
            return Err(format!(
                "{count} entries announced, {} encoded",
                parts.len()
            ));
        }
        let at = match config_of(entries)? {
            Some(next) if self.raft.check_config(&next).is_ok() => self.raft.propose_config(next),
            Some(_) => {
                // Two changes raced: this one stays a record without
                // effect, the caller sees the membership unchanged.
                tracing::warn!(
                    group = self.id,
                    lsn = first,
                    "a membership change was refused"
                );
                self.raft.propose(count)
            }
            None => self.raft.propose(count),
        }
        .map_err(|e| e.to_string())?;
        if at != first {
            return Err(format!(
                "the log writes at {first}, the group reserved {at}"
            ));
        }
        if !self.raft.waiting_for_promotion() {
            self.cache.insert_batch(parts);
        }
        self.persist().await
    }

    /// Reserves the entry of a record of this leader's own.
    fn reserve_own(&mut self, record: &Record) -> Result<Lsn, String> {
        if self.replica.is_none() {
            return Err("a node's writer owns this log".into());
        }
        match record {
            Record::ClusterConfig(c) => self.raft.propose_config(Membership {
                voters: c.voters.iter().copied().collect(),
                learners: c.learners.iter().copied().collect(),
            }),
            _ => self.raft.propose(1),
        }
        .map_err(|e| e.to_string())
    }

    /// Appends a record of this leader's own, reserved at `at`, through its
    /// replica.
    async fn append_own(&mut self, at: Lsn, record: Record) -> Result<Lsn, String> {
        self.persist().await?;
        let replica = self
            .replica
            .as_mut()
            .ok_or_else(|| "a node's writer owns this log".to_owned())?;
        let (lsn, bytes) = replica
            .append_record(&record)
            .await
            .map_err(|e| e.to_string())?;
        if lsn != at {
            return Err(format!(
                "STORAGE_CORRUPT: the log wrote {lsn}, the group reserved {at}"
            ));
        }
        self.cache.insert(lsn, bytes);
        self.raft.local_persisted(lsn);
        Ok(lsn)
    }

    /// A follower's write: truncate, persist the state, append.
    async fn write(
        &mut self,
        truncate: Option<Index>,
        range: Option<(Index, Index)>,
        first: Lsn,
        entries: Bytes,
        prepared: Option<BeforeTruncate>,
    ) -> Result<(), Stop> {
        let Some(replica) = self.replica.as_mut() else {
            return Err(Stop::LostLeadership(format!(
                "{LOST} to member {} in term {}: this member restarts as a follower",
                self.raft.leader().unwrap_or(0),
                self.raft.term()
            )));
        };
        if let Some(t) = truncate {
            if let Some(restore) = prepared {
                restore()?;
                self.shared.erasure_gen.fetch_add(1, Ordering::Release);
            }
            replica.truncate(t).await.map_err(|e| e.to_string())?;
            self.cache.cut(t);
            self.reader.forget();
        }
        self.persist().await?;
        if let Some((lo, hi)) = range {
            let mut parts = split_envelopes(first, &entries).map_err(|e| e.to_string())?;
            let skip = (lo - first) as usize;
            let start: usize = parts.drain(..skip).map(|(_, b)| b.len()).sum();
            let buf = if entries.len() - start <= self.cache.limit {
                let buf = Bytes::copy_from_slice(&entries[start..]);
                let mut rest = buf.clone();
                for (_, b) in &mut parts {
                    *b = rest.split_to(b.len());
                }
                buf
            } else {
                entries.slice(start..)
            };
            drop(entries);
            let replica = self
                .replica
                .as_mut()
                .ok_or_else(|| "the replica is gone".to_owned())?;
            let last = replica.append(lo, buf).await.map_err(|e| e.to_string())?;
            if last != hi {
                return Err(Stop::Failed(format!(
                    "STORAGE_CORRUPT: wrote through {last}, expected {hi}"
                )));
            }
            let mut erasures = Vec::new();
            for (lsn, b) in &parts {
                if b[16] == kronik_proto::kind::ERASURE
                    && let Record::Erasure(e) =
                        Record::decode(b[16], &b[kronik_log::ENVELOPE_LEN..])
                            .map_err(|e| format!("erasure at {lsn}: {e}"))?
                {
                    erasures.push((*lsn, e));
                }
            }
            self.cache.insert_batch(parts);
            if !erasures.is_empty()
                && let Some(log) = &self.follower_log
            {
                log.written(erasures).await?;
                self.shared.erasure_gen.fetch_add(1, Ordering::Release);
            }
            self.raft.local_persisted(hi);
        }
        Ok(())
    }

    /// The entries that did not commit go first, then the state names the
    /// snapshot's base, then the log starts after it: a crash in between
    /// leaves a log that ends before the base, which the next open resets.
    async fn install(&mut self, base: Base) -> Result<(), String> {
        let Some(replica) = self.replica.as_mut() else {
            return Err("a node's writer owns this log".into());
        };
        let Base { index, term, .. } = base;
        let had = self.raft.commit();
        replica.truncate(had + 1).await.map_err(|e| e.to_string())?;
        self.held = None;
        self.cache.cut(0);
        self.reader.forget();
        self.raft.install(base);
        self.persist().await?;
        if let Some(replica) = self.replica.as_mut() {
            replica.reset(index + 1).await.map_err(|e| e.to_string())?;
        }
        if self.applied != Lsn::MAX {
            self.applied = self.applied.max(index);
        }
        tracing::info!(
            group = self.id,
            had,
            base = index,
            term,
            "installed a snapshot: the log goes on after it"
        );
        Ok(())
    }

    async fn persist(&mut self) -> Result<(), String> {
        if let Some(p) = self.raft.take_persistent() {
            save(&self.env, &self.state_path, &p).await?;
        }
        Ok(())
    }

    /// Normally the replica owns the log at an election. Only a sole
    /// voter's timed-out reservation can carry its writer into a new term:
    /// the owner did not change, and the term replaces exactly that entry.
    async fn start_term(&mut self, at: Index) -> Result<(), Stop> {
        let term = pb::ClusterTerm {
            term: self.raft.term(),
            leader: self.raft.id(),
            wall_time_ms: self.env.clock.wall_ms(),
        };
        if let Some(p) = self.promotion.take() {
            if at != p.at {
                return Err("the term does not replace the pending promotion".into());
            }
            match p.waiter {
                PromotionWaiter::Writer(done) => {
                    let mut bytes = Vec::new();
                    kronik_log::encode_entry(at, &Record::ClusterTerm(term), &mut bytes);
                    self.cache.insert(at, Bytes::from(bytes));
                    let _ = done.send(Ok(Reservation::ReplacePromotion(term)));
                    return Ok(());
                }
                PromotionWaiter::Replica(done) => {
                    let _ = done.send(Err(kronik_log::LogError::PromotionTimeout.to_string()));
                }
            }
        }
        if self.replica.is_none() {
            return Err(new_term_under_a_writer());
        }
        self.append_own(at, Record::ClusterTerm(term)).await?;
        Ok(())
    }

    /// The learner fsynced the configuration, or we lost the leadership.
    /// Only in the former case can the promotion reach our own log.
    async fn finish_promotion(&mut self, p: Promotion) -> Result<(), String> {
        let leader = self.raft.role() == Role::Leader;
        if leader {
            self.cache.insert(p.at, p.bytes.clone());
        }
        match (leader, p.waiter) {
            (false, PromotionWaiter::Writer(done)) => {
                let _ = done.send(Err(Stop::LostLeadership(LOST.into())));
            }
            (false, PromotionWaiter::Replica(done)) => {
                let _ = done.send(Err(LOST.into()));
            }
            (true, PromotionWaiter::Writer(done)) => {
                let _ = done.send(Ok(Reservation::Append));
            }
            (true, PromotionWaiter::Replica(done)) => {
                let replica = self
                    .replica
                    .as_mut()
                    .ok_or("a node's writer owns this log")?;
                replica
                    .append(p.at, p.bytes)
                    .await
                    .map_err(|e| e.to_string())?;
                self.raft.local_persisted(p.at);
                self.pending.push((p.at, done));
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), Stop> {
        // A fetch lasts while its sender leads this replica's term and is
        // heard from: a leader that is cut off or gone answers nothing.
        if let Some(h) = &self.held
            && !self.hears(&h.env)
        {
            tracing::info!(
                group = self.id,
                from = h.env.from,
                "an append's fetch was given up: its sender no longer leads"
            );
            self.held = None;
        }
        self.persist().await?;
        if let Some(at) = self.raft.take_noop() {
            self.start_term(at).await?;
        } else if !self.raft.waiting_for_promotion()
            && let Some(p) = self.promotion.take()
        {
            self.finish_promotion(p).await?;
        }
        for env in self.raft.take_messages() {
            self.send(env).await;
        }
        let commit = self.raft.commit();
        if commit > self.published {
            self.published = commit;
            self.shared.commit.store(commit, Ordering::Release);
            if let Some((commits, _)) = &self.writer {
                let _ = commits.send(Ok(commit));
            }
            let mut still = Vec::new();
            for (lsn, done) in self.pending.drain(..) {
                if lsn <= commit {
                    let _ = done.send(Ok(lsn));
                } else {
                    still.push((lsn, done));
                }
            }
            self.pending = still;
            self.deliver_committed(commit).await?;
        }
        let leader = self.raft.role() == Role::Leader;
        if self.was_leader && !leader {
            for (_, done) in self.pending.drain(..) {
                let _ = done.send(Err("leadership lost".into()));
            }
            if self.writer.is_some() {
                return Err(Stop::LostLeadership(format!(
                    "{LOST} in term {}: this member restarts as a follower",
                    self.raft.term()
                )));
            }
        }
        self.was_leader = leader;
        let status = self.status();
        let changed = {
            let mut s = lock(&self.shared.status);
            let changed = *s != status;
            *s = status;
            changed
        };
        if changed {
            self.shared.changed.notify_waiters();
        }
        Ok(())
    }

    async fn deliver_committed(&mut self, commit: Lsn) -> Result<(), String> {
        if self.applied == Lsn::MAX {
            return Ok(());
        }
        let mut out = Vec::new();
        while self.applied < commit {
            let from = self.applied + 1;
            let parts = self.entries(from, commit).await?;
            if parts.is_empty() {
                return Err(format!("committed entry {from} is not in the log"));
            }
            for (i, bytes) in parts.iter().enumerate() {
                let lsn = from + i as u64;
                let kind = *bytes.get(16).ok_or("short envelope")?;
                if delivered_kind(kind) {
                    let record =
                        Record::decode(kind, bytes.get(kronik_log::ENVELOPE_LEN..).unwrap_or(&[]))
                            .map_err(|e| format!("STORAGE_CORRUPT: entry {lsn}: {e}"))?;
                    if kind == kronik_proto::kind::STATE_REBASE && record.rebase_switch().is_none()
                    {
                        continue;
                    }
                    out.push((lsn, record));
                }
            }
            self.applied = from + parts.len() as u64 - 1;
        }
        if !out.is_empty() {
            lock(&self.shared.committed).extend(out);
        }
        // Waiters for records also wait for the applied index.
        self.shared.delivered.store(self.applied, Ordering::Release);
        self.shared.changed.notify_waiters();
        Ok(())
    }

    /// Entries `from ..= to`, from memory or disk, up to the message size.
    /// An entry that would take the entries before it past
    /// [`MAX_MESSAGE_BYTES`] waits for the next message, which it starts:
    /// a record of [`kronik_log::MAX_RECORD`] behind others is over the
    /// `/raft` body limit, and one alone fits it (#1413).
    async fn entries(&mut self, from: Lsn, to: Lsn) -> Result<Vec<Bytes>, String> {
        let mut out = Vec::new();
        let mut size = 0;
        let mut lsn = from;
        let fits = |size: usize, b: &Bytes| size == 0 || size + b.len() <= MAX_MESSAGE_BYTES;
        while lsn <= to {
            let staged = self.promotion.as_ref().filter(|p| p.at == lsn);
            if let Some(b) = staged.map(|p| &p.bytes).or_else(|| self.cache.get(lsn)) {
                if !fits(size, b) {
                    break;
                }
                size += b.len();
                out.push(b.clone());
                lsn += 1;
            } else {
                // The read leaves, uncopied, an entry that does not fit
                // (#1541).
                let Some((bytes, n)) = self
                    .reader
                    .read(lsn, to, MAX_MESSAGE_BYTES.saturating_sub(size), size == 0)
                    .await
                    .map_err(|e| e.to_string())?
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                for (_, b) in split_envelopes(lsn, &bytes).map_err(|e| e.to_string())? {
                    size += b.len();
                    out.push(b);
                }
                lsn += n;
            }
            if size >= MAX_MESSAGE_BYTES {
                break;
            }
        }
        Ok(out)
    }

    async fn send(&mut self, mut env: Envelope) {
        let mut data = Bytes::new();
        if let Msg::Append {
            prev_index,
            terms,
            configs,
            ..
        } = &mut env.msg
            && !terms.is_empty()
        {
            let from = *prev_index + 1;
            let mut to = *prev_index + terms.len() as u64;
            // The entries of a segment whose image is being replaced go once
            // the new one is in place: those before them go alone, and the
            // follower's answer to the next heartbeat asks again (#1414).
            for &(start, through) in &self.fenced {
                if from <= through && to >= start {
                    to = to.min(start.saturating_sub(1));
                }
            }
            if to < from {
                return;
            }
            let parts = match self.entries(from, to).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(group = self.id, error = %e, "reading entries for a follower");
                    return;
                }
            };
            if parts.is_empty() {
                // Neither in memory nor in the log's files: the follower's
                // answer to the next heartbeat asks again. What a node's
                // writer has reserved and not yet written is on its way
                // there; an entry that is durable here should be in a file.
                if from <= self.raft.persisted() && self.dropped.insert(env.to, from) != Some(from)
                {
                    tracing::warn!(
                        group = self.id,
                        to = env.to,
                        first = from,
                        "dropped an append: its entries are not in the log"
                    );
                }
                return;
            }
            // Fewer than the core named: its cursor follows what goes (#1541).
            let end = *prev_index + parts.len() as u64;
            self.raft
                .sent_through(env.to, *prev_index + terms.len() as u64, end);
            terms.truncate(parts.len());
            configs.retain(|(i, _)| *i <= end);
            let mut buf = BytesMut::new();
            for b in parts {
                buf.extend_from_slice(&b);
            }
            data = buf.freeze();
        }
        self.outbox.send(self.id, env, data);
    }

    fn status(&self) -> GroupStatus {
        GroupStatus {
            term: self.raft.term(),
            role: Some(self.raft.role()),
            leader: self.raft.leader(),
            live_leader: self.raft.live_leader(),
            commit: self.raft.commit(),
            last: self.raft.last_index(),
            persisted: self.raft.persisted(),
            membership: self.raft.membership(),
            membership_index: self.raft.membership_index(),
            peers: self.raft.peers(),
            ready: self.raft.leader_ready(),
            transferring: self.raft.transferring(),
            writer: self.writer.is_some(),
            fatal: None,
        }
    }
}

/// The records [`Group::next_committed`] hands over: the cluster's own, and
/// the configuration that shard 0 copies to the other shards.
fn delivered_kind(kind: u8) -> bool {
    use kronik_proto::kind as k;
    (k::CLUSTER_TERM..=k::CLUSTER_META).contains(&kind)
        || matches!(
            kind,
            k::DEPLOYMENT
                | k::STATE_REBASE
                | k::GRANT
                | k::LIMITS
                | k::POLICY
                | k::FOREIGN_ACTOR
                | k::SIMULATOR_CONFIG
                | k::SECRET_VERSION
                | k::SECRET_LINK
                | k::PRIVACY_MODE
                | k::ERASURE
        )
}

fn config_of(envelope: &[u8]) -> Result<Option<Membership>, String> {
    if envelope.get(16) != Some(&kronik_proto::kind::CLUSTER_CONFIG) {
        return Ok(None);
    }
    let record = Record::decode(
        kronik_proto::kind::CLUSTER_CONFIG,
        envelope.get(kronik_log::ENVELOPE_LEN..).unwrap_or(&[]),
    )
    .map_err(|e| e.to_string())?;
    let Record::ClusterConfig(c) = record else {
        return Ok(None);
    };
    Ok(Some(Membership {
        voters: c.voters.into_iter().collect(),
        learners: c.learners.into_iter().collect(),
    }))
}

async fn save(env: &Env, path: &std::path::Path, p: &Persistent) -> Result<(), String> {
    wire::save_state(env, path, p)
        .await
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn a_partial_cut_or_eviction_releases_the_whole_batch() {
        let mut cache = Cache {
            limit: 6,
            ..Default::default()
        };
        let batch = || {
            let storage: Arc<[u8]> = Arc::from(&b"first2"[..]);
            let backing = Arc::downgrade(&storage);
            let bytes = Bytes::from_owner(storage);
            (backing, vec![(1, bytes.slice(..5)), (2, bytes.slice(5..))])
        };
        let (backing, entries) = batch();
        cache.insert_batch(entries);
        assert_eq!(&cache.get(2).unwrap()[..], b"2");
        cache.cut(2);
        assert!(backing.upgrade().is_none());
        assert_eq!(cache.bytes, 0);

        let (backing, entries) = batch();
        cache.insert_batch(entries);
        cache.insert(3, Bytes::from_static(b"3"));
        assert!(backing.upgrade().is_none());
        assert_eq!(cache.bytes, 1);
        assert_eq!(&cache.get(3).unwrap()[..], b"3");

        cache.limit = 5;
        let (backing, entries) = batch();
        cache.insert_batch(entries);
        assert!(backing.upgrade().is_none());
        assert_eq!(cache.bytes, 1);
    }

    #[test]
    fn a_rewritten_segment_drops_only_its_cached_entries() {
        let mut cache = Cache {
            limit: 64,
            ..Default::default()
        };
        cache.insert(1, Bytes::from_static(b"old"));
        cache.insert(2, Bytes::from_static(b"also"));
        cache.insert(4, Bytes::from_static(b"later"));
        cache.drop_range(1, 2);
        assert!(cache.get(1).is_none());
        assert!(cache.get(2).is_none());
        assert_eq!(&cache.get(4).unwrap()[..], b"later");
        assert_eq!(cache.bytes, 5);
        cache.drop_range(9, 8);
        assert_eq!(cache.batches.len(), 1);
    }
}
