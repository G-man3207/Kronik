//! A member of the cluster (docs/design/m16-cluster.md §4–§8): its shard
//! groups, their ticks, the members and the shard map it knows, and the
//! membership changes and leadership moves its leaderships make. Shard 0's
//! group is the metadata group: its log carries the cluster's records.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use kronik_core::env::{Env, OpenMode};
use kronik_core::ids::{ActorRef, Lsn};
use kronik_log::LogConfig;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

use crate::group::{BeforeWrite, Group, GroupConfig, GroupStatus, Outbox};
use crate::raft::{self, Base, Envelope, Membership, NodeId, Role};
use crate::wire::{self, GroupId, WireMessage};

/// The metadata group, and the shard of a single node's actors.
pub const SHARD_0: GroupId = 0;

/// How a member reaches the others.
pub trait Network: Send + Sync + 'static {
    fn send(&self, to: NodeId, msg: WireMessage);
    fn set_address(&self, id: NodeId, addr: String);
}

/// What a member opens a shard's group with.
pub struct ShardSetup {
    pub log: LogConfig,
    /// Entries known to be committed (a node's applied index).
    pub committed: Lsn,
    pub before_write: Option<BeforeWrite>,
}

pub struct MemberConfig {
    pub id: NodeId,
    /// `<data>/cluster`.
    pub dir: PathBuf,
    /// The cluster's number of shards (`ClusterShards`).
    pub shards: u32,
    /// One Raft tick. Elections time out after 10 to 20.
    pub tick: Duration,
    /// Shard `s`'s log and prerequisites.
    pub shard: Arc<dyn Fn(GroupId) -> ShardSetup + Send + Sync>,
}

/// What the cluster's records say, as far as this member has read them.
#[derive(Clone, PartialEq, prost::Message)]
struct BookFile {
    #[prost(uint64, tag = "1")]
    applied: u64,
    #[prost(message, repeated, tag = "2")]
    members: Vec<pb::ClusterMember>,
    #[prost(uint32, tag = "3")]
    shards: u32,
    #[prost(message, repeated, tag = "4")]
    pinned: Vec<pb::ActorRef>,
    #[prost(message, optional, tag = "5")]
    barrier: Option<pb::ClusterBarrier>,
    #[prost(message, repeated, tag = "6")]
    configs: Vec<ConfigEntry>,
}

/// A configuration record of shard 0 that the other shards copy.
#[derive(Clone, PartialEq, prost::Message)]
struct ConfigEntry {
    #[prost(uint64, tag = "1")]
    lsn: u64,
    #[prost(uint32, tag = "2")]
    kind: u32,
    #[prost(bytes = "vec", tag = "3")]
    record: Vec<u8>,
}

#[derive(Default)]
struct Book {
    members: BTreeMap<NodeId, pb::ClusterMember>,
    shards: u32,
    pinned: BTreeSet<ActorRef>,
    barrier: Option<pb::ClusterBarrier>,
    /// Shard 0's configuration records by LSN.
    configs: BTreeMap<Lsn, Record>,
    /// The book covers shard 0's log through here at least: a book taken
    /// from a leader with a snapshot.
    floor: Lsn,
}

impl Book {
    fn from_file(file: BookFile) -> Result<Book, String> {
        Ok(Book {
            members: file.members.into_iter().map(|m| (m.node, m)).collect(),
            shards: file.shards,
            pinned: file
                .pinned
                .into_iter()
                .map(|a| ActorRef {
                    kind: a.kind,
                    key: a.key,
                })
                .collect(),
            barrier: file.barrier,
            configs: file
                .configs
                .iter()
                .map(|c| {
                    let record = Record::decode(c.kind as u8, &c.record)
                        .map_err(|e| format!("STORAGE_CORRUPT: a configuration in members: {e}"))?;
                    Ok((c.lsn, record))
                })
                .collect::<Result<_, String>>()?,
            floor: file.applied,
        })
    }

    fn raise_barrier(&mut self, barrier: pb::ClusterBarrier) {
        if (self.barrier.as_ref()).is_some_and(|old| old.epoch >= barrier.epoch) {
            return;
        }
        // Every shard's log has these: they are not copied again, and the
        // book does not keep the subjects they erased.
        self.configs
            .retain(|_, r| !matches!(r, Record::Erasure(e) if e.epoch <= barrier.epoch));
        self.barrier = Some(barrier);
    }

    /// The highest configuration epoch.
    fn epoch(&self) -> u64 {
        let barrier = self.barrier.as_ref().map_or(0, |b| b.epoch);
        let configs = self.configs.values().filter_map(config_epoch);
        configs.max().unwrap_or(0).max(barrier)
    }

    /// The book as a file that covers shard 0's log through `applied`.
    fn to_file(&self, applied: Lsn) -> BookFile {
        BookFile {
            applied: applied.max(self.floor),
            members: self.members.values().cloned().collect(),
            shards: self.shards,
            pinned: self
                .pinned
                .iter()
                .map(|a| pb::ActorRef {
                    kind: a.kind.clone(),
                    key: a.key.clone(),
                })
                .collect(),
            barrier: self.barrier.clone(),
            configs: self
                .configs
                .iter()
                .map(|(lsn, r)| ConfigEntry {
                    lsn: *lsn,
                    kind: u32::from(r.kind()),
                    record: r.encode(),
                })
                .collect(),
        }
    }
}

/// The epoch of a configuration record the other shards copy from shard 0.
pub fn config_epoch(record: &Record) -> Option<u64> {
    match record {
        Record::Deployment(d) => Some(d.epoch),
        Record::Grant(g) => Some(g.epoch),
        Record::Limits(l) => Some(l.epoch),
        Record::Policy(p) => Some(p.epoch),
        Record::ForeignActor(f) => Some(f.epoch),
        Record::SimulatorConfig(c) => Some(c.epoch),
        Record::SecretLink(l) => Some(l.epoch),
        Record::SecretVersion(v) if v.epoch > 0 => Some(v.epoch),
        Record::PrivacyMode(m) => Some(m.epoch),
        Record::Erasure(e) => Some(e.epoch),
        _ => None,
    }
}

pub struct Member {
    pub id: NodeId,
    /// Each shard's group; a group that stopped is replaced by one opened
    /// again from disk ([`Member::restart`]).
    groups: Vec<Mutex<Group>>,
    setup: Arc<dyn Fn(GroupId) -> ShardSetup + Send + Sync>,
    outbox: Arc<dyn Outbox>,
    env: Env,
    dir: PathBuf,
    net: Arc<dyn Network>,
    book: Mutex<Book>,
    /// The LSN through which the book has read shard 0's log: its task reads
    /// the records after they have committed.
    read: AtomicU64,
    /// The LSN through which the saved book covers shard 0's log; held
    /// while the file is replaced.
    saved: tokio::sync::Mutex<Lsn>,
    changes: tokio::sync::Mutex<()>,
    /// Signalled when the book changes, and each time its task has read the
    /// log, further or not.
    pub changed: tokio::sync::Notify,
    /// Signalled by a join that waits for the book to read further.
    asked: tokio::sync::Notify,
}

struct NetOutbox(Arc<dyn Network>);

impl Outbox for NetOutbox {
    fn send(&self, group: GroupId, env: Envelope, entries: Bytes) {
        let to = env.to;
        self.0.send(to, wire::encode(group, &env, entries));
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The state file of shard `s`'s group in `<data>/cluster`.
pub fn state_file(dir: &std::path::Path, s: GroupId) -> PathBuf {
    dir.join(format!("shard-{s}.state"))
}

impl Member {
    /// Opens every shard's group and starts the member's tasks.
    pub async fn start(
        env: &Env,
        cfg: MemberConfig,
        net: Arc<dyn Network>,
    ) -> Result<Arc<Member>, String> {
        let file = load_book(env, &cfg.dir.join("members")).await?;
        for m in file
            .members
            .iter()
            .filter(|m| !m.removed && m.node != cfg.id)
        {
            net.set_address(m.node, m.address.clone());
        }
        let shards = cfg.shards.max(1);
        let outbox: Arc<dyn Outbox> = Arc::new(NetOutbox(net.clone()));
        let mut groups = Vec::with_capacity(shards as usize);
        for s in 0..shards {
            let group = open_group(
                env,
                cfg.id,
                &cfg.dir,
                shards,
                s,
                (cfg.shard)(s),
                (s == SHARD_0).then_some(file.applied),
                outbox.clone(),
            )
            .await?;
            groups.push(Mutex::new(group));
        }
        let saved = file.applied;
        let mut book = Book::from_file(file)?;
        if book.shards == 0 {
            book.shards = shards;
        }
        let member = Arc::new(Member {
            id: cfg.id,
            groups,
            setup: cfg.shard,
            outbox,
            env: env.clone(),
            dir: cfg.dir,
            net,
            book: Mutex::new(book),
            read: AtomicU64::new(saved),
            saved: tokio::sync::Mutex::new(saved),
            changes: tokio::sync::Mutex::new(()),
            changed: tokio::sync::Notify::new(),
            asked: tokio::sync::Notify::new(),
        });
        let ticking = Arc::downgrade(&member);
        let clock = env.clock.clone();
        let tick = cfg.tick;
        env.spawn(
            "cluster-tick",
            Box::pin(async move {
                loop {
                    clock.sleep(tick).await;
                    let Some(m) = ticking.upgrade() else { return };
                    for g in &m.groups {
                        lock(g).tick();
                    }
                }
            }),
        );
        let m = member.clone();
        env.spawn(
            "cluster-records",
            Box::pin(async move { m.apply_records().await }),
        );
        let m = member.clone();
        env.spawn("cluster-manage", Box::pin(async move { m.manage().await }));
        Ok(member)
    }

    /// Raft messages from member `from`.
    pub fn receive(&self, from: NodeId, messages: Vec<WireMessage>) {
        for w in messages {
            if w.to != self.id {
                continue;
            }
            match wire::decode(from, w) {
                Some((group, env, entries)) => match self.group(group) {
                    Some(g) => g.deliver(env, entries),
                    None => tracing::debug!(group, from, "a message for a shard that is not here"),
                },
                None => tracing::debug!(from, "an unknown Raft message"),
            }
        }
    }

    /// The metadata group: shard 0's.
    pub fn meta(&self) -> Group {
        lock(&self.groups[0]).clone()
    }

    pub fn group(&self, shard: GroupId) -> Option<Group> {
        self.groups.get(shard as usize).map(|g| lock(g).clone())
    }

    /// Opens shard `shard`'s group again from disk, as a restarted member
    /// would, once it stopped ([`GroupStatus::restartable`]) and nothing
    /// writes its log any more. Not shard 0: its records feed the book.
    pub async fn restart(&self, shard: GroupId) -> Result<(), String> {
        if shard == SHARD_0 || shard >= self.shards() {
            return Err(format!("shard {shard} cannot restart in place"));
        }
        let group = open_group(
            &self.env,
            self.id,
            &self.dir,
            self.shards(),
            shard,
            (self.setup)(shard),
            None,
            self.outbox.clone(),
        )
        .await?;
        *lock(&self.groups[shard as usize]) = group;
        tracing::info!(shard, "shard group opened again as a follower");
        Ok(())
    }

    pub fn shards(&self) -> u32 {
        self.groups.len() as u32
    }

    /// Shard 0's status.
    pub fn status(&self) -> GroupStatus {
        self.meta().status()
    }

    /// Why a group stopped so that the member must restart: shard 0's
    /// group stopped, or another's for a reason other than a lost
    /// leadership.
    pub fn fatal(&self) -> Option<String> {
        self.groups.iter().enumerate().find_map(|(s, g)| {
            let status = lock(g).status();
            let why = status.fatal.as_ref()?;
            (s == 0 || !status.restartable()).then(|| format!("shard {s}: {why}"))
        })
    }

    pub fn members(&self) -> BTreeMap<NodeId, pb::ClusterMember> {
        lock(&self.book).members.clone()
    }

    /// The member that leads shard 0, if this member knows one.
    pub fn leader(&self) -> Option<pb::ClusterMember> {
        self.leader_of(SHARD_0)
    }

    /// The member that leads `shard`, if this member has heard from it
    /// within an election timeout: a request for the shard does not go to a
    /// leader cut off from this member (#1077).
    pub fn leader_of(&self, shard: GroupId) -> Option<pb::ClusterMember> {
        let leader = self.group(shard)?.status().live_leader?;
        lock(&self.book).members.get(&leader).cloned()
    }

    /// Runs `work`, a request to member `node` as the leader of `shard`,
    /// while this member hears from it as that leader; `None` as soon as it
    /// does not ([`Member::leader_of`]). A request a leader held when it was
    /// cut off or deposed ends within an election timeout, not when the
    /// network's timeouts give up on it.
    pub async fn while_leads<T>(
        &self,
        shard: GroupId,
        node: NodeId,
        work: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        let group = self.group(shard)?;
        tokio::select! {
            biased;
            done = work => Some(done),
            _ = group.wait_for(|s| s.fatal.is_some() || s.live_leader != Some(node)) => None,
        }
    }

    /// The shard of `actor`: shard 0 for a pinned actor, else its hash.
    pub fn shard_of(&self, actor: &ActorRef) -> GroupId {
        let book = lock(&self.book);
        if book.pinned.contains(actor) {
            return SHARD_0;
        }
        kronik_core::ids::shard_of(actor, self.shards())
    }

    /// The last configuration barrier committed on shard 0.
    pub fn barrier(&self) -> Option<pb::ClusterBarrier> {
        lock(&self.book).barrier.clone()
    }

    /// The epoch of the last barrier: every shard has its configuration.
    pub fn barrier_epoch(&self) -> u64 {
        lock(&self.book).barrier.as_ref().map_or(0, |b| b.epoch)
    }

    /// Shard 0's committed configuration records of epochs above `epoch`,
    /// in log order: what a shard at `epoch` copies next.
    pub fn configs_after(&self, epoch: u64) -> Vec<Record> {
        lock(&self.book)
            .configs
            .values()
            .filter(|r| config_epoch(r).is_some_and(|e| e > epoch))
            .cloned()
            .collect()
    }

    /// The highest configuration epoch of shard 0 this member has read.
    pub fn config_epoch(&self) -> u64 {
        lock(&self.book).epoch()
    }

    /// Waits until this member's log of shard 0 has committed through `lsn`:
    /// the member has what its records need ([`GroupConfig::before_write`]),
    /// their keys among it.
    ///
    /// [`GroupConfig::before_write`]: crate::group::GroupConfig::before_write
    pub async fn wait_committed(&self, lsn: Lsn) {
        self.meta().wait_for(|s| s.commit >= lsn).await;
    }

    /// Records a member that listens at `address` and adds it to shard 0 as
    /// a learner; the leaders of the shards add it to theirs and promote it
    /// once it has caught up. Returns the member's id: the one the book has
    /// for a member at `address` that has not left, so that a node that joins
    /// again gets its id back, else the next one. Only on the leader of
    /// shard 0.
    pub async fn add(&self, address: String, gateway: String) -> Result<NodeId, String> {
        // One at a time, from the choice of the id to its record and the
        // learner: joins that overlap do not choose the same id (#1172).
        let _one = self.changes.lock().await;
        let term = self.leading()?.term;
        // The members recorded so far have all committed: those of earlier
        // terms because this leader is ready, those of its own because each
        // was awaited under this lock. The book reads them afterwards.
        self.read_through(self.meta().commit()).await;
        // That was said of one term: a leader between would have recorded
        // members of its own.
        let status = self.leading()?;
        if status.term != term {
            return Err("shard 0's leadership changed".into());
        }
        let members = status.membership.members();
        let node = {
            let book = lock(&self.book);
            let known = (book.members.values()).find(|m| m.address == address && !m.removed);
            match known {
                Some(m) => m.node,
                // An id is never used again.
                None => {
                    let ids = book.members.keys().chain(&members).chain([&self.id]);
                    ids.copied().max().unwrap_or(0) + 1
                }
            }
        };
        self.record(pb::cluster_meta::Change::Member(pb::ClusterMember {
            node,
            address,
            gateway,
            ..Default::default()
        }))
        .await?;
        if !members.contains(&node) {
            let mut next = status.membership;
            next.learners.insert(node);
            change(&self.meta(), next).await?;
        }
        Ok(node)
    }

    /// Shard 0's status, on its leader once it is ready.
    fn leading(&self) -> Result<GroupStatus, String> {
        let status = self.status();
        if status.role != Some(Role::Leader) || !status.ready {
            return Err("this member does not lead shard 0".into());
        }
        Ok(status)
    }

    /// Waits until the book has read shard 0's log through `lsn`, which has
    /// committed.
    async fn read_through(&self, lsn: Lsn) {
        // The group hands the committed records over, and the book's task
        // reads them at its next look. It looks when it is asked: a turn's
        // record wakes it no sooner than its next second.
        let meta = self.meta();
        meta.wait_for(|_| meta.delivered() >= lsn).await;
        loop {
            let read = self.changed.notified();
            tokio::pin!(read);
            read.as_mut().enable();
            if self.read.load(Ordering::Acquire) >= lsn {
                return;
            }
            self.asked.notify_one();
            read.await;
        }
    }

    /// Marks `node` removed; the leaders take it out of their shards.
    pub async fn remove(&self, node: NodeId) -> Result<(), String> {
        let mut member = lock(&self.book)
            .members
            .get(&node)
            .cloned()
            .ok_or_else(|| format!("member {node} is unknown"))?;
        member.removed = true;
        let _one = self.changes.lock().await;
        self.meta()
            .propose(Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Member(member)),
            }))
            .await
            .map(|_| ())
    }

    /// Writes a cluster record on shard 0 and returns its LSN once it has
    /// committed. Only on the leader of shard 0.
    pub async fn record(&self, change: pb::cluster_meta::Change) -> Result<Lsn, String> {
        self.meta()
            .propose(Record::ClusterMeta(pb::ClusterMeta {
                change: Some(change),
            }))
            .await
    }

    /// Whether this member was removed from the cluster (`cluster leave`).
    pub fn is_removed(&self) -> bool {
        lock(&self.book)
            .members
            .get(&self.id)
            .is_some_and(|m| m.removed)
    }

    /// Hands every leadership this member holds to another voter.
    pub fn hand_over(&self) {
        for g in &self.groups {
            let g = lock(g).clone();
            let s = g.status();
            if s.role != Some(Role::Leader) {
                continue;
            }
            if let Some(to) = s
                .peers
                .iter()
                .filter(|p| s.membership.voters.contains(&p.id) && p.active)
                .max_by_key(|p| p.matched)
            {
                g.transfer_leadership(to.id);
            }
        }
    }

    /// Applies the committed cluster records of shard 0 to the book and
    /// saves it with the LSN it covers.
    async fn apply_records(&self) {
        let meta = self.meta();
        loop {
            let next = meta.next_committed();
            let sleep = self.env.clock.sleep(Duration::from_secs(1));
            let record = tokio::select! {
                biased;
                r = next => Some(r),
                () = self.asked.notified() => None,
                () = sleep => None,
            };
            let mut changed = false;
            if let Some((lsn, r)) = record {
                changed |= self.apply(lsn, r);
            }
            // Everything queued through `delivered` is taken now.
            let delivered = meta.delivered();
            while let Some((lsn, r)) = meta.try_committed() {
                changed |= self.apply(lsn, r);
            }
            // Before the save: a join waits for the book, not for its file.
            self.read.fetch_max(delivered, Ordering::AcqRel);
            self.changed.notify_waiters();
            let mut saved = self.saved.lock().await;
            if changed || delivered > *saved {
                let file = lock(&self.book).to_file(delivered);
                if let Err(e) = self.save_book(&mut saved, file).await {
                    tracing::warn!(error = %e, "saving the cluster's members");
                }
            }
        }
    }

    async fn save_book(&self, saved: &mut Lsn, file: BookFile) -> Result<(), String> {
        let path = self.dir.join("members");
        wire::save_file(&self.env, &path, &file.encode_to_vec())
            .await
            .map_err(|e| e.to_string())?;
        *saved = file.applied;
        Ok(())
    }

    /// The book as a file, which covers shard 0's log through the LSN the
    /// saved one does: for a member that installs a snapshot of shard 0.
    pub async fn book(&self) -> Vec<u8> {
        let saved = self.saved.lock().await;
        lock(&self.book).to_file(*saved).encode_to_vec()
    }

    /// [`Group::trim`] of `shard`'s group, as far as the saved book covers
    /// shard 0's log.
    pub async fn trim(&self, shard: GroupId, first: Lsn) -> Result<Base, String> {
        let group = self.group(shard).ok_or("no such shard")?;
        // A node's writer owns a leader's log: it is trimmed already.
        let first = if shard == SHARD_0 && !group.status().writer {
            first.min(*self.saved.lock().await + 1)
        } else {
            first
        };
        group.trim(first).await
    }

    /// [`Group::install`] of `shard`'s group. Shard 0's takes the leader's
    /// `book` ([`Member::book`]) first, and saves it: the records that the
    /// snapshot stands for are not delivered.
    pub async fn install(
        &self,
        shard: GroupId,
        base: Base,
        book: Option<&[u8]>,
    ) -> Result<bool, String> {
        let group = self.group(shard).ok_or("no such shard")?;
        if shard == SHARD_0 {
            let file = BookFile::decode(book.unwrap_or_default())
                .map_err(|e| format!("the leader's members: {e}"))?;
            if file.applied < base.index {
                return Err(format!(
                    "the leader's members cover the log through {}, the snapshot {}",
                    file.applied, base.index
                ));
            }
            let book = Book::from_file(file.clone())?;
            for m in book.members.values() {
                if m.node != self.id && !m.removed {
                    self.net.set_address(m.node, m.address.clone());
                }
            }
            let mut saved = self.saved.lock().await;
            {
                // Records are applied under this lock: those applied so far
                // are in the leader's book too, and later ones go on from it.
                let mut mine = lock(&self.book);
                if group.delivered() > file.applied {
                    return Ok(false);
                }
                *mine = book;
            }
            self.changed.notify_waiters();
            self.save_book(&mut saved, file).await?;
        }
        // All that has committed goes, a few segments at a time: the install
        // itself has few left to delete.
        group.trim(base.index + 1).await?;
        group.install(base).await
    }

    fn apply(&self, lsn: Lsn, record: Record) -> bool {
        let mut book = lock(&self.book);
        if lsn <= book.floor {
            return false;
        }
        if config_epoch(&record).is_some() {
            book.configs.insert(lsn, record);
            return true;
        }
        let Record::ClusterMeta(pb::ClusterMeta {
            change: Some(change),
        }) = record
        else {
            return false;
        };
        match change {
            pb::cluster_meta::Change::Member(m) => {
                if m.node != self.id && !m.removed {
                    self.net.set_address(m.node, m.address.clone());
                }
                tracing::info!(member = m.node, address = %m.address, removed = m.removed, "cluster member");
                book.members.insert(m.node, m);
            }
            pb::cluster_meta::Change::Shards(s) => book.shards = s.count,
            pb::cluster_meta::Change::Pinned(p) => {
                book.pinned.extend(p.actors.into_iter().map(|a| ActorRef {
                    kind: a.kind,
                    key: a.key,
                }));
            }
            pb::cluster_meta::Change::Barrier(b) => book.raise_barrier(b),
            // The token store is copied before the entry is written (the
            // member's `before_write`); the book keeps nothing of it.
            // Nor of the keystore.
            pb::cluster_meta::Change::Tokens(_) | pb::cluster_meta::Change::Keys(_) => {}
        }
        true
    }

    /// The upkeep of the shards this member leads, every second: members the
    /// book names join as learners and become voters once they have caught
    /// up, removed members leave, and a shard moves to its preferred leader.
    async fn manage(&self) {
        let mut moved_at = Duration::ZERO;
        loop {
            self.env.clock.sleep(Duration::from_secs(1)).await;
            let book: Vec<pb::ClusterMember> = lock(&self.book).members.values().cloned().collect();
            // A member that leaves leads nothing: the shards' new leaders
            // take it out of their groups.
            if self.is_removed() {
                self.hand_over();
                continue;
            }
            for s in 0..self.shards() {
                let Some(g) = self.group(s) else { continue };
                let status = g.status();
                if status.role != Some(Role::Leader) || !status.ready || status.fatal.is_some() {
                    continue;
                }
                if let Some(next) = next_membership(self.id, &status, &book) {
                    let _one = self.changes.lock().await;
                    match change(&g, next.clone()).await {
                        Ok(()) => tracing::info!(
                            shard = s,
                            voters = ?next.voters,
                            learners = ?next.learners,
                            "cluster membership"
                        ),
                        Err(e) => {
                            tracing::warn!(shard = s, error = %e, "a membership change failed")
                        }
                    }
                    continue;
                }
                // One move a second at most: a node starts on the member
                // that takes a shard.
                let now = self.env.clock.monotonic();
                if now < moved_at + Duration::from_secs(1) {
                    continue;
                }
                if let Some(to) = preferred_leader(s, &status)
                    && to != self.id
                {
                    tracing::info!(shard = s, to, "moving the shard to its preferred leader");
                    g.transfer_leadership(to);
                    moved_at = now;
                }
            }
        }
    }
}

/// A shard's preferred leader: the `shard mod n`-th of its voters, when it is
/// active and has every entry the leader has. Shard 0 stays where it is: a
/// member that loses it restarts.
fn preferred_leader(shard: GroupId, status: &GroupStatus) -> Option<NodeId> {
    if shard == SHARD_0 {
        return None;
    }
    let voters: Vec<NodeId> = status.membership.voters.iter().copied().collect();
    if voters.is_empty() {
        return None;
    }
    let want = voters[shard as usize % voters.len()];
    if status.leader == Some(want) {
        return None;
    }
    let peer = status.peers.iter().find(|p| p.id == want)?;
    (peer.active && peer.matched >= status.last).then_some(want)
}

/// The next membership change a leader makes so its shard matches the book:
/// one at a time, removals first, then promotions, then new learners.
fn next_membership(
    me: NodeId,
    status: &GroupStatus,
    book: &[pb::ClusterMember],
) -> Option<Membership> {
    let current = &status.membership;
    let mut next = current.clone();
    let removed: BTreeSet<NodeId> = book.iter().filter(|m| m.removed).map(|m| m.node).collect();
    if let Some(gone) = current
        .members()
        .iter()
        .find(|n| removed.contains(n) && **n != me)
    {
        next.learners.remove(gone);
        next.voters.remove(gone);
        return Some(next);
    }
    if let Some(caught_up) = status
        .peers
        .iter()
        .find(|p| current.learners.contains(&p.id) && p.matched + 64 >= status.commit && p.active)
    {
        next.learners.remove(&caught_up.id);
        next.voters.insert(caught_up.id);
        return Some(next);
    }
    if let Some(new) = book
        .iter()
        .find(|m| !m.removed && !current.members().contains(&m.node))
    {
        next.learners.insert(new.node);
        return Some(next);
    }
    None
}

/// Opens shard `s`'s group.
#[allow(clippy::too_many_arguments)]
async fn open_group(
    env: &Env,
    id: NodeId,
    dir: &std::path::Path,
    shards: u32,
    s: GroupId,
    setup: ShardSetup,
    deliver_from: Option<Lsn>,
    outbox: Arc<dyn Outbox>,
) -> Result<Group, String> {
    let mut rc = raft::Config::new(id, env.clock.wall_ms() ^ id ^ u64::from(s));
    rc.election_ticks = 10;
    Group::open(
        env,
        GroupConfig {
            id: s,
            log: setup.log,
            state: state_file(dir, s),
            raft: rc,
            committed: setup.committed,
            deliver_from,
            before_write: setup.before_write,
            // Shard 0 serves the members' catch-up of the metadata as phase
            // A did; the others share a smaller budget.
            cache_bytes: if s == SHARD_0 {
                crate::group::CACHE_BYTES
            } else {
                (crate::group::CACHE_BYTES / shards as usize).max(1 << 20)
            },
        },
        outbox,
    )
    .await
    .map_err(|e| format!("shard {s}: {e}"))
}

/// A membership change, confirmed once it has committed.
async fn change(group: &Group, next: Membership) -> Result<(), String> {
    let lsn = group.change_membership(next.clone()).await?;
    // The status that follows the commit: a group of one voter commits the
    // change in the step that appends it, and answers before it shows it.
    let status = group
        .wait_for(|s| s.commit >= lsn || s.fatal.is_some())
        .await;
    if status.membership != next {
        return Err("another membership change came first".into());
    }
    Ok(())
}

/// A `members` file for a new cluster or a new member: the members, the
/// shard count and the pinned actors it starts from, covering no log yet.
pub fn initial_book(
    members: Vec<pb::ClusterMember>,
    shards: u32,
    pinned: Vec<pb::ActorRef>,
) -> Vec<u8> {
    BookFile {
        applied: 0,
        members,
        shards,
        pinned,
        barrier: None,
        configs: Vec::new(),
    }
    .encode_to_vec()
}

async fn load_book(env: &Env, path: &std::path::Path) -> Result<BookFile, String> {
    if !env
        .fs
        .exists(path.to_path_buf())
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(BookFile::default());
    }
    let file = env
        .fs
        .open(path.to_path_buf(), OpenMode::Read)
        .await
        .map_err(|e| e.to_string())?;
    let len = file.len().await.map_err(|e| e.to_string())?;
    let bytes = file
        .read_at(0, len as usize)
        .await
        .map_err(|e| e.to_string())?;
    BookFile::decode(&bytes[..]).map_err(|e| format!("STORAGE_CORRUPT: {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::PeerStatus;

    fn status(voters: &[NodeId], learners: &[NodeId], peers: &[(NodeId, u64)]) -> GroupStatus {
        GroupStatus {
            role: Some(Role::Leader),
            leader: Some(1),
            commit: 100,
            last: 100,
            membership: Membership {
                voters: voters.iter().copied().collect(),
                learners: learners.iter().copied().collect(),
            },
            peers: peers
                .iter()
                .map(|(id, matched)| PeerStatus {
                    id: *id,
                    matched: *matched,
                    next: matched + 1,
                    active: true,
                    needs_snapshot: false,
                })
                .collect(),
            ..GroupStatus::default()
        }
    }

    fn member(node: NodeId, removed: bool) -> pb::ClusterMember {
        pb::ClusterMember {
            node,
            removed,
            ..Default::default()
        }
    }

    /// The book names an erased subject no longer than the shards need it.
    #[test]
    fn the_book_keeps_an_erasure_until_its_barrier() {
        let erasure = |epoch| {
            Record::Erasure(pb::Erasure {
                epoch,
                subject: format!("user:{epoch}"),
                key_version: 1,
                ..Default::default()
            })
        };
        let mode = Record::PrivacyMode(pb::PrivacyMode {
            epoch: 1,
            mode: pb::PrivacyState::On as i32,
            ..Default::default()
        });
        let mut book = Book {
            configs: [(5, mode), (6, erasure(2)), (8, erasure(3))].into(),
            ..Book::default()
        };
        let barrier = |epoch| pb::ClusterBarrier {
            epoch,
            ..Default::default()
        };
        assert_eq!(book.epoch(), 3);
        book.raise_barrier(barrier(2));
        assert_eq!(book.configs.keys().copied().collect::<Vec<_>>(), [5, 8]);
        // An older one, delivered late, takes nothing back.
        book.raise_barrier(barrier(1));
        assert_eq!(book.barrier, Some(barrier(2)));
        book.raise_barrier(barrier(3));
        assert_eq!(book.configs.keys().copied().collect::<Vec<_>>(), [5]);
        assert_eq!(book.epoch(), 3);
    }

    #[test]
    fn a_shard_follows_the_book_one_change_at_a_time() {
        let book = [member(1, false), member(2, false), member(3, false)];
        // A new member is a learner first.
        let s = status(&[1, 2], &[], &[(2, 100)]);
        let next = next_membership(1, &s, &book).unwrap();
        assert_eq!(next.learners, [3].into());
        // A learner that caught up becomes a voter.
        let s = status(&[1, 2], &[3], &[(2, 100), (3, 90)]);
        let next = next_membership(1, &s, &book).unwrap();
        assert_eq!((next.voters, next.learners), ([1, 2, 3].into(), [].into()));
        // A learner far behind stays one.
        let s = status(&[1, 2], &[3], &[(2, 100), (3, 10)]);
        assert_eq!(next_membership(1, &s, &book), None);
        // A removed member leaves first.
        let book = [member(1, false), member(2, true), member(3, false)];
        let s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        let next = next_membership(1, &s, &book).unwrap();
        assert_eq!(next.voters, [1, 3].into());
        // Nothing to do.
        let book = [member(1, false), member(2, false), member(3, false)];
        let s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        assert_eq!(next_membership(1, &s, &book), None);
    }

    struct Deaf;
    impl Network for Deaf {
        fn send(&self, _to: NodeId, _msg: WireMessage) {}
        fn set_address(&self, _id: NodeId, _addr: String) {}
    }

    async fn alone(dir: &std::path::Path, voters: &[NodeId]) -> Arc<Member> {
        alone_on(Env::real(tokio::runtime::Handle::current()), dir, voters).await
    }

    async fn alone_on(env: Env, dir: &std::path::Path, voters: &[NodeId]) -> Arc<Member> {
        std::fs::create_dir_all(dir).unwrap();
        let state = state_file(dir, 0);
        if !state.exists() {
            let p = raft::Persistent {
                configs: vec![(0, Membership::voters(voters.iter().copied()))],
                ..Default::default()
            };
            wire::save_state(&env, &state, &p).await.unwrap();
        }
        let log = dir.join("log");
        let cfg = MemberConfig {
            id: 1,
            dir: dir.to_owned(),
            shards: 1,
            tick: Duration::from_millis(10),
            shard: Arc::new(move |_| ShardSetup {
                log: LogConfig::new(log.clone(), "main".to_owned()),
                committed: 0,
                before_write: None,
            }),
        };
        Member::start(&env, cfg, Arc::new(Deaf)).await.unwrap()
    }

    async fn saved_through(dir: &std::path::Path, lsn: Lsn) -> BookFile {
        let env = Env::real(tokio::runtime::Handle::current());
        loop {
            let file = load_book(&env, &dir.join("members")).await.unwrap();
            if file.applied >= lsn {
                return file;
            }
            env.clock.sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until the book's task has saved what has committed. A test that
    /// ends while the task saves leaves its directory behind: the save puts
    /// a file there while the directory is removed.
    async fn settled(member: &Member, dir: &std::path::Path) {
        let commit = member.meta().commit();
        member.read_through(commit).await;
        saved_through(dir, commit).await;
    }

    /// A member that installs a snapshot of shard 0 takes the leader's book
    /// with it, keeps it over a restart, and applies only what comes after.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_takes_the_leaders_book_with_a_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let leader = alone(&dir.path().join("leader"), &[1]).await;
        leader.meta().wait_for(|s| s.ready).await;
        let record = |node| pb::cluster_meta::Change::Member(member(node, false));
        for node in [7, 8] {
            leader.record(record(node)).await.unwrap();
        }
        let lsn = leader
            .record(pb::cluster_meta::Change::Shards(pb::ClusterShards {
                count: 1,
            }))
            .await
            .unwrap();
        // A snapshot that the leader's saved book does not cover waits.
        let base = Base {
            index: lsn,
            term: leader.status().term,
            membership: leader.status().membership,
        };
        let behind = dir.path().join("behind");
        let joiner = alone(&behind, &[2, 3]).await;
        let old = initial_book(vec![member(7, false)], 1, Vec::new());
        let refused = joiner.install(0, base.clone(), Some(&old)).await;
        assert!(refused.unwrap_err().contains("cover the log through 0"));
        assert_eq!(joiner.meta().status().last, 0);

        saved_through(&dir.path().join("leader"), lsn).await;
        let book = leader.book().await;
        assert!(joiner.install(0, base.clone(), Some(&book)).await.unwrap());
        let known: Vec<NodeId> = joiner.members().into_keys().collect();
        assert_eq!(known, [7, 8]);
        joiner.meta().wait_for(|s| s.commit == lsn).await;
        // Durable before the log, and not applied again.
        let file = saved_through(&behind, lsn).await;
        assert_eq!(file.members.len(), 2);
        assert!(!joiner.apply(
            lsn,
            Record::ClusterMeta(pb::ClusterMeta {
                change: Some(record(9)),
            })
        ));
        assert!(!joiner.install(0, base, Some(&book)).await.unwrap());
        assert_eq!(joiner.trim(0, 10_000).await.unwrap().index, lsn);
    }

    /// A group of one voter commits a change in the step that appends it,
    /// before its status shows the change: it is confirmed all the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_of_one_voter_is_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let leader = alone(dir.path(), &[1]).await;
        let mut next = leader.meta().wait_for(|s| s.ready).await.membership;
        for learner in 2..40 {
            next.learners.insert(learner);
            change(&leader.meta(), next.clone()).await.unwrap();
        }
        assert_eq!(leader.status().membership, next);
        settled(&leader, dir.path()).await;
    }

    /// #1172: members that join at once get an id each.
    #[tokio::test(flavor = "multi_thread")]
    async fn members_that_join_at_once_get_an_id_each() {
        let dir = tempfile::tempdir().unwrap();
        let leader = alone(dir.path(), &[1]).await;
        leader.meta().wait_for(|s| s.ready).await;
        let join = |address: &str| leader.add(address.to_owned(), String::new());
        let ids = tokio::join!(join("two:7480"), join("three:7480"), join("four:7480"));
        assert_eq!(ids, (Ok(2), Ok(3), Ok(4)));
        assert_eq!(leader.status().membership.learners, [2, 3, 4].into());
        settled(&leader, dir.path()).await;
    }

    /// Only the leader of shard 0 gives out a member's id.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_that_does_not_lead_shard_0_adds_none() {
        let dir = tempfile::tempdir().unwrap();
        let follower = alone(dir.path(), &[2, 3]).await;
        let refused = follower.add("two:7480".to_owned(), String::new()).await;
        assert_eq!(refused.unwrap_err(), "this member does not lead shard 0");
        assert_eq!(follower.status().last, 0);
    }

    /// A leader of shard 0 alone whose book's task has stopped, until the
    /// guard is dropped: the book reads nothing that commits meanwhile.
    async fn with_its_book_behind(
        dir: &std::path::Path,
    ) -> (Arc<Member>, tokio::sync::OwnedMutexGuard<()>) {
        use kronik_core::env::test_fs::{FsCall, Then, hooked};
        // While `gate` is held, the book's task stops where it replaces the
        // book's file, and says that it has.
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let stopped = Arc::new(tokio::sync::Notify::new());
        let mut env = Env::real(tokio::runtime::Handle::current());
        let (held, at) = (gate.clone(), stopped.clone());
        env.fs = hooked(env.fs.clone(), move |call| match call {
            FsCall::Rename { to, .. } if to.ends_with("members") => {
                if held.try_lock().is_err() {
                    at.notify_one();
                }
                let held = held.clone();
                Then::Wait(Box::pin(async move {
                    drop(held.lock().await);
                    Ok(())
                }))
            }
            _ => Then::Forward,
        });
        let leader = alone_on(env, dir, &[1]).await;
        let ready = leader.meta().wait_for(|s| s.ready).await;
        saved_through(dir, ready.commit).await;
        // The task reads this record and stops before it has saved the book.
        let closed = gate.lock_owned().await;
        let shards = pb::cluster_meta::Change::Shards(pb::ClusterShards { count: 1 });
        leader.record(shards).await.unwrap();
        stopped.notified().await;
        (leader, closed)
    }

    /// #1172: a join chooses its id from a book that has read every member
    /// recorded before it, however far the book's task is behind: a node that
    /// joins again from its address gets its id back, not a second one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_join_waits_for_the_book_to_read_the_joins_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        // A join commits, and the book has not read it.
        let join = || leader.add("two:7480".to_owned(), String::new());
        assert_eq!(join().await, Ok(2));
        assert_eq!(leader.members().len(), 0);
        let (again, ()) = tokio::join!(join(), async { drop(behind) });
        assert_eq!(again, Ok(2), "the book names the member at this address");
        assert_eq!(leader.members().into_keys().collect::<Vec<_>>(), [2]);
        settled(&leader, dir.path()).await;
    }

    /// #1172: a join that waits for the book into another term of shard 0
    /// chooses no id there: a leader between may have recorded members that
    /// this one has not committed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_join_that_waits_into_another_term_adds_none() {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        // A join commits, so the next one waits for the book.
        let join = |address: &str| leader.add(address.to_owned(), String::new());
        assert_eq!(join("two:7480").await, Ok(2));
        let term = leader.status().term;
        let (late, ()) = tokio::join!(join("three:7480"), async {
            // A later term's message, and this voter leads the one after.
            let later = Envelope {
                from: 2,
                to: 1,
                term: term + 1,
                msg: raft::Msg::HeartbeatReply,
            };
            leader.meta().deliver(later, Bytes::new());
            let led = |s: &GroupStatus| s.term > term && s.role == Some(Role::Leader);
            leader.meta().wait_for(|s| led(s) && s.ready).await;
            drop(behind);
        });
        assert_eq!(late.unwrap_err(), "shard 0's leadership changed");
        assert_eq!(leader.members().into_keys().collect::<Vec<_>>(), [2]);
        settled(&leader, dir.path()).await;
    }

    /// The real clock, but for sleeps of a second or more, which never end:
    /// the book's task looks only for a record or when it is asked.
    struct NoSeconds(Arc<dyn kronik_core::env::Clock>);

    impl kronik_core::env::Clock for NoSeconds {
        fn wall_ms(&self) -> u64 {
            self.0.wall_ms()
        }
        fn monotonic(&self) -> Duration {
            self.0.monotonic()
        }
        fn sleep(&self, d: Duration) -> kronik_core::env::BoxFuture<'static, ()> {
            if d >= Duration::from_secs(1) {
                return Box::pin(std::future::pending());
            }
            self.0.sleep(d)
        }
    }

    /// #1172: a join that finds the book behind shard 0's commit, by records
    /// that are not the cluster's, asks the book's task to look: it does not
    /// wait for the task's next second.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_join_asks_the_books_task_to_look() {
        let dir = tempfile::tempdir().unwrap();
        let real = Env::real(tokio::runtime::Handle::current());
        let mut env = real.clone();
        env.clock = Arc::new(NoSeconds(real.clock.clone()));
        let leader = alone_on(env, dir.path(), &[1]).await;
        let ready = leader.meta().wait_for(|s| s.ready).await;
        saved_through(dir.path(), ready.commit).await;
        // A node's record commits: no record of the cluster's wakes the task.
        let marker = Record::SnapshotMarker(pb::SnapshotMarker::default());
        leader.meta().propose(marker).await.unwrap();
        let join = leader.add("two:7480".to_owned(), String::new());
        let joined = real.timeout(Duration::from_secs(5), join).await;
        assert_eq!(
            joined.ok(),
            Some(Ok(2)),
            "the join waits for a second that does not come"
        );
        settled(&leader, dir.path()).await;
    }

    #[test]
    fn shards_spread_over_their_voters() {
        let s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        assert_eq!(preferred_leader(0, &s), None);
        assert_eq!(preferred_leader(1, &s), Some(2));
        assert_eq!(preferred_leader(5, &s), Some(3));
        // Not to a member that lacks entries.
        let s = status(&[1, 2, 3], &[], &[(2, 99), (3, 100)]);
        assert_eq!(preferred_leader(1, &s), None);
    }
}
